//! Behavior-named integration tests for `ArchiveInspector` and `ReadArchiveTool`
//! (`.zip`, `.tar`, `.tar.gz` listing/extraction, zip-slip rejection, and zip-bomb / gzip-bomb
//! decompression-ratio protection).

use std::{
    collections::BTreeMap,
    io::{Cursor, Write as _},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use async_trait::async_trait;
use flate2::{Compression, write::GzEncoder};
use oms_contracts::{
    ArtifactDigest, AuthorizationBinding, BranchId, CapabilityEpoch, CapabilitySpec, ContentBlock,
    ContentDigest, FsConstraints, LeaseEpoch, LogicalCallId, PolicyEpoch, RelativeResourcePath,
    ResourceHandleId, SessionId, ToolInvocation, TurnId,
};
use oms_sdk::{
    CancelSignal, EarlierSettled, HostCapProxy, HostFsListRequest, HostFsListResponse,
    HostFsReadRequest, HostFsReadResponse, ProgressReporter, SdkError, Tool, ToolExecutionContext,
};
use oms_tool_docs::{
    ArchiveEntryKind, ArchiveFormat, ArchiveInspector, DecompressionPolicy, DocsError,
    ReadArchiveConfig, ReadArchiveTool, validate_archive_entry_path,
};
use tar::{Builder, EntryType, Header};
use tempfile::TempDir;
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

struct EpochRecordingProxy {
    files: BTreeMap<String, Vec<u8>>,
    seen_lease_epoch: Arc<AtomicU64>,
}

impl EpochRecordingProxy {
    fn new(entries: Vec<(&str, Vec<u8>)>) -> (Self, Arc<AtomicU64>) {
        let mut files = BTreeMap::new();
        for (path, bytes) in entries {
            files.insert(path.to_owned(), bytes);
        }
        let counter = Arc::new(AtomicU64::new(0));
        (
            Self {
                files,
                seen_lease_epoch: Arc::clone(&counter),
            },
            counter,
        )
    }
}

#[async_trait]
impl HostCapProxy for EpochRecordingProxy {
    async fn fs_read(&self, req: HostFsReadRequest) -> Result<HostFsReadResponse, SdkError> {
        self.seen_lease_epoch
            .store(req.lease_epoch.as_u64(), Ordering::SeqCst);
        let Some(bytes) = self.files.get(req.relative_path.as_str()) else {
            return Err(SdkError::NotFound(req.relative_path.as_str().to_owned()));
        };
        let total_size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let start = usize::try_from(req.offset)
            .unwrap_or(bytes.len())
            .min(bytes.len());
        let max_len = usize::try_from(req.max_bytes).unwrap_or(0);
        let end = start.saturating_add(max_len).min(bytes.len());
        Ok(HostFsReadResponse {
            content: bytes[start..end].to_vec(),
            eof: end >= bytes.len(),
            total_size,
        })
    }

    async fn fs_list(&self, _req: HostFsListRequest) -> Result<HostFsListResponse, SdkError> {
        Ok(HostFsListResponse {
            entries: Vec::new(),
            truncated: false,
        })
    }
}

fn make_ctx(proxy: Arc<dyn HostCapProxy>) -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: proxy,
        progress: ProgressReporter::noop(LogicalCallId::initial()),
        cancel: CancelSignal::never(),
        earlier_settled: EarlierSettled::default(),
    }
}

fn make_invocation(args: serde_json::Value) -> ToolInvocation {
    let root_handle =
        ResourceHandleId::new(args["root_handle"].as_str().unwrap_or("workspace")).unwrap();
    let relative_path = RelativeResourcePath::parse(args["path"].as_str().unwrap()).unwrap();
    ToolInvocation {
        logical_call_id: LogicalCallId::initial(),
        tool_id: "read_archive".to_owned(),
        arguments_json: args,
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities: vec![CapabilitySpec::FsRead {
            root_handle,
            subpath: Some(relative_path),
            constraints: FsConstraints::default(),
        }],
    }
}

fn build_zip(entries: &[(&str, &[u8], Option<u32>)]) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        for (name, data, unix_mode) in entries {
            let mut opts =
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            if let Some(mode) = unix_mode {
                opts = opts.unix_permissions(*mode);
            }
            writer.start_file(*name, opts).unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap();
    }
    cursor.into_inner()
}

fn build_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = Builder::new(Vec::new());
    for (name, data) in entries {
        let mut header = Header::new_gnu();
        header.set_size(u64::try_from(data.len()).unwrap());
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_data(&mut header, *name, *data).unwrap();
    }
    builder.into_inner().unwrap()
}

fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(raw).unwrap();
    encoder.finish().unwrap()
}

/// Build a single-entry raw USTAR tar block with an arbitrary verbatim path (bypassing `tar::Builder`
/// safety checks so tests can exercise real zip-slip inputs).
fn build_raw_tar_with_untrusted_path(raw_path: &str, payload: &[u8], entry_type: u8) -> Vec<u8> {
    let mut header = [0_u8; 512];
    let name_bytes = raw_path.as_bytes();
    header[..name_bytes.len()].copy_from_slice(name_bytes);
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    let size_octal = format!("{:011o}\0", payload.len());
    header[124..136].copy_from_slice(size_octal.as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].copy_from_slice(b"        ");
    header[156] = entry_type;
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    let cksum_str = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(cksum_str.as_bytes());

    let mut out = Vec::new();
    out.extend_from_slice(&header);
    out.extend_from_slice(payload);
    let rem = payload.len() % 512;
    if rem != 0 {
        out.resize(out.len() + (512 - rem), 0);
    }
    out.resize(out.len() + 1024, 0);
    out
}

#[tokio::test]
async fn zip_archive_lists_paginated_entries_and_extracts_utf8_text() {
    let zip_bytes = build_zip(&[
        ("docs/readme.md", b"# Hello Archive\n", None),
        ("docs/notes.txt", b"Second file body", None),
        ("bin/blob.dat", &[0xff, 0x00, 0xfe, 0x80], None),
    ]);

    let (proxy, _) = EpochRecordingProxy::new(vec![("bundle.zip", zip_bytes)]);
    let proxy: Arc<dyn HostCapProxy> = Arc::new(proxy);
    let tool = ReadArchiveTool::new();

    let listed = tool
        .execute(
            make_invocation(serde_json::json!({
                "path": "bundle.zip",
                "prefix": "docs",
                "limit": 1,
                "offset": 0
            })),
            make_ctx(Arc::clone(&proxy)),
        )
        .await
        .unwrap();
    assert_eq!(listed.details_json["format"], "zip");
    assert_eq!(listed.details_json["total_entries"], 2);
    assert_eq!(listed.details_json["returned_entries"], 1);
    assert_eq!(listed.details_json["truncated"], true);

    let extracted = tool
        .execute(
            make_invocation(serde_json::json!({
                "path": "bundle.zip",
                "entry": "docs/readme.md"
            })),
            make_ctx(Arc::clone(&proxy)),
        )
        .await
        .unwrap();
    let ContentBlock::Text { text } = &extracted.content_blocks[0] else {
        panic!("expected text block");
    };
    assert_eq!(text, "# Hello Archive\n");

    let binary = tool
        .execute(
            make_invocation(serde_json::json!({
                "path": "bundle.zip",
                "entry": "bin/blob.dat"
            })),
            make_ctx(proxy),
        )
        .await
        .unwrap();
    assert_eq!(binary.details_json["binary"], true);
}

#[test]
fn tar_and_tar_gz_archives_list_and_extract_entries() {
    let tar_bytes = build_tar(&[
        ("src/main.rs", b"fn main() {}\n"),
        ("Cargo.toml", b"[package]\nname = \"demo\"\n"),
    ]);
    let tar_gz_bytes = gzip_bytes(&tar_bytes);
    let inspector = ArchiveInspector::new();

    let tar_listing = inspector
        .list_entries("demo.tar", &tar_bytes, None, 0, 50)
        .unwrap();
    assert_eq!(tar_listing.format, ArchiveFormat::Tar);
    assert_eq!(tar_listing.total_entries, 2);

    let gz_listing = inspector
        .list_entries("demo.tar.gz", &tar_gz_bytes, None, 0, 50)
        .unwrap();
    assert_eq!(gz_listing.format, ArchiveFormat::TarGz);
    assert_eq!(gz_listing.total_entries, 2);

    let extracted = inspector
        .extract_entry("demo.tar.gz", &tar_gz_bytes, "src/main.rs")
        .unwrap();
    assert_eq!(extracted.bytes, b"fn main() {}\n");
}

#[test]
fn zip_archive_rejects_parent_traversal_absolute_and_backslash_zip_slip() {
    for evil_path in [
        "../escape.txt",
        "dir/../../escape.txt",
        "/etc/passwd",
        "C:/Windows/win.ini",
        "sub\\..\\escape.txt",
    ] {
        assert!(matches!(
            validate_archive_entry_path(evil_path),
            Err(DocsError::ZipSlip(_))
        ));

        let evil_zip = build_zip(&[(evil_path, b"pwned", None)]);
        let err = ArchiveInspector::new()
            .list_entries("evil.zip", &evil_zip, None, 0, 10)
            .unwrap_err();
        assert!(
            matches!(err, DocsError::ZipSlip(_)),
            "expected ZipSlip for `{evil_path}`, got {err}"
        );
    }

    let mut symlink_cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut symlink_cursor);
        writer
            .add_symlink("link.txt", "/etc/passwd", SimpleFileOptions::default())
            .unwrap();
        writer.finish().unwrap();
    }
    assert_link_is_listed_but_not_read("symlink.zip", &symlink_cursor.into_inner(), "link.txt");
}

fn assert_link_is_listed_but_not_read(archive: &str, bytes: &[u8], link: &str) {
    let inspector = ArchiveInspector::new();
    let listing = inspector.list_entries(archive, bytes, None, 0, 10).unwrap();
    assert_eq!(listing.entries.len(), 1);
    assert_eq!(listing.entries[0].path, link);
    assert_eq!(listing.entries[0].kind, ArchiveEntryKind::Link);

    let err = inspector.extract_entry(archive, bytes, link).unwrap_err();
    assert!(
        matches!(err, DocsError::ZipSlip(_)),
        "expected ZipSlip for a link in {archive}, got {err}"
    );
}

/// What `git archive HEAD` writes: a global header with the commit first, then the members.
#[test]
fn git_archive_tarballs_can_be_listed_and_read() {
    let mut tar_bytes = build_raw_tar_with_untrusted_path(
        "pax_global_header",
        b"52 comment=0123456789abcdef0123456789abcdef01234567\n",
        b'g',
    );
    // The members follow in place of the two empty blocks that end an archive.
    tar_bytes.truncate(tar_bytes.len() - 1024);
    tar_bytes.extend(build_tar(&[("repo/README.md", b"# Repo\n")]));

    let inspector = ArchiveInspector::new();
    for (name, bytes) in [
        ("repo.tar.gz", gzip_bytes(&tar_bytes)),
        ("repo.tar", tar_bytes),
    ] {
        let listing = inspector.list_entries(name, &bytes, None, 0, 10).unwrap();
        assert_eq!(listing.total_entries, 1, "{name}");
        assert_eq!(listing.entries[0].path, "repo/README.md");
        let readme = inspector
            .extract_entry(name, &bytes, "repo/README.md")
            .unwrap();
        assert_eq!(readme.bytes, b"# Repo\n");
    }
}

#[test]
fn tar_gz_archive_rejects_parent_traversal_and_does_not_follow_symlinks() {
    let traversal_tar = build_raw_tar_with_untrusted_path("../escape.txt", b"boom", b'0');
    let traversal_gz = gzip_bytes(&traversal_tar);
    let err = ArchiveInspector::new()
        .list_entries("evil.tar.gz", &traversal_gz, None, 0, 10)
        .unwrap_err();
    assert!(
        matches!(err, DocsError::ZipSlip(_)),
        "expected ZipSlip, got {err}"
    );

    let mut builder = Builder::new(Vec::new());
    let mut header = Header::new_gnu();
    header.set_entry_type(EntryType::Symlink);
    header.set_size(0);
    header.set_mode(0o777);
    builder
        .append_link(&mut header, "escape_link", "/etc/passwd")
        .unwrap();
    let symlink_gz = gzip_bytes(&builder.into_inner().unwrap());
    assert_link_is_listed_but_not_read("symlink.tar.gz", &symlink_gz, "escape_link");
}

#[test]
fn zip_bomb_exceeding_decompression_ratio_is_rejected() {
    let zeroes = vec![0_u8; 256 * 1024];
    let bomb_zip = build_zip(&[("zeros.txt", &zeroes, None)]);

    let extract_err = ArchiveInspector::new()
        .extract_entry("bomb.zip", &bomb_zip, "zeros.txt")
        .unwrap_err();
    assert!(
        matches!(extract_err, DocsError::ArchiveBomb(_)),
        "expected ArchiveBomb on extract, got {extract_err}"
    );
}

#[test]
fn tar_gz_bomb_exceeding_decompression_ratio_is_rejected() {
    let zeroes = vec![0_u8; 256 * 1024];
    let bomb_tar = build_tar(&[("zeros.bin", &zeroes)]);
    let bomb_gz = gzip_bytes(&bomb_tar);

    let err = ArchiveInspector::new()
        .list_entries("bomb.tar.gz", &bomb_gz, None, 0, 10)
        .unwrap_err();
    assert!(
        matches!(err, DocsError::ArchiveBomb(_)),
        "expected ArchiveBomb for gzip bomb, got {err}"
    );
}

#[test]
fn size_limits_apply_to_the_entry_that_is_read_and_not_to_its_neighbors() {
    let zip_bytes = build_zip(&[
        ("small.txt", b"small", None),
        ("large.txt", b"larger than the limit", None),
    ]);
    let tar_bytes = build_tar(&[
        ("small.txt", b"small"),
        ("large.txt", b"larger than the limit"),
    ]);
    let tiny_policy = DecompressionPolicy {
        max_entry_bytes: 16,
        max_total_bytes: 16,
        max_entries: 10,
        max_compression_ratio: 100,
        ratio_check_min_bytes: 64 * 1024,
    };
    let inspector = ArchiveInspector::with_policy(tiny_policy);
    for (name, bytes) in [
        ("tight.zip", zip_bytes),
        ("tight.tar.gz", gzip_bytes(&tar_bytes)),
        ("tight.tar", tar_bytes),
    ] {
        let listing = inspector.list_entries(name, &bytes, None, 0, 10).unwrap();
        assert_eq!(listing.total_entries, 2, "{name}");
        let small = inspector.extract_entry(name, &bytes, "small.txt").unwrap();
        assert_eq!(small.bytes, b"small");
        let err = inspector
            .extract_entry(name, &bytes, "large.txt")
            .unwrap_err();
        assert!(matches!(err, DocsError::ArchiveBomb(_)), "{name}: {err}");
    }
}

#[tokio::test]
async fn archive_tool_enforces_fs_read_capability_grants_and_fencing_epochs() {
    let zip_bytes = build_zip(&[("hello.txt", b"hi", None)]);
    let (proxy, seen_epoch) = EpochRecordingProxy::new(vec![("allowed/ok.zip", zip_bytes)]);
    let proxy: Arc<dyn HostCapProxy> = Arc::new(proxy);
    let tool = ReadArchiveTool::new();

    let mut allowed_inv = make_invocation(serde_json::json!({ "path": "allowed/ok.zip" }));
    allowed_inv.binding = Some(AuthorizationBinding {
        module_digest: ArtifactDigest::sha256_of(b"oms-tool-docs"),
        tool_id: "read_archive".to_owned(),
        finalized_op_digest: ContentDigest::sha256_of(b"allowed/ok.zip"),
        resolved_resource_ids: vec![ResourceHandleId::new("workspace").unwrap()],
        logical_call_id: LogicalCallId::initial(),
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        lease_epoch: LeaseEpoch::new(7),
        policy_epoch: PolicyEpoch::new(3),
        capability_epoch: CapabilityEpoch::new(5),
    });
    allowed_inv.granted_capabilities = vec![CapabilitySpec::FsRead {
        root_handle: ResourceHandleId::new("workspace").unwrap(),
        subpath: Some(RelativeResourcePath::parse("allowed").unwrap()),
        constraints: FsConstraints {
            max_read_bytes: None,
            allow_list_dir: false,
            allow_subdirectories: true,
            allowed_extensions: vec!["zip".to_owned()],
        },
    }];

    let res = tool
        .execute(allowed_inv, make_ctx(Arc::clone(&proxy)))
        .await
        .unwrap();
    assert!(!res.is_error);
    assert_eq!(seen_epoch.load(Ordering::SeqCst), 7);

    let mut denied_inv = make_invocation(serde_json::json!({ "path": "secret/hidden.zip" }));
    denied_inv.granted_capabilities = vec![CapabilitySpec::FsRead {
        root_handle: ResourceHandleId::new("workspace").unwrap(),
        subpath: Some(RelativeResourcePath::parse("allowed").unwrap()),
        constraints: FsConstraints {
            max_read_bytes: None,
            allow_list_dir: false,
            allow_subdirectories: true,
            allowed_extensions: Vec::new(),
        },
    }];

    let denied_err = tool.execute(denied_inv, make_ctx(proxy)).await.unwrap_err();
    assert!(matches!(denied_err, SdkError::CapabilityDenied(_)));
}

/// Patch the Central Directory header's host OS (UNIX = 3) and upper-16-bit POSIX `st_mode`
/// inside `external_file_attributes` for `target_name` so security tests can craft authentic
/// ZIP device, FIFO, socket, and special-mode entries bypassing `ZipWriter::start_file` masking.
fn patch_zip_unix_mode(zip_bytes: &mut [u8], target_name: &str, unix_mode: u16) {
    let mut patched = false;
    let mut pos = 0_usize;
    while pos + 46 <= zip_bytes.len() {
        if &zip_bytes[pos..pos + 4] == b"PK\x01\x02" {
            let name_len = usize::from(u16::from_le_bytes([
                zip_bytes[pos + 28],
                zip_bytes[pos + 29],
            ]));
            let extra_len = usize::from(u16::from_le_bytes([
                zip_bytes[pos + 30],
                zip_bytes[pos + 31],
            ]));
            let comment_len = usize::from(u16::from_le_bytes([
                zip_bytes[pos + 32],
                zip_bytes[pos + 33],
            ]));
            let name_start = pos + 46;
            let name_end = name_start + name_len;
            if name_end <= zip_bytes.len()
                && &zip_bytes[name_start..name_end] == target_name.as_bytes()
            {
                // version made by: upper byte (offset 5) = 3 (Unix).
                zip_bytes[pos + 5] = 3;
                // external file attributes (offset 38..42): upper 16 bits carry POSIX st_mode.
                let ext_attrs = u32::from(unix_mode) << 16;
                zip_bytes[pos + 38..pos + 42].copy_from_slice(&ext_attrs.to_le_bytes());
                patched = true;
            }
            pos = name_end + extra_len + comment_len;
        } else {
            pos += 1;
        }
    }
    assert!(
        patched,
        "failed to locate central directory entry `{target_name}`"
    );
}

#[test]
fn zip_archive_rejects_posix_device_fifo_and_socket_modes() {
    let inspector = ArchiveInspector::new();
    for (label, mode) in [
        ("char_dev", 0o020_644_u16),
        ("block_dev", 0o060_644_u16),
        ("fifo", 0o010_644_u16),
        ("socket", 0o140_644_u16),
    ] {
        let mut zip_bytes = build_zip(&[("ok.txt", b"safe", None), (label, b"", None)]);
        patch_zip_unix_mode(&mut zip_bytes, label, mode);
        let list_err = inspector
            .list_entries("special.zip", &zip_bytes, None, 0, 10)
            .unwrap_err();
        assert!(
            matches!(list_err, DocsError::ZipSlip(_)),
            "expected ZipSlip listing `{label}` (mode {mode:#o}), got {list_err}"
        );
        let extract_err = inspector
            .extract_entry("special.zip", &zip_bytes, "ok.txt")
            .unwrap_err();
        assert!(
            matches!(extract_err, DocsError::ZipSlip(_)),
            "expected ZipSlip extracting alongside `{label}` (mode {mode:#o}), got {extract_err}"
        );
    }
}

#[test]
fn archive_rejects_crafted_non_directory_and_symlink_root_dot_entries() {
    let inspector = ArchiveInspector::new();

    // ZIP: symlink named `.` and `./` must be rejected.
    for root_name in [".", "./"] {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            writer
                .add_symlink(root_name, "/etc/passwd", SimpleFileOptions::default())
                .unwrap();
            writer.finish().unwrap();
        }
        let zip_bytes = cursor.into_inner();
        let err = inspector
            .list_entries("symdot.zip", &zip_bytes, None, 0, 10)
            .unwrap_err();
        assert!(
            matches!(err, DocsError::ZipSlip(_)),
            "expected ZipSlip for zip symlink `{root_name}`, got {err}"
        );
    }

    // ZIP: regular file or FIFO/device named `.` or `./` must be rejected.
    for (root_name, mode) in [
        (".", 0o100_644_u16),
        ("./", 0o100_644_u16),
        (".", 0o010_644_u16),
        ("./", 0o020_644_u16),
    ] {
        let mut zip_bytes = build_zip(&[(root_name, b"payload", None)]);
        patch_zip_unix_mode(&mut zip_bytes, root_name, mode);
        let err = inspector
            .list_entries("filedot.zip", &zip_bytes, None, 0, 10)
            .unwrap_err();
        assert!(
            matches!(err, DocsError::ZipSlip(_)),
            "expected ZipSlip for zip non-dir `{root_name}` ({mode:#o}), got {err}"
        );
    }

    // ZIP: legitimate empty directory `./` is harmlessly skipped.
    let mut valid_zip_cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut valid_zip_cursor);
        writer
            .add_directory(
                "./",
                SimpleFileOptions::default().unix_permissions(0o040_755),
            )
            .unwrap();
        writer
            .start_file("ok.txt", SimpleFileOptions::default())
            .unwrap();
        writer.write_all(b"hello").unwrap();
        writer.finish().unwrap();
    }
    let valid_listing = inspector
        .list_entries("valid.zip", &valid_zip_cursor.into_inner(), None, 0, 10)
        .unwrap();
    assert_eq!(valid_listing.total_entries, 1);
    assert_eq!(valid_listing.entries[0].path, "ok.txt");

    // TAR: symlink, FIFO, and regular file named `.` or `./` must be rejected.
    for (root_name, entry_type, payload) in [
        (".", b'2', &[][..]),  // Symlink
        ("./", b'2', &[][..]), // Symlink
        (".", b'6', &[][..]),  // FIFO
        (".", b'0', b"data"),  // Regular file
        ("./", b'0', b"data"), // Regular file
    ] {
        let tar_bytes = build_raw_tar_with_untrusted_path(root_name, payload, entry_type);
        let err = inspector
            .list_entries("evildot.tar", &tar_bytes, None, 0, 10)
            .unwrap_err();
        assert!(
            matches!(err, DocsError::ZipSlip(_)),
            "expected ZipSlip for tar entry `{root_name}` type {entry_type}, got {err}"
        );
    }

    // TAR: legitimate empty directory `./` is harmlessly skipped.
    let mut valid_tar_builder = Builder::new(Vec::new());
    let mut dir_header = Header::new_gnu();
    dir_header.set_entry_type(EntryType::Directory);
    dir_header.set_size(0);
    dir_header.set_mode(0o755);
    dir_header.set_cksum();
    valid_tar_builder
        .append_data(&mut dir_header, "./", &[][..])
        .unwrap();
    let mut file_header = Header::new_gnu();
    file_header.set_size(5);
    file_header.set_mode(0o644);
    file_header.set_cksum();
    valid_tar_builder
        .append_data(&mut file_header, "ok.txt", &b"hello"[..])
        .unwrap();
    let valid_tar = valid_tar_builder.into_inner().unwrap();
    let tar_listing = inspector
        .list_entries("valid.tar", &valid_tar, None, 0, 10)
        .unwrap();
    assert_eq!(tar_listing.total_entries, 1);
    assert_eq!(tar_listing.entries[0].path, "ok.txt");
}

struct UnknownTotalSizeStreamingProxy {
    bytes: Vec<u8>,
    reported_total_size: u64,
}

#[async_trait]
impl HostCapProxy for UnknownTotalSizeStreamingProxy {
    async fn fs_read(&self, req: HostFsReadRequest) -> Result<HostFsReadResponse, SdkError> {
        let start = usize::try_from(req.offset)
            .unwrap_or(self.bytes.len())
            .min(self.bytes.len());
        let max_len = usize::try_from(req.max_bytes).unwrap_or(0);
        let end = start.saturating_add(max_len).min(self.bytes.len());
        Ok(HostFsReadResponse {
            content: self.bytes[start..end].to_vec(),
            eof: end >= self.bytes.len(),
            total_size: self.reported_total_size,
        })
    }

    async fn fs_list(&self, _req: HostFsListRequest) -> Result<HostFsListResponse, SdkError> {
        Ok(HostFsListResponse {
            entries: Vec::new(),
            truncated: false,
        })
    }
}

#[tokio::test]
async fn brokered_and_workspace_reads_respect_narrow_grants_eof_truncation_root_handle_and_cancel()
{
    let zip_bytes = build_zip(&[("hello.txt", b"hello bounded world", None)]);
    assert!(zip_bytes.len() > 64);

    // 1. Narrow valid `FsRead` grant (`max_read_bytes = 1 MiB` < default 16 MiB) must succeed.
    let (proxy, _) = EpochRecordingProxy::new(vec![("small.zip", zip_bytes.clone())]);
    let proxy: Arc<dyn HostCapProxy> = Arc::new(proxy);
    let tool = ReadArchiveTool::new();
    let mut narrow_inv = make_invocation(serde_json::json!({ "path": "small.zip" }));
    narrow_inv.granted_capabilities = vec![CapabilitySpec::FsRead {
        root_handle: ResourceHandleId::new("workspace").unwrap(),
        subpath: None,
        constraints: FsConstraints {
            max_read_bytes: Some(1_048_576),
            allow_list_dir: false,
            allow_subdirectories: true,
            allowed_extensions: Vec::new(),
        },
    }];
    let ok = tool
        .execute(narrow_inv, make_ctx(Arc::clone(&proxy)))
        .await
        .unwrap();
    assert_eq!(ok.details_json["total_entries"], 1);

    // 2. Grant smaller than actual file size must fail closed with CapabilityDenied.
    let mut tiny_grant_inv = make_invocation(serde_json::json!({ "path": "small.zip" }));
    tiny_grant_inv.granted_capabilities = vec![CapabilitySpec::FsRead {
        root_handle: ResourceHandleId::new("workspace").unwrap(),
        subpath: None,
        constraints: FsConstraints {
            max_read_bytes: Some(32),
            allow_list_dir: false,
            allow_subdirectories: true,
            allowed_extensions: Vec::new(),
        },
    }];
    let tiny_err = tool
        .execute(tiny_grant_inv, make_ctx(proxy))
        .await
        .unwrap_err();
    assert!(matches!(tiny_err, SdkError::CapabilityDenied(_)));

    // 3. Broker returning `eof = false` with `total_size == 0` or stale smaller `total_size`
    // must still detect truncation and fail closed when `reject_if_larger` is active.
    for reported_total in [0_u64, 32_u64] {
        let streaming_proxy: Arc<dyn HostCapProxy> = Arc::new(UnknownTotalSizeStreamingProxy {
            bytes: zip_bytes.clone(),
            reported_total_size: reported_total,
        });
        let tight_tool = ReadArchiveTool::with_config(ReadArchiveConfig {
            max_input_bytes: 64,
            ..ReadArchiveConfig::default()
        });
        let err = tight_tool
            .execute(
                make_invocation(serde_json::json!({ "path": "small.zip" })),
                make_ctx(streaming_proxy),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdkError::InvalidArgument(ref msg) if msg.contains("exceeds maximum allowed size")),
            "expected size limit error for reported_total={reported_total}, got {err}"
        );
    }

    // 4. Local `workspace_root` mode must reject unbound `root_handle` and check `ctx.cancel`.
    let workspace = TempDir::new().unwrap();
    std::fs::write(workspace.path().join("local.zip"), &zip_bytes).unwrap();
    let local_tool = ReadArchiveTool::new().with_workspace_root(workspace.path());
    let deny_proxy: Arc<dyn HostCapProxy> = Arc::new(oms_sdk::DenyAllHostCapProxy::new("local"));

    let unbound_err = local_tool
        .execute(
            make_invocation(serde_json::json!({
                "root_handle": "secrets",
                "path": "local.zip"
            })),
            make_ctx(Arc::clone(&deny_proxy)),
        )
        .await
        .unwrap_err();
    assert!(matches!(unbound_err, SdkError::CapabilityDenied(_)));

    let (cancel_tx, cancel_sig) = CancelSignal::channel();
    cancel_tx.send(true).unwrap();
    let cancel_ctx = ToolExecutionContext {
        host_caps: deny_proxy,
        progress: ProgressReporter::noop(LogicalCallId::initial()),
        cancel: cancel_sig,
        earlier_settled: EarlierSettled::default(),
    };
    let cancel_err = local_tool
        .execute(
            make_invocation(serde_json::json!({ "path": "local.zip" })),
            cancel_ctx,
        )
        .await
        .unwrap_err();
    assert!(matches!(cancel_err, SdkError::Cancelled(_)));

    workspace.close().unwrap();
}
