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
    ArchiveFormat, ArchiveInspector, DecompressionPolicy, DocsError, ReadArchiveTool,
    validate_archive_entry_path,
};
use tar::{Builder, EntryType, Header};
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
    ToolInvocation {
        logical_call_id: LogicalCallId::initial(),
        tool_id: "read_archive".to_owned(),
        arguments_json: args,
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities: Vec::new(),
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
    let symlink_zip = symlink_cursor.into_inner();
    let err = ArchiveInspector::new()
        .list_entries("symlink.zip", &symlink_zip, None, 0, 10)
        .unwrap_err();
    assert!(
        matches!(err, DocsError::ZipSlip(_)),
        "expected ZipSlip for symlink, got {err}"
    );
}

#[test]
fn tar_gz_archive_rejects_parent_traversal_and_symlink_entries() {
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

    let sym_err = ArchiveInspector::new()
        .list_entries("symlink.tar.gz", &symlink_gz, None, 0, 10)
        .unwrap_err();
    assert!(
        matches!(sym_err, DocsError::ZipSlip(_)),
        "expected ZipSlip for tar symlink, got {sym_err}"
    );
}

#[test]
fn zip_bomb_exceeding_decompression_ratio_is_rejected() {
    let zeroes = vec![0_u8; 256 * 1024];
    let bomb_zip = build_zip(&[("zeros.txt", &zeroes, None)]);

    let list_err = ArchiveInspector::new()
        .list_entries("bomb.zip", &bomb_zip, None, 0, 10)
        .unwrap_err();
    assert!(
        matches!(list_err, DocsError::ArchiveBomb(_)),
        "expected ArchiveBomb on list, got {list_err}"
    );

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
fn archive_exceeding_total_uncompressed_limit_is_rejected() {
    let zip_bytes = build_zip(&[
        ("a.txt", b"aaaaaaaaaa", None),
        ("b.txt", b"bbbbbbbbbb", None),
    ]);
    let tiny_policy = DecompressionPolicy {
        max_entry_bytes: 16,
        max_total_bytes: 15,
        max_entries: 10,
        max_compression_ratio: 100,
        ratio_check_min_bytes: 64 * 1024,
    };
    let err = ArchiveInspector::with_policy(tiny_policy)
        .list_entries("tight.zip", &zip_bytes, None, 0, 10)
        .unwrap_err();
    assert!(matches!(err, DocsError::ArchiveBomb(_)));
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
