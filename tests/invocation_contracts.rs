//! Behavior-named integration tests verifying `Tool::invocation_capabilities`,
//! `Tool::invocation_footprint`, workspace handle consistency, narrow subpath grants,
//! read-after-write conflict serialization, root-path rejection, and fail-closed
//! empty-capability-envelope denial across all 5 tools.

use std::{
    collections::BTreeMap,
    fs,
    io::{Cursor, Write as _},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use async_trait::async_trait;
use oms_contracts::{
    BranchId, CapabilitySpec, ConflictFootprint, FsConstraints, LogicalCallId,
    RelativeResourcePath, ResourceHandleId, SessionId, ToolInvocation, TurnId,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, EarlierSettled, HostCapProxy, HostFsListRequest,
    HostFsListResponse, HostFsReadRequest, HostFsReadResponse, ProgressReporter, SdkError, Tool,
    ToolExecutionContext, fs_grant::authorize_fs_read,
};
use oms_tool_docs::{
    DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_MEDIA_READ_BYTES, DEFAULT_ROOT_HANDLE,
    HARD_MAX_MEDIA_READ_BYTES, IMPLICIT_WORKSPACE_ROOT_HANDLE, ReadArchiveTool, ReadDocumentTool,
    ReadJsonTool, ReadMediaMetaTool, ReadSqliteTool,
};
use rusqlite::Connection;
use serde_json::json;
use tempfile::TempDir;
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

struct RootAwareMemoryProxy {
    files: BTreeMap<(String, String), Vec<u8>>,
}

impl RootAwareMemoryProxy {
    fn from_entries(entries: Vec<(&str, &str, Vec<u8>)>) -> Self {
        let mut files = BTreeMap::new();
        for (root, path, bytes) in entries {
            files.insert((root.to_owned(), path.to_owned()), bytes);
        }
        Self { files }
    }
}

#[async_trait]
impl HostCapProxy for RootAwareMemoryProxy {
    async fn fs_read(&self, req: HostFsReadRequest) -> Result<HostFsReadResponse, SdkError> {
        let key = (
            req.root_handle.as_str().to_owned(),
            req.relative_path.as_str().to_owned(),
        );
        let Some(bytes) = self.files.get(&key) else {
            return Err(SdkError::NotFound(format!("{}:{}", key.0, key.1)));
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

struct TempDirHostCapProxy {
    root: PathBuf,
    fs_read_calls: AtomicUsize,
}

impl TempDirHostCapProxy {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
            fs_read_calls: AtomicUsize::new(0),
        }
    }

    fn fs_read_calls(&self) -> usize {
        self.fs_read_calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl HostCapProxy for TempDirHostCapProxy {
    async fn fs_read(&self, req: HostFsReadRequest) -> Result<HostFsReadResponse, SdkError> {
        self.fs_read_calls.fetch_add(1, Ordering::SeqCst);
        let mut full_path = self.root.clone();
        for segment in req.relative_path.as_str().split('/') {
            full_path.push(segment);
        }
        let bytes = fs::read(&full_path).map_err(|err| {
            SdkError::NotFound(format!(
                "{}:{}: {err}",
                req.root_handle.as_str(),
                req.relative_path.as_str()
            ))
        })?;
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

fn make_invocation(
    tool_id: &str,
    args: serde_json::Value,
    granted_capabilities: Vec<CapabilitySpec>,
) -> ToolInvocation {
    ToolInvocation {
        logical_call_id: LogicalCallId::initial(),
        tool_id: tool_id.to_owned(),
        arguments_json: args,
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities,
    }
}

fn footprints_conflict(left: &ConflictFootprint, right: &ConflictFootprint) -> bool {
    let writes_what_other_uses = |writer: &ConflictFootprint, other: &ConflictFootprint| {
        writer
            .write_resources
            .iter()
            .any(|res| other.read_resources.contains(res) || other.write_resources.contains(res))
    };
    writes_what_other_uses(left, right)
        || writes_what_other_uses(right, left)
        || left
            .exclusive_lock_keys
            .iter()
            .any(|key| right.exclusive_lock_keys.contains(key))
}

fn build_minimal_zip() -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        writer.start_file("hello.txt", opts).unwrap();
        writer.write_all(b"archive content").unwrap();
        writer.finish().unwrap();
    }
    cursor.into_inner()
}

fn build_minimal_sqlite() -> Vec<u8> {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("sample.sqlite");
    let conn = Connection::open(&db_path).unwrap();
    conn.execute_batch("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);")
        .unwrap();
    drop(conn);
    let bytes = fs::read(&db_path).unwrap();
    dir.close().unwrap();
    bytes
}

fn build_minimal_png() -> Vec<u8> {
    let mut png = Vec::new();
    png.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);
    png.extend_from_slice(&13_u32.to_be_bytes());
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&16_u32.to_be_bytes());
    png.extend_from_slice(&16_u32.to_be_bytes());
    png.push(8);
    png.push(2);
    png.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0]);
    png
}

#[test]
fn all_tools_derive_scoped_invocation_capabilities_and_footprints_for_default_and_custom_roots() {
    assert_eq!(DEFAULT_ROOT_HANDLE, "workspace");
    assert_eq!(IMPLICIT_WORKSPACE_ROOT_HANDLE, "workspace");

    let workspace_handle = ResourceHandleId::new("workspace").unwrap();
    let custom_handle = ResourceHandleId::new("docs-root").unwrap();
    let workspace_writer_footprint = ConflictFootprint {
        write_resources: vec![workspace_handle.clone()],
        ..ConflictFootprint::default()
    };
    let custom_writer_footprint = ConflictFootprint {
        write_resources: vec![custom_handle.clone()],
        ..ConflictFootprint::default()
    };

    let cases: Vec<(Box<dyn Tool>, &str, u64)> = vec![
        (
            Box::new(ReadDocumentTool::new()),
            "docs/spec.html",
            u64::try_from(DEFAULT_MAX_INPUT_BYTES).unwrap(),
        ),
        (
            Box::new(ReadArchiveTool::new()),
            "docs/bundle.zip",
            u64::try_from(DEFAULT_MAX_INPUT_BYTES).unwrap(),
        ),
        (
            Box::new(ReadSqliteTool::new()),
            "docs/data.sqlite",
            u64::try_from(DEFAULT_MAX_INPUT_BYTES).unwrap(),
        ),
        (
            Box::new(ReadJsonTool::new()),
            "docs/config.json",
            u64::try_from(DEFAULT_MAX_INPUT_BYTES).unwrap(),
        ),
        (
            Box::new(ReadMediaMetaTool::new()),
            "docs/image.png",
            u64::try_from(DEFAULT_MAX_MEDIA_READ_BYTES).unwrap(),
        ),
    ];

    for (tool, sample_path, expected_max_bytes) in cases {
        let desc = tool.descriptor();
        assert_eq!(desc.required_capabilities.len(), 1);
        assert!(matches!(
            &desc.required_capabilities[0],
            CapabilitySpec::FsRead { root_handle, subpath: None, .. }
                if root_handle == &workspace_handle
        ));
        let static_fp = desc.conflict_footprint.expect("static conflict footprint");
        assert_eq!(static_fp.read_resources, vec![workspace_handle.clone()]);
        assert!(footprints_conflict(&static_fp, &workspace_writer_footprint));

        // Omitted `root_handle` resolves to `"workspace"` with exact target `subpath`.
        let default_args = json!({ "path": sample_path });
        let default_caps = tool.invocation_capabilities(&default_args).unwrap();
        assert_eq!(
            default_caps,
            vec![CapabilitySpec::FsRead {
                root_handle: workspace_handle.clone(),
                subpath: Some(RelativeResourcePath::parse(sample_path).unwrap()),
                constraints: FsConstraints {
                    max_read_bytes: Some(expected_max_bytes),
                    allow_list_dir: false,
                    allow_subdirectories: false,
                    allowed_extensions: Vec::new(),
                },
            }]
        );
        let default_fp = tool
            .invocation_footprint(&default_args)
            .expect("default invocation footprint");
        assert_eq!(default_fp.read_resources, vec![workspace_handle.clone()]);
        assert!(footprints_conflict(
            &default_fp,
            &workspace_writer_footprint
        ));
        assert!(!footprints_conflict(&default_fp, &custom_writer_footprint));

        // Explicit custom `root_handle` is reflected in both capabilities and footprint.
        let custom_args = json!({ "root_handle": "docs-root", "path": sample_path });
        let custom_caps = tool.invocation_capabilities(&custom_args).unwrap();
        assert_eq!(
            custom_caps,
            vec![CapabilitySpec::FsRead {
                root_handle: custom_handle.clone(),
                subpath: Some(RelativeResourcePath::parse(sample_path).unwrap()),
                constraints: FsConstraints {
                    max_read_bytes: Some(expected_max_bytes),
                    allow_list_dir: false,
                    allow_subdirectories: false,
                    allowed_extensions: Vec::new(),
                },
            }]
        );
        let custom_fp = tool
            .invocation_footprint(&custom_args)
            .expect("custom invocation footprint");
        assert_eq!(custom_fp.read_resources, vec![custom_handle.clone()]);
        assert!(footprints_conflict(&custom_fp, &custom_writer_footprint));
        assert!(!footprints_conflict(
            &custom_fp,
            &workspace_writer_footprint
        ));

        // Malformed or empty `root_handle` fails closed in both capabilities and footprint.
        assert!(
            tool.invocation_capabilities(&json!({ "root_handle": "", "path": sample_path }))
                .is_err()
        );
        assert!(
            tool.invocation_footprint(&json!({ "root_handle": "", "path": sample_path }))
                .is_none()
        );
        assert!(
            tool.invocation_footprint(&json!({ "root_handle": 42, "path": sample_path }))
                .is_none()
        );
    }

    // `ReadMediaMetaTool` honors per-invocation `max_read_bytes` clamped to hard ceiling.
    let media_tool = ReadMediaMetaTool::new();
    let media_caps = media_tool
        .invocation_capabilities(&json!({
            "path": "clips/demo.png",
            "max_read_bytes": HARD_MAX_MEDIA_READ_BYTES * 4
        }))
        .unwrap();
    assert!(matches!(
        &media_caps[0],
        CapabilitySpec::FsRead { constraints, .. }
            if constraints.max_read_bytes == Some(u64::try_from(HARD_MAX_MEDIA_READ_BYTES).unwrap())
    ));

    // Bound `workspace_root` tools reject unbound custom `root_handle` in `invocation_capabilities`.
    let temp = TempDir::new().unwrap();
    let bound_tools: Vec<Box<dyn Tool>> = vec![
        Box::new(ReadDocumentTool::new().with_workspace_root(temp.path())),
        Box::new(ReadArchiveTool::new().with_workspace_root(temp.path())),
        Box::new(ReadSqliteTool::new().with_workspace_root(temp.path())),
        Box::new(ReadJsonTool::new().with_workspace_root(temp.path())),
        Box::new(ReadMediaMetaTool::new().with_workspace_root(temp.path())),
    ];
    for tool in bound_tools {
        let err = tool
            .invocation_capabilities(&json!({ "root_handle": "unbound-root", "path": "a.txt" }))
            .unwrap_err();
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "expected CapabilityDenied for unbound workspace_root handle, got {err}"
        );
    }
    temp.close().unwrap();
}

#[tokio::test]
async fn all_tools_execute_with_exact_invocation_capabilities_as_granted_capabilities() {
    let html_bytes = b"<html><body><h1>Hello</h1></body></html>".to_vec();
    let zip_bytes = build_minimal_zip();
    let sqlite_bytes = build_minimal_sqlite();
    let json_bytes = br#"{"status":"ok"}"#.to_vec();
    let png_bytes = build_minimal_png();

    let proxy: Arc<dyn HostCapProxy> = Arc::new(RootAwareMemoryProxy::from_entries(vec![
        ("workspace", "docs/page.html", html_bytes.clone()),
        ("workspace", "docs/pack.zip", zip_bytes.clone()),
        ("workspace", "docs/store.sqlite", sqlite_bytes.clone()),
        ("workspace", "docs/state.json", json_bytes.clone()),
        ("workspace", "docs/icon.png", png_bytes.clone()),
        ("archive-root", "docs/page.html", html_bytes),
        ("archive-root", "docs/pack.zip", zip_bytes),
        ("archive-root", "docs/store.sqlite", sqlite_bytes),
        ("archive-root", "docs/state.json", json_bytes),
        ("archive-root", "docs/icon.png", png_bytes),
    ]));

    let tools: Vec<(Box<dyn Tool>, &str, &str)> = vec![
        (
            Box::new(ReadDocumentTool::new()),
            "read_document",
            "docs/page.html",
        ),
        (
            Box::new(ReadArchiveTool::new()),
            "read_archive",
            "docs/pack.zip",
        ),
        (
            Box::new(ReadSqliteTool::new()),
            "read_sqlite",
            "docs/store.sqlite",
        ),
        (
            Box::new(ReadJsonTool::new()),
            "read_json",
            "docs/state.json",
        ),
        (
            Box::new(ReadMediaMetaTool::new()),
            "read_media_meta",
            "docs/icon.png",
        ),
    ];

    for (tool, tool_id, path) in tools {
        // 1. Omitted `root_handle` granted the exact `invocation_capabilities` output.
        let default_args = json!({ "path": path });
        let default_caps = tool.invocation_capabilities(&default_args).unwrap();
        assert!(authorize_fs_read(
            &default_caps,
            &ResourceHandleId::new("workspace").unwrap(),
            &RelativeResourcePath::parse(path).unwrap(),
            1,
        ));
        assert!(!authorize_fs_read(
            &default_caps,
            &ResourceHandleId::new("workspace").unwrap(),
            &RelativeResourcePath::parse("docs/other.txt").unwrap(),
            1,
        ));
        let default_out = tool
            .execute(
                make_invocation(tool_id, default_args, default_caps),
                make_ctx(Arc::clone(&proxy)),
            )
            .await
            .unwrap();
        assert!(!default_out.is_error);

        // 2. Explicit custom `root_handle` granted the exact `invocation_capabilities` output.
        let custom_args = json!({ "root_handle": "archive-root", "path": path });
        let custom_caps = tool.invocation_capabilities(&custom_args).unwrap();
        let custom_out = tool
            .execute(
                make_invocation(tool_id, custom_args, custom_caps),
                make_ctx(Arc::clone(&proxy)),
            )
            .await
            .unwrap();
        assert!(!custom_out.is_error);

        // 3. Narrow directory subpath grant (`allow_subdirectories: false`) covers direct child.
        let narrow_grant = vec![CapabilitySpec::FsRead {
            root_handle: ResourceHandleId::new("workspace").unwrap(),
            subpath: Some(RelativeResourcePath::parse("docs").unwrap()),
            constraints: FsConstraints {
                max_read_bytes: Some(1_048_576),
                allow_list_dir: false,
                allow_subdirectories: false,
                allowed_extensions: Vec::new(),
            },
        }];
        let narrow_out = tool
            .execute(
                make_invocation(tool_id, json!({ "path": path }), narrow_grant),
                make_ctx(Arc::clone(&proxy)),
            )
            .await
            .unwrap();
        assert!(!narrow_out.is_error);
    }
}

#[tokio::test]
async fn all_tools_reject_root_empty_paths_in_capabilities_and_execution() {
    let deny_proxy: Arc<dyn HostCapProxy> =
        Arc::new(DenyAllHostCapProxy::new("must reject root path before I/O"));

    let tools: Vec<(Box<dyn Tool>, &str)> = vec![
        (Box::new(ReadDocumentTool::new()), "read_document"),
        (Box::new(ReadArchiveTool::new()), "read_archive"),
        (Box::new(ReadSqliteTool::new()), "read_sqlite"),
        (Box::new(ReadJsonTool::new()), "read_json"),
        (Box::new(ReadMediaMetaTool::new()), "read_media_meta"),
    ];

    for (tool, tool_id) in tools {
        for bad_path in ["", ".", "./"] {
            let args = json!({ "path": bad_path });
            let cap_err = tool.invocation_capabilities(&args).unwrap_err();
            assert!(
                matches!(
                    cap_err,
                    SdkError::InvalidArgument(_) | SdkError::Contract(_)
                ),
                "{tool_id} invocation_capabilities must reject `{bad_path}`, got {cap_err}"
            );
            let exec_err = tool
                .execute(
                    make_invocation(tool_id, args, Vec::new()),
                    make_ctx(Arc::clone(&deny_proxy)),
                )
                .await
                .unwrap_err();
            assert!(
                matches!(
                    exec_err,
                    SdkError::InvalidArgument(_) | SdkError::Contract(_)
                ),
                "{tool_id} execute must reject `{bad_path}` upfront, got {exec_err}"
            );
        }
    }
}

#[tokio::test]
async fn all_tools_deny_empty_capability_envelope_in_brokered_and_confined_modes() {
    let workspace = TempDir::new().unwrap();
    let docs_dir = workspace.path().join("docs");
    fs::create_dir_all(&docs_dir).unwrap();
    fs::write(
        docs_dir.join("page.html"),
        b"<html><body><h1>Hello</h1></body></html>",
    )
    .unwrap();
    fs::write(docs_dir.join("pack.zip"), build_minimal_zip()).unwrap();
    fs::write(docs_dir.join("store.sqlite"), build_minimal_sqlite()).unwrap();
    fs::write(docs_dir.join("state.json"), br#"{"status":"ok"}"#).unwrap();
    fs::write(docs_dir.join("icon.png"), build_minimal_png()).unwrap();

    let permitting_proxy = Arc::new(TempDirHostCapProxy::new(workspace.path().to_path_buf()));
    let proxy: Arc<dyn HostCapProxy> = permitting_proxy.clone();

    let brokered_tools: Vec<(Box<dyn Tool>, &str, &str)> = vec![
        (
            Box::new(ReadDocumentTool::new()),
            "read_document",
            "docs/page.html",
        ),
        (
            Box::new(ReadArchiveTool::new()),
            "read_archive",
            "docs/pack.zip",
        ),
        (
            Box::new(ReadSqliteTool::new()),
            "read_sqlite",
            "docs/store.sqlite",
        ),
        (
            Box::new(ReadJsonTool::new()),
            "read_json",
            "docs/state.json",
        ),
        (
            Box::new(ReadMediaMetaTool::new()),
            "read_media_meta",
            "docs/icon.png",
        ),
    ];

    for (tool, tool_id, path) in brokered_tools {
        let args = json!({ "path": path });
        let explicit_caps = tool.invocation_capabilities(&args).unwrap();

        // Positive control: the exact same tool and file succeed against the permitting proxy
        // when explicit capabilities are granted.
        let calls_before_granted = permitting_proxy.fs_read_calls();
        let granted_out = tool
            .execute(
                make_invocation(tool_id, args.clone(), explicit_caps),
                make_ctx(Arc::clone(&proxy)),
            )
            .await
            .unwrap();
        assert!(!granted_out.is_error);
        assert!(
            permitting_proxy.fs_read_calls() > calls_before_granted,
            "{tool_id} positive control must read through the permitting proxy"
        );

        // Regression check: an empty capability envelope must fail closed before any broker I/O.
        let calls_before_denied = permitting_proxy.fs_read_calls();
        let denied_err = tool
            .execute(
                make_invocation(tool_id, args, Vec::new()),
                make_ctx(Arc::clone(&proxy)),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(
                &denied_err,
                SdkError::CapabilityDenied(msg) if msg.contains("no capabilities were granted")
            ),
            "{tool_id} brokered mode must deny empty capability envelope with explicit reason, got {denied_err}"
        );
        assert_eq!(
            permitting_proxy.fs_read_calls(),
            calls_before_denied,
            "{tool_id} must not issue fs_read calls when granted_capabilities is empty"
        );
    }

    let confined_tools: Vec<(Box<dyn Tool>, &str, &str)> = vec![
        (
            Box::new(ReadDocumentTool::new().with_workspace_root(workspace.path())),
            "read_document",
            "docs/page.html",
        ),
        (
            Box::new(ReadArchiveTool::new().with_workspace_root(workspace.path())),
            "read_archive",
            "docs/pack.zip",
        ),
        (
            Box::new(ReadSqliteTool::new().with_workspace_root(workspace.path())),
            "read_sqlite",
            "docs/store.sqlite",
        ),
        (
            Box::new(ReadJsonTool::new().with_workspace_root(workspace.path())),
            "read_json",
            "docs/state.json",
        ),
        (
            Box::new(ReadMediaMetaTool::new().with_workspace_root(workspace.path())),
            "read_media_meta",
            "docs/icon.png",
        ),
    ];

    let calls_before_confined = permitting_proxy.fs_read_calls();
    for (tool, tool_id, path) in confined_tools {
        let args = json!({ "path": path });
        let explicit_caps = tool.invocation_capabilities(&args).unwrap();

        // Positive control in confined workspace_root mode.
        let granted_out = tool
            .execute(
                make_invocation(tool_id, args.clone(), explicit_caps),
                make_ctx(Arc::clone(&proxy)),
            )
            .await
            .unwrap();
        assert!(!granted_out.is_error);

        // Regression check: confined workspace_root mode must also fail closed on empty grants.
        let denied_err = tool
            .execute(
                make_invocation(tool_id, args, Vec::new()),
                make_ctx(Arc::clone(&proxy)),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(
                &denied_err,
                SdkError::CapabilityDenied(msg) if msg.contains("no capabilities were granted")
            ),
            "{tool_id} confined mode must deny empty capability envelope with explicit reason, got {denied_err}"
        );
    }
    assert_eq!(
        permitting_proxy.fs_read_calls(),
        calls_before_confined,
        "confined workspace_root mode must read locally rather than via broker"
    );

    workspace.close().unwrap();
}
