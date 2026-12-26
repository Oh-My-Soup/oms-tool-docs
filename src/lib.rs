//! `oms-tool-docs` — Confined, bounded pure-Rust document (`markit`), archive, read-only SQLite,
//! JSON/YAML/TOML structural query, and media container metadata reader tools for OMS v2
//! (RFC-0001 §4.3, §4.4 Slot 3).
//!
//! # Security Guarantees
//! - `#![forbid(unsafe_code)]` across the entire crate (`CS-15`, `CS-64`).
//! - **Zero External Subprocesses**: OOXML (`.docx`/`.xlsx`/`.pptx`), HTML/CSV/TSV,
//!   `.zip`/`.tar`/`.tar.gz`, JSON/JSONL/YAML/TOML (`jq`-style queries), and MP4/WebM/PNG/JPEG/
//!   WebP/GIF/WAV/MP3/FLAC headers are all parsed in pure Rust.
//! - **Strict Confinement**: File reads route exclusively through [`oms_sdk::HostCapProxy`]
//!   with lexically validated [`oms_contracts::RelativeResourcePath`] and live fencing epochs,
//!   or beneath an explicitly registered [`oms_platform_fs_safe::ConfinedRoot`] /
//!   [`oms_platform_fs_safe::WorkspaceBoundary`].
//! - **Zip-Slip & Decompression-Bomb Protection (`CS-37`)**: Archive and OOXML readers reject
//!   `..` traversal, absolute paths, drive prefixes, backslashes, devices, excessive uncompressed
//!   sizes, entry counts, and excessive compression ratios. Links are listed, but never followed.
//! - **Multi-Layered Read-Only SQLite (`CS-34`)**: `ConfinedRoot` bounded reads into read-only
//!   `deserialize_read_exact` (or `SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_NOFOLLOW` with WAL/sidecar
//!   rejection for direct file opens), `PRAGMA query_only = ON`, `PRAGMA trusted_schema = OFF`,
//!   `SQLITE_LIMIT_ATTACHED = 0`, fail-closed SQLite authorizer callback, pre-execution SQL
//!   tokenizer, `Statement::readonly()`, and `progress_handler` timeout/cancellation guards.

#![forbid(unsafe_code)]

pub mod archive;
pub mod bounds;
pub mod error;
mod io_bridge;
pub mod markit;
pub mod media;
pub mod sqlite;
pub mod structured;

use std::{path::PathBuf, sync::Arc};

pub use archive::{
    ArchiveEntryInfo, ArchiveEntryKind, ArchiveExtractedEntry, ArchiveInspector, ArchiveListing,
    DEFAULT_ARCHIVE_LIST_LIMIT, DecompressionBudget, HARD_ARCHIVE_LIST_LIMIT,
    MAX_ARCHIVE_PATH_BYTES, MAX_ARCHIVE_PATH_DEPTH, READ_ARCHIVE_TOOL_ID, ReadArchiveConfig,
    ReadArchiveTool, validate_archive_entry_path,
};
pub use bounds::{
    ArchiveFormat, BROKER_READ_CHUNK_BYTES, DEFAULT_MAX_ARCHIVE_ENTRIES,
    DEFAULT_MAX_COMPRESSION_RATIO, DEFAULT_MAX_ENTRY_UNCOMPRESSED_BYTES, DEFAULT_MAX_INPUT_BYTES,
    DEFAULT_MAX_MEDIA_READ_BYTES, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_MAX_SQLITE_ROWS,
    DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES, DEFAULT_RATIO_CHECK_MIN_BYTES, DEFAULT_SQLITE_TIMEOUT,
    DecompressionPolicy, DocumentFormat, HARD_MAX_INPUT_BYTES, HARD_MAX_OUTPUT_BYTES,
    HARD_MAX_SQLITE_ROWS, MediaContainerKind, StructuredFormat, clamp_byte_limit,
    truncate_utf8_bounded,
};
pub use error::DocsError;
pub use io_bridge::BoundedFileBytes;
pub use markit::{
    DocumentMetadata, MAX_PDF_PAGES_PER_READ, MarkitDocument, MarkitOptions, MarkitReader,
    READ_DOCUMENT_TOOL_ID, ReadDocumentConfig, ReadDocumentTool, decode_html_entities,
};
pub use media::{
    AudioStreamInfo, HARD_MAX_MEDIA_READ_BYTES, ImageStreamInfo, MediaMetaInspector, MediaMetadata,
    READ_MEDIA_META_TOOL_ID, ReadMediaMetaConfig, ReadMediaMetaTool, VIDEO_READ_TOOL_ALIAS,
    VideoStreamInfo,
};
use oms_contracts::{ConnectionEpoch, ContractSlot, TrustClass};
use oms_sdk::{RpcToolServer, SdkError, default_handshake_info};
use oms_wire::{WireLimits, proto::HandshakeInfo};
pub use sqlite::{
    READ_SQLITE_TOOL_ID, ReadSqliteConfig, ReadSqliteTool, SQLITE_HEADER_MAGIC, SQLITE_MAX_COLUMNS,
    SQLITE_MAX_COMPOUND_SELECT, SQLITE_MAX_EXPR_DEPTH, SQLITE_MAX_LENGTH_BYTES,
    SQLITE_MAX_SQL_LENGTH_BYTES, SqliteInspector, SqliteLimits, SqliteOutputFormat,
    SqliteQueryResult, SqliteTableSchema, SqliteTableSummary, looks_like_sqlite_header,
    validate_readonly_sql,
};
pub use structured::{
    DEFAULT_JSON_PAGE_LIMIT, HARD_JSON_PAGE_LIMIT, MAX_EMITTED_VALUES, MAX_QUERY_BYTES, QueryExpr,
    READ_JSON_TOOL_ID, ReadJsonConfig, ReadJsonTool, StructuredQueryEngine, StructuredQueryResult,
};

/// Canonical OMS module identifier advertised in `oms-module.toml` and RPC `Hello`.
pub const MODULE_ID: &str = "oms/tool-docs";

/// Canonical OMS publisher identifier advertised in `oms-module.toml`.
pub const PUBLISHER_ID: &str = "oms-dev";

/// Semantic package version of `oms-tool-docs`.
pub const MODULE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Default root handle advertised in static tool descriptors and manifest.
pub const DEFAULT_ROOT_HANDLE: &str = "workspace";

/// Default root handle applied when tool callers omit `root_handle` at invocation time.
pub const IMPLICIT_WORKSPACE_ROOT_HANDLE: &str = "workspace";

/// Embedded `oms-module.toml` manifest for this tool module.
pub fn module_manifest_toml() -> &'static str {
    include_str!("../oms-module.toml")
}

/// Build the RPC [`HandshakeInfo`] advertised by `oms-tool-docs`.
pub fn handshake_info(limits: &WireLimits) -> HandshakeInfo {
    default_handshake_info(
        MODULE_ID,
        MODULE_VERSION,
        TrustClass::ConfinedNative,
        &[ContractSlot::Tool],
        limits,
    )
}

/// Build a ready-to-serve brokered [`RpcToolServer`] hosting all 5 read-only document/media tools
/// (`read_document`, `read_archive`, `read_sqlite`, `read_json`, `read_media_meta`).
pub fn build_rpc_server() -> RpcToolServer {
    let limits = WireLimits::default();
    RpcToolServer::new(handshake_info(&limits))
        .with_limits(limits)
        .with_tool(Arc::new(ReadDocumentTool::new()))
        .with_tool(Arc::new(ReadArchiveTool::new()))
        .with_tool(Arc::new(ReadSqliteTool::new()))
        .with_tool(Arc::new(ReadJsonTool::new()))
        .with_tool(Arc::new(ReadMediaMetaTool::new()))
}

/// Build an [`RpcToolServer`] bound to an explicit handle-confined local `workspace_root`
/// directory (using handle-confined `ConfinedRoot` bounded reads and read-only SQLite snapshots).
pub fn build_rpc_server_with_workspace(workspace_root: impl Into<PathBuf>) -> RpcToolServer {
    let root = workspace_root.into();
    let limits = WireLimits::default();
    RpcToolServer::new(handshake_info(&limits))
        .with_limits(limits)
        .with_tool(Arc::new(
            ReadDocumentTool::new().with_workspace_root(root.clone()),
        ))
        .with_tool(Arc::new(
            ReadArchiveTool::new().with_workspace_root(root.clone()),
        ))
        .with_tool(Arc::new(
            ReadSqliteTool::new().with_workspace_root(root.clone()),
        ))
        .with_tool(Arc::new(
            ReadJsonTool::new().with_workspace_root(root.clone()),
        ))
        .with_tool(Arc::new(ReadMediaMetaTool::new().with_workspace_root(root)))
}

/// Serve all `oms-tool-docs` tools over confined Protobuf stdio RPC for `connection_epoch`.
pub async fn serve_tool_stdio(connection_epoch: ConnectionEpoch) -> Result<(), SdkError> {
    build_rpc_server().serve_stdio(connection_epoch).await
}
