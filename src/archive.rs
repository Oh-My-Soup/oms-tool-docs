//! Bounded, confined archive inspector (`ArchiveInspector`) and OMS Slot 3 tool (`ReadArchiveTool`).
//!
//! Supports `.zip`, `.tar`, and `.tar.gz`/`.tgz` archives with strict zip-slip path rejection
//! and zip-bomb / gzip-bomb decompression ratio and size enforcement (`CS-37`). The size limits
//! apply to the entry that is read. Listing keeps no contents, so larger
//! archives can be listed too.

pub(crate) mod safety;
pub(crate) mod tar_reader;
pub(crate) mod zip_reader;

use std::path::PathBuf;

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ConflictFootprint, ContentBlock, MountMode, SchedulingClass,
    SpeculationClass, ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use serde::{Deserialize, Serialize};

pub use self::safety::{
    DecompressionBudget, MAX_ARCHIVE_PATH_BYTES, MAX_ARCHIVE_PATH_DEPTH,
    validate_archive_entry_path,
};
use crate::{
    bounds::{
        ArchiveFormat, DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_OUTPUT_BYTES, DecompressionPolicy,
        HARD_MAX_INPUT_BYTES, HARD_MAX_OUTPUT_BYTES, clamp_byte_limit, truncate_utf8_bounded,
    },
    error::DocsError,
    io_bridge::{
        default_fs_read_capabilities, default_workspace_read_footprint, invocation_read_footprint,
        parse_non_root_relative_path, read_file_bounded, resolve_root_handle, run_blocking,
        single_file_fs_read_capabilities,
    },
};

/// Canonical OMS tool identifier for [`ReadArchiveTool`].
pub const READ_ARCHIVE_TOOL_ID: &str = "read_archive";

/// Default maximum listing entries shown in one page.
pub const DEFAULT_ARCHIVE_LIST_LIMIT: usize = 200;

/// Hard maximum listing entries returned per page.
pub const HARD_ARCHIVE_LIST_LIMIT: usize = 1_000;

/// Classification of a validated archive member.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveEntryKind {
    File,
    Directory,
    /// A symbolic or hard link. It is listed, but never followed.
    Link,
}

/// Metadata for a single validated entry inside an archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveEntryInfo {
    pub path: String,
    pub kind: ArchiveEntryKind,
    pub uncompressed_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compressed_size: Option<u64>,
}

/// Result of listing an archive's validated entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveListing {
    pub format: ArchiveFormat,
    pub total_entries: usize,
    pub offset: usize,
    pub entries: Vec<ArchiveEntryInfo>,
    pub truncated: bool,
}

/// Raw bytes extracted from a single validated archive file entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveExtractedEntry {
    pub path: String,
    pub size: u64,
    pub bytes: Vec<u8>,
}

/// Pure-Rust bounded archive inspector for `.zip`, `.tar`, and `.tar.gz` byte buffers.
#[derive(Debug, Clone, Copy, Default)]
pub struct ArchiveInspector {
    policy: DecompressionPolicy,
}

impl ArchiveInspector {
    /// Create an inspector using the default [`DecompressionPolicy`].
    pub const fn new() -> Self {
        Self {
            policy: DecompressionPolicy {
                max_entry_bytes: crate::bounds::DEFAULT_MAX_ENTRY_UNCOMPRESSED_BYTES,
                max_total_bytes: crate::bounds::DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES,
                max_entries: crate::bounds::DEFAULT_MAX_ARCHIVE_ENTRIES,
                max_compression_ratio: crate::bounds::DEFAULT_MAX_COMPRESSION_RATIO,
                ratio_check_min_bytes: crate::bounds::DEFAULT_RATIO_CHECK_MIN_BYTES,
            },
        }
    }

    /// Create an inspector with a custom [`DecompressionPolicy`].
    pub const fn with_policy(policy: DecompressionPolicy) -> Self {
        Self { policy }
    }

    /// List entries from `bytes` (auto-detecting format from `path_hint` or magic bytes) with
    /// optional path prefix filter and pagination.
    pub fn list_entries(
        &self,
        path_hint: &str,
        bytes: &[u8],
        prefix: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> Result<ArchiveListing, DocsError> {
        let format = ArchiveFormat::detect(path_hint, bytes).ok_or_else(|| {
            DocsError::UnsupportedFormat(format!(
                "unrecognized archive format for `{path_hint}` (expected .zip, .tar, or .tar.gz)"
            ))
        })?;
        self.list_entries_with_format(format, bytes, prefix, offset, limit)
    }

    /// List entries from `bytes` using an explicit [`ArchiveFormat`].
    pub fn list_entries_with_format(
        &self,
        format: ArchiveFormat,
        bytes: &[u8],
        prefix: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> Result<ArchiveListing, DocsError> {
        let mut all_entries = match format {
            ArchiveFormat::Zip => zip_reader::list_zip_entries(bytes, &self.policy)?,
            ArchiveFormat::Tar => tar_reader::list_tar_entries(bytes, false, &self.policy)?,
            ArchiveFormat::TarGz => tar_reader::list_tar_entries(bytes, true, &self.policy)?,
        };

        if let Some(raw_prefix) = prefix {
            if let Some(clean_prefix) = validate_archive_entry_path(raw_prefix)? {
                let slash_prefix = format!("{clean_prefix}/");
                all_entries.retain(|entry| {
                    entry.path == clean_prefix || entry.path.starts_with(&slash_prefix)
                });
            }
        }

        let total_entries = all_entries.len();
        let clamped_limit = limit.clamp(1, HARD_ARCHIVE_LIST_LIMIT);
        let page: Vec<ArchiveEntryInfo> = all_entries
            .into_iter()
            .skip(offset)
            .take(clamped_limit)
            .collect();
        let truncated = offset.saturating_add(page.len()) < total_entries;

        Ok(ArchiveListing {
            format,
            total_entries,
            offset,
            entries: page,
            truncated,
        })
    }

    /// Extract a single named file entry from `bytes` (auto-detecting archive format).
    pub fn extract_entry(
        &self,
        path_hint: &str,
        bytes: &[u8],
        entry_path: &str,
    ) -> Result<ArchiveExtractedEntry, DocsError> {
        let format = ArchiveFormat::detect(path_hint, bytes).ok_or_else(|| {
            DocsError::UnsupportedFormat(format!(
                "unrecognized archive format for `{path_hint}` (expected .zip, .tar, or .tar.gz)"
            ))
        })?;
        self.extract_entry_with_format(format, bytes, entry_path)
    }

    /// Extract a single named file entry from `bytes` using an explicit [`ArchiveFormat`].
    pub fn extract_entry_with_format(
        &self,
        format: ArchiveFormat,
        bytes: &[u8],
        entry_path: &str,
    ) -> Result<ArchiveExtractedEntry, DocsError> {
        match format {
            ArchiveFormat::Zip => zip_reader::extract_zip_entry(bytes, entry_path, &self.policy),
            ArchiveFormat::Tar => {
                tar_reader::extract_tar_entry(bytes, false, entry_path, &self.policy)
            }
            ArchiveFormat::TarGz => {
                tar_reader::extract_tar_entry(bytes, true, entry_path, &self.policy)
            }
        }
    }
}

/// Configuration for [`ReadArchiveTool`].
#[derive(Debug, Clone)]
pub struct ReadArchiveConfig {
    /// Optional confined workspace directory. When `None`, reads route via `HostCapProxy`.
    pub workspace_root: Option<PathBuf>,
    /// Maximum archive file bytes loaded from disk or broker.
    pub max_input_bytes: usize,
    /// Maximum text bytes returned in a tool response.
    pub max_output_bytes: usize,
    /// Zip-bomb / gzip-bomb decompression limits.
    pub decompression: DecompressionPolicy,
}

impl Default for ReadArchiveConfig {
    fn default() -> Self {
        Self {
            workspace_root: None,
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            decompression: DecompressionPolicy::default(),
        }
    }
}

/// Confined OMS Slot 3 tool (`read_archive`) for bounded inspection and text extraction from
/// `.zip`, `.tar`, and `.tar.gz`/`.tgz` archives.
#[derive(Debug, Clone, Default)]
pub struct ReadArchiveTool {
    config: ReadArchiveConfig,
}

impl ReadArchiveTool {
    /// Create a brokered [`ReadArchiveTool`] with default security bounds.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a [`ReadArchiveTool`] with custom configuration.
    pub const fn with_config(config: ReadArchiveConfig) -> Self {
        Self { config }
    }

    /// Bind this tool to a handle-confined local workspace root directory.
    pub fn with_workspace_root(mut self, workspace_root: impl Into<PathBuf>) -> Self {
        self.config.workspace_root = Some(workspace_root.into());
        self
    }

    /// Override the decompression safety policy.
    pub const fn with_decompression_policy(mut self, policy: DecompressionPolicy) -> Self {
        self.config.decompression = policy;
        self
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadArchiveInput {
    #[serde(default)]
    root_handle: Option<String>,
    path: String,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    entry: Option<String>,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default)]
    offset: Option<usize>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    max_output_bytes: Option<usize>,
}

fn format_listing_text(listing: &ArchiveListing) -> String {
    if listing.entries.is_empty() {
        return "(empty archive listing)".to_owned();
    }
    let mut lines = Vec::with_capacity(listing.entries.len().saturating_add(1));
    for entry in &listing.entries {
        match entry.kind {
            ArchiveEntryKind::Directory => lines.push(format!("{}/ (dir)", entry.path)),
            ArchiveEntryKind::Link => lines.push(format!("{} (link, not followed)", entry.path)),
            ArchiveEntryKind::File => {
                lines.push(format!(
                    "{} ({} bytes)",
                    entry.path, entry.uncompressed_size
                ));
            }
        }
    }
    if listing.truncated {
        let shown_end = listing.offset.saturating_add(listing.entries.len());
        let remaining = listing.total_entries.saturating_sub(shown_end);
        lines.push(format!(
            "[{remaining} more entries; pass offset={shown_end} to continue]"
        ));
    }
    lines.join("\n")
}

#[async_trait]
impl Tool for ReadArchiveTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: READ_ARCHIVE_TOOL_ID.to_owned(),
            description: "Inspect, list, or extract a bounded UTF-8 text entry from a `.zip`, `.tar`, or `.tar.gz`/`.tgz` archive with strict zip-slip and zip-bomb protection.".to_owned(),
            input_schema_json: serde_json::json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["path"],
                "properties": {
                    "root_handle": { "type": "string", "minLength": 1, "description": "Optional workspace root handle (defaults to \"workspace\")." },
                    "path": { "type": "string", "minLength": 1, "description": "Workspace-relative path to the archive file." },
                    "action": { "type": "string", "enum": ["list", "read"], "description": "Action to perform (defaults to \"read\" when `entry` is set, else \"list\")." },
                    "entry": { "type": "string", "description": "Relative member path inside the archive to extract (for action=\"read\")." },
                    "prefix": { "type": "string", "description": "Optional relative directory prefix filter when listing entries." },
                    "offset": { "type": "integer", "minimum": 0, "description": "Zero-based pagination offset for directory listings." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": HARD_ARCHIVE_LIST_LIMIT, "description": "Maximum entries returned per listing page." },
                    "max_output_bytes": { "type": "integer", "minimum": 1, "maximum": HARD_MAX_OUTPUT_BYTES, "description": "Maximum UTF-8 bytes returned in the response." }
                }
            }),
            scheduling_class: SchedulingClass::Read,
            conflict_footprint: default_workspace_read_footprint(),
            approval_severity: ApprovalSeverity::Low,
            speculation_class: SpeculationClass::SnapshotRead,
            mount_mode: MountMode::TopLevel,
            required_capabilities: default_fs_read_capabilities(self.config.max_input_bytes),
        }
    }

    fn invocation_capabilities(
        &self,
        arguments: &serde_json::Value,
    ) -> Result<Vec<CapabilitySpec>, SdkError> {
        let input: ReadArchiveInput = serde_json::from_value(arguments.clone()).map_err(|err| {
            SdkError::InvalidArgument(format!("invalid read_archive input: {err}"))
        })?;
        let root_handle = resolve_root_handle(input.root_handle)?;
        let relative_path = parse_non_root_relative_path(&input.path, READ_ARCHIVE_TOOL_ID)?;
        let max_input = self.config.max_input_bytes.clamp(1, HARD_MAX_INPUT_BYTES);
        Ok(single_file_fs_read_capabilities(
            self.config.workspace_root.as_deref(),
            root_handle,
            relative_path,
            max_input,
        )?)
    }

    fn invocation_footprint(&self, arguments: &serde_json::Value) -> Option<ConflictFootprint> {
        invocation_read_footprint(arguments)
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        let input: ReadArchiveInput = serde_json::from_value(invocation.arguments_json.clone())
            .map_err(|err| {
                SdkError::InvalidArgument(format!("invalid read_archive input: {err}"))
            })?;
        let root_handle = resolve_root_handle(input.root_handle)?;
        let relative_path = parse_non_root_relative_path(&input.path, READ_ARCHIVE_TOOL_ID)?;
        let max_input = self.config.max_input_bytes.clamp(1, HARD_MAX_INPUT_BYTES);
        let max_output = clamp_byte_limit(
            input.max_output_bytes,
            self.config.max_output_bytes,
            HARD_MAX_OUTPUT_BYTES,
        );

        let action = match input.action.as_deref() {
            Some("list") => "list",
            Some("read") => "read",
            Some(other) => {
                return Err(SdkError::InvalidArgument(format!(
                    "unsupported read_archive action `{other}` (expected \"list\" or \"read\")"
                )));
            }
            None => {
                if input.entry.is_some() {
                    "read"
                } else {
                    "list"
                }
            }
        };

        let file_bytes = read_file_bounded(
            self.config.workspace_root.as_deref(),
            &invocation,
            &ctx,
            &root_handle,
            &relative_path,
            max_input,
            true,
        )
        .await?;

        let inspector = ArchiveInspector::with_policy(self.config.decompression);

        if action == "list" {
            let offset = input.offset.unwrap_or(0);
            let limit = input.limit.unwrap_or(DEFAULT_ARCHIVE_LIST_LIMIT);
            let path_hint = relative_path.as_str().to_owned();
            let prefix = input.prefix;
            let raw_bytes = file_bytes.bytes;
            let listing = run_blocking(&ctx.cancel, move || {
                inspector.list_entries(&path_hint, &raw_bytes, prefix.as_deref(), offset, limit)
            })
            .await?;
            let raw_text = format_listing_text(&listing);
            let (text, text_truncated) = truncate_utf8_bounded(raw_text, max_output);
            let details_json = serde_json::json!({
                "path": relative_path.as_str(),
                "action": "list",
                "format": listing.format.as_str(),
                "total_entries": listing.total_entries,
                "returned_entries": listing.entries.len(),
                "offset": listing.offset,
                "truncated": listing.truncated || text_truncated,
                "entries": listing.entries,
            });
            return Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text { text }],
                details_json,
                is_error: false,
                artifacts: Vec::new(),
            });
        }

        let entry_name = input.entry.ok_or_else(|| {
            SdkError::InvalidArgument("read_archive action=\"read\" requires `entry`".to_owned())
        })?;
        let path_hint = relative_path.as_str().to_owned();
        let raw_bytes = file_bytes.bytes;
        let extracted = run_blocking(&ctx.cancel, move || {
            inspector.extract_entry(&path_hint, &raw_bytes, &entry_name)
        })
        .await?;

        let Ok(utf8_text) = String::from_utf8(extracted.bytes) else {
            let msg = format!(
                "[Cannot read binary archive entry `{}` ({} bytes)]",
                extracted.path, extracted.size
            );
            return Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text { text: msg }],
                details_json: serde_json::json!({
                    "path": relative_path.as_str(),
                    "action": "read",
                    "entry": extracted.path,
                    "size_bytes": extracted.size,
                    "binary": true,
                }),
                is_error: false,
                artifacts: Vec::new(),
            });
        };

        let (text, truncated) = truncate_utf8_bounded(utf8_text, max_output);
        let details_json = serde_json::json!({
            "path": relative_path.as_str(),
            "action": "read",
            "entry": extracted.path,
            "size_bytes": extracted.size,
            "binary": false,
            "truncated": truncated,
        });
        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text { text }],
            details_json,
            is_error: false,
            artifacts: Vec::new(),
        })
    }
}
