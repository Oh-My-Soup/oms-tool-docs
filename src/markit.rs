//! Pure-Rust bounded document reader (`MarkitReader`) and OMS Slot 3 tool (`ReadDocumentTool`).
//!
//! Converts PDF, Office OOXML (`.docx`, `.xlsx`, `.pptx`), HTML, CSV, and TSV files into
//! bounded Markdown plus structured metadata without spawning external binaries.
//!
//! [`ReadDocumentTool`] refuses PDF files. `lopdf` limits each stream, but neither the total nor the
//! number of parsed objects, so a small file can use all memory. Only call [`MarkitReader`] on a
//! PDF that you trust.

pub(crate) mod markup;
pub(crate) mod ooxml;
pub(crate) mod pdf;

use std::path::PathBuf;

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ConflictFootprint, ContentBlock, MountMode, SchedulingClass,
    SpeculationClass, ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use serde::{Deserialize, Serialize};

pub use self::{markup::decode_html_entities, pdf::MAX_PDF_PAGES_PER_READ};
use crate::{
    bounds::{
        DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_OUTPUT_BYTES, DecompressionPolicy, DocumentFormat,
        HARD_MAX_INPUT_BYTES, HARD_MAX_OUTPUT_BYTES, clamp_byte_limit,
    },
    error::DocsError,
    io_bridge::{
        default_fs_read_capabilities, default_workspace_read_footprint, invocation_read_footprint,
        parse_non_root_relative_path, read_file_bounded, resolve_root_handle, run_blocking,
        single_file_fs_read_capabilities,
    },
};

/// Why [`ReadDocumentTool`] returns no text for a PDF file.
const PDF_UNAVAILABLE: &str =
    "reading PDF files is not available: a small PDF can use all memory while it is parsed";

/// Canonical OMS tool identifier for [`ReadDocumentTool`].
pub const READ_DOCUMENT_TOOL_ID: &str = "read_document";

/// Extracted document metadata common across PDF, OOXML, and HTML sources.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub producer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pdf_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_count: Option<u32>,
}

/// Options governing a single [`MarkitReader`] conversion pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MarkitOptions {
    /// Maximum UTF-8 bytes returned in [`MarkitDocument::markdown`].
    pub max_output_bytes: usize,
    /// Optional 1-indexed start page (PDF only).
    pub start_page: Option<u32>,
    /// Optional 1-indexed inclusive end page (PDF only).
    pub end_page: Option<u32>,
    /// Decompression bomb limits applied to PDF streams and OOXML ZIP containers.
    pub decompression: DecompressionPolicy,
}

impl Default for MarkitOptions {
    fn default() -> Self {
        Self {
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            start_page: None,
            end_page: None,
            decompression: DecompressionPolicy::default(),
        }
    }
}

/// Structured output returned by [`MarkitReader`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkitDocument {
    pub format: DocumentFormat,
    pub markdown: String,
    pub metadata: DocumentMetadata,
    pub truncated: bool,
    pub pages_extracted: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_pages: Option<u32>,
}

/// Pure-Rust multi-format document-to-Markdown reader (PDF, DOCX, XLSX, PPTX, HTML, CSV, TSV).
///
/// The memory used for a PDF is not limited, so only pass PDF files that you trust.
#[derive(Debug, Clone, Copy, Default)]
pub struct MarkitReader {
    options: MarkitOptions,
}

impl MarkitReader {
    /// Create a [`MarkitReader`] with default security and output bounds.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a [`MarkitReader`] with custom [`MarkitOptions`].
    pub const fn with_options(options: MarkitOptions) -> Self {
        Self { options }
    }

    /// Detect the document format from `path_hint` and/or leading file bytes.
    pub fn detect_format(path_hint: &str, bytes: &[u8]) -> Option<DocumentFormat> {
        if let Some(ext_fmt) = DocumentFormat::from_extension(path_hint) {
            return Some(ext_fmt);
        }
        if bytes.starts_with(b"%PDF-") {
            return Some(DocumentFormat::Pdf);
        }
        if let Some(ooxml_fmt) = ooxml::detect_ooxml_format(bytes) {
            return Some(ooxml_fmt);
        }
        let prefix = String::from_utf8_lossy(bytes.get(..512.min(bytes.len())).unwrap_or(&[]));
        let lower = prefix.trim_start().to_ascii_lowercase();
        if lower.starts_with("<!doctype html")
            || lower.starts_with("<html")
            || lower.contains("<body")
            || lower.contains("<head")
        {
            return Some(DocumentFormat::Html);
        }
        None
    }

    /// Convert raw document `bytes` using format auto-detection from `path_hint` and magic bytes.
    pub fn read_bytes(&self, path_hint: &str, bytes: &[u8]) -> Result<MarkitDocument, DocsError> {
        let format = Self::detect_format(path_hint, bytes).ok_or_else(|| {
            DocsError::UnsupportedFormat(format!(
                "unsupported document format for `{path_hint}` (expected pdf, docx, xlsx, pptx, html, csv, or tsv)"
            ))
        })?;
        self.read_bytes_with_format(format, bytes)
    }

    /// Convert raw document `bytes` using an explicit [`DocumentFormat`].
    pub fn read_bytes_with_format(
        &self,
        format: DocumentFormat,
        bytes: &[u8],
    ) -> Result<MarkitDocument, DocsError> {
        match format {
            DocumentFormat::Pdf => pdf::extract_pdf_document(bytes, &self.options),
            DocumentFormat::Docx => ooxml::extract_docx_document(bytes, &self.options),
            DocumentFormat::Xlsx => ooxml::extract_xlsx_document(bytes, &self.options),
            DocumentFormat::Pptx => ooxml::extract_pptx_document(bytes, &self.options),
            DocumentFormat::Html => Ok(markup::extract_html_document(bytes, &self.options)),
            DocumentFormat::Csv | DocumentFormat::Tsv => {
                markup::extract_delimited_document(bytes, format, &self.options)
            }
        }
    }
}

/// Configuration for [`ReadDocumentTool`].
#[derive(Debug, Clone)]
pub struct ReadDocumentConfig {
    /// Optional confined workspace directory. When `None`, reads route via `HostCapProxy`.
    pub workspace_root: Option<PathBuf>,
    /// Maximum file size read into memory.
    pub max_input_bytes: usize,
    /// Default maximum output Markdown bytes.
    pub max_output_bytes: usize,
    /// Decompression bomb bounds for OOXML streams.
    pub decompression: DecompressionPolicy,
}

impl Default for ReadDocumentConfig {
    fn default() -> Self {
        Self {
            workspace_root: None,
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            decompression: DecompressionPolicy::default(),
        }
    }
}

/// Confined OMS Slot 3 tool (`read_document`) backed by [`MarkitReader`], supporting Office OOXML
/// (`.docx`, `.xlsx`, `.pptx`), HTML, CSV, and TSV documents. PDF files are refused.
#[derive(Debug, Clone, Default)]
pub struct ReadDocumentTool {
    config: ReadDocumentConfig,
}

impl ReadDocumentTool {
    /// Create a brokered [`ReadDocumentTool`] with default security bounds.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a [`ReadDocumentTool`] with custom configuration.
    pub const fn with_config(config: ReadDocumentConfig) -> Self {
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
struct ReadDocumentInput {
    #[serde(default)]
    root_handle: Option<String>,
    path: String,
    #[serde(default)]
    format: Option<DocumentFormat>,
    #[serde(default)]
    max_output_bytes: Option<usize>,
}

#[async_trait]
impl Tool for ReadDocumentTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: READ_DOCUMENT_TOOL_ID.to_owned(),
            description: "Extract bounded Markdown text and metadata from Office OOXML (`.docx`, `.xlsx`, `.pptx`), HTML, CSV, and TSV documents using pure-Rust parsers with decompression-bomb protection. PDF files are not supported yet and return an error.".to_owned(),
            input_schema_json: serde_json::json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["path"],
                "properties": {
                    "root_handle": { "type": "string", "minLength": 1, "description": "Optional workspace root handle (defaults to \"workspace\")." },
                    "path": { "type": "string", "minLength": 1, "description": "Workspace-relative path to the document." },
                    "format": { "type": "string", "enum": ["docx", "xlsx", "pptx", "html", "csv", "tsv"], "description": "Optional explicit format override." },
                    "max_output_bytes": { "type": "integer", "minimum": 1, "maximum": HARD_MAX_OUTPUT_BYTES, "description": "Maximum UTF-8 bytes returned." }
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
        let input: ReadDocumentInput =
            serde_json::from_value(arguments.clone()).map_err(|err| {
                SdkError::InvalidArgument(format!("invalid read_document input: {err}"))
            })?;
        let root_handle = resolve_root_handle(input.root_handle)?;
        let relative_path = parse_non_root_relative_path(&input.path, READ_DOCUMENT_TOOL_ID)?;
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
        let input: ReadDocumentInput = serde_json::from_value(invocation.arguments_json.clone())
            .map_err(|err| {
                SdkError::InvalidArgument(format!("invalid read_document input: {err}"))
            })?;
        let root_handle = resolve_root_handle(input.root_handle)?;
        let relative_path = parse_non_root_relative_path(&input.path, READ_DOCUMENT_TOOL_ID)?;
        let max_input = self.config.max_input_bytes.clamp(1, HARD_MAX_INPUT_BYTES);
        let max_output = clamp_byte_limit(
            input.max_output_bytes,
            self.config.max_output_bytes,
            HARD_MAX_OUTPUT_BYTES,
        );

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

        let reader = MarkitReader::with_options(MarkitOptions {
            max_output_bytes: max_output,
            decompression: self.config.decompression,
            ..MarkitOptions::default()
        });
        let format_override = input.format;
        let path_hint = relative_path.as_str().to_owned();
        let total_file_size = file_bytes.total_size;
        let raw_bytes = file_bytes.bytes;
        let doc = run_blocking(&ctx.cancel, move || {
            let format =
                format_override.or_else(|| MarkitReader::detect_format(&path_hint, &raw_bytes));
            match format {
                Some(DocumentFormat::Pdf) => {
                    Err(DocsError::UnsupportedFormat(PDF_UNAVAILABLE.to_owned()))
                }
                Some(format) => reader.read_bytes_with_format(format, &raw_bytes),
                None => Err(DocsError::UnsupportedFormat(format!(
                    "unsupported document format for `{path_hint}` (expected docx, xlsx, pptx, html, csv, or tsv)"
                ))),
            }
        })
        .await?;

        let text = if doc.markdown.is_empty() {
            format!("(no extractable text in {} document)", doc.format.as_str())
        } else {
            doc.markdown
        };

        let details_json = serde_json::json!({
            "path": relative_path.as_str(),
            "format": doc.format.as_str(),
            "metadata": doc.metadata,
            "truncated": doc.truncated,
            "pages_extracted": doc.pages_extracted,
            "total_pages": doc.total_pages,
            "file_size_bytes": total_file_size,
        });

        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text { text }],
            details_json,
            is_error: false,
            artifacts: Vec::new(),
        })
    }
}
