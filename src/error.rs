//! Typed error definitions and `SdkError` / `ToolOutput` conversions for `oms-tool-docs`.
//!
//! Error messages are bounded and avoid echoing sensitive raw file payloads (`CS-54`).

use oms_contracts::{ContractError, ToolOutput};
use oms_platform_fs_safe::{FsSafeError, WorkspacePathError};
use oms_sdk::SdkError;
use thiserror::Error;

/// Unified domain error type for all `oms-tool-docs` readers and tools.
#[derive(Debug, Error)]
pub enum DocsError {
    /// Caller supplied invalid or missing input parameters.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// Path failed lexical or workspace confinement validation.
    #[error("path confinement violation: {0}")]
    PathViolation(String),

    /// Host capability or fencing epoch check denied access.
    #[error("capability denied: {0}")]
    CapabilityDenied(String),

    /// Archive entry path attempted directory traversal, absolute escape, or link escape.
    #[error("archive path rejected (zip-slip protection): {0}")]
    ZipSlip(String),

    /// Archive or stream exceeded decompression size, entry count, or expansion ratio bounds.
    #[error("decompression safety bound exceeded: {0}")]
    ArchiveBomb(String),

    /// Input file or stream exceeded a configured `CS-37` size or complexity bound.
    #[error("resource limit exceeded: {0}")]
    LimitExceeded(String),

    /// File format is unrecognized or unsupported by the requested reader.
    #[error("unsupported format: {0}")]
    UnsupportedFormat(String),

    /// PDF parsing or text extraction failed.
    #[error("pdf read error: {0}")]
    Pdf(String),

    /// OOXML, XML, HTML, or tabular parsing failed.
    #[error("document parse error: {0}")]
    DocumentParse(String),

    /// Archive container structure is malformed or unsupported (e.g. encrypted ZIP).
    #[error("archive format error: {0}")]
    ArchiveFormat(String),

    /// SQLite read-only policy rejected a non-read or dangerous SQL statement.
    #[error("sqlite read-only policy violation: {0}")]
    SqlitePolicyViolation(String),

    /// SQLite database open or query execution failed.
    #[error("sqlite error: {0}")]
    Sqlite(String),

    /// Structured data (JSON/YAML/TOML) parsing failed.
    #[error("structured data parse error: {0}")]
    StructuredParse(String),

    /// Structural query expression syntax is invalid.
    #[error("query syntax error: {0}")]
    QuerySyntax(String),

    /// Structural query evaluation failed.
    #[error("query evaluation error: {0}")]
    QueryEval(String),

    /// Media container header could not be parsed or was truncated/corrupt.
    #[error("media metadata parse error: {0}")]
    MediaFormat(String),

    /// Requested file, archive entry, or SQLite table was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// Operation was cancelled via cooperative `CancelSignal`.
    #[error("operation cancelled: {0}")]
    Cancelled(String),

    /// Operation exceeded its configured execution timeout.
    #[error("operation timed out: {0}")]
    TimedOut(String),

    /// Underlying OMS SDK error.
    #[error("{0}")]
    Sdk(#[from] SdkError),

    /// Underlying contract validation error.
    #[error("contract error: {0}")]
    Contract(#[from] ContractError),

    /// Underlying confined filesystem error.
    #[error("confined filesystem error: {0}")]
    FsSafe(#[from] FsSafeError),

    /// Underlying workspace boundary error.
    #[error("workspace path violation: {0}")]
    WorkspacePath(#[from] WorkspacePathError),
}

impl DocsError {
    /// Convert this error into a non-empty structured [`ToolOutput`] error payload.
    pub fn to_tool_output(&self) -> ToolOutput {
        ToolOutput::error(self.to_string())
    }
}

impl From<DocsError> for SdkError {
    fn from(err: DocsError) -> Self {
        match err {
            DocsError::InvalidInput(msg)
            | DocsError::PathViolation(msg)
            | DocsError::ZipSlip(msg)
            | DocsError::ArchiveBomb(msg)
            | DocsError::LimitExceeded(msg)
            | DocsError::UnsupportedFormat(msg)
            | DocsError::Pdf(msg)
            | DocsError::DocumentParse(msg)
            | DocsError::ArchiveFormat(msg)
            | DocsError::SqlitePolicyViolation(msg)
            | DocsError::Sqlite(msg)
            | DocsError::StructuredParse(msg)
            | DocsError::QuerySyntax(msg)
            | DocsError::QueryEval(msg)
            | DocsError::MediaFormat(msg) => Self::InvalidArgument(msg),
            DocsError::CapabilityDenied(msg) => Self::CapabilityDenied(msg),
            DocsError::NotFound(msg) => Self::NotFound(msg),
            DocsError::Cancelled(msg) => Self::Cancelled(msg),
            DocsError::TimedOut(msg) => Self::TimedOut(msg),
            DocsError::Sdk(sdk_err) => sdk_err,
            DocsError::Contract(contract_err) => Self::Contract(contract_err),
            DocsError::FsSafe(fs_err) => Self::InvalidArgument(fs_err.to_string()),
            DocsError::WorkspacePath(path_err) => Self::InvalidArgument(path_err.to_string()),
        }
    }
}
