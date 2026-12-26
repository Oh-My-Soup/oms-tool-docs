//! Explicit `CS-37` resource bounds, decompression policies, and shared format enums.

use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Default maximum input file size loaded into memory for document/archive/structured reads (16 MiB).
pub const DEFAULT_MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;

/// Hard upper bound on input file size across all readers (64 MiB).
pub const HARD_MAX_INPUT_BYTES: usize = 64 * 1024 * 1024;

/// Single chunk size when streaming reads from `HostCapProxy::fs_read` (256 KiB).
pub const BROKER_READ_CHUNK_BYTES: u32 = 256 * 1024;

/// Default maximum Markdown / text output returned by a tool call (256 KiB).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 256 * 1024;

/// Hard upper bound on tool text output size (2 MiB).
pub const HARD_MAX_OUTPUT_BYTES: usize = 2 * 1024 * 1024;

/// Default maximum uncompressed bytes permitted for a single archive or OOXML entry (8 MiB).
pub const DEFAULT_MAX_ENTRY_UNCOMPRESSED_BYTES: u64 = 8 * 1024 * 1024;

/// Default maximum cumulative uncompressed bytes across an archive or OOXML package (32 MiB).
pub const DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES: u64 = 32 * 1024 * 1024;

/// Default maximum number of entries inspected in a single archive.
pub const DEFAULT_MAX_ARCHIVE_ENTRIES: usize = 4_096;

/// Default maximum decompression expansion ratio (`uncompressed / compressed`).
///
/// Checked once decompressed output exceeds [`DEFAULT_RATIO_CHECK_MIN_BYTES`] so small
/// legitimate text/XML files with repetitive headers do not false-positive.
pub const DEFAULT_MAX_COMPRESSION_RATIO: u64 = 100;

/// Minimum decompressed byte count before enforcing [`DecompressionPolicy::max_compression_ratio`]
/// (64 KiB).
pub const DEFAULT_RATIO_CHECK_MIN_BYTES: u64 = 64 * 1024;

/// Default maximum SQLite rows returned by a single read query.
pub const DEFAULT_MAX_SQLITE_ROWS: usize = 200;

/// Hard maximum SQLite rows permitted per query.
pub const HARD_MAX_SQLITE_ROWS: usize = 1_000;

/// Default SQLite query execution timeout.
pub const DEFAULT_SQLITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Default maximum media header bytes read per inspection pass (1 MiB).
pub const DEFAULT_MAX_MEDIA_READ_BYTES: usize = 1024 * 1024;

/// Bounded decompression policy protecting ZIP, TAR.GZ, OOXML, and PDF readers from bombs (`CS-37`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecompressionPolicy {
    /// Maximum uncompressed bytes allowed for any single entry or stream.
    pub max_entry_bytes: u64,
    /// Maximum cumulative uncompressed bytes allowed across the entire container.
    pub max_total_bytes: u64,
    /// Maximum number of entries allowed in the container.
    pub max_entries: usize,
    /// Maximum allowed ratio `uncompressed_bytes / compressed_bytes.max(1)`.
    pub max_compression_ratio: u64,
    /// Decompressed byte threshold below which ratio checks are skipped.
    pub ratio_check_min_bytes: u64,
}

impl Default for DecompressionPolicy {
    fn default() -> Self {
        Self {
            max_entry_bytes: DEFAULT_MAX_ENTRY_UNCOMPRESSED_BYTES,
            max_total_bytes: DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES,
            max_entries: DEFAULT_MAX_ARCHIVE_ENTRIES,
            max_compression_ratio: DEFAULT_MAX_COMPRESSION_RATIO,
            ratio_check_min_bytes: DEFAULT_RATIO_CHECK_MIN_BYTES,
        }
    }
}

impl DecompressionPolicy {
    /// Returns `true` if `uncompressed_bytes` exceeds the allowed expansion ratio relative to
    /// `compressed_bytes`, using checked arithmetic (`CS-36`).
    pub fn exceeds_compression_ratio(
        &self,
        compressed_bytes: u64,
        uncompressed_bytes: u64,
    ) -> bool {
        if uncompressed_bytes < self.ratio_check_min_bytes {
            return false;
        }
        let denom = compressed_bytes.max(1);
        match denom.checked_mul(self.max_compression_ratio) {
            Some(max_allowed) => uncompressed_bytes > max_allowed,
            None => false,
        }
    }
}

/// Supported document formats handled by `MarkitReader` and `ReadDocumentTool`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DocumentFormat {
    Pdf,
    Docx,
    Xlsx,
    Pptx,
    Html,
    Csv,
    Tsv,
}

impl DocumentFormat {
    /// Canonical lowercase format identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pdf => "pdf",
            Self::Docx => "docx",
            Self::Xlsx => "xlsx",
            Self::Pptx => "pptx",
            Self::Html => "html",
            Self::Csv => "csv",
            Self::Tsv => "tsv",
        }
    }

    /// Infer format from a file path extension (case-insensitive).
    pub fn from_extension(path: &str) -> Option<Self> {
        let ext = std::path::Path::new(path).extension()?.to_str()?;
        if ext.eq_ignore_ascii_case("pdf") {
            Some(Self::Pdf)
        } else if ext.eq_ignore_ascii_case("docx") {
            Some(Self::Docx)
        } else if ext.eq_ignore_ascii_case("xlsx") {
            Some(Self::Xlsx)
        } else if ext.eq_ignore_ascii_case("pptx") {
            Some(Self::Pptx)
        } else if ext.eq_ignore_ascii_case("html") || ext.eq_ignore_ascii_case("htm") {
            Some(Self::Html)
        } else if ext.eq_ignore_ascii_case("csv") {
            Some(Self::Csv)
        } else if ext.eq_ignore_ascii_case("tsv") {
            Some(Self::Tsv)
        } else {
            None
        }
    }
}

/// Supported archive container formats handled by `ArchiveInspector` and `ReadArchiveTool`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveFormat {
    Zip,
    Tar,
    TarGz,
}

impl ArchiveFormat {
    /// Canonical format identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zip => "zip",
            Self::Tar => "tar",
            Self::TarGz => "tar.gz",
        }
    }

    /// Infer archive format from file name extension or leading magic bytes.
    pub fn detect(path: &str, bytes: &[u8]) -> Option<Self> {
        let lower = path.to_ascii_lowercase();
        if lower.ends_with(".tar.gz")
            || std::path::Path::new(path)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("tgz"))
        {
            return Some(Self::TarGz);
        }
        if std::path::Path::new(path)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("zip"))
        {
            return Some(Self::Zip);
        }
        if std::path::Path::new(path)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("tar"))
        {
            return Some(Self::Tar);
        }
        if bytes.starts_with(b"PK\x03\x04")
            || bytes.starts_with(b"PK\x05\x06")
            || bytes.starts_with(b"PK\x07\x08")
        {
            return Some(Self::Zip);
        }
        if bytes.starts_with(&[0x1f, 0x8b]) {
            return Some(Self::TarGz);
        }
        if bytes.get(257..262) == Some(b"ustar") {
            return Some(Self::Tar);
        }
        None
    }
}

/// Supported structured data formats handled by `StructuredQueryEngine` and `ReadJsonTool`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StructuredFormat {
    Json,
    Jsonl,
    Yaml,
    Toml,
}

impl StructuredFormat {
    /// Canonical lowercase identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Jsonl => "jsonl",
            Self::Yaml => "yaml",
            Self::Toml => "toml",
        }
    }

    /// Infer structured format from path extension or leading content heuristic.
    pub fn detect(path: &str, content: &str) -> Self {
        let ext = std::path::Path::new(path).extension();
        if ext.is_some_and(|val| {
            val.eq_ignore_ascii_case("jsonl") || val.eq_ignore_ascii_case("ndjson")
        }) {
            return Self::Jsonl;
        }
        if ext.is_some_and(|val| val.eq_ignore_ascii_case("json")) {
            return Self::Json;
        }
        if ext
            .is_some_and(|val| val.eq_ignore_ascii_case("yaml") || val.eq_ignore_ascii_case("yml"))
        {
            return Self::Yaml;
        }
        if ext.is_some_and(|val| val.eq_ignore_ascii_case("toml")) {
            return Self::Toml;
        }
        let trimmed = content.trim_start_matches('\u{feff}').trim_start();
        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            Self::Json
        } else {
            Self::Yaml
        }
    }
}

/// Supported media container kinds handled by `MediaMetaInspector` and `ReadMediaMetaTool`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MediaContainerKind {
    Mp4,
    Webm,
    Matroska,
    Png,
    Jpeg,
    Webp,
    Gif,
    Wav,
    Mp3,
    Flac,
}

impl MediaContainerKind {
    /// Canonical lowercase container label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mp4 => "mp4",
            Self::Webm => "webm",
            Self::Matroska => "matroska",
            Self::Png => "png",
            Self::Jpeg => "jpeg",
            Self::Webp => "webp",
            Self::Gif => "gif",
            Self::Wav => "wav",
            Self::Mp3 => "mp3",
            Self::Flac => "flac",
        }
    }
}

/// Truncate UTF-8 text cleanly at a character boundary so its byte length is `<= max_bytes`.
///
/// Returns `(truncated_text, was_truncated)`.
pub fn truncate_utf8_bounded(mut text: String, max_bytes: usize) -> (String, bool) {
    if text.len() <= max_bytes {
        return (text, false);
    }
    let mut cut = max_bytes;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut = cut.saturating_sub(1);
    }
    text.truncate(cut);
    (text, true)
}

/// Clamp caller-supplied byte limit into `[1, hard_cap]`, defaulting when omitted.
pub fn clamp_byte_limit(requested: Option<usize>, default_val: usize, hard_cap: usize) -> usize {
    requested.unwrap_or(default_val).clamp(1, hard_cap)
}
