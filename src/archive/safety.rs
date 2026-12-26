//! Archive path validation (zip-slip protection) and bounded decompression guards (zip-bomb
//! and gzip-bomb protection, `CS-37`).

use std::{
    io::{self, Read},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use crate::{archive::ArchiveEntryKind, bounds::DecompressionPolicy, error::DocsError};

/// Maximum byte length permitted for an archive member path (`CS-37`).
pub const MAX_ARCHIVE_PATH_BYTES: usize = 1_024;

/// Maximum directory component depth permitted for an archive member path (`CS-37`).
pub const MAX_ARCHIVE_PATH_DEPTH: usize = 32;

/// Marker embedded in `io::Error` messages emitted by [`BoundedDecompressReader`] so tar/gzip
/// decoders can reliably distinguish decompression-bomb trips from generic I/O failures.
pub(crate) const BOMB_IO_MARKER: &str = "OMS_DECOMPRESSION_BOMB:";

/// Validate an untrusted archive member path against zip-slip traversal, absolute paths,
/// Windows drive prefixes, backslashes, NUL/control bytes, and excessive depth.
///
/// Returns `Ok(None)` for harmless root-directory markers (`"."` or `"./"`).
/// Returns `Ok(Some(normalized))` with normalized forward-slash relative path for valid entries.
pub fn validate_archive_entry_path(raw: &str) -> Result<Option<String>, DocsError> {
    if raw.is_empty() {
        return Err(DocsError::ZipSlip("archive entry path is empty".to_owned()));
    }
    if raw.len() > MAX_ARCHIVE_PATH_BYTES {
        return Err(DocsError::ZipSlip(format!(
            "archive entry path exceeds {MAX_ARCHIVE_PATH_BYTES} bytes"
        )));
    }
    for byte in raw.bytes() {
        if byte == 0 || byte < 0x20 || byte == 0x7f {
            return Err(DocsError::ZipSlip(
                "archive entry path contains forbidden NUL or control byte".to_owned(),
            ));
        }
        if byte == b'\\' {
            return Err(DocsError::ZipSlip(
                "archive entry path contains forbidden backslash separator".to_owned(),
            ));
        }
    }
    if raw.starts_with('/') {
        return Err(DocsError::ZipSlip(
            "archive entry path must not be absolute".to_owned(),
        ));
    }
    if let (Some(first), Some(second)) = (raw.as_bytes().first(), raw.as_bytes().get(1)) {
        if first.is_ascii_alphabetic() && *second == b':' {
            return Err(DocsError::ZipSlip(
                "archive entry path must not contain a Windows drive prefix".to_owned(),
            ));
        }
    }

    let trimmed_end = raw.trim_end_matches('/');
    if trimmed_end.is_empty() || trimmed_end == "." {
        return Ok(None);
    }

    let mut stripped = trimmed_end;
    while let Some(rest) = stripped.strip_prefix("./") {
        stripped = rest;
    }
    if stripped.is_empty() || stripped == "." {
        return Ok(None);
    }

    let mut components = Vec::new();
    for part in stripped.split('/') {
        if part.is_empty() || part == "." {
            return Err(DocsError::ZipSlip(
                "archive entry path contains empty or dot segment".to_owned(),
            ));
        }
        if part == ".." {
            return Err(DocsError::ZipSlip(
                "archive entry path contains parent traversal `..`".to_owned(),
            ));
        }
        if part.contains(':') {
            return Err(DocsError::ZipSlip(
                "archive entry path contains forbidden colon character".to_owned(),
            ));
        }
        components.push(part);
        if components.len() > MAX_ARCHIVE_PATH_DEPTH {
            return Err(DocsError::ZipSlip(format!(
                "archive entry path exceeds maximum depth ({MAX_ARCHIVE_PATH_DEPTH})"
            )));
        }
    }

    Ok(Some(components.join("/")))
}

/// Refuse to read an entry that has no contents of its own.
pub(crate) fn require_readable_entry(kind: ArchiveEntryKind, path: &str) -> Result<(), DocsError> {
    match kind {
        ArchiveEntryKind::File => Ok(()),
        ArchiveEntryKind::Directory => Err(DocsError::InvalidInput(format!(
            "archive entry `{path}` is a directory, not a file"
        ))),
        ArchiveEntryKind::Link => Err(DocsError::ZipSlip(format!(
            "archive entry `{path}` is a link, and links are not followed"
        ))),
    }
}

/// Stateful decompression budget enforcing per-entry byte caps, cumulative archive byte caps,
/// entry count caps, and maximum compression ratios (`CS-36`, `CS-37`).
#[derive(Debug, Clone)]
pub struct DecompressionBudget {
    policy: DecompressionPolicy,
    entries_seen: usize,
    total_uncompressed: u64,
}

impl DecompressionBudget {
    /// Create a fresh decompression budget from `policy`.
    pub const fn new(policy: DecompressionPolicy) -> Self {
        Self {
            policy,
            entries_seen: 0,
            total_uncompressed: 0,
        }
    }

    /// Borrow the underlying [`DecompressionPolicy`].
    pub const fn policy(&self) -> &DecompressionPolicy {
        &self.policy
    }

    /// Cumulative uncompressed bytes accounted so far.
    pub const fn total_uncompressed(&self) -> u64 {
        self.total_uncompressed
    }

    /// Record another entry and reject if `max_entries` is exceeded.
    pub fn record_entry(&mut self) -> Result<(), DocsError> {
        let next = self.entries_seen.checked_add(1).ok_or_else(|| {
            DocsError::ArchiveBomb("archive entry count overflowed usize".to_owned())
        })?;
        if next > self.policy.max_entries {
            return Err(DocsError::ArchiveBomb(format!(
                "archive exceeds maximum entry count ({})",
                self.policy.max_entries
            )));
        }
        self.entries_seen = next;
        Ok(())
    }

    /// Check declared entry sizes (before decompressing) and account them toward the listing total.
    pub fn account_declared_entry(
        &mut self,
        compressed_bytes: u64,
        uncompressed_bytes: u64,
        entry_label: &str,
    ) -> Result<(), DocsError> {
        if uncompressed_bytes > self.policy.max_entry_bytes {
            return Err(DocsError::ArchiveBomb(format!(
                "entry `{entry_label}` declared size ({uncompressed_bytes} bytes) exceeds limit ({} bytes)",
                self.policy.max_entry_bytes
            )));
        }
        if self
            .policy
            .exceeds_compression_ratio(compressed_bytes, uncompressed_bytes)
        {
            return Err(DocsError::ArchiveBomb(format!(
                "entry `{entry_label}` declared compression ratio exceeds maximum ({}x)",
                self.policy.max_compression_ratio
            )));
        }
        let next_total = self
            .total_uncompressed
            .checked_add(uncompressed_bytes)
            .ok_or_else(|| {
                DocsError::ArchiveBomb("archive total uncompressed size overflowed u64".to_owned())
            })?;
        if next_total > self.policy.max_total_bytes {
            return Err(DocsError::ArchiveBomb(format!(
                "archive total uncompressed size ({next_total} bytes) exceeds limit ({} bytes)",
                self.policy.max_total_bytes
            )));
        }
        self.total_uncompressed = next_total;
        Ok(())
    }

    /// Stream an entry into memory while continuously enforcing per-entry size, cumulative size,
    /// and expansion ratio bounds — catching lying headers and zip bombs mid-stream.
    pub fn read_entry_bounded<R: Read>(
        &mut self,
        mut reader: R,
        compressed_bytes: u64,
        entry_label: &str,
    ) -> Result<Vec<u8>, DocsError> {
        let remaining_total = self
            .policy
            .max_total_bytes
            .saturating_sub(self.total_uncompressed);
        let max_allowed_u64 = self.policy.max_entry_bytes.min(remaining_total);
        let max_allowed = usize::try_from(max_allowed_u64).unwrap_or(usize::MAX);

        let mut output = Vec::new();
        let mut chunk = [0_u8; 16 * 1024];

        loop {
            let read_len = reader.read(&mut chunk).map_err(|err| {
                if let Some(bomb_msg) = extract_bomb_io_error(&err) {
                    DocsError::ArchiveBomb(bomb_msg)
                } else {
                    DocsError::ArchiveFormat(format!(
                        "failed reading archive entry `{entry_label}`: {err}"
                    ))
                }
            })?;
            if read_len == 0 {
                break;
            }
            let next_len = output.len().checked_add(read_len).ok_or_else(|| {
                DocsError::ArchiveBomb("decompressed entry length overflowed usize".to_owned())
            })?;
            if next_len > max_allowed {
                return Err(DocsError::ArchiveBomb(format!(
                    "entry `{entry_label}` exceeded maximum allowed uncompressed size ({max_allowed_u64} bytes)"
                )));
            }
            let next_u64 = u64::try_from(next_len).unwrap_or(u64::MAX);
            if self
                .policy
                .exceeds_compression_ratio(compressed_bytes, next_u64)
            {
                return Err(DocsError::ArchiveBomb(format!(
                    "entry `{entry_label}` exceeded maximum compression ratio ({}x)",
                    self.policy.max_compression_ratio
                )));
            }
            if let Some(slice) = chunk.get(..read_len) {
                output.extend_from_slice(slice);
            }
        }

        let produced_u64 = u64::try_from(output.len()).unwrap_or(u64::MAX);
        self.total_uncompressed = self
            .total_uncompressed
            .checked_add(produced_u64)
            .ok_or_else(|| {
                DocsError::ArchiveBomb("archive total uncompressed size overflowed u64".to_owned())
            })?;
        Ok(output)
    }
}

/// Counting wrapper for compressed input streams so [`BoundedDecompressReader`] can enforce live
/// compression ratios while streaming gzip-compressed tarballs.
pub(crate) struct CountingReader<R> {
    inner: R,
    bytes_read: Arc<AtomicU64>,
}

impl<R> CountingReader<R> {
    pub(crate) fn new(inner: R, bytes_read: Arc<AtomicU64>) -> Self {
        Self { inner, bytes_read }
    }
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(buf)?;
        let count_u64 = u64::try_from(count).unwrap_or(u64::MAX);
        self.bytes_read.fetch_add(count_u64, Ordering::Relaxed);
        Ok(count)
    }
}

/// Streaming decompression guard wrapping a decompressor (e.g. `GzDecoder`) to abort immediately
/// if total output bytes or compression ratio exceeds [`DecompressionPolicy`].
pub(crate) struct BoundedDecompressReader<R> {
    inner: R,
    compressed_bytes: Arc<AtomicU64>,
    policy: DecompressionPolicy,
    decompressed_bytes: u64,
}

impl<R> BoundedDecompressReader<R> {
    pub(crate) fn new(
        inner: R,
        compressed_bytes: Arc<AtomicU64>,
        policy: DecompressionPolicy,
    ) -> Self {
        Self {
            inner,
            compressed_bytes,
            policy,
            decompressed_bytes: 0,
        }
    }
}

impl<R: Read> Read for BoundedDecompressReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(buf)?;
        if count == 0 {
            return Ok(0);
        }
        let count_u64 = u64::try_from(count).unwrap_or(u64::MAX);
        self.decompressed_bytes =
            self.decompressed_bytes
                .checked_add(count_u64)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{BOMB_IO_MARKER} decompressed stream size overflowed u64"),
                    )
                })?;
        if self.decompressed_bytes > self.policy.max_total_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{BOMB_IO_MARKER} decompressed stream exceeded maximum total bytes ({})",
                    self.policy.max_total_bytes
                ),
            ));
        }
        let compressed = self.compressed_bytes.load(Ordering::Relaxed);
        if self
            .policy
            .exceeds_compression_ratio(compressed, self.decompressed_bytes)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{BOMB_IO_MARKER} decompressed stream exceeded maximum compression ratio ({}x)",
                    self.policy.max_compression_ratio
                ),
            ));
        }
        Ok(count)
    }
}

/// Extract the human-readable reason if `err` was produced by [`BoundedDecompressReader`].
pub(crate) fn extract_bomb_io_error(err: &io::Error) -> Option<String> {
    let text = err.to_string();
    text.strip_prefix(BOMB_IO_MARKER)
        .map(|rest| rest.trim().to_owned())
}
