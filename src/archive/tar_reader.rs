//! Bounded, path-traversal-safe and gzip-bomb-safe `.tar` / `.tar.gz` reader.

use std::{
    io::{self, Cursor, Read},
    sync::{Arc, atomic::AtomicU64},
};

use flate2::read::GzDecoder;
use tar::{Archive, EntryType};

use crate::{
    archive::{
        ArchiveEntryInfo, ArchiveEntryKind, ArchiveExtractedEntry,
        safety::{
            BoundedDecompressReader, CountingReader, DecompressionBudget, extract_bomb_io_error,
            validate_archive_entry_path,
        },
    },
    bounds::DecompressionPolicy,
    error::DocsError,
};

fn map_tar_io_error(err: &io::Error, context: &str) -> DocsError {
    if let Some(bomb_msg) = extract_bomb_io_error(err) {
        DocsError::ArchiveBomb(bomb_msg)
    } else {
        DocsError::ArchiveFormat(format!("{context}: {err}"))
    }
}

fn validate_tar_entry_type(
    entry_type: EntryType,
    clean_path: &str,
) -> Result<ArchiveEntryKind, DocsError> {
    if entry_type.is_file() {
        Ok(ArchiveEntryKind::File)
    } else if entry_type.is_dir() {
        Ok(ArchiveEntryKind::Directory)
    } else if entry_type.is_symlink() || entry_type.is_hard_link() {
        Err(DocsError::ZipSlip(format!(
            "tar entry `{clean_path}` is a symlink or hardlink, which is forbidden"
        )))
    } else if entry_type.is_character_special()
        || entry_type.is_block_special()
        || entry_type.is_fifo()
    {
        Err(DocsError::ZipSlip(format!(
            "tar entry `{clean_path}` is a device or FIFO node, which is forbidden"
        )))
    } else {
        Err(DocsError::ArchiveFormat(format!(
            "tar entry `{clean_path}` has unsupported entry type"
        )))
    }
}

fn validate_tar_root_dot_entry(
    entry_type: EntryType,
    raw_path: &str,
    size: u64,
    budget: &mut DecompressionBudget,
) -> Result<(), DocsError> {
    let kind = validate_tar_entry_type(entry_type, raw_path)?;
    if size > 0 {
        budget.account_declared_entry(size, size, raw_path)?;
    }
    if kind != ArchiveEntryKind::Directory {
        return Err(DocsError::ZipSlip(format!(
            "tar root-dot entry `{raw_path}` must be a regular directory"
        )));
    }
    if size > 0 {
        return Err(DocsError::ZipSlip(format!(
            "tar root-dot directory entry `{raw_path}` must not carry file payload"
        )));
    }
    Ok(())
}

fn list_tar_stream<R: Read>(
    reader: R,
    policy: &DecompressionPolicy,
) -> Result<Vec<ArchiveEntryInfo>, DocsError> {
    let mut archive = Archive::new(reader);
    let mut budget = DecompressionBudget::new(*policy);
    let mut results = Vec::new();

    let entries = archive
        .entries()
        .map_err(|err| map_tar_io_error(&err, "failed reading tar header"))?;

    for entry_res in entries {
        budget.record_entry()?;
        let entry = entry_res.map_err(|err| map_tar_io_error(&err, "failed reading tar entry"))?;
        let raw_path_cow = entry
            .path()
            .map_err(|err| map_tar_io_error(&err, "failed decoding tar entry path"))?;
        let raw_path = raw_path_cow
            .to_str()
            .ok_or_else(|| DocsError::ZipSlip("tar entry path is not valid UTF-8".to_owned()))?;
        let size = entry.size();
        let entry_type = entry.header().entry_type();
        let Some(clean_path) = validate_archive_entry_path(raw_path)? else {
            validate_tar_root_dot_entry(entry_type, raw_path, size, &mut budget)?;
            continue;
        };

        let kind = validate_tar_entry_type(entry_type, &clean_path)?;
        if kind == ArchiveEntryKind::File || size > 0 {
            // For raw tar, compressed == uncompressed so ratio is 1x; for gzipped tar,
            // BoundedDecompressReader continuously enforces real gzip ratio on the stream.
            budget.account_declared_entry(size, size, &clean_path)?;
        }

        results.push(ArchiveEntryInfo {
            path: clean_path,
            kind,
            uncompressed_size: size,
            compressed_size: None,
        });
    }

    Ok(results)
}

fn extract_tar_stream<R: Read>(
    reader: R,
    target_path: &str,
    policy: &DecompressionPolicy,
) -> Result<ArchiveExtractedEntry, DocsError> {
    let normalized_target = validate_archive_entry_path(target_path)?
        .ok_or_else(|| DocsError::InvalidInput("archive entry path must name a file".to_owned()))?;
    let mut archive = Archive::new(reader);
    let mut budget = DecompressionBudget::new(*policy);
    let mut found: Option<ArchiveExtractedEntry> = None;

    let entries = archive
        .entries()
        .map_err(|err| map_tar_io_error(&err, "failed reading tar header"))?;

    for entry_res in entries {
        budget.record_entry()?;
        let entry = entry_res.map_err(|err| map_tar_io_error(&err, "failed reading tar entry"))?;
        let raw_path_cow = entry
            .path()
            .map_err(|err| map_tar_io_error(&err, "failed decoding tar entry path"))?;
        let raw_path = raw_path_cow
            .to_str()
            .ok_or_else(|| DocsError::ZipSlip("tar entry path is not valid UTF-8".to_owned()))?;
        let size = entry.size();
        let entry_type = entry.header().entry_type();
        let Some(clean_path) = validate_archive_entry_path(raw_path)? else {
            validate_tar_root_dot_entry(entry_type, raw_path, size, &mut budget)?;
            continue;
        };

        let kind = validate_tar_entry_type(entry_type, &clean_path)?;

        if clean_path == normalized_target {
            if kind == ArchiveEntryKind::Directory {
                return Err(DocsError::InvalidInput(format!(
                    "archive entry `{normalized_target}` is a directory, not a file"
                )));
            }
            if size > policy.max_entry_bytes {
                return Err(DocsError::ArchiveBomb(format!(
                    "tar entry `{normalized_target}` ({size} bytes) exceeds limit ({} bytes)",
                    policy.max_entry_bytes
                )));
            }
            let content = budget.read_entry_bounded(entry, size, &normalized_target)?;
            let actual_size = u64::try_from(content.len()).unwrap_or(u64::MAX);
            found = Some(ArchiveExtractedEntry {
                path: normalized_target.clone(),
                size: actual_size,
                bytes: content,
            });
        } else if kind == ArchiveEntryKind::File || size > 0 {
            budget.account_declared_entry(size, size, &clean_path)?;
        }
    }

    found.ok_or_else(|| {
        DocsError::NotFound(format!(
            "entry `{normalized_target}` not found in tar archive"
        ))
    })
}

/// List and validate every entry in a `.tar` or `.tar.gz` archive.
pub(crate) fn list_tar_entries(
    bytes: &[u8],
    gzipped: bool,
    policy: &DecompressionPolicy,
) -> Result<Vec<ArchiveEntryInfo>, DocsError> {
    if gzipped {
        let counter = Arc::new(AtomicU64::new(0));
        let counting = CountingReader::new(Cursor::new(bytes), Arc::clone(&counter));
        let decoder = GzDecoder::new(counting);
        let guarded = BoundedDecompressReader::new(decoder, counter, *policy);
        list_tar_stream(guarded, policy)
    } else {
        list_tar_stream(Cursor::new(bytes), policy)
    }
}

/// Extract a single named file entry from a `.tar` or `.tar.gz` archive.
pub(crate) fn extract_tar_entry(
    bytes: &[u8],
    gzipped: bool,
    target_path: &str,
    policy: &DecompressionPolicy,
) -> Result<ArchiveExtractedEntry, DocsError> {
    if gzipped {
        let counter = Arc::new(AtomicU64::new(0));
        let counting = CountingReader::new(Cursor::new(bytes), Arc::clone(&counter));
        let decoder = GzDecoder::new(counting);
        let guarded = BoundedDecompressReader::new(decoder, counter, *policy);
        extract_tar_stream(guarded, target_path, policy)
    } else {
        extract_tar_stream(Cursor::new(bytes), target_path, policy)
    }
}
