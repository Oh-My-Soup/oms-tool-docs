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
            require_readable_entry, validate_archive_entry_path,
        },
    },
    bounds::DecompressionPolicy,
    error::DocsError,
};

/// Most unpacked bytes of a `.tar.gz` file that are read to find its entries. The `tar` crate keeps
/// long names and extended headers in memory, so the expansion ratio alone is not a safe limit.
const MAX_UNPACKED_STREAM_BYTES: u64 = 256 * 1024 * 1024;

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
        Ok(ArchiveEntryKind::Link)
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
) -> Result<(), DocsError> {
    let kind = validate_tar_entry_type(entry_type, raw_path)?;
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
        let entry_type = entry.header().entry_type();
        // Metadata for the whole archive and no member of it. `git archive` writes one first.
        if entry_type.is_pax_global_extensions() {
            continue;
        }

        let raw_path_cow = entry
            .path()
            .map_err(|err| map_tar_io_error(&err, "failed decoding tar entry path"))?;
        let raw_path = raw_path_cow
            .to_str()
            .ok_or_else(|| DocsError::ZipSlip("tar entry path is not valid UTF-8".to_owned()))?;
        let size = entry.size();
        let Some(clean_path) = validate_archive_entry_path(raw_path)? else {
            validate_tar_root_dot_entry(entry_type, raw_path, size)?;
            continue;
        };

        let kind = validate_tar_entry_type(entry_type, &clean_path)?;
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
        let entry_type = entry.header().entry_type();
        // Metadata for the whole archive and no member of it. `git archive` writes one first.
        if entry_type.is_pax_global_extensions() {
            continue;
        }

        let raw_path_cow = entry
            .path()
            .map_err(|err| map_tar_io_error(&err, "failed decoding tar entry path"))?;
        let raw_path = raw_path_cow
            .to_str()
            .ok_or_else(|| DocsError::ZipSlip("tar entry path is not valid UTF-8".to_owned()))?;
        let size = entry.size();
        let Some(clean_path) = validate_archive_entry_path(raw_path)? else {
            validate_tar_root_dot_entry(entry_type, raw_path, size)?;
            continue;
        };

        let kind = validate_tar_entry_type(entry_type, &clean_path)?;
        if clean_path != normalized_target {
            continue;
        }

        require_readable_entry(kind, &normalized_target)?;
        if size > policy.max_entry_bytes {
            return Err(DocsError::ArchiveBomb(format!(
                "tar entry `{normalized_target}` ({size} bytes) exceeds limit ({} bytes)",
                policy.max_entry_bytes
            )));
        }

        // A later entry with the same path replaces this one, and only one is kept in memory.
        let content = DecompressionBudget::new(*policy).read_entry_bounded(
            entry,
            size,
            &normalized_target,
        )?;
        let actual_size = u64::try_from(content.len()).unwrap_or(u64::MAX);
        found = Some(ArchiveExtractedEntry {
            path: normalized_target.clone(),
            size: actual_size,
            bytes: content,
        });
    }

    found.ok_or_else(|| {
        DocsError::NotFound(format!(
            "entry `{normalized_target}` not found in tar archive"
        ))
    })
}

/// The unpacked bytes of a `.tar.gz` file. All of them must be read to find the entries, but only
/// the wanted entry is kept, so this limit can be higher than that for unpacked contents.
fn unpack_gzip<'bytes>(bytes: &'bytes [u8], policy: &DecompressionPolicy) -> impl Read + 'bytes {
    let counter = Arc::new(AtomicU64::new(0));
    let counting = CountingReader::new(Cursor::new(bytes), Arc::clone(&counter));
    let stream_policy = DecompressionPolicy {
        max_total_bytes: policy.max_total_bytes.max(MAX_UNPACKED_STREAM_BYTES),
        ..*policy
    };
    BoundedDecompressReader::new(GzDecoder::new(counting), counter, stream_policy)
}

/// List and validate every entry in a `.tar` or `.tar.gz` archive.
pub(crate) fn list_tar_entries(
    bytes: &[u8],
    gzipped: bool,
    policy: &DecompressionPolicy,
) -> Result<Vec<ArchiveEntryInfo>, DocsError> {
    if gzipped {
        list_tar_stream(unpack_gzip(bytes, policy), policy)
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
        extract_tar_stream(unpack_gzip(bytes, policy), target_path, policy)
    } else {
        extract_tar_stream(Cursor::new(bytes), target_path, policy)
    }
}
