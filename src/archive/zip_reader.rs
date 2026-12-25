//! Bounded, zip-slip-safe and zip-bomb-safe `.zip` reader shared by `ReadArchiveTool` and OOXML.

use std::io::Cursor;

use zip::{ZipArchive, result::ZipError};

use crate::{
    archive::{
        ArchiveEntryInfo, ArchiveEntryKind, ArchiveExtractedEntry,
        safety::{DecompressionBudget, validate_archive_entry_path},
    },
    bounds::DecompressionPolicy,
    error::DocsError,
};

/// POSIX `S_IFMT` mask for file type bits in ZIP external attributes.
const POSIX_FILE_TYPE_MASK: u32 = 0o170_000;

/// POSIX `S_IFLNK` mode bit pattern identifying symbolic links inside ZIP entries.
const POSIX_SYMLINK_TYPE: u32 = 0o120_000;

fn map_zip_error(err: &ZipError) -> DocsError {
    match err {
        ZipError::UnsupportedArchive(msg) => DocsError::ArchiveFormat((*msg).to_owned()),
        other => DocsError::ArchiveFormat(format!("invalid zip archive: {other}")),
    }
}

fn reject_if_symlink(
    is_symlink: bool,
    unix_mode: Option<u32>,
    entry_name: &str,
) -> Result<(), DocsError> {
    if is_symlink
        || unix_mode.is_some_and(|mode| (mode & POSIX_FILE_TYPE_MASK) == POSIX_SYMLINK_TYPE)
    {
        return Err(DocsError::ZipSlip(format!(
            "zip entry `{entry_name}` is a symbolic link, which is forbidden"
        )));
    }
    Ok(())
}

/// List and validate every entry in a ZIP archive against zip-slip and zip-bomb bounds.
pub(crate) fn list_zip_entries(
    bytes: &[u8],
    policy: &DecompressionPolicy,
) -> Result<Vec<ArchiveEntryInfo>, DocsError> {
    let mut archive = ZipArchive::new(Cursor::new(bytes)).map_err(|err| map_zip_error(&err))?;
    let mut budget = DecompressionBudget::new(*policy);
    let mut entries = Vec::with_capacity(archive.len().min(policy.max_entries));

    for idx in 0..archive.len() {
        budget.record_entry()?;
        let entry = archive
            .by_index_raw(idx)
            .map_err(|err| map_zip_error(&err))?;
        let raw_name = entry.name().to_owned();
        let Some(clean_path) = validate_archive_entry_path(&raw_name)? else {
            continue;
        };
        reject_if_symlink(entry.is_symlink(), entry.unix_mode(), &clean_path)?;

        let is_dir = entry.is_dir() || raw_name.ends_with('/');
        let compressed = entry.compressed_size();
        let uncompressed = entry.size();
        if !is_dir {
            budget.account_declared_entry(compressed, uncompressed, &clean_path)?;
        }

        entries.push(ArchiveEntryInfo {
            path: clean_path,
            kind: if is_dir {
                ArchiveEntryKind::Directory
            } else {
                ArchiveEntryKind::File
            },
            uncompressed_size: uncompressed,
            compressed_size: Some(compressed),
        });
    }

    Ok(entries)
}

/// Extract a single named file entry from a ZIP archive with full zip-slip and zip-bomb checks.
pub(crate) fn extract_zip_entry(
    bytes: &[u8],
    target_path: &str,
    policy: &DecompressionPolicy,
) -> Result<ArchiveExtractedEntry, DocsError> {
    let normalized_target = validate_archive_entry_path(target_path)?
        .ok_or_else(|| DocsError::InvalidInput("archive entry path must name a file".to_owned()))?;
    let mut archive = ZipArchive::new(Cursor::new(bytes)).map_err(|err| map_zip_error(&err))?;

    // First validate all central-directory entries fail-closed so bombs or traversal entries
    // hidden elsewhere in the archive are rejected before extraction.
    let mut list_budget = DecompressionBudget::new(*policy);
    let mut matched_index: Option<usize> = None;

    for idx in 0..archive.len() {
        list_budget.record_entry()?;
        let raw_entry = archive
            .by_index_raw(idx)
            .map_err(|err| map_zip_error(&err))?;
        let raw_name = raw_entry.name().to_owned();
        let Some(clean_path) = validate_archive_entry_path(&raw_name)? else {
            continue;
        };
        reject_if_symlink(raw_entry.is_symlink(), raw_entry.unix_mode(), &clean_path)?;
        let is_dir = raw_entry.is_dir() || raw_name.ends_with('/');
        if !is_dir {
            list_budget.account_declared_entry(
                raw_entry.compressed_size(),
                raw_entry.size(),
                &clean_path,
            )?;
        }
        if clean_path == normalized_target {
            if is_dir {
                return Err(DocsError::InvalidInput(format!(
                    "archive entry `{normalized_target}` is a directory, not a file"
                )));
            }
            if raw_entry.encrypted() {
                return Err(DocsError::ArchiveFormat(format!(
                    "zip entry `{normalized_target}` is encrypted and unsupported"
                )));
            }
            matched_index = Some(idx);
        }
    }

    let index = matched_index.ok_or_else(|| {
        DocsError::NotFound(format!(
            "entry `{normalized_target}` not found in zip archive"
        ))
    })?;

    let entry = archive.by_index(index).map_err(|err| map_zip_error(&err))?;
    let compressed = entry.compressed_size();
    let mut read_budget = DecompressionBudget::new(*policy);
    let content = read_budget.read_entry_bounded(entry, compressed, &normalized_target)?;
    let size = u64::try_from(content.len()).unwrap_or(u64::MAX);

    Ok(ArchiveExtractedEntry {
        path: normalized_target,
        size,
        bytes: content,
    })
}

/// Read an optional named member from an already-opened ZIP archive (used by OOXML converters),
/// enforcing zip-slip validation and the shared cumulative [`DecompressionBudget`].
pub(crate) fn read_zip_member_checked(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    member_path: &str,
    budget: &mut DecompressionBudget,
) -> Result<Option<Vec<u8>>, DocsError> {
    let normalized = validate_archive_entry_path(member_path)?
        .ok_or_else(|| DocsError::ZipSlip("OOXML member path must not be root".to_owned()))?;

    let mut matched_index: Option<usize> = None;
    for idx in 0..archive.len() {
        let raw_entry = archive
            .by_index_raw(idx)
            .map_err(|err| map_zip_error(&err))?;
        let raw_name = raw_entry.name().to_owned();
        if let Some(clean) = validate_archive_entry_path(&raw_name)? {
            reject_if_symlink(raw_entry.is_symlink(), raw_entry.unix_mode(), &clean)?;
            if clean == normalized {
                if raw_entry.encrypted() {
                    return Err(DocsError::ArchiveFormat(format!(
                        "OOXML member `{normalized}` is encrypted"
                    )));
                }
                matched_index = Some(idx);
                break;
            }
        }
    }

    let Some(index) = matched_index else {
        return Ok(None);
    };
    let entry = archive.by_index(index).map_err(|err| map_zip_error(&err))?;
    let compressed = entry.compressed_size();
    let bytes = budget.read_entry_bounded(entry, compressed, &normalized)?;
    Ok(Some(bytes))
}

/// Validate every entry name and declared size in an OOXML ZIP container before parsing any XML.
pub(crate) fn prevalidate_zip_package(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    policy: &DecompressionPolicy,
) -> Result<Vec<String>, DocsError> {
    let mut budget = DecompressionBudget::new(*policy);
    let mut member_names = Vec::with_capacity(archive.len().min(policy.max_entries));

    for idx in 0..archive.len() {
        budget.record_entry()?;
        let raw_entry = archive
            .by_index_raw(idx)
            .map_err(|err| map_zip_error(&err))?;
        let raw_name = raw_entry.name().to_owned();
        let Some(clean_path) = validate_archive_entry_path(&raw_name)? else {
            continue;
        };
        reject_if_symlink(raw_entry.is_symlink(), raw_entry.unix_mode(), &clean_path)?;
        let is_dir = raw_entry.is_dir() || raw_name.ends_with('/');
        if !is_dir {
            budget.account_declared_entry(
                raw_entry.compressed_size(),
                raw_entry.size(),
                &clean_path,
            )?;
            member_names.push(clean_path);
        }
    }

    Ok(member_names)
}
