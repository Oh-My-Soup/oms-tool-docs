//! Pure-Rust bounded OOXML `.xlsx` spreadsheet to Markdown converter (`CS-37`).

use std::io::Cursor;

use roxmltree::Node;
use zip::ZipArchive;

use super::{
    MAX_OOXML_TABLE_COLS, MAX_OOXML_TABLE_ROWS, attr_local, format_gfm_table_bounded, parse_xml,
    read_core_metadata, read_relationships, read_xml_text_part, resolve_ooxml_target,
    slice_utf8_prefix,
};
use crate::{
    archive::{safety::DecompressionBudget, zip_reader::prevalidate_zip_package},
    bounds::{DocumentFormat, truncate_utf8_bounded},
    error::DocsError,
    markit::{MarkitDocument, MarkitOptions},
};

/// Maximum sheets rendered from a single `.xlsx` workbook (`CS-37`).
const MAX_XLSX_SHEETS: usize = 64;

/// Maximum rows rendered per `.xlsx` sheet (`CS-37`).
const MAX_XLSX_ROWS_PER_SHEET: usize = MAX_OOXML_TABLE_ROWS;

/// Maximum columns rendered per `.xlsx` sheet (`CS-37`).
const MAX_XLSX_COLS_PER_SHEET: usize = MAX_OOXML_TABLE_COLS;

/// Maximum entries allowed in `xl/sharedStrings.xml` (`CS-37`).
const MAX_XLSX_SHARED_STRINGS: usize = 100_000;

/// Maximum cumulative UTF-8 bytes allowed across `xl/sharedStrings.xml` entries (`CS-37`).
const MAX_XLSX_SHARED_STRINGS_BYTES: usize = 16 * 1024 * 1024;

fn parse_xlsx_col_index(cell_ref: &str) -> Option<usize> {
    let mut col = 0_usize;
    let mut saw_letter = false;
    for byte in cell_ref.bytes() {
        if byte.is_ascii_alphabetic() {
            saw_letter = true;
            let digit =
                usize::from(byte.to_ascii_uppercase().saturating_sub(b'A')).saturating_add(1);
            col = col.checked_mul(26)?.checked_add(digit)?;
        } else {
            break;
        }
    }
    if saw_letter && col > 0 {
        Some(col.saturating_sub(1))
    } else {
        None
    }
}

fn xlsx_shared_string_text_bounded(si_node: Node<'_, '_>, max_bytes: usize) -> (String, bool) {
    let mut out = String::new();
    let mut truncated = false;
    for node in si_node.descendants() {
        if node.is_element() && node.tag_name().name() == "t" {
            if let Some(text) = node.text() {
                let remaining = max_bytes.saturating_sub(out.len());
                if remaining == 0 {
                    if !text.is_empty() {
                        truncated = true;
                        break;
                    }
                    continue;
                }
                let (prefix, cut) = slice_utf8_prefix(text, remaining);
                out.push_str(prefix);
                if cut {
                    truncated = true;
                    break;
                }
            }
        }
    }
    (out, truncated)
}

fn parse_shared_strings_bounded(
    sst_xml: &str,
    max_total_bytes: usize,
) -> Result<Vec<String>, DocsError> {
    let sst_doc = parse_xml(sst_xml, "xl/sharedStrings.xml")?;
    let sst_root = sst_doc.root_element();
    if sst_root.tag_name().name() != "sst" {
        return Ok(Vec::new());
    }

    let mut shared_strings = Vec::new();
    let mut total_bytes = 0_usize;

    // Iterate ONLY direct `<si>` children of `<sst>` so nested `<si>` tags cannot cause
    // quadratic re-traversal amplification of a single large `<t>` payload.
    for node in sst_root
        .children()
        .filter(|child| child.is_element() && child.tag_name().name() == "si")
    {
        if shared_strings.len() >= MAX_XLSX_SHARED_STRINGS {
            return Err(DocsError::LimitExceeded(format!(
                "XLSX shared string table exceeds maximum entry cap ({MAX_XLSX_SHARED_STRINGS})"
            )));
        }
        let remaining = max_total_bytes.saturating_sub(total_bytes);
        let (text, cut) = xlsx_shared_string_text_bounded(node, remaining);
        if cut {
            return Err(DocsError::LimitExceeded(format!(
                "XLSX shared string table exceeds maximum byte cap ({max_total_bytes} bytes)"
            )));
        }
        total_bytes = total_bytes.saturating_add(text.len());
        shared_strings.push(text);
    }

    Ok(shared_strings)
}

fn xlsx_cell_text_bounded(
    cell: Node<'_, '_>,
    shared_strings: &[String],
    max_bytes: usize,
) -> (String, bool) {
    let cell_type = attr_local(cell, "t").unwrap_or("");
    let first_val = || {
        cell.children()
            .find(|child| child.is_element() && child.tag_name().name() == "v")
            .and_then(|node| node.text())
            .unwrap_or("")
    };

    match cell_type {
        "s" => {
            let idx = first_val().trim().parse::<usize>().ok();
            let raw = idx
                .and_then(|pos| shared_strings.get(pos))
                .map_or("", String::as_str);
            let trimmed = raw.trim();
            let (prefix, cut) = slice_utf8_prefix(trimmed, max_bytes);
            (prefix.to_owned(), cut)
        }
        "inlineStr" => cell
            .children()
            .find(|child| child.is_element() && child.tag_name().name() == "is")
            .map_or_else(
                || (String::new(), false),
                |inline| xlsx_shared_string_text_bounded(inline, max_bytes),
            ),
        "b" => {
            let label = if first_val().trim() == "1" {
                "TRUE"
            } else {
                "FALSE"
            };
            let (prefix, cut) = slice_utf8_prefix(label, max_bytes);
            (prefix.to_owned(), cut)
        }
        _ => {
            let trimmed = first_val().trim();
            let (prefix, cut) = slice_utf8_prefix(trimmed, max_bytes);
            (prefix.to_owned(), cut)
        }
    }
}

/// Convert raw `.xlsx` bytes to bounded Markdown tables (one `## Sheet` section per worksheet).
pub(crate) fn extract_xlsx_document(
    bytes: &[u8],
    options: &MarkitOptions,
) -> Result<MarkitDocument, DocsError> {
    let mut archive = ZipArchive::new(Cursor::new(bytes))
        .map_err(|err| DocsError::DocumentParse(format!("invalid xlsx archive: {err}")))?;
    let _members = prevalidate_zip_package(&mut archive, &options.decompression)?;
    let mut budget = DecompressionBudget::new(options.decompression);

    let metadata = read_core_metadata(&mut archive, &mut budget)?;

    let shared_strings = if let Some(sst_xml) =
        read_xml_text_part(&mut archive, "xl/sharedStrings.xml", &mut budget)?
    {
        let max_shared_bytes = usize::try_from(options.decompression.max_entry_bytes)
            .unwrap_or(MAX_XLSX_SHARED_STRINGS_BYTES)
            .min(MAX_XLSX_SHARED_STRINGS_BYTES);
        parse_shared_strings_bounded(&sst_xml, max_shared_bytes)?
    } else {
        Vec::new()
    };

    let workbook_xml = read_xml_text_part(&mut archive, "xl/workbook.xml", &mut budget)?
        .ok_or_else(|| {
            DocsError::DocumentParse("invalid XLSX: missing xl/workbook.xml".to_owned())
        })?;
    let workbook_doc = parse_xml(&workbook_xml, "xl/workbook.xml")?;
    let rels = read_relationships(&mut archive, "xl/_rels/workbook.xml.rels", &mut budget)?;

    let mut sections = Vec::new();
    let mut truncated = false;
    let mut sheets_rendered = 0_u32;
    let mut rendered_bytes = 0_usize;
    let output_budget = options.max_output_bytes;

    for sheet_node in workbook_doc
        .descendants()
        .filter(|node| node.is_element() && node.tag_name().name() == "sheet")
    {
        if rendered_bytes >= output_budget {
            truncated = true;
            break;
        }
        if usize::try_from(sheets_rendered).unwrap_or(usize::MAX) >= MAX_XLSX_SHEETS {
            truncated = true;
            break;
        }
        let sheet_name = attr_local(sheet_node, "name").unwrap_or("Sheet");
        let Some(rel_id) = attr_local(sheet_node, "id") else {
            continue;
        };
        let Some(target) = rels.get(rel_id) else {
            continue;
        };
        let sheet_path = resolve_ooxml_target("xl", target)?;
        let Some(sheet_xml) = read_xml_text_part(&mut archive, &sheet_path, &mut budget)? else {
            continue;
        };
        let sheet_doc = parse_xml(&sheet_xml, &sheet_path)?;

        let Some(sheet_data) = sheet_doc
            .descendants()
            .find(|node| node.is_element() && node.tag_name().name() == "sheetData")
        else {
            continue;
        };

        let header_overhead = sheet_name.len().saturating_add(7);
        if rendered_bytes.saturating_add(header_overhead) > output_budget {
            sections.push(format!("## {sheet_name}"));
            sheets_rendered = sheets_rendered.saturating_add(1);
            truncated = true;
            break;
        }

        let mut sheet_approx_bytes = rendered_bytes.saturating_add(header_overhead);
        let mut table_rows: Vec<Vec<String>> = Vec::new();
        let mut max_cols = 0_usize;

        for row_node in sheet_data
            .children()
            .filter(|node| node.is_element() && node.tag_name().name() == "row")
        {
            if table_rows.len() >= MAX_XLSX_ROWS_PER_SHEET || sheet_approx_bytes > output_budget {
                truncated = true;
                break;
            }
            let mut row_vals: Vec<String> = Vec::new();
            let mut row_budget_hit = false;
            for cell_node in row_node
                .children()
                .filter(|node| node.is_element() && node.tag_name().name() == "c")
            {
                let col_slot = attr_local(cell_node, "r").and_then(parse_xlsx_col_index);
                if let Some(col_idx) = col_slot {
                    if col_idx >= MAX_XLSX_COLS_PER_SHEET {
                        truncated = true;
                        continue;
                    }
                } else if row_vals.len() >= MAX_XLSX_COLS_PER_SHEET {
                    truncated = true;
                    continue;
                }

                let remaining = output_budget
                    .saturating_sub(sheet_approx_bytes)
                    .saturating_add(1);
                let (value, cell_cut) =
                    xlsx_cell_text_bounded(cell_node, &shared_strings, remaining);
                let cell_cost = value.len().saturating_add(3);
                if let Some(col_idx) = col_slot {
                    if row_vals.len() <= col_idx {
                        let added_empty = col_idx.saturating_sub(row_vals.len());
                        sheet_approx_bytes =
                            sheet_approx_bytes.saturating_add(added_empty.saturating_mul(3));
                        row_vals.resize(col_idx.saturating_add(1), String::new());
                    }
                    if let Some(slot) = row_vals.get_mut(col_idx) {
                        *slot = value;
                    }
                } else {
                    row_vals.push(value);
                }
                sheet_approx_bytes = sheet_approx_bytes.saturating_add(cell_cost);
                if cell_cut || sheet_approx_bytes > output_budget {
                    truncated = true;
                    row_budget_hit = true;
                    break;
                }
            }
            if row_vals.iter().all(|cell| cell.trim().is_empty()) {
                if row_budget_hit {
                    break;
                }
                continue;
            }
            max_cols = max_cols.max(row_vals.len());
            let padded_empty = max_cols.saturating_sub(row_vals.len());
            sheet_approx_bytes = sheet_approx_bytes
                .saturating_add(padded_empty.saturating_mul(3))
                .saturating_add(2);
            if table_rows.is_empty() {
                sheet_approx_bytes = sheet_approx_bytes.saturating_add(max_cols.saturating_mul(6));
            }
            table_rows.push(row_vals);
            if row_budget_hit {
                break;
            }
        }

        if !table_rows.is_empty() && max_cols > 0 {
            let remaining_for_sheet = output_budget
                .saturating_sub(rendered_bytes)
                .saturating_sub(header_overhead)
                .saturating_add(1);
            let (table_md, table_cut) =
                format_gfm_table_bounded(&table_rows, max_cols, remaining_for_sheet);
            truncated |= table_cut;
            let section = format!("## {sheet_name}\n\n{table_md}");
            rendered_bytes = rendered_bytes
                .saturating_add(section.len())
                .saturating_add(2);
            sections.push(section);
            sheets_rendered = sheets_rendered.saturating_add(1);
        }
    }

    let joined = sections.join("\n\n");
    let (markdown, cut) = truncate_utf8_bounded(joined, options.max_output_bytes);
    Ok(MarkitDocument {
        format: DocumentFormat::Xlsx,
        markdown,
        metadata,
        truncated: truncated || cut,
        pages_extracted: sheets_rendered,
        total_pages: Some(sheets_rendered),
    })
}
