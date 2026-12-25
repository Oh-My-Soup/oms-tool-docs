//! Pure-Rust bounded OOXML (`.docx`, `.xlsx`, `.pptx`) to Markdown converters.
//!
//! Uses our bomb-safe and zip-slip-safe ZIP layer together with zero-unsafe `roxmltree`.

use std::{collections::BTreeMap, io::Cursor};

use roxmltree::{Document as XmlDoc, Node};
use zip::ZipArchive;

use crate::{
    archive::{
        safety::DecompressionBudget,
        zip_reader::{prevalidate_zip_package, read_zip_member_checked},
    },
    bounds::{DocumentFormat, truncate_utf8_bounded},
    error::DocsError,
    markit::{DocumentMetadata, MarkitDocument, MarkitOptions},
};

/// Maximum sheets rendered from a single `.xlsx` workbook (`CS-37`).
const MAX_XLSX_SHEETS: usize = 64;

/// Maximum rows rendered per `.xlsx` sheet (`CS-37`).
const MAX_XLSX_ROWS_PER_SHEET: usize = 5_000;

/// Maximum columns rendered per `.xlsx` sheet (`CS-37`).
const MAX_XLSX_COLS_PER_SHEET: usize = 256;

/// Maximum slides rendered from a single `.pptx` deck (`CS-37`).
const MAX_PPTX_SLIDES: usize = 256;

/// Detect whether raw ZIP bytes correspond to an OOXML `.docx`, `.xlsx`, or `.pptx` package.
pub(crate) fn detect_ooxml_format(bytes: &[u8]) -> Option<DocumentFormat> {
    if !bytes.starts_with(b"PK\x03\x04") {
        return None;
    }
    let mut archive = ZipArchive::new(Cursor::new(bytes)).ok()?;
    for idx in 0..archive.len().min(512) {
        let Ok(entry) = archive.by_index_raw(idx) else {
            continue;
        };
        let name = entry.name();
        if name == "word/document.xml" {
            return Some(DocumentFormat::Docx);
        }
        if name == "xl/workbook.xml" {
            return Some(DocumentFormat::Xlsx);
        }
        if name == "ppt/presentation.xml" {
            return Some(DocumentFormat::Pptx);
        }
    }
    None
}

fn read_xml_text_part(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    part_path: &str,
    budget: &mut DecompressionBudget,
) -> Result<Option<String>, DocsError> {
    let Some(bytes) = read_zip_member_checked(archive, part_path, budget)? else {
        return Ok(None);
    };
    let text = String::from_utf8(bytes).map_err(|err| {
        DocsError::DocumentParse(format!(
            "OOXML part `{part_path}` is not valid UTF-8: {err}"
        ))
    })?;
    Ok(Some(text))
}

fn parse_xml<'doc>(text: &'doc str, part_path: &str) -> Result<XmlDoc<'doc>, DocsError> {
    XmlDoc::parse(text).map_err(|err| {
        DocsError::DocumentParse(format!("failed parsing XML part `{part_path}`: {err}"))
    })
}

fn attr_local<'node>(node: Node<'node, '_>, local_name: &str) -> Option<&'node str> {
    node.attributes()
        .find(|attr| attr.name() == local_name)
        .map(|attr| attr.value())
}

fn read_relationships(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    rels_path: &str,
    budget: &mut DecompressionBudget,
) -> Result<BTreeMap<String, String>, DocsError> {
    let mut map = BTreeMap::new();
    let Some(xml_text) = read_xml_text_part(archive, rels_path, budget)? else {
        return Ok(map);
    };
    let doc = parse_xml(&xml_text, rels_path)?;
    for node in doc.descendants() {
        if node.is_element() && node.tag_name().name() == "Relationship" {
            if let (Some(rel_id), Some(target)) =
                (attr_local(node, "Id"), attr_local(node, "Target"))
            {
                map.insert(rel_id.to_owned(), target.to_owned());
            }
        }
    }
    Ok(map)
}

fn read_core_metadata(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    budget: &mut DecompressionBudget,
) -> Result<DocumentMetadata, DocsError> {
    let mut meta = DocumentMetadata::default();
    let Some(xml_text) = read_xml_text_part(archive, "docProps/core.xml", budget)? else {
        return Ok(meta);
    };
    let Ok(doc) = parse_xml(&xml_text, "docProps/core.xml") else {
        return Ok(meta);
    };
    for node in doc.descendants().filter(Node::is_element) {
        let text = node.text().map(str::trim).filter(|val| !val.is_empty());
        match node.tag_name().name() {
            "title" => meta.title = text.map(str::to_owned),
            "creator" => meta.author = text.map(str::to_owned),
            "subject" => meta.subject = text.map(str::to_owned),
            _ => {}
        }
    }
    Ok(meta)
}

/// Resolve an OOXML relationship `target` relative to `base_dir` (e.g. `"xl"` or `"ppt/slides"`),
/// failing closed on traversal past package root.
fn resolve_ooxml_target(base_dir: &str, target: &str) -> Result<String, DocsError> {
    if target.contains('\\') || target.contains('\0') {
        return Err(DocsError::ZipSlip(
            "OOXML relationship target contains forbidden characters".to_owned(),
        ));
    }
    let mut parts: Vec<&str> = if target.starts_with('/') {
        Vec::new()
    } else {
        base_dir.split('/').filter(|seg| !seg.is_empty()).collect()
    };

    for seg in target.trim_start_matches('/').split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if parts.pop().is_none() {
                return Err(DocsError::ZipSlip(
                    "OOXML relationship target escapes package root".to_owned(),
                ));
            }
        } else {
            parts.push(seg);
        }
    }

    if parts.is_empty() {
        return Err(DocsError::ZipSlip(
            "OOXML relationship target resolved to empty path".to_owned(),
        ));
    }
    Ok(parts.join("/"))
}

fn escape_md_cell(raw: &str) -> String {
    raw.replace('\r', "")
        .replace('\n', " ")
        .replace('|', "\\|")
        .trim()
        .to_owned()
}

fn slice_utf8_prefix(text: &str, max_bytes: usize) -> (&str, bool) {
    if text.len() <= max_bytes {
        return (text, false);
    }
    let mut cut = max_bytes;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut = cut.saturating_sub(1);
    }
    (text.get(..cut).unwrap_or(""), true)
}

fn format_gfm_table(rows: &[Vec<String>], col_count: usize) -> String {
    format_gfm_table_bounded(rows, col_count, usize::MAX).0
}

fn format_gfm_table_bounded(
    rows: &[Vec<String>],
    col_count: usize,
    max_bytes: usize,
) -> (String, bool) {
    if rows.is_empty() || col_count == 0 {
        return (String::new(), false);
    }
    let mut out = String::new();
    let mut truncated = false;
    for (row_idx, row) in rows.iter().enumerate() {
        if out.len() > max_bytes {
            truncated = true;
            break;
        }
        if row_idx > 0 {
            out.push('\n');
        }
        out.push('|');
        for col_idx in 0..col_count {
            out.push(' ');
            if let Some(val) = row.get(col_idx) {
                let escaped = escape_md_cell(val);
                out.push_str(&escaped);
            }
            out.push_str(" |");
            if out.len() > max_bytes {
                truncated = true;
                break;
            }
        }
        if truncated {
            break;
        }
        if row_idx == 0 {
            out.push('\n');
            let sep = vec!["---"; col_count].join(" | ");
            out.push_str("| ");
            out.push_str(&sep);
            out.push_str(" |");
        }
    }
    (out, truncated)
}

// ============================================================================
// DOCX -> Markdown
// ============================================================================

fn extract_docx_inline_text(node: Node<'_, '_>, rels: &BTreeMap<String, String>, out: &mut String) {
    for child in node.children() {
        if !child.is_element() {
            continue;
        }
        match child.tag_name().name() {
            "t" => {
                if let Some(text) = child.text() {
                    out.push_str(text);
                }
            }
            "tab" => out.push('\t'),
            "br" | "cr" => out.push('\n'),
            "hyperlink" => {
                let mut label = String::new();
                extract_docx_inline_text(child, rels, &mut label);
                let target = attr_local(child, "id").and_then(|rid| rels.get(rid));
                match target {
                    Some(href)
                        if (href.starts_with("http://")
                            || href.starts_with("https://")
                            || href.starts_with("mailto:"))
                            && !label.trim().is_empty() =>
                    {
                        out.push('[');
                        out.push_str(label.trim());
                        out.push_str("](");
                        out.push_str(href);
                        out.push(')');
                    }
                    _ => out.push_str(&label),
                }
            }
            "r" | "ins" | "smartTag" | "sdt" | "sdtContent" => {
                extract_docx_inline_text(child, rels, out);
            }
            _ => {}
        }
    }
}

fn docx_paragraph_markdown(para: Node<'_, '_>, rels: &BTreeMap<String, String>) -> Option<String> {
    let mut heading_level: Option<usize> = None;
    let mut is_list_item = false;

    if let Some(ppr) = para
        .children()
        .find(|child| child.is_element() && child.tag_name().name() == "pPr")
    {
        for prop in ppr.children().filter(Node::is_element) {
            match prop.tag_name().name() {
                "pStyle" => {
                    if let Some(val) = attr_local(prop, "val") {
                        let lower = val.to_ascii_lowercase();
                        if lower == "title" {
                            heading_level = Some(1);
                        } else if lower == "subtitle" {
                            heading_level = Some(2);
                        } else if let Some(rest) = lower.strip_prefix("heading") {
                            if let Ok(level) = rest.trim().parse::<usize>() {
                                heading_level = Some(level.clamp(1, 6));
                            }
                        }
                    }
                }
                "numPr" => {
                    is_list_item = true;
                }
                _ => {}
            }
        }
    }

    let mut raw = String::new();
    extract_docx_inline_text(para, rels, &mut raw);
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Some(level) = heading_level {
        let hashes = "#".repeat(level);
        Some(format!("{hashes} {trimmed}"))
    } else if is_list_item {
        Some(format!("- {trimmed}"))
    } else {
        Some(trimmed.to_owned())
    }
}

fn docx_table_markdown(table: Node<'_, '_>, rels: &BTreeMap<String, String>) -> Option<String> {
    let mut rows = Vec::new();
    let mut max_cols = 0_usize;

    for tr in table
        .children()
        .filter(|child| child.is_element() && child.tag_name().name() == "tr")
    {
        let mut cells = Vec::new();
        for tc in tr
            .children()
            .filter(|child| child.is_element() && child.tag_name().name() == "tc")
        {
            let mut cell_parts = Vec::new();
            for para in tc
                .children()
                .filter(|child| child.is_element() && child.tag_name().name() == "p")
            {
                let mut text = String::new();
                extract_docx_inline_text(para, rels, &mut text);
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    cell_parts.push(trimmed.to_owned());
                }
            }
            cells.push(cell_parts.join(" "));
        }
        max_cols = max_cols.max(cells.len());
        rows.push(cells);
    }

    if rows.is_empty() || max_cols == 0 {
        None
    } else {
        Some(format_gfm_table(&rows, max_cols))
    }
}

/// Convert raw `.docx` bytes to bounded Markdown with metadata.
pub(crate) fn extract_docx_document(
    bytes: &[u8],
    options: &MarkitOptions,
) -> Result<MarkitDocument, DocsError> {
    let mut archive = ZipArchive::new(Cursor::new(bytes))
        .map_err(|err| DocsError::DocumentParse(format!("invalid docx archive: {err}")))?;
    let _members = prevalidate_zip_package(&mut archive, &options.decompression)?;
    let mut budget = DecompressionBudget::new(options.decompression);

    let metadata = read_core_metadata(&mut archive, &mut budget)?;
    let rels = read_relationships(&mut archive, "word/_rels/document.xml.rels", &mut budget)?;
    let doc_xml =
        read_xml_text_part(&mut archive, "word/document.xml", &mut budget)?.ok_or_else(|| {
            DocsError::DocumentParse("invalid DOCX: missing word/document.xml".to_owned())
        })?;
    let xml_doc = parse_xml(&doc_xml, "word/document.xml")?;

    let body = xml_doc
        .descendants()
        .find(|node| node.is_element() && node.tag_name().name() == "body")
        .ok_or_else(|| DocsError::DocumentParse("invalid DOCX: missing <w:body>".to_owned()))?;

    let mut blocks = Vec::new();
    let mut approx_bytes = 0_usize;
    let mut early_truncated = false;
    for child in body.children().filter(Node::is_element) {
        if approx_bytes > options.max_output_bytes {
            early_truncated = true;
            break;
        }
        match child.tag_name().name() {
            "p" => {
                if let Some(para_md) = docx_paragraph_markdown(child, &rels) {
                    approx_bytes = approx_bytes.saturating_add(para_md.len()).saturating_add(2);
                    blocks.push(para_md);
                }
            }
            "tbl" => {
                if let Some(table_md) = docx_table_markdown(child, &rels) {
                    approx_bytes = approx_bytes
                        .saturating_add(table_md.len())
                        .saturating_add(2);
                    blocks.push(table_md);
                }
            }
            _ => {}
        }
    }

    let joined = blocks.join("\n\n");
    let (markdown, cut) = truncate_utf8_bounded(joined, options.max_output_bytes);
    Ok(MarkitDocument {
        format: DocumentFormat::Docx,
        markdown,
        metadata,
        truncated: early_truncated || cut,
        pages_extracted: 1,
        total_pages: None,
    })
}

// ============================================================================
// XLSX -> Markdown
// ============================================================================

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

fn xlsx_shared_string_text(si_node: Node<'_, '_>) -> String {
    let mut out = String::new();
    for node in si_node.descendants() {
        if node.is_element() && node.tag_name().name() == "t" {
            if let Some(text) = node.text() {
                out.push_str(text);
            }
        }
    }
    out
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

    let mut shared_strings = Vec::new();
    if let Some(sst_xml) = read_xml_text_part(&mut archive, "xl/sharedStrings.xml", &mut budget)? {
        let sst_doc = parse_xml(&sst_xml, "xl/sharedStrings.xml")?;
        for node in sst_doc.descendants() {
            if node.is_element() && node.tag_name().name() == "si" {
                shared_strings.push(xlsx_shared_string_text(node));
            }
        }
    }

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

// ============================================================================
// PPTX -> Markdown
// ============================================================================

fn extract_drawing_shape_text(shape: Node<'_, '_>) -> String {
    let mut lines = Vec::new();
    for tx_body in shape
        .children()
        .filter(|child| child.is_element() && child.tag_name().name() == "txBody")
    {
        for para in tx_body
            .children()
            .filter(|child| child.is_element() && child.tag_name().name() == "p")
        {
            let mut line = String::new();
            for node in para.descendants() {
                if node.is_element() && node.tag_name().name() == "t" {
                    if let Some(text) = node.text() {
                        line.push_str(text);
                    }
                }
            }
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                lines.push(trimmed.to_owned());
            }
        }
    }
    lines.join("\n")
}

fn extract_drawing_table(frame: Node<'_, '_>) -> Option<String> {
    let tbl = frame
        .descendants()
        .find(|node| node.is_element() && node.tag_name().name() == "tbl")?;
    let mut rows = Vec::new();
    let mut max_cols = 0_usize;

    for tr in tbl
        .children()
        .filter(|child| child.is_element() && child.tag_name().name() == "tr")
    {
        let mut cells = Vec::new();
        for tc in tr
            .children()
            .filter(|child| child.is_element() && child.tag_name().name() == "tc")
        {
            let mut parts = Vec::new();
            for node in tc.descendants() {
                if node.is_element() && node.tag_name().name() == "t" {
                    if let Some(text) = node.text() {
                        let trimmed = text.trim();
                        if !trimmed.is_empty() {
                            parts.push(trimmed.to_owned());
                        }
                    }
                }
            }
            cells.push(parts.join(" "));
        }
        max_cols = max_cols.max(cells.len());
        rows.push(cells);
    }

    if rows.is_empty() || max_cols == 0 {
        None
    } else {
        Some(format_gfm_table(&rows, max_cols))
    }
}

/// Convert raw `.pptx` bytes to bounded Markdown slides (with tables and speaker notes).
pub(crate) fn extract_pptx_document(
    bytes: &[u8],
    options: &MarkitOptions,
) -> Result<MarkitDocument, DocsError> {
    let mut archive = ZipArchive::new(Cursor::new(bytes))
        .map_err(|err| DocsError::DocumentParse(format!("invalid pptx archive: {err}")))?;
    let all_members = prevalidate_zip_package(&mut archive, &options.decompression)?;
    let mut budget = DecompressionBudget::new(options.decompression);

    let metadata = read_core_metadata(&mut archive, &mut budget)?;
    let pres_xml = read_xml_text_part(&mut archive, "ppt/presentation.xml", &mut budget)?
        .ok_or_else(|| {
            DocsError::DocumentParse("invalid PPTX: missing ppt/presentation.xml".to_owned())
        })?;
    let pres_doc = parse_xml(&pres_xml, "ppt/presentation.xml")?;
    let rels = read_relationships(&mut archive, "ppt/_rels/presentation.xml.rels", &mut budget)?;

    let mut slide_paths = Vec::new();
    for sld_id in pres_doc
        .descendants()
        .filter(|node| node.is_element() && node.tag_name().name() == "sldId")
    {
        if let Some(target) = attr_local(sld_id, "id").and_then(|rid| rels.get(rid)) {
            slide_paths.push(resolve_ooxml_target("ppt", target)?);
        }
    }

    if slide_paths.is_empty() {
        let mut numbered: Vec<(u32, String)> = all_members
            .iter()
            .filter_map(|member| {
                let rest = member.strip_prefix("ppt/slides/slide")?;
                let num_str = rest.strip_suffix(".xml")?;
                let num = num_str.parse::<u32>().ok()?;
                Some((num, member.clone()))
            })
            .collect();
        numbered.sort_by_key(|(num, _)| *num);
        slide_paths = numbered.into_iter().map(|(_, path)| path).collect();
    }

    let total_slides = u32::try_from(slide_paths.len()).unwrap_or(u32::MAX);
    let mut sections = Vec::new();
    let mut truncated = slide_paths.len() > MAX_PPTX_SLIDES;
    let mut slides_extracted = 0_u32;
    let mut rendered_bytes = 0_usize;

    for (slide_idx, slide_path) in slide_paths.iter().take(MAX_PPTX_SLIDES).enumerate() {
        if rendered_bytes > options.max_output_bytes {
            truncated = true;
            break;
        }
        let Some(slide_xml) = read_xml_text_part(&mut archive, slide_path, &mut budget)? else {
            continue;
        };
        let slide_doc = parse_xml(&slide_xml, slide_path)?;
        let Some(sp_tree) = slide_doc
            .descendants()
            .find(|node| node.is_element() && node.tag_name().name() == "spTree")
        else {
            continue;
        };

        let slide_num = slide_idx.saturating_add(1);
        let mut slide_lines = vec![format!("<!-- Slide {slide_num} -->")];
        let mut has_title = false;

        for child in sp_tree.children().filter(Node::is_element) {
            match child.tag_name().name() {
                "sp" => {
                    let text = extract_drawing_shape_text(child);
                    if !text.is_empty() {
                        if has_title {
                            slide_lines.push(text);
                        } else {
                            slide_lines.push(format!("# {text}"));
                            has_title = true;
                        }
                    }
                }
                "graphicFrame" => {
                    if let Some(table_md) = extract_drawing_table(child) {
                        slide_lines.push(table_md);
                    }
                }
                "pic" => {
                    slide_lines.push(format!("<!-- image (slide {slide_num}) -->"));
                }
                _ => {}
            }
        }

        let notes_path = slide_path.replace("slides/slide", "notesSlides/notesSlide");
        if notes_path != *slide_path {
            if let Some(notes_xml) = read_xml_text_part(&mut archive, &notes_path, &mut budget)? {
                if let Ok(notes_doc) = parse_xml(&notes_xml, &notes_path) {
                    if let Some(notes_tree) = notes_doc
                        .descendants()
                        .find(|node| node.is_element() && node.tag_name().name() == "spTree")
                    {
                        let mut note_parts = Vec::new();
                        for shape in notes_tree
                            .children()
                            .filter(|node| node.is_element() && node.tag_name().name() == "sp")
                        {
                            let is_slide_img = shape.descendants().any(|node| {
                                node.is_element()
                                    && node.tag_name().name() == "ph"
                                    && attr_local(node, "type") == Some("sldImg")
                            });
                            if is_slide_img {
                                continue;
                            }
                            let text = extract_drawing_shape_text(shape);
                            if !text.is_empty() {
                                note_parts.push(text);
                            }
                        }
                        if !note_parts.is_empty() {
                            slide_lines.push(format!("### Notes\n{}", note_parts.join("\n")));
                        }
                    }
                }
            }
        }

        let slide_section = slide_lines.join("\n");
        rendered_bytes = rendered_bytes
            .saturating_add(slide_section.len())
            .saturating_add(2);
        sections.push(slide_section);
        slides_extracted = slides_extracted.saturating_add(1);
    }

    let joined = sections.join("\n\n");
    let (markdown, cut) = truncate_utf8_bounded(joined, options.max_output_bytes);
    truncated |= cut;

    Ok(MarkitDocument {
        format: DocumentFormat::Pptx,
        markdown,
        metadata,
        truncated,
        pages_extracted: slides_extracted,
        total_pages: Some(total_slides),
    })
}
