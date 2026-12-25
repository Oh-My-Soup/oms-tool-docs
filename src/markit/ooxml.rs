//! Pure-Rust bounded OOXML (`.docx`, `.xlsx`, `.pptx`) to Markdown converters.
//!
//! Uses our bomb-safe and zip-slip-safe ZIP layer together with zero-unsafe `roxmltree`.

mod pptx;
mod xlsx;

use std::{collections::BTreeMap, io::Cursor};

use roxmltree::{Document as XmlDoc, Node};
use zip::ZipArchive;

pub(crate) use self::{pptx::extract_pptx_document, xlsx::extract_xlsx_document};
use crate::{
    archive::{
        safety::DecompressionBudget,
        zip_reader::{prevalidate_zip_package, read_zip_member_checked},
    },
    bounds::{DocumentFormat, truncate_utf8_bounded},
    error::DocsError,
    markit::{DocumentMetadata, MarkitDocument, MarkitOptions},
};

/// Maximum inline XML nesting depth permitted while traversing DOCX paragraphs (`CS-37`).
const MAX_DOCX_INLINE_DEPTH: usize = 64;

/// Maximum rows rendered per OOXML table across DOCX/PPTX (`CS-37`).
pub(super) const MAX_OOXML_TABLE_ROWS: usize = 5_000;

/// Maximum columns rendered per OOXML table across DOCX/XLSX/PPTX (`CS-37`).
pub(super) const MAX_OOXML_TABLE_COLS: usize = 256;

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

pub(super) fn read_xml_text_part(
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

pub(super) fn parse_xml<'doc>(text: &'doc str, part_path: &str) -> Result<XmlDoc<'doc>, DocsError> {
    XmlDoc::parse(text).map_err(|err| {
        DocsError::DocumentParse(format!("failed parsing XML part `{part_path}`: {err}"))
    })
}

pub(super) fn attr_local<'node>(node: Node<'node, '_>, local_name: &str) -> Option<&'node str> {
    node.attributes()
        .find(|attr| attr.name() == local_name)
        .map(|attr| attr.value())
}

pub(super) fn read_relationships(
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

pub(super) fn read_core_metadata(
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
pub(super) fn resolve_ooxml_target(base_dir: &str, target: &str) -> Result<String, DocsError> {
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

pub(super) fn slice_utf8_prefix(text: &str, max_bytes: usize) -> (&str, bool) {
    if text.len() <= max_bytes {
        return (text, false);
    }
    let mut cut = max_bytes;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut = cut.saturating_sub(1);
    }
    (text.get(..cut).unwrap_or(""), true)
}

pub(super) fn push_str_bounded(out: &mut String, text: &str, max_bytes: usize) -> bool {
    if text.is_empty() {
        return false;
    }
    let remaining = max_bytes.saturating_sub(out.len());
    if remaining == 0 {
        return true;
    }
    let (prefix, cut) = slice_utf8_prefix(text, remaining);
    out.push_str(prefix);
    cut
}

pub(super) fn format_gfm_table_bounded(
    rows: &[Vec<String>],
    col_count: usize,
    max_bytes: usize,
) -> (String, bool) {
    let effective_cols = col_count.min(MAX_OOXML_TABLE_COLS);
    if rows.is_empty() || effective_cols == 0 {
        return (String::new(), false);
    }
    let mut out = String::new();
    let mut truncated = col_count > effective_cols || rows.len() > MAX_OOXML_TABLE_ROWS;
    let cell_cap = max_bytes.saturating_add(1);

    for (row_idx, row) in rows.iter().take(MAX_OOXML_TABLE_ROWS).enumerate() {
        if out.len() > max_bytes {
            truncated = true;
            break;
        }
        if row_idx > 0 {
            out.push('\n');
        }
        out.push('|');
        for col_idx in 0..effective_cols {
            out.push(' ');
            if let Some(val) = row.get(col_idx) {
                let escaped = escape_md_cell(val);
                if push_str_bounded(&mut out, &escaped, cell_cap) {
                    truncated = true;
                    break;
                }
            }
            out.push_str(" |");
            if out.len() > max_bytes {
                truncated = true;
                break;
            }
        }
        if out.len() > max_bytes {
            truncated = true;
            break;
        }
        if row_idx == 0 {
            out.push('\n');
            out.push('|');
            for _ in 0..effective_cols {
                out.push_str(" --- |");
                if out.len() > max_bytes {
                    truncated = true;
                    break;
                }
            }
            if out.len() > max_bytes {
                truncated = true;
                break;
            }
        }
    }
    (out, truncated)
}

// ============================================================================
// DOCX -> Markdown
// ============================================================================

fn extract_docx_inline_text(
    node: Node<'_, '_>,
    rels: &BTreeMap<String, String>,
    out: &mut String,
    depth: usize,
    max_bytes: usize,
    truncated: &mut bool,
) -> Result<(), DocsError> {
    if depth >= MAX_DOCX_INLINE_DEPTH {
        return Err(DocsError::LimitExceeded(format!(
            "DOCX inline XML nesting depth exceeds limit ({MAX_DOCX_INLINE_DEPTH})"
        )));
    }
    for child in node.children() {
        if !child.is_element() {
            continue;
        }
        if out.len() >= max_bytes {
            *truncated = true;
            break;
        }
        match child.tag_name().name() {
            "t" => {
                if let Some(text) = child.text() {
                    if push_str_bounded(out, text, max_bytes) {
                        *truncated = true;
                        break;
                    }
                }
            }
            "tab" => {
                if push_str_bounded(out, "\t", max_bytes) {
                    *truncated = true;
                    break;
                }
            }
            "br" | "cr" => {
                if push_str_bounded(out, "\n", max_bytes) {
                    *truncated = true;
                    break;
                }
            }
            "hyperlink" => {
                let remaining = max_bytes.saturating_sub(out.len());
                let mut label = String::new();
                extract_docx_inline_text(
                    child,
                    rels,
                    &mut label,
                    depth.saturating_add(1),
                    remaining,
                    truncated,
                )?;
                let target = attr_local(child, "id").and_then(|rid| rels.get(rid));
                match target {
                    Some(href)
                        if (href.starts_with("http://")
                            || href.starts_with("https://")
                            || href.starts_with("mailto:"))
                            && !label.trim().is_empty() =>
                    {
                        let rendered = format!("[{}]({href})", label.trim());
                        if push_str_bounded(out, &rendered, max_bytes) {
                            *truncated = true;
                            break;
                        }
                    }
                    _ => {
                        if push_str_bounded(out, &label, max_bytes) {
                            *truncated = true;
                            break;
                        }
                    }
                }
            }
            "r" | "ins" | "smartTag" | "sdt" | "sdtContent" => {
                extract_docx_inline_text(
                    child,
                    rels,
                    out,
                    depth.saturating_add(1),
                    max_bytes,
                    truncated,
                )?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn docx_paragraph_markdown(
    para: Node<'_, '_>,
    rels: &BTreeMap<String, String>,
    max_bytes: usize,
) -> Result<Option<(String, bool)>, DocsError> {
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
    let mut truncated = false;
    extract_docx_inline_text(
        para,
        rels,
        &mut raw,
        0,
        max_bytes.saturating_add(1),
        &mut truncated,
    )?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    let formatted = if let Some(level) = heading_level {
        let hashes = "#".repeat(level);
        format!("{hashes} {trimmed}")
    } else if is_list_item {
        format!("- {trimmed}")
    } else {
        trimmed.to_owned()
    };
    Ok(Some((formatted, truncated)))
}

fn docx_table_markdown(
    table: Node<'_, '_>,
    rels: &BTreeMap<String, String>,
    max_bytes: usize,
) -> Result<Option<(String, bool)>, DocsError> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut max_cols = 0_usize;
    let mut approx_bytes = 0_usize;
    let mut truncated = false;

    for tr in table
        .children()
        .filter(|child| child.is_element() && child.tag_name().name() == "tr")
    {
        if rows.len() >= MAX_OOXML_TABLE_ROWS || approx_bytes > max_bytes {
            truncated = true;
            break;
        }
        let mut cells = Vec::new();
        let mut row_budget_hit = false;
        for tc in tr
            .children()
            .filter(|child| child.is_element() && child.tag_name().name() == "tc")
        {
            if cells.len() >= MAX_OOXML_TABLE_COLS {
                truncated = true;
                break;
            }
            let remaining_for_cell = max_bytes.saturating_sub(approx_bytes).saturating_add(1);
            let mut cell_text = String::new();
            let mut cell_cut = false;
            for para in tc
                .children()
                .filter(|child| child.is_element() && child.tag_name().name() == "p")
            {
                let mut para_text = String::new();
                let para_budget = remaining_for_cell
                    .saturating_sub(cell_text.len())
                    .saturating_add(1);
                extract_docx_inline_text(
                    para,
                    rels,
                    &mut para_text,
                    0,
                    para_budget,
                    &mut cell_cut,
                )?;
                let trimmed = para_text.trim();
                if !trimmed.is_empty() {
                    if !cell_text.is_empty()
                        && push_str_bounded(&mut cell_text, " ", remaining_for_cell)
                    {
                        cell_cut = true;
                        break;
                    }
                    if push_str_bounded(&mut cell_text, trimmed, remaining_for_cell) {
                        cell_cut = true;
                        break;
                    }
                }
                if cell_cut {
                    break;
                }
            }
            approx_bytes = approx_bytes.saturating_add(cell_text.len().saturating_add(3));
            cells.push(cell_text);
            if cell_cut || approx_bytes > max_bytes {
                truncated = true;
                row_budget_hit = true;
                break;
            }
        }
        max_cols = max_cols.max(cells.len());
        let padded_empty = max_cols.saturating_sub(cells.len());
        approx_bytes = approx_bytes
            .saturating_add(padded_empty.saturating_mul(3))
            .saturating_add(2);
        if rows.is_empty() {
            approx_bytes = approx_bytes.saturating_add(max_cols.saturating_mul(6));
        }
        rows.push(cells);
        if row_budget_hit || approx_bytes > max_bytes {
            truncated = true;
            break;
        }
    }

    if rows.is_empty() || max_cols == 0 {
        return Ok(None);
    }
    let (table_md, table_cut) = format_gfm_table_bounded(&rows, max_cols, max_bytes);
    Ok(Some((table_md, truncated || table_cut)))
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
        let remaining = options
            .max_output_bytes
            .saturating_sub(approx_bytes)
            .saturating_add(1);
        match child.tag_name().name() {
            "p" => {
                if let Some((para_md, para_cut)) = docx_paragraph_markdown(child, &rels, remaining)?
                {
                    approx_bytes = approx_bytes.saturating_add(para_md.len()).saturating_add(2);
                    blocks.push(para_md);
                    early_truncated |= para_cut;
                }
            }
            "tbl" => {
                if let Some((table_md, table_cut)) = docx_table_markdown(child, &rels, remaining)? {
                    approx_bytes = approx_bytes
                        .saturating_add(table_md.len())
                        .saturating_add(2);
                    blocks.push(table_md);
                    early_truncated |= table_cut;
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
