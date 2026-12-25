//! Pure-Rust bounded OOXML `.pptx` presentation to Markdown converter (`CS-37`).

use std::io::Cursor;

use roxmltree::Node;
use zip::ZipArchive;

use super::{
    MAX_OOXML_TABLE_COLS, MAX_OOXML_TABLE_ROWS, attr_local, format_gfm_table_bounded, parse_xml,
    push_str_bounded, read_core_metadata, read_relationships, read_xml_text_part,
    resolve_ooxml_target,
};
use crate::{
    archive::{safety::DecompressionBudget, zip_reader::prevalidate_zip_package},
    bounds::{DocumentFormat, truncate_utf8_bounded},
    error::DocsError,
    markit::{MarkitDocument, MarkitOptions},
};

/// Maximum slides rendered from a single `.pptx` deck (`CS-37`).
const MAX_PPTX_SLIDES: usize = 256;

fn extract_drawing_shape_text(shape: Node<'_, '_>, max_bytes: usize) -> (String, bool) {
    let mut lines = Vec::new();
    let mut total_bytes = 0_usize;
    let mut truncated = false;

    for tx_body in shape
        .children()
        .filter(|child| child.is_element() && child.tag_name().name() == "txBody")
    {
        for para in tx_body
            .children()
            .filter(|child| child.is_element() && child.tag_name().name() == "p")
        {
            if total_bytes > max_bytes {
                truncated = true;
                break;
            }
            let remaining = max_bytes.saturating_sub(total_bytes).saturating_add(1);
            let mut line = String::new();
            for node in para.descendants() {
                if node.is_element() && node.tag_name().name() == "t" {
                    if let Some(text) = node.text() {
                        if push_str_bounded(&mut line, text, remaining) {
                            truncated = true;
                            break;
                        }
                    }
                }
            }
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                total_bytes = total_bytes.saturating_add(trimmed.len()).saturating_add(1);
                lines.push(trimmed.to_owned());
            }
            if truncated {
                break;
            }
        }
        if truncated {
            break;
        }
    }
    (lines.join("\n"), truncated)
}

fn extract_drawing_table(frame: Node<'_, '_>, max_bytes: usize) -> Option<(String, bool)> {
    let tbl = frame
        .descendants()
        .find(|node| node.is_element() && node.tag_name().name() == "tbl")?;
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut max_cols = 0_usize;
    let mut approx_bytes = 0_usize;
    let mut truncated = false;

    for tr in tbl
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
            for node in tc.descendants() {
                if node.is_element() && node.tag_name().name() == "t" {
                    if let Some(text) = node.text() {
                        let trimmed = text.trim();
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
                    }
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
        None
    } else {
        let (table_md, table_cut) = format_gfm_table_bounded(&rows, max_cols, max_bytes);
        Some((table_md, truncated || table_cut))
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
        let slide_header = format!("<!-- Slide {slide_num} -->");
        let mut slide_bytes = rendered_bytes.saturating_add(slide_header.len());
        let mut slide_lines = vec![slide_header];
        let mut has_title = false;

        for child in sp_tree.children().filter(Node::is_element) {
            if slide_bytes > options.max_output_bytes {
                truncated = true;
                break;
            }
            let remaining = options
                .max_output_bytes
                .saturating_sub(slide_bytes)
                .saturating_add(1);
            match child.tag_name().name() {
                "sp" => {
                    let (text, shape_cut) = extract_drawing_shape_text(child, remaining);
                    truncated |= shape_cut;
                    if !text.is_empty() {
                        let line = if has_title {
                            text
                        } else {
                            has_title = true;
                            format!("# {text}")
                        };
                        slide_bytes = slide_bytes.saturating_add(line.len()).saturating_add(1);
                        slide_lines.push(line);
                    }
                }
                "graphicFrame" => {
                    if let Some((table_md, table_cut)) = extract_drawing_table(child, remaining) {
                        truncated |= table_cut;
                        slide_bytes = slide_bytes.saturating_add(table_md.len()).saturating_add(1);
                        slide_lines.push(table_md);
                    }
                }
                "pic" => {
                    let line = format!("<!-- image (slide {slide_num}) -->");
                    slide_bytes = slide_bytes.saturating_add(line.len()).saturating_add(1);
                    slide_lines.push(line);
                }
                _ => {}
            }
        }

        let notes_path = slide_path.replace("slides/slide", "notesSlides/notesSlide");
        if slide_bytes <= options.max_output_bytes && notes_path != *slide_path {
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
                            if slide_bytes > options.max_output_bytes {
                                truncated = true;
                                break;
                            }
                            let is_slide_img = shape.descendants().any(|node| {
                                node.is_element()
                                    && node.tag_name().name() == "ph"
                                    && attr_local(node, "type") == Some("sldImg")
                            });
                            if is_slide_img {
                                continue;
                            }
                            let remaining = options
                                .max_output_bytes
                                .saturating_sub(slide_bytes)
                                .saturating_add(1);
                            let (text, note_cut) = extract_drawing_shape_text(shape, remaining);
                            truncated |= note_cut;
                            if !text.is_empty() {
                                slide_bytes =
                                    slide_bytes.saturating_add(text.len()).saturating_add(1);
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
