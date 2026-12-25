//! Pure-Rust bounded HTML, CSV, and TSV to Markdown converters.

use csv::ReaderBuilder;

use crate::{
    bounds::{DocumentFormat, truncate_utf8_bounded},
    error::DocsError,
    markit::{DocumentMetadata, MarkitDocument, MarkitOptions},
};

/// Maximum CSV/TSV rows rendered to Markdown (`CS-37`).
const MAX_TABULAR_ROWS: usize = 5_000;

/// Maximum CSV/TSV columns rendered to Markdown (`CS-37`).
const MAX_TABULAR_COLS: usize = 256;

/// Maximum HTML tags processed in a single conversion pass (`CS-37`).
const MAX_HTML_TOKENS: usize = 200_000;

/// Maximum `<title>` metadata bytes buffered during HTML conversion (`CS-37`).
const MAX_HTML_TITLE_BYTES: usize = 1_024;

fn push_str_bounded(out: &mut String, text: &str, max_bytes: usize) -> bool {
    if text.is_empty() {
        return false;
    }
    let remaining = max_bytes.saturating_sub(out.len());
    if remaining == 0 {
        return true;
    }
    if text.len() <= remaining {
        out.push_str(text);
        return false;
    }
    let mut cut = remaining;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut = cut.saturating_sub(1);
    }
    out.push_str(text.get(..cut).unwrap_or(""));
    true
}

/// Decode common named and numeric (`&#...;`, `&#x...;`) HTML entities safely.
pub fn decode_html_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut idx = 0_usize;

    while idx < bytes.len() {
        if bytes.get(idx) == Some(&b'&') {
            let max_scan = idx.saturating_add(16).min(bytes.len());
            if let Some(rel_semi) = bytes
                .get(idx.saturating_add(1)..max_scan)
                .and_then(|window| window.iter().position(|byte| *byte == b';'))
            {
                let entity_start = idx.saturating_add(1);
                let entity_end = entity_start.saturating_add(rel_semi);
                if let Some(entity) = input.get(entity_start..entity_end) {
                    if let Some(decoded) = decode_single_entity(entity) {
                        out.push_str(&decoded);
                        idx = entity_end.saturating_add(1);
                        continue;
                    }
                }
            }
        }
        if let Some(ch) = input.get(idx..).and_then(|rest| rest.chars().next()) {
            out.push(ch);
            idx = idx.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    out
}

fn decode_single_entity(entity: &str) -> Option<String> {
    if let Some(hex_digits) = entity
        .strip_prefix("#x")
        .or_else(|| entity.strip_prefix("#X"))
    {
        let code_point = u32::from_str_radix(hex_digits, 16).ok()?;
        let ch = char::from_u32(code_point)?;
        return Some(ch.to_string());
    }
    if let Some(dec_digits) = entity.strip_prefix('#') {
        let code_point = dec_digits.parse::<u32>().ok()?;
        let ch = char::from_u32(code_point)?;
        return Some(ch.to_string());
    }
    let mapped = match entity {
        "amp" => "&",
        "lt" => "<",
        "gt" => ">",
        "quot" => "\"",
        "apos" | "rsquo" | "lsquo" => "'",
        "nbsp" => " ",
        "mdash" => "—",
        "ndash" => "–",
        "hellip" => "...",
        "copy" => "©",
        _ => return None,
    };
    Some(mapped.to_owned())
}

fn extract_tag_attr(raw_tag: &str, attr_name: &str) -> Option<String> {
    let lower = raw_tag.to_ascii_lowercase();
    let needle = format!("{attr_name}=");
    let pos = lower.find(&needle)?;
    let value_start = pos.saturating_add(needle.len());
    let rest = raw_tag.get(value_start..)?.trim_start();
    if let Some(inner) = rest.strip_prefix('"') {
        let end = inner.find('"')?;
        return inner.get(..end).map(decode_html_entities);
    }
    if let Some(inner) = rest.strip_prefix('\'') {
        let end = inner.find('\'')?;
        return inner.get(..end).map(decode_html_entities);
    }
    let end = rest
        .find(|ch: char| ch.is_ascii_whitespace() || ch == '>' || ch == '/')
        .unwrap_or(rest.len());
    rest.get(..end).map(decode_html_entities)
}

fn is_safe_markdown_href(href: &str) -> bool {
    let trimmed = href.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    !(lower.starts_with("javascript:")
        || lower.starts_with("vbscript:")
        || lower.starts_with("data:"))
}

fn flush_table(rows: &mut Vec<Vec<String>>, out: &mut String, max_output_bytes: usize) -> bool {
    if rows.is_empty() {
        return false;
    }
    let raw_col_count = rows.iter().map(Vec::len).max().unwrap_or(0);
    let col_count = raw_col_count.min(MAX_TABULAR_COLS);
    if col_count == 0 {
        rows.clear();
        return false;
    }
    let mut truncated = raw_col_count > col_count || rows.len() > MAX_TABULAR_ROWS;
    let byte_cap = max_output_bytes.saturating_add(1);
    if !out.ends_with("\n\n") && !out.is_empty() {
        out.push_str("\n\n");
    }
    for (row_idx, row) in rows.iter().take(MAX_TABULAR_ROWS).enumerate() {
        if out.len() > max_output_bytes {
            truncated = true;
            break;
        }
        out.push('|');
        for col_idx in 0..col_count {
            out.push(' ');
            if let Some(val) = row.get(col_idx) {
                let escaped = val.replace('\r', "").replace('\n', " ").replace('|', "\\|");
                let trimmed = escaped.trim();
                if push_str_bounded(out, trimmed, byte_cap) {
                    truncated = true;
                    break;
                }
            }
            out.push_str(" |");
            if out.len() > max_output_bytes {
                truncated = true;
                break;
            }
        }
        out.push('\n');
        if out.len() > max_output_bytes {
            truncated = true;
            break;
        }
        if row_idx == 0 {
            out.push('|');
            for _ in 0..col_count {
                out.push_str(" --- |");
                if out.len() > max_output_bytes {
                    truncated = true;
                    break;
                }
            }
            out.push('\n');
            if out.len() > max_output_bytes {
                truncated = true;
                break;
            }
        }
    }
    out.push('\n');
    rows.clear();
    truncated
}

fn finish_html_table_cell(
    current_cell: &mut Option<String>,
    current_row: &mut Vec<String>,
    table_approx_bytes: &mut usize,
    truncated: &mut bool,
) {
    if let Some(cell) = current_cell.take() {
        if current_row.len() < MAX_TABULAR_COLS {
            *table_approx_bytes = table_approx_bytes.saturating_add(cell.len().saturating_add(3));
            current_row.push(cell);
        } else {
            *truncated = true;
        }
    }
}

fn finish_html_table_row(
    current_cell: &mut Option<String>,
    current_row: &mut Vec<String>,
    table_rows: &mut Vec<Vec<String>>,
    table_max_cols: &mut usize,
    table_approx_bytes: &mut usize,
    truncated: &mut bool,
) {
    finish_html_table_cell(current_cell, current_row, table_approx_bytes, truncated);
    if current_row.is_empty() {
        return;
    }
    if table_rows.len() >= MAX_TABULAR_ROWS {
        current_row.clear();
        *truncated = true;
        return;
    }
    let row = std::mem::take(current_row);
    *table_max_cols = (*table_max_cols).max(row.len());
    let padded_empty = table_max_cols.saturating_sub(row.len());
    *table_approx_bytes = table_approx_bytes
        .saturating_add(padded_empty.saturating_mul(3))
        .saturating_add(2);
    if table_rows.is_empty() {
        *table_approx_bytes = table_approx_bytes.saturating_add(table_max_cols.saturating_mul(6));
    }
    table_rows.push(row);
}

/// Convert raw HTML bytes into bounded Markdown and optional `<title>` metadata.
pub(crate) fn extract_html_document(bytes: &[u8], options: &MarkitOptions) -> MarkitDocument {
    let html = String::from_utf8_lossy(bytes);
    let max_render_bytes = options.max_output_bytes.saturating_add(4_096);
    let mut out = String::new();
    let mut title: Option<String> = None;
    let mut title_buf = String::new();
    let mut in_title = false;
    let mut skip_tag: Option<String> = None;
    let mut in_pre = false;
    let mut in_code = false;
    let mut in_blockquote = false;
    let mut ordered_list_index: Option<usize> = None;
    let mut active_link: Option<(String, String)> = None;
    let mut in_table = false;
    let mut table_rows: Vec<Vec<String>> = Vec::new();
    let mut current_row: Vec<String> = Vec::new();
    let mut current_cell: Option<String> = None;
    let mut table_max_cols = 0_usize;
    let mut table_approx_bytes = 0_usize;
    let mut tokens_seen = 0_usize;
    let mut truncated = false;

    let mut cursor = 0_usize;
    let html_len = html.len();

    while cursor < html_len {
        let pending_cell_bytes = current_cell.as_ref().map_or(0, String::len);
        if tokens_seen >= MAX_HTML_TOKENS
            || out
                .len()
                .saturating_add(table_approx_bytes)
                .saturating_add(pending_cell_bytes)
                > max_render_bytes
        {
            truncated = true;
            break;
        }
        let Some(rest) = html.get(cursor..) else {
            break;
        };
        if let Some(after_comment) = rest.strip_prefix("<!--") {
            let advance = after_comment
                .find("-->")
                .map_or(rest.len(), |pos| pos.saturating_add(7));
            cursor = cursor.saturating_add(advance);
            tokens_seen = tokens_seen.saturating_add(1);
            continue;
        }
        if rest.starts_with('<') {
            let Some(close_pos) = rest.find('>') else {
                break;
            };
            let raw_tag = rest.get(1..close_pos).unwrap_or("").trim();
            cursor = cursor.saturating_add(close_pos).saturating_add(1);
            tokens_seen = tokens_seen.saturating_add(1);

            if raw_tag.is_empty() || raw_tag.starts_with('!') || raw_tag.starts_with('?') {
                continue;
            }

            let is_closing = raw_tag.starts_with('/');
            let tag_body = if is_closing {
                raw_tag.trim_start_matches('/').trim()
            } else {
                raw_tag
            };
            let tag_name = tag_body
                .split(|ch: char| ch.is_ascii_whitespace() || ch == '/')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();

            if let Some(ref skipping) = skip_tag {
                if is_closing && tag_name == *skipping {
                    skip_tag = None;
                }
                continue;
            }

            if !is_closing
                && matches!(
                    tag_name.as_str(),
                    "script" | "style" | "noscript" | "svg" | "template" | "nav"
                )
            {
                if !raw_tag.ends_with('/') {
                    skip_tag = Some(tag_name);
                }
                continue;
            }

            match (tag_name.as_str(), is_closing) {
                ("title", false) => {
                    in_title = true;
                    title_buf.clear();
                }
                ("title", true) => {
                    in_title = false;
                    let cleaned = decode_html_entities(&title_buf).trim().to_owned();
                    if !cleaned.is_empty() {
                        title = Some(cleaned);
                    }
                }
                ("h1" | "h2" | "h3" | "h4" | "h5" | "h6", false) => {
                    let level = tag_name
                        .as_bytes()
                        .get(1)
                        .and_then(|digit| usize::from(digit.saturating_sub(b'0')).checked_mul(1))
                        .unwrap_or(1)
                        .clamp(1, 6);
                    ensure_blank_line(&mut out);
                    out.push_str(&"#".repeat(level));
                    out.push(' ');
                }
                (
                    "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "p" | "div" | "section" | "article",
                    true,
                ) => {
                    ensure_blank_line(&mut out);
                }
                ("p", false) => ensure_blank_line(&mut out),
                ("br", _) => {
                    if let Some(ref mut cell) = current_cell {
                        cell.push(' ');
                    } else {
                        out.push('\n');
                    }
                }
                ("hr", _) => {
                    ensure_blank_line(&mut out);
                    out.push_str("---\n\n");
                }
                ("strong" | "b", _) => {
                    truncated |= push_inline(
                        &mut out,
                        &mut active_link,
                        &mut current_cell,
                        "**",
                        max_render_bytes,
                    );
                }
                ("em" | "i", _) => {
                    truncated |= push_inline(
                        &mut out,
                        &mut active_link,
                        &mut current_cell,
                        "*",
                        max_render_bytes,
                    );
                }
                ("pre", false) => {
                    ensure_blank_line(&mut out);
                    out.push_str("```\n");
                    in_pre = true;
                }
                ("pre", true) => {
                    if !out.ends_with('\n') {
                        out.push('\n');
                    }
                    out.push_str("```\n\n");
                    in_pre = false;
                }
                ("code", false) if !in_pre => {
                    in_code = true;
                    truncated |= push_inline(
                        &mut out,
                        &mut active_link,
                        &mut current_cell,
                        "`",
                        max_render_bytes,
                    );
                }
                ("code", true) if !in_pre => {
                    in_code = false;
                    truncated |= push_inline(
                        &mut out,
                        &mut active_link,
                        &mut current_cell,
                        "`",
                        max_render_bytes,
                    );
                }
                ("blockquote", false) => {
                    ensure_blank_line(&mut out);
                    in_blockquote = true;
                    out.push_str("> ");
                }
                ("blockquote", true) => {
                    in_blockquote = false;
                    ensure_blank_line(&mut out);
                }
                ("ol", false) => {
                    ensure_blank_line(&mut out);
                    ordered_list_index = Some(1);
                }
                ("ul", false) => {
                    ensure_blank_line(&mut out);
                    ordered_list_index = None;
                }
                ("ol" | "ul", true) => {
                    ordered_list_index = None;
                    ensure_blank_line(&mut out);
                }
                ("li", false) => {
                    if !out.ends_with('\n') && !out.is_empty() {
                        out.push('\n');
                    }
                    if let Some(num) = ordered_list_index {
                        out.push_str(&num.to_string());
                        out.push_str(". ");
                        ordered_list_index = Some(num.saturating_add(1));
                    } else {
                        out.push_str("- ");
                    }
                }
                ("li", true) => {
                    if !out.ends_with('\n') {
                        out.push('\n');
                    }
                }
                ("a", false) => {
                    if let Some(href) = extract_tag_attr(raw_tag, "href") {
                        if is_safe_markdown_href(&href) {
                            active_link = Some((href, String::new()));
                        }
                    }
                }
                ("a", true) => {
                    if let Some((href, label)) = active_link.take() {
                        let clean_label = label.trim();
                        let rendered = if clean_label.is_empty() {
                            href
                        } else {
                            format!("[{clean_label}]({href})")
                        };
                        truncated |= push_inline(
                            &mut out,
                            &mut None,
                            &mut current_cell,
                            &rendered,
                            max_render_bytes,
                        );
                    }
                }
                ("table", false) => {
                    in_table = true;
                    table_rows.clear();
                    current_row.clear();
                    current_cell = None;
                    table_max_cols = 0;
                    table_approx_bytes = 0;
                }
                ("table", true) => {
                    finish_html_table_row(
                        &mut current_cell,
                        &mut current_row,
                        &mut table_rows,
                        &mut table_max_cols,
                        &mut table_approx_bytes,
                        &mut truncated,
                    );
                    truncated |= flush_table(&mut table_rows, &mut out, max_render_bytes);
                    table_max_cols = 0;
                    table_approx_bytes = 0;
                    in_table = false;
                }
                ("tr", false) if in_table => {
                    current_row.clear();
                    current_cell = None;
                }
                ("tr", true) if in_table => {
                    finish_html_table_row(
                        &mut current_cell,
                        &mut current_row,
                        &mut table_rows,
                        &mut table_max_cols,
                        &mut table_approx_bytes,
                        &mut truncated,
                    );
                }
                ("td" | "th", false) if in_table => {
                    if current_row.len() < MAX_TABULAR_COLS {
                        current_cell = Some(String::new());
                    } else {
                        current_cell = None;
                        truncated = true;
                    }
                }
                ("td" | "th", true) if in_table => {
                    finish_html_table_cell(
                        &mut current_cell,
                        &mut current_row,
                        &mut table_approx_bytes,
                        &mut truncated,
                    );
                }
                _ => {}
            }
            continue;
        }

        let next_tag = rest.find('<').unwrap_or(rest.len());
        let raw_text = rest.get(..next_tag).unwrap_or("");
        cursor = cursor.saturating_add(next_tag);

        if skip_tag.is_some() {
            continue;
        }
        if in_title {
            let _title_cut = push_str_bounded(&mut title_buf, raw_text, MAX_HTML_TITLE_BYTES);
            continue;
        }

        let decoded = decode_html_entities(raw_text);
        let inline_budget = max_render_bytes
            .saturating_sub(table_approx_bytes)
            .saturating_add(1);
        if in_pre || in_code {
            truncated |= push_inline(
                &mut out,
                &mut active_link,
                &mut current_cell,
                &decoded,
                inline_budget,
            );
        } else {
            let collapsed = collapse_html_whitespace(&decoded);
            if !collapsed.is_empty() {
                if in_blockquote && out.ends_with('\n') {
                    out.push_str("> ");
                }
                truncated |= push_inline(
                    &mut out,
                    &mut active_link,
                    &mut current_cell,
                    &collapsed,
                    inline_budget,
                );
            }
        }
    }

    if in_table {
        finish_html_table_row(
            &mut current_cell,
            &mut current_row,
            &mut table_rows,
            &mut table_max_cols,
            &mut table_approx_bytes,
            &mut truncated,
        );
        truncated |= flush_table(&mut table_rows, &mut out, max_render_bytes);
    }

    let cleaned = normalize_markdown_spacing(&out);
    let (markdown, cut) = truncate_utf8_bounded(cleaned, options.max_output_bytes);
    truncated |= cut;

    MarkitDocument {
        format: DocumentFormat::Html,
        markdown,
        metadata: DocumentMetadata {
            title,
            ..DocumentMetadata::default()
        },
        truncated,
        pages_extracted: 1,
        total_pages: None,
    }
}

fn ensure_blank_line(out: &mut String) {
    if out.is_empty() {
        return;
    }
    if out.ends_with("\n\n") {
        return;
    }
    if out.ends_with('\n') {
        out.push('\n');
    } else {
        out.push_str("\n\n");
    }
}

fn push_inline(
    out: &mut String,
    active_link: &mut Option<(String, String)>,
    current_cell: &mut Option<String>,
    text: &str,
    max_bytes: usize,
) -> bool {
    if let Some((_, ref mut label)) = active_link {
        let cap = max_bytes.saturating_sub(out.len()).saturating_add(1);
        push_str_bounded(label, text, cap)
    } else if let Some(ref mut cell) = current_cell {
        let cap = max_bytes.saturating_sub(out.len()).saturating_add(1);
        push_str_bounded(cell, text, cap)
    } else {
        push_str_bounded(out, text, max_bytes.saturating_add(1))
    }
}

fn collapse_html_whitespace(text: &str) -> String {
    let mut result = String::with_capacity(text.len());
    let mut prev_space = false;
    for ch in text.chars() {
        if ch.is_whitespace() {
            if !prev_space {
                result.push(' ');
                prev_space = true;
            }
        } else {
            result.push(ch);
            prev_space = false;
        }
    }
    result
}

fn normalize_markdown_spacing(raw: &str) -> String {
    let mut lines = Vec::new();
    let mut blank_run = 0_usize;
    for line in raw.replace("\r\n", "\n").split('\n') {
        let trimmed = line.trim_end();
        if trimmed.trim().is_empty() {
            blank_run = blank_run.saturating_add(1);
            if blank_run <= 1 && !lines.is_empty() {
                lines.push(String::new());
            }
        } else {
            blank_run = 0;
            lines.push(trimmed.trim_start_matches(' ').to_owned());
        }
    }
    while lines.last().is_some_and(String::is_empty) {
        lines.pop();
    }
    lines.join("\n")
}

/// Convert raw CSV or TSV bytes into a bounded GFM Markdown table.
pub(crate) fn extract_delimited_document(
    bytes: &[u8],
    format: DocumentFormat,
    options: &MarkitOptions,
) -> Result<MarkitDocument, DocsError> {
    let delimiter = if format == DocumentFormat::Tsv {
        b'\t'
    } else {
        b','
    };
    let mut reader = ReaderBuilder::new()
        .delimiter(delimiter)
        .flexible(true)
        .has_headers(false)
        .from_reader(bytes);

    let max_render_bytes = options.max_output_bytes.saturating_add(4_096);
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut max_cols = 0_usize;
    let mut approx_bytes = 0_usize;
    let mut truncated = false;

    for record_res in reader.records() {
        if rows.len() >= MAX_TABULAR_ROWS || approx_bytes > max_render_bytes {
            truncated = true;
            break;
        }
        let record = record_res.map_err(|err| {
            DocsError::DocumentParse(format!("failed parsing {} input: {err}", format.as_str()))
        })?;
        let mut cells = Vec::with_capacity(record.len().min(MAX_TABULAR_COLS));
        for field in record.iter().take(MAX_TABULAR_COLS) {
            let remaining = max_render_bytes
                .saturating_sub(approx_bytes)
                .saturating_add(1);
            let mut bounded_cell = String::new();
            let cell_cut = push_str_bounded(&mut bounded_cell, field.trim(), remaining);
            approx_bytes = approx_bytes.saturating_add(bounded_cell.len().saturating_add(3));
            cells.push(bounded_cell);
            if cell_cut || approx_bytes > max_render_bytes {
                truncated = true;
                break;
            }
        }
        if record.len() > MAX_TABULAR_COLS {
            truncated = true;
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
    }

    let mut out = String::new();
    truncated |= flush_table(&mut rows, &mut out, max_render_bytes);
    let cleaned = out.trim_end().to_owned();
    let (markdown, cut) = truncate_utf8_bounded(cleaned, options.max_output_bytes);
    Ok(MarkitDocument {
        format,
        markdown,
        metadata: DocumentMetadata::default(),
        truncated: truncated || cut,
        pages_extracted: 1,
        total_pages: None,
    })
}
