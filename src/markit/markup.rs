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

fn flush_table(rows: &mut Vec<Vec<String>>, out: &mut String) {
    if rows.is_empty() {
        return;
    }
    let col_count = rows.iter().map(Vec::len).max().unwrap_or(0);
    if col_count == 0 {
        rows.clear();
        return;
    }
    if !out.ends_with("\n\n") && !out.is_empty() {
        out.push_str("\n\n");
    }
    for (row_idx, row) in rows.iter().enumerate() {
        let mut cells = Vec::with_capacity(col_count);
        for col_idx in 0..col_count {
            let text = row.get(col_idx).map_or_else(String::new, |val| {
                val.replace('\n', " ").replace('|', "\\|").trim().to_owned()
            });
            cells.push(text);
        }
        out.push_str("| ");
        out.push_str(&cells.join(" | "));
        out.push_str(" |\n");
        if row_idx == 0 {
            let sep = vec!["---"; col_count].join(" | ");
            out.push_str("| ");
            out.push_str(&sep);
            out.push_str(" |\n");
        }
    }
    out.push('\n');
    rows.clear();
}

/// Convert raw HTML bytes into bounded Markdown and optional `<title>` metadata.
pub(crate) fn extract_html_document(bytes: &[u8], options: &MarkitOptions) -> MarkitDocument {
    let html = String::from_utf8_lossy(bytes);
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
    let mut tokens_seen = 0_usize;
    let mut truncated = false;

    let mut cursor = 0_usize;
    let html_len = html.len();

    while cursor < html_len {
        if tokens_seen >= MAX_HTML_TOKENS
            || out.len() > options.max_output_bytes.saturating_add(4096)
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
                    push_inline(&mut out, &mut active_link, &mut current_cell, "**");
                }
                ("em" | "i", _) => {
                    push_inline(&mut out, &mut active_link, &mut current_cell, "*");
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
                    push_inline(&mut out, &mut active_link, &mut current_cell, "`");
                }
                ("code", true) if !in_pre => {
                    in_code = false;
                    push_inline(&mut out, &mut active_link, &mut current_cell, "`");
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
                        push_inline(&mut out, &mut None, &mut current_cell, &rendered);
                    }
                }
                ("table", false) => {
                    in_table = true;
                    table_rows.clear();
                    current_row.clear();
                    current_cell = None;
                }
                ("table", true) => {
                    if let Some(cell) = current_cell.take() {
                        current_row.push(cell);
                    }
                    if !current_row.is_empty() {
                        table_rows.push(std::mem::take(&mut current_row));
                    }
                    flush_table(&mut table_rows, &mut out);
                    in_table = false;
                }
                ("tr", false) if in_table => {
                    current_row.clear();
                }
                ("tr", true) if in_table => {
                    if let Some(cell) = current_cell.take() {
                        current_row.push(cell);
                    }
                    if !current_row.is_empty() {
                        table_rows.push(std::mem::take(&mut current_row));
                    }
                }
                ("td" | "th", false) if in_table => {
                    current_cell = Some(String::new());
                }
                ("td" | "th", true) if in_table => {
                    if let Some(cell) = current_cell.take() {
                        current_row.push(cell);
                    }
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
            title_buf.push_str(raw_text);
            continue;
        }

        let decoded = decode_html_entities(raw_text);
        if in_pre || in_code {
            push_inline(&mut out, &mut active_link, &mut current_cell, &decoded);
        } else {
            let collapsed = collapse_html_whitespace(&decoded);
            if !collapsed.is_empty() {
                if in_blockquote && out.ends_with('\n') {
                    out.push_str("> ");
                }
                push_inline(&mut out, &mut active_link, &mut current_cell, &collapsed);
            }
        }
    }

    if in_table {
        if let Some(cell) = current_cell.take() {
            current_row.push(cell);
        }
        if !current_row.is_empty() {
            table_rows.push(current_row);
        }
        flush_table(&mut table_rows, &mut out);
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
) {
    if let Some((_, ref mut label)) = active_link {
        label.push_str(text);
    } else if let Some(ref mut cell) = current_cell {
        cell.push_str(text);
    } else {
        out.push_str(text);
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

    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut max_cols = 0_usize;
    let mut truncated = false;

    for record_res in reader.records() {
        if rows.len() >= MAX_TABULAR_ROWS {
            truncated = true;
            break;
        }
        let record = record_res.map_err(|err| {
            DocsError::DocumentParse(format!("failed parsing {} input: {err}", format.as_str()))
        })?;
        let mut cells = Vec::with_capacity(record.len().min(MAX_TABULAR_COLS));
        for field in record.iter().take(MAX_TABULAR_COLS) {
            cells.push(
                field
                    .replace('\r', "")
                    .replace('\n', " ")
                    .replace('|', "\\|")
                    .trim()
                    .to_owned(),
            );
        }
        if record.len() > MAX_TABULAR_COLS {
            truncated = true;
        }
        max_cols = max_cols.max(cells.len());
        rows.push(cells);
    }

    let mut lines = Vec::with_capacity(rows.len().saturating_add(1));
    if max_cols > 0 {
        for (row_idx, row) in rows.iter().enumerate() {
            let mut padded = Vec::with_capacity(max_cols);
            for col_idx in 0..max_cols {
                padded.push(row.get(col_idx).cloned().unwrap_or_default());
            }
            lines.push(format!("| {} |", padded.join(" | ")));
            if row_idx == 0 {
                let sep = vec!["---"; max_cols].join(" | ");
                lines.push(format!("| {sep} |"));
            }
        }
    }

    let joined = lines.join("\n");
    let (markdown, cut) = truncate_utf8_bounded(joined, options.max_output_bytes);
    Ok(MarkitDocument {
        format,
        markdown,
        metadata: DocumentMetadata::default(),
        truncated: truncated || cut,
        pages_extracted: 1,
        total_pages: None,
    })
}
