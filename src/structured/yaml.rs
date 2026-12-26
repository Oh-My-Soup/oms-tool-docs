//! Pure-Rust, zero-unsafe, bounded YAML-to-JSON subset parser (`CS-37`, `CS-54`).
//!
//! Supports nested block mappings, block sequences (`- item`, `- key: val`, indentless sequences),
//! inline flow mappings (`{...}`) and sequences (`[...]`), quoted strings with escapes, block
//! scalars (`|`, `|-`, `|+`, `>`, `>-`, `>+`), booleans, nulls, integers/floats, `#` comments, and
//! files with several documents, which become an array.
//! Rejects YAML anchors/aliases (`&`/`*`) fail-closed to eliminate alias-expansion bombs, and
//! never echoes raw input lines in error diagnostics.

use serde_json::{Map, Number, Value};

use crate::error::DocsError;

/// Maximum YAML nesting depth (`CS-37`).
const MAX_YAML_DEPTH: usize = 64;

/// Maximum total YAML nodes allocated during a single parse (`CS-37`).
const MAX_YAML_NODES: usize = 50_000;

/// Maximum non-empty YAML lines buffered during a single parse (`CS-37`).
const MAX_YAML_LINES: usize = 65_536;

#[derive(Debug, Clone, Copy)]
struct YamlLine<'src> {
    line_no: usize,
    indent: usize,
    content: &'src str,
    /// Source lines of the block scalar that this line starts. Comments and blank lines in it are
    /// part of the text.
    block: &'src str,
}

struct ParseBudget {
    nodes: usize,
}

impl ParseBudget {
    const fn new() -> Self {
        Self { nodes: 0 }
    }

    fn record_node(&mut self) -> Result<(), DocsError> {
        let next = self.nodes.checked_add(1).ok_or_else(|| {
            DocsError::LimitExceeded("YAML node count overflowed usize".to_owned())
        })?;
        if next > MAX_YAML_NODES {
            return Err(DocsError::LimitExceeded(format!(
                "YAML document exceeds maximum node limit ({MAX_YAML_NODES})"
            )));
        }
        self.nodes = next;
        Ok(())
    }
}

fn split_next_yaml_line(rest: &str) -> Option<(&str, &str)> {
    if rest.is_empty() {
        return None;
    }
    let bytes = rest.as_bytes();
    for (idx, &byte) in bytes.iter().enumerate() {
        if byte == b'\n' {
            let line = rest.get(..idx).unwrap_or("");
            let tail = rest.get(idx.saturating_add(1)..).unwrap_or("");
            return Some((line, tail));
        }
        if byte == b'\r' {
            let line = rest.get(..idx).unwrap_or("");
            let next_idx = if bytes.get(idx.saturating_add(1)) == Some(&b'\n') {
                idx.saturating_add(2)
            } else {
                idx.saturating_add(1)
            };
            let tail = rest.get(next_idx..).unwrap_or("");
            return Some((line, tail));
        }
    }
    Some((rest, ""))
}

/// Parse YAML into a [`serde_json::Value`] under strict depth, line, and node limits. A file with
/// several documents becomes an array of them, without the empty ones.
pub(crate) fn parse_yaml_to_json(yaml_src: &str) -> Result<Value, DocsError> {
    let documents = split_documents(yaml_src)?;
    let mut budget = ParseBudget::new();
    let mut values = Vec::with_capacity(documents.len());
    for lines in &documents {
        values.push(parse_document(lines, &mut budget)?);
    }

    if values.len() > 1 {
        return Ok(Value::Array(values));
    }
    Ok(values.pop().unwrap_or_else(|| Value::Object(Map::new())))
}

/// The lines with content of each document that is not empty.
fn split_documents(yaml_src: &str) -> Result<Vec<Vec<YamlLine<'_>>>, DocsError> {
    let mut remaining = yaml_src.strip_prefix('\u{feff}').unwrap_or(yaml_src);
    let mut documents = Vec::new();
    let mut lines: Vec<YamlLine<'_>> = Vec::new();
    let mut line_no = 0_usize;
    let mut buffered_lines = 0_usize;
    while let Some((raw_line, next_remaining)) = split_next_yaml_line(remaining) {
        remaining = next_remaining;
        line_no = line_no.saturating_add(1);

        let without_comment = strip_yaml_comment(raw_line);
        if without_comment.trim().is_empty() {
            continue;
        }
        let content = without_comment.trim_start_matches(' ');
        if content.starts_with('\t') {
            return Err(DocsError::StructuredParse(format!(
                "YAML tab indentation is forbidden at line {line_no}"
            )));
        }
        let indent = without_comment.len().saturating_sub(content.len());
        let trimmed = content.trim_end();
        if indent == 0 && (trimmed == "---" || trimmed == "...") {
            if !lines.is_empty() {
                documents.push(std::mem::take(&mut lines));
            }
            continue;
        }
        if indent == 0 && trimmed.starts_with("--- ") {
            return Err(DocsError::StructuredParse(format!(
                "YAML content on the same line as `---` is not supported at line {line_no}"
            )));
        }
        if buffered_lines >= MAX_YAML_LINES {
            return Err(DocsError::LimitExceeded(format!(
                "YAML document exceeds maximum line limit ({MAX_YAML_LINES})"
            )));
        }
        buffered_lines = buffered_lines.saturating_add(1);

        let mut line = YamlLine {
            line_no,
            indent,
            content: trimmed,
            block: "",
        };
        if let Some(parent_indent) = block_scalar_parent(indent, trimmed) {
            let (block, after_block, block_lines) = split_block_scalar(remaining, parent_indent);
            line.block = block;
            remaining = after_block;
            line_no = line_no.saturating_add(block_lines);
        }
        lines.push(line);
    }

    if !lines.is_empty() {
        documents.push(lines);
    }
    Ok(documents)
}

/// The column that the text of a block scalar must be right of, if `content` starts one.
fn block_scalar_parent(indent: usize, content: &str) -> Option<usize> {
    let entry = content.strip_prefix("- ").map_or(content, str::trim_start);
    if is_sequence_item(content) && is_block_scalar_indicator(entry) {
        return Some(indent);
    }

    let (_, value) = split_mapping_entry(entry)?;
    let key_column = indent.saturating_add(content.len().saturating_sub(entry.len()));
    is_block_scalar_indicator(value).then_some(key_column)
}

/// Split `rest` after the text of a block scalar. Returns the text, what follows it, and the number
/// of its lines.
fn split_block_scalar(rest: &str, parent_indent: usize) -> (&str, &str, usize) {
    let mut remaining = rest;
    let mut line_count = 0_usize;
    let mut text_indent: Option<usize> = None;
    while let Some((line, after_line)) = split_next_yaml_line(remaining) {
        if !line.trim().is_empty() {
            let indent = leading_spaces(line);
            // The first line with text sets the indentation of the others.
            if indent <= parent_indent || indent < *text_indent.get_or_insert(indent) {
                break;
            }
        }
        remaining = after_line;
        line_count = line_count.saturating_add(1);
    }

    let block_len = rest.len().saturating_sub(remaining.len());
    (rest.get(..block_len).unwrap_or(""), remaining, line_count)
}

fn leading_spaces(line: &str) -> usize {
    line.len()
        .saturating_sub(line.trim_start_matches(' ').len())
}

fn parse_document(lines: &[YamlLine<'_>], budget: &mut ParseBudget) -> Result<Value, DocsError> {
    let mut pos = 0_usize;
    let first_indent = lines.first().map_or(0, |line| line.indent);
    let root = parse_block(lines, &mut pos, first_indent, 0, budget)?;
    if let Some(trailing) = lines.get(pos) {
        return Err(DocsError::StructuredParse(format!(
            "unexpected trailing YAML content at line {}",
            trailing.line_no
        )));
    }
    Ok(root)
}

fn strip_yaml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut pos = 0_usize;
    let mut in_quote: Option<u8> = None;

    while let Some(&byte) = bytes.get(pos) {
        if let Some(quote) = in_quote {
            if quote == b'"' && byte == b'\\' {
                pos = pos.saturating_add(2);
                continue;
            }
            if byte == quote {
                if quote == b'\'' && bytes.get(pos.saturating_add(1)) == Some(&b'\'') {
                    pos = pos.saturating_add(2);
                    continue;
                }
                in_quote = None;
            }
            pos = pos.saturating_add(1);
            continue;
        }
        if byte == b'"' || byte == b'\'' {
            let prev = pos.checked_sub(1).and_then(|idx| bytes.get(idx)).copied();
            if prev.is_none_or(|ch| matches!(ch, b' ' | b':' | b'[' | b'{' | b',' | b'-')) {
                in_quote = Some(byte);
            }
            pos = pos.saturating_add(1);
            continue;
        }
        if byte == b'#' {
            let prev = pos.checked_sub(1).and_then(|idx| bytes.get(idx)).copied();
            if prev.is_none_or(|ch| ch.is_ascii_whitespace()) {
                return line.get(..pos).unwrap_or("");
            }
        }
        pos = pos.saturating_add(1);
    }
    line
}

fn check_no_anchor_or_alias(token: &str, line_no: usize) -> Result<(), DocsError> {
    if token.starts_with('&') || token.starts_with('*') {
        return Err(DocsError::StructuredParse(format!(
            "YAML anchors and aliases are forbidden at line {line_no}"
        )));
    }
    Ok(())
}

fn check_yaml_depth(depth: usize) -> Result<(), DocsError> {
    if depth >= MAX_YAML_DEPTH {
        return Err(DocsError::LimitExceeded(format!(
            "YAML nesting depth exceeds limit ({MAX_YAML_DEPTH})"
        )));
    }
    Ok(())
}

fn parse_block(
    lines: &[YamlLine<'_>],
    pos: &mut usize,
    expected_indent: usize,
    depth: usize,
    budget: &mut ParseBudget,
) -> Result<Value, DocsError> {
    check_yaml_depth(depth)?;
    let Some(line) = lines.get(*pos) else {
        budget.record_node()?;
        return Ok(Value::Null);
    };
    if is_sequence_item(line.content) {
        parse_sequence(lines, pos, expected_indent, depth, budget)
    } else if split_mapping_entry(line.content).is_some() {
        parse_mapping(lines, pos, expected_indent, depth, budget)
    } else {
        let content = line.content;
        let line_no = line.line_no;
        *pos = pos.saturating_add(1);
        parse_value_expr(content, line_no, depth, budget)
    }
}

fn is_sequence_item(content: &str) -> bool {
    content == "-" || content.starts_with("- ")
}

fn parse_sequence(
    lines: &[YamlLine<'_>],
    pos: &mut usize,
    expected_indent: usize,
    depth: usize,
    budget: &mut ParseBudget,
) -> Result<Value, DocsError> {
    check_yaml_depth(depth)?;
    budget.record_node()?;
    let mut items = Vec::new();
    let item_depth = depth.saturating_add(1);

    while let Some(line) = lines.get(*pos) {
        if line.indent < expected_indent {
            break;
        }
        if line.indent > expected_indent {
            return Err(DocsError::StructuredParse(format!(
                "unexpected YAML indentation at line {}",
                line.line_no
            )));
        }
        if !is_sequence_item(line.content) {
            break;
        }
        check_yaml_depth(item_depth)?;
        let line = *line;
        let line_no = line.line_no;
        let rest = line.content.strip_prefix("- ").map_or("", str::trim_start);
        *pos = pos.saturating_add(1);

        if rest.is_empty() {
            if let Some(next_line) = lines.get(*pos) {
                if next_line.indent > expected_indent {
                    let child = parse_block(lines, pos, next_line.indent, item_depth, budget)?;
                    items.push(child);
                } else {
                    budget.record_node()?;
                    items.push(Value::Null);
                }
            } else {
                budget.record_node()?;
                items.push(Value::Null);
            }
            continue;
        }

        if let Some((key_raw, val_raw)) = split_mapping_entry(rest) {
            let item_indent = expected_indent.saturating_add(2);
            let value_depth = item_depth.saturating_add(1);
            let mut map = Map::new();
            budget.record_node()?;
            let key = parse_yaml_key(key_raw, line_no)?;
            let first_val =
                parse_mapping_value(val_raw, line, item_indent, lines, pos, value_depth, budget)?;
            map.insert(key, first_val);

            while let Some(cont) = lines.get(*pos) {
                if cont.indent < item_indent {
                    break;
                }
                if cont.indent > item_indent {
                    return Err(DocsError::StructuredParse(format!(
                        "unexpected YAML indentation at line {}",
                        cont.line_no
                    )));
                }
                if is_sequence_item(cont.content) {
                    break;
                }
                let Some((k2_raw, v2_raw)) = split_mapping_entry(cont.content) else {
                    return Err(DocsError::StructuredParse(format!(
                        "expected YAML mapping entry at line {}",
                        cont.line_no
                    )));
                };
                let cont_line = *cont;
                let k2 = parse_yaml_key(k2_raw, cont_line.line_no)?;
                *pos = pos.saturating_add(1);
                let v2 = parse_mapping_value(
                    v2_raw,
                    cont_line,
                    item_indent,
                    lines,
                    pos,
                    value_depth,
                    budget,
                )?;
                map.insert(k2, v2);
            }
            items.push(Value::Object(map));
        } else if is_block_scalar_indicator(rest) {
            budget.record_node()?;
            items.push(Value::String(block_scalar_text(rest, line.block)));
        } else {
            let value = parse_value_expr(rest, line_no, item_depth, budget)?;
            items.push(value);
        }
    }

    Ok(Value::Array(items))
}

fn parse_mapping(
    lines: &[YamlLine<'_>],
    pos: &mut usize,
    expected_indent: usize,
    depth: usize,
    budget: &mut ParseBudget,
) -> Result<Value, DocsError> {
    check_yaml_depth(depth)?;
    budget.record_node()?;
    let mut map = Map::new();
    let value_depth = depth.saturating_add(1);

    while let Some(line) = lines.get(*pos) {
        if line.indent < expected_indent {
            break;
        }
        if line.indent > expected_indent {
            return Err(DocsError::StructuredParse(format!(
                "unexpected YAML indentation at line {}",
                line.line_no
            )));
        }
        if is_sequence_item(line.content) {
            break;
        }
        let Some((key_raw, val_raw)) = split_mapping_entry(line.content) else {
            return Err(DocsError::StructuredParse(format!(
                "expected YAML `key: value` entry at line {}",
                line.line_no
            )));
        };
        let key = parse_yaml_key(key_raw, line.line_no)?;
        *pos = pos.saturating_add(1);

        let value = parse_mapping_value(
            val_raw,
            *line,
            expected_indent,
            lines,
            pos,
            value_depth,
            budget,
        )?;
        map.insert(key, value);
    }

    Ok(Value::Object(map))
}

fn parse_mapping_value(
    val_raw: &str,
    line: YamlLine<'_>,
    parent_indent: usize,
    lines: &[YamlLine<'_>],
    pos: &mut usize,
    depth: usize,
    budget: &mut ParseBudget,
) -> Result<Value, DocsError> {
    check_yaml_depth(depth)?;
    let trimmed = val_raw.trim();
    if is_block_scalar_indicator(trimmed) {
        budget.record_node()?;
        return Ok(Value::String(block_scalar_text(trimmed, line.block)));
    }
    if trimmed.is_empty() {
        if let Some(next_line) = lines.get(*pos) {
            if next_line.indent > parent_indent {
                return parse_block(lines, pos, next_line.indent, depth, budget);
            }
            if next_line.indent == parent_indent && is_sequence_item(next_line.content) {
                return parse_sequence(lines, pos, parent_indent, depth, budget);
            }
        }
        budget.record_node()?;
        return Ok(Value::Null);
    }
    parse_value_expr(trimmed, line.line_no, depth, budget)
}

fn is_block_scalar_indicator(val: &str) -> bool {
    matches!(val, "|" | "|-" | "|+" | ">" | ">-" | ">+")
}

/// Text of a block scalar from its source lines. `>` joins neighboring lines with a space, except
/// around blank and further indented ones.
fn block_scalar_text(indicator: &str, block: &str) -> String {
    let is_folded = indicator.starts_with('>');
    let mut text = String::with_capacity(block.len());
    let mut text_indent: Option<usize> = None;
    let mut blank_lines = 0_usize;
    let mut was_indented: Option<bool> = None;
    let mut remaining = block;

    while let Some((raw_line, after_line)) = split_next_yaml_line(remaining) {
        remaining = after_line;
        if text_indent.is_none() && !raw_line.trim().is_empty() {
            text_indent = Some(leading_spaces(raw_line));
        }
        let line = text_indent
            .and_then(|indent| raw_line.get(indent..))
            .unwrap_or("");
        if line.is_empty() {
            blank_lines = blank_lines.saturating_add(1);
            continue;
        }

        let is_indented = line.starts_with([' ', '\t']);
        match was_indented {
            None => {}
            Some(false) if is_folded && !is_indented && blank_lines == 0 => text.push(' '),
            Some(false) if is_folded && !is_indented => {}
            Some(_) => text.push('\n'),
        }
        text.extend(std::iter::repeat_n('\n', blank_lines));
        text.push_str(line);
        blank_lines = 0;
        was_indented = Some(is_indented);
    }

    if was_indented.is_some() && !indicator.ends_with('-') {
        text.push('\n');
    }
    if indicator.ends_with('+') {
        text.extend(std::iter::repeat_n('\n', blank_lines));
    }
    text
}

fn split_mapping_entry(content: &str) -> Option<(&str, &str)> {
    let bytes = content.as_bytes();
    let mut pos = 0_usize;
    let mut in_quote: Option<u8> = None;
    let mut bracket_depth = 0_usize;

    while let Some(&byte) = bytes.get(pos) {
        if let Some(quote) = in_quote {
            if quote == b'"' && byte == b'\\' {
                pos = pos.saturating_add(2);
                continue;
            }
            if byte == quote {
                if quote == b'\'' && bytes.get(pos.saturating_add(1)) == Some(&b'\'') {
                    pos = pos.saturating_add(2);
                    continue;
                }
                in_quote = None;
            }
            pos = pos.saturating_add(1);
            continue;
        }
        match byte {
            b'"' | b'\'' if pos == 0 => {
                in_quote = Some(byte);
            }
            b'[' | b'{' => bracket_depth = bracket_depth.saturating_add(1),
            b']' | b'}' => bracket_depth = bracket_depth.saturating_sub(1),
            b':' if bracket_depth == 0 => {
                let next = bytes.get(pos.saturating_add(1)).copied();
                if next.is_none_or(|ch| ch.is_ascii_whitespace()) {
                    let key = content.get(..pos)?.trim();
                    if key.is_empty() {
                        return None;
                    }
                    let val = content.get(pos.saturating_add(1)..)?.trim();
                    return Some((key, val));
                }
            }
            _ => {}
        }
        pos = pos.saturating_add(1);
    }
    None
}

fn parse_yaml_key(raw_key: &str, line_no: usize) -> Result<String, DocsError> {
    let trimmed = raw_key.trim();
    check_no_anchor_or_alias(trimmed, line_no)?;
    if trimmed.starts_with('"') || trimmed.starts_with('\'') {
        parse_quoted_string(trimmed, line_no)
    } else {
        Ok(trimmed.to_owned())
    }
}

fn parse_value_expr(
    raw: &str,
    line_no: usize,
    depth: usize,
    budget: &mut ParseBudget,
) -> Result<Value, DocsError> {
    check_yaml_depth(depth)?;
    let trimmed = raw.trim();
    check_no_anchor_or_alias(trimmed, line_no)?;

    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        return parse_flow_array(trimmed, line_no, depth, budget);
    }
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        return parse_flow_object(trimmed, line_no, depth, budget);
    }
    if trimmed.starts_with('"') || trimmed.starts_with('\'') {
        budget.record_node()?;
        return Ok(Value::String(parse_quoted_string(trimmed, line_no)?));
    }

    budget.record_node()?;
    Ok(parse_plain_scalar(trimmed))
}

fn split_flow_items(
    inner: &str,
    line_no: usize,
    base_depth: usize,
) -> Result<Vec<&str>, DocsError> {
    let mut items = Vec::new();
    let bytes = inner.as_bytes();
    let mut start = 0_usize;
    let mut pos = 0_usize;
    let mut bracket_depth = 0_usize;
    let mut in_quote: Option<u8> = None;

    while let Some(&byte) = bytes.get(pos) {
        if let Some(quote) = in_quote {
            if quote == b'"' && byte == b'\\' {
                pos = pos.saturating_add(2);
                continue;
            }
            if byte == quote {
                if quote == b'\'' && bytes.get(pos.saturating_add(1)) == Some(&b'\'') {
                    pos = pos.saturating_add(2);
                    continue;
                }
                in_quote = None;
            }
            pos = pos.saturating_add(1);
            continue;
        }
        match byte {
            b'"' | b'\'' => in_quote = Some(byte),
            b'[' | b'{' => {
                bracket_depth = bracket_depth.saturating_add(1);
                check_yaml_depth(base_depth.saturating_add(bracket_depth))?;
            }
            b']' | b'}' => {
                bracket_depth = bracket_depth.checked_sub(1).ok_or_else(|| {
                    DocsError::StructuredParse(format!(
                        "unbalanced flow bracket in YAML at line {line_no}"
                    ))
                })?;
            }
            b',' if bracket_depth == 0 => {
                let piece = inner.get(start..pos).unwrap_or("").trim();
                if !piece.is_empty() {
                    if items.len() >= MAX_YAML_NODES {
                        return Err(DocsError::LimitExceeded(format!(
                            "YAML flow collection exceeds maximum node limit ({MAX_YAML_NODES})"
                        )));
                    }
                    items.push(piece);
                }
                start = pos.saturating_add(1);
            }
            _ => {}
        }
        pos = pos.saturating_add(1);
    }

    if in_quote.is_some() || bracket_depth != 0 {
        return Err(DocsError::StructuredParse(format!(
            "unterminated YAML flow collection at line {line_no}"
        )));
    }
    let tail = inner.get(start..).unwrap_or("").trim();
    if !tail.is_empty() {
        items.push(tail);
    }
    Ok(items)
}

fn parse_flow_array(
    raw: &str,
    line_no: usize,
    depth: usize,
    budget: &mut ParseBudget,
) -> Result<Value, DocsError> {
    check_yaml_depth(depth)?;
    budget.record_node()?;
    let inner = raw.get(1..raw.len().saturating_sub(1)).unwrap_or("").trim();
    if inner.is_empty() {
        return Ok(Value::Array(Vec::new()));
    }
    let parts = split_flow_items(inner, line_no, depth)?;
    let child_depth = depth.saturating_add(1);
    let mut out = Vec::with_capacity(parts.len());
    for part in parts {
        out.push(parse_value_expr(part, line_no, child_depth, budget)?);
    }
    Ok(Value::Array(out))
}

fn parse_flow_object(
    raw: &str,
    line_no: usize,
    depth: usize,
    budget: &mut ParseBudget,
) -> Result<Value, DocsError> {
    check_yaml_depth(depth)?;
    budget.record_node()?;
    let inner = raw.get(1..raw.len().saturating_sub(1)).unwrap_or("").trim();
    if inner.is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    let parts = split_flow_items(inner, line_no, depth)?;
    let child_depth = depth.saturating_add(1);
    let mut map = Map::new();
    for part in parts {
        let Some((key_raw, val_raw)) = split_mapping_entry(part) else {
            return Err(DocsError::StructuredParse(format!(
                "invalid YAML flow mapping entry at line {line_no}"
            )));
        };
        let key = parse_yaml_key(key_raw, line_no)?;
        let val = parse_value_expr(val_raw, line_no, child_depth, budget)?;
        map.insert(key, val);
    }
    Ok(Value::Object(map))
}

fn parse_quoted_string(raw: &str, line_no: usize) -> Result<String, DocsError> {
    if let Some(inner) = raw
        .strip_prefix('\'')
        .and_then(|rest| rest.strip_suffix('\''))
    {
        return Ok(inner.replace("''", "'"));
    }
    if raw.starts_with('"') && raw.ends_with('"') {
        return serde_json::from_str::<String>(raw).map_err(|_| {
            DocsError::StructuredParse(format!(
                "invalid double-quoted YAML string at line {line_no}"
            ))
        });
    }
    Err(DocsError::StructuredParse(format!(
        "unterminated quoted YAML string at line {line_no}"
    )))
}

fn parse_plain_scalar(raw: &str) -> Value {
    match raw {
        "null" | "Null" | "NULL" | "~" => Value::Null,
        "true" | "True" | "TRUE" => Value::Bool(true),
        "false" | "False" | "FALSE" => Value::Bool(false),
        other => {
            if let Ok(int_val) = other.parse::<i64>() {
                Value::Number(Number::from(int_val))
            } else if let Ok(uint_val) = other.parse::<u64>() {
                Value::Number(Number::from(uint_val))
            } else if let Ok(float_val) = other.parse::<f64>() {
                if float_val.is_finite() {
                    Number::from_f64(float_val)
                        .map_or_else(|| Value::String(other.to_owned()), Value::Number)
                } else {
                    Value::String(other.to_owned())
                }
            } else {
                Value::String(other.to_owned())
            }
        }
    }
}
