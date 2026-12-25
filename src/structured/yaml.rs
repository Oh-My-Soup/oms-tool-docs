//! Pure-Rust, zero-unsafe, bounded YAML-to-JSON subset parser (`CS-37`, `CS-54`).
//!
//! Supports nested block mappings, block sequences (`- item`, `- key: val`, indentless sequences),
//! inline flow mappings (`{...}`) and sequences (`[...]`), quoted strings with escapes, block
//! scalars (`|`, `|-`, `>`, `>-`), booleans, nulls, integers/floats, and `#` comments.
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

/// Parse a YAML document into a [`serde_json::Value`] under strict depth, line, and node limits.
pub(crate) fn parse_yaml_to_json(yaml_src: &str) -> Result<Value, DocsError> {
    let mut remaining = yaml_src.strip_prefix('\u{feff}').unwrap_or(yaml_src);

    let mut lines: Vec<YamlLine<'_>> = Vec::new();
    let mut line_no = 0_usize;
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
            continue;
        }
        if lines.len() >= MAX_YAML_LINES {
            return Err(DocsError::LimitExceeded(format!(
                "YAML document exceeds maximum line limit ({MAX_YAML_LINES})"
            )));
        }
        lines.push(YamlLine {
            line_no,
            indent,
            content: trimmed,
        });
    }

    let Some(first) = lines.first() else {
        return Ok(Value::Object(Map::new()));
    };

    let mut pos = 0_usize;
    let mut budget = ParseBudget::new();
    let root = parse_block(&lines, &mut pos, first.indent, 0, &mut budget)?;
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
            let first_val = parse_mapping_value(
                val_raw,
                line_no,
                item_indent,
                lines,
                pos,
                value_depth,
                budget,
            )?;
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
                let cont_line = cont.line_no;
                let k2 = parse_yaml_key(k2_raw, cont_line)?;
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
            let scalar = consume_block_scalar(rest, expected_indent, lines, pos);
            budget.record_node()?;
            items.push(Value::String(scalar));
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
        let line_no = line.line_no;
        let key = parse_yaml_key(key_raw, line_no)?;
        *pos = pos.saturating_add(1);

        let value = parse_mapping_value(
            val_raw,
            line_no,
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
    line_no: usize,
    parent_indent: usize,
    lines: &[YamlLine<'_>],
    pos: &mut usize,
    depth: usize,
    budget: &mut ParseBudget,
) -> Result<Value, DocsError> {
    check_yaml_depth(depth)?;
    let trimmed = val_raw.trim();
    if is_block_scalar_indicator(trimmed) {
        let scalar = consume_block_scalar(trimmed, parent_indent, lines, pos);
        budget.record_node()?;
        return Ok(Value::String(scalar));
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
    parse_value_expr(trimmed, line_no, depth, budget)
}

fn is_block_scalar_indicator(val: &str) -> bool {
    matches!(val, "|" | "|-" | "|+" | ">" | ">-" | ">+")
}

fn consume_block_scalar(
    indicator: &str,
    parent_indent: usize,
    lines: &[YamlLine<'_>],
    pos: &mut usize,
) -> String {
    let folded = indicator.starts_with('>');
    let mut collected = Vec::new();
    let mut base_indent: Option<usize> = None;

    while let Some(line) = lines.get(*pos) {
        if line.indent <= parent_indent {
            break;
        }
        let base = *base_indent.get_or_insert(line.indent);
        let extra = line.indent.saturating_sub(base);
        let mut text = " ".repeat(extra);
        text.push_str(line.content);
        collected.push(text);
        *pos = pos.saturating_add(1);
    }

    if folded {
        collected.join(" ")
    } else {
        collected.join("\n")
    }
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
