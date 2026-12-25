//! Bounded SQLite value conversion and Markdown/ASCII table or JSON rendering.

use serde_json::{Map, Number, Value};

use crate::{bounds::truncate_utf8_bounded, sqlite::SqliteTableSummary};

/// Maximum UTF-8 bytes displayed for a single text cell in table rendering (`CS-37`).
const MAX_TABLE_CELL_CHARS: usize = 120;

/// Convert a SQLite cell value into a bounded [`serde_json::Value`], slicing oversized UTF-8
/// text values before full allocation when `max_text_bytes` is exceeded.
///
/// Returns `(value, was_truncated)`.
pub(crate) fn sqlite_value_to_json_bounded(
    val: rusqlite::types::ValueRef<'_>,
    max_text_bytes: usize,
) -> (Value, bool) {
    match val {
        rusqlite::types::ValueRef::Null => (Value::Null, false),
        rusqlite::types::ValueRef::Integer(num) => (Value::Number(Number::from(num)), false),
        rusqlite::types::ValueRef::Real(num) => (
            Number::from_f64(num).map_or_else(|| Value::String(num.to_string()), Value::Number),
            false,
        ),
        rusqlite::types::ValueRef::Text(bytes) => {
            if bytes.len() <= max_text_bytes {
                (
                    Value::String(String::from_utf8_lossy(bytes).into_owned()),
                    false,
                )
            } else {
                let prefix = bytes.get(..max_text_bytes).unwrap_or(&[]);
                let lossy = String::from_utf8_lossy(prefix).into_owned();
                let (bounded, _) = truncate_utf8_bounded(lossy, max_text_bytes);
                (Value::String(bounded), true)
            }
        }
        rusqlite::types::ValueRef::Blob(bytes) => (
            Value::String(format!("<BLOB {} bytes>", bytes.len())),
            false,
        ),
    }
}

fn format_cell_for_table(val: &Value) -> String {
    let raw = match val {
        Value::Null => "NULL".to_owned(),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(num) => num.to_string(),
        Value::String(text) => text.clone(),
        other => other.to_string(),
    };
    let escaped = raw
        .replace('\r', "")
        .replace('\n', "\\n")
        .replace('|', "\\|");
    if escaped.chars().count() <= MAX_TABLE_CELL_CHARS {
        escaped
    } else {
        let prefix: String = escaped
            .chars()
            .take(MAX_TABLE_CELL_CHARS.saturating_sub(1))
            .collect();
        format!("{prefix}…")
    }
}

/// Render a list of user tables and their bounded row counts as readable text.
pub(crate) fn render_table_list(tables: &[SqliteTableSummary]) -> String {
    if tables.is_empty() {
        return "(no user tables)".to_owned();
    }
    let mut lines = Vec::with_capacity(tables.len());
    for table in tables {
        let count_label = if table.row_count_capped {
            format!("{}+ rows", table.row_count)
        } else {
            format!("{} rows", table.row_count)
        };
        lines.push(format!("{} ({count_label})", table.name));
    }
    lines.join("\n")
}

/// Render SQLite query rows as a GFM Markdown table, enforcing `max_output_bytes`.
pub(crate) fn render_rows_as_table(
    columns: &[String],
    rows: &[Map<String, Value>],
    truncated_rows: bool,
    max_output_bytes: usize,
) -> (String, bool) {
    if columns.is_empty() {
        return ("(no columns)".to_owned(), false);
    }

    let mut lines = Vec::with_capacity(rows.len().saturating_add(4));
    let header_cells: Vec<String> = columns
        .iter()
        .map(|col| col.replace('|', "\\|").replace('\n', " "))
        .collect();
    lines.push(format!("| {} |", header_cells.join(" | ")));
    let sep = vec!["---"; columns.len()].join(" | ");
    lines.push(format!("| {sep} |"));

    if rows.is_empty() {
        lines.push("(no rows)".to_owned());
    } else {
        for row in rows {
            let mut cells = Vec::with_capacity(columns.len());
            for col in columns {
                let cell = row
                    .get(col)
                    .map_or_else(|| "NULL".to_owned(), format_cell_for_table);
                cells.push(cell);
            }
            lines.push(format!("| {} |", cells.join(" | ")));
        }
    }

    if truncated_rows {
        lines.push(format!(
            "[Output capped at {} rows; add LIMIT/OFFSET to page through more]",
            rows.len()
        ));
    }

    truncate_utf8_bounded(lines.join("\n"), max_output_bytes)
}

/// Render SQLite query rows as pretty-printed JSON, enforcing `max_output_bytes`.
pub(crate) fn render_rows_as_json(
    rows: &[Map<String, Value>],
    max_output_bytes: usize,
) -> (String, bool) {
    let array = Value::Array(rows.iter().cloned().map(Value::Object).collect());
    let serialized = serde_json::to_string_pretty(&array).unwrap_or_else(|_| "[]".to_owned());
    truncate_utf8_bounded(serialized, max_output_bytes)
}
