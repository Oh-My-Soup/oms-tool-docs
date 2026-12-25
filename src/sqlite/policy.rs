//! Multi-layered SQLite read-only policy: pre-execution tokenizer and SQLite authorizer callback.

use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

use crate::error::DocsError;

/// SQLite SQL functions unconditionally blocked by the read-only authorizer.
const DENIED_SQL_FUNCTIONS: &[&str] = &[
    "load_extension",
    "fts3_tokenizer",
    "writefile",
    "readfile",
    "edit",
];

/// SQL keywords unconditionally forbidden anywhere in caller-supplied read queries.
const FORBIDDEN_READ_KEYWORDS: &[&str] = &[
    "INSERT",
    "UPDATE",
    "DELETE",
    "REPLACE",
    "DROP",
    "ALTER",
    "CREATE",
    "ATTACH",
    "DETACH",
    "PRAGMA",
    "VACUUM",
    "REINDEX",
    "ANALYZE",
    "BEGIN",
    "COMMIT",
    "ROLLBACK",
    "SAVEPOINT",
    "RELEASE",
    "EXPLAIN",
    "LOAD_EXTENSION",
    "FTS3_TOKENIZER",
    "WRITEFILE",
    "READFILE",
    "EDIT",
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum SqlToken {
    Word(String),
    Quoted,
    Semicolon,
    Other,
}

fn find_blocked_control_char(sql: &str) -> Option<String> {
    for ch in sql.chars() {
        let code = ch as u32;
        if ch == '\0' {
            return Some("NUL byte (U+0000)".to_owned());
        }
        if ch == '\x1b' {
            return Some("ESC byte (U+001B)".to_owned());
        }
        if (code < 0x20 && !matches!(ch, '\t' | '\n' | '\r')) || code == 0x7f {
            return Some(format!("control character U+{code:04X}"));
        }
    }
    None
}

fn tokenize_sql(sql: &str) -> Result<Vec<SqlToken>, DocsError> {
    if let Some(bad) = find_blocked_control_char(sql) {
        return Err(DocsError::SqlitePolicyViolation(format!(
            "SQL query contains forbidden {bad}"
        )));
    }

    let bytes = sql.as_bytes();
    let mut pos = 0_usize;
    let mut tokens = Vec::new();

    while let Some(&byte) = bytes.get(pos) {
        if byte.is_ascii_whitespace() {
            pos = pos.saturating_add(1);
            continue;
        }
        if byte == b'-' && bytes.get(pos.saturating_add(1)) == Some(&b'-') {
            pos = pos.saturating_add(2);
            while bytes.get(pos).is_some_and(|&next| next != b'\n') {
                pos = pos.saturating_add(1);
            }
            continue;
        }
        if byte == b'/' && bytes.get(pos.saturating_add(1)) == Some(&b'*') {
            pos = pos.saturating_add(2);
            let mut closed = false;
            while let Some(&[first, second]) = bytes.get(pos..pos.saturating_add(2)) {
                if first == b'*' && second == b'/' {
                    pos = pos.saturating_add(2);
                    closed = true;
                    break;
                }
                pos = pos.saturating_add(1);
            }
            if !closed {
                return Err(DocsError::SqlitePolicyViolation(
                    "unclosed SQL block comment `/*`".to_owned(),
                ));
            }
            continue;
        }
        if matches!(byte, b'\'' | b'"' | b'`') {
            let quote = byte;
            pos = pos.saturating_add(1);
            let mut closed = false;
            while let Some(&next) = bytes.get(pos) {
                if next == quote {
                    if bytes.get(pos.saturating_add(1)) == Some(&quote) {
                        pos = pos.saturating_add(2);
                        continue;
                    }
                    pos = pos.saturating_add(1);
                    closed = true;
                    break;
                }
                pos = pos.saturating_add(1);
            }
            if !closed {
                return Err(DocsError::SqlitePolicyViolation(
                    "unclosed SQL quoted literal or identifier".to_owned(),
                ));
            }
            tokens.push(SqlToken::Quoted);
            continue;
        }
        if byte == b'[' {
            pos = pos.saturating_add(1);
            let mut closed = false;
            while let Some(&next) = bytes.get(pos) {
                pos = pos.saturating_add(1);
                if next == b']' {
                    closed = true;
                    break;
                }
            }
            if !closed {
                return Err(DocsError::SqlitePolicyViolation(
                    "unclosed SQL bracketed identifier".to_owned(),
                ));
            }
            tokens.push(SqlToken::Quoted);
            continue;
        }
        if byte == b';' {
            tokens.push(SqlToken::Semicolon);
            pos = pos.saturating_add(1);
            continue;
        }
        if byte.is_ascii_alphabetic() || byte == b'_' {
            let start = pos;
            pos = pos.saturating_add(1);
            while bytes
                .get(pos)
                .is_some_and(|&next| next.is_ascii_alphanumeric() || next == b'_')
            {
                pos = pos.saturating_add(1);
            }
            if let Some(word) = sql.get(start..pos) {
                tokens.push(SqlToken::Word(word.to_ascii_uppercase()));
            }
            continue;
        }
        tokens.push(SqlToken::Other);
        pos = pos.saturating_add(1);
    }

    Ok(tokens)
}

/// Validate a caller-supplied SQL statement strictly as a single read-only query
/// (`SELECT`, `WITH ... SELECT`, or `VALUES`), rejecting all write, DDL, `PRAGMA`, `ATTACH`,
/// transaction, and multi-statement queries fail-closed.
///
/// Returns the sanitized SQL statement with any single trailing semicolon stripped.
pub fn validate_readonly_sql(sql: &str) -> Result<String, DocsError> {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return Err(DocsError::SqlitePolicyViolation(
            "SQL query must not be empty".to_owned(),
        ));
    }

    let mut tokens = tokenize_sql(trimmed)?;
    while matches!(tokens.last(), Some(SqlToken::Semicolon)) {
        tokens.pop();
    }
    if tokens.is_empty() {
        return Err(DocsError::SqlitePolicyViolation(
            "SQL query contains no executable statement".to_owned(),
        ));
    }
    if tokens.iter().any(|tok| matches!(tok, SqlToken::Semicolon)) {
        return Err(DocsError::SqlitePolicyViolation(
            "multiple SQL statements separated by `;` are forbidden".to_owned(),
        ));
    }

    let Some(SqlToken::Word(first_keyword)) = tokens.first() else {
        return Err(DocsError::SqlitePolicyViolation(
            "read-only SQL queries must start with SELECT, WITH, or VALUES".to_owned(),
        ));
    };
    if !matches!(first_keyword.as_str(), "SELECT" | "WITH" | "VALUES") {
        return Err(DocsError::SqlitePolicyViolation(format!(
            "SQL statement `{first_keyword}` is forbidden in read-only mode (only SELECT/WITH/VALUES allowed)"
        )));
    }

    for token in &tokens {
        if let SqlToken::Word(word) = token {
            if FORBIDDEN_READ_KEYWORDS.contains(&word.as_str()) {
                return Err(DocsError::SqlitePolicyViolation(format!(
                    "SQL keyword `{word}` is forbidden in read-only mode"
                )));
            }
        }
    }

    Ok(trimmed.trim_end_matches(';').trim().to_owned())
}

/// Fail-closed SQLite authorizer callback permitting strictly read-only `SELECT` operations.
pub(crate) fn readonly_authorizer(ctx: AuthContext<'_>) -> Authorization {
    match ctx.action {
        AuthAction::Select | AuthAction::Read { .. } | AuthAction::Recursive => {
            Authorization::Allow
        }
        AuthAction::Function { function_name } => {
            let lower = function_name.to_ascii_lowercase();
            if DENIED_SQL_FUNCTIONS.contains(&lower.as_str()) {
                Authorization::Deny
            } else {
                Authorization::Allow
            }
        }
        _ => Authorization::Deny,
    }
}

/// Safely quote a SQLite identifier with double quotes (`""` escaping).
pub(crate) fn quote_sqlite_ident(identifier: &str) -> String {
    format!("\"{}\"", identifier.replace('"', "\"\""))
}
