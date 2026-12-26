//! Pure-Rust bounded `jq`-style structural query parser and evaluator (zero subprocesses).
//!
//! Supports `.`, `.a.b`, `."key"`, `.[0]`, `.[-1]`, `.[1:3]`, `.[]`, `?`, `..`, pipes `|`,
//! comma streams `,`, comparisons (`==`, `!=`, `<`, `<=`, `>`, `>=`), boolean ops (`and`, `or`,
//! `not`), array/object constructors (`[...]`, `{k: v}`), and built-ins (`keys`, `keys_unsorted`,
//! `values`, `length`, `type`, `first`, `last`, `reverse`, `sort`, `unique`, `flatten`,
//! `to_entries`, `from_entries`, `select(...)`, `map(...)`, `has(...)`, `contains(...)`,
//! `startswith(...)`, `endswith(...)`, `ascii_downcase`, `ascii_upcase`, `tostring`, `tonumber`,
//! `empty`, `add`, `min`, `max`).

use oms_sdk::CancelSignal;
use serde_json::{Number, Value};

use crate::{
    error::DocsError,
    structured::eval::{evaluate_root, evaluate_root_with_cancel},
};

/// Maximum query string length in bytes (`CS-37`).
pub const MAX_QUERY_BYTES: usize = 4_096;

/// Maximum AST nesting depth (`CS-37`).
const MAX_AST_DEPTH: usize = 32;

/// Maximum values emitted by a single query evaluation (`CS-37`).
pub const MAX_EMITTED_VALUES: usize = 10_000;

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Dot,
    DotDot,
    Pipe,
    Comma,
    Colon,
    Question,
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Ident(String),
    Str(String),
    Int(i64),
    Float(f64),
}

fn tokenize(src: &str) -> Result<Vec<Token>, DocsError> {
    if src.len() > MAX_QUERY_BYTES {
        return Err(DocsError::QuerySyntax(format!(
            "query exceeds maximum length ({MAX_QUERY_BYTES} bytes)"
        )));
    }
    let bytes = src.as_bytes();
    let mut pos = 0_usize;
    let mut tokens = Vec::new();

    while let Some(&byte) = bytes.get(pos) {
        if byte.is_ascii_whitespace() {
            pos = pos.saturating_add(1);
            continue;
        }
        match byte {
            b'.' => {
                if bytes.get(pos.saturating_add(1)) == Some(&b'.') {
                    tokens.push(Token::DotDot);
                    pos = pos.saturating_add(2);
                } else {
                    tokens.push(Token::Dot);
                    pos = pos.saturating_add(1);
                }
            }
            b'|' => {
                tokens.push(Token::Pipe);
                pos = pos.saturating_add(1);
            }
            b',' => {
                tokens.push(Token::Comma);
                pos = pos.saturating_add(1);
            }
            b':' => {
                tokens.push(Token::Colon);
                pos = pos.saturating_add(1);
            }
            b'?' => {
                tokens.push(Token::Question);
                pos = pos.saturating_add(1);
            }
            b'(' => {
                tokens.push(Token::LParen);
                pos = pos.saturating_add(1);
            }
            b')' => {
                tokens.push(Token::RParen);
                pos = pos.saturating_add(1);
            }
            b'[' => {
                tokens.push(Token::LBracket);
                pos = pos.saturating_add(1);
            }
            b']' => {
                tokens.push(Token::RBracket);
                pos = pos.saturating_add(1);
            }
            b'{' => {
                tokens.push(Token::LBrace);
                pos = pos.saturating_add(1);
            }
            b'}' => {
                tokens.push(Token::RBrace);
                pos = pos.saturating_add(1);
            }
            b'=' if bytes.get(pos.saturating_add(1)) == Some(&b'=') => {
                tokens.push(Token::Eq);
                pos = pos.saturating_add(2);
            }
            b'!' if bytes.get(pos.saturating_add(1)) == Some(&b'=') => {
                tokens.push(Token::Ne);
                pos = pos.saturating_add(2);
            }
            b'<' => {
                if bytes.get(pos.saturating_add(1)) == Some(&b'=') {
                    tokens.push(Token::Le);
                    pos = pos.saturating_add(2);
                } else {
                    tokens.push(Token::Lt);
                    pos = pos.saturating_add(1);
                }
            }
            b'>' => {
                if bytes.get(pos.saturating_add(1)) == Some(&b'=') {
                    tokens.push(Token::Ge);
                    pos = pos.saturating_add(2);
                } else {
                    tokens.push(Token::Gt);
                    pos = pos.saturating_add(1);
                }
            }
            b'"' => {
                let start = pos;
                pos = pos.saturating_add(1);
                let mut closed = false;
                while let Some(&next) = bytes.get(pos) {
                    if next == b'\\' {
                        pos = pos.saturating_add(2);
                        continue;
                    }
                    if next == b'"' {
                        pos = pos.saturating_add(1);
                        closed = true;
                        break;
                    }
                    pos = pos.saturating_add(1);
                }
                if !closed {
                    return Err(DocsError::QuerySyntax(
                        "unterminated string literal in query".to_owned(),
                    ));
                }
                let raw = src.get(start..pos).unwrap_or("\"\"");
                let decoded: String = serde_json::from_str(raw).map_err(|_| {
                    DocsError::QuerySyntax("invalid escape sequence in query string".to_owned())
                })?;
                tokens.push(Token::Str(decoded));
            }
            b'-' | b'0'..=b'9' => {
                let start = pos;
                if byte == b'-' {
                    pos = pos.saturating_add(1);
                    if !bytes.get(pos).is_some_and(u8::is_ascii_digit) {
                        return Err(DocsError::QuerySyntax(
                            "unexpected `-` not followed by digits in query".to_owned(),
                        ));
                    }
                }
                let mut is_float = false;
                while bytes.get(pos).is_some_and(u8::is_ascii_digit) {
                    pos = pos.saturating_add(1);
                }
                if bytes.get(pos) == Some(&b'.')
                    && bytes
                        .get(pos.saturating_add(1))
                        .is_some_and(u8::is_ascii_digit)
                {
                    is_float = true;
                    pos = pos.saturating_add(1);
                    while bytes.get(pos).is_some_and(u8::is_ascii_digit) {
                        pos = pos.saturating_add(1);
                    }
                }
                let slice = src.get(start..pos).unwrap_or("0");
                if is_float {
                    let num = slice.parse::<f64>().map_err(|_| {
                        DocsError::QuerySyntax("invalid floating-point number in query".to_owned())
                    })?;
                    tokens.push(Token::Float(num));
                } else {
                    let num = slice.parse::<i64>().map_err(|_| {
                        DocsError::QuerySyntax("invalid integer literal in query".to_owned())
                    })?;
                    tokens.push(Token::Int(num));
                }
            }
            ch if ch.is_ascii_alphabetic() || ch == b'_' => {
                let start = pos;
                pos = pos.saturating_add(1);
                while bytes
                    .get(pos)
                    .is_some_and(|&next| next.is_ascii_alphanumeric() || next == b'_')
                {
                    pos = pos.saturating_add(1);
                }
                let ident = src.get(start..pos).unwrap_or("").to_owned();
                tokens.push(Token::Ident(ident));
            }
            other => {
                return Err(DocsError::QuerySyntax(format!(
                    "unexpected character `{}` in query",
                    char::from(other)
                )));
            }
        }
    }

    Ok(tokens)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Debug, Clone)]
pub(crate) enum Postfix {
    Field(String),
    Index(Box<Expr>),
    Slice(Option<Box<Expr>>, Option<Box<Expr>>),
    Iterate,
    Optional,
}

/// Compiled pure-Rust `jq`-style query expression AST.
#[derive(Debug, Clone)]
pub struct QueryExpr {
    root: Expr,
}

#[derive(Debug, Clone)]
pub(crate) enum Expr {
    Identity,
    Recurse,
    Literal(Value),
    Pipe(Box<Self>, Box<Self>),
    Comma(Vec<Self>),
    And(Box<Self>, Box<Self>),
    Or(Box<Self>, Box<Self>),
    Compare(Box<Self>, CmpOp, Box<Self>),
    Postfix(Box<Self>, Postfix),
    ArrayCtor(Option<Box<Self>>),
    ObjectCtor(Vec<(String, Self)>),
    Call(String, Vec<Self>),
}

struct Parser<'tok> {
    tokens: &'tok [Token],
    pos: usize,
}

impl<'tok> Parser<'tok> {
    const fn new(tokens: &'tok [Token]) -> Self {
        Self { tokens, pos: 0 }
    }

    fn peek(&self) -> Option<&'tok Token> {
        self.tokens.get(self.pos)
    }

    fn bump(&mut self) -> Option<&'tok Token> {
        let tok = self.tokens.get(self.pos)?;
        self.pos = self.pos.saturating_add(1);
        Some(tok)
    }

    fn parse_pipe(&mut self, depth: usize) -> Result<Expr, DocsError> {
        check_depth(depth)?;
        let mut cur_depth = depth;
        let mut left = self.parse_comma(cur_depth)?;
        while matches!(self.peek(), Some(Token::Pipe)) {
            self.bump();
            cur_depth = cur_depth.saturating_add(1);
            check_depth(cur_depth)?;
            let right = self.parse_comma(cur_depth)?;
            left = Expr::Pipe(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_comma(&mut self, depth: usize) -> Result<Expr, DocsError> {
        check_depth(depth)?;
        let first = self.parse_or(depth)?;
        if !matches!(self.peek(), Some(Token::Comma)) {
            return Ok(first);
        }
        let next_depth = depth.saturating_add(1);
        check_depth(next_depth)?;
        let mut items = vec![first];
        while matches!(self.peek(), Some(Token::Comma)) {
            self.bump();
            items.push(self.parse_or(next_depth)?);
        }
        Ok(Expr::Comma(items))
    }

    fn parse_or(&mut self, depth: usize) -> Result<Expr, DocsError> {
        check_depth(depth)?;
        let mut cur_depth = depth;
        let mut left = self.parse_and(cur_depth)?;
        while matches!(self.peek(), Some(Token::Ident(name)) if name == "or") {
            self.bump();
            cur_depth = cur_depth.saturating_add(1);
            check_depth(cur_depth)?;
            let right = self.parse_and(cur_depth)?;
            left = Expr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self, depth: usize) -> Result<Expr, DocsError> {
        check_depth(depth)?;
        let mut cur_depth = depth;
        let mut left = self.parse_compare(cur_depth)?;
        while matches!(self.peek(), Some(Token::Ident(name)) if name == "and") {
            self.bump();
            cur_depth = cur_depth.saturating_add(1);
            check_depth(cur_depth)?;
            let right = self.parse_compare(cur_depth)?;
            left = Expr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_compare(&mut self, depth: usize) -> Result<Expr, DocsError> {
        check_depth(depth)?;
        let left = self.parse_postfix(depth)?;
        let op = match self.peek() {
            Some(Token::Eq) => Some(CmpOp::Eq),
            Some(Token::Ne) => Some(CmpOp::Ne),
            Some(Token::Lt) => Some(CmpOp::Lt),
            Some(Token::Le) => Some(CmpOp::Le),
            Some(Token::Gt) => Some(CmpOp::Gt),
            Some(Token::Ge) => Some(CmpOp::Ge),
            _ => None,
        };
        if let Some(cmp) = op {
            self.bump();
            let next_depth = depth.saturating_add(1);
            check_depth(next_depth)?;
            let right = self.parse_postfix(next_depth)?;
            Ok(Expr::Compare(Box::new(left), cmp, Box::new(right)))
        } else {
            Ok(left)
        }
    }

    fn parse_postfix(&mut self, depth: usize) -> Result<Expr, DocsError> {
        check_depth(depth)?;
        let mut cur_depth = depth;
        let mut expr = self.parse_primary(cur_depth)?;

        loop {
            match self.peek() {
                Some(Token::Dot) => {
                    self.bump();
                    cur_depth = cur_depth.saturating_add(1);
                    check_depth(cur_depth)?;
                    match self.bump() {
                        Some(Token::Ident(name) | Token::Str(name)) => {
                            expr = Expr::Postfix(Box::new(expr), Postfix::Field(name.clone()));
                        }
                        _ => {
                            return Err(DocsError::QuerySyntax(
                                "expected field name after `.`".to_owned(),
                            ));
                        }
                    }
                }
                Some(Token::LBracket) => {
                    self.bump();
                    cur_depth = cur_depth.saturating_add(1);
                    check_depth(cur_depth)?;
                    let postfix = self.parse_bracket_postfix(cur_depth)?;
                    expr = Expr::Postfix(Box::new(expr), postfix);
                }
                Some(Token::Question) => {
                    self.bump();
                    cur_depth = cur_depth.saturating_add(1);
                    check_depth(cur_depth)?;
                    expr = Expr::Postfix(Box::new(expr), Postfix::Optional);
                }
                _ => break,
            }
        }
        Ok(expr)
    }

    fn parse_bracket_postfix(&mut self, depth: usize) -> Result<Postfix, DocsError> {
        if matches!(self.peek(), Some(Token::RBracket)) {
            self.bump();
            return Ok(Postfix::Iterate);
        }
        if matches!(self.peek(), Some(Token::Colon)) {
            self.bump();
            let end = if matches!(self.peek(), Some(Token::RBracket)) {
                None
            } else {
                Some(Box::new(self.parse_pipe(depth.saturating_add(1))?))
            };
            self.expect_token(&Token::RBracket, "`]`")?;
            return Ok(Postfix::Slice(None, end));
        }

        let first = self.parse_pipe(depth.saturating_add(1))?;
        if matches!(self.peek(), Some(Token::Colon)) {
            self.bump();
            let end = if matches!(self.peek(), Some(Token::RBracket)) {
                None
            } else {
                Some(Box::new(self.parse_pipe(depth.saturating_add(1))?))
            };
            self.expect_token(&Token::RBracket, "`]`")?;
            return Ok(Postfix::Slice(Some(Box::new(first)), end));
        }
        self.expect_token(&Token::RBracket, "`]`")?;
        Ok(Postfix::Index(Box::new(first)))
    }

    fn parse_primary(&mut self, depth: usize) -> Result<Expr, DocsError> {
        check_depth(depth)?;
        match self.bump() {
            Some(Token::DotDot) => Ok(Expr::Recurse),
            Some(Token::Dot) => match self.peek() {
                Some(Token::Ident(name) | Token::Str(name)) => {
                    let field = name.clone();
                    self.bump();
                    Ok(Expr::Postfix(
                        Box::new(Expr::Identity),
                        Postfix::Field(field),
                    ))
                }
                _ => Ok(Expr::Identity),
            },
            Some(Token::Str(text)) => Ok(Expr::Literal(Value::String(text.clone()))),
            Some(Token::Int(num)) => Ok(Expr::Literal(Value::Number(Number::from(*num)))),
            Some(Token::Float(num)) => {
                let json_num = Number::from_f64(*num).ok_or_else(|| {
                    DocsError::QuerySyntax("non-finite floating-point literal".to_owned())
                })?;
                Ok(Expr::Literal(Value::Number(json_num)))
            }
            Some(Token::LParen) => {
                let inner = self.parse_pipe(depth.saturating_add(1))?;
                self.expect_token(&Token::RParen, "`)`")?;
                Ok(inner)
            }
            Some(Token::LBracket) => {
                if matches!(self.peek(), Some(Token::RBracket)) {
                    self.bump();
                    return Ok(Expr::ArrayCtor(None));
                }
                let inner = self.parse_pipe(depth.saturating_add(1))?;
                self.expect_token(&Token::RBracket, "`]`")?;
                Ok(Expr::ArrayCtor(Some(Box::new(inner))))
            }
            Some(Token::LBrace) => self.parse_object_ctor(depth.saturating_add(1)),
            Some(Token::Ident(name)) => {
                let ident = name.clone();
                match ident.as_str() {
                    "null" => Ok(Expr::Literal(Value::Null)),
                    "true" => Ok(Expr::Literal(Value::Bool(true))),
                    "false" => Ok(Expr::Literal(Value::Bool(false))),
                    _ => {
                        let mut args = Vec::new();
                        if matches!(self.peek(), Some(Token::LParen)) {
                            self.bump();
                            if !matches!(self.peek(), Some(Token::RParen)) {
                                args.push(self.parse_pipe(depth.saturating_add(1))?);
                            }
                            self.expect_token(&Token::RParen, "`)`")?;
                        }
                        Ok(Expr::Call(ident, args))
                    }
                }
            }
            Some(other) => Err(DocsError::QuerySyntax(format!(
                "unexpected token `{other:?}` in query"
            ))),
            None => Err(DocsError::QuerySyntax(
                "unexpected end of query expression".to_owned(),
            )),
        }
    }

    fn parse_object_ctor(&mut self, depth: usize) -> Result<Expr, DocsError> {
        let mut fields = Vec::new();
        if matches!(self.peek(), Some(Token::RBrace)) {
            self.bump();
            return Ok(Expr::ObjectCtor(fields));
        }

        loop {
            let key = match self.bump() {
                Some(Token::Ident(name) | Token::Str(name)) => name.clone(),
                _ => {
                    return Err(DocsError::QuerySyntax(
                        "expected field key inside object constructor `{...}`".to_owned(),
                    ));
                }
            };
            let val_expr = if matches!(self.peek(), Some(Token::Colon)) {
                self.bump();
                self.parse_or(depth.saturating_add(1))?
            } else {
                Expr::Postfix(Box::new(Expr::Identity), Postfix::Field(key.clone()))
            };
            fields.push((key, val_expr));

            if matches!(self.peek(), Some(Token::Comma)) {
                self.bump();
                if matches!(self.peek(), Some(Token::RBrace)) {
                    break;
                }
            } else {
                break;
            }
        }

        self.expect_token(&Token::RBrace, "`}`")?;
        Ok(Expr::ObjectCtor(fields))
    }

    fn expect_token(&mut self, expected: &Token, label: &str) -> Result<(), DocsError> {
        match self.bump() {
            Some(tok) if tok == expected => Ok(()),
            _ => Err(DocsError::QuerySyntax(format!(
                "expected {label} in query expression"
            ))),
        }
    }
}

fn check_depth(depth: usize) -> Result<(), DocsError> {
    if depth >= MAX_AST_DEPTH {
        return Err(DocsError::QuerySyntax(format!(
            "query nesting exceeds maximum depth ({MAX_AST_DEPTH})"
        )));
    }
    Ok(())
}

impl QueryExpr {
    /// Parse a `jq`-style query expression (defaults empty/whitespace query to `.`).
    pub fn parse(query: &str) -> Result<Self, DocsError> {
        let trimmed = query.trim();
        if trimmed.is_empty() || trimmed == "." {
            return Ok(Self {
                root: Expr::Identity,
            });
        }
        let tokens = tokenize(trimmed)?;
        let mut parser = Parser::new(&tokens);
        let root = parser.parse_pipe(0)?;
        if parser.pos < tokens.len() {
            return Err(DocsError::QuerySyntax(
                "unexpected trailing tokens in query expression".to_owned(),
            ));
        }
        Ok(Self { root })
    }

    /// Evaluate this query against `input` under strict step and emission caps (`CS-37`).
    pub fn eval(&self, input: &Value) -> Result<Vec<Value>, DocsError> {
        evaluate_root(&self.root, input)
    }

    /// Evaluate this query against `input` with optional cooperative cancellation (`CS-37`).
    pub(crate) fn eval_with_cancel(
        &self,
        input: &Value,
        cancel: Option<&CancelSignal>,
    ) -> Result<Vec<Value>, DocsError> {
        evaluate_root_with_cancel(&self.root, input, cancel)
    }
}
