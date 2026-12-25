//! Bounded evaluator for compiled `jq`-style [`QueryExpr`](super::query::QueryExpr) ASTs.

use std::cmp::Ordering;

use serde_json::{Map, Number, Value};

use crate::{
    error::DocsError,
    structured::query::{CmpOp, Expr, MAX_EMITTED_VALUES, Postfix},
};

/// Maximum evaluation steps per query invocation (`CS-37`).
const MAX_EVAL_STEPS: usize = 100_000;

/// Maximum cumulative JSON nodes cloned or constructed during a single query evaluation (`CS-37`).
const MAX_EVAL_NODES: usize = 250_000;

/// Maximum cumulative estimated heap bytes cloned or constructed during evaluation (`CS-37`).
const MAX_EVAL_BYTES: usize = 32 * 1024 * 1024;

/// Conservative per-node memory overhead in bytes for `serde_json::Value` accounting (`CS-37`).
const VALUE_NODE_OVERHEAD_BYTES: usize = 32;

struct EvalBudget {
    steps: usize,
    nodes: usize,
    bytes: usize,
}

impl EvalBudget {
    const fn new() -> Self {
        Self {
            steps: 0,
            nodes: 0,
            bytes: 0,
        }
    }

    fn tick(&mut self) -> Result<(), DocsError> {
        let next = self
            .steps
            .checked_add(1)
            .ok_or_else(|| DocsError::LimitExceeded("query step counter overflowed".to_owned()))?;
        if next > MAX_EVAL_STEPS {
            return Err(DocsError::LimitExceeded(format!(
                "query evaluation exceeded maximum step budget ({MAX_EVAL_STEPS})"
            )));
        }
        self.steps = next;
        Ok(())
    }

    fn charge_allocation(&mut self, add_nodes: usize, add_bytes: usize) -> Result<(), DocsError> {
        let next_nodes = self.nodes.checked_add(add_nodes).ok_or_else(|| {
            DocsError::LimitExceeded("query node budget counter overflowed".to_owned())
        })?;
        if next_nodes > MAX_EVAL_NODES {
            return Err(DocsError::LimitExceeded(format!(
                "query evaluation exceeded maximum node allocation budget ({MAX_EVAL_NODES})"
            )));
        }
        let overhead = add_nodes
            .checked_mul(VALUE_NODE_OVERHEAD_BYTES)
            .ok_or_else(|| {
                DocsError::LimitExceeded("query byte budget counter overflowed".to_owned())
            })?;
        let total_add = overhead.checked_add(add_bytes).ok_or_else(|| {
            DocsError::LimitExceeded("query byte budget counter overflowed".to_owned())
        })?;
        let next_bytes = self.bytes.checked_add(total_add).ok_or_else(|| {
            DocsError::LimitExceeded("query byte budget counter overflowed".to_owned())
        })?;
        if next_bytes > MAX_EVAL_BYTES {
            return Err(DocsError::LimitExceeded(format!(
                "query evaluation exceeded maximum memory budget ({MAX_EVAL_BYTES} bytes)"
            )));
        }
        self.nodes = next_nodes;
        self.bytes = next_bytes;
        Ok(())
    }

    fn charge_bytes_only(&mut self, add_bytes: usize) -> Result<(), DocsError> {
        let next_bytes = self.bytes.checked_add(add_bytes).ok_or_else(|| {
            DocsError::LimitExceeded("query byte budget counter overflowed".to_owned())
        })?;
        if next_bytes > MAX_EVAL_BYTES {
            return Err(DocsError::LimitExceeded(format!(
                "query evaluation exceeded maximum memory budget ({MAX_EVAL_BYTES} bytes)"
            )));
        }
        self.bytes = next_bytes;
        Ok(())
    }

    fn charge_value(&mut self, root: &Value) -> Result<(), DocsError> {
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            match node {
                Value::Null | Value::Bool(_) | Value::Number(_) => {
                    self.charge_allocation(1, 0)?;
                }
                Value::String(text) => {
                    self.charge_allocation(1, text.len())?;
                }
                Value::Array(arr) => {
                    self.charge_allocation(1, 0)?;
                    for item in arr {
                        stack.push(item);
                    }
                }
                Value::Object(map) => {
                    self.charge_allocation(1, 0)?;
                    for (key, child) in map {
                        self.charge_bytes_only(key.len())?;
                        stack.push(child);
                    }
                }
            }
        }
        Ok(())
    }

    fn clone_value(&mut self, val: &Value) -> Result<Value, DocsError> {
        self.charge_value(val)?;
        Ok(val.clone())
    }

    fn make_null(&mut self) -> Result<Value, DocsError> {
        self.charge_allocation(1, 0)?;
        Ok(Value::Null)
    }

    fn make_bool(&mut self, flag: bool) -> Result<Value, DocsError> {
        self.charge_allocation(1, 0)?;
        Ok(Value::Bool(flag))
    }

    fn make_string(&mut self, text: String) -> Result<Value, DocsError> {
        self.charge_allocation(1, text.len())?;
        Ok(Value::String(text))
    }

    fn clone_or_null(&mut self, maybe_val: Option<&Value>) -> Result<Value, DocsError> {
        match maybe_val {
            Some(found) => self.clone_value(found),
            None => self.make_null(),
        }
    }
}

/// Evaluate a parsed root [`Expr`] against `input` under strict step, node, memory, and emission
/// bounds.
pub(crate) fn evaluate_root(root: &Expr, input: &Value) -> Result<Vec<Value>, DocsError> {
    let mut budget = EvalBudget::new();
    eval_expr(root, input, &mut budget)
}

fn push_bounded(out: &mut Vec<Value>, val: Value) -> Result<(), DocsError> {
    if out.len() >= MAX_EMITTED_VALUES {
        return Err(DocsError::LimitExceeded(format!(
            "query produced more than {MAX_EMITTED_VALUES} values"
        )));
    }
    out.push(val);
    Ok(())
}

fn is_truthy(val: &Value) -> bool {
    !matches!(val, Value::Null | Value::Bool(false))
}

fn eval_expr(expr: &Expr, input: &Value, budget: &mut EvalBudget) -> Result<Vec<Value>, DocsError> {
    budget.tick()?;
    match expr {
        Expr::Identity => Ok(vec![budget.clone_value(input)?]),
        Expr::Literal(val) => Ok(vec![budget.clone_value(val)?]),
        Expr::Recurse => {
            let mut out = Vec::new();
            collect_recurse(input, &mut out, budget, 0)?;
            Ok(out)
        }
        Expr::Pipe(left, right) => {
            let mid = eval_expr(left, input, budget)?;
            let mut out = Vec::new();
            for item in &mid {
                for produced in eval_expr(right, item, budget)? {
                    push_bounded(&mut out, produced)?;
                }
            }
            Ok(out)
        }
        Expr::Comma(branches) => {
            let mut out = Vec::new();
            for branch in branches {
                for produced in eval_expr(branch, input, budget)? {
                    push_bounded(&mut out, produced)?;
                }
            }
            Ok(out)
        }
        Expr::And(left, right) => {
            let lhs = eval_expr(left, input, budget)?;
            let mut out = Vec::new();
            for lval in &lhs {
                if is_truthy(lval) {
                    for rval in eval_expr(right, input, budget)? {
                        push_bounded(&mut out, budget.make_bool(is_truthy(&rval))?)?;
                    }
                } else {
                    push_bounded(&mut out, budget.make_bool(false)?)?;
                }
            }
            Ok(out)
        }
        Expr::Or(left, right) => {
            let lhs = eval_expr(left, input, budget)?;
            let mut out = Vec::new();
            for lval in &lhs {
                if is_truthy(lval) {
                    push_bounded(&mut out, budget.make_bool(true)?)?;
                } else {
                    for rval in eval_expr(right, input, budget)? {
                        push_bounded(&mut out, budget.make_bool(is_truthy(&rval))?)?;
                    }
                }
            }
            Ok(out)
        }
        Expr::Compare(left, op, right) => {
            let lhs = eval_expr(left, input, budget)?;
            let rhs = eval_expr(right, input, budget)?;
            let mut out = Vec::new();
            for lval in &lhs {
                for rval in &rhs {
                    let cmp = compare_values(lval, *op, rval);
                    push_bounded(&mut out, budget.make_bool(cmp)?)?;
                }
            }
            Ok(out)
        }
        Expr::Postfix(target, postfix) => eval_postfix(target, postfix, input, budget),
        Expr::ArrayCtor(None) => {
            budget.charge_allocation(1, 0)?;
            Ok(vec![Value::Array(Vec::new())])
        }
        Expr::ArrayCtor(Some(inner)) => {
            let items = eval_expr(inner, input, budget)?;
            budget.charge_allocation(1, 0)?;
            Ok(vec![Value::Array(items)])
        }
        Expr::ObjectCtor(pairs) => {
            budget.charge_allocation(1, 0)?;
            let mut map = Map::with_capacity(pairs.len());
            for (key, val_expr) in pairs {
                let vals = eval_expr(val_expr, input, budget)?;
                let first = match vals.into_iter().next() {
                    Some(val) => val,
                    None => budget.make_null()?,
                };
                budget.charge_bytes_only(key.len())?;
                map.insert(key.clone(), first);
            }
            Ok(vec![Value::Object(map)])
        }
        Expr::Call(name, args) => eval_builtin(name, args, input, budget),
    }
}

fn collect_recurse(
    val: &Value,
    out: &mut Vec<Value>,
    budget: &mut EvalBudget,
    depth: usize,
) -> Result<(), DocsError> {
    if depth >= 64 {
        return Err(DocsError::LimitExceeded(
            "recursive descent `..` exceeded nesting depth limit (64)".to_owned(),
        ));
    }
    budget.tick()?;
    let cloned = budget.clone_value(val)?;
    push_bounded(out, cloned)?;
    match val {
        Value::Array(arr) => {
            for item in arr {
                collect_recurse(item, out, budget, depth.saturating_add(1))?;
            }
        }
        Value::Object(map) => {
            for child in map.values() {
                collect_recurse(child, out, budget, depth.saturating_add(1))?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn eval_postfix(
    target: &Expr,
    postfix: &Postfix,
    input: &Value,
    budget: &mut EvalBudget,
) -> Result<Vec<Value>, DocsError> {
    if matches!(postfix, Postfix::Optional) {
        return match eval_expr(target, input, budget) {
            Ok(vals) => Ok(vals),
            Err(DocsError::QueryEval(_)) => Ok(Vec::new()),
            Err(err) => Err(err),
        };
    }

    let bases = eval_expr(target, input, budget)?;
    let mut out = Vec::new();

    for base in &bases {
        match postfix {
            Postfix::Field(key) => match base {
                Value::Object(map) => push_bounded(&mut out, budget.clone_or_null(map.get(key))?)?,
                Value::Null => push_bounded(&mut out, budget.make_null()?)?,
                _ => {
                    return Err(DocsError::QueryEval(format!(
                        "cannot index {} with field `{key}`",
                        value_type_name(base)
                    )));
                }
            },
            Postfix::Index(idx_expr) => {
                let keys = eval_expr(idx_expr, input, budget)?;
                for key in &keys {
                    push_bounded(&mut out, index_value(base, key, budget)?)?;
                }
            }
            Postfix::Slice(start_expr, end_expr) => {
                let start = match start_expr {
                    Some(expr) => eval_expr(expr, input, budget)?
                        .first()
                        .and_then(Value::as_i64),
                    None => None,
                };
                let end = match end_expr {
                    Some(expr) => eval_expr(expr, input, budget)?
                        .first()
                        .and_then(Value::as_i64),
                    None => None,
                };
                push_bounded(&mut out, slice_value(base, start, end, budget)?)?;
            }
            Postfix::Iterate => match base {
                Value::Array(arr) => {
                    for item in arr {
                        let cloned = budget.clone_value(item)?;
                        push_bounded(&mut out, cloned)?;
                    }
                }
                Value::Object(map) => {
                    for val in map.values() {
                        let cloned = budget.clone_value(val)?;
                        push_bounded(&mut out, cloned)?;
                    }
                }
                _ => {
                    return Err(DocsError::QueryEval(format!(
                        "cannot iterate over {} with `[]`",
                        value_type_name(base)
                    )));
                }
            },
            Postfix::Optional => {}
        }
    }

    Ok(out)
}

fn resolve_signed_index(len: usize, raw: i64) -> Option<usize> {
    let len_i64 = i64::try_from(len).ok()?;
    let adjusted = if raw < 0 {
        len_i64.checked_add(raw)?
    } else {
        raw
    };
    if adjusted < 0 || adjusted >= len_i64 {
        None
    } else {
        usize::try_from(adjusted).ok()
    }
}

fn clamp_slice_bound(len: usize, raw: i64) -> usize {
    let len_i64 = i64::try_from(len).unwrap_or(i64::MAX);
    let adjusted = if raw < 0 {
        len_i64.saturating_add(raw)
    } else {
        raw
    };
    usize::try_from(adjusted.clamp(0, len_i64)).unwrap_or(0)
}

fn index_value(base: &Value, key: &Value, budget: &mut EvalBudget) -> Result<Value, DocsError> {
    match (base, key) {
        (Value::Null, _) => budget.make_null(),
        (Value::Array(arr), Value::Number(num)) => {
            let idx_raw = num
                .as_i64()
                .ok_or_else(|| DocsError::QueryEval("array index must be an integer".to_owned()))?;
            budget.clone_or_null(
                resolve_signed_index(arr.len(), idx_raw).and_then(|idx| arr.get(idx)),
            )
        }
        (Value::Object(map), Value::String(field)) => budget.clone_or_null(map.get(field)),
        _ => Err(DocsError::QueryEval(format!(
            "cannot index {} with {}",
            value_type_name(base),
            value_type_name(key)
        ))),
    }
}

fn slice_value(
    base: &Value,
    start: Option<i64>,
    end: Option<i64>,
    budget: &mut EvalBudget,
) -> Result<Value, DocsError> {
    match base {
        Value::Null => budget.make_null(),
        Value::Array(arr) => {
            let from = start.map_or(0, |raw| clamp_slice_bound(arr.len(), raw));
            let to = end.map_or(arr.len(), |raw| clamp_slice_bound(arr.len(), raw));
            budget.charge_allocation(1, 0)?;
            if from >= to {
                return Ok(Value::Array(Vec::new()));
            }
            let slice = arr.get(from..to).unwrap_or(&[]);
            let mut out = Vec::with_capacity(slice.len());
            for item in slice {
                out.push(budget.clone_value(item)?);
            }
            Ok(Value::Array(out))
        }
        Value::String(text) => {
            let char_count = text.chars().count();
            let from = start.map_or(0, |raw| clamp_slice_bound(char_count, raw));
            let to = end.map_or(char_count, |raw| clamp_slice_bound(char_count, raw));
            if from >= to {
                return budget.make_string(String::new());
            }
            let start_byte = text
                .char_indices()
                .nth(from)
                .map_or(text.len(), |(idx, _)| idx);
            let end_byte = if to >= char_count {
                text.len()
            } else {
                text.char_indices()
                    .nth(to)
                    .map_or(text.len(), |(idx, _)| idx)
            };
            let sliced = text.get(start_byte..end_byte).unwrap_or("");
            budget.make_string(sliced.to_owned())
        }
        _ => Err(DocsError::QueryEval(format!(
            "cannot slice {}",
            value_type_name(base)
        ))),
    }
}

fn value_type_name(val: &Value) -> &'static str {
    match val {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn value_ordering(lhs: &Value, rhs: &Value) -> Ordering {
    let rank = |val: &Value| -> u8 {
        match val {
            Value::Null => 0,
            Value::Bool(false) => 1,
            Value::Bool(true) => 2,
            Value::Number(_) => 3,
            Value::String(_) => 4,
            Value::Array(_) => 5,
            Value::Object(_) => 6,
        }
    };
    let cmp_rank = rank(lhs).cmp(&rank(rhs));
    if cmp_rank != Ordering::Equal {
        return cmp_rank;
    }
    match (lhs, rhs) {
        (Value::Number(left_num), Value::Number(right_num)) => {
            let lf = left_num.as_f64().unwrap_or(0.0);
            let rf = right_num.as_f64().unwrap_or(0.0);
            lf.total_cmp(&rf)
        }
        (Value::String(left_str), Value::String(right_str)) => left_str.cmp(right_str),
        (Value::Array(left_arr), Value::Array(right_arr)) => {
            for (l_item, r_item) in left_arr.iter().zip(right_arr.iter()) {
                let ord = value_ordering(l_item, r_item);
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            left_arr.len().cmp(&right_arr.len())
        }
        (Value::Object(left_map), Value::Object(right_map)) => {
            for ((l_key, l_val), (r_key, r_val)) in left_map.iter().zip(right_map.iter()) {
                let key_ord = l_key.cmp(r_key);
                if key_ord != Ordering::Equal {
                    return key_ord;
                }
                let val_ord = value_ordering(l_val, r_val);
                if val_ord != Ordering::Equal {
                    return val_ord;
                }
            }
            left_map.len().cmp(&right_map.len())
        }
        _ => Ordering::Equal,
    }
}

fn compare_values(lhs: &Value, op: CmpOp, rhs: &Value) -> bool {
    match op {
        CmpOp::Eq => lhs == rhs,
        CmpOp::Ne => lhs != rhs,
        CmpOp::Lt => value_ordering(lhs, rhs) == Ordering::Less,
        CmpOp::Le => matches!(value_ordering(lhs, rhs), Ordering::Less | Ordering::Equal),
        CmpOp::Gt => value_ordering(lhs, rhs) == Ordering::Greater,
        CmpOp::Ge => matches!(
            value_ordering(lhs, rhs),
            Ordering::Greater | Ordering::Equal
        ),
    }
}

fn eval_builtin(
    name: &str,
    args: &[Expr],
    input: &Value,
    budget: &mut EvalBudget,
) -> Result<Vec<Value>, DocsError> {
    match (name, args) {
        ("keys" | "keys_unsorted", []) => match input {
            Value::Object(map) => {
                budget.charge_allocation(1, 0)?;
                let mut keys: Vec<String> = Vec::with_capacity(map.len());
                for key in map.keys() {
                    budget.charge_allocation(1, key.len())?;
                    keys.push(key.clone());
                }
                if name == "keys" {
                    keys.sort();
                }
                Ok(vec![Value::Array(
                    keys.into_iter().map(Value::String).collect(),
                )])
            }
            Value::Array(arr) => {
                budget.charge_allocation(arr.len().saturating_add(1), 0)?;
                let indices = (0..arr.len())
                    .map(|idx| Value::Number(Number::from(idx)))
                    .collect();
                Ok(vec![Value::Array(indices)])
            }
            _ => Err(DocsError::QueryEval(format!(
                "`{name}` requires an object or array, got {}",
                value_type_name(input)
            ))),
        },
        ("values", []) => match input {
            Value::Null => Ok(Vec::new()),
            other => Ok(vec![budget.clone_value(other)?]),
        },
        ("length", []) => {
            let count = match input {
                Value::Null => 0,
                Value::String(text) => text.chars().count(),
                Value::Array(arr) => arr.len(),
                Value::Object(map) => map.len(),
                Value::Number(_) | Value::Bool(_) => {
                    return Err(DocsError::QueryEval(format!(
                        "`length` is not defined for {}",
                        value_type_name(input)
                    )));
                }
            };
            budget.charge_allocation(1, 0)?;
            Ok(vec![Value::Number(Number::from(count))])
        }
        ("type", []) => Ok(vec![budget.make_string(value_type_name(input).to_owned())?]),
        ("not", []) => Ok(vec![budget.make_bool(!is_truthy(input))?]),
        ("empty", []) => Ok(Vec::new()),
        ("first", []) => match input {
            Value::Array(arr) => Ok(vec![budget.clone_or_null(arr.first())?]),
            _ => Err(DocsError::QueryEval("`first` expects an array".to_owned())),
        },
        ("last", []) => match input {
            Value::Array(arr) => Ok(vec![budget.clone_or_null(arr.last())?]),
            _ => Err(DocsError::QueryEval("`last` expects an array".to_owned())),
        },
        ("reverse", []) => match input {
            Value::Array(arr) => {
                budget.charge_value(input)?;
                let mut reversed = arr.clone();
                reversed.reverse();
                Ok(vec![Value::Array(reversed)])
            }
            _ => Err(DocsError::QueryEval(
                "`reverse` expects an array".to_owned(),
            )),
        },
        ("sort", []) => match input {
            Value::Array(arr) => {
                budget.charge_value(input)?;
                let mut sorted = arr.clone();
                sorted.sort_by(value_ordering);
                Ok(vec![Value::Array(sorted)])
            }
            _ => Err(DocsError::QueryEval("`sort` expects an array".to_owned())),
        },
        ("unique", []) => match input {
            Value::Array(arr) => {
                budget.charge_value(input)?;
                let mut sorted = arr.clone();
                sorted.sort_by(value_ordering);
                sorted.dedup();
                Ok(vec![Value::Array(sorted)])
            }
            _ => Err(DocsError::QueryEval("`unique` expects an array".to_owned())),
        },
        ("flatten", []) => match input {
            Value::Array(arr) => {
                budget.charge_allocation(1, 0)?;
                let mut flat = Vec::new();
                for item in arr {
                    if let Value::Array(nested) = item {
                        for sub in nested {
                            let cloned = budget.clone_value(sub)?;
                            push_bounded(&mut flat, cloned)?;
                        }
                    } else {
                        let cloned = budget.clone_value(item)?;
                        push_bounded(&mut flat, cloned)?;
                    }
                }
                Ok(vec![Value::Array(flat)])
            }
            _ => Err(DocsError::QueryEval(
                "`flatten` expects an array".to_owned(),
            )),
        },
        ("to_entries", []) => match input {
            Value::Object(map) => {
                budget.charge_allocation(1, 0)?;
                let mut entries = Vec::with_capacity(map.len());
                for (key, val) in map {
                    budget.charge_allocation(2, key.len().saturating_add(8))?;
                    let cloned_val = budget.clone_value(val)?;
                    let mut obj = Map::new();
                    obj.insert("key".to_owned(), Value::String(key.clone()));
                    obj.insert("value".to_owned(), cloned_val);
                    entries.push(Value::Object(obj));
                }
                Ok(vec![Value::Array(entries)])
            }
            _ => Err(DocsError::QueryEval(
                "`to_entries` expects an object".to_owned(),
            )),
        },
        ("from_entries", []) => match input {
            Value::Array(arr) => {
                budget.charge_allocation(1, 0)?;
                let mut map = Map::new();
                for item in arr {
                    let obj = item.as_object().ok_or_else(|| {
                        DocsError::QueryEval(
                            "`from_entries` expects an array of objects".to_owned(),
                        )
                    })?;
                    let key = obj
                        .get("key")
                        .or_else(|| obj.get("name"))
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            DocsError::QueryEval(
                                "`from_entries` item missing string `key`/`name`".to_owned(),
                            )
                        })?;
                    budget.charge_bytes_only(key.len())?;
                    let val = budget.clone_or_null(obj.get("value"))?;
                    map.insert(key.to_owned(), val);
                }
                Ok(vec![Value::Object(map)])
            }
            _ => Err(DocsError::QueryEval(
                "`from_entries` expects an array".to_owned(),
            )),
        },
        ("ascii_downcase", []) => match input {
            Value::String(text) => Ok(vec![budget.make_string(text.to_ascii_lowercase())?]),
            _ => Err(DocsError::QueryEval(
                "`ascii_downcase` expects a string".to_owned(),
            )),
        },
        ("ascii_upcase", []) => match input {
            Value::String(text) => Ok(vec![budget.make_string(text.to_ascii_uppercase())?]),
            _ => Err(DocsError::QueryEval(
                "`ascii_upcase` expects a string".to_owned(),
            )),
        },
        ("tostring", []) => match input {
            Value::String(text) => Ok(vec![budget.make_string(text.clone())?]),
            other => {
                budget.charge_value(other)?;
                let rendered = other.to_string();
                budget.charge_bytes_only(rendered.len())?;
                Ok(vec![Value::String(rendered)])
            }
        },
        ("tonumber", []) => match input {
            Value::Number(_) => Ok(vec![budget.clone_value(input)?]),
            Value::String(text) => {
                let trimmed = text.trim();
                budget.charge_allocation(1, 0)?;
                if let Ok(int_val) = trimmed.parse::<i64>() {
                    Ok(vec![Value::Number(Number::from(int_val))])
                } else if let Ok(float_val) = trimmed.parse::<f64>() {
                    Number::from_f64(float_val)
                        .map(|num| vec![Value::Number(num)])
                        .ok_or_else(|| {
                            DocsError::QueryEval("`tonumber` failed on non-finite float".to_owned())
                        })
                } else {
                    Err(DocsError::QueryEval(
                        "`tonumber` could not parse string as number".to_owned(),
                    ))
                }
            }
            _ => Err(DocsError::QueryEval(
                "`tonumber` expects a number or numeric string".to_owned(),
            )),
        },
        ("min", []) => match input {
            Value::Array(arr) => {
                let found = arr.iter().min_by(|lhs, rhs| value_ordering(lhs, rhs));
                Ok(vec![budget.clone_or_null(found)?])
            }
            _ => Err(DocsError::QueryEval("`min` expects an array".to_owned())),
        },
        ("max", []) => match input {
            Value::Array(arr) => {
                let found = arr.iter().max_by(|lhs, rhs| value_ordering(lhs, rhs));
                Ok(vec![budget.clone_or_null(found)?])
            }
            _ => Err(DocsError::QueryEval("`max` expects an array".to_owned())),
        },
        ("add", []) => eval_add(input, budget),
        ("select", [pred]) => {
            let results = eval_expr(pred, input, budget)?;
            if results.iter().any(is_truthy) {
                Ok(vec![budget.clone_value(input)?])
            } else {
                Ok(Vec::new())
            }
        }
        ("map", [mapper]) => match input {
            Value::Array(arr) => {
                budget.charge_allocation(1, 0)?;
                let mut collected = Vec::new();
                for item in arr {
                    for produced in eval_expr(mapper, item, budget)? {
                        push_bounded(&mut collected, produced)?;
                    }
                }
                Ok(vec![Value::Array(collected)])
            }
            _ => Err(DocsError::QueryEval("`map` expects an array".to_owned())),
        },
        ("has", [key_expr]) => {
            let keys = eval_expr(key_expr, input, budget)?;
            let mut out = Vec::new();
            for key in &keys {
                let present = match (input, key) {
                    (Value::Object(map), Value::String(field)) => map.contains_key(field),
                    (Value::Array(arr), Value::Number(num)) => num
                        .as_u64()
                        .and_then(|raw| usize::try_from(raw).ok())
                        .is_some_and(|idx| idx < arr.len()),
                    _ => false,
                };
                push_bounded(&mut out, budget.make_bool(present)?)?;
            }
            Ok(out)
        }
        ("contains", [needle_expr]) => {
            let needles = eval_expr(needle_expr, input, budget)?;
            let mut out = Vec::new();
            for needle in &needles {
                let matched = json_contains(input, needle, budget)?;
                push_bounded(&mut out, budget.make_bool(matched)?)?;
            }
            Ok(out)
        }
        ("startswith", [prefix_expr]) => {
            let prefixes = eval_expr(prefix_expr, input, budget)?;
            let Value::String(text) = input else {
                return Err(DocsError::QueryEval(
                    "`startswith` expects a string input".to_owned(),
                ));
            };
            let mut out = Vec::new();
            for prefix in &prefixes {
                let Value::String(pat) = prefix else {
                    return Err(DocsError::QueryEval(
                        "`startswith` argument must be a string".to_owned(),
                    ));
                };
                push_bounded(&mut out, budget.make_bool(text.starts_with(pat.as_str()))?)?;
            }
            Ok(out)
        }
        ("endswith", [suffix_expr]) => {
            let suffixes = eval_expr(suffix_expr, input, budget)?;
            let Value::String(text) = input else {
                return Err(DocsError::QueryEval(
                    "`endswith` expects a string input".to_owned(),
                ));
            };
            let mut out = Vec::new();
            for suffix in &suffixes {
                let Value::String(pat) = suffix else {
                    return Err(DocsError::QueryEval(
                        "`endswith` argument must be a string".to_owned(),
                    ));
                };
                push_bounded(&mut out, budget.make_bool(text.ends_with(pat.as_str()))?)?;
            }
            Ok(out)
        }
        ("sort_by", [key_expr]) => match input {
            Value::Array(arr) => {
                budget.charge_allocation(1, 0)?;
                let mut keyed: Vec<(Value, Value)> = Vec::with_capacity(arr.len());
                for item in arr {
                    let key = eval_expr(key_expr, item, budget)?
                        .into_iter()
                        .next()
                        .unwrap_or(Value::Null);
                    let cloned_item = budget.clone_value(item)?;
                    keyed.push((key, cloned_item));
                }
                keyed.sort_by(|(lhs, _), (rhs, _)| value_ordering(lhs, rhs));
                Ok(vec![Value::Array(
                    keyed.into_iter().map(|(_, item)| item).collect(),
                )])
            }
            _ => Err(DocsError::QueryEval(
                "`sort_by` expects an array".to_owned(),
            )),
        },
        _ => Err(DocsError::QuerySyntax(format!(
            "unknown function or wrong arity: `{name}` ({} args)",
            args.len()
        ))),
    }
}

fn eval_add(input: &Value, budget: &mut EvalBudget) -> Result<Vec<Value>, DocsError> {
    let Value::Array(arr) = input else {
        return Err(DocsError::QueryEval("`add` expects an array".to_owned()));
    };
    let mut iter = arr.iter().filter(|val| !val.is_null());
    let Some(first) = iter.next() else {
        budget.charge_allocation(1, 0)?;
        return Ok(vec![Value::Null]);
    };
    match first {
        Value::Number(_) => {
            let mut sum = first.as_f64().unwrap_or(0.0);
            for item in iter {
                let num = item.as_f64().ok_or_else(|| {
                    DocsError::QueryEval("`add` cannot mix numbers with non-numbers".to_owned())
                })?;
                sum += num;
            }
            budget.charge_allocation(1, 0)?;
            let rounded = Number::from_f64(sum).ok_or_else(|| {
                DocsError::QueryEval("`add` produced non-finite number".to_owned())
            })?;
            Ok(vec![Value::Number(rounded)])
        }
        Value::String(start) => {
            budget.charge_allocation(1, start.len())?;
            let mut buf = start.clone();
            for item in iter {
                let text = item.as_str().ok_or_else(|| {
                    DocsError::QueryEval("`add` cannot mix strings with non-strings".to_owned())
                })?;
                budget.charge_bytes_only(text.len())?;
                buf.push_str(text);
            }
            Ok(vec![Value::String(buf)])
        }
        Value::Array(start) => {
            budget.charge_allocation(1, 0)?;
            let mut buf = Vec::new();
            for elem in start {
                buf.push(budget.clone_value(elem)?);
            }
            for item in iter {
                let slice = item.as_array().ok_or_else(|| {
                    DocsError::QueryEval("`add` cannot mix arrays with non-arrays".to_owned())
                })?;
                for elem in slice {
                    buf.push(budget.clone_value(elem)?);
                }
            }
            Ok(vec![Value::Array(buf)])
        }
        _ => Err(DocsError::QueryEval(
            "`add` only supports arrays of numbers, strings, or arrays".to_owned(),
        )),
    }
}

fn json_contains(
    haystack: &Value,
    needle: &Value,
    budget: &mut EvalBudget,
) -> Result<bool, DocsError> {
    budget.tick()?;
    match (haystack, needle) {
        (Value::String(text), Value::String(sub)) => Ok(text.contains(sub.as_str())),
        (Value::Array(arr), Value::Array(needles)) => {
            for sub in needles {
                let mut matched = false;
                for item in arr {
                    if json_contains(item, sub, budget)? {
                        matched = true;
                        break;
                    }
                }
                if !matched {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        (Value::Object(map), Value::Object(needles)) => {
            for (key, sub) in needles {
                let Some(val) = map.get(key) else {
                    return Ok(false);
                };
                if !json_contains(val, sub, budget)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        _ => Ok(haystack == needle),
    }
}
