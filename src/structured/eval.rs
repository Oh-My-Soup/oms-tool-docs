//! Bounded evaluator for compiled `jq`-style [`QueryExpr`](super::query::QueryExpr) ASTs.

mod budget;
mod builtins;

use oms_sdk::CancelSignal;
use serde_json::{Map, Value};

use self::{
    budget::{EvalBudget, MAX_PREALLOC_CAPACITY, SCAN_BYTES_PER_STEP, compare_values_budgeted},
    builtins::eval_builtin,
};
use crate::{
    error::DocsError,
    structured::query::{Expr, MAX_EMITTED_VALUES, Postfix},
};

/// Evaluate a parsed root [`Expr`] against `input` under strict step, node, memory, and emission
/// bounds.
pub(crate) fn evaluate_root(root: &Expr, input: &Value) -> Result<Vec<Value>, DocsError> {
    evaluate_root_with_cancel(root, input, None)
}

/// Evaluate a parsed root [`Expr`] against `input` under strict bounds with optional cooperative
/// cancellation.
pub(crate) fn evaluate_root_with_cancel(
    root: &Expr,
    input: &Value,
    cancel: Option<&CancelSignal>,
) -> Result<Vec<Value>, DocsError> {
    let mut budget = EvalBudget::new(cancel);
    budget.check_cancelled()?;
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

fn eval_expr(
    expr: &Expr,
    input: &Value,
    budget: &mut EvalBudget<'_>,
) -> Result<Vec<Value>, DocsError> {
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
                    let cmp = compare_values_budgeted(lval, *op, rval, budget)?;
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
    budget: &mut EvalBudget<'_>,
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
    budget: &mut EvalBudget<'_>,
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
                Value::Object(map) => {
                    budget.charge_steps(key.len() / SCAN_BYTES_PER_STEP)?;
                    push_bounded(&mut out, budget.clone_or_null(map.get(key))?)?;
                }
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

fn index_value(base: &Value, key: &Value, budget: &mut EvalBudget<'_>) -> Result<Value, DocsError> {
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
        (Value::Object(map), Value::String(field)) => {
            budget.charge_steps(field.len() / SCAN_BYTES_PER_STEP)?;
            budget.clone_or_null(map.get(field))
        }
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
    budget: &mut EvalBudget<'_>,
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
            let mut out = Vec::with_capacity(slice.len().min(MAX_PREALLOC_CAPACITY));
            for item in slice {
                out.push(budget.clone_value(item)?);
            }
            Ok(Value::Array(out))
        }
        Value::String(text) => {
            budget.charge_scan_bytes(text.len())?;
            let char_count = text.chars().count();
            let from = start.map_or(0, |raw| clamp_slice_bound(char_count, raw));
            let to = end.map_or(char_count, |raw| clamp_slice_bound(char_count, raw));
            if from >= to {
                return budget.make_string(String::new());
            }
            let mut start_byte = text.len();
            let mut end_byte = text.len();
            for (char_idx, (byte_idx, _)) in text.char_indices().enumerate() {
                if char_idx == from {
                    start_byte = byte_idx;
                }
                if char_idx == to {
                    end_byte = byte_idx;
                    break;
                }
            }
            let sliced = text.get(start_byte..end_byte).unwrap_or("");
            budget.charge_allocation(1, sliced.len())?;
            Ok(Value::String(sliced.to_owned()))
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
