//! Bounded evaluator for compiled `jq`-style [`QueryExpr`](super::query::QueryExpr) ASTs.

use std::cmp::Ordering;

use serde_json::{Map, Number, Value};

use crate::{
    error::DocsError,
    structured::query::{CmpOp, Expr, MAX_EMITTED_VALUES, Postfix},
};

/// Maximum evaluation steps per query invocation (`CS-37`).
const MAX_EVAL_STEPS: usize = 100_000;

struct EvalBudget {
    steps: usize,
}

impl EvalBudget {
    const fn new() -> Self {
        Self { steps: 0 }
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
}

/// Evaluate a parsed root [`Expr`] against `input` under strict step and emission bounds.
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
        Expr::Identity => Ok(vec![input.clone()]),
        Expr::Literal(val) => Ok(vec![val.clone()]),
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
                        push_bounded(&mut out, Value::Bool(is_truthy(&rval)))?;
                    }
                } else {
                    push_bounded(&mut out, Value::Bool(false))?;
                }
            }
            Ok(out)
        }
        Expr::Or(left, right) => {
            let lhs = eval_expr(left, input, budget)?;
            let mut out = Vec::new();
            for lval in &lhs {
                if is_truthy(lval) {
                    push_bounded(&mut out, Value::Bool(true))?;
                } else {
                    for rval in eval_expr(right, input, budget)? {
                        push_bounded(&mut out, Value::Bool(is_truthy(&rval)))?;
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
                    push_bounded(&mut out, Value::Bool(compare_values(lval, *op, rval)))?;
                }
            }
            Ok(out)
        }
        Expr::Postfix(target, postfix) => eval_postfix(target, postfix, input, budget),
        Expr::ArrayCtor(None) => Ok(vec![Value::Array(Vec::new())]),
        Expr::ArrayCtor(Some(inner)) => {
            let items = eval_expr(inner, input, budget)?;
            Ok(vec![Value::Array(items)])
        }
        Expr::ObjectCtor(pairs) => {
            let mut map = Map::with_capacity(pairs.len());
            for (key, val_expr) in pairs {
                let vals = eval_expr(val_expr, input, budget)?;
                let first = vals.into_iter().next().unwrap_or(Value::Null);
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
    push_bounded(out, val.clone())?;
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
        return Ok(eval_expr(target, input, budget).unwrap_or_default());
    }

    let bases = eval_expr(target, input, budget)?;
    let mut out = Vec::new();

    for base in &bases {
        match postfix {
            Postfix::Field(key) => match base {
                Value::Object(map) => {
                    push_bounded(&mut out, map.get(key).cloned().unwrap_or(Value::Null))?;
                }
                Value::Null => push_bounded(&mut out, Value::Null)?,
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
                    push_bounded(&mut out, index_value(base, key)?)?;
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
                push_bounded(&mut out, slice_value(base, start, end)?)?;
            }
            Postfix::Iterate => match base {
                Value::Array(arr) => {
                    for item in arr {
                        push_bounded(&mut out, item.clone())?;
                    }
                }
                Value::Object(map) => {
                    for val in map.values() {
                        push_bounded(&mut out, val.clone())?;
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

fn index_value(base: &Value, key: &Value) -> Result<Value, DocsError> {
    match (base, key) {
        (Value::Null, _) => Ok(Value::Null),
        (Value::Array(arr), Value::Number(num)) => {
            let idx_raw = num
                .as_i64()
                .ok_or_else(|| DocsError::QueryEval("array index must be an integer".to_owned()))?;
            Ok(resolve_signed_index(arr.len(), idx_raw)
                .and_then(|idx| arr.get(idx))
                .cloned()
                .unwrap_or(Value::Null))
        }
        (Value::Object(map), Value::String(field)) => {
            Ok(map.get(field).cloned().unwrap_or(Value::Null))
        }
        _ => Err(DocsError::QueryEval(format!(
            "cannot index {} with {}",
            value_type_name(base),
            value_type_name(key)
        ))),
    }
}

fn slice_value(base: &Value, start: Option<i64>, end: Option<i64>) -> Result<Value, DocsError> {
    match base {
        Value::Null => Ok(Value::Null),
        Value::Array(arr) => {
            let from = start.map_or(0, |raw| clamp_slice_bound(arr.len(), raw));
            let to = end.map_or(arr.len(), |raw| clamp_slice_bound(arr.len(), raw));
            if from >= to {
                Ok(Value::Array(Vec::new()))
            } else {
                Ok(Value::Array(arr.get(from..to).unwrap_or(&[]).to_vec()))
            }
        }
        Value::String(text) => {
            let chars: Vec<char> = text.chars().collect();
            let from = start.map_or(0, |raw| clamp_slice_bound(chars.len(), raw));
            let to = end.map_or(chars.len(), |raw| clamp_slice_bound(chars.len(), raw));
            if from >= to {
                Ok(Value::String(String::new()))
            } else {
                let sliced: String = chars.get(from..to).unwrap_or(&[]).iter().collect();
                Ok(Value::String(sliced))
            }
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
        _ => lhs.to_string().cmp(&rhs.to_string()),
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
                let mut keys: Vec<String> = map.keys().cloned().collect();
                if name == "keys" {
                    keys.sort();
                }
                Ok(vec![Value::Array(
                    keys.into_iter().map(Value::String).collect(),
                )])
            }
            Value::Array(arr) => {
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
        ("values", []) => Ok(match input {
            Value::Null => Vec::new(),
            other => vec![other.clone()],
        }),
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
            Ok(vec![Value::Number(Number::from(count))])
        }
        ("type", []) => Ok(vec![Value::String(value_type_name(input).to_owned())]),
        ("not", []) => Ok(vec![Value::Bool(!is_truthy(input))]),
        ("empty", []) => Ok(Vec::new()),
        ("first", []) => match input {
            Value::Array(arr) => Ok(vec![arr.first().cloned().unwrap_or(Value::Null)]),
            _ => Err(DocsError::QueryEval("`first` expects an array".to_owned())),
        },
        ("last", []) => match input {
            Value::Array(arr) => Ok(vec![arr.last().cloned().unwrap_or(Value::Null)]),
            _ => Err(DocsError::QueryEval("`last` expects an array".to_owned())),
        },
        ("reverse", []) => match input {
            Value::Array(arr) => {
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
                let mut sorted = arr.clone();
                sorted.sort_by(value_ordering);
                Ok(vec![Value::Array(sorted)])
            }
            _ => Err(DocsError::QueryEval("`sort` expects an array".to_owned())),
        },
        ("unique", []) => match input {
            Value::Array(arr) => {
                let mut sorted = arr.clone();
                sorted.sort_by(value_ordering);
                sorted.dedup();
                Ok(vec![Value::Array(sorted)])
            }
            _ => Err(DocsError::QueryEval("`unique` expects an array".to_owned())),
        },
        ("flatten", []) => match input {
            Value::Array(arr) => {
                let mut flat = Vec::new();
                for item in arr {
                    if let Value::Array(nested) = item {
                        for sub in nested {
                            push_bounded(&mut flat, sub.clone())?;
                        }
                    } else {
                        push_bounded(&mut flat, item.clone())?;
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
                let entries = map
                    .iter()
                    .map(|(key, val)| {
                        let mut obj = Map::new();
                        obj.insert("key".to_owned(), Value::String(key.clone()));
                        obj.insert("value".to_owned(), val.clone());
                        Value::Object(obj)
                    })
                    .collect();
                Ok(vec![Value::Array(entries)])
            }
            _ => Err(DocsError::QueryEval(
                "`to_entries` expects an object".to_owned(),
            )),
        },
        ("from_entries", []) => match input {
            Value::Array(arr) => {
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
                    let val = obj.get("value").cloned().unwrap_or(Value::Null);
                    map.insert(key.to_owned(), val);
                }
                Ok(vec![Value::Object(map)])
            }
            _ => Err(DocsError::QueryEval(
                "`from_entries` expects an array".to_owned(),
            )),
        },
        ("ascii_downcase", []) => match input {
            Value::String(text) => Ok(vec![Value::String(text.to_ascii_lowercase())]),
            _ => Err(DocsError::QueryEval(
                "`ascii_downcase` expects a string".to_owned(),
            )),
        },
        ("ascii_upcase", []) => match input {
            Value::String(text) => Ok(vec![Value::String(text.to_ascii_uppercase())]),
            _ => Err(DocsError::QueryEval(
                "`ascii_upcase` expects a string".to_owned(),
            )),
        },
        ("tostring", []) => Ok(vec![Value::String(match input {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        })]),
        ("tonumber", []) => match input {
            Value::Number(_) => Ok(vec![input.clone()]),
            Value::String(text) => {
                let trimmed = text.trim();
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
            Value::Array(arr) => Ok(vec![
                arr.iter()
                    .min_by(|lhs, rhs| value_ordering(lhs, rhs))
                    .cloned()
                    .unwrap_or(Value::Null),
            ]),
            _ => Err(DocsError::QueryEval("`min` expects an array".to_owned())),
        },
        ("max", []) => match input {
            Value::Array(arr) => Ok(vec![
                arr.iter()
                    .max_by(|lhs, rhs| value_ordering(lhs, rhs))
                    .cloned()
                    .unwrap_or(Value::Null),
            ]),
            _ => Err(DocsError::QueryEval("`max` expects an array".to_owned())),
        },
        ("add", []) => eval_add(input),
        ("select", [pred]) => {
            let results = eval_expr(pred, input, budget)?;
            if results.iter().any(is_truthy) {
                Ok(vec![input.clone()])
            } else {
                Ok(Vec::new())
            }
        }
        ("map", [mapper]) => match input {
            Value::Array(arr) => {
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
                push_bounded(&mut out, Value::Bool(present))?;
            }
            Ok(out)
        }
        ("contains", [needle_expr]) => {
            let needles = eval_expr(needle_expr, input, budget)?;
            let mut out = Vec::new();
            for needle in &needles {
                push_bounded(&mut out, Value::Bool(json_contains(input, needle)))?;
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
                push_bounded(&mut out, Value::Bool(text.starts_with(pat.as_str())))?;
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
                push_bounded(&mut out, Value::Bool(text.ends_with(pat.as_str())))?;
            }
            Ok(out)
        }
        ("sort_by", [key_expr]) => match input {
            Value::Array(arr) => {
                let mut keyed: Vec<(Value, Value)> = Vec::with_capacity(arr.len());
                for item in arr {
                    let key = eval_expr(key_expr, item, budget)?
                        .into_iter()
                        .next()
                        .unwrap_or(Value::Null);
                    keyed.push((key, item.clone()));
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

fn eval_add(input: &Value) -> Result<Vec<Value>, DocsError> {
    let Value::Array(arr) = input else {
        return Err(DocsError::QueryEval("`add` expects an array".to_owned()));
    };
    let mut iter = arr.iter().filter(|val| !val.is_null());
    let Some(first) = iter.next() else {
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
            let rounded = Number::from_f64(sum).ok_or_else(|| {
                DocsError::QueryEval("`add` produced non-finite number".to_owned())
            })?;
            Ok(vec![Value::Number(rounded)])
        }
        Value::String(start) => {
            let mut buf = start.clone();
            for item in iter {
                let text = item.as_str().ok_or_else(|| {
                    DocsError::QueryEval("`add` cannot mix strings with non-strings".to_owned())
                })?;
                buf.push_str(text);
            }
            Ok(vec![Value::String(buf)])
        }
        Value::Array(start) => {
            let mut buf = start.clone();
            for item in iter {
                let slice = item.as_array().ok_or_else(|| {
                    DocsError::QueryEval("`add` cannot mix arrays with non-arrays".to_owned())
                })?;
                buf.extend(slice.iter().cloned());
            }
            Ok(vec![Value::Array(buf)])
        }
        _ => Err(DocsError::QueryEval(
            "`add` only supports arrays of numbers, strings, or arrays".to_owned(),
        )),
    }
}

fn json_contains(haystack: &Value, needle: &Value) -> bool {
    match (haystack, needle) {
        (Value::String(text), Value::String(sub)) => text.contains(sub.as_str()),
        (Value::Array(arr), Value::Array(needles)) => needles
            .iter()
            .all(|sub| arr.iter().any(|item| json_contains(item, sub))),
        (Value::Object(map), Value::Object(needles)) => needles
            .iter()
            .all(|(key, sub)| map.get(key).is_some_and(|val| json_contains(val, sub))),
        _ => haystack == needle,
    }
}
