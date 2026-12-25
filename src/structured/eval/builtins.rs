//! Bounded built-in function implementations for the `jq`-style evaluator.

use std::cmp::Ordering;

use serde_json::{Map, Number, Value};

use super::{
    budget::{
        EvalBudget, MAX_EVAL_STEPS, MAX_PREALLOC_CAPACITY, SCAN_BYTES_PER_STEP, sort_vec_budgeted,
        value_equals_budgeted, value_ordering_budgeted,
    },
    eval_expr, is_truthy, push_bounded, value_type_name,
};
use crate::{error::DocsError, structured::query::Expr};

/// Maximum recursion depth allowed inside [`json_contains`] (`CS-37`).
const MAX_CONTAINS_DEPTH: usize = 256;

pub(super) fn eval_builtin(
    name: &str,
    args: &[Expr],
    input: &Value,
    budget: &mut EvalBudget<'_>,
) -> Result<Vec<Value>, DocsError> {
    match (name, args) {
        ("keys" | "keys_unsorted", []) => eval_keys(name, input, budget),
        ("values", []) => match input {
            Value::Null => Ok(Vec::new()),
            other => Ok(vec![budget.clone_value(other)?]),
        },
        ("length", []) => eval_length(input, budget),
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
        ("sort", []) => eval_sort(input, budget),
        ("unique", []) => eval_unique(input, budget),
        ("flatten", []) => eval_flatten(input, budget),
        ("to_entries", []) => eval_to_entries(input, budget),
        ("from_entries", []) => eval_from_entries(input, budget),
        ("ascii_downcase", []) => eval_ascii_case(input, false, budget),
        ("ascii_upcase", []) => eval_ascii_case(input, true, budget),
        ("tostring", []) => eval_tostring(input, budget),
        ("tonumber", []) => eval_tonumber(input, budget),
        ("min", []) => eval_min_max(input, false, budget),
        ("max", []) => eval_min_max(input, true, budget),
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
        ("has", [key_expr]) => eval_has(key_expr, input, budget),
        ("contains", [needle_expr]) => {
            let needles = eval_expr(needle_expr, input, budget)?;
            let mut out = Vec::new();
            for needle in &needles {
                let matched = json_contains(input, needle, budget, 0)?;
                push_bounded(&mut out, budget.make_bool(matched)?)?;
            }
            Ok(out)
        }
        ("startswith", [prefix_expr]) => eval_affix(prefix_expr, input, true, budget),
        ("endswith", [suffix_expr]) => eval_affix(suffix_expr, input, false, budget),
        ("sort_by", [key_expr]) => eval_sort_by(key_expr, input, budget),
        _ => Err(DocsError::QuerySyntax(format!(
            "unknown function or wrong arity: `{name}` ({} args)",
            args.len()
        ))),
    }
}

fn eval_keys(
    name: &str,
    input: &Value,
    budget: &mut EvalBudget<'_>,
) -> Result<Vec<Value>, DocsError> {
    match input {
        Value::Object(map) => {
            if name == "keys" && map.len() > MAX_EVAL_STEPS {
                return Err(DocsError::LimitExceeded(format!(
                    "query evaluation exceeded maximum step budget ({MAX_EVAL_STEPS})"
                )));
            }
            budget.charge_allocation(1, 0)?;
            let mut keys: Vec<String> = Vec::with_capacity(map.len().min(MAX_PREALLOC_CAPACITY));
            for key in map.keys() {
                budget.charge_allocation(1, key.len())?;
                keys.push(key.clone());
            }
            if name == "keys" {
                keys = sort_vec_budgeted(keys, budget, &mut |lhs, rhs, inner_budget| {
                    inner_budget.charge_scan_bytes(lhs.len().min(rhs.len()))?;
                    Ok(lhs.cmp(rhs))
                })?;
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
    }
}

fn eval_length(input: &Value, budget: &mut EvalBudget<'_>) -> Result<Vec<Value>, DocsError> {
    let count = match input {
        Value::Null => 0,
        Value::String(text) => {
            budget.charge_scan_bytes(text.len())?;
            text.chars().count()
        }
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

fn eval_sort(input: &Value, budget: &mut EvalBudget<'_>) -> Result<Vec<Value>, DocsError> {
    let Value::Array(arr) = input else {
        return Err(DocsError::QueryEval("`sort` expects an array".to_owned()));
    };
    if arr.len() > MAX_EVAL_STEPS {
        return Err(DocsError::LimitExceeded(format!(
            "query evaluation exceeded maximum step budget ({MAX_EVAL_STEPS})"
        )));
    }
    budget.charge_value(input)?;
    let sorted = sort_vec_budgeted(arr.clone(), budget, &mut value_ordering_budgeted)?;
    Ok(vec![Value::Array(sorted)])
}

fn eval_unique(input: &Value, budget: &mut EvalBudget<'_>) -> Result<Vec<Value>, DocsError> {
    let Value::Array(arr) = input else {
        return Err(DocsError::QueryEval("`unique` expects an array".to_owned()));
    };
    if arr.len() > MAX_EVAL_STEPS {
        return Err(DocsError::LimitExceeded(format!(
            "query evaluation exceeded maximum step budget ({MAX_EVAL_STEPS})"
        )));
    }
    budget.charge_value(input)?;
    let sorted = sort_vec_budgeted(arr.clone(), budget, &mut value_ordering_budgeted)?;
    let mut deduped: Vec<Value> = Vec::with_capacity(sorted.len().min(MAX_PREALLOC_CAPACITY));
    for item in sorted {
        let is_dup = match deduped.last() {
            Some(prev) => value_equals_budgeted(prev, &item, budget)?,
            None => false,
        };
        if !is_dup {
            deduped.push(item);
        }
    }
    Ok(vec![Value::Array(deduped)])
}

fn eval_flatten(input: &Value, budget: &mut EvalBudget<'_>) -> Result<Vec<Value>, DocsError> {
    let Value::Array(arr) = input else {
        return Err(DocsError::QueryEval(
            "`flatten` expects an array".to_owned(),
        ));
    };
    budget.charge_allocation(1, 0)?;
    let mut flat = Vec::new();
    for item in arr {
        budget.tick()?;
        if let Value::Array(nested) = item {
            for sub in nested {
                budget.tick()?;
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

fn eval_to_entries(input: &Value, budget: &mut EvalBudget<'_>) -> Result<Vec<Value>, DocsError> {
    let Value::Object(map) = input else {
        return Err(DocsError::QueryEval(
            "`to_entries` expects an object".to_owned(),
        ));
    };
    budget.charge_allocation(1, 0)?;
    let mut entries = Vec::with_capacity(map.len().min(MAX_PREALLOC_CAPACITY));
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

fn eval_from_entries(input: &Value, budget: &mut EvalBudget<'_>) -> Result<Vec<Value>, DocsError> {
    let Value::Array(arr) = input else {
        return Err(DocsError::QueryEval(
            "`from_entries` expects an array".to_owned(),
        ));
    };
    budget.charge_allocation(1, 0)?;
    let mut map = Map::new();
    for item in arr {
        let obj = item.as_object().ok_or_else(|| {
            DocsError::QueryEval("`from_entries` expects an array of objects".to_owned())
        })?;
        let key = obj
            .get("key")
            .or_else(|| obj.get("name"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                DocsError::QueryEval("`from_entries` item missing string `key`/`name`".to_owned())
            })?;
        budget.charge_bytes_only(key.len())?;
        let val = budget.clone_or_null(obj.get("value"))?;
        map.insert(key.to_owned(), val);
    }
    Ok(vec![Value::Object(map)])
}

fn eval_ascii_case(
    input: &Value,
    uppercase: bool,
    budget: &mut EvalBudget<'_>,
) -> Result<Vec<Value>, DocsError> {
    let Value::String(text) = input else {
        let label = if uppercase {
            "ascii_upcase"
        } else {
            "ascii_downcase"
        };
        return Err(DocsError::QueryEval(format!("`{label}` expects a string")));
    };
    budget.charge_scan_bytes(text.len())?;
    budget.charge_allocation(1, text.len())?;
    let transformed = if uppercase {
        text.to_ascii_uppercase()
    } else {
        text.to_ascii_lowercase()
    };
    Ok(vec![Value::String(transformed)])
}

fn eval_tostring(input: &Value, budget: &mut EvalBudget<'_>) -> Result<Vec<Value>, DocsError> {
    match input {
        Value::String(text) => {
            budget.charge_allocation(1, text.len())?;
            Ok(vec![Value::String(text.clone())])
        }
        other => {
            budget.charge_value(other)?;
            let rendered = other.to_string();
            budget.charge_bytes_only(rendered.len())?;
            Ok(vec![Value::String(rendered)])
        }
    }
}

fn eval_tonumber(input: &Value, budget: &mut EvalBudget<'_>) -> Result<Vec<Value>, DocsError> {
    match input {
        Value::Number(_) => Ok(vec![budget.clone_value(input)?]),
        Value::String(text) => {
            budget.charge_scan_bytes(text.len())?;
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
    }
}

fn eval_min_max(
    input: &Value,
    is_max: bool,
    budget: &mut EvalBudget<'_>,
) -> Result<Vec<Value>, DocsError> {
    let Value::Array(arr) = input else {
        let label = if is_max { "max" } else { "min" };
        return Err(DocsError::QueryEval(format!("`{label}` expects an array")));
    };
    let mut iter = arr.iter();
    let Some(mut best) = iter.next() else {
        return Ok(vec![budget.make_null()?]);
    };
    budget.tick()?;
    for item in iter {
        budget.tick()?;
        let ord = value_ordering_budgeted(item, best, budget)?;
        if (is_max && ord == Ordering::Greater) || (!is_max && ord == Ordering::Less) {
            best = item;
        }
    }
    Ok(vec![budget.clone_value(best)?])
}

fn eval_has(
    key_expr: &Expr,
    input: &Value,
    budget: &mut EvalBudget<'_>,
) -> Result<Vec<Value>, DocsError> {
    let keys = eval_expr(key_expr, input, budget)?;
    let mut out = Vec::new();
    for key in &keys {
        let present = match (input, key) {
            (Value::Object(map), Value::String(field)) => {
                budget.charge_steps(field.len() / SCAN_BYTES_PER_STEP)?;
                map.contains_key(field)
            }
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

fn eval_affix(
    pattern_expr: &Expr,
    input: &Value,
    is_prefix: bool,
    budget: &mut EvalBudget<'_>,
) -> Result<Vec<Value>, DocsError> {
    let label = if is_prefix { "startswith" } else { "endswith" };
    let patterns = eval_expr(pattern_expr, input, budget)?;
    let Value::String(text) = input else {
        return Err(DocsError::QueryEval(format!(
            "`{label}` expects a string input"
        )));
    };
    let mut out = Vec::new();
    for pattern in &patterns {
        let Value::String(pat) = pattern else {
            return Err(DocsError::QueryEval(format!(
                "`{label}` argument must be a string"
            )));
        };
        budget.charge_scan_bytes(text.len().min(pat.len()))?;
        let matched = if is_prefix {
            text.starts_with(pat.as_str())
        } else {
            text.ends_with(pat.as_str())
        };
        push_bounded(&mut out, budget.make_bool(matched)?)?;
    }
    Ok(out)
}

fn eval_sort_by(
    key_expr: &Expr,
    input: &Value,
    budget: &mut EvalBudget<'_>,
) -> Result<Vec<Value>, DocsError> {
    let Value::Array(arr) = input else {
        return Err(DocsError::QueryEval(
            "`sort_by` expects an array".to_owned(),
        ));
    };
    if arr.len() > MAX_EVAL_STEPS {
        return Err(DocsError::LimitExceeded(format!(
            "query evaluation exceeded maximum step budget ({MAX_EVAL_STEPS})"
        )));
    }
    budget.charge_allocation(1, 0)?;
    let mut keyed: Vec<(Value, Value)> = Vec::with_capacity(arr.len().min(MAX_PREALLOC_CAPACITY));
    for item in arr {
        let key = eval_expr(key_expr, item, budget)?
            .into_iter()
            .next()
            .unwrap_or(Value::Null);
        let cloned_item = budget.clone_value(item)?;
        keyed.push((key, cloned_item));
    }
    let sorted = sort_vec_budgeted(keyed, budget, &mut |(lhs, _), (rhs, _), inner_budget| {
        value_ordering_budgeted(lhs, rhs, inner_budget)
    })?;
    Ok(vec![Value::Array(
        sorted.into_iter().map(|(_, item)| item).collect(),
    )])
}

fn eval_add(input: &Value, budget: &mut EvalBudget<'_>) -> Result<Vec<Value>, DocsError> {
    let Value::Array(arr) = input else {
        return Err(DocsError::QueryEval("`add` expects an array".to_owned()));
    };
    let mut idx = 0_usize;
    let first = loop {
        let Some(item) = arr.get(idx) else {
            budget.charge_allocation(1, 0)?;
            return Ok(vec![Value::Null]);
        };
        budget.tick()?;
        idx = idx.saturating_add(1);
        if !item.is_null() {
            break item;
        }
    };
    let rest = arr.get(idx..).unwrap_or(&[]);
    match first {
        Value::Number(_) => {
            let mut sum = first.as_f64().unwrap_or(0.0);
            for item in rest {
                budget.tick()?;
                if item.is_null() {
                    continue;
                }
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
            for item in rest {
                budget.tick()?;
                if item.is_null() {
                    continue;
                }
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
            let mut buf = Vec::with_capacity(start.len().min(MAX_PREALLOC_CAPACITY));
            for elem in start {
                budget.tick()?;
                buf.push(budget.clone_value(elem)?);
            }
            for item in rest {
                budget.tick()?;
                if item.is_null() {
                    continue;
                }
                let slice = item.as_array().ok_or_else(|| {
                    DocsError::QueryEval("`add` cannot mix arrays with non-arrays".to_owned())
                })?;
                for elem in slice {
                    budget.tick()?;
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
    budget: &mut EvalBudget<'_>,
    depth: usize,
) -> Result<bool, DocsError> {
    if depth >= MAX_CONTAINS_DEPTH {
        return Err(DocsError::LimitExceeded(format!(
            "`contains` exceeded nesting depth limit ({MAX_CONTAINS_DEPTH})"
        )));
    }
    budget.tick()?;
    match (haystack, needle) {
        (Value::String(text), Value::String(sub)) => {
            let scan_bytes = text.len().saturating_add(sub.len());
            budget.charge_steps(scan_bytes / SCAN_BYTES_PER_STEP)?;
            Ok(text.contains(sub.as_str()))
        }
        (Value::Array(arr), Value::Array(needles)) => {
            for sub in needles {
                budget.tick()?;
                let mut matched = false;
                for item in arr {
                    if json_contains(item, sub, budget, depth.saturating_add(1))? {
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
                budget.charge_scan_bytes(key.len())?;
                let Some(val) = map.get(key) else {
                    return Ok(false);
                };
                if !json_contains(val, sub, budget, depth.saturating_add(1))? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        _ => value_equals_budgeted(haystack, needle, budget),
    }
}
