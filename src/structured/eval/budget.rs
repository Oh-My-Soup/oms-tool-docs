//! Execution budget accounting and budgeted comparison/sorting primitives for [`super`].

use std::cmp::Ordering;

use oms_sdk::CancelSignal;
use serde_json::{Map, Value};

use crate::{error::DocsError, structured::query::CmpOp};

/// Maximum evaluation steps per query invocation (`CS-37`).
pub(super) const MAX_EVAL_STEPS: usize = 100_000;

/// Maximum cumulative JSON nodes cloned or constructed during a single query evaluation (`CS-37`).
const MAX_EVAL_NODES: usize = 250_000;

/// Maximum cumulative estimated heap bytes cloned or constructed during evaluation (`CS-37`).
const MAX_EVAL_BYTES: usize = 32 * 1024 * 1024;

/// Conservative per-node memory overhead in bytes for `serde_json::Value` accounting (`CS-37`).
const VALUE_NODE_OVERHEAD_BYTES: usize = 32;

/// Maximum bytes scanned per evaluation step for linear string operations (`CS-37`).
pub(super) const SCAN_BYTES_PER_STEP: usize = 256;

/// Step interval between cooperative [`CancelSignal`] polls inside [`EvalBudget`].
const CANCEL_CHECK_INTERVAL_STEPS: usize = 256;

/// Maximum pre-allocated collection capacity before incremental [`EvalBudget`] checks (`CS-37`).
pub(super) const MAX_PREALLOC_CAPACITY: usize = 4_096;

pub(super) struct EvalBudget<'a> {
    steps: usize,
    nodes: usize,
    bytes: usize,
    cancel: Option<&'a CancelSignal>,
}

impl<'a> EvalBudget<'a> {
    pub(super) const fn new(cancel: Option<&'a CancelSignal>) -> Self {
        Self {
            steps: 0,
            nodes: 0,
            bytes: 0,
            cancel,
        }
    }

    pub(super) fn check_cancelled(&self) -> Result<(), DocsError> {
        if self.cancel.is_some_and(CancelSignal::is_cancelled) {
            return Err(DocsError::Cancelled(
                "structured query cancelled".to_owned(),
            ));
        }
        Ok(())
    }

    pub(super) fn tick(&mut self) -> Result<(), DocsError> {
        self.charge_steps(1)
    }

    pub(super) fn charge_steps(&mut self, add_steps: usize) -> Result<(), DocsError> {
        if add_steps == 0 {
            return Ok(());
        }
        let prev_bucket = self.steps / CANCEL_CHECK_INTERVAL_STEPS;
        let next = self
            .steps
            .checked_add(add_steps)
            .ok_or_else(|| DocsError::LimitExceeded("query step counter overflowed".to_owned()))?;
        if next > MAX_EVAL_STEPS {
            return Err(DocsError::LimitExceeded(format!(
                "query evaluation exceeded maximum step budget ({MAX_EVAL_STEPS})"
            )));
        }
        self.steps = next;
        let next_bucket = next / CANCEL_CHECK_INTERVAL_STEPS;
        if next_bucket > prev_bucket || self.steps == 1 {
            self.check_cancelled()?;
        }
        Ok(())
    }

    pub(super) fn charge_scan_bytes(&mut self, byte_len: usize) -> Result<(), DocsError> {
        let chunks = byte_len / SCAN_BYTES_PER_STEP;
        let steps = chunks
            .checked_add(1)
            .ok_or_else(|| DocsError::LimitExceeded("query step counter overflowed".to_owned()))?;
        self.charge_steps(steps)
    }

    pub(super) fn charge_allocation(
        &mut self,
        add_nodes: usize,
        add_bytes: usize,
    ) -> Result<(), DocsError> {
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

    pub(super) fn charge_bytes_only(&mut self, add_bytes: usize) -> Result<(), DocsError> {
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

    fn ensure_pending_nodes_fit(
        &self,
        pending_stack: usize,
        children: usize,
    ) -> Result<(), DocsError> {
        let total = self
            .nodes
            .checked_add(pending_stack)
            .and_then(|acc| acc.checked_add(children))
            .ok_or_else(|| {
                DocsError::LimitExceeded("query node budget counter overflowed".to_owned())
            })?;
        if total > MAX_EVAL_NODES {
            return Err(DocsError::LimitExceeded(format!(
                "query evaluation exceeded maximum node allocation budget ({MAX_EVAL_NODES})"
            )));
        }
        Ok(())
    }

    pub(super) fn charge_value(&mut self, root: &Value) -> Result<(), DocsError> {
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
                    self.ensure_pending_nodes_fit(stack.len(), arr.len())?;
                    for item in arr {
                        stack.push(item);
                    }
                }
                Value::Object(map) => {
                    self.charge_allocation(1, 0)?;
                    self.ensure_pending_nodes_fit(stack.len(), map.len())?;
                    for (key, child) in map {
                        self.charge_bytes_only(key.len())?;
                        stack.push(child);
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn clone_value(&mut self, val: &Value) -> Result<Value, DocsError> {
        self.charge_value(val)?;
        Ok(val.clone())
    }

    pub(super) fn make_null(&mut self) -> Result<Value, DocsError> {
        self.charge_allocation(1, 0)?;
        Ok(Value::Null)
    }

    pub(super) fn make_bool(&mut self, flag: bool) -> Result<Value, DocsError> {
        self.charge_allocation(1, 0)?;
        Ok(Value::Bool(flag))
    }

    pub(super) fn make_string(&mut self, text: String) -> Result<Value, DocsError> {
        self.charge_allocation(1, text.len())?;
        Ok(Value::String(text))
    }

    pub(super) fn clone_or_null(&mut self, maybe_val: Option<&Value>) -> Result<Value, DocsError> {
        match maybe_val {
            Some(found) => self.clone_value(found),
            None => self.make_null(),
        }
    }
}

const fn value_rank(val: &Value) -> u8 {
    match val {
        Value::Null => 0,
        Value::Bool(false) => 1,
        Value::Bool(true) => 2,
        Value::Number(_) => 3,
        Value::String(_) => 4,
        Value::Array(_) => 5,
        Value::Object(_) => 6,
    }
}

enum OrdFrame<'a> {
    Pair(&'a Value, &'a Value),
    Array(&'a [Value], &'a [Value], usize),
    Object(
        serde_json::map::Iter<'a>,
        serde_json::map::Iter<'a>,
        usize,
        usize,
    ),
}

/// Compare two JSON values in `jq` total order while charging [`EvalBudget`] per visited node
/// and string scan chunk (`CS-37`).
pub(super) fn value_ordering_budgeted(
    lhs: &Value,
    rhs: &Value,
    budget: &mut EvalBudget<'_>,
) -> Result<Ordering, DocsError> {
    let mut stack = vec![OrdFrame::Pair(lhs, rhs)];
    while let Some(frame) = stack.pop() {
        match frame {
            OrdFrame::Pair(left, right) => {
                budget.tick()?;
                let cmp_rank = value_rank(left).cmp(&value_rank(right));
                if cmp_rank != Ordering::Equal {
                    return Ok(cmp_rank);
                }
                match (left, right) {
                    (Value::Number(left_num), Value::Number(right_num)) => {
                        let left_f64 = left_num.as_f64().unwrap_or(0.0);
                        let right_f64 = right_num.as_f64().unwrap_or(0.0);
                        let ord = left_f64.total_cmp(&right_f64);
                        if ord != Ordering::Equal {
                            return Ok(ord);
                        }
                    }
                    (Value::String(left_str), Value::String(right_str)) => {
                        let scan_len = left_str.len().min(right_str.len());
                        budget.charge_steps(scan_len / SCAN_BYTES_PER_STEP)?;
                        let ord = left_str.cmp(right_str);
                        if ord != Ordering::Equal {
                            return Ok(ord);
                        }
                    }
                    (Value::Array(left_arr), Value::Array(right_arr)) => {
                        stack.push(OrdFrame::Array(left_arr, right_arr, 0));
                    }
                    (Value::Object(left_map), Value::Object(right_map)) => {
                        stack.push(OrdFrame::Object(
                            left_map.iter(),
                            right_map.iter(),
                            left_map.len(),
                            right_map.len(),
                        ));
                    }
                    _ => {}
                }
            }
            OrdFrame::Array(left_arr, right_arr, idx) => {
                if let (Some(left_item), Some(right_item)) = (left_arr.get(idx), right_arr.get(idx))
                {
                    stack.push(OrdFrame::Array(left_arr, right_arr, idx.saturating_add(1)));
                    stack.push(OrdFrame::Pair(left_item, right_item));
                } else {
                    let ord = left_arr.len().cmp(&right_arr.len());
                    if ord != Ordering::Equal {
                        return Ok(ord);
                    }
                }
            }
            OrdFrame::Object(mut left_iter, mut right_iter, left_len, right_len) => {
                if let (Some((left_key, left_val)), Some((right_key, right_val))) =
                    (left_iter.next(), right_iter.next())
                {
                    budget.charge_scan_bytes(left_key.len().min(right_key.len()))?;
                    let key_ord = left_key.cmp(right_key);
                    if key_ord != Ordering::Equal {
                        return Ok(key_ord);
                    }
                    stack.push(OrdFrame::Object(left_iter, right_iter, left_len, right_len));
                    stack.push(OrdFrame::Pair(left_val, right_val));
                } else {
                    let ord = left_len.cmp(&right_len);
                    if ord != Ordering::Equal {
                        return Ok(ord);
                    }
                }
            }
        }
    }
    Ok(Ordering::Equal)
}

enum EqFrame<'a> {
    Pair(&'a Value, &'a Value),
    Array(&'a [Value], &'a [Value], usize),
    Object(serde_json::map::Iter<'a>, &'a Map<String, Value>),
}

/// Compare two JSON values for exact [`Value`] equality while charging [`EvalBudget`] per visited
/// node and string scan chunk (`CS-37`).
pub(super) fn value_equals_budgeted(
    lhs: &Value,
    rhs: &Value,
    budget: &mut EvalBudget<'_>,
) -> Result<bool, DocsError> {
    let mut stack = vec![EqFrame::Pair(lhs, rhs)];
    while let Some(frame) = stack.pop() {
        match frame {
            EqFrame::Pair(left, right) => {
                budget.tick()?;
                match (left, right) {
                    (Value::Null, Value::Null) => {}
                    (Value::Bool(left_flag), Value::Bool(right_flag)) => {
                        if left_flag != right_flag {
                            return Ok(false);
                        }
                    }
                    (Value::Number(left_num), Value::Number(right_num)) => {
                        if left_num != right_num {
                            return Ok(false);
                        }
                    }
                    (Value::String(left_str), Value::String(right_str)) => {
                        if left_str.len() != right_str.len() {
                            return Ok(false);
                        }
                        budget.charge_steps(left_str.len() / SCAN_BYTES_PER_STEP)?;
                        if left_str != right_str {
                            return Ok(false);
                        }
                    }
                    (Value::Array(left_arr), Value::Array(right_arr)) => {
                        if left_arr.len() != right_arr.len() {
                            return Ok(false);
                        }
                        stack.push(EqFrame::Array(left_arr, right_arr, 0));
                    }
                    (Value::Object(left_map), Value::Object(right_map)) => {
                        if left_map.len() != right_map.len() {
                            return Ok(false);
                        }
                        stack.push(EqFrame::Object(left_map.iter(), right_map));
                    }
                    _ => return Ok(false),
                }
            }
            EqFrame::Array(left_arr, right_arr, idx) => {
                if let (Some(left_item), Some(right_item)) = (left_arr.get(idx), right_arr.get(idx))
                {
                    stack.push(EqFrame::Array(left_arr, right_arr, idx.saturating_add(1)));
                    stack.push(EqFrame::Pair(left_item, right_item));
                }
            }
            EqFrame::Object(mut left_iter, right_map) => {
                if let Some((left_key, left_val)) = left_iter.next() {
                    budget.charge_scan_bytes(left_key.len())?;
                    let Some(right_val) = right_map.get(left_key) else {
                        return Ok(false);
                    };
                    stack.push(EqFrame::Object(left_iter, right_map));
                    stack.push(EqFrame::Pair(left_val, right_val));
                }
            }
        }
    }
    Ok(true)
}

pub(super) fn compare_values_budgeted(
    lhs: &Value,
    op: CmpOp,
    rhs: &Value,
    budget: &mut EvalBudget<'_>,
) -> Result<bool, DocsError> {
    match op {
        CmpOp::Eq => value_equals_budgeted(lhs, rhs, budget),
        CmpOp::Ne => Ok(!value_equals_budgeted(lhs, rhs, budget)?),
        CmpOp::Lt => Ok(value_ordering_budgeted(lhs, rhs, budget)? == Ordering::Less),
        CmpOp::Le => Ok(matches!(
            value_ordering_budgeted(lhs, rhs, budget)?,
            Ordering::Less | Ordering::Equal
        )),
        CmpOp::Gt => Ok(value_ordering_budgeted(lhs, rhs, budget)? == Ordering::Greater),
        CmpOp::Ge => Ok(matches!(
            value_ordering_budgeted(lhs, rhs, budget)?,
            Ordering::Greater | Ordering::Equal
        )),
    }
}

/// Stable fallible merge sort that immediately aborts when `cmp` exceeds [`EvalBudget`] (`CS-37`).
pub(super) fn sort_vec_budgeted<T, F>(
    mut items: Vec<T>,
    budget: &mut EvalBudget<'_>,
    cmp: &mut F,
) -> Result<Vec<T>, DocsError>
where
    F: FnMut(&T, &T, &mut EvalBudget<'_>) -> Result<Ordering, DocsError>,
{
    let len = items.len();
    if len <= 1 {
        return Ok(items);
    }
    let mid = len / 2;
    let right_half = items.split_off(mid);
    let left_sorted = sort_vec_budgeted(items, budget, cmp)?;
    let right_sorted = sort_vec_budgeted(right_half, budget, cmp)?;

    let mut merged = Vec::with_capacity(len);
    let mut left_iter = left_sorted.into_iter().peekable();
    let mut right_iter = right_sorted.into_iter().peekable();

    while let (Some(lhs), Some(rhs)) = (left_iter.peek(), right_iter.peek()) {
        let ord = cmp(lhs, rhs, budget)?;
        if ord == Ordering::Greater {
            if let Some(item) = right_iter.next() {
                merged.push(item);
            }
        } else if let Some(item) = left_iter.next() {
            merged.push(item);
        }
    }
    merged.extend(left_iter);
    merged.extend(right_iter);
    Ok(merged)
}
