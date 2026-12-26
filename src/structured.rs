//! Bounded JSON/JSONL/YAML/TOML structural query engine (`StructuredQueryEngine`) and OMS Slot 3
//! tool (`ReadJsonTool`) — zero external binaries spawned.

pub(crate) mod eval;
pub(crate) mod query;
pub(crate) mod yaml;

use std::path::PathBuf;

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ConflictFootprint, ContentBlock, MountMode, SchedulingClass,
    SpeculationClass, ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_sdk::{CancelSignal, SdkError, Tool, ToolExecutionContext};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};

pub use self::query::{MAX_EMITTED_VALUES, MAX_QUERY_BYTES, QueryExpr};
use crate::{
    bounds::{
        DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_OUTPUT_BYTES, HARD_MAX_INPUT_BYTES,
        HARD_MAX_OUTPUT_BYTES, StructuredFormat, clamp_byte_limit, truncate_utf8_bounded,
    },
    error::DocsError,
    io_bridge::{
        default_fs_read_capabilities, default_workspace_read_footprint, invocation_read_footprint,
        parse_non_root_relative_path, read_file_bounded, resolve_root_handle, run_blocking,
        single_file_fs_read_capabilities,
    },
};

/// Canonical OMS tool identifier for [`ReadJsonTool`].
pub const READ_JSON_TOOL_ID: &str = "read_json";

/// Default maximum results returned per page when `limit` is omitted.
pub const DEFAULT_JSON_PAGE_LIMIT: usize = 100;

/// Hard maximum results returned per page.
pub const HARD_JSON_PAGE_LIMIT: usize = 1_000;

/// Maximum JSONL lines parsed from a single file (`CS-37`).
const MAX_JSONL_LINES: usize = 50_000;

/// Structured output returned by [`StructuredQueryEngine`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StructuredQueryResult {
    pub format: StructuredFormat,
    pub total_results: usize,
    pub offset: usize,
    pub values: Vec<Value>,
    pub truncated: bool,
}

/// Pure-Rust bounded structured data parser and `jq`-style query engine for JSON, JSONL, YAML,
/// and TOML.
#[derive(Debug, Clone, Copy, Default)]
pub struct StructuredQueryEngine;

impl StructuredQueryEngine {
    /// Parse `text` in `format` into a [`serde_json::Value`] tree.
    pub fn parse_document(format: StructuredFormat, text: &str) -> Result<Value, DocsError> {
        let cleaned = text.strip_prefix('\u{feff}').unwrap_or(text);
        match format {
            StructuredFormat::Json => serde_json::from_str::<Value>(cleaned).map_err(|err| {
                DocsError::StructuredParse(format!(
                    "invalid JSON at line {}, column {}",
                    err.line(),
                    err.column()
                ))
            }),
            StructuredFormat::Jsonl => {
                let mut rows = Vec::new();
                for (line_idx, raw_line) in cleaned.lines().enumerate() {
                    let trimmed = raw_line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if rows.len() >= MAX_JSONL_LINES {
                        return Err(DocsError::LimitExceeded(format!(
                            "JSONL file exceeds maximum line cap ({MAX_JSONL_LINES})"
                        )));
                    }
                    let val = serde_json::from_str::<Value>(trimmed).map_err(|err| {
                        DocsError::StructuredParse(format!(
                            "invalid JSONL entry at line {}: column {}",
                            line_idx.saturating_add(1),
                            err.column()
                        ))
                    })?;
                    rows.push(val);
                }
                Ok(Value::Array(rows))
            }
            StructuredFormat::Yaml => yaml::parse_yaml_to_json(cleaned),
            StructuredFormat::Toml => {
                let toml_val: toml::Value = toml::from_str(cleaned).map_err(|err| {
                    DocsError::StructuredParse(format!("invalid TOML: {}", err.message()))
                })?;
                Ok(toml_to_json(toml_val))
            }
        }
    }

    /// Parse `text` (auto-detecting format when `format` is `None`) and evaluate `query` with
    /// optional `offset`/`limit` pagination.
    pub fn query_text(
        path_hint: &str,
        text: &str,
        format: Option<StructuredFormat>,
        query: &str,
        offset: usize,
        limit: Option<usize>,
    ) -> Result<StructuredQueryResult, DocsError> {
        Self::query_text_with_cancel(path_hint, text, format, query, offset, limit, None)
    }

    pub(crate) fn query_text_with_cancel(
        path_hint: &str,
        text: &str,
        format: Option<StructuredFormat>,
        query: &str,
        offset: usize,
        limit: Option<usize>,
        cancel: Option<&CancelSignal>,
    ) -> Result<StructuredQueryResult, DocsError> {
        if cancel.is_some_and(CancelSignal::is_cancelled) {
            return Err(DocsError::Cancelled(
                "structured query cancelled".to_owned(),
            ));
        }
        let detected = format.unwrap_or_else(|| StructuredFormat::detect(path_hint, text));
        let root = Self::parse_document(detected, text)?;
        if cancel.is_some_and(CancelSignal::is_cancelled) {
            return Err(DocsError::Cancelled(
                "structured query cancelled".to_owned(),
            ));
        }
        let compiled = QueryExpr::parse(query)?;
        let all_values = compiled.eval_with_cancel(&root, cancel)?;
        let total_results = all_values.len();

        let (values, truncated) = match limit {
            Some(lim) => {
                let clamped = lim.clamp(1, HARD_JSON_PAGE_LIMIT);
                let page: Vec<Value> = all_values.into_iter().skip(offset).take(clamped).collect();
                let more = offset.saturating_add(page.len()) < total_results;
                (page, more)
            }
            None if offset > 0 => {
                let page: Vec<Value> = all_values
                    .into_iter()
                    .skip(offset)
                    .take(DEFAULT_JSON_PAGE_LIMIT)
                    .collect();
                let more = offset.saturating_add(page.len()) < total_results;
                (page, more)
            }
            None => (all_values, false),
        };

        Ok(StructuredQueryResult {
            format: detected,
            total_results,
            offset,
            values,
            truncated,
        })
    }

    /// Format evaluated JSON values under `raw` (`-r`) and `compact` (`-c`) flags.
    pub fn format_values(
        values: &[Value],
        raw: bool,
        compact: bool,
        max_output_bytes: usize,
    ) -> (String, bool) {
        let mut out = String::new();
        let mut early_truncated = false;
        for (idx, val) in values.iter().enumerate() {
            if out.len() > max_output_bytes {
                early_truncated = true;
                break;
            }
            if idx > 0 {
                out.push('\n');
            }
            if raw {
                if let Some(text) = val.as_str() {
                    out.push_str(text);
                    continue;
                }
            }
            let rendered = if compact {
                serde_json::to_string(val).unwrap_or_else(|_| "null".to_owned())
            } else {
                serde_json::to_string_pretty(val).unwrap_or_else(|_| "null".to_owned())
            };
            out.push_str(&rendered);
        }
        let (bounded, cut) = truncate_utf8_bounded(out, max_output_bytes);
        (bounded, early_truncated || cut)
    }
}

fn toml_to_json(val: toml::Value) -> Value {
    match val {
        toml::Value::String(text) => Value::String(text),
        toml::Value::Integer(num) => Value::Number(Number::from(num)),
        toml::Value::Float(num) => {
            Number::from_f64(num).map_or_else(|| Value::String(num.to_string()), Value::Number)
        }
        toml::Value::Boolean(flag) => Value::Bool(flag),
        toml::Value::Datetime(dt) => Value::String(dt.to_string()),
        toml::Value::Array(arr) => Value::Array(arr.into_iter().map(toml_to_json).collect()),
        toml::Value::Table(table) => {
            let mut map = Map::with_capacity(table.len());
            for (key, item) in table {
                map.insert(key, toml_to_json(item));
            }
            Value::Object(map)
        }
    }
}

/// Configuration for [`ReadJsonTool`].
#[derive(Debug, Clone)]
pub struct ReadJsonConfig {
    /// Optional confined workspace directory. When `None`, reads route via `HostCapProxy`.
    pub workspace_root: Option<PathBuf>,
    /// Maximum structured file size loaded into memory.
    pub max_input_bytes: usize,
    /// Default maximum output bytes returned by a query.
    pub max_output_bytes: usize,
}

impl Default for ReadJsonConfig {
    fn default() -> Self {
        Self {
            workspace_root: None,
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
        }
    }
}

/// Confined OMS Slot 3 tool (`read_json`) for bounded `jq`-style structural queries over
/// JSON, JSONL/NDJSON, YAML, and TOML files without spawning external binaries.
#[derive(Debug, Clone, Default)]
pub struct ReadJsonTool {
    config: ReadJsonConfig,
}

impl ReadJsonTool {
    /// Create a brokered [`ReadJsonTool`] with default security bounds.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a [`ReadJsonTool`] with custom configuration.
    pub const fn with_config(config: ReadJsonConfig) -> Self {
        Self { config }
    }

    /// Bind this tool to a handle-confined local workspace root directory.
    pub fn with_workspace_root(mut self, workspace_root: impl Into<PathBuf>) -> Self {
        self.config.workspace_root = Some(workspace_root.into());
        self
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadJsonInput {
    #[serde(default)]
    root_handle: Option<String>,
    path: String,
    #[serde(default)]
    query: Option<String>,
    #[serde(default)]
    format: Option<StructuredFormat>,
    #[serde(default)]
    raw: bool,
    #[serde(default)]
    compact: bool,
    #[serde(default)]
    offset: Option<usize>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    max_output_bytes: Option<usize>,
}

#[async_trait]
impl Tool for ReadJsonTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: READ_JSON_TOOL_ID.to_owned(),
            description: "Run pure-Rust bounded `jq`-style structural queries (`.a.b[0]`, slices, `.[]`, pipes, `keys`, `length`, `select(...)`, `map(...)`) over JSON, JSONL, YAML, or TOML files without spawning external binaries.".to_owned(),
            input_schema_json: serde_json::json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["path"],
                "properties": {
                    "root_handle": { "type": "string", "minLength": 1, "description": "Optional workspace root handle (defaults to \"workspace\")." },
                    "path": { "type": "string", "minLength": 1, "description": "Workspace-relative path to the JSON, JSONL, YAML, or TOML file. JSONL, and YAML with several documents, is read as an array." },
                    "query": { "type": "string", "description": "Pure-Rust jq-style filter expression (defaults to \".\")." },
                    "format": { "type": "string", "enum": ["json", "jsonl", "yaml", "toml"], "description": "Optional explicit format override." },
                    "raw": { "type": "boolean", "description": "Emit string values without JSON quotes (like `jq -r`)." },
                    "compact": { "type": "boolean", "description": "Emit compact single-line JSON (like `jq -c`)." },
                    "offset": { "type": "integer", "minimum": 0, "description": "Zero-based result pagination offset." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": HARD_JSON_PAGE_LIMIT, "description": "Maximum result values returned." },
                    "max_output_bytes": { "type": "integer", "minimum": 1, "maximum": HARD_MAX_OUTPUT_BYTES, "description": "Maximum UTF-8 bytes returned." }
                }
            }),
            scheduling_class: SchedulingClass::Read,
            conflict_footprint: default_workspace_read_footprint(),
            approval_severity: ApprovalSeverity::Low,
            speculation_class: SpeculationClass::SnapshotRead,
            mount_mode: MountMode::TopLevel,
            required_capabilities: default_fs_read_capabilities(self.config.max_input_bytes),
        }
    }

    fn invocation_capabilities(&self, arguments: &Value) -> Result<Vec<CapabilitySpec>, SdkError> {
        let input: ReadJsonInput = serde_json::from_value(arguments.clone())
            .map_err(|err| SdkError::InvalidArgument(format!("invalid read_json input: {err}")))?;
        let root_handle = resolve_root_handle(input.root_handle)?;
        let relative_path = parse_non_root_relative_path(&input.path, READ_JSON_TOOL_ID)?;
        let max_input = self.config.max_input_bytes.clamp(1, HARD_MAX_INPUT_BYTES);
        Ok(single_file_fs_read_capabilities(
            self.config.workspace_root.as_deref(),
            root_handle,
            relative_path,
            max_input,
        )?)
    }

    fn invocation_footprint(&self, arguments: &Value) -> Option<ConflictFootprint> {
        invocation_read_footprint(arguments)
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        let input: ReadJsonInput = serde_json::from_value(invocation.arguments_json.clone())
            .map_err(|err| SdkError::InvalidArgument(format!("invalid read_json input: {err}")))?;
        let root_handle = resolve_root_handle(input.root_handle)?;
        let relative_path = parse_non_root_relative_path(&input.path, READ_JSON_TOOL_ID)?;
        let max_input = self.config.max_input_bytes.clamp(1, HARD_MAX_INPUT_BYTES);
        let max_output = clamp_byte_limit(
            input.max_output_bytes,
            self.config.max_output_bytes,
            HARD_MAX_OUTPUT_BYTES,
        );

        let file_bytes = read_file_bounded(
            self.config.workspace_root.as_deref(),
            &invocation,
            &ctx,
            &root_handle,
            &relative_path,
            max_input,
            true,
        )
        .await?;

        let query_str = input.query.unwrap_or_else(|| ".".to_owned());
        let path_hint = relative_path.as_str().to_owned();
        let format_override = input.format;
        let offset = input.offset.unwrap_or(0);
        let limit = input.limit;
        let raw_flag = input.raw;
        let compact_flag = input.compact;
        let raw_bytes = file_bytes.bytes;
        let query_for_worker = query_str.clone();
        let cancel_for_worker = ctx.cancel.clone();

        let (result, text, text_cut) = run_blocking(&ctx.cancel, move || {
            let utf8 = String::from_utf8(raw_bytes).map_err(|_| {
                DocsError::StructuredParse(format!("file `{path_hint}` is not valid UTF-8 text"))
            })?;
            let query_res = StructuredQueryEngine::query_text_with_cancel(
                &path_hint,
                &utf8,
                format_override,
                &query_for_worker,
                offset,
                limit,
                Some(&cancel_for_worker),
            )?;
            let (formatted, cut) = StructuredQueryEngine::format_values(
                &query_res.values,
                raw_flag,
                compact_flag,
                max_output,
            );
            Ok((query_res, formatted, cut))
        })
        .await?;

        let details_json = serde_json::json!({
            "path": relative_path.as_str(),
            "format": result.format.as_str(),
            "query": query_str,
            "total_results": result.total_results,
            "returned_results": result.values.len(),
            "offset": result.offset,
            "truncated": result.truncated || text_cut,
        });

        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text { text }],
            details_json,
            is_error: false,
            artifacts: Vec::new(),
        })
    }
}
