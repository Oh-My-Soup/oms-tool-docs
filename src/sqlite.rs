//! Strictly read-only SQLite inspector (`SqliteInspector`) and OMS Slot 3 tool (`ReadSqliteTool`).
//!
//! Enforces multi-layered read-only safety:
//! 1. `ConfinedRoot` bounded reads into read-only `deserialize_read_exact` for workspace-confined
//!    and brokered snapshots (zero TOCTOU, zero sidecar opens, zero filesystem writes), or
//!    `SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_NO_MUTEX | SQLITE_OPEN_NOFOLLOW` with WAL/sidecar
//!    rejection for direct file opens.
//! 2. `PRAGMA query_only = ON;` and `PRAGMA trusted_schema = OFF;`.
//! 3. Strict SQLite runtime limits (`SQLITE_LIMIT_ATTACHED = 0`, length, SQL length, expr depth).
//! 4. Fail-closed SQLite authorizer callback allowing ONLY `SELECT`/`READ`/safe functions.
//! 5. Pre-execution read-only SQL tokenizer rejecting write/DDL/PRAGMA/ATTACH/multi-statement SQL.
//! 6. `Statement::readonly()` verification prior to stepping.
//! 7. `progress_handler` deadline and cooperative `CancelSignal` enforcement.
//! 8. Explicit handle drops before returning so Windows and POSIX temp dirs clean up cleanly.

pub(crate) mod policy;
pub(crate) mod render;

use std::{
    collections::BTreeSet,
    io::Cursor,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ConflictFootprint, ContentBlock, MountMode,
    RelativeResourcePath, SchedulingClass, SpeculationClass, ToolDescriptor, ToolInvocation,
    ToolOutput,
};
use oms_platform_fs_safe::ConfinedRoot;
use oms_sdk::{CancelSignal, SdkError, Tool, ToolExecutionContext};
use rusqlite::{Connection, MAIN_DB, OpenFlags, limits::Limit};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub use self::policy::validate_readonly_sql;
use self::{
    policy::{
        quote_sqlite_ident, readonly_authorizer, validate_confined_sqlite_sidecars,
        validate_direct_sqlite_file, validate_sqlite_image_header,
    },
    render::{
        render_rows_as_json, render_rows_as_table, render_table_list, sqlite_value_to_json_bounded,
    },
};
use crate::{
    bounds::{
        DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_MAX_SQLITE_ROWS,
        DEFAULT_SQLITE_TIMEOUT, HARD_MAX_INPUT_BYTES, HARD_MAX_OUTPUT_BYTES, HARD_MAX_SQLITE_ROWS,
        clamp_byte_limit, truncate_utf8_bounded,
    },
    error::DocsError,
    io_bridge::{
        default_fs_read_capabilities, default_workspace_read_footprint, invocation_read_footprint,
        parse_non_root_relative_path, read_file_bounded, resolve_authorized_read_budget,
        resolve_root_handle, run_blocking, single_file_fs_read_capabilities,
        validate_workspace_root_handle,
    },
};

/// Canonical OMS tool identifier for [`ReadSqliteTool`].
pub const READ_SQLITE_TOOL_ID: &str = "read_sqlite";

/// Standard 16-byte SQLite 3 database file header magic.
pub const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// Maximum string/blob value size enforced via `SQLITE_LIMIT_LENGTH` (4 MiB).
pub const SQLITE_MAX_LENGTH_BYTES: i32 = 4 * 1024 * 1024;

/// Maximum SQL text size enforced via `SQLITE_LIMIT_SQL_LENGTH` (64 KiB).
pub const SQLITE_MAX_SQL_LENGTH_BYTES: i32 = 64 * 1024;

/// Maximum SQL expression nesting depth (`SQLITE_LIMIT_EXPR_DEPTH`).
pub const SQLITE_MAX_EXPR_DEPTH: i32 = 64;

/// Maximum compound SELECT terms (`SQLITE_LIMIT_COMPOUND_SELECT`).
pub const SQLITE_MAX_COMPOUND_SELECT: i32 = 16;

/// Maximum columns permitted in a SQLite table or SELECT result (`SQLITE_LIMIT_COLUMN`).
pub const SQLITE_MAX_COLUMNS: i32 = 256;

/// Maximum tables returned by table listing (`CS-37`).
const MAX_LISTED_TABLES: usize = 500;

/// Cap for per-table row count probes so giant tables do not scan millions of rows.
const ROW_COUNT_PROBE_CAP: i64 = 50_000;

/// Default sample row count shown in `schema` mode.
const DEFAULT_SCHEMA_SAMPLE_ROWS: usize = 5;

/// Number of SQLite VDBE instructions between deadline/cancel progress polls.
const PROGRESS_HANDLER_STEPS: i32 = 4_096;

/// Output rendering format for [`ReadSqliteTool`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SqliteOutputFormat {
    #[default]
    Table,
    Json,
}

/// Summary of one user table in a SQLite database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqliteTableSummary {
    pub name: String,
    pub row_count: u64,
    pub row_count_capped: bool,
}

/// Schema and sample rows for a single SQLite table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SqliteTableSchema {
    pub table: String,
    pub create_sql: String,
    pub columns: Vec<String>,
    pub sample_rows: Vec<Map<String, Value>>,
}

/// Bounded result of executing a read-only SQLite query.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SqliteQueryResult {
    pub columns: Vec<String>,
    pub rows: Vec<Map<String, Value>>,
    pub truncated: bool,
}

/// Resource and timeout limits applied to [`SqliteInspector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SqliteLimits {
    pub max_rows: usize,
    pub max_result_bytes: usize,
    pub timeout: Duration,
}

impl Default for SqliteLimits {
    fn default() -> Self {
        Self {
            max_rows: DEFAULT_MAX_SQLITE_ROWS,
            max_result_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            timeout: DEFAULT_SQLITE_TIMEOUT,
        }
    }
}

/// Returns `true` if `bytes` begins with the 16-byte SQLite 3 magic header.
pub fn looks_like_sqlite_header(bytes: &[u8]) -> bool {
    bytes.starts_with(SQLITE_HEADER_MAGIC)
}

/// Strictly read-only SQLite connection wrapper with hardened pragmas, limits, and authorizer.
pub struct SqliteInspector {
    conn: Connection,
    limits: SqliteLimits,
}

impl SqliteInspector {
    /// Open an existing on-disk SQLite database strictly read-only (`SQLITE_OPEN_READ_ONLY |
    /// SQLITE_OPEN_NOFOLLOW` + symlink/WAL/sidecar rejection + `PRAGMA query_only = ON` +
    /// authorizer + limits).
    pub fn open_readonly_file(path: &Path, limits: SqliteLimits) -> Result<Self, DocsError> {
        validate_direct_sqlite_file(path)?;
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let conn = Connection::open_with_flags(path, flags).map_err(|err| {
            DocsError::Sqlite(format!("failed opening SQLite database read-only: {err}"))
        })?;
        Self::harden_connection(conn, limits)
    }

    /// Open a workspace-confined SQLite file strictly read-only by loading bounded bytes directly
    /// through [`ConfinedRoot`] into read-only `deserialize_read_exact` (eliminating symlink
    /// TOCTOU windows, WAL/shm/journal sidecar opens, and any filesystem write side effects).
    pub fn open_confined(
        workspace_root: &Path,
        relative_path: &RelativeResourcePath,
        limits: SqliteLimits,
    ) -> Result<Self, DocsError> {
        Self::open_confined_with_max_file_bytes(
            workspace_root,
            relative_path,
            limits,
            HARD_MAX_INPUT_BYTES,
            None,
        )
    }

    pub(crate) fn open_confined_with_max_file_bytes(
        workspace_root: &Path,
        relative_path: &RelativeResourcePath,
        limits: SqliteLimits,
        max_file_bytes: usize,
        grant_max_file_bytes: Option<u64>,
    ) -> Result<Self, DocsError> {
        let capped_max = max_file_bytes.clamp(1, HARD_MAX_INPUT_BYTES);
        let effective_max = grant_max_file_bytes
            .and_then(|limit| usize::try_from(limit).ok())
            .map_or(capped_max, |limit| capped_max.min(limit))
            .max(1);
        let confined = ConfinedRoot::open(workspace_root)?;
        let read = confined.read_file_bounded(relative_path.as_str(), effective_max)?;
        if let Some(limit) = grant_max_file_bytes {
            if read.total_size_bytes > limit {
                return Err(DocsError::CapabilityDenied(format!(
                    "SQLite file `{}` ({} bytes) exceeds granted fs_read max_read_bytes limit ({limit} bytes)",
                    relative_path.as_str(),
                    read.total_size_bytes
                )));
            }
        }
        if read.truncated {
            return Err(DocsError::LimitExceeded(format!(
                "SQLite file `{}` exceeds maximum allowed size ({capped_max} bytes)",
                relative_path.as_str()
            )));
        }
        if !looks_like_sqlite_header(&read.bytes) {
            return Err(DocsError::UnsupportedFormat(format!(
                "file `{}` is not a valid SQLite 3 database",
                relative_path.as_str()
            )));
        }
        validate_confined_sqlite_sidecars(&confined, relative_path)?;
        let label = format!("file `{}`", relative_path.as_str());
        validate_sqlite_image_header(&read.bytes, &label)?;
        Self::from_bytes_readonly(&read.bytes, limits)
    }

    /// Load a bounded SQLite database image from in-memory bytes strictly read-only
    /// (`deserialize_read_exact(..., read_only = true)` + `PRAGMA query_only = ON`).
    pub fn from_bytes_readonly(bytes: &[u8], limits: SqliteLimits) -> Result<Self, DocsError> {
        validate_sqlite_image_header(bytes, "input bytes")?;
        let mut conn = Connection::open_in_memory().map_err(|err| {
            DocsError::Sqlite(format!("failed creating in-memory SQLite handle: {err}"))
        })?;
        conn.deserialize_read_exact(MAIN_DB, Cursor::new(bytes), bytes.len(), true)
            .map_err(|err| {
                DocsError::Sqlite(format!(
                    "failed deserializing SQLite database read-only: {err}"
                ))
            })?;
        Self::harden_connection(conn, limits)
    }

    fn harden_connection(mut conn: Connection, limits: SqliteLimits) -> Result<Self, DocsError> {
        conn.execute_batch("PRAGMA query_only = ON; PRAGMA trusted_schema = OFF;")
            .map_err(|err| {
                DocsError::Sqlite(format!("failed enabling SQLite read-only pragmas: {err}"))
            })?;
        let _prev_len = conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, SQLITE_MAX_LENGTH_BYTES);
        let _prev_sql = conn.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, SQLITE_MAX_SQL_LENGTH_BYTES);
        let _prev_col = conn.set_limit(Limit::SQLITE_LIMIT_COLUMN, SQLITE_MAX_COLUMNS);
        let _prev_expr = conn.set_limit(Limit::SQLITE_LIMIT_EXPR_DEPTH, SQLITE_MAX_EXPR_DEPTH);
        let _prev_comp = conn.set_limit(
            Limit::SQLITE_LIMIT_COMPOUND_SELECT,
            SQLITE_MAX_COMPOUND_SELECT,
        );
        let _prev_att = conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0);
        conn.authorizer(Some(readonly_authorizer)).map_err(|err| {
            DocsError::Sqlite(format!(
                "failed installing SQLite read-only authorizer: {err}"
            ))
        })?;
        Ok(Self { conn, limits })
    }

    fn install_progress_guard(&mut self, cancel: CancelSignal) -> Result<Instant, DocsError> {
        let deadline = Instant::now()
            .checked_add(self.limits.timeout)
            .ok_or_else(|| {
                DocsError::InvalidInput(
                    "SQLite query timeout overflows monotonic clock range".to_owned(),
                )
            })?;
        self.conn
            .progress_handler(
                PROGRESS_HANDLER_STEPS,
                Some(move || cancel.is_cancelled() || Instant::now() >= deadline),
            )
            .map_err(|err| {
                DocsError::Sqlite(format!("failed installing SQLite progress guard: {err}"))
            })?;
        Ok(deadline)
    }

    fn clear_progress_guard(&mut self) {
        if self
            .conn
            .progress_handler(PROGRESS_HANDLER_STEPS, None::<fn() -> bool>)
            .is_err()
        {
            // Connection is being torn down or already finalized.
        }
    }

    fn map_step_error(
        err: &rusqlite::Error,
        cancel: &CancelSignal,
        deadline: Instant,
    ) -> DocsError {
        if cancel.is_cancelled() {
            return DocsError::Cancelled("SQLite query cancelled".to_owned());
        }
        if Instant::now() >= deadline {
            return DocsError::TimedOut("SQLite query exceeded timeout".to_owned());
        }
        let message = err.to_string();
        if message.contains("not authorized") || message.contains("readonly") {
            DocsError::SqlitePolicyViolation(format!("SQLite read-only guard blocked query: {err}"))
        } else {
            DocsError::Sqlite(format!("SQLite query failed: {err}"))
        }
    }

    /// List all user tables (excluding `sqlite_%`) with bounded row counts.
    pub fn list_tables(
        &mut self,
        cancel: &CancelSignal,
    ) -> Result<Vec<SqliteTableSummary>, DocsError> {
        let deadline = self.install_progress_guard(cancel.clone())?;
        let outcome = self.list_tables_inner(cancel, deadline);
        self.clear_progress_guard();
        outcome
    }

    fn list_tables_inner(
        &self,
        cancel: &CancelSignal,
        deadline: Instant,
    ) -> Result<Vec<SqliteTableSummary>, DocsError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name COLLATE NOCASE LIMIT ?1",
            )
            .map_err(|err| Self::map_step_error(&err, cancel, deadline))?;
        let cap_param = i64::try_from(MAX_LISTED_TABLES).unwrap_or(500);
        let mut rows = stmt
            .query([cap_param])
            .map_err(|err| Self::map_step_error(&err, cancel, deadline))?;

        let mut names = Vec::new();
        while let Some(row) = rows
            .next()
            .map_err(|err| Self::map_step_error(&err, cancel, deadline))?
        {
            let name: String = row
                .get(0)
                .map_err(|err| Self::map_step_error(&err, cancel, deadline))?;
            names.push(name);
        }
        drop(rows);
        drop(stmt);

        let mut summaries = Vec::with_capacity(names.len());
        let probe_limit = ROW_COUNT_PROBE_CAP.saturating_add(1);
        for name in names {
            let count_sql = format!(
                "SELECT COUNT(*) FROM (SELECT 1 FROM {} LIMIT {probe_limit})",
                quote_sqlite_ident(&name)
            );
            let counted: i64 = self
                .conn
                .query_row(&count_sql, [], |row| row.get(0))
                .map_err(|err| Self::map_step_error(&err, cancel, deadline))?;
            let capped = counted > ROW_COUNT_PROBE_CAP;
            let row_count = u64::try_from(counted.clamp(0, ROW_COUNT_PROBE_CAP)).unwrap_or(0);
            summaries.push(SqliteTableSummary {
                name,
                row_count,
                row_count_capped: capped,
            });
        }
        Ok(summaries)
    }

    /// Inspect `CREATE TABLE` DDL and up to `sample_limit` sample rows for `table`.
    pub fn inspect_table_schema(
        &mut self,
        table: &str,
        sample_limit: usize,
        cancel: &CancelSignal,
    ) -> Result<SqliteTableSchema, DocsError> {
        let deadline = self.install_progress_guard(cancel.clone())?;
        let outcome = self.inspect_table_schema_inner(table, sample_limit, cancel, deadline);
        self.clear_progress_guard();
        outcome
    }

    fn inspect_table_schema_inner(
        &self,
        table: &str,
        sample_limit: usize,
        cancel: &CancelSignal,
        deadline: Instant,
    ) -> Result<SqliteTableSchema, DocsError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name = ?1",
            )
            .map_err(|err| Self::map_step_error(&err, cancel, deadline))?;
        let mut rows = stmt
            .query([table])
            .map_err(|err| Self::map_step_error(&err, cancel, deadline))?;
        let Some(row) = rows
            .next()
            .map_err(|err| Self::map_step_error(&err, cancel, deadline))?
        else {
            return Err(DocsError::NotFound(format!(
                "SQLite table `{table}` not found"
            )));
        };
        let create_sql: String = row
            .get::<_, Option<String>>(0)
            .map_err(|err| Self::map_step_error(&err, cancel, deadline))?
            .unwrap_or_default();
        drop(rows);
        drop(stmt);

        let clamped_sample = sample_limit.clamp(0, self.limits.max_rows.min(HARD_MAX_SQLITE_ROWS));
        let sample_sql = format!(
            "SELECT * FROM {} LIMIT {clamped_sample}",
            quote_sqlite_ident(table)
        );
        let sample =
            self.execute_query_inner(&sample_sql, clamped_sample.max(1), cancel, deadline)?;
        let sample_rows = if clamped_sample == 0 {
            Vec::new()
        } else {
            sample.rows
        };

        Ok(SqliteTableSchema {
            table: table.to_owned(),
            create_sql,
            columns: sample.columns,
            sample_rows,
        })
    }

    /// Validate and execute a strictly read-only SQL query with bounded row and byte caps.
    pub fn execute_readonly_query(
        &mut self,
        sql: &str,
        max_rows: Option<usize>,
        cancel: &CancelSignal,
    ) -> Result<SqliteQueryResult, DocsError> {
        let clean_sql = validate_readonly_sql(sql)?;
        let effective_limit = max_rows
            .unwrap_or(self.limits.max_rows)
            .clamp(1, HARD_MAX_SQLITE_ROWS);
        let deadline = self.install_progress_guard(cancel.clone())?;
        let outcome = self.execute_query_inner(&clean_sql, effective_limit, cancel, deadline);
        self.clear_progress_guard();
        outcome
    }

    fn execute_query_inner(
        &self,
        clean_sql: &str,
        row_limit: usize,
        cancel: &CancelSignal,
        deadline: Instant,
    ) -> Result<SqliteQueryResult, DocsError> {
        let mut stmt = self
            .conn
            .prepare(clean_sql)
            .map_err(|err| Self::map_step_error(&err, cancel, deadline))?;
        if !stmt.readonly() {
            return Err(DocsError::SqlitePolicyViolation(
                "SQLite rejected non-readonly statement before execution".to_owned(),
            ));
        }

        let raw_columns: Vec<String> = stmt.column_names().map(str::to_owned).collect();
        let columns = disambiguate_column_names(raw_columns);
        let mut rows_iter = stmt
            .query([])
            .map_err(|err| Self::map_step_error(&err, cancel, deadline))?;

        let mut results = Vec::new();
        let mut approx_bytes = 0_usize;
        let mut truncated = false;

        while let Some(row) = rows_iter
            .next()
            .map_err(|err| Self::map_step_error(&err, cancel, deadline))?
        {
            if results.len() >= row_limit || approx_bytes >= self.limits.max_result_bytes {
                truncated = true;
                break;
            }
            let mut obj = Map::with_capacity(columns.len());
            let mut row_exceeded_budget = false;
            for (col_idx, col_name) in columns.iter().enumerate() {
                let remaining = self.limits.max_result_bytes.saturating_sub(approx_bytes);
                if remaining == 0 {
                    row_exceeded_budget = true;
                    break;
                }
                let raw_val = row
                    .get_ref(col_idx)
                    .map_err(|err| Self::map_step_error(&err, cancel, deadline))?;
                let (json_val, cell_cut) = sqlite_value_to_json_bounded(raw_val, remaining);
                let cell_bytes = col_name
                    .len()
                    .saturating_add(estimate_json_value_bytes(&json_val));
                approx_bytes = approx_bytes.saturating_add(cell_bytes);
                obj.insert(col_name.clone(), json_val);
                if cell_cut || approx_bytes > self.limits.max_result_bytes {
                    row_exceeded_budget = true;
                    break;
                }
            }
            if row_exceeded_budget {
                truncated = true;
                if results.is_empty() && !obj.is_empty() {
                    results.push(obj);
                }
                break;
            }
            results.push(obj);
        }
        drop(rows_iter);
        drop(stmt);

        Ok(SqliteQueryResult {
            columns,
            rows: results,
            truncated,
        })
    }
}

fn disambiguate_column_names(raw_names: Vec<String>) -> Vec<String> {
    let mut reserved: BTreeSet<String> = raw_names.iter().cloned().collect();
    let mut assigned: BTreeSet<String> = BTreeSet::new();
    let mut resolved = Vec::with_capacity(raw_names.len());

    for name in raw_names {
        if assigned.insert(name.clone()) {
            resolved.push(name);
            continue;
        }
        let mut suffix = 2_usize;
        loop {
            let candidate = format!("{name}_{suffix}");
            if !reserved.contains(&candidate) && !assigned.contains(&candidate) {
                reserved.insert(candidate.clone());
                assigned.insert(candidate.clone());
                resolved.push(candidate);
                break;
            }
            suffix = suffix.saturating_add(1);
        }
    }

    resolved
}

fn estimate_json_value_bytes(val: &Value) -> usize {
    match val {
        Value::Null | Value::Bool(_) => 8,
        Value::Number(_) => 16,
        Value::String(text) => text.len().saturating_add(4),
        other => other.to_string().len(),
    }
}

/// Configuration for [`ReadSqliteTool`].
#[derive(Debug, Clone)]
pub struct ReadSqliteConfig {
    /// Optional confined workspace directory.
    ///
    /// When `Some`, opens database files strictly beneath this directory with
    /// `SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`. When `None`, reads bounded bytes
    /// through `HostCapProxy` and loads them strictly read-only via `deserialize_read_exact`.
    pub workspace_root: Option<PathBuf>,
    /// Maximum SQLite file bytes accepted in brokered in-memory mode.
    pub max_input_bytes: usize,
    /// Query execution row, byte, and timeout limits.
    pub limits: SqliteLimits,
}

impl Default for ReadSqliteConfig {
    fn default() -> Self {
        Self {
            workspace_root: None,
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            limits: SqliteLimits::default(),
        }
    }
}

/// Confined, strictly read-only OMS Slot 3 tool (`read_sqlite`) for SQLite schema inspection
/// and bounded `SELECT` query execution.
#[derive(Debug, Clone, Default)]
pub struct ReadSqliteTool {
    config: ReadSqliteConfig,
}

impl ReadSqliteTool {
    /// Create a brokered zero-FS [`ReadSqliteTool`] with default limits.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a [`ReadSqliteTool`] with custom configuration.
    pub const fn with_config(config: ReadSqliteConfig) -> Self {
        Self { config }
    }

    /// Bind this tool to a handle-confined local workspace root directory using
    /// `SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`.
    pub fn with_workspace_root(mut self, workspace_root: impl Into<PathBuf>) -> Self {
        self.config.workspace_root = Some(workspace_root.into());
        self
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadSqliteInput {
    #[serde(default)]
    root_handle: Option<String>,
    path: String,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    table: Option<String>,
    #[serde(default)]
    sql: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    format: Option<SqliteOutputFormat>,
    #[serde(default)]
    max_output_bytes: Option<usize>,
}

#[async_trait]
impl Tool for ReadSqliteTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: READ_SQLITE_TOOL_ID.to_owned(),
            description: "Inspect SQLite database tables/schemas and run strictly read-only bounded SELECT queries (`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON` + authorizer) with Markdown table or JSON output.".to_owned(),
            input_schema_json: serde_json::json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["path"],
                "properties": {
                    "root_handle": { "type": "string", "minLength": 1, "description": "Optional workspace root handle (defaults to \"workspace\")." },
                    "path": { "type": "string", "minLength": 1, "description": "Workspace-relative path to the SQLite database." },
                    "action": { "type": "string", "enum": ["tables", "schema", "query"], "description": "Action to perform (defaults from `sql` or `table`, else \"tables\")." },
                    "table": { "type": "string", "description": "Table name for action=\"schema\"." },
                    "sql": { "type": "string", "description": "Strictly read-only SELECT/WITH/VALUES query for action=\"query\"." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": HARD_MAX_SQLITE_ROWS, "description": "Maximum rows returned." },
                    "format": { "type": "string", "enum": ["table", "json"], "description": "Output format (defaults to \"table\")." },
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
        let input: ReadSqliteInput = serde_json::from_value(arguments.clone()).map_err(|err| {
            SdkError::InvalidArgument(format!("invalid read_sqlite input: {err}"))
        })?;
        let root_handle = resolve_root_handle(input.root_handle)?;
        let relative_path = parse_non_root_relative_path(&input.path, READ_SQLITE_TOOL_ID)?;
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
        let input: ReadSqliteInput = serde_json::from_value(invocation.arguments_json.clone())
            .map_err(|err| {
                SdkError::InvalidArgument(format!("invalid read_sqlite input: {err}"))
            })?;
        let root_handle = resolve_root_handle(input.root_handle)?;
        let relative_path = parse_non_root_relative_path(&input.path, READ_SQLITE_TOOL_ID)?;
        let max_output = clamp_byte_limit(
            input.max_output_bytes,
            self.config.limits.max_result_bytes,
            HARD_MAX_OUTPUT_BYTES,
        );
        let output_format = input.format.unwrap_or_default();

        let action = match input.action.as_deref() {
            Some("tables") => "tables",
            Some("schema") => "schema",
            Some("query") => "query",
            Some(other) => {
                return Err(SdkError::InvalidArgument(format!(
                    "unsupported read_sqlite action `{other}` (expected \"tables\", \"schema\", or \"query\")"
                )));
            }
            None => {
                if input.sql.is_some() {
                    "query"
                } else if input.table.is_some() {
                    "schema"
                } else {
                    "tables"
                }
            }
        };

        if ctx.cancel.is_cancelled() {
            return Err(DocsError::Cancelled("SQLite tool call cancelled".to_owned()).into());
        }

        let action_plan = match action {
            "tables" => SqliteActionPlan::Tables,
            "schema" => {
                let table = input.table.ok_or_else(|| {
                    SdkError::InvalidArgument(
                        "read_sqlite action=\"schema\" requires `table`".to_owned(),
                    )
                })?;
                SqliteActionPlan::Schema {
                    table,
                    sample_limit: input.limit.unwrap_or(DEFAULT_SCHEMA_SAMPLE_ROWS),
                }
            }
            "query" => {
                let sql = input.sql.ok_or_else(|| {
                    SdkError::InvalidArgument(
                        "read_sqlite action=\"query\" requires `sql`".to_owned(),
                    )
                })?;
                SqliteActionPlan::Query {
                    sql,
                    limit: input.limit,
                }
            }
            _ => {
                return Err(SdkError::InvalidArgument(
                    "invalid read_sqlite action".to_owned(),
                ));
            }
        };

        let limits = SqliteLimits {
            max_result_bytes: max_output,
            ..self.config.limits
        };

        let source = if let Some(ref workspace_root) = self.config.workspace_root {
            validate_workspace_root_handle(&root_handle)?;
            let max_input = self.config.max_input_bytes.clamp(1, HARD_MAX_INPUT_BYTES);
            let budget = resolve_authorized_read_budget(
                &invocation,
                &root_handle,
                &relative_path,
                max_input,
            )?;
            SqliteSource::Confined {
                workspace_root: workspace_root.clone(),
                max_file_bytes: max_input,
                grant_max_file_bytes: budget.grant_limit_bytes,
            }
        } else {
            let max_input = self.config.max_input_bytes.clamp(1, HARD_MAX_INPUT_BYTES);
            let file_bytes = read_file_bounded(
                None,
                &invocation,
                &ctx,
                &root_handle,
                &relative_path,
                max_input,
                true,
            )
            .await?;
            SqliteSource::InMemory(file_bytes.bytes)
        };

        let cancel_for_worker = ctx.cancel.clone();
        let path_for_worker = relative_path.clone();

        let output = run_blocking(&ctx.cancel, move || {
            if cancel_for_worker.is_cancelled() {
                return Err(DocsError::Cancelled("SQLite query cancelled".to_owned()));
            }
            let mut inspector = match source {
                SqliteSource::Confined {
                    workspace_root,
                    max_file_bytes,
                    grant_max_file_bytes,
                } => SqliteInspector::open_confined_with_max_file_bytes(
                    &workspace_root,
                    &path_for_worker,
                    limits,
                    max_file_bytes,
                    grant_max_file_bytes,
                )?,
                SqliteSource::InMemory(bytes) => {
                    SqliteInspector::from_bytes_readonly(&bytes, limits)?
                }
            };

            let outcome = execute_sqlite_action(
                &mut inspector,
                action_plan,
                &path_for_worker,
                output_format,
                max_output,
                &cancel_for_worker,
            );

            // Explicitly drop the SQLite connection before returning (Windows tempdir safety).
            drop(inspector);
            outcome
        })
        .await?;

        Ok(output)
    }
}

enum SqliteSource {
    Confined {
        workspace_root: PathBuf,
        max_file_bytes: usize,
        grant_max_file_bytes: Option<u64>,
    },
    InMemory(Vec<u8>),
}

enum SqliteActionPlan {
    Tables,
    Schema { table: String, sample_limit: usize },
    Query { sql: String, limit: Option<usize> },
}

fn execute_sqlite_action(
    inspector: &mut SqliteInspector,
    plan: SqliteActionPlan,
    relative_path: &RelativeResourcePath,
    output_format: SqliteOutputFormat,
    max_output: usize,
    cancel: &CancelSignal,
) -> Result<ToolOutput, DocsError> {
    match plan {
        SqliteActionPlan::Tables => {
            let tables = inspector.list_tables(cancel)?;
            let raw_text = match output_format {
                SqliteOutputFormat::Table => render_table_list(&tables),
                SqliteOutputFormat::Json => {
                    serde_json::to_string_pretty(&tables).unwrap_or_else(|_| "[]".to_owned())
                }
            };
            let (text, truncated) = truncate_utf8_bounded(raw_text, max_output);
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text { text }],
                details_json: serde_json::json!({
                    "path": relative_path.as_str(),
                    "action": "tables",
                    "table_count": tables.len(),
                    "tables": tables,
                    "truncated": truncated,
                }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        SqliteActionPlan::Schema {
            table,
            sample_limit,
        } => {
            let schema = inspector.inspect_table_schema(&table, sample_limit, cancel)?;
            let (text, truncated) = match output_format {
                SqliteOutputFormat::Table => {
                    let prefix = format!("{}\n\nSample rows:\n", schema.create_sql);
                    let remaining_for_table = max_output.saturating_sub(prefix.len());
                    if remaining_for_table == 0 {
                        let (bounded_prefix, prefix_cut) =
                            truncate_utf8_bounded(prefix, max_output);
                        (bounded_prefix, prefix_cut || !schema.columns.is_empty())
                    } else {
                        let (table_md, table_cut) = render_rows_as_table(
                            &schema.columns,
                            &schema.sample_rows,
                            false,
                            remaining_for_table,
                        );
                        let combined = format!("{prefix}{table_md}");
                        let (bounded, final_cut) = truncate_utf8_bounded(combined, max_output);
                        (bounded, table_cut || final_cut)
                    }
                }
                SqliteOutputFormat::Json => {
                    let json_str =
                        serde_json::to_string_pretty(&schema).unwrap_or_else(|_| "{}".to_owned());
                    truncate_utf8_bounded(json_str, max_output)
                }
            };
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text { text }],
                details_json: serde_json::json!({
                    "path": relative_path.as_str(),
                    "action": "schema",
                    "table": schema.table,
                    "columns": schema.columns,
                    "sample_row_count": schema.sample_rows.len(),
                    "truncated": truncated,
                }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        SqliteActionPlan::Query { sql, limit } => {
            let result = inspector.execute_readonly_query(&sql, limit, cancel)?;
            let (text, text_cut) = match output_format {
                SqliteOutputFormat::Table => render_rows_as_table(
                    &result.columns,
                    &result.rows,
                    result.truncated,
                    max_output,
                ),
                SqliteOutputFormat::Json => render_rows_as_json(&result.rows, max_output),
            };
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text { text }],
                details_json: serde_json::json!({
                    "path": relative_path.as_str(),
                    "action": "query",
                    "columns": result.columns,
                    "row_count": result.rows.len(),
                    "truncated": result.truncated || text_cut,
                    "format": output_format,
                }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }
    }
}
