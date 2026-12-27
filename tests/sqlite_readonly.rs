//! Behavior-named integration tests for `SqliteInspector` and `ReadSqliteTool`
//! (read-only schema/table/query execution, write-statement rejection, brokered zero-FS mode,
//! and confinement checks — dropping all SQLite handles before tempdir cleanup!).

use std::{fs, path::Path, sync::Arc};

use async_trait::async_trait;
use oms_contracts::{
    BranchId, CapabilitySpec, ContentBlock, FsConstraints, LogicalCallId, RelativeResourcePath,
    ResourceHandleId, SessionId, ToolInvocation, TurnId,
};
use oms_sdk::{
    CancelSignal, EarlierSettled, HostCapProxy, HostFsListRequest, HostFsListResponse,
    HostFsReadRequest, HostFsReadResponse, ProgressReporter, SdkError, Tool, ToolExecutionContext,
};
use oms_tool_docs::{
    DocsError, ReadSqliteTool, SQLITE_MAX_COLUMNS, SqliteInspector, SqliteLimits,
    validate_readonly_sql,
};
use rusqlite::Connection;
use tempfile::TempDir;

struct SingleFileProxy {
    path: String,
    bytes: Vec<u8>,
}

#[async_trait]
impl HostCapProxy for SingleFileProxy {
    async fn fs_read(&self, req: HostFsReadRequest) -> Result<HostFsReadResponse, SdkError> {
        if req.relative_path.as_str() != self.path {
            return Err(SdkError::NotFound(req.relative_path.as_str().to_owned()));
        }
        let total_size = u64::try_from(self.bytes.len()).unwrap_or(u64::MAX);
        let start = usize::try_from(req.offset)
            .unwrap_or(self.bytes.len())
            .min(self.bytes.len());
        let max_len = usize::try_from(req.max_bytes).unwrap_or(0);
        let end = start.saturating_add(max_len).min(self.bytes.len());
        Ok(HostFsReadResponse {
            content: self.bytes[start..end].to_vec(),
            eof: end >= self.bytes.len(),
            total_size,
        })
    }

    async fn fs_list(&self, _req: HostFsListRequest) -> Result<HostFsListResponse, SdkError> {
        Ok(HostFsListResponse {
            entries: Vec::new(),
            truncated: false,
        })
    }
}

fn create_sample_db(db_path: &Path) {
    let conn = Connection::open(db_path).unwrap();
    conn.execute_batch(
        "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL, price REAL);
         INSERT INTO items (id, name, price) VALUES (1, 'widget', 9.5);
         INSERT INTO items (id, name, price) VALUES (2, 'gadget', 19.25);
         INSERT INTO items (id, name, price) VALUES (3, 'sprocket', 4.0);
         CREATE TABLE audit_log (id INTEGER PRIMARY KEY, event TEXT);",
    )
    .unwrap();
    drop(conn);
}

fn make_invocation(args: serde_json::Value) -> ToolInvocation {
    let root_handle =
        ResourceHandleId::new(args["root_handle"].as_str().unwrap_or("workspace")).unwrap();
    let relative_path = RelativeResourcePath::parse(args["path"].as_str().unwrap()).unwrap();
    ToolInvocation {
        logical_call_id: LogicalCallId::initial(),
        tool_id: "read_sqlite".to_owned(),
        arguments_json: args,
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities: vec![CapabilitySpec::FsRead {
            root_handle,
            subpath: Some(relative_path),
            constraints: FsConstraints::default(),
        }],
    }
}

fn make_ctx(proxy: Arc<dyn HostCapProxy>) -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: proxy,
        progress: ProgressReporter::noop(LogicalCallId::initial()),
        cancel: CancelSignal::never(),
        earlier_settled: EarlierSettled::default(),
    }
}

#[tokio::test]
async fn sqlite_tool_lists_tables_inspects_schema_and_queries_table_and_json() {
    let workspace = TempDir::new().unwrap();
    let db_path = workspace.path().join("catalog.sqlite");
    create_sample_db(&db_path);

    let tool = ReadSqliteTool::new().with_workspace_root(workspace.path());
    let deny_proxy: Arc<dyn HostCapProxy> = Arc::new(oms_sdk::DenyAllHostCapProxy::new("local"));

    let tables_out = tool
        .execute(
            make_invocation(serde_json::json!({ "path": "catalog.sqlite" })),
            make_ctx(Arc::clone(&deny_proxy)),
        )
        .await
        .unwrap();
    let ContentBlock::Text { text: tables_text } = &tables_out.content_blocks[0] else {
        panic!("expected text block");
    };
    assert!(tables_text.contains("items (3 rows)"));
    assert!(tables_text.contains("audit_log (0 rows)"));

    let schema_out = tool
        .execute(
            make_invocation(serde_json::json!({
                "path": "catalog.sqlite",
                "table": "items",
                "limit": 2
            })),
            make_ctx(Arc::clone(&deny_proxy)),
        )
        .await
        .unwrap();
    let ContentBlock::Text { text: schema_text } = &schema_out.content_blocks[0] else {
        panic!("expected text block");
    };
    assert!(schema_text.contains("CREATE TABLE items"));
    assert!(schema_text.contains("| id | name | price |"));
    assert!(schema_text.contains("widget"));

    let query_json = tool
        .execute(
            make_invocation(serde_json::json!({
                "path": "catalog.sqlite",
                "sql": "SELECT name, price FROM items WHERE price > 5 ORDER BY id",
                "format": "json",
                "limit": 1
            })),
            make_ctx(deny_proxy),
        )
        .await
        .unwrap();
    let ContentBlock::Text { text: json_text } = &query_json.content_blocks[0] else {
        panic!("expected text block");
    };
    let parsed: serde_json::Value = serde_json::from_str(json_text).unwrap();
    assert_eq!(parsed.as_array().unwrap().len(), 1);
    assert_eq!(parsed[0]["name"], "widget");
    assert_eq!(query_json.details_json["truncated"], true);

    // Explicit cleanup check (mirrors Windows requirement that no SQLite handles remain open).
    workspace.close().unwrap();
}

#[tokio::test]
async fn sqlite_tool_brokered_zero_fs_mode_reads_via_host_cap_proxy() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("brokered.db");
    create_sample_db(&db_path);
    let db_bytes = fs::read(&db_path).unwrap();
    dir.close().unwrap();

    let proxy: Arc<dyn HostCapProxy> = Arc::new(SingleFileProxy {
        path: "data/brokered.db".to_owned(),
        bytes: db_bytes,
    });
    let tool = ReadSqliteTool::new();
    let out = tool
        .execute(
            make_invocation(serde_json::json!({
                "path": "data/brokered.db",
                "sql": "SELECT COUNT(*) AS total FROM items",
                "format": "json"
            })),
            make_ctx(proxy),
        )
        .await
        .unwrap();
    let ContentBlock::Text { text } = &out.content_blocks[0] else {
        panic!("expected text block");
    };
    let parsed: serde_json::Value = serde_json::from_str(text).unwrap();
    assert_eq!(parsed[0]["total"], 3);
}

#[test]
fn sqlite_readonly_rejects_write_ddl_pragma_attach_and_multistatement() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("guarded.sqlite");
    create_sample_db(&db_path);

    let mut inspector = SqliteInspector::open_confined(
        dir.path(),
        &RelativeResourcePath::parse("guarded.sqlite").unwrap(),
        SqliteLimits::default(),
    )
    .unwrap();

    let forbidden_queries = [
        "INSERT INTO items (id, name, price) VALUES (99, 'evil', 0.0)",
        "UPDATE items SET price = 0 WHERE id = 1",
        "DELETE FROM items",
        "DROP TABLE items",
        "CREATE TABLE hacked (id INTEGER)",
        "ALTER TABLE items ADD COLUMN pwn TEXT",
        "PRAGMA user_version = 42",
        "PRAGMA query_only = OFF",
        "ATTACH DATABASE ':memory:' AS extra",
        "SELECT * FROM items; DROP TABLE items",
        "WITH cte AS (SELECT 1) DELETE FROM items",
        "SELECT load_extension('evil.so')",
        "VACUUM",
        "BEGIN IMMEDIATE",
    ];

    for bad_sql in forbidden_queries {
        assert!(
            matches!(
                validate_readonly_sql(bad_sql),
                Err(DocsError::SqlitePolicyViolation(_))
            ),
            "tokenizer should reject `{bad_sql}`"
        );
        let err = inspector
            .execute_readonly_query(bad_sql, None, &CancelSignal::never())
            .unwrap_err();
        assert!(
            matches!(err, DocsError::SqlitePolicyViolation(_)),
            "inspector should reject `{bad_sql}`, got {err}"
        );
    }

    // Verify table rows remain untouched after all rejected attempts.
    let intact = inspector
        .execute_readonly_query(
            "WITH ranked AS (SELECT id, name FROM items) SELECT COUNT(*) AS cnt FROM ranked;",
            None,
            &CancelSignal::never(),
        )
        .unwrap();
    assert_eq!(intact.rows[0]["cnt"], 3);

    // Drop SQLite handle explicitly before closing temp directory (Windows safety).
    drop(inspector);
    dir.close().unwrap();
}

#[test]
fn sqlite_confined_reader_rejects_traversal_and_non_sqlite_files() {
    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join("plain.txt"),
        b"definitely not a sqlite database",
    )
    .unwrap();

    let err = SqliteInspector::open_confined(
        dir.path(),
        &RelativeResourcePath::parse("plain.txt").unwrap(),
        SqliteLimits::default(),
    )
    .err()
    .unwrap();
    assert!(matches!(err, DocsError::UnsupportedFormat(_)));

    assert!(RelativeResourcePath::parse("../escape.sqlite").is_err());
    dir.close().unwrap();
}

#[cfg(unix)]
#[test]
fn sqlite_confined_reader_rejects_symlink_escaping_workspace() {
    use std::os::unix::fs::symlink;

    let outside = TempDir::new().unwrap();
    let outside_db = outside.path().join("secret.sqlite");
    create_sample_db(&outside_db);

    let workspace = TempDir::new().unwrap();
    let link_path = workspace.path().join("linked.sqlite");
    symlink(&outside_db, &link_path).unwrap();

    let err = SqliteInspector::open_confined(
        workspace.path(),
        &RelativeResourcePath::parse("linked.sqlite").unwrap(),
        SqliteLimits::default(),
    )
    .err()
    .unwrap();
    assert!(
        matches!(err, DocsError::FsSafe(_) | DocsError::WorkspacePath(_)),
        "expected confinement error for escaping symlink, got {err}"
    );

    workspace.close().unwrap();
    outside.close().unwrap();
}

#[tokio::test]
async fn sqlite_tool_bounds_tables_and_schema_output_to_max_output_bytes() {
    let workspace = TempDir::new().unwrap();
    let db_path = workspace.path().join("wide.sqlite");
    let conn = Connection::open(&db_path).unwrap();
    conn.execute_batch(
        "CREATE TABLE alpha_records (id INTEGER PRIMARY KEY, col_one TEXT, col_two TEXT, col_three TEXT, col_four TEXT);
         CREATE TABLE beta_records (id INTEGER PRIMARY KEY, details TEXT);
         CREATE TABLE gamma_records (id INTEGER PRIMARY KEY, payload TEXT);
         INSERT INTO alpha_records VALUES (1, 'first-value', 'second-value', 'third-value', 'fourth-value');",
    )
    .unwrap();
    drop(conn);

    let tool = ReadSqliteTool::new().with_workspace_root(workspace.path());
    let deny_proxy: Arc<dyn HostCapProxy> = Arc::new(oms_sdk::DenyAllHostCapProxy::new("local"));

    // `action="tables"` must respect `max_output_bytes` and set `truncated` in both formats.
    for format in ["table", "json"] {
        let out = tool
            .execute(
                make_invocation(serde_json::json!({
                    "path": "wide.sqlite",
                    "action": "tables",
                    "format": format,
                    "max_output_bytes": 24
                })),
                make_ctx(Arc::clone(&deny_proxy)),
            )
            .await
            .unwrap();
        let ContentBlock::Text { text } = &out.content_blocks[0] else {
            panic!("expected text block");
        };
        assert!(
            text.len() <= 24,
            "tables ({format}) exceeded max_output_bytes: {} bytes",
            text.len()
        );
        assert_eq!(out.details_json["truncated"], true);
    }

    // `action="schema"` with `format="table"` must bound create_sql + sample table combined.
    for cap in [32_usize, 140_usize] {
        let out = tool
            .execute(
                make_invocation(serde_json::json!({
                    "path": "wide.sqlite",
                    "action": "schema",
                    "table": "alpha_records",
                    "format": "table",
                    "max_output_bytes": cap
                })),
                make_ctx(Arc::clone(&deny_proxy)),
            )
            .await
            .unwrap();
        let ContentBlock::Text { text } = &out.content_blocks[0] else {
            panic!("expected text block");
        };
        assert!(
            text.len() <= cap,
            "schema (cap={cap}) exceeded max_output_bytes: {} bytes",
            text.len()
        );
        assert_eq!(out.details_json["truncated"], true);
    }

    workspace.close().unwrap();
}

#[tokio::test]
async fn sqlite_query_preserves_duplicate_column_names_and_enforces_column_and_row_byte_caps() {
    let workspace = TempDir::new().unwrap();
    let db_path = workspace.path().join("joins.sqlite");
    create_sample_db(&db_path);

    // Duplicate column names (including collision with an explicit `id_2`) must not overwrite values.
    let mut inspector = SqliteInspector::open_confined(
        workspace.path(),
        &RelativeResourcePath::parse("joins.sqlite").unwrap(),
        SqliteLimits::default(),
    )
    .unwrap();
    let dup_res = inspector
        .execute_readonly_query(
            "SELECT a.id, b.id, 999 AS id_2 FROM items a JOIN items b ON b.id = a.id + 1 WHERE a.id = 1",
            None,
            &CancelSignal::never(),
        )
        .unwrap();
    assert_eq!(dup_res.columns, vec!["id", "id_3", "id_2"]);
    assert_eq!(dup_res.rows.len(), 1);
    assert_eq!(dup_res.rows[0]["id"], 1);
    assert_eq!(dup_res.rows[0]["id_3"], 2);
    assert_eq!(dup_res.rows[0]["id_2"], 999);

    // Exceeding `SQLITE_MAX_COLUMNS` must be rejected by SQLite.
    let too_many_cols = usize::try_from(SQLITE_MAX_COLUMNS).unwrap() + 5;
    let wide_select = format!("SELECT {}", vec!["1"; too_many_cols].join(", "));
    let col_err = inspector
        .execute_readonly_query(&wide_select, None, &CancelSignal::never())
        .unwrap_err();
    assert!(
        matches!(col_err, DocsError::Sqlite(_)),
        "expected SQLite column limit error, got {col_err}"
    );
    drop(inspector);

    // Per-row byte cap must truncate mid-row without materializing giant subsequent columns.
    let tight_limits = SqliteLimits {
        max_result_bytes: 256,
        ..SqliteLimits::default()
    };
    let mut bounded_inspector = SqliteInspector::open_confined(
        workspace.path(),
        &RelativeResourcePath::parse("joins.sqlite").unwrap(),
        tight_limits,
    )
    .unwrap();
    let huge_row = bounded_inspector
        .execute_readonly_query(
            "SELECT printf('%.*c', 50000, 'x') AS first_col, printf('%.*c', 50000, 'y') AS second_col",
            None,
            &CancelSignal::never(),
        )
        .unwrap();
    assert!(huge_row.truncated);
    assert_eq!(huge_row.rows.len(), 1);
    assert!(huge_row.rows[0]["first_col"].as_str().unwrap().len() <= 256);
    assert!(!huge_row.rows[0].contains_key("second_col"));
    drop(bounded_inspector);

    workspace.close().unwrap();
}

#[tokio::test]
async fn sqlite_tool_respects_narrow_fs_read_grant_workspace_root_handle_and_cancellation() {
    let workspace = TempDir::new().unwrap();
    let db_path = workspace.path().join("small.sqlite");
    create_sample_db(&db_path);

    let tool = ReadSqliteTool::new().with_workspace_root(workspace.path());
    let deny_proxy: Arc<dyn HostCapProxy> = Arc::new(oms_sdk::DenyAllHostCapProxy::new("local"));

    // Narrow valid FsRead grant (1 MiB < default 16 MiB) must succeed on small SQLite file.
    let mut narrow_ok = make_invocation(serde_json::json!({
        "path": "small.sqlite",
        "action": "tables"
    }));
    narrow_ok.granted_capabilities = vec![CapabilitySpec::FsRead {
        root_handle: ResourceHandleId::new("workspace").unwrap(),
        subpath: None,
        constraints: FsConstraints {
            max_read_bytes: Some(1_048_576),
            allow_list_dir: false,
            allow_subdirectories: true,
            allowed_extensions: vec!["sqlite".to_owned()],
        },
    }];
    let ok_res = tool
        .execute(narrow_ok, make_ctx(Arc::clone(&deny_proxy)))
        .await
        .unwrap();
    assert!(!ok_res.is_error);

    // Grant smaller than actual SQLite file size must fail closed with CapabilityDenied.
    let mut too_small_grant = make_invocation(serde_json::json!({
        "path": "small.sqlite",
        "action": "tables"
    }));
    too_small_grant.granted_capabilities = vec![CapabilitySpec::FsRead {
        root_handle: ResourceHandleId::new("workspace").unwrap(),
        subpath: None,
        constraints: FsConstraints {
            max_read_bytes: Some(64),
            allow_list_dir: false,
            allow_subdirectories: true,
            allowed_extensions: Vec::new(),
        },
    }];
    let denied_size = tool
        .execute(too_small_grant, make_ctx(Arc::clone(&deny_proxy)))
        .await
        .unwrap_err();
    assert!(matches!(denied_size, SdkError::CapabilityDenied(_)));

    // Unbound root_handle must fail closed in workspace_root mode even with empty grants.
    let unbound_handle = make_invocation(serde_json::json!({
        "root_handle": "other-root",
        "path": "small.sqlite",
        "action": "tables"
    }));
    let denied_handle = tool
        .execute(unbound_handle, make_ctx(Arc::clone(&deny_proxy)))
        .await
        .unwrap_err();
    assert!(matches!(denied_handle, SdkError::CapabilityDenied(_)));

    // Pre-cancelled context must abort before local reads.
    let (cancel_tx, cancel_signal) = CancelSignal::channel();
    cancel_tx.send(true).unwrap();
    let cancelled_ctx = ToolExecutionContext {
        host_caps: deny_proxy,
        progress: ProgressReporter::noop(LogicalCallId::initial()),
        cancel: cancel_signal,
        earlier_settled: EarlierSettled::default(),
    };
    let cancelled_err = tool
        .execute(
            make_invocation(serde_json::json!({ "path": "small.sqlite" })),
            cancelled_ctx,
        )
        .await
        .unwrap_err();
    assert!(matches!(cancelled_err, SdkError::Cancelled(_)));

    workspace.close().unwrap();
}

fn create_wal_sample_db(db_path: &Path) {
    let conn = Connection::open(db_path).unwrap();
    let mode: String = conn
        .query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0))
        .unwrap();
    assert_eq!(mode.to_ascii_lowercase(), "wal");
    conn.execute_batch(
        "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
         INSERT INTO items (id, name) VALUES (1, 'wal-row');",
    )
    .unwrap();
    drop(conn);
}

#[tokio::test]
async fn sqlite_confined_and_direct_readers_reject_wal_mode_databases_without_filesystem_writes() {
    let workspace = TempDir::new().unwrap();
    let db_path = workspace.path().join("walmode.sqlite");
    create_wal_sample_db(&db_path);

    let wal_path = workspace.path().join("walmode.sqlite-wal");
    let shm_path = workspace.path().join("walmode.sqlite-shm");
    // Clean close checkpoints and removes sidecars while leaving header bytes 18..20 == [2, 2].
    assert!(!wal_path.exists());
    assert!(!shm_path.exists());
    let db_bytes = fs::read(&db_path).unwrap();
    assert_eq!(&db_bytes[18..20], &[2, 2]);

    // 1. `SqliteInspector::open_confined` fails closed and creates zero sidecar files.
    let confined_err = SqliteInspector::open_confined(
        workspace.path(),
        &RelativeResourcePath::parse("walmode.sqlite").unwrap(),
        SqliteLimits::default(),
    )
    .err()
    .unwrap();
    assert!(
        matches!(confined_err, DocsError::SqlitePolicyViolation(_)),
        "expected SqlitePolicyViolation for WAL DB in open_confined, got {confined_err}"
    );
    assert!(!wal_path.exists());
    assert!(!shm_path.exists());

    // 2. `SqliteInspector::open_readonly_file` fails closed and creates zero sidecar files.
    let direct_err = SqliteInspector::open_readonly_file(&db_path, SqliteLimits::default())
        .err()
        .unwrap();
    assert!(
        matches!(direct_err, DocsError::SqlitePolicyViolation(_)),
        "expected SqlitePolicyViolation for WAL DB in open_readonly_file, got {direct_err}"
    );
    assert!(!wal_path.exists());
    assert!(!shm_path.exists());

    // 3. `SqliteInspector::from_bytes_readonly` rejects WAL header bytes upfront.
    let mem_err = SqliteInspector::from_bytes_readonly(&db_bytes, SqliteLimits::default())
        .err()
        .unwrap();
    assert!(
        matches!(mem_err, DocsError::SqlitePolicyViolation(_)),
        "expected SqlitePolicyViolation for WAL bytes, got {mem_err}"
    );

    // 4. `ReadSqliteTool` in `workspace_root` mode fails closed without creating sidecars.
    let tool = ReadSqliteTool::new().with_workspace_root(workspace.path());
    let deny_proxy: Arc<dyn HostCapProxy> = Arc::new(oms_sdk::DenyAllHostCapProxy::new("local"));
    let tool_err = tool
        .execute(
            make_invocation(serde_json::json!({ "path": "walmode.sqlite" })),
            make_ctx(deny_proxy),
        )
        .await
        .unwrap_err();
    assert!(matches!(tool_err, SdkError::InvalidArgument(_)));
    assert!(!wal_path.exists());
    assert!(!shm_path.exists());

    workspace.close().unwrap();
}

#[test]
fn sqlite_confined_and_direct_readers_reject_regular_wal_shm_and_journal_sidecars() {
    for suffix in ["-wal", "-shm", "-journal"] {
        let workspace = TempDir::new().unwrap();
        let db_path = workspace.path().join("rollback.sqlite");
        create_sample_db(&db_path);
        let sidecar_path = workspace.path().join(format!("rollback.sqlite{suffix}"));
        fs::write(&sidecar_path, b"sidecar-bytes").unwrap();

        let confined_err = SqliteInspector::open_confined(
            workspace.path(),
            &RelativeResourcePath::parse("rollback.sqlite").unwrap(),
            SqliteLimits::default(),
        )
        .err()
        .unwrap();
        assert!(
            matches!(confined_err, DocsError::SqlitePolicyViolation(_)),
            "expected SqlitePolicyViolation for `{suffix}` sidecar in open_confined, got {confined_err}"
        );

        let direct_err = SqliteInspector::open_readonly_file(&db_path, SqliteLimits::default())
            .err()
            .unwrap();
        assert!(
            matches!(direct_err, DocsError::SqlitePolicyViolation(_)),
            "expected SqlitePolicyViolation for `{suffix}` sidecar in open_readonly_file, got {direct_err}"
        );

        workspace.close().unwrap();
    }
}

#[cfg(unix)]
#[test]
fn sqlite_confined_and_direct_readers_reject_symlink_database_and_sidecars() {
    use std::os::unix::fs::symlink;

    let outside = TempDir::new().unwrap();
    let outside_db = outside.path().join("outside.sqlite");
    create_sample_db(&outside_db);
    let outside_secret = outside.path().join("secret.dat");
    fs::write(&outside_secret, b"do-not-modify").unwrap();
    let outside_dangling = outside.path().join("never-create.dat");

    // 1. Direct `open_readonly_file` rejects symlinked main database file.
    let link_dir = TempDir::new().unwrap();
    let db_symlink = link_dir.path().join("linked.sqlite");
    symlink(&outside_db, &db_symlink).unwrap();
    let direct_link_err = SqliteInspector::open_readonly_file(&db_symlink, SqliteLimits::default())
        .err()
        .unwrap();
    assert!(
        matches!(direct_link_err, DocsError::PathViolation(_)),
        "expected PathViolation for symlinked DB in open_readonly_file, got {direct_link_err}"
    );
    link_dir.close().unwrap();

    // 2. Symlinked `-wal`, `-shm`, and `-journal` sidecars (pointing to existing and dangling
    // outside targets) must be rejected without touching or creating any target outside workspace.
    for is_wal in [false, true] {
        for suffix in ["-wal", "-shm", "-journal"] {
            for target in [&outside_secret, &outside_dangling] {
                let workspace = TempDir::new().unwrap();
                let db_path = workspace.path().join("app.sqlite");
                if is_wal {
                    create_wal_sample_db(&db_path);
                } else {
                    create_sample_db(&db_path);
                }
                let sidecar_link = workspace.path().join(format!("app.sqlite{suffix}"));
                symlink(target, &sidecar_link).unwrap();

                let confined_err = SqliteInspector::open_confined(
                    workspace.path(),
                    &RelativeResourcePath::parse("app.sqlite").unwrap(),
                    SqliteLimits::default(),
                )
                .err()
                .unwrap();
                assert!(
                    matches!(confined_err, DocsError::PathViolation(_)),
                    "expected PathViolation for symlink `{suffix}` (wal={is_wal}) in open_confined, got {confined_err}"
                );

                let direct_err =
                    SqliteInspector::open_readonly_file(&db_path, SqliteLimits::default())
                        .err()
                        .unwrap();
                assert!(
                    matches!(direct_err, DocsError::PathViolation(_)),
                    "expected PathViolation for symlink `{suffix}` (wal={is_wal}) in open_readonly_file, got {direct_err}"
                );

                workspace.close().unwrap();
            }
        }
    }

    assert_eq!(fs::read(&outside_secret).unwrap(), b"do-not-modify");
    assert!(!outside_dangling.exists());
    outside.close().unwrap();
}

#[test]
fn sqlite_oversized_timeout_fails_closed_without_panic() {
    let workspace = TempDir::new().unwrap();
    let db_path = workspace.path().join("timeout.sqlite");
    create_sample_db(&db_path);

    let limits = SqliteLimits {
        timeout: std::time::Duration::MAX,
        ..SqliteLimits::default()
    };
    let mut inspector = SqliteInspector::open_confined(
        workspace.path(),
        &RelativeResourcePath::parse("timeout.sqlite").unwrap(),
        limits,
    )
    .unwrap();

    let tables_err = inspector.list_tables(&CancelSignal::never()).unwrap_err();
    assert!(matches!(tables_err, DocsError::InvalidInput(_)));

    let schema_err = inspector
        .inspect_table_schema("items", 5, &CancelSignal::never())
        .unwrap_err();
    assert!(matches!(schema_err, DocsError::InvalidInput(_)));

    let query_err = inspector
        .execute_readonly_query("SELECT 1", None, &CancelSignal::never())
        .unwrap_err();
    assert!(matches!(query_err, DocsError::InvalidInput(_)));

    drop(inspector);
    workspace.close().unwrap();
}
