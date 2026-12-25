//! Behavior-named integration tests for `SqliteInspector` and `ReadSqliteTool`
//! (read-only schema/table/query execution, write-statement rejection, brokered zero-FS mode,
//! and confinement checks — dropping all SQLite handles before tempdir cleanup!).

use std::{fs, path::Path, sync::Arc};

use async_trait::async_trait;
use oms_contracts::{
    BranchId, ContentBlock, LogicalCallId, RelativeResourcePath, SessionId, ToolInvocation, TurnId,
};
use oms_sdk::{
    CancelSignal, EarlierSettled, HostCapProxy, HostFsListRequest, HostFsListResponse,
    HostFsReadRequest, HostFsReadResponse, ProgressReporter, SdkError, Tool, ToolExecutionContext,
};
use oms_tool_docs::{
    DocsError, ReadSqliteTool, SqliteInspector, SqliteLimits, validate_readonly_sql,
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
    ToolInvocation {
        logical_call_id: LogicalCallId::initial(),
        tool_id: "read_sqlite".to_owned(),
        arguments_json: args,
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities: Vec::new(),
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
