//! Behavior-named integration tests for `StructuredQueryEngine` and `ReadJsonTool`
//! (pure-Rust `jq`-style structural queries across JSON, JSONL, YAML, and TOML).

use std::{collections::BTreeMap, sync::Arc};

use async_trait::async_trait;
use oms_contracts::{BranchId, ContentBlock, LogicalCallId, SessionId, ToolInvocation, TurnId};
use oms_sdk::{
    CancelSignal, EarlierSettled, HostCapProxy, HostFsListRequest, HostFsListResponse,
    HostFsReadRequest, HostFsReadResponse, ProgressReporter, SdkError, Tool, ToolExecutionContext,
};
use oms_tool_docs::{DocsError, QueryExpr, ReadJsonTool, StructuredFormat, StructuredQueryEngine};
use serde_json::json;

struct MemoryHostProxy {
    files: BTreeMap<String, Vec<u8>>,
}

impl MemoryHostProxy {
    fn from_entries(entries: Vec<(&str, Vec<u8>)>) -> Self {
        let mut files = BTreeMap::new();
        for (path, bytes) in entries {
            files.insert(path.to_owned(), bytes);
        }
        Self { files }
    }
}

#[async_trait]
impl HostCapProxy for MemoryHostProxy {
    async fn fs_read(&self, req: HostFsReadRequest) -> Result<HostFsReadResponse, SdkError> {
        let Some(bytes) = self.files.get(req.relative_path.as_str()) else {
            return Err(SdkError::NotFound(req.relative_path.as_str().to_owned()));
        };
        let total_size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let start = usize::try_from(req.offset)
            .unwrap_or(bytes.len())
            .min(bytes.len());
        let max_len = usize::try_from(req.max_bytes).unwrap_or(0);
        let end = start.saturating_add(max_len).min(bytes.len());
        Ok(HostFsReadResponse {
            content: bytes[start..end].to_vec(),
            eof: end >= bytes.len(),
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

fn make_invocation(args: serde_json::Value) -> ToolInvocation {
    ToolInvocation {
        logical_call_id: LogicalCallId::initial(),
        tool_id: "read_json".to_owned(),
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
async fn json_path_queries_evaluate_nested_fields_indices_slices_pipes_and_filters() {
    let payload = json!({
        "service": { "name": "oms-docs", "version": 2 },
        "users": [
            { "name": "alice", "score": 92, "active": true },
            { "name": "bob", "score": 65, "active": false },
            { "name": "carol", "score": 88, "active": true }
        ],
        "tags": ["rust", "pure", "rust", "bounded"]
    });
    let payload_bytes = serde_json::to_vec_pretty(&payload).unwrap();

    let proxy: Arc<dyn HostCapProxy> = Arc::new(MemoryHostProxy::from_entries(vec![(
        "state.json",
        payload_bytes,
    )]));
    let tool = ReadJsonTool::new();

    let nested = tool
        .execute(
            make_invocation(json!({
                "path": "state.json",
                "query": ".users[0].name",
                "raw": true
            })),
            make_ctx(Arc::clone(&proxy)),
        )
        .await
        .unwrap();
    let ContentBlock::Text { text } = &nested.content_blocks[0] else {
        panic!("expected text block");
    };
    assert_eq!(text, "alice");

    let filtered = tool
        .execute(
            make_invocation(json!({
                "path": "state.json",
                "query": ".users[] | select(.active == true and .score >= 85) | .name",
                "raw": true
            })),
            make_ctx(Arc::clone(&proxy)),
        )
        .await
        .unwrap();
    let ContentBlock::Text {
        text: filtered_text,
    } = &filtered.content_blocks[0]
    else {
        panic!("expected text block");
    };
    assert_eq!(filtered_text, "alice\ncarol");

    let keys_out = tool
        .execute(
            make_invocation(json!({
                "path": "state.json",
                "query": ".service | keys",
                "compact": true
            })),
            make_ctx(Arc::clone(&proxy)),
        )
        .await
        .unwrap();
    let ContentBlock::Text { text: keys_text } = &keys_out.content_blocks[0] else {
        panic!("expected text block");
    };
    assert_eq!(keys_text, r#"["name","version"]"#);

    let projected = QueryExpr::parse(".users | sort_by(.score) | map({name, high: (.score > 80)})")
        .unwrap()
        .eval(&payload)
        .unwrap();
    assert_eq!(
        projected[0],
        json!([
            { "name": "bob", "high": false },
            { "name": "carol", "high": true },
            { "name": "alice", "high": true }
        ])
    );

    let slice_and_unique = QueryExpr::parse(".tags | unique | .[0:2]")
        .unwrap()
        .eval(&payload)
        .unwrap();
    assert_eq!(slice_and_unique[0], json!(["bounded", "pure"]));

    let negative_index = QueryExpr::parse(".users[-1].name")
        .unwrap()
        .eval(&payload)
        .unwrap();
    assert_eq!(negative_index[0], json!("carol"));

    let length_val = QueryExpr::parse(".users | length")
        .unwrap()
        .eval(&payload)
        .unwrap();
    assert_eq!(length_val[0], json!(3));

    let roundtrip = QueryExpr::parse(".service | to_entries | from_entries | has(\"name\")")
        .unwrap()
        .eval(&payload)
        .unwrap();
    assert_eq!(roundtrip[0], json!(true));
}

#[test]
fn jsonl_stream_queries_filter_and_project_records() {
    let jsonl =
        "{\"id\":1,\"kind\":\"ok\"}\n{\"id\":2,\"kind\":\"err\"}\n{\"id\":3,\"kind\":\"ok\"}\n";
    let res = StructuredQueryEngine::query_text(
        "events.jsonl",
        jsonl,
        None,
        ".[] | select(.kind == \"ok\") | .id",
        0,
        None,
    )
    .unwrap();
    assert_eq!(res.format, StructuredFormat::Jsonl);
    assert_eq!(res.values, vec![json!(1), json!(3)]);
}

#[test]
fn yaml_document_queries_nested_mappings_sequences_flow_and_block_scalars() {
    let yaml = r#"
# Configuration fixture
server:
  host: "127.0.0.1"
  ports: [8080, 8443]
  tls: true
  description: |
    Line one
    Line two
backends:
  - name: primary
    weight: 10
  - name: secondary
    weight: 5
"#;

    let res = StructuredQueryEngine::query_text(
        "config.yaml",
        yaml,
        None,
        ".backends[] | select(.weight > 6) | .name",
        0,
        None,
    )
    .unwrap();
    assert_eq!(res.format, StructuredFormat::Yaml);
    assert_eq!(res.values, vec![json!("primary")]);

    let port_res =
        StructuredQueryEngine::query_text("config.yaml", yaml, None, ".server.ports[1]", 0, None)
            .unwrap();
    assert_eq!(port_res.values, vec![json!(8443)]);

    // YAML alias bomb must fail closed.
    let alias_bomb = "a: &bomb [1, 2]\nb: [*bomb, *bomb]\n";
    let bomb_err =
        StructuredQueryEngine::parse_document(StructuredFormat::Yaml, alias_bomb).unwrap_err();
    assert!(matches!(bomb_err, DocsError::StructuredParse(_)));

    // Tab indentation must fail closed.
    let tabbed = "a:\n\tb: 1\n";
    assert!(matches!(
        StructuredQueryEngine::parse_document(StructuredFormat::Yaml, tabbed),
        Err(DocsError::StructuredParse(_))
    ));
}

#[tokio::test]
async fn toml_document_queries_tables_arrays_and_scalars() {
    let toml_text = r#"
[package]
name = "oms-tool-docs"
edition = "2021"

[[targets]]
name = "docs"
enabled = true

[[targets]]
name = "media"
enabled = false
"#;

    let proxy: Arc<dyn HostCapProxy> = Arc::new(MemoryHostProxy::from_entries(vec![(
        "Cargo.toml",
        toml_text.as_bytes().to_vec(),
    )]));
    let tool = ReadJsonTool::new();
    let out = tool
        .execute(
            make_invocation(json!({
                "path": "Cargo.toml",
                "query": ".targets[] | select(.enabled == true) | .name",
                "raw": true
            })),
            make_ctx(proxy),
        )
        .await
        .unwrap();

    assert_eq!(out.details_json["format"], "toml");
    let ContentBlock::Text { text } = &out.content_blocks[0] else {
        panic!("expected text block");
    };
    assert_eq!(text, "docs");
}

#[test]
fn query_engine_enforces_syntax_and_complexity_bounds() {
    assert!(matches!(
        QueryExpr::parse(".foo["),
        Err(DocsError::QuerySyntax(_))
    ));
    let huge_query = format!(".{}", "a.".repeat(3_000));
    assert!(matches!(
        QueryExpr::parse(&huge_query),
        Err(DocsError::QuerySyntax(_))
    ));
    let deeply_nested = format!("{}{}{}", "(".repeat(40), ".", ")".repeat(40));
    assert!(matches!(
        QueryExpr::parse(&deeply_nested),
        Err(DocsError::QuerySyntax(_))
    ));
    let deeply_piped = format!(".{}", " | .".repeat(35));
    assert!(matches!(
        QueryExpr::parse(&deeply_piped),
        Err(DocsError::QuerySyntax(_))
    ));
}

#[test]
fn query_engine_blocks_exponential_node_and_string_oom_amplification() {
    let empty_obj = json!({});

    // 30 chained pipes exceed parser AST depth.
    let deep_array_pipe = format!("[0,1]{}", " | [.,.]".repeat(30));
    assert!(matches!(
        QueryExpr::parse(&deep_array_pipe),
        Err(DocsError::QuerySyntax(_))
    ));

    // 20 chained array-doubling pipes fit within AST depth but hit EvalBudget node cap.
    let node_bomb = format!("[0,1]{}", " | [.,.]".repeat(20));
    let node_expr = QueryExpr::parse(&node_bomb).unwrap();
    let node_err = node_expr.eval(&empty_obj).unwrap_err();
    assert!(
        matches!(node_err, DocsError::LimitExceeded(_)),
        "expected LimitExceeded for array node bomb, got {node_err}"
    );

    // Exponential string concatenation bomb (`10^10` bytes in 20 pipes) hits EvalBudget byte cap.
    let str_bomb = format!("\"a\"{}", " | [.,.,.,.,.,.,.,.,.,.] | add".repeat(10));
    let str_expr = QueryExpr::parse(&str_bomb).unwrap();
    let str_err = str_expr.eval(&empty_obj).unwrap_err();
    assert!(
        matches!(str_err, DocsError::LimitExceeded(_)),
        "expected LimitExceeded for string add bomb, got {str_err}"
    );

    // Object constructor exponential duplication bomb hits EvalBudget node cap.
    let obj_bomb = format!("{{}}{}", " | {a: ., b: .}".repeat(20));
    let obj_expr = QueryExpr::parse(&obj_bomb).unwrap();
    let obj_err = obj_expr.eval(&empty_obj).unwrap_err();
    assert!(
        matches!(obj_err, DocsError::LimitExceeded(_)),
        "expected LimitExceeded for object duplication bomb, got {obj_err}"
    );

    // Flat array concatenation bomb via `add` hits EvalBudget node cap.
    let flat_arr_bomb = format!("[0,1]{}", " | [.,.,.,.,.] | add".repeat(12));
    let flat_arr_expr = QueryExpr::parse(&flat_arr_bomb).unwrap();
    let flat_arr_err = flat_arr_expr.eval(&empty_obj).unwrap_err();
    assert!(
        matches!(flat_arr_err, DocsError::LimitExceeded(_)),
        "expected LimitExceeded for array add bomb, got {flat_arr_err}"
    );
}

#[test]
fn optional_postfix_suppresses_query_eval_errors_but_never_swallows_limit_exceeded() {
    let empty_obj = json!({});

    // Regular evaluation type mismatch is suppressed by `?`.
    let suppressed = QueryExpr::parse("(1 | .missing)?")
        .unwrap()
        .eval(&empty_obj)
        .unwrap();
    assert_eq!(suppressed, Vec::<serde_json::Value>::new());

    // `LimitExceeded` must fail closed and never be swallowed by `?`.
    let wrapped_str_bomb = format!("(\"a\"{})?", " | [.,.,.,.,.,.,.,.,.,.] | add".repeat(10));
    let str_err = QueryExpr::parse(&wrapped_str_bomb)
        .unwrap()
        .eval(&empty_obj)
        .unwrap_err();
    assert!(
        matches!(str_err, DocsError::LimitExceeded(_)),
        "expected `?` to propagate LimitExceeded, got {str_err}"
    );

    let wrapped_node_bomb = format!("([0,1]{})?", " | [.,.]".repeat(20));
    let node_err = QueryExpr::parse(&wrapped_node_bomb)
        .unwrap()
        .eval(&empty_obj)
        .unwrap_err();
    assert!(
        matches!(node_err, DocsError::LimitExceeded(_)),
        "expected `?` to propagate LimitExceeded for node bomb, got {node_err}"
    );
}

#[test]
fn yaml_empty_sequence_dashes_enforce_node_and_line_caps() {
    // 50,005 empty `-` entries stay below MAX_YAML_LINES (65,536) and must hit MAX_YAML_NODES (50,000).
    let dash_flood = "-\n".repeat(50_005);
    let node_err =
        StructuredQueryEngine::parse_document(StructuredFormat::Yaml, &dash_flood).unwrap_err();
    assert!(
        matches!(node_err, DocsError::LimitExceeded(ref msg) if msg.contains("node")),
        "expected YAML node limit error for empty dash flood, got {node_err}"
    );

    // 70,000 non-empty lines exceed MAX_YAML_LINES before constructing the parsed tree.
    let line_flood = "-\n".repeat(70_000);
    let line_err =
        StructuredQueryEngine::parse_document(StructuredFormat::Yaml, &line_flood).unwrap_err();
    assert!(
        matches!(line_err, DocsError::LimitExceeded(ref msg) if msg.contains("line")),
        "expected YAML line limit error, got {line_err}"
    );
}

#[test]
fn query_contains_on_nested_arrays_enforces_step_budget_without_exponential_hang() {
    // Normal nested `contains` behavior still works.
    let nested = json!({"a": [1, [2, 3]], "b": "hello world"});
    assert_eq!(
        QueryExpr::parse("contains({a: [[2]], b: \"world\"})")
            .unwrap()
            .eval(&nested)
            .unwrap(),
        vec![json!(true)]
    );
    assert_eq!(
        QueryExpr::parse("contains({a: [[9]]})")
            .unwrap()
            .eval(&nested)
            .unwrap(),
        vec![json!(false)]
    );

    // Build a nested array haystack and needle well inside EvalBudget's node cap where
    // `json_contains` scans non-matching prefixes at every level of the needle tree and must
    // abort cleanly when EvalBudget's step limit is exceeded.
    let contains_bomb = format!(
        "1{} | contains(1{})",
        " | [0,0,0,0,0,0,0,0,0,0,.]".repeat(7),
        " | [.,.,.,.]".repeat(7)
    );
    let err = QueryExpr::parse(&contains_bomb)
        .unwrap()
        .eval(&json!({}))
        .unwrap_err();
    assert!(
        matches!(err, DocsError::LimitExceeded(ref msg) if msg.contains("step budget")),
        "expected step-budget LimitExceeded in json_contains, got {err}"
    );
}
