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
}
