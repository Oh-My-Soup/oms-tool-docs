//! Behavior-named integration tests for `StructuredQueryEngine` and `ReadJsonTool`
//! (pure-Rust `jq`-style structural queries across JSON, JSONL, YAML, and TOML).

use std::{collections::BTreeMap, sync::Arc};

use async_trait::async_trait;
use oms_contracts::{
    BranchId, CapabilitySpec, ContentBlock, FsConstraints, LogicalCallId, RelativeResourcePath,
    ResourceHandleId, SessionId, ToolInvocation, TurnId,
};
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
    let root_handle =
        ResourceHandleId::new(args["root_handle"].as_str().unwrap_or("workspace")).unwrap();
    let relative_path = RelativeResourcePath::parse(args["path"].as_str().unwrap()).unwrap();
    ToolInvocation {
        logical_call_id: LogicalCallId::initial(),
        tool_id: "read_json".to_owned(),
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
fn yaml_with_several_documents_becomes_an_array_and_is_never_merged() {
    let parse = |text: &str| StructuredQueryEngine::parse_document(StructuredFormat::Yaml, text);
    let manifests = "---\nkind: Deployment\nreplicas: 2\n---\n# next\nkind: Service\n---\n";
    assert_eq!(
        parse(manifests).unwrap(),
        json!([{"kind": "Deployment", "replicas": 2}, {"kind": "Service"}])
    );
    assert_eq!(
        parse("---\nkind: Service\n...\n").unwrap(),
        json!({"kind": "Service"})
    );
    // Read as a key, `--- kind` would end up in the first document.
    assert!(matches!(
        parse("kind: Deployment\n--- kind: Service\n"),
        Err(DocsError::StructuredParse(_))
    ));
}

#[test]
fn yaml_block_scalars_keep_blank_lines_and_hash_signs() {
    let yaml = concat!(
        "script: |  # shell\n",
        "  #!/bin/sh\n",
        "\n",
        "  echo hi # not a comment\n",
        "  \ttabbed\n",
        "    deeper: |\n",
        "steps:\n",
        "  - run: |-\n",
        "      one\n",
        "\n",
        "      two\n",
        "\n",
        "    name: build\n",
        "  - >\n",
        "    folded\n",
        "    text\n",
        "\n",
        "    new paragraph\n",
        "last: |+\n",
        "  end\n",
        "\n",
        "---\n",
        "second: true\n",
    );
    assert_eq!(
        StructuredQueryEngine::parse_document(StructuredFormat::Yaml, yaml).unwrap(),
        json!([
            {
                "script": "#!/bin/sh\n\necho hi # not a comment\n\ttabbed\n  deeper: |\n",
                "steps": [
                    {"run": "one\n\ntwo", "name": "build"},
                    "folded text\nnew paragraph\n",
                ],
                "last": "end\n\n",
            },
            {"second": true},
        ])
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

fn build_and_or_amplified_query(setup: &str, op: &str, use_or: bool) -> String {
    if use_or {
        let falses = std::iter::repeat_n("false", 100)
            .collect::<Vec<_>>()
            .join(",");
        if setup.is_empty() {
            format!("(({falses}) or (({falses}) or ({op} | empty)))")
        } else {
            format!("{setup} | (({falses}) or (({falses}) or ({op} | empty)))")
        }
    } else {
        let ones = std::iter::repeat_n("1", 100).collect::<Vec<_>>().join(",");
        if setup.is_empty() {
            format!("(({ones}) and (({ones}) and ({op} | empty)))")
        } else {
            format!("{setup} | (({ones}) and (({ones}) and ({op} | empty)))")
        }
    }
}

#[test]
fn query_and_or_empty_amplification_enforces_step_budget_for_array_scans() {
    let empty_obj = json!({});

    // Normal `min`, `max`, `add`, and `flatten` behavior remains intact.
    assert_eq!(
        QueryExpr::parse("min")
            .unwrap()
            .eval(&json!([5, 1, 9, 2]))
            .unwrap(),
        vec![json!(1)]
    );
    assert_eq!(
        QueryExpr::parse("max")
            .unwrap()
            .eval(&json!([5, 1, 9, 2]))
            .unwrap(),
        vec![json!(9)]
    );
    assert_eq!(
        QueryExpr::parse("add")
            .unwrap()
            .eval(&json!([null, 1, null, 2, 3]))
            .unwrap(),
        vec![json!(6.0)]
    );
    assert_eq!(
        QueryExpr::parse("add")
            .unwrap()
            .eval(&json!([null, null]))
            .unwrap(),
        vec![json!(null)]
    );
    assert_eq!(
        QueryExpr::parse("flatten")
            .unwrap()
            .eval(&json!([[1, 2], [], [3]]))
            .unwrap(),
        vec![json!([1, 2, 3])]
    );

    // Self-constructed 10,000-element numeric array from `{}` amplified by `and`/`or` + `| empty`.
    let build_10k_nums = "[1,1,1,1,1,1,1,1,1,1] | [.,.,.,.,.,.,.,.,.,.] | add | [.,.,.,.,.,.,.,.,.,.] | add | [.,.,.,.,.,.,.,.,.,.] | add";
    for op in ["min", "max", "add"] {
        for use_or in [false, true] {
            let query = build_and_or_amplified_query(build_10k_nums, op, use_or);
            let err = QueryExpr::parse(&query)
                .unwrap()
                .eval(&empty_obj)
                .unwrap_err();
            assert!(
                matches!(err, DocsError::LimitExceeded(ref msg) if msg.contains("step budget")),
                "expected step-budget LimitExceeded for self-constructed `{op}` (use_or={use_or}), got {err}"
            );
        }
    }

    // Pre-parsed large array input amplified by `and`/`or` + `| empty`.
    let big_nums = serde_json::Value::Array(vec![json!(1); 10_000]);
    for op in ["min", "max", "add"] {
        for use_or in [false, true] {
            let query = build_and_or_amplified_query("", op, use_or);
            let err = QueryExpr::parse(&query)
                .unwrap()
                .eval(&big_nums)
                .unwrap_err();
            assert!(
                matches!(err, DocsError::LimitExceeded(ref msg) if msg.contains("step budget")),
                "expected step-budget LimitExceeded for pre-parsed `{op}` (use_or={use_or}), got {err}"
            );
        }
    }

    // Deeply shared nested arrays inside `min`/`max` exercise step charging inside `value_ordering`.
    let shared_inner = serde_json::Value::Array(vec![json!(1); 2_000]);
    let nested_pair = serde_json::Value::Array(vec![shared_inner.clone(), shared_inner]);
    let nested_query = build_and_or_amplified_query("", "min", false);
    let nested_err = QueryExpr::parse(&nested_query)
        .unwrap()
        .eval(&nested_pair)
        .unwrap_err();
    assert!(
        matches!(nested_err, DocsError::LimitExceeded(ref msg) if msg.contains("step budget")),
        "expected step-budget LimitExceeded inside value_ordering for nested arrays, got {nested_err}"
    );

    // All-null array in `add` and empty-array flood in `flatten` cannot bypass step budget either.
    let all_nulls = serde_json::Value::Array(vec![json!(null); 10_000]);
    let null_add_err = QueryExpr::parse(&build_and_or_amplified_query("", "add", false))
        .unwrap()
        .eval(&all_nulls)
        .unwrap_err();
    assert!(
        matches!(null_add_err, DocsError::LimitExceeded(ref msg) if msg.contains("step budget")),
        "expected step-budget LimitExceeded for all-null `add`, got {null_add_err}"
    );

    let empty_arrays = serde_json::Value::Array(vec![json!([]); 10_000]);
    let flatten_err = QueryExpr::parse(&build_and_or_amplified_query("", "flatten", false))
        .unwrap()
        .eval(&empty_arrays)
        .unwrap_err();
    assert!(
        matches!(flatten_err, DocsError::LimitExceeded(ref msg) if msg.contains("step budget")),
        "expected step-budget LimitExceeded for empty-array `flatten`, got {flatten_err}"
    );
}

#[test]
fn query_and_or_empty_amplification_enforces_step_budget_for_string_scans() {
    let empty_obj = json!({});

    // Normal string operations remain exact, including multi-byte UTF-8 character slicing.
    assert_eq!(
        QueryExpr::parse("length")
            .unwrap()
            .eval(&json!("héllo"))
            .unwrap(),
        vec![json!(5)]
    );
    assert_eq!(
        QueryExpr::parse(".[1:4]")
            .unwrap()
            .eval(&json!("héllo"))
            .unwrap(),
        vec![json!("éll")]
    );
    assert_eq!(
        QueryExpr::parse("contains(\"ll\")")
            .unwrap()
            .eval(&json!("héllo"))
            .unwrap(),
        vec![json!(true)]
    );
    assert_eq!(
        QueryExpr::parse("tonumber")
            .unwrap()
            .eval(&json!("  42  "))
            .unwrap(),
        vec![json!(42)]
    );

    // Self-constructed 1,000,000-byte string from `{}` amplified by `and`/`or` + `| empty`.
    // `"000...0"` parses cleanly via `tonumber` as `0`, while `"aaa...a"` exercises `(tonumber)?`
    // where `?` must not swallow `LimitExceeded`.
    let build_1mb_zero_str = format!("\"0\"{}", " | [.,.,.,.,.,.,.,.,.,.] | add".repeat(6));
    let build_1mb_alpha_str = format!("\"a\"{}", " | [.,.,.,.,.,.,.,.,.,.] | add".repeat(6));
    for (setup, op) in [
        (&build_1mb_alpha_str, "length"),
        (&build_1mb_alpha_str, "contains(\"b\")"),
        (&build_1mb_zero_str, "tonumber"),
        (&build_1mb_alpha_str, "(tonumber)?"),
        (&build_1mb_alpha_str, ".[0:0]"),
    ] {
        for use_or in [false, true] {
            let query = build_and_or_amplified_query(setup, op, use_or);
            let err = QueryExpr::parse(&query)
                .unwrap()
                .eval(&empty_obj)
                .unwrap_err();
            assert!(
                matches!(err, DocsError::LimitExceeded(ref msg) if msg.contains("step budget")),
                "expected step-budget LimitExceeded for self-constructed string `{op}` (use_or={use_or}), got {err}"
            );
        }
    }

    // Pre-parsed 1 MiB string input (including non-numeric string under `(tonumber)?`).
    let big_alpha = serde_json::Value::String("a".repeat(1_048_576));
    let big_spaces_num = serde_json::Value::String(format!("{}1", " ".repeat(1_048_575)));
    for (op, input_val) in [
        ("length", &big_alpha),
        ("contains(\"b\")", &big_alpha),
        ("(tonumber)?", &big_alpha),
        ("tonumber", &big_spaces_num),
        (".[0:0]", &big_alpha),
    ] {
        for use_or in [false, true] {
            let query = build_and_or_amplified_query("", op, use_or);
            let err = QueryExpr::parse(&query)
                .unwrap()
                .eval(input_val)
                .unwrap_err();
            assert!(
                matches!(err, DocsError::LimitExceeded(ref msg) if msg.contains("step budget")),
                "expected step-budget LimitExceeded for pre-parsed string `{op}` (use_or={use_or}), got {err}"
            );
        }
    }
}

#[test]
fn query_sorting_dedup_and_comparisons_enforce_step_budget() {
    // Normal sort, unique, and equality semantics remain intact.
    assert_eq!(
        QueryExpr::parse("sort")
            .unwrap()
            .eval(&json!([3, 1, 2, 1]))
            .unwrap(),
        vec![json!([1, 1, 2, 3])]
    );
    assert_eq!(
        QueryExpr::parse("unique")
            .unwrap()
            .eval(&json!([3, 1, 2, 1]))
            .unwrap(),
        vec![json!([1, 2, 3])]
    );
    assert_eq!(
        QueryExpr::parse(".a == .b")
            .unwrap()
            .eval(&json!({"a": [1, {"k": "v"}], "b": [1, {"k": "v"}]}))
            .unwrap(),
        vec![json!(true)]
    );

    // Sorting many large equal-prefix strings hits step budget cleanly without O(N log N * M) hang.
    let shared_prefix = "a".repeat(65_536);
    let long_strings = serde_json::Value::Array(
        (0_u32..40)
            .map(|idx| serde_json::Value::String(format!("{shared_prefix}{idx:04}")))
            .collect(),
    );
    for op in ["sort", "unique"] {
        let query = build_and_or_amplified_query("", op, false);
        let err = QueryExpr::parse(&query)
            .unwrap()
            .eval(&long_strings)
            .unwrap_err();
        assert!(
            matches!(err, DocsError::LimitExceeded(_)),
            "expected LimitExceeded for `{op}` on long equal-prefix strings, got {err}"
        );
    }

    // Oversized array passed to `sort`/`unique` fails fast before cloning.
    let oversized = serde_json::Value::Array(vec![json!(0); 100_005]);
    for op in ["sort", "unique"] {
        let err = QueryExpr::parse(op).unwrap().eval(&oversized).unwrap_err();
        assert!(
            matches!(err, DocsError::LimitExceeded(ref msg) if msg.contains("step budget")),
            "expected step-budget LimitExceeded for oversized `{op}`, got {err}"
        );
    }
}

#[tokio::test]
async fn read_json_tool_enforces_step_budget_and_cancellation_for_amplified_queries() {
    let payload_bytes = b"{}".to_vec();
    let proxy: Arc<dyn HostCapProxy> = Arc::new(MemoryHostProxy::from_entries(vec![(
        "empty.json",
        payload_bytes,
    )]));
    let tool = ReadJsonTool::new();

    // Amplified string scan query executed via `ReadJsonTool` must abort with an error cleanly.
    let build_1mb_str = format!("\"a\"{}", " | [.,.,.,.,.,.,.,.,.,.] | add".repeat(6));
    let amplified_query = build_and_or_amplified_query(&build_1mb_str, "contains(\"b\")", false);
    let limit_err = tool
        .execute(
            make_invocation(json!({
                "path": "empty.json",
                "query": amplified_query
            })),
            make_ctx(Arc::clone(&proxy)),
        )
        .await
        .unwrap_err();
    assert!(
        limit_err.to_string().contains("step budget"),
        "expected ReadJsonTool to reject amplified scan with step budget error, got {limit_err}"
    );

    // Pre-cancelled `CancelSignal` fails closed with cancellation error.
    let (cancel_tx, cancel_sig) = CancelSignal::channel();
    cancel_tx.send(true).unwrap();
    let cancelled_ctx = ToolExecutionContext {
        host_caps: proxy,
        progress: ProgressReporter::noop(LogicalCallId::initial()),
        cancel: cancel_sig,
        earlier_settled: EarlierSettled::default(),
    };
    let cancel_err = tool
        .execute(
            make_invocation(json!({
                "path": "empty.json",
                "query": "."
            })),
            cancelled_ctx,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(cancel_err, SdkError::Cancelled(_)),
        "expected SdkError::Cancelled for pre-cancelled signal, got {cancel_err}"
    );
}

fn build_indentless_sequence_mapping_chain(levels: usize) -> String {
    let mut doc = String::new();
    for level in 0..levels {
        doc.push_str(&"  ".repeat(level));
        doc.push_str("- a:\n");
    }
    doc
}

#[test]
fn yaml_deep_indentless_sequence_mapping_chain_fails_closed_without_stack_overflow() {
    // Shallow indentless sequence-mapping nesting still parses accurately.
    let shallow = "- a:\n  - b:\n    - c: 42\n";
    let parsed = StructuredQueryEngine::parse_document(StructuredFormat::Yaml, shallow).unwrap();
    assert_eq!(parsed, json!([{"a": [{"b": [{"c": 42}]}]}]));

    // 31 levels create 62 nested sequence/mapping containers (leaf null at depth 62 < 64).
    let within_limit = build_indentless_sequence_mapping_chain(31);
    assert!(StructuredQueryEngine::parse_document(StructuredFormat::Yaml, &within_limit).is_ok());

    // 32 levels attempt depth 64 (>= MAX_YAML_DEPTH) and must fail closed.
    let at_limit = build_indentless_sequence_mapping_chain(32);
    let boundary_err =
        StructuredQueryEngine::parse_document(StructuredFormat::Yaml, &at_limit).unwrap_err();
    assert!(
        matches!(boundary_err, DocsError::LimitExceeded(ref msg) if msg.contains("depth")),
        "expected YAML depth LimitExceeded at 32 indentless levels, got {boundary_err}"
    );

    // Very deep indentless chains fitting inside the 16 MiB input limit must fail closed cleanly
    // without stack overflow (3,500 levels ~ 12.3 MiB, 7,000 nested containers).
    for levels in [500_usize, 3_500_usize] {
        let deep = build_indentless_sequence_mapping_chain(levels);
        let err = StructuredQueryEngine::parse_document(StructuredFormat::Yaml, &deep).unwrap_err();
        assert!(
            matches!(err, DocsError::LimitExceeded(ref msg) if msg.contains("depth")),
            "expected YAML depth LimitExceeded for {levels} indentless levels, got {err}"
        );
    }

    // Mapping-rooted indentless sequence chains must also enforce MAX_YAML_DEPTH.
    let mut mapping_rooted = String::from("root:\n");
    mapping_rooted.push_str(&build_indentless_sequence_mapping_chain(64));
    let rooted_err =
        StructuredQueryEngine::parse_document(StructuredFormat::Yaml, &mapping_rooted).unwrap_err();
    assert!(
        matches!(rooted_err, DocsError::LimitExceeded(ref msg) if msg.contains("depth")),
        "expected YAML depth LimitExceeded for mapping-rooted indentless chain, got {rooted_err}"
    );

    // Deeply nested block mappings and flow arrays also fail closed at MAX_YAML_DEPTH.
    let mut deep_mapping = String::new();
    for level in 0..65 {
        deep_mapping.push_str(&"  ".repeat(level));
        deep_mapping.push_str("k:\n");
    }
    let mapping_err =
        StructuredQueryEngine::parse_document(StructuredFormat::Yaml, &deep_mapping).unwrap_err();
    assert!(
        matches!(mapping_err, DocsError::LimitExceeded(ref msg) if msg.contains("depth")),
        "expected YAML depth LimitExceeded for deep block mapping, got {mapping_err}"
    );

    let deep_flow = format!("{}{}", "[".repeat(128), "]".repeat(128));
    let flow_err =
        StructuredQueryEngine::parse_document(StructuredFormat::Yaml, &deep_flow).unwrap_err();
    assert!(
        matches!(flow_err, DocsError::LimitExceeded(ref msg) if msg.contains("depth")),
        "expected YAML depth LimitExceeded for deep flow array, got {flow_err}"
    );
}

#[tokio::test]
async fn read_json_tool_rejects_deep_indentless_yaml_without_stack_overflow() {
    // 2,500 indentless levels (~6.26 MiB) fit comfortably inside DEFAULT_MAX_INPUT_BYTES (16 MiB)
    // and reach the YAML parser inside the blocking worker thread.
    let deep_yaml = build_indentless_sequence_mapping_chain(2_500);
    let proxy: Arc<dyn HostCapProxy> = Arc::new(MemoryHostProxy::from_entries(vec![(
        "deep.yaml",
        deep_yaml.into_bytes(),
    )]));
    let tool = ReadJsonTool::new();

    let err = tool
        .execute(
            make_invocation(json!({
                "path": "deep.yaml",
                "query": "."
            })),
            make_ctx(proxy),
        )
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("depth"),
        "expected ReadJsonTool to reject deep indentless YAML with depth error, got {err}"
    );
}
