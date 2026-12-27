//! Behavior-named integration tests for `MarkitReader` and `ReadDocumentTool`
//! (PDF, DOCX, XLSX, PPTX, HTML, CSV, TSV, manifest compatibility, and bomb/zip-slip guards).

use std::{
    collections::BTreeMap,
    io::{Cursor, Write as _},
    sync::Arc,
};

use async_trait::async_trait;
use lopdf::{
    Dictionary, Document, Object, Stream,
    content::{Content, Operation},
};
use oms_contracts::{
    BranchId, CapabilitySpec, ContentBlock, FsConstraints, LogicalCallId, ModuleManifest,
    ModuleTransport, RelativeResourcePath, ResourceHandleId, SessionId, ToolInvocation, TrustClass,
    TurnId,
};
use oms_sdk::{
    CancelSignal, EarlierSettled, HostCapProxy, HostFsListRequest, HostFsListResponse,
    HostFsReadRequest, HostFsReadResponse, ProgressReporter, SdkError, Tool, ToolExecutionContext,
};
use oms_tool_docs::{
    DecompressionPolicy, DocsError, DocumentFormat, MODULE_ID, MODULE_VERSION, MarkitOptions,
    MarkitReader, PUBLISHER_ID, ReadDocumentTool, build_rpc_server, handshake_info,
    module_manifest_toml,
};
use oms_wire::WireLimits;
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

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
        let chunk = bytes[start..end].to_vec();
        Ok(HostFsReadResponse {
            content: chunk,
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

fn make_invocation(tool_id: &str, args: serde_json::Value) -> ToolInvocation {
    let root_handle =
        ResourceHandleId::new(args["root_handle"].as_str().unwrap_or("workspace")).unwrap();
    let relative_path = RelativeResourcePath::parse(args["path"].as_str().unwrap()).unwrap();
    ToolInvocation {
        logical_call_id: LogicalCallId::initial(),
        tool_id: tool_id.to_owned(),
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

fn build_zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for (name, data) in entries {
            writer.start_file(*name, opts).unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap();
    }
    cursor.into_inner()
}

fn build_two_page_pdf() -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();

    let mut font_dict = Dictionary::new();
    font_dict.set("Type", Object::Name(b"Font".to_vec()));
    font_dict.set("Subtype", Object::Name(b"Type1".to_vec()));
    font_dict.set("BaseFont", Object::Name(b"Helvetica".to_vec()));
    let font_id = doc.add_object(font_dict);

    let mut fonts = Dictionary::new();
    fonts.set("F1", Object::Reference(font_id));
    let mut resources = Dictionary::new();
    resources.set("Font", Object::Dictionary(fonts));
    let resources_id = doc.add_object(resources);

    let make_page = |doc: &mut Document, text: &str| {
        let content = Content {
            operations: vec![
                Operation::new("BT", vec![]),
                Operation::new(
                    "Tf",
                    vec![Object::Name(b"F1".to_vec()), Object::Integer(12)],
                ),
                Operation::new("Td", vec![Object::Integer(72), Object::Integer(720)]),
                Operation::new("Tj", vec![Object::string_literal(text)]),
                Operation::new("ET", vec![]),
            ],
        };
        let stream_id = doc.add_object(Stream::new(Dictionary::new(), content.encode().unwrap()));
        let mut page = Dictionary::new();
        page.set("Type", Object::Name(b"Page".to_vec()));
        page.set("Parent", Object::Reference(pages_id));
        page.set("Contents", Object::Reference(stream_id));
        page.set("Resources", Object::Reference(resources_id));
        doc.add_object(page)
    };

    let page_one = make_page(&mut doc, "Alpha page summary");
    let page_two = make_page(&mut doc, "Beta second page details");

    let mut pages = Dictionary::new();
    pages.set("Type", Object::Name(b"Pages".to_vec()));
    pages.set(
        "Kids",
        Object::Array(vec![
            Object::Reference(page_one),
            Object::Reference(page_two),
        ]),
    );
    pages.set("Count", Object::Integer(2));
    doc.objects.insert(pages_id, Object::Dictionary(pages));

    let mut catalog = Dictionary::new();
    catalog.set("Type", Object::Name(b"Catalog".to_vec()));
    catalog.set("Pages", Object::Reference(pages_id));
    let catalog_id = doc.add_object(catalog);

    let mut info = Dictionary::new();
    info.set("Title", Object::string_literal("OMS Architecture Notes"));
    info.set("Author", Object::string_literal("OMS Contributors"));
    let info_id = doc.add_object(info);

    doc.trailer.set("Root", Object::Reference(catalog_id));
    doc.trailer.set("Info", Object::Reference(info_id));

    let mut out = Vec::new();
    doc.save_to(&mut out).unwrap();
    out
}

#[test]
fn embedded_module_manifest_parses_and_is_host_compatible() {
    let manifest = ModuleManifest::from_toml_str(module_manifest_toml()).unwrap();
    manifest.check_host_compatibility().unwrap();
    assert_eq!(manifest.module_id.as_str(), MODULE_ID);
    assert_eq!(manifest.publisher_id.as_str(), PUBLISHER_ID);
    assert_eq!(manifest.trust_class, TrustClass::TrustedStatic);
    assert_eq!(manifest.transport, ModuleTransport::StaticRust);
    assert!(manifest.entrypoint.is_none());

    let caps = &manifest.interfaces[0].capabilities;
    assert_eq!(caps.len(), 1);
    assert!(matches!(
        &caps[0],
        CapabilitySpec::FsRead { root_handle, .. }
            if root_handle == &ResourceHandleId::new("workspace").unwrap()
    ));

    let limits = WireLimits::default();
    let info = handshake_info(&limits);
    assert_eq!(info.module_id, MODULE_ID);
    assert_eq!(info.module_version, MODULE_VERSION);

    let _server = build_rpc_server();
}

#[tokio::test]
async fn docx_document_converts_headings_lists_links_and_tables_to_markdown() {
    let core_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
  xmlns:dc="http://purl.org/dc/elements/1.1/">
  <dc:title>Design Spec</dc:title>
  <dc:creator>Ada Lovelace</dc:creator>
</cp:coreProperties>"#;

    let rels_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="https://example.org/spec" TargetMode="External"/>
</Relationships>"#;

    let doc_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"
  xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <w:body>
    <w:p>
      <w:pPr><w:pStyle w:val="Heading1"/></w:pPr>
      <w:r><w:t>Overview</w:t></w:r>
    </w:p>
    <w:p>
      <w:r><w:t>Read the </w:t></w:r>
      <w:hyperlink r:id="rId1"><w:r><w:t>RFC</w:t></w:r></w:hyperlink>
      <w:r><w:t> carefully.</w:t></w:r>
    </w:p>
    <w:p>
      <w:pPr><w:numPr><w:ilvl w:val="0"/></w:numPr></w:pPr>
      <w:r><w:t>Bounded pure-Rust parsing</w:t></w:r>
    </w:p>
    <w:tbl>
      <w:tr>
        <w:tc><w:p><w:r><w:t>Component</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>Safety</w:t></w:r></w:p></w:tc>
      </w:tr>
      <w:tr>
        <w:tc><w:p><w:r><w:t>DOCX</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>Zero unsafe</w:t></w:r></w:p></w:tc>
      </w:tr>
    </w:tbl>
  </w:body>
</w:document>"#;

    let docx_bytes = build_zip_bytes(&[
        ("docProps/core.xml", core_xml),
        ("word/_rels/document.xml.rels", rels_xml),
        ("word/document.xml", doc_xml),
    ]);

    let proxy = Arc::new(MemoryHostProxy::from_entries(vec![(
        "docs/spec.docx",
        docx_bytes,
    )]));
    let tool = ReadDocumentTool::new();
    let output = tool
        .execute(
            make_invocation(
                "read_document",
                serde_json::json!({ "path": "docs/spec.docx" }),
            ),
            make_ctx(proxy),
        )
        .await
        .unwrap();

    assert!(!output.is_error);
    let ContentBlock::Text { text } = &output.content_blocks[0] else {
        panic!("expected text block");
    };
    assert!(text.contains("# Overview"));
    assert!(text.contains("[RFC](https://example.org/spec)"));
    assert!(text.contains("- Bounded pure-Rust parsing"));
    assert!(text.contains("| Component | Safety |"));
    assert!(text.contains("| DOCX | Zero unsafe |"));
    assert_eq!(output.details_json["format"], "docx");
    assert_eq!(output.details_json["metadata"]["title"], "Design Spec");
    assert_eq!(output.details_json["metadata"]["author"], "Ada Lovelace");
}

#[test]
fn xlsx_workbook_converts_shared_strings_sparse_columns_and_booleans_to_markdown() {
    let shared_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <si><t>Service</t></si>
  <si><t>Status</t></si>
  <si><t>Healthy</t></si>
  <si><t>api-gateway</t></si>
</sst>"#;

    let workbook_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
  xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="Health" sheetId="1" r:id="rId1"/>
  </sheets>
</workbook>"#;

    let rels_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"#;

    let sheet_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1">
      <c r="A1" t="s"><v>0</v></c>
      <c r="B1" t="s"><v>1</v></c>
      <c r="C1" t="s"><v>2</v></c>
    </row>
    <row r="2">
      <c r="A2" t="s"><v>3</v></c>
      <c r="C2" t="b"><v>1</v></c>
    </row>
    <row r="3">
      <c r="A3" t="inlineStr"><is><t>worker|edge</t></is></c>
      <c r="B3"><v>200</v></c>
      <c r="C3" t="b"><v>0</v></c>
    </row>
  </sheetData>
</worksheet>"#;

    let xlsx_bytes = build_zip_bytes(&[
        ("xl/sharedStrings.xml", shared_xml),
        ("xl/workbook.xml", workbook_xml),
        ("xl/_rels/workbook.xml.rels", rels_xml),
        ("xl/worksheets/sheet1.xml", sheet_xml),
    ]);

    let doc = MarkitReader::new()
        .read_bytes("metrics.xlsx", &xlsx_bytes)
        .unwrap();
    assert_eq!(doc.format, DocumentFormat::Xlsx);
    assert!(doc.markdown.contains("## Health"));
    assert!(doc.markdown.contains("| Service | Status | Healthy |"));
    assert!(doc.markdown.contains("| api-gateway |  | TRUE |"));
    assert!(doc.markdown.contains("| worker\\|edge | 200 | FALSE |"));
}

#[test]
fn pptx_presentation_converts_slides_tables_and_speaker_notes_to_markdown() {
    let pres_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
  xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <p:sldIdLst>
    <p:sldId id="256" r:id="rId1"/>
  </p:sldIdLst>
</p:presentation>"#;

    let rels_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/>
</Relationships>"#;

    let slide_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
  xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <p:cSld>
    <p:spTree>
      <p:sp><p:txBody><a:p><a:r><a:t>Quarter Review</a:t></a:r></a:p></p:txBody></p:sp>
      <p:sp><p:txBody><a:p><a:r><a:t>Zero regressions shipped.</a:t></a:r></a:p></p:txBody></p:sp>
    </p:spTree>
  </p:cSld>
</p:sld>"#;

    let notes_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<p:notes xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
  xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <p:cSld>
    <p:spTree>
      <p:sp><p:txBody><a:p><a:r><a:t>Remind audience of latency wins.</a:t></a:r></a:p></p:txBody></p:sp>
    </p:spTree>
  </p:cSld>
</p:notes>"#;

    let pptx_bytes = build_zip_bytes(&[
        ("ppt/presentation.xml", pres_xml),
        ("ppt/_rels/presentation.xml.rels", rels_xml),
        ("ppt/slides/slide1.xml", slide_xml),
        ("ppt/notesSlides/notesSlide1.xml", notes_xml),
    ]);

    let doc = MarkitReader::new()
        .read_bytes("deck.pptx", &pptx_bytes)
        .unwrap();
    assert_eq!(doc.format, DocumentFormat::Pptx);
    assert!(doc.markdown.contains("<!-- Slide 1 -->"));
    assert!(doc.markdown.contains("# Quarter Review"));
    assert!(doc.markdown.contains("Zero regressions shipped."));
    assert!(doc.markdown.contains("### Notes"));
    assert!(doc.markdown.contains("Remind audience of latency wins."));
}

#[test]
fn pdf_document_extracts_text_page_range_and_metadata() {
    let pdf_bytes = build_two_page_pdf();
    let full = MarkitReader::new()
        .read_bytes("manual.pdf", &pdf_bytes)
        .unwrap();
    assert!(full.markdown.contains("Alpha page summary"));
    assert!(full.markdown.contains("Beta second page details"));
    assert_eq!(full.total_pages, Some(2));
    assert_eq!(
        full.metadata.title.as_deref(),
        Some("OMS Architecture Notes")
    );
    assert_eq!(full.metadata.author.as_deref(), Some("OMS Contributors"));

    let page_two = MarkitReader::with_options(MarkitOptions {
        start_page: Some(2),
        end_page: Some(2),
        ..MarkitOptions::default()
    })
    .read_bytes("manual.pdf", &pdf_bytes)
    .unwrap();
    assert!(!page_two.markdown.contains("Alpha page summary"));
    assert!(page_two.markdown.contains("Beta second page details"));
    assert_eq!(page_two.pages_extracted, 1);
}

/// Parsing a PDF has no memory limit, so no call of the model may start it.
#[tokio::test]
async fn the_tool_refuses_pdf_files_however_they_are_named() {
    let pdf_bytes = build_two_page_pdf();
    let proxy = Arc::new(MemoryHostProxy::from_entries(vec![
        ("manual.pdf", pdf_bytes.clone()),
        ("manual", pdf_bytes),
    ]));
    let tool = ReadDocumentTool::new();
    for args in [
        serde_json::json!({ "path": "manual.pdf" }),
        serde_json::json!({ "path": "manual" }),
        serde_json::json!({ "path": "manual", "format": "pdf" }),
    ] {
        let err = tool
            .execute(
                make_invocation("read_document", args.clone()),
                make_ctx(Arc::clone(&proxy) as Arc<dyn HostCapProxy>),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("not available"), "{args}: {err}");
    }
}

#[test]
fn pdf_flatedecode_bomb_is_rejected_by_decompression_limit() {
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();

    let mut font_dict = Dictionary::new();
    font_dict.set("Type", Object::Name(b"Font".to_vec()));
    font_dict.set("Subtype", Object::Name(b"Type1".to_vec()));
    font_dict.set("BaseFont", Object::Name(b"Helvetica".to_vec()));
    let font_id = doc.add_object(font_dict);

    let mut fonts = Dictionary::new();
    fonts.set("F1", Object::Reference(font_id));
    let mut resources = Dictionary::new();
    resources.set("Font", Object::Dictionary(fonts));
    let resources_id = doc.add_object(resources);

    let huge_payload = " ".repeat(128 * 1024);
    let mut content_stream = Stream::new(Dictionary::new(), huge_payload.into_bytes());
    content_stream.compress().unwrap();
    let stream_id = doc.add_object(content_stream);

    let mut page = Dictionary::new();
    page.set("Type", Object::Name(b"Page".to_vec()));
    page.set("Parent", Object::Reference(pages_id));
    page.set("Contents", Object::Reference(stream_id));
    page.set("Resources", Object::Reference(resources_id));
    let leaf_page_id = doc.add_object(page);

    let mut pages = Dictionary::new();
    pages.set("Type", Object::Name(b"Pages".to_vec()));
    pages.set("Kids", Object::Array(vec![Object::Reference(leaf_page_id)]));
    pages.set("Count", Object::Integer(1));
    doc.objects.insert(pages_id, Object::Dictionary(pages));

    let mut catalog = Dictionary::new();
    catalog.set("Type", Object::Name(b"Catalog".to_vec()));
    catalog.set("Pages", Object::Reference(pages_id));
    let catalog_id = doc.add_object(catalog);
    doc.trailer.set("Root", Object::Reference(catalog_id));

    let mut pdf_bytes = Vec::new();
    doc.save_to(&mut pdf_bytes).unwrap();

    let strict_opts = MarkitOptions {
        decompression: DecompressionPolicy {
            max_entry_bytes: 16 * 1024,
            ..DecompressionPolicy::default()
        },
        ..MarkitOptions::default()
    };
    let err = MarkitReader::with_options(strict_opts)
        .read_bytes("bomb.pdf", &pdf_bytes)
        .unwrap_err();
    assert!(
        matches!(err, DocsError::ArchiveBomb(_)),
        "unexpected err: {err}"
    );
}

#[test]
fn html_document_strips_scripts_decodes_entities_and_converts_tables_to_markdown() {
    let html = br#"<!doctype html>
<html>
  <head>
    <title>Release &amp; Security Notes</title>
    <style>body { color: red; }</style>
    <script>alert('xss')</script>
  </head>
  <body>
    <h1>Heading &lt;One&gt;</h1>
    <p>Visit <a href="https://example.org">Docs</a> and ignore <a href="javascript:evil()">bad</a>.</p>
    <ul><li>Item A</li><li>Item B</li></ul>
    <table>
      <tr><th>Col</th><th>Val</th></tr>
      <tr><td>Alpha</td><td>42</td></tr>
    </table>
  </body>
</html>"#;

    let doc = MarkitReader::new().read_bytes("notes.html", html).unwrap();
    assert_eq!(doc.format, DocumentFormat::Html);
    assert_eq!(
        doc.metadata.title.as_deref(),
        Some("Release & Security Notes")
    );
    assert!(!doc.markdown.contains("alert('xss')"));
    assert!(!doc.markdown.contains("color: red"));
    assert!(!doc.markdown.contains("javascript:"));
    assert!(doc.markdown.contains("# Heading <One>"));
    assert!(doc.markdown.contains("[Docs](https://example.org)"));
    assert!(doc.markdown.contains("- Item A"));
    assert!(doc.markdown.contains("| Col | Val |"));
    assert!(doc.markdown.contains("| Alpha | 42 |"));
}

#[test]
fn csv_and_tsv_tables_convert_to_gfm_markdown_and_escape_pipes() {
    let csv_bytes = b"name,note\nalpha,\"left|right\"\nbeta,clean\n";
    let csv_doc = MarkitReader::new()
        .read_bytes("data.csv", csv_bytes)
        .unwrap();
    assert_eq!(csv_doc.format, DocumentFormat::Csv);
    assert!(csv_doc.markdown.contains("| name | note |"));
    assert!(csv_doc.markdown.contains("| alpha | left\\|right |"));

    let tsv_bytes = b"key\tvalue\nenv\tprod\n";
    let tsv_doc = MarkitReader::new()
        .read_bytes("data.tsv", tsv_bytes)
        .unwrap();
    assert_eq!(tsv_doc.format, DocumentFormat::Tsv);
    assert!(tsv_doc.markdown.contains("| key | value |"));
    assert!(tsv_doc.markdown.contains("| env | prod |"));
}

#[test]
fn ooxml_zip_slip_relationship_target_is_rejected() {
    let workbook_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
  xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets><sheet name="Evil" sheetId="1" r:id="rId1"/></sheets>
</workbook>"#;
    let rels_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="../../etc/passwd"/>
</Relationships>"#;

    let evil_xlsx = build_zip_bytes(&[
        ("xl/workbook.xml", workbook_xml),
        ("xl/_rels/workbook.xml.rels", rels_xml),
    ]);

    let err = MarkitReader::new()
        .read_bytes("evil.xlsx", &evil_xlsx)
        .unwrap_err();
    assert!(
        matches!(err, DocsError::ZipSlip(_)),
        "expected ZipSlip, got {err}"
    );
}

#[test]
fn xlsx_shared_string_amplification_bomb_truncates_early_within_output_budget() {
    // Generate a 256 KiB incompressible ASCII shared string so it cleanly passes
    // DecompressionPolicy's compression-ratio guard while amplifying 2,000x across cells.
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng_state: u64 = 0x5eed_cafe_beef_1234;
    let mut big_shared = String::with_capacity(256 * 1024);
    for _ in 0..(256 * 1024) {
        rng_state = rng_state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let idx =
            usize::try_from((rng_state >> 33) % u64::try_from(alphabet.len()).unwrap()).unwrap();
        big_shared.push(char::from(alphabet[idx]));
    }

    let shared_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <sst xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">\
         <si><t>{big_shared}</t></si></sst>"
    );
    let workbook_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
  xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="Amp" sheetId="1" r:id="rId1"/>
  </sheets>
</workbook>"#;
    let rels_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"#;

    // 200 rows x 10 cols = 2,000 references to the 256 KiB shared string (~512 MiB naive expansion)
    // while keeping sheet1.xml under the 64 KiB ratio-check floor.
    let mut sheet_xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><sheetData>",
    );
    for row_idx in 1..=200 {
        sheet_xml.push_str("<row>");
        for _ in 0..10 {
            sheet_xml.push_str("<c t=\"s\"><v>0</v></c>");
        }
        sheet_xml.push_str("</row>");
        let _ = row_idx;
    }
    sheet_xml.push_str("</sheetData></worksheet>");

    let xlsx_bytes = build_zip_bytes(&[
        ("xl/sharedStrings.xml", shared_xml.as_bytes()),
        ("xl/workbook.xml", workbook_xml),
        ("xl/_rels/workbook.xml.rels", rels_xml),
        ("xl/worksheets/sheet1.xml", sheet_xml.as_bytes()),
    ]);

    let opts = MarkitOptions {
        max_output_bytes: 4_096,
        ..MarkitOptions::default()
    };
    let doc = MarkitReader::with_options(opts)
        .read_bytes("bomb.xlsx", &xlsx_bytes)
        .unwrap();
    assert_eq!(doc.format, DocumentFormat::Xlsx);
    assert!(doc.truncated);
    assert!(doc.markdown.len() <= 4_096);
    assert!(doc.markdown.starts_with("## Amp"));
}

#[test]
fn extensionless_files_named_after_format_fall_through_to_magic_bytes() {
    for no_ext_name in [
        "pdf", "csv", "tsv", "html", "docx", "xlsx", "pptx", "dir/csv", ".pdf",
    ] {
        assert_eq!(
            DocumentFormat::from_extension(no_ext_name),
            None,
            "expected None for extensionless path `{no_ext_name}`"
        );
    }
    assert_eq!(
        DocumentFormat::from_extension("report.PDF"),
        Some(DocumentFormat::Pdf)
    );
    assert_eq!(
        DocumentFormat::from_extension("dir/index.HTM"),
        Some(DocumentFormat::Html)
    );

    // An extensionless file literally named `csv` containing PDF bytes must fall through to PDF magic.
    let pdf_bytes = build_two_page_pdf();
    assert_eq!(
        MarkitReader::detect_format("csv", &pdf_bytes),
        Some(DocumentFormat::Pdf)
    );
    let parsed = MarkitReader::new().read_bytes("csv", &pdf_bytes).unwrap();
    assert_eq!(parsed.format, DocumentFormat::Pdf);
    assert!(parsed.markdown.contains("Alpha page summary"));
}

fn build_stored_zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        for (name, data) in entries {
            writer.start_file(*name, opts).unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap();
    }
    cursor.into_inner()
}

#[test]
fn docx_deeply_nested_inline_xml_fails_closed_without_stack_overflow() {
    // Craft a ~1 MiB uncompressed (1x) DOCX with 60,000 nested `<w:r>` inline tags.
    let nesting = 60_000_usize;
    let mut doc_xml = String::with_capacity(nesting * 11 + 256);
    doc_xml.push_str(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">\
         <w:body><w:p>",
    );
    for _ in 0..nesting {
        doc_xml.push_str("<w:r>");
    }
    doc_xml.push_str("<w:t>deep</w:t>");
    for _ in 0..nesting {
        doc_xml.push_str("</w:r>");
    }
    doc_xml.push_str("</w:p></w:body></w:document>");

    let docx_bytes = build_stored_zip_bytes(&[("word/document.xml", doc_xml.as_bytes())]);
    let err = MarkitReader::new()
        .read_bytes("nested.docx", &docx_bytes)
        .unwrap_err();
    assert!(
        matches!(err, DocsError::LimitExceeded(_)),
        "expected LimitExceeded for deeply nested DOCX XML, got {err}"
    );
}

#[test]
fn xlsx_nested_shared_string_elements_do_not_amplify_memory_and_enforce_entry_cap() {
    let workbook_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
  xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets><sheet name="Data" sheetId="1" r:id="rId1"/></sheets>
</workbook>"#;
    let rels_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"#;
    let sheet_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row></sheetData>
</worksheet>"#;

    // 1. 4,000 nested `<si>` tags wrapping one 64 KiB `<t>` payload (~100 KiB stored XML).
    // Naive `sst_doc.descendants()` would allocate 4,000 * 64 KiB = 256 MiB.
    let nested_depth = 4_000_usize;
    let payload = "X".repeat(64 * 1024);
    let mut nested_sst = String::with_capacity(nested_depth * 9 + payload.len() + 128);
    nested_sst.push_str(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <sst xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">",
    );
    for _ in 0..nested_depth {
        nested_sst.push_str("<si>");
    }
    nested_sst.push_str("<t>");
    nested_sst.push_str(&payload);
    nested_sst.push_str("</t>");
    for _ in 0..nested_depth {
        nested_sst.push_str("</si>");
    }
    nested_sst.push_str("</sst>");

    let nested_xlsx = build_stored_zip_bytes(&[
        ("xl/sharedStrings.xml", nested_sst.as_bytes()),
        ("xl/workbook.xml", workbook_xml),
        ("xl/_rels/workbook.xml.rels", rels_xml),
        ("xl/worksheets/sheet1.xml", sheet_xml),
    ]);
    let opts = MarkitOptions {
        max_output_bytes: 1_024,
        ..MarkitOptions::default()
    };
    let doc = MarkitReader::with_options(opts)
        .read_bytes("nested-sst.xlsx", &nested_xlsx)
        .unwrap();
    assert_eq!(doc.format, DocumentFormat::Xlsx);
    assert!(doc.truncated);
    assert!(doc.markdown.len() <= 1_024);

    // 2. Over 100,000 direct `<si/>` entries in a stored sharedStrings.xml must fail closed.
    let mut flood_sst = String::with_capacity(100_005 * 5 + 128);
    flood_sst.push_str(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <sst xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">",
    );
    for _ in 0..100_005 {
        flood_sst.push_str("<si/>");
    }
    flood_sst.push_str("</sst>");

    let flood_xlsx = build_stored_zip_bytes(&[
        ("xl/sharedStrings.xml", flood_sst.as_bytes()),
        ("xl/workbook.xml", workbook_xml),
        ("xl/_rels/workbook.xml.rels", rels_xml),
        ("xl/worksheets/sheet1.xml", sheet_xml),
    ]);
    let flood_err = MarkitReader::new()
        .read_bytes("flood-sst.xlsx", &flood_xlsx)
        .unwrap_err();
    assert!(
        matches!(flood_err, DocsError::LimitExceeded(_)),
        "expected LimitExceeded for shared-string count flood, got {flood_err}"
    );
}

#[test]
fn html_docx_and_pptx_wide_sparse_tables_truncate_within_output_budget_without_quadratic_oom() {
    let opts = MarkitOptions {
        max_output_bytes: 4_096,
        ..MarkitOptions::default()
    };
    let reader = MarkitReader::with_options(opts);

    // 1. HTML: 1 wide row (1,000 cols) + 15,000 1-cell rows (forward) AND reverse order.
    for wide_first in [true, false] {
        let mut html = String::from("<!doctype html><html><body><table>");
        let wide_row = format!("<tr>{}</tr>", "<td>c</td>".repeat(1_000));
        let narrow_rows = "<tr><td>x</td></tr>".repeat(15_000);
        if wide_first {
            html.push_str(&wide_row);
            html.push_str(&narrow_rows);
        } else {
            html.push_str(&narrow_rows);
            html.push_str(&wide_row);
        }
        html.push_str("</table></body></html>");
        assert!(html.len() < 1024 * 1024);

        let doc = reader.read_bytes("wide.html", html.as_bytes()).unwrap();
        assert_eq!(doc.format, DocumentFormat::Html);
        assert!(doc.truncated);
        assert!(doc.markdown.len() <= opts.max_output_bytes);
    }

    // 2. Stored DOCX: 1 wide row (800 cols) + 10,000 1-cell rows (both orderings).
    for wide_first in [true, false] {
        let wide_tr = format!(
            "<w:tr>{}</w:tr>",
            "<w:tc><w:p><w:r><w:t>c</w:t></w:r></w:p></w:tc>".repeat(800)
        );
        let narrow_trs =
            "<w:tr><w:tc><w:p><w:r><w:t>x</w:t></w:r></w:p></w:tc></w:tr>".repeat(10_000);
        let mut docx_xml = String::from(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">\
             <w:body><w:tbl>",
        );
        if wide_first {
            docx_xml.push_str(&wide_tr);
            docx_xml.push_str(&narrow_trs);
        } else {
            docx_xml.push_str(&narrow_trs);
            docx_xml.push_str(&wide_tr);
        }
        docx_xml.push_str("</w:tbl></w:body></w:document>");
        assert!(docx_xml.len() < 1024 * 1024);

        let docx_bytes = build_stored_zip_bytes(&[("word/document.xml", docx_xml.as_bytes())]);
        let doc = reader.read_bytes("wide.docx", &docx_bytes).unwrap();
        assert_eq!(doc.format, DocumentFormat::Docx);
        assert!(doc.truncated);
        assert!(doc.markdown.len() <= opts.max_output_bytes);
    }

    // 3. Stored PPTX: 1 wide row (800 cols) + 10,000 1-cell rows (both orderings).
    let pres_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
  xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst>
</p:presentation>"#;
    let rels_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/>
</Relationships>"#;

    for wide_first in [true, false] {
        let wide_tr = format!("<a:tr>{}</a:tr>", "<a:tc><a:t>c</a:t></a:tc>".repeat(800));
        let narrow_trs = "<a:tr><a:tc><a:t>x</a:t></a:tc></a:tr>".repeat(10_000);
        let mut slide_xml = String::from(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <p:sld xmlns:p=\"http://schemas.openxmlformats.org/presentationml/2006/main\" \
               xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\">\
             <p:cSld><p:spTree><p:graphicFrame><a:tbl>",
        );
        if wide_first {
            slide_xml.push_str(&wide_tr);
            slide_xml.push_str(&narrow_trs);
        } else {
            slide_xml.push_str(&narrow_trs);
            slide_xml.push_str(&wide_tr);
        }
        slide_xml.push_str("</a:tbl></p:graphicFrame></p:spTree></p:cSld></p:sld>");
        assert!(slide_xml.len() < 1024 * 1024);

        let pptx_bytes = build_stored_zip_bytes(&[
            ("ppt/presentation.xml", pres_xml),
            ("ppt/_rels/presentation.xml.rels", rels_xml),
            ("ppt/slides/slide1.xml", slide_xml.as_bytes()),
        ]);
        let doc = reader.read_bytes("wide.pptx", &pptx_bytes).unwrap();
        assert_eq!(doc.format, DocumentFormat::Pptx);
        assert!(doc.truncated);
        assert!(doc.markdown.len() <= opts.max_output_bytes);
    }
}
