# oms-tool-docs

Opt-in confined, bounded pure-Rust document (`markit`), archive, SQLite, JSON/YAML/TOML, and media metadata reader tools for [OMS](https://github.com/Oh-My-Soup/oms-next).

## Tools

### `read_document` (`ReadDocumentTool` / `MarkitReader`)
- Pure-Rust **Office OOXML** (`.docx`, `.xlsx`, `.pptx`) to Markdown conversion using bomb-safe ZIP decompression and `roxmltree` XML parsing.
- Pure-Rust **HTML**, **CSV**, and **TSV** to Markdown conversion with strict depth, row, and output-size bounds.
- **PDF files are not available yet**: the tool returns an error for them, because a small PDF can use all memory while it is parsed. `MarkitReader` can read PDF files that you trust.

### `read_archive` (`ReadArchiveTool` / `ArchiveInspector`)
- Bounded listing and text-entry inspection for `.zip`, `.tar`, and `.tar.gz`/`.tgz` archives.
- Strict **zip-slip** rejection (`..` traversal, absolute paths, drive prefixes, backslashes, NUL/control bytes, and device nodes). Symlinks and hardlinks are listed, but never followed or read.
- Strict **zip-bomb / decompression-ratio** protection: byte and compression-ratio limits for the entry that is read, an entry count cap, and a ratio limit and a 256 MiB cap for the unpacked stream of a `.tar.gz` file.

### `read_sqlite` (`ReadSqliteTool` / `SqliteInspector`)
- Multi-layered strictly **read-only** SQLite schema inspection and bounded `SELECT` query execution (Markdown/ASCII table or JSON output).
- Enforces `SQLITE_OPEN_READ_ONLY` (without URI flag smuggling) or read-only `deserialize_read_exact` for brokered zero-FS execution, `PRAGMA query_only = ON`, `PRAGMA trusted_schema = OFF`, runtime `SQLITE_LIMIT_*` caps, a fail-closed SQLite authorizer callback, a pre-execution read-only SQL tokenizer, `Statement::readonly()` verification, and `progress_handler` timeout/cancellation enforcement.
- All SQLite handles are dropped before returning so Windows and POSIX temp directories clean up cleanly.

### `read_json` (`ReadJsonTool` / `StructuredQueryEngine`)
- Pure-Rust bounded structural path queries (`jq`-style `.a.b[0]`, slices, `.[]`, pipes `|`, `keys`, `length`, `type`, `select(...)`, `map(...)`, object/array construction, recursive descent `..`) across **JSON**, **JSONL/NDJSON**, **YAML**, and **TOML** without spawning external binaries.
- A YAML file with several documents is read as an array of them, without the empty ones.
- Built-in YAML parser enforces nesting depth and node limits, rejects alias bombs fail-closed, and avoids echoing raw input lines in error diagnostics.

### `read_media_meta` (`ReadMediaMetaTool` / `MediaMetaInspector`)
- Pure-Rust bounded container header and stream metadata inspector for **MP4/ISO-BMFF**, **WebM/Matroska (EBML)**, **PNG**, **JPEG**, **WebP**, **GIF**, **WAV**, **MP3**, and **FLAC**.
- Extracts container format, dimensions, duration, codecs, frame rate, sample rate, channels, and bit depth with bounded header (and bounded MP4 tail `moov`) reads.

## RFC-0001 Security Model

- `#![forbid(unsafe_code)]` across the entire crate (`CS-15`, `CS-64`).
- Read-only `fs_read` capability surface (`SchedulingClass::Read`, `ApprovalSeverity::Low`, `SpeculationClass::SnapshotRead`).
- Brokered file reads route strictly through `oms_sdk::HostCapProxy::fs_read` with lexically validated `oms_contracts::RelativeResourcePath` and live fencing epochs (`lease_epoch`, `policy_epoch`, `capability_epoch`), or through handle-confined `oms_platform_fs_safe::ConfinedRoot` / `WorkspaceBoundary` when configured with an explicit workspace root.
- Zero external subprocesses, zero ambient filesystem access, explicit `CS-37` bounds, checked arithmetic (`CS-36`), fail-closed validation (`CS-34`), and redacted diagnostics (`CS-54`).

## Development

Requires Rust 1.100.1 with `oms-contracts` and `oms-platform` checked out alongside this repository.

```bash
cargo test --all-features
```

## License

[MIT](LICENSE)
