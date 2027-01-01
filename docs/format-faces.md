# Format faces: strict JSON, JSON Lines, YAML document model, TOML 1.1

Issue: moxml/moxml-rs#107. Engine prerequisites: leptris/yeptris#2032
(strict JSON / JSONL / YAML multi-document), leptris/teptris (TOML 1.1
document model — shipped in teptris 0.4.11).

The engine parses; `moxml::json`, `moxml::yaml` and `moxml::toml` own the
harmonized document semantics. The existing helpers (`parse`,
`serialize`, `parse_stream`, `document`, the `Value`/`Document`/`Node`
re-exports) are unchanged.

## JSON (`moxml::json`)

Engine: `yeptris::json` (strict RFC 8259 tape route).

- `parse` / `serialize` / `serialize_with` — the existing compatibility
  helpers.
- `parse_document(input, &ParseOptions)` / `parse_strict(input)` —
  strict mode returning a `JsonDocument { value, tokens }`:
  - **duplicate keys**: `DuplicateKeys::Reject` (default) rejects a
    duplicate object key with `JsonErrorKind::DuplicateKey` and a
    `DuplicateKey { key, first, second, path }` carrying the spans of
    both string lexemes (byte range + 1-based line/column) and the JSON
    Pointer of the containing object. `DuplicateKeys::LastWins` folds
    last-value-wins (the engine's mapping semantics). The check walks
    the engine's JSON token tape (the token spans are the engine's).
  - **raw tokens**: `ParseOptions::raw_tokens` captures every number and
    string token as `RawToken { kind, raw, span, path, key }`: the exact
    source lexeme (`"a\u0062"`, `1.50`, `-0`), its span and its RFC 6901
    JSON Pointer path.
  - **non-finite policy**: `NonFinitePolicy::Reject` (default) rejects
    `NaN` / `Infinity` (RFC 8259; the engine's strict grammar).
    `NonFinitePolicy::Allow` delegates to the engine's JSON5 route
    (`yeptris_json5_parse`), which accepts `NaN`, `Infinity`,
    `-Infinity` and the JSON5 grammar extensions; because that route
    folds duplicate keys it requires `duplicate_keys = LastWins` and
    does not capture raw tokens (both combinations are refused with
    `JsonErrorKind::Unsupported`).
  - **depth limit**: `ParseOptions::max_depth` caps container nesting
    (the strict engine route caps at 256; a lower cap is enforced by the
    walk).
- **JSON Lines**: `parse_lines(input)`, `parse_lines_with(input,
  &JsonLinesOptions)` and the lazy `lines(input, options)` reader
  (`JsonLinesReader`, an `Iterator<Item = Result<JsonLine,
  JsonLinesError>>`). Each `JsonLine { line, span, value, tokens }`
  names its 1-based stream line and line span (line terminator
  excluded; `\r\n` handled). Options: `blank_lines` (`Skip` default /
  `Reject`), `max_line_bytes`, `max_documents`, and the per-line
  `ParseOptions` (duplicate rejection, non-finite policy, raw tokens —
  token spans are absolute stream offsets). Errors carry absolute stream
  line numbers.
- **serializer primitives**: `serialize_checked(value, options,
  non_finite)` enforces the non-finite policy for serialization
  (`Reject` fails with `JsonErrorKind::NonFinite` and the JSON Pointer
  path; `Allow` keeps the engine's `.nan` / `.inf` string spelling);
  `serialize_strict` is the compact + reject form; `format_number(f64)`
  delegates to the engine's JSON number printer (`yeptris_d2s_json`);
  `escape_string(&str)` delegates to the engine's JSON string writer.
  The JCS layer itself stays canon's contract.

## YAML (`moxml::yaml`)

Engine: `yeptris` YAML 1.2 event recorder (`yeptris::event::Recorder`).

- `parse_documents(input)` / `parse_documents_with(input,
  &YamlStreamOptions)` return `Vec<YamlDocument>`:
  - `YamlDocument { index, explicit_start, explicit_end, root, span }`
    — document boundaries with explicit `---` / `...` markers;
  - `YamlNode { kind, tag, tag_id, anchor, style, flow, span }` with
    `YamlNodeKind::{Scalar(String), Sequence(Vec<YamlNode>),
    Mapping(Vec<(YamlNode, YamlNode)>), Alias(String)}`.
  - `tag` is the explicit tag text; `tag_id` is the engine's resolved
    implicit typing (`TagId::{Str, Int, Float, Bool, Null, Timestamp,
    Merge, ...}` — the engine's typing SSOT).
  - anchors are preserved on the anchored node; aliases are preserved as
    `YamlNodeKind::Alias(name)` (not expanded).
  - merge keys: `<<` stays a mapping key (YAML 1.2 core has no merge
    expansion) with `YamlNode::is_merge_key()` / `merge_value()`.
    Under `YamlSchema::Compat11` (the libyaml/Psych 1.1-compatible
    schema) the key carries `TagId::Merge`.
  - scalar style (`Plain`, `SingleQuoted`, `DoubleQuoted`, `Literal`,
    `Folded`), flow/block style and 1-based line/column spans
    (start through end; end column one past the node's last token).
  - `YamlStreamOptions`: `schema` (`Core12` default / `Compat11`),
    `max_documents` (`YamlModelErrorKind::DocumentLimit`),
    `max_depth` (`DepthLimit`).
- **multi-document streaming reader**: `document_stream(input,
  max_documents)` wraps the engine's lazy per-document iterator (one
  document at a time, bounded memory) with the document limit; it
  yields `Result<Value, StreamError>`.
- **multi-document writer**: `write_documents(&[Value], &EmitOptions)`
  emits every document with an explicit `---` start marker and newline
  separation; the output round-trips through `parse_stream`.

## TOML (`moxml::toml`)

Engine: `teptris` 0.4.11 (TOML 1.1).

- `document(input)` / `parse_document_with(input, &LoadOptions)` return
  the `Document` model: insertion-ordered `Table`, arrays of tables
  (`Value::Array` of `Table`), `Datetime` (`DatetimeKind::{Offset,
  LocalDateTime, Date, Time}`), values.
- **spans**: `sourcemap(&document) -> Option<Vec<Span>>` returns one
  `Span { kind: SpanKind::{KeyValue, Table, TableArray, Comment}, start,
  end, line, column, key, key_start, key_end, value_start, value_end }`
  per statement, byte-exact into the source; `span(&document, path)`
  resolves the value/header bytes defining a path (`server.port`,
  `items.0.sku`, quoted keys).
- **comments**: full-line and trailing comments are `SpanKind::Comment`
  spans; `serialize_preserving(&document)` / `Document::emit_preserving`
  write back the source bytes (comments, blank lines, indentation,
  spacing, CRLF) and only the changed/inserted/removed statements differ.
  The document mutators (`set_value`, `table_set`, `table_remove`,
  `array_append`, `rename_key`, `remove_table`) are format-preserving.
- **diagnostics**: `diagnostics(input)` / `diagnostics_with(input,
  &LoadOptions)` return every confirmed parse error in source order
  (`Diagnostic { status, line, column, message, span }`).
- **deterministic option hooks**: `LoadOptions::strict_toml_1_0(true)`
  selects the strict TOML 1.0 grammar (rejecting the constructs TOML 1.1
  legalized: `\e`, `\xNN`, optional seconds, newlines/comments/trailing
  commas in inline tables); `EmitOptions { string_style }`
  (`StringStyle::Literal` default / `Basic`) drives `serialize_with`,
  `document_to_string`; JSON projections via `document_to_json`,
  `document_to_json_natural`, `serialize_json`.

## Unified model

`moxml::unified` keeps using the engine value models (`parse` /
`serialize`); the strict/multi-document/span faces above are additive
per-format modules. `moxml::json::parse`, `moxml::yaml::parse`,
`moxml::yaml::parse_stream` and `moxml::toml::parse` keep their
signatures.

## Runtime parity

The capability report (`moxml::capabilities::capabilities`) already
reports the `json`, `yaml` and `toml` faces. The capability manifest
for `yeptris` declares the JSON/YAML document-model features and the
`teptris` manifest declares the TOML 1.1 document-model features
(moxml-rs#106); the web bindings can pin the same face set.
