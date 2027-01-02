# XSLT (`moxml::xslt`)

Status: native targets only (`#![cfg(not(target_arch = "wasm32"))]`).
The engine is libleptris's XSLT processor (XSLT 1.0–3.0 stylesheets);
moxml-rs owns the Rust-safe surface: compilation, transformation,
per-transform string and typed extension functions, `xsl:result-document`
secondary-output collection, XSLT 3.0 streaming mode, bounded-memory
record-window streaming, schema-aware XSLT 3.0 (`xsl:import-schema`,
source validation, `xsl:validate`, schema-aware patterns and typed
atomization/casts), and a typed capability report.

## Quick start

```rust
use moxml::document::Document;
use moxml::xslt::Stylesheet;

let sheet = Stylesheet::compile(r#"<xsl:stylesheet version="1.0"
  xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:param name="label" select="'default'"/>
  <xsl:template match="/">
    <out count="{count(//item)}"><xsl:value-of select="$label"/></out>
  </xsl:template>
</xsl:stylesheet>"#)?;
let doc = Document::parse(b"<root><item/><item/></root>")?;

let text = sheet.apply_to_string(&doc)?;                  // serialized output
let text = sheet.apply_to_string_with_params(&doc, &params)?;
let out = sheet.apply_to(&doc)?;                           // parsed Document
```

- `Stylesheet::compile(source)` / `compile_file(path)` — the stylesheet
  is first validated as well-formed XML by moxml's reader.
- `apply_to_string*` preserves fragments and text output;
  `apply_to*` parses the output as XML and raises `Error::Xslt` for
  non-XML output methods.
- `TransformOptions` carries top-level parameters and extension
  functions for one transform:

```rust
use moxml::xslt::{Arity, ExtensionFunction, Stylesheet, TransformOptions};

let options = TransformOptions::new()
    .with_param("label", "run")
    .with_function(
        ExtensionFunction::new("shout", |args: &[String]| {
            Ok(args.first().map(|s| s.to_uppercase()).unwrap_or_default())
        })
        .with_arity(Arity::exact(1)),
    );
let output = sheet.apply_to_string_with_options(&doc, &options)?;
```

Convenience forms: `apply_to_string_with_functions(&doc, &functions)`,
`apply_with_functions(&doc, &functions)`,
`apply_to_string_with_typed_functions(&doc, &typed_functions)`,
`apply_with_typed_functions(&doc, &typed_functions)`,
`apply_to_with_options`, `apply_to_string_with_documents(&doc, &mut documents)`
and `apply_to_string_with_options_and_documents(&doc, &options, &mut documents)`.

## Extension functions

Custom functions are string-valued callbacks callable by name from any
XPath expression in the stylesheet (`xsl:value-of/@select`,
`xsl:variable/@select`, `xsl:if/@test`, predicates, attribute value
templates). The same machinery powers plain XPath queries:

```rust
use std::collections::HashMap;
use moxml::extension::{Arity, ExtensionFunction, ExtensionFunctions};
use moxml::xpath::{evaluate_with_functions, XPathEvaluator};

let functions = ExtensionFunctions::new().with(
    ExtensionFunction::new("shout", |args: &[String]| {
        Ok(args.first().map(|s| s.to_uppercase()).unwrap_or_default())
    })
    .with_arity(Arity::exact(1)),
);

let value = doc.xpath_with_functions("shout(//item)", &HashMap::new(), &functions)?;

let evaluator = XPathEvaluator::new_with_functions(&doc, &functions)?;
let value = evaluator.evaluate(&doc, None, "shout(//item)", &HashMap::new(), &HashMap::new())?;

let value = evaluate_with_functions(&doc, None, "shout(//item)", &HashMap::new(), &HashMap::new(), &functions)?;
```

### Callback contract

- **Arguments**: each argument is passed as its XPath string
  representation — a node-set flattens to the string value of its first
  node, numbers and booleans are stringified.
- **Return**: `Result<String, ExtensionError>`. An `Err` (or a panic)
  fails the transform/evaluation with an error naming the function and
  carrying the callback's message.
- **Arity**: `Arity::Exact(n)`, `Arity::Range { min, max }`, or
  `Arity::Any` (0–32, the engine's fixed custom-function range). The
  declared arity is validated before the callback runs; a mismatch is
  an error (`extension function \`name\`: expects exactly 1 argument,
  got 2`), never a silent empty string.
- **Panic containment**: callback panics are caught inside the Rust
  trampoline (`catch_unwind`); no unwind ever crosses the C ABI. The
  panic message surfaces as the error.
- **Names**: an XML NCName or `prefix:local` QName. A name that
  collides with a standard XPath 1.0 function is rejected at
  registration. Within one `ExtensionFunctions` set, inserting the same
  name again replaces the earlier declaration in place (deterministic).
- **Lifetime**: functions are registered on the engine document
  prepared for that one transform/evaluation and released with it.
  Nothing leaks into another transform or document; the next transform
  without a registration sees the function as unknown.
- **No `unsafe` in the public API**: the callback trampoline and the
  libc-allocated return buffer are internal to `moxml::extension`.

### Typed extension functions (XSLT 3.0, `leptris_xslt_register_function_ex`)

`TypedExtensionFunction` exposes the engine's typed transform-scoped
extension face. Typed functions are resolved by **namespace URI + local
name** (not by the prefix spelling): a prefixed call `prefix:local(...)`
resolves `prefix` through the calling instruction's in-scope bindings and
matches `(namespace_uri, local_name)`; an unprefixed call matches a
registration made with an empty namespace URI
(`TypedExtensionFunction::unqualified`). A later insert of the same
expanded name replaces the earlier one in place.

```rust
use moxml::xslt::{Arity, FunctionValue, TransformOptions, TypedExtensionFunction};

let double = TypedExtensionFunction::new("urn:my", "double", |call| {
    let n = call.arg_number(0).unwrap_or(0.0);
    Ok(FunctionValue::number(n * 2.0))
})
.with_arity(Arity::exact(1));
let options = TransformOptions::new().with_typed_function(double);
// Typed functions on the Document-returning face:
// sheet.apply_to_string_with_options(&doc, &options)?;
// sheet.apply_to_with_options(&doc, &options)?;
```

`FunctionCall` (valid only inside the callback) exposes:

| Accessor | Meaning |
|---|---|
| `arg_count()`, `arg_kind(i)` | argument count and `FunctionArgKind` (`String`, `Number`, `Boolean`, `NodeSet`, `Sequence`, `Other`) |
| `arg_string(i)` | XPath string value (numbers/booleans/node-sets convert per XPath rules) |
| `arg_number(i)`, `arg_boolean(i)` | XPath number / boolean conversion |
| `arg_type_name(i)` | atomic type name when the engine marks the carrier (e.g. `xs:decimal`, `xs:date` cast results); `None` when untyped/unmarked |
| `arg_node_count(i)`, `arg_node(i, n)`, `arg_nodes(i)` | node handles of a node-set argument |
| `arg_item_count(i)`, `arg_item_string(i, n)` | item count and per-item string for sequence carriers |
| `context_node()`, `context_position()`, `context_size()` | XPath focus at the call site |
| `current_node()` | XSLT `current()` node of the template / `xsl:for-each` in flight |
| `namespace_uri(prefix)` | resolve a prefix in the calling instruction's stylesheet bindings (pre-bound `fn`/`xs`/`math`/`map`/`array`/`err` honored; `""` resolves the default namespace) |

- **Returns**: the callback returns `Result<FunctionValue, ExtensionError>`;
  `FunctionValue` is `String`, `Number`, `Boolean`, `Nodes(Vec<FunctionNode>)`
  or `Empty` (empty string). `FunctionNode` exposes `kind()`
  (`FunctionNodeKind`), `name()` and `text()`; node handles are borrowed
  from the call and cannot outlive the callback (the compiler ties their
  lifetime to the call view, so they cannot be retained in state).
- **Per-transform state**: `TypedExtensionFunction::with_state(namespace,
  local, init, callback)` creates a fresh state value per transform; the
  callback mutates `&mut S`, and the state is dropped when the transform
  ends (each transform starts clean).
- **Errors and `xsl:try`**: an `Err(ExtensionError)` fails the transform
  unless caught by `xsl:try`/`xsl:catch` (`$err:description` carries the
  message, which names the function). `ExtensionError::with_code(code,
  message)` attaches an XPath/XSLT error code; the default is
  `FOER0000`. Arity mismatches are reported as `XPTY0004` with the same
  function-naming and arity-description shape as the string-valued face.
  Panics are caught at the FFI boundary and become errors.
- **Validation**: local names must be XML NCNames; unqualified
  declarations may not shadow a standard XPath 1.0 function; arity bounds
  follow [`Arity`] (0–32). Declarations are validated before any engine
  registration happens.
- **Scoping**: registrations live on the compiled stylesheet handle for
  the one transform and are unregistered when it returns (success or
  error); nothing leaks into the next transform.
- **Record-window streaming**: `RecordStreamer` forwards typed functions
  to each record transform through `with_typed_function` /
  `with_typed_functions`.
- **Engine limits (libleptris 1.10.44)**: the typed API is XSLT-scoped
  only (the engine exposes no typed XPath registration face, so
  `Document::xpath_with_functions` stays string-valued); XSLT literal
  sequence arguments arrive as node-set carriers of opaque atomic nodes
  (`arg_kind` reports `NodeSet`, `arg_item_count`/`arg_node_count` give
  the length, `arg_string` gives the first item; per-item
  `arg_item_string` is populated only for engine `\x03SEQ` carriers).
  Typed extension functions are not exposed in the wasm engine face (see
  WebAssembly below). Transform-time clock/timezone injection is also
  not exposed by libleptris 1.10.44 (#2764 covers the standalone XPath
  evaluation options only), so `TransformOptions` carries no
  `current_datetime`; `xpath2::XPath2Options::with_current_datetime`
  injects the clock for `moxml::xpath2` evaluations.

## Result documents (`xsl:result-document`)

`Stylesheet::apply_to_string_with_documents(&doc, &mut documents)` and
`Stylesheet::apply_to_string_with_options_and_documents(&doc, &options,
&mut documents)` collect secondary results into `documents` as
`href => serialized` entries (moxml-ruby's
`Stylesheet#apply_to_string(documents:)` parity). The principal result is
returned as usual; `SchemaAwareStylesheet` has the same methods.

```rust
use std::collections::HashMap;
let mut documents = HashMap::new();
let output = sheet.apply_to_string_with_documents(&doc, &mut documents)?;
// output: principal serialized result; documents["part.xml"] = "<p/>"
```

Capture uses the engine's native output-sink registry (libleptris
1.10.44 / #2760, `leptris_xslt_register_output_sink_ex`): for a
documents-collecting transform moxml registers a catch-all sink (scheme
`""`) on the compiled stylesheet handle and unregisters it when the
transform returns. The engine evaluates every `xsl:result-document`
(including ones in imported/included modules, whether resolved by the
engine or inlined by moxml) and routes the serialized bytes to the sink;
the `href` file is never written. Ordinary transforms without a
documents map do not register a sink and keep the engine's native
`xsl:result-document` file-writing behaviour (relative output paths
resolve against the source document URI when set, else the stylesheet
base URI).

- **Output properties** are applied by the engine serializer: built-in
  defaults → unnamed `xsl:output` → named `xsl:output` selected by
  `format` → the instruction's own attributes (all evaluated as AVTs).
  `method="xml"` (default), `method="text"` and `method="html"` are
  supported (`XTDE1460` for an unknown `format`, `XTDE1570` for an
  unknown output method); `omit-xml-declaration`, `indent` (two-space
  element-only indentation), `version`, `encoding`, `standalone`,
  `doctype-public` / `doctype-system`, `cdata-section-elements`,
  `item-separator` and `use-character-maps` follow libleptris's
  result-document serializer.
- **Declaration shape**: the XML declaration is emitted by the engine as
  `<?xml version="1.0" encoding="UTF-8"?>` immediately followed by the
  document (no separator newline); `omit-xml-declaration="yes"`
  suppresses it; `method="text"` never emits one.
- **Bodies** may call string and typed extension functions; errors in a
  body or its output properties fail the transform.
- **Duplicate `href`** keeps the last complete result.
- **Collection is in memory**: sink bytes are buffered and the finished
  document is recorded when the engine invokes the sink's
  destination-close hook. Non-UTF-8 output is decoded back to the map's
  `String` using the XML declaration's `encoding` (lossy UTF-8 fallback
  for undeclared encodings).
- **Scope**: `apply_stream*` and `RecordStreamer` do not collect
  secondary documents. `redirect:write` also targets the registered
  catch-all sink.
- The result-document output-sink capture replaces the earlier
  extension-instruction rewrite layer (which compiled a second handle
  and re-implemented output properties); no custom C callback runs on
  the `xsl:result-document` path any more.

## Stylesheet base URIs, modules and `document()`

`CompileOptions::base_uri` (a filesystem path or `file://` URI) is the
stylesheet's base URI. Relative `xsl:include` / `xsl:import` hrefs,
`xsl:import-schema` `schema-location`s and transform-time `document()`
calls resolve against it. With `CompileOptions::catalog(&resolver)`
module hrefs resolve through the OASIS XML Catalog first, and stylesheet
modules are inlined before compilation by `catalog::Composition` (see
`docs/catalog-xinclude.md`). When a base URI is configured without a
catalog, moxml also pre-inlines modules (preserving the inclusion-loop
diagnostic), while libleptris 1.10.44 resolves relative `xsl:include` /
`xsl:import` hrefs natively when it compiles modules directly.
`Stylesheet::compile_file(path)` / `compile_file_with_options(path,
&options)` use the file's path as the default base URI. Templates from
included/imported modules can call typed extension functions normally:
typed functions are registered by expanded name for the transform, so a
module does not need to register anything. A parsed `Document`'s base
URI (`Document::set_base_uri` / `ParseConfig::base_uri`) is carried onto
the engine source document, so `base-uri()`, `document-uri()` and
`static-base-uri()` inside XSLT answer it.

```rust
use moxml::xslt::{
    CompileOptions, FunctionValue, Stylesheet, TypedExtensionFunction,
    TypedExtensionFunctions,
};

// The base URI (path or file:// URI) resolves relative xsl:include /
// xsl:import modules, xsl:import-schema schema-locations and document().
let options = CompileOptions::new().base_uri("/work/styles/main.xsl");
let sheet = Stylesheet::compile_with_options(&source, &options)?;
let functions = TypedExtensionFunctions::new().with(
    TypedExtensionFunction::new("urn:arrolio:ext", "upper", |call| {
        Ok(FunctionValue::string(
            call.arg_string(0).unwrap_or_default().to_uppercase(),
        ))
    }),
);
let output = sheet.apply_to_string_with_typed_functions(&doc, &functions)?;
```

### `document()` resolution (libleptris 1.10.44 / #2762)

Transform-time `document()` calls resolve relative hrefs against the
stylesheet base URI (the `CompileOptions::base_uri` / `compile_file` path
or `file://` URI), and `file://` URIs are decoded to their paths:

- `document('')` returns the compiled stylesheet document.
- `document('/absolute/path/file.xml')` reads that filesystem path;
  typed extension callbacks receive node-sets from such documents
  normally.
- Relative hrefs (`document('values.xml')`,
  `document('../data/values.xml')`) resolve against the base URI's
  directory, so files next to the stylesheet (or reachable via `..`) are
  found. With no base URI configured they resolve against the process
  working directory.
- `document('file:///absolute/path.xml')` is decoded and read on
  Unix-like systems. **Windows limitation**: libleptris 1.10.44 strips
  `file://` textually (`file:///C:/x.xml` -> `/C:/x.xml`), which the
  engine's file loader cannot open; on Windows use a filesystem-path
  base URI (or absolute paths / relative hrefs) rather than a `file://`
  base or href.
- `document()` does not consult the OASIS XML Catalog `Resolver` (catalog
  URI mappings are applied only to `xsl:include` / `xsl:import`); a
  catalog-only `urn:` href yields an empty node-set.
- A missing file still yields an empty node-set (the engine does not
  raise an error for an unreadable `document()` target).

`tests/xslt_base_uri_document.rs` pins this behaviour for path and
`file://` base URIs (with the Windows `file://` expectations pinned as
described above).

## Streaming

### Result-tree streaming (engine-automatic)

The engine emits result bytes incrementally when the compiled
stylesheet qualifies (`can_stream`: no output encoding override and a
streamable template set). `leptris_xslt_apply*` enables this
unconditionally (`transform_doc_ex(..., allow_stream = 1, ...)`); the
libleptris C API exposes no `allow_stream` flag or streaming object.
`xslt::capabilities().result_streaming` is therefore `true`, with no
caller toggle.

### XSLT 3.0 streaming mode (`apply_stream`)

`Stylesheet::apply_stream(xml, writer, &StreamOptions)` (and
`apply_stream_file(path, writer, &options)` / `apply_to_writer(doc,
writer, &options)`) runs the engine's pull-parser XSLT 3.0 streaming
walker: the source is consumed as an event stream, only shallow windows
are materialized, and serialized output is written to any `io::Write`
sink in chunks.

```rust
use moxml::xslt::{StreamOptions, Stylesheet};

let sheet = Stylesheet::compile(r#"<xsl:stylesheet version="3.0"
  xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:mode streamable="yes"/>
  <xsl:template match="/">
    <out><xsl:apply-templates select="root/item"/></out>
  </xsl:template>
  <xsl:template match="item"><x><xsl:value-of select="@id"/></x></xsl:template>
</xsl:stylesheet>"#)?;
let mut sink = Vec::new();
sheet.apply_stream(
    "<root><item id=\"1\"/><item id=\"2\"/></root>",
    &mut sink,
    &StreamOptions::new()
        .with_require_streamable(true)
        .with_output_chunk(8 * 1024)
        .with_capture_limit(1024 * 1024),
)?;
```

- `StreamOptions::with_require_streamable(true)` fails with the engine's
  `XTSE3430` diagnostic unless some `xsl:mode` declares
  `streamable="yes"`.
- `with_output_chunk` sets the sink flush threshold (engine default
  64 KiB); `with_capture_limit` bounds the materialized subtree for a
  grounded expression on a streamed node (engine default 1 MiB).
- `Stylesheet::check_streamable()` re-runs the grounded-expression check
  and reports `XTSE3430` diagnostics; `Stylesheet::compile` already
  enforces it for streamable modes.
- Sink write failures (or panics) surface as `Error::Xslt` naming the
  write error; no panic crosses the C ABI.
- Streaming constructs: literal result elements + AVTs,
  `xsl:text`/`value-of`/`sequence`, `xsl:if`/`choose`, grounded
  `xsl:variable/@select`, `xsl:copy`/`copy-of`, comment/PI,
  `xsl:call-template`, `xsl:apply-templates`/`xsl:for-each` on
  child-axis paths and `xsl:message`. Engine v1.10.38 completes the
  XSLT 3.0 streaming subset (#2691 closed): `xsl:stream` /
  `xsl:source-document`, postfix `copy-of`/`snapshot`, streaming
  accumulators (per-mode `use-accumulators`, rule phases and tree-path
  parity) and serializer `xsl:output` handling (html/text/XML
  declaration/encoding, `cdata-section-elements`, character maps).
  Non-grounded whole-document / tree-construction instructions are
  rejected by the grounded check or the walker.

### Record-window streaming (`RecordStreamer`)

For large record-oriented feeds (`<feed><record>…</record>…</feed>`),
`moxml::xslt::RecordStreamer` splits the source stream at record
elements using the incremental pipeline, transforms each record
fragment in bounded memory, and writes the results to a sink. This is
moxml-level (mirroring moxml-ruby's `Moxml::XSLT::RecordStreamer`), not
a libleptris C API.

```rust
use moxml::pipeline::Selector;
use moxml::xslt::{RecordStreamer, Stylesheet};

let sheet = Stylesheet::compile(record_sheet)?;
let selector = Selector::parse("//record")?;
let streamer = RecordStreamer::new(&sheet, selector)
    .with_separator("\n")
    .with_function(shout_function)
    .with_max_record_bytes(8 * 1024 * 1024);
let result = streamer.run(reader, writer)?; // reader: Read, writer: Write
// result.records, result.bytes_written, result.largest_record_bytes,
// result.bytes_in, result.peak_buffered_bytes
```

- The selector is the documented streaming subset (`Selector`: element
  paths such as `//record`; predicates, axes, functions and attribute
  steps are rejected at parse time). Records are the outermost matches.
- Each record fragment is rebuilt as standalone XML with its in-scope
  namespace bindings injected on the record root.
- Each fragment is transformed with `TransformOptions` (params, string
  extension functions and typed extension functions registered per
  record; `with_typed_function` / `with_typed_functions`). The leading XML
  declaration is stripped by default
  (`with_omit_xml_declaration(false)` keeps it).
- `with_prolog` / `with_epilog` / `with_separator` frame the records
  (separator only between records).
- `with_max_record_bytes` (default 32 MiB) bounds a single record; a
  larger record fails with `RecordStreamError::BufferLimit`.
- Limitation: record-window streaming is not XSLT 3.0 `xsl:stream`.
  Stylesheets must be decomposable per record — no whole-document
  lookahead (`//` paths returning nodes outside the record).
- `Stylesheet::stream_records(reader, selector, sink)` is the
  zero-options form.

## Schema-aware XSLT 3.0

The engine supports `xsl:import-schema` (inline schemas or a schema
resolver), schema-aware compilation and PSVI-lite source validation, and
(engine v1.10.38+, #2685/#2692 closed) the schema-aware
instruction/pattern/type surface below.

```rust
use moxml::document::Document;
use moxml::xslt::{CompileOptions, SchemaAwareStylesheet, ValidationMode};

// Inline schema injected when the stylesheet has no xsl:import-schema;
// a stylesheet's own schema-location is served with the supplied schema.
let sheet = SchemaAwareStylesheet::compile(schema_xsd, stylesheet_xml)?;
sheet.validate_source(&doc)?;                       // strict mode
sheet.validate_source_with_mode(&doc, ValidationMode::Lax)?;
let out = sheet.apply_to_string(&doc)?;
```

- `SchemaAwareStylesheet::compile(schema, stylesheet)` compiles a
  stylesheet from an XSD schema plus stylesheet XML:
  - no `xsl:import-schema` in the stylesheet: an inline
    `xsl:import-schema` carrying `schema` is inserted as the first
    top-level declaration;
  - `xsl:import-schema schema-location="..."`: `schema` is served as the
    schema document for every `schema-location` (no filesystem read);
  - inline `<xsl:import-schema><xs:schema>…`: the inline schema is used
    (`schema` may be empty).
- `Stylesheet::compile_with_options(source, &CompileOptions)` /
  `compile_file_with_options(path, &options)` compile a stylesheet that
  already declares `xsl:import-schema` with an explicit base URI, a
  `SchemaResolver` callback (receiving `schema-location` and base URI;
  returning `None` fails the compile with XTSE0215), the XSD 1.1
  dialect flag (`CompileOptions::xsd11(true)`), and an OASIS XML Catalog
  resolver (`CompileOptions::catalog(&resolver)`) for `xsl:include` /
  `xsl:import` hrefs (modules are fetched through the resolver or
  relative to the base URI / file path and inlined before compilation).
  `Stylesheet::compile_file(path)` resolves relative module hrefs
  against the file's path.
- `Stylesheet::is_schema_aware()` reports whether the compiled
  stylesheet imported at least one schema (or declares `xsl:mode
  typed="yes"`); `Stylesheet::into_schema_aware()` converts a compiled
  handle (refusing non-schema-aware stylesheets).
- `validate_source` / `validate_source_with_mode` validate a document
  against the imported schema(s): strict rejects an unmatched document
  element, lax leaves it untyped. Invalid documents return
  `Error::Xslt` carrying the engine diagnostic; a stylesheet without an
  imported schema is rejected too.
- The transform surface mirrors `Stylesheet`: `apply_to_string*`,
  `apply_to*`, `apply`, `apply_with_params`, `apply_with_typed_functions`,
  `apply_to_string_with_documents`, `stream_records`, `apply_stream*`,
  `apply_to_writer`, `check_streamable`.
- `capabilities().schema_aware` and `schema_aware_supported()` are
  `true`.

### Schema-aware instruction, patterns and typed values

- **`xsl:validate`** (engine instruction, #2692): operand is `@select` or
  the sequence-constructor content; default `validation="strict"`,
  also `lax`/`preserve`/`strip`; validated copies are emitted like
  `xsl:copy-of`. Invalid strict operands fail with `XTTE1510` (the
  `@type` path uses `XTTE1540`); `validation="lax"` leaves undeclared
  operands untyped. The operand's declaration is resolved against the
  imported schema's element/attribute declarations, including nested
  local declarations (engine v1.10.38, #2692).
- **`schema-element()` template patterns** match annotated elements and
  resolve substitution groups in the imported schema: a template
  `match="schema-element(base)"` matches `<derived>` declared in
  `substitutionGroup="base"`.
- **`schema-attribute()` node tests and template patterns** match
  annotated attributes in XPath expressions, predicates and template
  rules (e.g. `count(/r/@*[self::schema-attribute(code)])`,
  `/r/@schema-attribute(code)` and `match="schema-attribute(code)"`;
  engine v1.10.38, #2692).
- **Typed atomization and casts**: source annotation populates
  `data()`/`instance of`, `cast as`, `castable as` and typed arithmetic
  over schema-typed elements/attributes (e.g. `data(/r/item[1])
  instance of xs:integer`, `data(/r/@when) instance of xs:date`,
  `data(/r/@code) castable as xs:integer`). `xsl:mode typed="strict"`
  rejects an invalid source at transform time with `XTTE0590`;
  `typed="lax"`/`yes`/`no` follow the engine's source-annotation rules.
  `TypedExtensionFunction` callbacks see engine atomic-carrier type names
  via `FunctionCall::arg_type_name` (for example `xs:date`/`xs:decimal`
  cast results; schema-annotated node arguments arrive as node-sets).
- **Remaining engine gaps** (leptris/leptris#2784): typed
  `element(name, type)` / `attribute(name, type)` pattern and kind-test
  matching — the engine currently checks only the name/kind, and
  `element(name, type)` in a template match pattern reports `Unknown
  function: element`; wider schema-defined-type atomization/casts
  beyond the annotated built-in subset above.

## Capability report

```rust
let caps = moxml::xslt::capabilities();
// transform: true, params: true, extension_functions: true,
// typed_extension_functions: true, result_documents: true,
// result_streaming: true, record_window_streaming: true,
// schema_aware: true, streaming_mode: true
```

## WebAssembly

The wasm lane is split between the engine bundle and moxml-rs's model
bundle:

- **Engine wasm bundle (leptris-rs v1.10.42+ / leptris crate 1.10.43
  `wasmface`)** now exports XSLT 1.0–3.0: `compile_xslt`,
  `compile_xslt_with_options` (`base_uri`, XSD 1.1 dialect),
  `WasmStylesheet` apply (string/document, params), XSLT 3.0 streaming
  (`check_streamable`, `apply_stream`, `apply_stream_with_options`,
  `apply_stream_to_sink`), transform-scoped extension functions
  (`register_function(ns_uri, local_name, min, max, callback)`; string
  arguments plus 1-based `position` and focus `size`, string/number/
  boolean returns, errors catchable by `xsl:try`),
  `is_schema_aware`/`validate_source`, and `register_file` for schema
  documents.
- **moxml-ts** binds that engine wasm XSLT face (`moxml-ts#88`:
  `Stylesheet.compile`, `applyToString`/`applyTo`, params, extension
  function table with stylesheet namespace resolution, streaming,
  schema-aware validation); its capability report serves `xslt: true`.
- **moxml-rs's own wasm bundle** remains the pure-logic model faces
  (lexical table, XSD-regex translation, wildcards, entity registry,
  parser policy, rows, C14N) and does not link the engine;
  `moxml::xslt` is native-only and `capabilities()` reports `xslt: false`
  on wasm32.

Remaining wasm-lane gaps (engine wasmface, not moxml-rs): record-window
streaming is native-only; extension callbacks are string-valued only
(no typed arg kinds, node-set/current() handles, namespace resolution or
per-transform state hooks); `xsl:result-document` capture and extension
instructions are not exported; schema-aware compile takes virtual files
via `register_file` rather than a schema resolver callback.

## Tracking and upstream blockers (SOTA 2027)

Tracked by moxml/moxml-rs#111 (extension registry, streaming/schema-aware
transforms, wasm/bindings parity). Engine-side items still landing in
leptris are recorded here and are not simulated:

| Area | Current moxml-rs slice | Upstream blocker |
|---|---|---|
| Extension functions | String-valued per-transform `leptris_xpath_register_function` wrapping (`ExtensionFunction` / `TransformOptions`) **and** typed transform-scoped `leptris_xslt_register_function_ex` wrapping (`TypedExtensionFunction`: typed args/returns, node-set/sequence accessors, focus/`current()`, namespace URI resolution, per-transform state, `xsl:try`-catchable coded failures, `XPTY0004` arity errors, RecordStreamer forwarding) | Engine-side remaining items: typed XPath (non-XSLT) registration face; XSLT sequence literals delivered as node-set carriers with opaque atomic nodes; the output-sink registry is used internally for result-document capture and the extension-instruction registry remains engine ABI (neither is a public moxml-rs API); typed extension functions not in the wasm face; Xalan `nodeset`/EXSLT aliases |
| Result documents | `apply_to_string_with_documents` / `apply_to_string_with_options_and_documents` (`href => serialized`, in-memory capture, no file writes) over the engine's native output-sink registry (catch-all scheme, libleptris 1.10.44 / #2760): AVT hrefs, merged output properties (unnamed/named `xsl:output` + instruction attrs), method xml/text/html, omit-xml-declaration, indent, declaration version/encoding/standalone, cdata-section-elements, item-separator and character maps are applied by the engine serializer; imported/included modules (engine- or moxml-resolved) are captured | `apply_stream*` and `RecordStreamer` do not collect secondary documents; the documents map stores UTF-8 `String` values (declared-encoding decode on non-UTF-8 output); `redirect:write` also targets the catch-all sink |
| Streaming | `RecordStreamer` bounded-memory record-window streaming (moxml-level, forwards string and typed functions), automatic engine result-tree streaming (`result_streaming: true`) and XSLT 3.0 streaming mode (`apply_stream`/`apply_stream_file`/`apply_to_writer`, `StreamOptions`, `check_streamable`; `streaming_mode: true`) | Core XSLT 3.0 streaming subset complete in engine v1.10.38 (#2691 closed): `xsl:stream`/`xsl:source-document`, postfix `copy-of`/`snapshot`, accumulators and streaming `xsl:output` serialization reachable through the same engine walker; `apply_stream*`/`RecordStreamer` still do not collect secondary result documents (see Result documents row) |
| Schema-aware XSLT | `schema_aware: true`; `SchemaAwareStylesheet`, `CompileOptions`, `SchemaResolver`, `is_schema_aware`, `validate_source*`, `xsl:validate` instruction (incl. local declarations), `schema-element()` and `schema-attribute()` patterns with substitution groups, typed `data()`/`instance of`/`cast as`/`castable as`, `xsl:mode typed="strict"` (XTTE0590) | Engine #2692 closed in engine v1.10.38; remaining engine gap is typed `element(name, type)`/`attribute(name, type)` matching (name/kind only; `element(name, type)` pattern reports `Unknown function: element`) tracked at leptris/leptris#2784, plus wider schema-defined-type atomization/casts |
| WebAssembly | `moxml::xslt` native-only; model-face wasm bundle (no engine link); wasm XSLT served by the engine bundle (leptris-rs v1.10.42+ wasmface, XSLT 1.0–3.0 compile/apply/params/streaming/string extension functions/schema-aware validation) and bound by moxml-ts (`moxml-ts#88`) | Engine wasmface gaps: record-window streaming native-only; string-only extension callbacks (no typed args/node-set/current()/namespace/state); no result-document capture; schema resolver replaced by `register_file`; `moxml-rs` wasm bundle does not link the engine |
| Bindings | moxml-py #31, moxml-c ABI, moxml-ts #81, moxml-ruby #1006 (pure-Ruby XSLT 2.0/3.0 lane) | Ruby native XSLT 1.0 extension functions need a safe registration surface in leptris-ruby; typed/event-stream parity follows the engine issues above |

## Cross-runtime status

| Runtime | Extension functions | Params | Result documents | Record-window streaming | Schema-aware |
|---|---|---|---|---|---|
| moxml-rs | `ExtensionFunction` (string) + `TypedExtensionFunction` (typed XSLT) / `TransformOptions`, per-transform | yes | `apply_to_string_with_documents` (`href => serialized`) | `RecordStreamer` (string + typed functions), `apply_stream*` (streaming mode) | `SchemaAwareStylesheet` / `validate_source` (engine-backed), `xsl:validate`, schema-aware patterns, typed atomization/casts |
| moxml-py | `functions=` mapping / `ExtensionFunction` | yes | — | `xslt_stream_records` | `xslt_capabilities()["schema_aware"] == False` |
| moxml-c | `moxml_xslt_options` + `*_with_options` | — | — | `moxml_stylesheet_stream_records` | `moxml_stylesheet_compile_schema_aware` reports unsupported; capabilities query |
| moxml-ts | `ExtensionFunctionTable` (string callbacks, stylesheet namespace resolution, arity) over engine wasm | yes | — | API surface reports unsupported (`XsltUnsupportedError`); result streaming via `streamToString`/`streamToSink` | `isSchemaAware` / `validateSource` over engine wasm; capability `true` |
| moxml-ruby | `Moxml::XSLT::ExtensionFunction` + `functions:` on compile/apply/context/stream_records for the pure-Ruby XSLT 2.0/3.0 lane; native XSLT 1.0 lane raises typed unsupported | yes | `apply_to_string(documents:)` (Ruby lane) | `Moxml::XSLT::RecordStreamer` (functions forwarded) | `capabilities[:schema_aware] == false`; `SchemaAwareStylesheet.compile` raises |
