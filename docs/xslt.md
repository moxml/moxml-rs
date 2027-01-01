# XSLT (`moxml::xslt`)

Status: native targets only (`#![cfg(not(target_arch = "wasm32"))]`).
The engine is libleptris's XSLT processor (XSLT 1.0–3.0 stylesheets);
moxml-rs owns the Rust-safe surface: compilation, transformation,
per-transform extension functions, bounded-memory record-window
streaming, and a typed capability report.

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
`apply_with_functions(&doc, &functions)`, `apply_to_with_options`.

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

## Streaming

### Result-tree streaming (engine-automatic)

The engine emits result bytes incrementally when the compiled
stylesheet qualifies (`can_stream`: no output encoding override and a
streamable template set). `leptris_xslt_apply*` enables this
unconditionally (`transform_doc_ex(..., allow_stream = 1, ...)`); the
libleptris C API exposes no `allow_stream` flag or streaming object.
`xslt::capabilities().result_streaming` is therefore `true`, with no
caller toggle.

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
- Each fragment is transformed with `TransformOptions` (params and
  extension functions registered per record). The leading XML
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

## Schema-aware XSLT

The current libleptris engine exposes no schema-aware XSLT API.
`xslt::capabilities().schema_aware` is `false` (`schema_aware_supported()`
returns `false`) and `xslt::SchemaAwareStylesheet` is the typed
placeholder: `SchemaAwareStylesheet::compile(schema, stylesheet)` returns
`Error::Xslt("schema-aware XSLT is not supported by the current engine
(xslt::capabilities().schema_aware is false)")`. No transform is
simulated and no schema is silently dropped.

Contract when the engine gains the face:

- `SchemaAwareStylesheet::compile(schema, stylesheet)` returns a
  compiled handle serving the same operations as `Stylesheet`
  (apply to string/document, params, extension functions, record-window
  streaming) with typed validation errors.
- `capabilities().schema_aware` flips to `true` only when that API is
  present and tested; callers feature-detect through it.

## Capability report

```rust
let caps = moxml::xslt::capabilities();
// transform: true, params: true, extension_functions: true,
// result_streaming: true, record_window_streaming: true,
// schema_aware: false
```

## WebAssembly

`moxml::xslt` is native-only (`#![cfg(not(target_arch = "wasm32"))]`)
and the `moxml-wasm` bundle exports no XSLT. The wasm engine bundles
(leptris-rs's wasm build and leptris-ts's `leptris_wasm.c`) compile
libleptris's XSLT C sources, but neither wasm bridge exports a
`leptris_xslt_*` wrapper, and extension-function callbacks would need
wasm-bindgen wrappers. Enabling wasm XSLT needs those wrappers and a
bundle release; meanwhile `moxml-ts` exposes the API surface and
reports the capability unsupported with a typed error (see
`moxml-ts` README and `docs/acceptance-gap.md`).

## Tracking and upstream blockers (SOTA 2027)

Tracked by moxml/moxml-rs#111 (extension registry, streaming/schema-aware
transforms, wasm/bindings parity). Engine-side items still landing in
leptris are recorded here and are not simulated:

| Area | Current moxml-rs slice | Upstream blocker |
|---|---|---|
| Extension functions | Per-transform `leptris_xpath_register_function` wrapping (string-valued callbacks, arity, panic containment, errors naming the function) via `ExtensionFunction` / `TransformOptions` | leptris/leptris#2693: expanded-QName + arity engine API, typed XPath values/sequences, focus/context item/params/namespaces, engine-managed per-transform user state, `xsl:try`-catchable errors, extension instructions, output-sink registry, Xalan `nodeset`/EXSLT aliases, wasm/native parity |
| Streaming | `RecordStreamer` bounded-memory record-window streaming (moxml-level) + automatic engine result-tree streaming (`result_streaming: true`) | leptris/leptris#2691: XSLT 3.0 streaming mode (`xsl:mode streamable`, `xsl:stream`/`xsl:source-document`, postfix `copy-of`/`snapshot`, accumulators), event/result sink, virtual `xsl:result-document` output |
| Schema-aware XSLT | `capabilities().schema_aware == false`, `SchemaAwareStylesheet` placeholder returning unsupported | leptris/leptris#2692: schema-aware XSLT 3.0 (`xsl:import-schema`, `xsl:validate`, schema-element/schema-attribute patterns, typed atomization/casts, schema-aware XPath functions) |
| WebAssembly | XSLT API surface in moxml-ts reports `XsltUnsupportedError`; wasm build documented | leptris/leptris#2693 wasm acceptance + wasm-bindgen/export wrappers in the wasm engine bundle, then moxml-ts binding; moxml-rs `xslt` remains native-only |
| Bindings | moxml-py #31, moxml-c ABI, moxml-ts #81, moxml-ruby #1006 (pure-Ruby XSLT 2.0/3.0 lane) | Ruby native XSLT 1.0 extension functions need a safe registration surface in leptris-ruby; typed/event-stream parity follows the engine issues above |

## Cross-runtime status

| Runtime | Extension functions | Params | Record-window streaming | Schema-aware |
|---|---|---|---|---|
| moxml-rs | `ExtensionFunction` / `TransformOptions`, per-transform | yes | `RecordStreamer` | placeholder reports unsupported |
| moxml-py | `functions=` mapping / `ExtensionFunction` | yes | `xslt_stream_records` | `xslt_capabilities()["schema_aware"] == False` |
| moxml-c | `moxml_xslt_options` + `*_with_options` | — | `moxml_stylesheet_stream_records` | `moxml_stylesheet_compile_schema_aware` reports unsupported; capabilities query |
| moxml-ts | API surface (`ExtensionFunctionTable` validation); wasm reports unsupported | — | API surface reports unsupported | capability `false` |
| moxml-ruby | `Moxml::XSLT::ExtensionFunction` + `functions:` on compile/apply/context/stream_records for the pure-Ruby XSLT 2.0/3.0 lane; native XSLT 1.0 lane raises typed unsupported | yes | `Moxml::XSLT::RecordStreamer` (functions forwarded) | `capabilities[:schema_aware] == false`; `SchemaAwareStylesheet.compile` raises |
