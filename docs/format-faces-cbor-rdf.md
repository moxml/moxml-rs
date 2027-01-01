# CBOR, JSON-LD and RDF dataset faces

Issue: moxml/moxml-rs#108. Engine prerequisites: leptris/yeptris#2018
(CBOR deterministic encoding), leptris/reptirs#1/#2 (RDF 1.2 dataset
and JSON-LD 1.1/1.2 processor — Rust engine, not built yet).

## CBOR (`moxml::cbor`)

Engine: `yeptris`'s RFC 8949 codec (`yeptris/cbor.h` C ABI through the
engine crate and its direct C entry points; no CBOR logic lives in
moxml).

- **Value model** — `yeptris::Value` (the JSON/YAML data model):
  `Null`, `Bool`, `Number`, `String`, `Sequence`, `Mapping`, `Tagged`.
  CBOR semantic tags ride `Value::Tagged { tag, value }`; the engine
  preserves tag chains as a decimal chain `"N N ..."` (outermost first,
  up to 64 links); bignums (tags 2/3) stay tag + bytes.
- **Decode** — `decode(bytes)` and `decode_with(bytes, &DecodeOptions)`.
  `DecodeOptions::strict(true)` selects `YEPTRIS_CBOR_STRICT` (reject
  non-minimal length arguments and non-text-string map keys — the
  deterministic profile's input side). Indefinite-length items (arrays,
  maps, text/byte string chunks) are accepted and concatenated into the
  value. Errors are `CborError { kind, message, line, column, offset }`:
  the engine's message carries the byte offset, surfaced in
  `offset`; kinds are `Parse`, `Encoding`, `Depth`, `Unsupported`,
  `Memory`, `Argument`, `Other`. The engine's nesting depth guard
  (`YEPTRIS_ERROR_DEPTH`) maps to `CborErrorKind::Depth`.
- **Encode** — `encode(value)` is deterministic by default: RFC 8949
  §4.2.1 core deterministic profile (`YEPTRIS_CBOR_CANONICAL`):
  shortest-form integers and lengths, definite lengths (indefinite
  lengths are never emitted), preferred float widths (§4.2.2: half /
  single / double, canonical NaN `f9 7e00`), map keys sorted bytewise on
  their encoded items. `encode_with(value, &EncodeOptions)` with
  `canonical(false)` keeps insertion order. The value is materialized
  through the engine's bulk-build DOM and encoded by the engine.
- **Diagnostic notation** — `diagnostic(bytes)` renders RFC 8949 §8
  notation; `diagnostic_with(bytes, true)` escapes non-ASCII code points
  (`YEPTRIS_CBOR_DIAG_ASCII`); `from_diagnostic(text)` parses it back to
  canonical CBOR.
- **Limits** — decoder depth guard; error byte offsets; `CborError` maps
  onto the shared engine-error taxonomy (`EngineErrorKind`).

Vectors exercised in `tests/cbor.rs`: RFC 8949 §4.2.1 map example
(`a26161016162820203`), shortest-form integers, preferred float widths
(`1.0` → `f93c00`, `1.5` → `f93e00`, `0.1` → `fb3fb999999999999a`,
canonical NaN `f97e00`), semantic tag chains (`c11a514b67b0`), strict
decode rejection of non-minimal lengths / non-text keys, indefinite
lengths decoding and definite re-encoding, diagnostic notation.

## JSON-LD (`moxml::jsonld`) — blocked on reptirs

The JSON-LD 1.1/1.2 processor (expansion, toRdf, context processing) is
the `reptirs` engine's job (leptris/reptirs#1 bootstraps the engine;
leptris/reptirs#2 owns JSON-LD). It is not built yet; the engine
registry reports `reptirs` as known but unavailable with the tracked
blocker.

Shipped here (model/facade slice):

- `JsonLdVersion::{V1_1, V1_2}`; `ProcessorOptions { version, loader }`.
- `DocumentLoaderPolicy` — the safe document-loader policy hook:
  **no network by default** (`allow_network: false`);
  `check_fetch(iri)` returns `JsonLdError::NetworkFetchRefused` unless
  network access was explicitly allowed; optional `base_iri`,
  `max_documents` (default 64) and `max_depth` (default 128).
- `expand(input, &options)` and `to_rdf(input, &options)` return
  `JsonLdError::EngineUnavailable { face: "jsonld", engine: "reptirs",
  blockers: [leptris/reptirs#1, leptris/reptirs#2] }` in this build.
- `supported()` is `false`; `capability()` carries the blocker list.

No JSON-LD algorithm is implemented in moxml.

## RDF dataset (`moxml::rdf`) — model shipped, syntaxes blocked on reptirs

The syntax parsers/serializers (N-Quads, N-Triples, Turtle, TriG,
RDF/XML) are the `reptirs` engine's job (leptris/reptirs#2); they are
not built yet. `parse(syntax, bytes)`, `parse_named(name, bytes)` and
`serialize(dataset, syntax)` return `RdfError::EngineUnavailable` with
the tracked blocker.

The RDF 1.2 dataset model is shipped and tested:

- `Term::{Iri(String), BlankNode(String), Literal(Literal), Triple(Box<Triple>)}`
  — IRIs, blank nodes, literals, and RDF 1.2 triple terms;
- `Literal { lexical, datatype, language, direction }` with
  `TextDirection::{Ltr, Rtl}` for RDF 1.2 directional language-tagged
  strings;
- `Triple { subject, predicate, object }` and
  `Quad { subject, predicate, object, graph }` (`graph: None` = default
  graph);
- `Dataset` — ordered quads, `default_graph()`, `graph(&term)`,
  `graph_names()`, `len`/`is_empty`/`insert`.

## Engine registry

`moxml::engine_registry` (moxml-rs#106) registers `reptirs` from the
example manifest `data/engines/examples/reptirs.json` as known but
unavailable with blockers `leptris/reptirs#1/#2` (and `#3` for
SHACL/ShEx); `rdf`, `jsonld`, `shacl` and `shex` format rows carry the
blockers. When `reptirs` lands, its manifest becomes linked, the
registry selects it, and the entry points above delegate to it without
an API change.
