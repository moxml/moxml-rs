# Engine registry, capability manifests and the C↔Rust engine swap

Issue: moxml/moxml-rs#106. Engine SPI: leptris/leptris#2687.

moxml is the model/harmonization layer; format bytes↔structure work
belongs to engines. `moxml::engine_registry` records what each engine can
do, selects a backend per format by priority or environment override,
checks the SPI/ABI/version contract and maps engine status codes onto one
typed error taxonomy.

```rust
use moxml::engine_registry::engines;

let report = engines();
assert_eq!(report.selected("xml"), Some("reference"));
assert_eq!(report.selected("toml"), Some("teptris"));
println!("{}", report.to_json()); // the cross-runtime capability document
```

## Capability manifests

A manifest is a JSON document of schema `moxml.engine-manifest/1`
(`EngineManifest::parse` validates it; `data/engines/` holds the built-in
files, compiled into the crate):

| field | meaning |
|---|---|
| `schema` | `moxml.engine-manifest/1` |
| `name` | engine name (`leptris`, `yeptris`, `teptris`, `reference`, `reptirs`) |
| `implementation` | `c` or `rust` |
| `spi_version` | engine SPI generation (registry speaks `1`) |
| `abi_version` | C ABI generation the binding targets (`1`) |
| `engine_version_min` | minimum runtime engine version the binding was verified against |
| `crate_name` | Rust binding crate, when consumed through one |
| `formats[]` | `format` key, `spec`, `spec_version`, `features[]` |
| `features[]` | engine-wide feature names |
| `limits{}` | declared engine limits (`0` = unlimited) |
| `corpus_tag` | conformance-corpus tag the release was pinned against, if any |
| `build{}` | optional build metadata |

Shipped manifests:

- `data/engines/leptris.json` — C, XML 1.0 + HTML (WHATWG/HTML4)
- `data/engines/yeptris.json` — C, JSON (RFC 8259), YAML 1.2, CBOR
  (RFC 8949), TOML 1.0, JSON Schema 2020-12, JMESPath
- `data/engines/teptris.json` — C, TOML 1.1 (sourcemap, format-preserving
  edits, diagnostics, TOML 1.0 strict mode)
- `data/engines/reference.json` — Rust, XML 1.0 (moxml's dependency-free
  reader/writer, `ReferenceEngine`)
- `data/engines/examples/reptirs.json` — example Rust engine manifest for
  the RDF/JSON-LD/SHACL/ShEx engine (leptris/reptirs#1), registered as
  known but not linked

## Selection

`EngineRegistry::builtin()` registers the linked engines with per-format
priorities (higher wins):

| format | candidates (priority) | default |
|---|---|---|
| `xml` | `reference` (20), `leptris` (10) | `reference` |
| `html` | `leptris` (10) | `leptris` |
| `json`, `yaml`, `cbor`, `json-schema`, `jmespath` | `yeptris` (10) | `yeptris` |
| `toml` | `teptris` (20), `yeptris` (10) | `teptris` |
| `rdf`, `jsonld`, `shacl`, `shex` | `reptirs` (10, not linked) | blocked |
| `package` | none | blocked (leptris/leptris#2689) |

Selection for a format:

1. The environment override `MOXML_ENGINE_<FORMAT>` (for example
   `MOXML_ENGINE_XML=leptris` or `MOXML_ENGINE_XML=rust`; `-` in a format
   key maps to `_`, so `MOXML_ENGINE_JSON_SCHEMA`) wins when set. The
   value names an engine (`leptris`, `reference`, ...) or an
   implementation language (`c` | `rust`); among several matching
   candidates the highest-priority available one wins.
2. Otherwise the highest-priority available candidate wins.

A candidate is available when it is linked into this build and its ABI
check passes. An unknown override value or an unavailable engine is a
loud `SelectionError`; there is no silent fallback.

`engines()` / `EngineRegistry::report()` returns an `EngineReport`
(schema `moxml.engine-report/1`): every manifest with `available`,
`runtime` (engine version, target, profile), `abi` check and
`priorities`, plus a row per known format with the candidates, the
selected engine, the selection reason (`priority` or
`env_override` with the variable and value), any selection error and the
tracked blocker.

### ABI / version check

`AbiCheck` reports `Ok`, `UnsupportedSpi`, `AbiMismatch`,
`VersionTooOld { required, found }` or `Unavailable { blocker }`. The
runtime engine version is read from the linked library
(`leptris_version_components`, `yeptris_version`, `teptris_version`;
`reference` reports the moxml crate version) and compared with the
manifest's `engine_version_min`. Engines that are known but not linked
(for example `reptirs`) stay in the report with their tracked blocker and
can never be selected.

## Typed error mapping

Every engine reports status codes in its own C ABI numbering.
`engine_error_name(engine, code)` is the single mapping table from
`(engine, raw code)` to a stable taxonomy name (`parse`, `memory`,
`depth_limit`, `encoding`, `io`, `argument`, `unsupported`, `not_found`,
`xpath`, `schema`, `not_representable`, `internal`, `state`,
`jmespath_*`, ...); `engine_error_kind` folds the name onto
`EngineErrorKind`. `EngineError::from_yeptris`, `from_teptris`,
`from_teptris_parse`, `from_leptris` and `from_leptris_parse` snapshot a
failing engine error into one shape: engine, raw code, name, kind,
message and the engine's 1-based position.

## Limits propagation

`EngineLimits` (`max_depth`, `max_input_bytes`, `max_entity_expansion`,
`max_documents`) is the format-neutral limit profile. The default is the
safe profile of `ParserPolicy::default` (256 element levels, 1 MiB
entity-expansion budget). `from_policy` / `parser_policy` convert to and
from the document parser policy, and `leptris_options(allow_doctype)`
produces the libleptris `ParseOptions` + `ParseLimits` pair: the nesting
cap in moxml's element-level accounting, the entity budget, the input-byte
cap and the engine-side `REJECT_DOCTYPE` flag. `LeptrisEngine` parses
through `parse_with_limits` with these options, so a forbidden DOCTYPE is
refused before its internal subset is processed and entity/depth caps are
enforced by the engine (libleptris ≥ 1.10.6, leptris/leptris#2386).

## C↔Rust engine swap (XML)

XML is served by two real engines:

- `reference` — the dependency-free Rust reader/writer
  (`moxml::document::ReferenceEngine`), the default backend;
- `leptris` — the C engine through `leptris-rs`
  (`moxml::document::LeptrisEngine`).

`Document::parse` / `Document::parse_with` and `Document::to_xml` /
`Document::to_xml_with` dispatch through the registry, so
`MOXML_ENGINE_XML=leptris` swaps parse and serialize to the C engine and
`MOXML_ENGINE_XML=rust` (or `=reference`) swaps back, with no API change.
The model output is identical; the only observable difference is that the
reference engine records source spans and the C engine's DOM carries no
source offsets (`node_span` returns `None`).

### Differential harness and benchmark gate

A permanent swap requires both gates to pass. The harness lives in the
`moxml-differential` crate (`engine_swap` module) and runs as
`moxml-engine-swap`:

```text
cargo run --manifest-path differential/Cargo.toml --bin moxml-engine-swap -- --bench
```

- Differential gate: run both engines over the bundled XML corpus
  (`differential/corpus`), the parse fuzz seeds
  (`fuzz/seeds/parse_document`) and any added `--corpus`/`--file` inputs,
  under the default policy and the permissive internal-DTD policy. The
  observables are the accept/reject verdict, the typed error class when
  both reject, `Document::element_rows` (source spans excluded — they are
  not part of row equality) and the serialization bytes.
  Triaged divergences are recorded in
  `differential/engine-dispositions.tsv` (`stage`, `sha256:<hex>` key or
  `*`, `decision`, reason). `decision` is `accepted` (does not block a
  swap) or `blocking` (a known parity gap that denies a swap until the
  engine behaviour is aligned). Unexplained divergences also deny the
  swap.
- Benchmark gate: parse + serialize the accepted corpus for both engines;
  the candidate must reach at least `--min-relative` (default `0.95`) of
  the incumbent's throughput.

`SwapGate::evaluate` / `evaluate_xml_swap` return the decision, the
reasons and both reports. The `differential/tests/engine_swap.rs` suite
runs the differential gate over the bundled corpus (asserting no
unexplained divergence and that the recorded blocking gaps deny the
swap) and exercises the benchmark gate's pass/fail logic.

### Current swap verdict (2026-01-01)

The differential harness finds **no row differences** between the Rust
reference tier and the C leptris tier over the bundled corpus + fuzz
seeds, and records 22 blocking parity gaps (49 divergences across the
two policy cases) that deny a permanent swap in either direction, so
`reference` remains the default:

- **Serialization** — `LeptrisEngine::serialize` drops the XML
  declaration, DOCTYPE and prolog/epilog comments and PIs, which
  `ReferenceEngine::serialize` preserves under default
  `SerializeOptions` (11 inputs).
- **Verdicts** — leptris accepts documents the reference tier rejects:
  reserved `xmlns:xml`/`xmlns:xmlns` bindings, unbound prefixes, undefined
  entity references, NUL bytes, prefixed namespace undeclarations,
  duplicate expanded attribute names; and under the permissive policy it
  accepts external DTD/entity declarations because the C engine performs
  no I/O (10 inputs).
- **Error class** — for `<a x="1" x="2"/>` both reject, but the reference
  tier reports `DuplicateAttribute` while leptris reports a plain parse
  error (1 input).

Each entry carries its reason in `engine-dispositions.tsv`; fixing the
underlying C-tier behaviour flips the entry and re-enables the gate.

Checklist before swapping a format's default engine:

1. register the new engine manifest + runtime in `EngineRegistry` with a
   priority above the incumbent;
2. run `moxml-engine-swap --incumbent <old> --candidate <new> --bench`;
3. disposition every remaining divergence (or fix it) and record the
   measured throughput ratio;
4. flip the priorities; the public API does not change.

## Blocked engine faces (tracked)

- **RDF / JSON-LD / SHACL / ShEx** — the Rust `reptirs` engine
  (leptris/reptirs#1–#3) is not implemented yet. `reptirs` is registered
  from its example manifest as known-but-unavailable; the registry report
  names the blocker, and selection fails loudly. moxml-rs#108 and #110
  consume it when it lands.
- **Package (ZIP/OOXML/ODF/EPUB)** — no container engine exists yet
  (leptris/leptris#2689). The `package` format row carries its blocker;
  moxml-rs#109 exposes the package model and the engine boundary.

## Compatibility shims

The direct re-exports remain as the compatibility surface for existing
callers (`moxml::leptris`, `moxml::yeptris`, `moxml::teptris`,
`moxml::formats::engines`, `moxml::json`, `moxml::yaml`,
`moxml::toml`). The registry is the selection layer in front of them; a
caller using a re-export directly chooses an engine explicitly and is not
affected by environment overrides.
