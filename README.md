# moxml-rs

The moxml processing model — Rust implementation and the full engine-family interface (leptris-rs, yeptris-rs, teptris-rs).

moxml is a *correct/harmonized* XML model engine: it does not parse XML itself. Engines parse and evaluate (leptris, yeptris, …); moxml owns the single committed answer to every semantic question — node identity and document order, namespaces, XPath 1.0 result semantics, serialization, canonicalization, XSD validation semantics, error shapes — so that *which engine is running* is a deployment decision, never an API decision.

## The contract

The normative contract is the moxml processing model: [`docs/_references/processing-model.adoc`](https://github.com/moxml/moxml-ruby/blob/main/docs/_references/processing-model.adoc) in moxml/moxml-ruby, pinned executable expectations in `spec/consistency/`. It is living and versioned — not a frozen interface snapshot. Every face implemented here carries mirrored conformance pins so cross-language agreement is tested, never assumed.

## Scope of this crate

- **Model + harmonization layer in Rust**: SchemaRules (strict/negative wildcards, xsi:nil, pattern-facet dismissal with the XSD-regex dialect translator, substitution-group analysis, builtin lexical table, structured error rows, schema-set compilation semantics), document order, error taxonomy.
- **Document + canonicalization**: parse/read/build/serialize (`document`) and Inclusive C14N 1.0/1.1 plus Exclusive C14N 1.0 (`c14n`), with the canonical SHA-256 digest, pinned against Ruby moxml/canon vectors. Serialization follows the Ruby facade's committed contract (long-form empty elements by default; short form via `SerializeOptions::expand_empty = false`). Source byte spans (`node_span`, `node_source_span`, `attribute_spans`, and `ElementRow::span`) carry parse-source provenance; `Document::build` and `ElementSpec` drop are iterative with no depth ceiling.
- **HTML processing-model face** (native, backed by leptris-rs): `Document::parse_html` / `parse_html4` / `parse_html_with` and `Document::to_html` / `to_html_with` / `to_xhtml` / `to_xhtml_with`, backed by leptris-rs's HTML lanes and the HTML serialization method.
- **XSD structural validation face** (`xsd`): `Schema::compile` / `compile_xsd` with named and inline types, content models, attributes, strict/lax/skip wildcards, substitution groups and built-in lexical checks (`Schema::validate`, `Schema::is_valid`).
- **Engine family interface**: `moxml::leptris` / `moxml::yeptris` / `moxml::teptris` re-export the three engine crates intact; `moxml::json` and `moxml::yaml` wrap yeptris-rs and `moxml::toml` wraps teptris-rs; `LeptrisEngine` is the leptris-rs XML/HTML backend.

The Rust runner exercises all seven conformance families (177 cases, schema 5): builtin lexical, XSD regex translation, schema wildcards, entity registry, serialization, C14N and XSD structural.

Non-goals (v1): quick-xml or DOM/xmldom-style alternate XML backends (may join later, only behind the same cross-backend conformance gates).

## Feature combinations

`default` = `["wasm-bindings", "strict-admission"]`.

| Consumer | Cargo features | Dependency path |
|---|---|---|
| Default native / wasm32 | `default` | model + document (ReferenceEngine XML) + strict wildcard admission (quick-xml); `wasm-bindings` exports the standalone JS faces on wasm32 |
| Embedded WASM library (no JS exports) | `default-features = false` | model + document XML; no `wasm-bindgen`/`js-sys`, no quick-xml |
| Embedded native engine (XML/HTML/YAML/JSON/TOML via leptris-rs/yeptris-rs/teptris-rs) | `default-features = false` | engine family native; **no quick-xml**, no `wasm-bindgen`/`js-sys` |
| Embedded native engine + strict admission | `default-features = false, features = ["strict-admission"]` | adds the quick-xml strict-admission face |
| Standalone JS model faces (wasm32) | `default` or `features = ["wasm-bindings"]` | `wasm-bindgen`/`js-sys` + strict-admission |

- On native targets the engine family is unconditional: `leptris-rs` (vendored engine build) backs `LeptrisEngine` and the HTML face (`Document::parse_html`, `parse_html4`, `parse_html_with`, `to_html`, `to_html_with`); `yeptris-rs` (vendored) backs `moxml::json` and `moxml::yaml`; `teptris-rs` backs `moxml::toml` (install libteptris or set `TEPTRIS_LIB_PATH`). The legacy `leptris-engine` feature name remains accepted as an alias.
- `strict-admission` is the only face that uses quick-xml. Embedded production
  builds that do not need it should leave it off (the engine-family native
  build without `strict-admission` carries no quick-xml dependency at all).
- `wasm-bindings` implies `strict-admission` because the wasm face exports
  `strict_admission_findings`.

## Embedding in a WASM library

The default `wasm-bindings` feature exports the standalone JavaScript model
faces. Existing `wasm-pack build` commands keep those exports. A Rust consumer
that only uses the model/document APIs inside its own WASM library can set
`default-features = false` on its Moxml dependency to omit the JavaScript face,
its `wasm-bindgen`/`js-sys` dependencies, and quick-xml.

Cargo combines features for the same package revision: another dependency
enabling `wasm-bindings` on that revision enables its exports for the binary.
When multiple Moxml revisions are linked, enable the face on at most one to
avoid duplicate export names.

## Roadmap

See [docs/architecture.md](docs/architecture.md) for the layered architecture and phased plan (shared across moxml, moxml-rs, moxml-ts).

## Team

Permissions mirror [moxml/moxml-ruby](https://github.com/moxml/moxml-ruby) (staff admin; developers/ci/editors push). All changes via PRs.
