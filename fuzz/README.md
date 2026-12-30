# Fuzzing moxml-rs

`cargo-fuzz` (libFuzzer) targets for the parser, canonicalization and
XPath, kept additive: this crate is outside the main package (own
`Cargo.toml` and empty workspace root) and does not change the library's
dependencies. The targets depend on `moxml = { path = "..", default-features = false }`.

| target | surface |
|---|---|
| `parse_document` | `Document::parse` under the default policy and `Document::parse_with` with `allow_doctype: true` (entity resolver, expansion budget, depth limit) |
| `c14n` | `canonicalize_xml` / `canonical_digest_xml`, comments stripped and kept |
| `xpath` | `Document::xpath` over a parsed document (input split: XML half + expression half) |

Inputs are capped per target (256 KiB for parse/c14n, 4 KiB for XPath
expressions) so single executions stay cheap and the parser safety
budgets remain the bound under test.

## Run locally

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run parse_document
cargo +nightly fuzz run c14n
cargo +nightly fuzz run xpath
```

A bounded smoke run:

```sh
cargo +nightly fuzz run parse_document -- -max_total_time=30
```

Corpora and crash artifacts land under `fuzz/corpus/<target>/` and
`fuzz/artifacts/<target>/` (gitignored). A crash is a bug: keep the
artifact with the fixing change.

## CI

`.github/workflows/fuzz.yml` runs each target for a short bounded time
(`-max_total_time=120`) weekly and on manual dispatch, with
`permissions: contents: read`.
