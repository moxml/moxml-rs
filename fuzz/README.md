# Fuzzing moxml-rs

`cargo-fuzz` (libFuzzer) targets for the parser, canonicalization,
XPath, XSD, RELAX NG, serialization, HTML and XSLT faces. The crate is
additive: it lives outside the main package (own `Cargo.toml` and empty
workspace root) and does not change the library's dependencies. The
targets call the shared operations in `../differential/src/ops.rs`
(`moxml_differential::ops`), the same code the differential harness and
the fuzz-regression tests exercise.

| target | surface |
| --- | --- |
| `parse_document` | strict parse under the default safe policy and the DOCTYPE internal-subset policy, recover mode (`strict: false`, diagnostics + fallback), entity modes (expand / keep / disabled), Ox text-reference recovery, attribute-whitespace decoding, and `LeptrisEngine::parse` |
| `c14n` | inclusive C14N 1.0 and 1.1, exclusive C14N 1.0 (comments kept and dropped), SHA-256 canonical digest, node and XPath-subset canonicalization, XML entry point |
| `xpath` | XPath 1.0 evaluation (namespaced, variable-bound, prepared), XPath 2.0 function detection; input = 2-byte big-endian expression length + XML + expression |
| `xsd` | XSD schema compilation and validation (`validate`, `structured_errors`, `validate_xml`, `simple_valid`); input = 2-byte big-endian schema length + schema + document |
| `relaxng` | RELAX NG compilation and validation; input = 2-byte big-endian schema length + schema + document |
| `serialize` | XML serialization options, subtree/fragment serialization, parse round-trips, `xml_emitter` helpers |
| `html` | HTML5 face — WHATWG and HTML4 parse lanes, `to_html` / `to_xhtml`, fragment parsing over ten context elements |
| `xslt` | XSLT stylesheet compilation and transformation; input = 2-byte big-endian stylesheet length + stylesheet + document |

Inputs are capped per target (`MAX_INPUT` 256 KiB for single-document
surfaces, `MAX_PART` 64 KiB per half, `MAX_EXPR` 4 KiB for XPath
expressions) so single executions stay cheap and the parser safety
budgets remain the bound under test.

## Seeds, corpora and artifacts

- `fuzz/seeds/<target>/` — committed seeds (small, deterministic) used
  by CI runs and by the `fuzz_regressions` test in the differential
  crate.
- `fuzz/corpus/<target>/` — the persistent libFuzzer corpus, grown by
  nightly runs, cached between runs and uploaded as
  `fuzz-corpus-<target>` artifacts from the workflow. Gitignored.
- `fuzz/artifacts/<target>/` — crash artifacts written by libFuzzer
  (`crash-*`, `oom-*`, `timeout-*`) and uploaded on failure as
  `fuzz-artifacts-<target>`. Gitignored.
- `fuzz/coverage/<target>/` — optional coverage artifacts. Gitignored.

A crash is a bug: keep the artifact with the fixing change and add it
to `fuzz/seeds/<target>/` (and, for parser/c14n/XPath divergences, to
`differential/corpus/`), so `cargo test` replays it forever.

## Run locally

```sh
cargo install cargo-fuzz

# One-time: seed the corpus from the committed seeds
for t in parse_document c14n xpath xsd relaxng serialize html xslt; do
  mkdir -p fuzz/corpus/$t && cp fuzz/seeds/$t/* fuzz/corpus/$t/
done

cargo +nightly fuzz run parse_document -- -max_total_time=60 -max_len=8192
cargo +nightly fuzz run c14n
cargo +nightly fuzz run xpath
cargo +nightly fuzz run xsd
cargo +nightly fuzz run relaxng
cargo +nightly fuzz run serialize
cargo +nightly fuzz run html
cargo +nightly fuzz run xslt
```

A bounded smoke run:

```sh
cargo +nightly fuzz run parse_document -- -max_total_time=30
```

Regression replay without libFuzzer:

```sh
cargo test --manifest-path differential/Cargo.toml --test fuzz_regressions
```

## CI

`.github/workflows/fuzz.yml`:

- **Nightly / manual dispatch** — each target runs a bounded 300 s
  mutation soak (`-max_total_time=300 -max_len=8192`), restoring and
  uploading the persisted corpus and crash artifacts; the differential
  harness runs a fresh-seed mutation soak (see
  `differential/README.md`).
- **Pull requests** — a short smoke lane (paths-filtered to `src/**`,
  `fuzz/**`, `differential/**`, `Cargo.toml` and the workflow): 15 s per
  target plus the deterministic seeded differential suite and the
  fuzz-regression replay. Crash artifacts upload on failure.

See `docs/security-testing.md` for the sanitizer gates and the
differential harness overview.
