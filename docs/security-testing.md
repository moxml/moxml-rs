# Continuous differential fuzzing and sanitizer gates (#925)

Companion document: [security-assurance.md](security-assurance.md) records
the safe defaults, resource limits, audited `unsafe` inventory, dependency
policy and the full verification matrix (including deterministic invariant
tests and coverage reporting).

This page documents the continuous defect-finding lanes for the Rust
engine: cargo-fuzz targets, the differential oracle harness, the
sanitizer workflows and the CI wiring. All artifacts are deterministic
and reproducible from the repository; nothing depends on a private
service.

## 1. Fuzz targets (`fuzz/`)

`cargo-fuzz` targets call the shared operations in
`differential/src/ops.rs` (`moxml_differential::ops`), so fuzzing,
differential testing and the regression tests all exercise the same
calls.

| Target | Surface | Input layout |
| --- | --- | --- |
| `parse_document` | strict parse (safe default policy + DOCTYPE internal-subset policy), recover mode (`strict: false`), entity modes (expand/keep/disabled), Ox text-reference recovery, attribute-whitespace decoding, `LeptrisEngine::parse` | raw bytes |
| `c14n` | inclusive C14N 1.0/1.1, exclusive C14N 1.0, comments kept/dropped, canonical digest, node/subset canonicalization | raw bytes |
| `xpath` | XPath 1.0 evaluation (namespaced, variable-bound, prepared) and XPath 2.0 function detection | 2-byte big-endian expression length + XML + expression |
| `xsd` | XSD schema compilation and validation | 2-byte big-endian schema length + schema + document |
| `relaxng` | RELAX NG compilation and validation | 2-byte big-endian schema length + schema + document |
| `serialize` | XML serialization options, subtrees, fragments, round-trips, `xml_emitter` | raw bytes |
| `html` | WHATWG + HTML4 parse lanes, HTML/XHTML serialization, fragment parsing over context elements | raw bytes |
| `xslt` | XSLT stylesheet compilation and transformation | 2-byte big-endian stylesheet length + stylesheet + document |

Caps: 256 KiB per single-document input, 64 KiB per half of a two-part
input, 4 KiB per XPath expression. Prefix-length splits keep an exact
boundary stable under mutation.

### Seeds, corpus, crash artifacts

| Path | Contents | Git |
| --- | --- | --- |
| `fuzz/seeds/<target>/` | committed deterministic seeds; CI copies them into the corpus before each run; replayed by the `fuzz_regressions` test | tracked |
| `fuzz/corpus/<target>/` | persistent libFuzzer corpus grown by nightly runs; cached and uploaded as `fuzz-corpus-<target>` | ignored |
| `fuzz/artifacts/<target>/` | libFuzzer crash/oom/timeout artifacts; uploaded as `fuzz-artifacts-<target>` on failure | ignored |
| `fuzz/coverage/<target>/` | optional coverage output | ignored |
| `differential-report/` | differential `mismatches.txt` and `<sha256>.xml` repros from `--report-dir` | produced by CI |

A crash artifact is a bug: keep it with the fixing change and commit it
under `fuzz/seeds/<target>/` (and `differential/corpus/` for parse,
C14N and XPath divergences) so `cargo test` replays it permanently.

### Running locally

```sh
cargo install cargo-fuzz
for t in parse_document c14n xpath xsd relaxng serialize html xslt; do
  mkdir -p fuzz/corpus/$t && cp fuzz/seeds/$t/* fuzz/corpus/$t/
done
cargo +nightly fuzz run parse_document -- -max_total_time=60 -max_len=8192
```

Regression replay (no libFuzzer needed):

```sh
cargo test --manifest-path differential/Cargo.toml --test fuzz_regressions
```

## 2. Differential oracle harness (`differential/`)

`moxml-differential` runs the same inputs through moxml and oracle
engines and compares four surfaces:

1. **strict** — parse verdict (accepted vs rejected) against **libxml2**
   (through lxml's structured parser) and **expat** (through Python's
   stdlib `pyexpat` with namespace processing enabled). moxml parses
   with `ParserPolicy { allow_doctype: true, ..default }` so internal
   DTD subsets are compared; external subsets/entities are moxml-policy
   divergences.
2. **recover** — normalized recovered-tree shape against libxml2
   `XML_PARSE_RECOVER`. moxml's recover mode is the documented fallback
   `<document/>` with a diagnostic, pinned as a known disposition; a
   well-formed document whose recover tree differs from its strict tree
   still fails.
3. **c14n** — exact canonical bytes: inclusive C14N 1.0 (with and
   without comments), exclusive C14N 1.0 (with and without comments)
   against lxml/libxml2, and inclusive C14N 1.1 with comments against
   `xmllint --c14n11`. Runs only when both engines accept strictly.
4. **xpath** — a fixed XPath 1.0 query suite (`XPATH_QUERIES` in
   `differential/src/harness.rs`, scalar and node-set results, plus
   namespace-bound queries), comparing normalized node-set identity
   paths, kinds, names, values and scalar values. Runs only when both
   engines accept strictly.

### Determinism, corpus and dispositions

- `differential/corpus/` holds the committed seeded corpus (well-formed
  and malformed XML; 60 seeds).
- Mutations are deterministic: SplitMix64 keyed by `--seed`, document
  index and mutant index with eight byte-level operators, 1–4
  operations per mutant (`differential/src/mutate.rs`). The PR lane runs
  `--seed 1 --mutants 4`; the nightly lane uses a fresh seed with 16
  mutants per seed.
- Every divergence is looked up in `differential/dispositions.tsv`
  (five tab-separated columns: stage, key, detail, disposition, reason;
  first match wins; keys are `sha256:<hex>`, `any`, or class keys such
  as `libxml2-fatal:<domain>:<code>`, `expat-error:<name>`,
  `moxml-error:<class>`, `feature:<name>`, `recover-moxml-fallback`,
  `c14n:<variant>`, `xpath-result`). This mirrors leptris's
  `test/differential/libxml2/dispositions.tsv` format and semantics.
- An **unexplained** divergence fails the run (binary exit 1; the
  `cargo test` integration test panics) and, with `--report-dir`, writes
  `<sha256>.xml` repros and `mismatches.txt`.

```sh
# PR lane (deterministic)
cargo test --manifest-path differential/Cargo.toml --test differential

# Standalone binary with report artifacts
cargo run --manifest-path differential/Cargo.toml --bin moxml-differential -- \
  --seed 1 --mutants 4 --report-dir /tmp/moxml-diff-report

# Nightly-style soak
cargo run --release --manifest-path differential/Cargo.toml --bin moxml-differential -- \
  --seed 42 --mutants 16 --time 900 --report-dir /tmp/moxml-diff-report
```

Oracle requirements: `python3` with `lxml` and `xmllint`
(`apt-get install -y python3-lxml libxml2-utils`). If an oracle is
missing the test skips with a notice unless
`MOXML_DIFF_REQUIRE_ORACLES=1` (set by the CI lanes) —
`--require-oracles` is the binary equivalent. See
`differential/README.md` for the full protocol, key vocabulary and
corpus/triage workflow.

## 3. Sanitizer gates (`.github/workflows/sanitizers.yml`)

Both lanes run on `ubuntu-latest` with nightly Rust
(`rust-src` component, `-Zbuild-std` for the instrumented standard
library) and install `clang` so the vendored libleptris C engine is
compiled with matching sanitizer runtimes.

| Job | Rust | C engine (libleptris/leptris) | Tests |
| --- | --- | --- | --- |
| `asan-ubsan` | `-Zsanitizer=address`, `-C linker=clang` | `CC=clang`, `CFLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -g` | `--lib --tests` (whole crate and integration/FFI suites) |
| `tsan` | `-Zsanitizer=thread -C linker=clang` | `CC=clang`, `CFLAGS=-fsanitize=thread -fno-omit-frame-pointer -g` | `--lib` plus the FFI-heavy integration tests: `leptris_engine`, `html_face`, `xsd`, `c14n`, `conformance`, `attack_corpus` |

Rust's ASan runtime (`librustc-nightly_rt.asan.a`) already ships the
UBSan handlers, so the C objects' `__ubsan_*` references resolve against
it; do not add `-C link-arg=-fsanitize=undefined` (that links clang's
`libclang_rt.ubsan_standalone` too and collides on duplicate
`__ubsan_*` symbols).

`ASAN_OPTIONS=detect_leaks=0:halt_on_error=1:abort_on_error=1`,
`UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1` and
`TSAN_OPTIONS=halt_on_error=1:second_deadlock_stack=1:suppressions=<repo>/.github/tsan-suppressions.txt`
make any finding fatal. The TSan suppressions file carries one narrow
upstream disposition: the vendored libleptris 1.10.31 HTML tag-id lookup
table lazy-init race (`h_id_luts_init` / `html_parse_shared`,
`vendor/libleptris/src/leptris/html/html_parse.c:8294`), so the lane
proves moxml's own code race-free; moxml itself also guards the first
HTML parse with `std::sync::Once` (see §5). The lanes run on pull
requests touching `src/**`, `tests/**`, `Cargo.toml`, `build.rs` or the
workflow, on pushes to `main`, weekly on a schedule, and on manual
dispatch.

Local reproduction (Linux):

```sh
rustup toolchain install nightly --component rust-src
sudo apt-get install -y clang
CC=clang CFLAGS="-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -g" \
RUSTFLAGS="-Zsanitizer=address -C linker=clang" \
ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
cargo +nightly test -Zbuild-std --target x86_64-unknown-linux-gnu --lib --tests

CC=clang CFLAGS="-fsanitize=thread -fno-omit-frame-pointer -g" \
RUSTFLAGS="-Zsanitizer=thread -C linker=clang" \
TSAN_OPTIONS="halt_on_error=1:suppressions=$PWD/.github/tsan-suppressions.txt" \
cargo +nightly test -Zbuild-std --target x86_64-unknown-linux-gnu \
  --lib --test leptris_engine --test html_face --test xsd --test c14n \
  --test conformance --test attack_corpus
```

## 4. CI lanes at a glance

| Workflow | Trigger | Runs |
| --- | --- | --- |
| `.github/workflows/fuzz.yml` → `fuzz` | nightly (`23 3 * * *`) + dispatch | every fuzz target, 300 s, persisted corpus + crash artifacts |
| `.github/workflows/fuzz.yml` → `differential` | nightly + dispatch | differential mutation soak, fresh seed, 16 mutants/seed, report on failure |
| `.github/workflows/fuzz.yml` → `smoke` | pull request (paths-filtered) | 15 s per fuzz target, deterministic differential suite (seed 1, 4 mutants), fuzz-regression replay |
| `.github/workflows/sanitizers.yml` → `asan-ubsan` | PR (paths-filtered), push `main`, weekly, dispatch | ASan + UBSan over the crate and FFI tests |
| `.github/workflows/sanitizers.yml` → `tsan` | same | TSan over the crate and FFI-heavy tests |

## 5. Findings so far

- **XPath node mapping with prolog/epilog nodes (fixed).** The
  differential XPath stage found that a document with document-level
  comments/PIs evaluated `/*`, `//*`, `count(//text())` and `string(/)`
  against mis-mapped/phantom nodes: `xpath::build_eval_context`
  serialized the arena with the newline separators `serialize` emits
  around prolog/epilog nodes, and the engine reader kept the whitespace
  after a prolog comment/PI as document-level text nodes. The context
  builder now serializes the prolog nodes, root and epilog nodes
  directly with no injected whitespace (`src/xpath.rs`), pinned by the
  `xpath::tests::prolog_*` unit tests and the differential corpus seed
  `06-comments-pis.xml`.
- **HTML tag-id table lazy-init race (moxml guarded, upstream
  disposition).** The `tsan` lane found a data race in the vendored
  libleptris HTML parser (leptris 1.10.31): `h_id_luts_init` fills the
  tag-id lookup tables behind a non-atomic `static int done` guard, so
  concurrent `Document::parse_html` / `parse_html4` calls racing on the
  cold cache read partially initialized tables
  (`vendor/libleptris/src/leptris/html/html_parse.c:8294` in
  `html_parse_shared`). moxml serializes the first HTML parse through
  `std::sync::Once` in `src/document/leptris_engine.rs`
  (`initialize_html_tables`), pinned by
  `html_face::concurrent_first_html_parse_is_thread_safe` under
  ThreadSanitizer; direct callers of the re-exported `moxml::leptris`
  engine are covered by the narrow suppression in
  `.github/tsan-suppressions.txt`, to be removed when leptris makes the
  initializer thread-safe.
- **XSLT stylesheet validation (fixed).** The PR smoke fuzz lane found
  an ASan crash in the `xslt` target: a malformed stylesheet with an
  unbound `xsl` prefix reached libleptris's lenient XSLT parser and
  faulted on Linux. `Stylesheet::compile` now parses the stylesheet with
  moxml's XML reader first (well-formed and namespace-well-formed XML,
  internal-subset DOCTYPE allowed) and returns `Error::Xslt` for
  malformed markup before the engine sees it; the crash input is
  committed as `fuzz/seeds/xslt/xslt-invalid-stylesheet-crash.bin` and
  covered by `src/xslt.rs` unit tests.
- **Known dispositions** (pinned in `differential/dispositions.tsv`):
  DOCTYPE external subset/entity refusal (`moxml-policy`), markup inside
  an internal entity replacement value (`moxml-limitation`), the
  recover-mode `<document/>` fallback and non-UTF-8 rejection
  (`moxml-limitation`), lax internal-subset declaration skipping
  (`skip_decl`, `moxml-limitation`), the libleptris document-node parent
  model (`count(//*/..)`, `//*/../*`, `moxml-limitation`), and the
  libxml2 NOENT document-string quirk (`libxml2-quirk`).

## 6. Follow-ups

- **Ruby bindings GC.stress / FFI stress harness** — exercises the Ruby
  FFI surface under `GC.stress` and repeated handle creation/freeing.
  It lives with the Ruby bindings (moxml-ruby), not this crate.
- **Coverage reporting** — line/region coverage for the native engine
  (e.g. `cargo-llvm-cov` in a workflow plus a badge/report linked here)
  is not wired yet.
- **Additional oracles** — pugixml and quick-xml were not wired: libxml2
  and expat build cleanly from system packages, while a pugixml bridge
  would add a native C++ build dependency to the differential crate.
