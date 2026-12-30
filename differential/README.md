# Differential oracle harness (#925)

`moxml-differential` runs the same inputs through **moxml** and oracle
engines and compares the surfaces both are expected to agree on:

| Stage | Compare | Oracle | Normalization |
| --- | --- | --- | --- |
| `strict` | parse verdict (accepted vs rejected) | libxml2 (lxml) and expat (pyexpat, namespace processing on) | moxml parses with `Document::parse_with` and a DOCTYPE-internal-subset policy (`ParserPolicy { allow_doctype: true, ..default }`); both oracle parsers run no-network with internal entities expanded |
| `recover` | recovered tree shape | libxml2 `XML_PARSE_RECOVER` | normalized dump: element names in Clark notation, declarations introduced on each element sorted by (prefix, uri), attributes sorted, adjacent text and CDATA merged, comments/PIs/entity refs kept, XML declaration and DOCTYPE excluded, document-level comments/PIs kept in document order; a rootless document dumps as empty |
| `c14n` | canonical bytes | libxml2 (`etree.tostring(method="c14n")` for 1.0 and exclusive; `xmllint --c14n11` for 1.1) | exact bytes; runs only when both moxml and libxml2 accept strictly |
| `xpath` | XPath 1.0 result | libxml2 (lxml) over the same document | fixed query suite (`XPATH_QUERIES` in `src/harness.rs`), evaluated with the root element as context node on both sides (lxml's `ElementTree.xpath` context); document-node results are compared through `count(/)` / `string(/)` because lxml cannot represent the document node in a result list. Node-set results compare by document-order identity path (`/{uri}name[1]/…`, `/@attr`, `/text()`, `/comment()`, `/processing-instruction(target)`), kind, name and string value; scalars compare by type and value |

Every mismatch is triaged against `dispositions.tsv`: either it is a
real divergence that gets fixed (with a regression seed), or it is
pinned as a class/sha with a recorded disposition and reason. Any
**unexplained** mismatch fails the run (exit 1) and, with
`--report-dir`, leaves the repro input and `mismatches.txt` behind.

This mirrors leptris's libxml2 differential harness
(`leptris/test/differential/libxml2/`): same stage names, same
tab-separated dispositions format, same first-match-wins rule matching,
same deterministic SplitMix64 mutation scheme and 2-byte-controlled
seeded corpus.

## Oracles

The Python bridges live in `oracles/` and speak line-delimited JSON
over stdin/stdout (`src/oracle.rs`):

* `oracles/libxml2_oracle.py` — libxml2 through **lxml** (structured
  error `domain`/`code`/level fields, recover trees, C14N 1.0 and
  exclusive C14N, XPath 1.0). C14N 1.1 has no lxml entry point, so it
  shells out to `xmllint --c14n11 --nonet -` (libxml2-utils).
* `oracles/expat_oracle.py` — expat through Python's stdlib
  `xml.parsers.expat` with namespace processing enabled (a namespace
  separator is set, so unbound prefixes, duplicate expanded-name
  attributes and reserved xmlns bindings are errors, as in moxml);
  no third-party package.

Requirements: `python3` (the bridges run with `python3 -I`), `lxml`
importable from the system interpreter, and `xmllint`. On Debian/Ubuntu:

```sh
sudo apt-get install -y python3-lxml libxml2-utils
```

When an oracle is unavailable the test prints a notice and passes; set
`MOXML_DIFF_REQUIRE_ORACLES=1` (as the CI lanes do) to make a missing
oracle a failure instead. `--require-oracles` does the same for the
binary.

## Running

```sh
# PR lane: bundled corpus + 4 deterministic mutants per seed (seed 1).
cargo test --manifest-path differential/Cargo.toml --test differential

# Fuzz-target regression replay (committed fuzz seeds + corpus).
cargo test --manifest-path differential/Cargo.toml --test fuzz_regressions

# Standalone binary, deterministic seed, write repro artifacts.
cargo run --manifest-path differential/Cargo.toml --bin moxml-differential -- \
  --seed 1 --mutants 4 --report-dir /tmp/moxml-diff-report

# Nightly-style mutation soak with a fresh seed.
cargo run --release --manifest-path differential/Cargo.toml --bin moxml-differential -- \
  --seed 42 --mutants 16 --time 900 --report-dir /tmp/moxml-diff-report

# Extra inputs on top of the bundled corpus.
cargo run --manifest-path differential/Cargo.toml --bin moxml-differential -- \
  --corpus path/to/seeds --file path/to/one.xml
```

Binary options: `--corpus DIR` (repeatable, adds to the bundled
corpus), `--file FILE` (repeatable), `--seed N`, `--mutants N`,
`--time SECONDS`, `--dispositions FILE`, `--report-dir DIR`,
`--max-input BYTES`, `--max-failures N`, `--oracles DIR`,
`--require-oracles`, `--verbose`, `--help`.

## Corpus and mutations

`corpus/` holds the committed deterministic seed corpus: well-formed
XML (namespaces, mixed content, CDATA, comments/PIs, declarations,
internal DTD subsets, entities, C14N and XPath-heavy shapes), and
malformed inputs (mismatched/unclosed tags, duplicate attributes,
unbound prefixes, bad references/comments/CDATA, external subsets and
entities, reserved namespace declarations, NUL/non-UTF-8 bytes,
multiple roots, empty input).

Mutations are deterministic (`src/mutate.rs`): SplitMix64 seeded by
`--seed`, the document index and the mutant index, with eight byte-level
operators (byte replace, token insert, range delete, range duplicate,
truncate, range replace with token, byte insert, byte swap), 1–4
operations per mutant. Fresh-seed mutation soaks run in the nightly
workflow; the PR smoke lane pins `--seed 1`.

## Dispositions (`dispositions.tsv`)

Tab-separated, five columns:

```text
stage        strict | recover | xpath | c14n
key          sha256:<hex> | any | class key
detail       "*" or the stage detail ("moxml=OK,libxml2=ERR",
             "moxml=ERR,expat=OK", "tree-shape", "moxml-fallback",
             "inclusive10+comments", the XPath expression, ...)
disposition  accepted | moxml-policy | moxml-limitation |
             libxml2-limitation | libxml2-quirk | followup
reason       one line with the test/issue reference
```

Rules are matched in file order; the first match wins. A rule matches
when its `stage` equals the mismatch stage, its `key` is `any` or one
of the mismatch's class keys, and its `detail` is `*` or equals the
mismatch detail.

Class keys emitted by the harness:

- `sha256:<hex>` — input identity for every mismatch.
- `libxml2-fatal:<domain>:<code>` / `libxml2-error:<domain>:<code>` —
  libxml2 structured error domain/type (lxml `domain` / `type`).
- `libxml2-accepted`, `libxml2-c14n-error`, `expat-accepted`,
  `expat-error:<name>`.
- `moxml-reject`, `moxml-error:<class>` (`malformed:<slug>`,
  `encoding`, `external-entity`, `unbound-prefix`, ...), and
  `moxml-accepted-doctype` (moxml accepted a DOCTYPE document an
  oracle rejected).
- `feature:<name>` — input features (`doctype`, `external-subset`,
  `entity-decl`, `cdata`, `comment`, `pi`, `char-ref`,
  `entity-or-amp`, `bom`, `non-utf8`).
- `recover-moxml-fallback`, `recover-moxml-empty`,
  `recover-libxml2-empty`, `recover:libxml2-keeps-tree`.
- `xpath-result`, `xpath-moxml-error`, `xpath-libxml2-error`,
  `libxml2-xpath-error:<stage>`.
- `c14n-diff`, `c14n-moxml-error`, `c14n-oracle-error`,
  `c14n:<variant>` (`inclusive10`, `inclusive10+comments`,
  `exclusive10`, `exclusive10+comments`, `inclusive11+comments`).

`--verbose` prints every dispositioned mismatch with the rule that
matched; unused rules are reported as stale (not fatal, so running a
subset with `--file` does not fail on corpus-only rules).

## Known dispositions

- **Recover mode is the documented fallback.** moxml's recover parse
  (`ParseConfig { strict: false, .. }`) returns a rootless-only
  `<document/>` fallback with a diagnostic when the input is not
  well-formed (`src/document/parse.rs`); libxml2's `XML_PARSE_RECOVER`
  builds a partial tree. Recover-stage divergences from that fallback
  are pinned as `recover-moxml-fallback` (`moxml-limitation`); a
  well-formed document whose recover tree differs from its strict tree
  is still an unexplained failure.
- **DOCTYPE policy.** moxml's reference reader accepts an internal
  subset only: an external subset (`<!DOCTYPE … SYSTEM/PUBLIC …>`) or
  an external entity declaration is refused (`Error::ExternalEntity`),
  while libxml2/expat accept the document without fetching the external
  resource. Those divergences are pinned by `feature:external-subset` /
  `moxml-error:external-entity`.
- **Namespace undeclaration (`xmlns:p=""`).** libxml2 reports an
  error-level diagnostic (libxml2 `3:200`) and keeps the tree; moxml
  rejects the declaration. Pinned by `feature:`/`libxml2-error:3:200`.
- **Lax internal-subset declarations.** moxml's reference reader skips
  `<!ELEMENT>` / `<!ATTLIST>` / `<!NOTATION>` declarations without
  validating their grammar (`skip_decl` in `src/document/parse.rs`), so
  a mutated internal subset such as `<!#PCDATA)>` is accepted by moxml
  and rejected by libxml2 (`libxml2-fatal:1:118`, content error in the
  internal subset) and expat (`moxml-accepted-doctype`). The recover
  stage sees the same input as `recover-libxml2-empty`. Follow-up:
  internal-subset grammar validation.
- **Entity replacement markup.** An internal entity whose replacement
  text contains markup is rejected by the reference reader
  (`moxml-error:malformed:markup-inside-an-entity-value-is-not-supported`)
  while libxml2/expat expand it as markup. Follow-up: markup-expanding
  entity reader.
- **Document-node parent model.** The libleptris engine does not model
  the XPath document node as the root element's parent, so `//*/..`
  yields `count` one lower and `//*/../*` omits the root element
  (`count(//*/..)` / `//*/../*` dispositions, `moxml-limitation`).
- **libxml2 NOENT document-string quirk.** With `XML_PARSE_NOENT` entity
  expansion on a document with a DTD entity, libxml2's `string(/)`
  duplicates the replacement text / leaks the root attribute value;
  pinned by `feature:entity-decl` + `string(/)` (`libxml2-quirk`).

## Adding a seed or triaging a divergence

1. Add the XML (or bytes) file under `corpus/`; keep seeds small and
   deterministic.
2. Run the harness. An unexplained mismatch prints
   `UNEXPLAINED [stage] sha256=<hex> detail=<detail> keys=<keys> …`
   and the matching `<sha256>.xml` + `mismatches.txt` land in
   `--report-dir`.
3. Either fix the engine (and keep the seed as a regression) or add a
   disposition rule with a reason citing the test/issue that pins the
   behavior. For a crasher, copy the input into `../fuzz/seeds/<target>/`
   so the fuzz-regression `cargo test` replays it too.
