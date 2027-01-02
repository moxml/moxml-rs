# moxml-rs

The moxml processing model — Rust implementation and the full engine-family interface (leptris-rs, yeptris-rs, teptris-rs).

moxml is a *correct/harmonized* XML model engine: it does not parse XML itself. Engines parse and evaluate (leptris, yeptris, …); moxml owns the single committed answer to every semantic question — node identity and document order, namespaces, XPath 1.0 result semantics, serialization, canonicalization, XSD validation semantics, error shapes — so that *which engine is running* is a deployment decision, never an API decision.

## The contract

The normative contract is the moxml processing model: [`docs/_references/processing-model.adoc`](https://github.com/moxml/moxml-ruby/blob/main/docs/_references/processing-model.adoc) in moxml/moxml-ruby, pinned executable expectations in `spec/consistency/`. It is living and versioned — not a frozen interface snapshot. Every face implemented here carries mirrored conformance pins so cross-language agreement is tested, never assumed.

## Scope of this crate

- **Model + harmonization layer in Rust**: SchemaRules (strict/negative wildcards, xsi:nil, pattern-facet dismissal with the XSD-regex dialect translator, substitution-group analysis, builtin lexical table, structured error rows, schema-set compilation semantics), document order, error taxonomy.
- **Document + canonicalization**: parse/read/build/serialize (`document`) and Inclusive C14N 1.0/1.1 plus Exclusive C14N 1.0 (`c14n`), with the canonical SHA-256 digest, node-set subset canonicalization (`canonicalize_subset`, `canonicalize_subset_nodes`, `canonicalize_node`), equivalence helpers, and the canonical SHA-256 digest, pinned against Ruby moxml/canon vectors. Serialization follows the Ruby facade's committed contract (long-form empty elements by default; short form via `SerializeOptions::expand_empty = false`, declaration/DOCTYPE/prolog/epilog preservation, `indent_text`, line endings, subtree/fragment serialization). Streaming emission without a DOM or intermediate output `String`: `XmlWriter<W: io::Write>` with the engine-family `leptris::XmlWriter` event shape and `XmlWriterOptions` (`start_document`, `declaration`, `doctype`, `start_element`/`start_element_mixed`/`start_element_flags`, `end_element`, `empty_element`, `ns_decl`, `attribute`, `text`/`text_bytes`, `cdata`, `comment`, `pi`, `raw`, `flush`, `finish`, `with_buffer`/`into_bytes`/`into_string`) and the byte-sink `Document::write_xml_to` / `Document::to_xml_bytes`, byte-identical to `Document::to_xml_with`; an optional engine-sink path routes compact LF output through `leptris::XmlWriter` when built with `MOXML_LEPTRIS_XML_WRITER=1` against leptris >= 1.10.41, with the pure-Rust reference fallback as default. Source byte spans (`node_span`, `node_source_span`, `attribute_spans`, and `ElementRow::span`) carry parse-source provenance; `Document::build` and `ElementSpec` drop are iterative with no depth ceiling.  Borrowed (zero-allocation) reads for host bindings: `text_ref`, `content_ref`, `descendant_text_ref`, `attribute_ref`, `attribute_value_ref`, `attributes_ref`, `attribute_pairs_ref`, name refs, and raw source-slice accessors (`attribute_value_source_ref`, `node_source_ref`, `inner_source_ref`). Content-defined subtree digests (`Document::node_digest`, `node_digest_with_flags`, `DigestFlags`) bind libleptris's `leptris_node_digest` for moxml-ruby `Node#digest(drop_ws_text:)` parity.
- **Ruby-parity document model**: declarations/DOCTYPE/entities (`ParseConfig`, `EntityMode::Expand/Keep/Disabled`, custom entities, recovery diagnostics, base URI), detached node creation and mutation (`append_child`, `insert_before/after`, `replace_node`, `remove_node`, `set_content`, `set_node_name`, attributes/namespaces helpers), prolog/epilog, XML fragments (`parse_fragment`, `append_fragment`) and fluent `builder::Builder` (document + fragment modes). Parser and evaluator faces are native-gated.
- **XPath 1.0/2.0/3.1 + CSS** (`xpath`, `xpath2`, `css`): full XPath 1.0 evaluation through libleptris with arena node mapping, namespace bindings, variables, document/element contexts, `xpath::XPathEvaluator` for repeated evaluation against one prepared document, per-evaluation custom extension functions (`ExtensionFunctions`, `Document::xpath_with_functions`, `XPathEvaluator::new_with_functions`), plus the shared CSS selector → XPath translator (`css`, `at_css`, scoped variants). The opt-in XPath 2.0/3.1 lane (`xpath2`, native) exposes engine-evaluated sequences, FLWOR/quantified/conditional expressions, comparisons, sequence types/constructors, the 2.0 function library, maps/arrays and variables with `XPath2Result`/`XPath2Item`, typed result decoding (top-level/sequence atomic types, typed date/time/duration/QName/binary atoms, structured map/array/sequence carriers and map key lexicals), engine function-item introspection (with retained raw carrier), scalar external variables plus sequence-valued external variables (`XPath2SequenceItem`/`XPath2Sequence` through the engine's `LeptrisXPathSeq` builder: strings, typed strings/atoms, booleans, integers, numbers, source-document nodes, raw carriers and mapped maps/arrays/function items/nested sequences, with binding replacement), injected `current_datetime`/timezone (`XPath2CurrentDateTime`), document base URI functions (`base-uri()`, `document-uri()`, `static-base-uri()`) and 2.0/3.0/3.1 engine grammar selectors (`LEPTRIS_XPATH_20`/`_30`/`_31`, with the lane's lexical complement; 4.0 string templates rejected below 3.1); the runtime capability report reports `xpath2: true`. See [docs/xpath2.md](docs/xpath2.md).
- **SAX, streaming, materializer**: `sax::Handler` / `parse` / `parse_events`; pull `Reader` (elements, text, synthesized end markers, depth, attributes, `outer_xml`); `iterparse` (top-level/full document); `Materializer` post-order records; `Plan` and `StructPlan` typed-bottom-up materializers.
- **Streaming pipeline** (`pipeline`, native): bounded-memory end-to-end event pipeline over any `std::io::Read` — incremental XML scanner, streaming Inclusive C14N + SHA-256 canonical digest (`C14nSink`, `DigestWriter`), streaming `MaterializedRecord`s (`RecordSink`), and a streaming selector filter (`Selector`, `FilterSink`) with `PipelineStats` and a `max_buffer_bytes` cap. See [docs/streaming-pipeline.md](docs/streaming-pipeline.md).
- **HTML processing-model face** (native, backed by leptris-rs): `Document::parse_html` / `parse_html4` / `parse_html_with`, `parse_html_fragment` / `parse_html_fragment_with` (`HtmlFragment`), and `Document::to_html` / `to_html_with` / `to_xhtml` / `to_xhtml_with`, backed by leptris-rs's HTML lanes and the HTML serialization method.
- **HTML tokenizer event face** (standalone, pure Rust): `moxml::html_tokenizer::tokenize` emits the WHATWG HTML token stream (`HtmlToken`: Character, StartTag with first-wins attributes and self-closing flag, EndTag, Comment, DOCTYPE with correctness flag) from data/RCDATA/RAWTEXT/script/PLAINTEXT/CDATA states, with named/numeric character references (W3C entity table), `xml_coercion`, and html5lib JSON shapes via `tokenize_json`; verified at 7036/7036 html5lib `tokenizer/*.test` vectors.
- **HTML encoding sniffing and token-stream serializer** (standalone, pure Rust): `moxml::html_encoding::sniff` / `.decode` implement WHATWG HTML encoding sniffing (BOM > transport > 1024-byte meta prescan > windows-1252 default, `lookup` over the WHATWG label table, `encoding_rs` decoding); `moxml::html_serializer::serialize` / `serialize_with_options` / `serialize_with_json_options` render html5lib token streams with quote, whitespace, `inject_meta_charset`, optional-tag and attribute-order options; verified at 75/82 html5lib `encoding/*.dat` vectors (7 legacy vectors expecting a meta tag past the 1024-byte prescan limit match html5lib 1.1 default behavior) and 230/230 html5lib `serializer/*.test` vectors.
- **XSD / RELAX NG / XSLT**: `Schema::compile` / `compile_xsd` / `compile_file` / `compile_set` with named and inline types, content models, attributes, strict/lax/skip wildcards, substitution groups, built-in lexical checks, structured findings (line/column/path), content-model-only checks through `Schema::content_valid` (engine-backed for file/set-compiled schemas, structural for string-compiled; `None` = unknown top-level element); schema compilation enforces the Schema Component Constraints (`xsd_constraints::check_schema`) and exposes XSD version selection through `xsd::SchemaVersion` (`Auto`/`Xsd10`/`Xsd11`, `compile_with_version`/`compile_file_with_version`/`compile_set_with_version`) with XSD 1.1 core constructs (`xs:assert`, `xs:assertion`, `xs:alternative`, `xs:openContent`/`xs:defaultOpenContent`, `xs:override`, `explicitTimezone`); `relaxng::Schema` (source, file, structured/strings errors); `xslt::Stylesheet` (compile, transform to string or Document, top-level params, per-transform custom extension functions through `TransformOptions`/`ExtensionFunction`, typed transform-scoped extension functions through `TypedExtensionFunction`/`TypedExtensionFunctions` with typed arguments/returns, node-set/sequence accessors, focus/`current()`, namespace URI resolution, per-transform state and `xsl:try`-catchable failures, `xsl:result-document` secondary-output collection through `apply_to_string_with_documents` (native engine output-sink capture, including engine-resolved modules and the engine serializer's output properties), base-URI resolution for relative `xsl:include`/`xsl:import`/`document()` and `file://` URIs (libleptris 1.10.44), bounded-memory record-window streaming through `RecordStreamer`, XSLT 3.0 streaming mode through `apply_stream`/`apply_stream_file`/`apply_to_writer` + `StreamOptions`, schema-aware XSLT 3.0 through `SchemaAwareStylesheet`/`CompileOptions`/`validate_source` with `xsl:validate`, schema-element/schema-attribute node tests and typed atomization/casts, and a typed capability report). See [docs/xslt.md](docs/xslt.md), including the SOTA 2027 tracking table (moxml/moxml-rs#111; streaming and schema-aware engine programs #2691/#2692 shipped in engine v1.10.38 — remaining engine gap is typed `element(name, type)` pattern matching (leptris/leptris#2784); upstream items tracked at leptris/leptris#2693).
- **Schematron** (`schematron`): native ISO/IEC 19757-3 validation over the model — no Saxon or XSLT pipeline: `SchematronSchema::parse` / `parse_file` / `validate` / `validate_xml` / `validate_with_options` / `check`, patterns with first-rule-wins, `assert`/`report`, `ns`, `let` variables at schema/phase/pattern/rule scope, phases with `defaultPhase` and `#DEFAULT`/`#ALL`, abstract patterns (`is-a` + `param`) and abstract rules (`extends`), local `include`/`extends href` resolution, `queryBinding` XPath 1.0 (XPath 2.0 bindings refused loudly), structured `Finding` (pattern/rule/assertion/test/message, node path, source span, line/column) and `ValidationSummary`.
- **Unified five-format document model** (`unified`): `UnifiedDocument` / `Format::{Xml, Html, Json, Yaml, Toml}` with one API for `parse` / `parse_bytes` / `parse_auto` (format detection), native `serialize`, documented cross-format projections (`to_xml` / `to_html` / `to_json` / `to_yaml` / `to_toml`, `project`, `to_value` / `from_value` over `UnifiedValue`), queries (`xpath`, RFC 6901 `pointer`, a documented JSONPath subset, and dispatching `query`), `canonicalize` / `canonical_digest` (C14N + SHA-256 for XML/HTML; canonical JSON for JSON/YAML/TOML), and structured `diff` (`Change { path, kind, old, new }`).
- **XML Encryption** (`encryption`, native, non-default `crypto` feature): full W3C XML Encryption 1.1 implementation mirroring moxml-ruby's `Moxml::Encryption`: model/parser/serializer (`EncryptedData`, `EncryptedKey`, `EncryptionMethod`, `CipherData`/`CipherReference`, `KeyInfo` with nested `EncryptedKey`/`AgreementMethod`, `ReferenceList`, `ConcatKDFParams`), AES-128/192/256-GCM and AES-128/192/256-CBC content ciphers, RSA-OAEP (`rsa-oaep-mgf1p`/`rsa-oaep` with `DigestMethod`/MGF1/`OAEPparams`) and RSAES-PKCS1-v1_5 key transport, AES KeyWrap (RFC 3394), ECDH-ES + ConcatKDF + AES KeyWrap (P-256/P-384/P-521), direct ML-KEM-512/768/1024 key transport, caller-resolved `CipherReference` (no network), in-place element encrypt/decrypt (`encrypt_element`/`decrypt_element`), and the `encrypt`/`encrypt_with_rng`/`decrypt`/`decrypt_key` facade with `EncryptOptions`/`DecryptOptions`, key maps and deterministic RNG hooks. Requires `--features crypto`; adds RustCrypto `aes`, `aes-gcm`, `cbc`, `ml-kem`, `ecdh` features on `p256`/`p384`/`p521` and `getrandom` as optional `crypto` dependencies (approved in `moxml/moxml-rs#137`). See [docs/encryption.md](docs/encryption.md).
- **XML Signature** (`signature`, native, non-default `crypto` feature): W3C xmldsig-core model/parser/serializer + sign/verify with RSA PKCS#1 (SHA-1/224/256/384/512), HMAC (with `HMACOutputLength`), ECDSA (P-256/P-384/P-521), DSA (SHA-1/SHA-256), enveloped-signature and base64 transforms, canonicalization transform selection, reference resolution (`""`, `#id`, XPointer), KeyInfo extraction (X509Certificate SPKI, RSA/DSA/EC KeyValue, KeyName map), and PEM/DER/component key loading. Verification is hardened: a transform allowlist (XPath, XSLT, XInclude and extension transforms are refused with `SignatureError::UnsupportedTransform`, never ignored), reference Id uniqueness (`SignatureError::AmbiguousId` on duplicate Ids), reference coverage / wrapping checks (`Coverage { covers_root, unsigned_elements }`; `is_valid()` requires root coverage, `signature_and_references_valid()` is the subtree answer), and explicit per-signature `VerificationCode` outcomes (`valid`, `invalid_signature`, `digest_mismatch`, `missing_reference`, `reference_not_found`, `ambiguous_id`, `unsupported_transform`, `unsupported_algorithm`, `key_unavailable`, `malformed_signature`, `partial_coverage`, `other`). See [docs/signature.md](docs/signature.md).
- **XML Catalogs, XInclude and namespace fixup**: `catalog` — OASIS XML Catalogs 1.1 `Resolver` (`system`, `rewriteSystem`, `systemSuffix`, `public`, `rewriteURI`, `uri`, `uriSuffix`, `delegate*`, `nextCatalog`, `group`, `prefer`, `xml:base`, `XML_CATALOG_FILES`, process-wide fingerprinted cache, typed `CatalogError` reasons, local/no-network/policy posture, host resource loader), `CatalogDocument`/`URIUtils`, `Preprocessor` (external DTD subset/entity resolution) and `Composition` (XSD `include`/`import`/`redefine`/`override` and XSLT `include`/`import` through a catalog, wired into `xsd::CompileOptions`, `xslt::CompileOptions` and `ParseConfig`); `xinclude` (native) — XInclude 1.0 `process`/`process_with_options` and `ParseConfig` activation (`parse="xml"|"text"`, `encoding`, `xpointer` `element()`/`xpointer()`/`xpath()`/`xmlns()`, `xi:fallback`, `xml:base` fixup, namespace fixup, inclusion-loop detection, catalog integration, typed `XIncludeError` reasons); `namespace_fixup` — `markup`/`markup_all`/`markup_for`/`copy`. See [docs/catalog-xinclude.md](docs/catalog-xinclude.md).
- **Formatter, language server and MCP server** (native): `formatter` — the deterministic pretty-printer behind `moxml fmt` (idempotent, `xml:space="preserve"`, mixed content, CDATA/comment/PI placement, optional attribute wrapping/sorting, `--check`); `lsp` — a schema-aware LSP 3.17 server over stdio (`moxml lsp`) publishing well-formedness and XSD/RELAX NG/Schematron diagnostics, with completion, hover, documentSymbol, foldingRange, formatting and quick-fix codeAction; `mcp` — an agent-facing Model Context Protocol (MCP) server over newline-delimited JSON-RPC 2.0 on stdio (`moxml mcp`) exposing parse/format/spans, XSD/RELAX NG/Schematron validation with JSON + SARIF results, XPath, XSLT, C14N, diff, XMLDSig sign/verify, an XSD schema oracle and capability discovery. See [docs/lsp.md](docs/lsp.md), [docs/mcp.md](docs/mcp.md) and [docs/cli.md](docs/cli.md).
- **Utilities**: `XmlEmitter` (canonical escaping/CDATA/declaration/DOCTYPE rendering) and `XmlUtils` (lexical validators and entity encoding).
- **Engine family interface**: `moxml::leptris` / `moxml::yeptris` / `moxml::teptris` re-export the three engine crates intact; `moxml::json` and `moxml::yaml` wrap yeptris-rs and `moxml::toml` wraps teptris-rs; `LeptrisEngine` is the leptris-rs XML/HTML backend.

The Rust runner exercises all seven conformance families (177 cases, schema 5): builtin lexical, XSD regex translation, schema wildcards, entity registry, serialization, C14N and XSD structural.

Non-goals (v1): quick-xml or DOM/xmldom-style alternate XML backends (may join later, only behind the same cross-backend conformance gates).

## Schematron validation

`moxml::schematron` validates documents against ISO/IEC 19757-3 Schematron
schemas natively over the moxml model and its XPath 1.0 engine — no Saxon,
no XSLT pipeline. A schema compiles once and validates any number of
documents, returning structured findings:

```rust
use moxml::document::Document;
use moxml::schematron::{SchematronSchema, ValidateOptions};

let schema = SchematronSchema::parse(br#"
  <schema xmlns="http://purl.oclc.org/dsdl/schematron">
    <phase id="ids-only">
      <active pattern="ids"/>
    </phase>
    <pattern id="ids">
      <rule context="item">
        <let name="id" value="@id"/>
        <assert id="id-unique" role="error"
                test="count(//*[@id = $id]) = 1">
          duplicate id <value-of select="$id"/>
        </assert>
      </rule>
    </pattern>
  </schema>"#).unwrap();

let xml = b"<root>\n  <item id=\"a\"/>\n  <item id=\"a\"/>\n</root>";
let findings = schema.validate_xml(xml).unwrap();
let finding = &findings[0];
assert_eq!(finding.pattern_id.as_deref(), Some("ids"));
assert_eq!(finding.assertion_id.as_deref(), Some("id-unique"));
assert_eq!(finding.role.as_deref(), Some("error"));
assert_eq!(finding.message, "duplicate id a");
assert_eq!(finding.location.path, "/root[1]/item[1]");
assert_eq!(finding.location.line, Some(2));

let doc = Document::parse(b"<root><item id=\"a\"/></root>").unwrap();
assert!(schema.check(&doc).unwrap().valid);
// Explicit phase selection (overrides defaultPhase; #DEFAULT and #ALL are
// recognized, unknown ids error).
let _findings = schema
    .validate_with_options(&doc, &ValidateOptions::with_phase("ids-only"))
    .unwrap();
```

`schematron::Finding` carries the pattern id/title, rule id/context,
assertion id, `role`, `flag`, `test`, rendered message (`sch:name` and
`sch:value-of` expanded), and the matched node's location (XPath-like
path, source byte span, and 1-based line/column from the `validate_xml`
entry points). `ValidationSummary` counts failed assertions and fired
reports; as in ISO Schematron, fired reports are informational and do not
make a document invalid.

Supported vocabulary: `sch:ns` (plus schema-root `xmlns` prefixes),
`sch:pattern` (`id`, `title`, `documents`, `abstract`/`abstract="true"`,
`is-a` + `param`), `sch:phase` (`sch:active`, phase `let`) with
`defaultPhase`, `sch:rule` (`context`, first-rule-wins per pattern per
node, `abstract`), `sch:extends rule` (same-pattern abstract rules,
recursive, cycles rejected), `sch:assert`/`sch:report` (`id`, `test`,
`role`, `flag`, message content with `sch:name`/`sch:value-of`), and
`sch:let` at schema/phase/pattern/rule scope. `queryBinding` accepts the
XPath 1.0 bindings (`xslt`, `xslt1`, `xpath`, `xpath1`) and refuses
`xslt2`/`xpath2`/unknown bindings explicitly. Rule contexts match
elements, attributes, text, comment, processing instructions and the
document node (`/`). `sch:include href` and `sch:extends href` resolve
local fragments relative to the schema file under
`SchematronSchema::parse_file`.

Documented limitations (see the `moxml::schematron` module docs): the
query language is XPath 1.0 (no XPath 2.0 constructs or XSLT functions);
`let` values are scalar (node-set values are bound to their string value);
element-content `sch:let` is refused with an explicit error; non-element
context tests evaluate through a value proxy on the owner/parent element;
`sch:pattern/@documents` is recorded but subordinate documents are not
loaded; findings replace SVRL serialization.

## Command-line interface

The crate ships a `moxml` binary (`src/bin/moxml`, native targets) over
the processing-model faces: `xpath`, `validate`, `c14n`, `digest`,
`diff`, `format`, `fmt`, `lsp`, `mcp` and `verify`. Arguments are parsed
with `std` only (no CLI framework dependency); `-` reads a document from
standard input; usage errors exit `2`, runtime and invalid/unverifiable
results exit `1`.

```sh
moxml xpath '//item/@id' doc.xml                    # XPath 1.0 result, one per line
moxml xpath 'count(//p:para)' --ns p=urn:example doc.xml --json
moxml validate doc.xml --xsd schema.xsd
moxml validate doc.xml --relaxng schema.rng --json
moxml validate doc.xml --schematron rules.sch --phase ids-only
moxml c14n doc.xml --exclusive --with-comments      # canonical XML
moxml digest doc.xml                                # lowercase SHA-256 of C14N
moxml diff before.xml after.xml --json              # structural diff
moxml format doc.xml --indent 4                     # pretty-print
moxml verify signed.xml --key public.pem            # XML Signature verification (requires --features crypto)
moxml mcp --stdio                                   # agent-facing MCP server (JSON-RPC 2.0)
```

`validate` reports structured findings (validator, message, path,
line/column, plus Schematron pattern/rule/assertion/test/kind) and
combines XSD, RELAX NG and Schematron in one run. `xpath --json` emits
node objects (`kind`, `name`, `path`, `value`, `xml`) or JSON scalars;
`diff --json` emits `{ "equal", "changes": [{op, kind, path, name,
before, after}] }`. `moxml mcp` serves deterministic XML tools over the
Model Context Protocol (parse/format/spans, validation with JSON + SARIF,
XPath, XSLT, C14N, diff, XMLDSig sign/verify, XSD schema oracle); see
[docs/mcp.md](docs/mcp.md) and [docs/cli.md](docs/cli.md) for every
command, flag, output shape and exit-code contract.

Migrating from libxml2/libxslt or `xmllint`/`xsltproc`? See
[docs/migration-libxml2.md](docs/migration-libxml2.md) and runnable
`examples/migration_libxml2.rs`. The runtime capability report is
`moxml::capabilities()` (JSON: `cargo run --example capabilities`), the
same 24-key shape every moxml runtime reports; the generated
cross-runtime matrix lives in `moxml-testsuite/tests/capability-matrix.json`.
The feature-by-feature parity audit against moxml-ruby lives in
[docs/parity.md](docs/parity.md).

## Unified five-format document model

`moxml::unified` gives XML, HTML, JSON, YAML and TOML one document model:
parse, serialize, project between formats, query, canonicalize/digest and
diff through the same API. The full projection, query, canonicalization
and diff rules are in [docs/unified-model.md](docs/unified-model.md).

```rust
use moxml::unified::{Format, QueryResult, UnifiedDocument, UnifiedValue};
use moxml::xpath::XPathValue;

let xml = UnifiedDocument::parse(
    Format::Xml,
    r#"<root id="1"><item>a</item><item>b</item></root>"#,
)?;

// Cross-format projection: XML -> JSON (element tree mapping).
let json = xml.project(Format::Json)?;
assert_eq!(
    json.jsonpath("$.root.item[1]")?,
    vec![UnifiedValue::String("b".into())]
);
assert_eq!(
    json.pointer("/root/item/0")?,
    Some(UnifiedValue::String("a".into()))
);

// Unified query dispatch: XPath on XML, JSONPath/Pointer on data formats.
assert_eq!(
    xml.query("count(//item)")?,
    QueryResult::XPath(XPathValue::Number(2.0))
);
assert_eq!(
    json.query("/root/@id")?,
    QueryResult::Pointer(Some(UnifiedValue::String("1".into())))
);

// XML/HTML canonicalize with inclusive C14N; JSON/YAML/TOML with
// canonical JSON, so equal data in any of those three formats digests the
// same (a lowercase SHA-256 hex string).
let yaml = UnifiedDocument::parse(Format::Yaml, "a: 1\nb: [x, y]\n")?;
let toml = UnifiedDocument::parse(Format::Toml, "a = 1\nb = ['x', 'y']\n")?;
assert_eq!(yaml.canonicalize()?, toml.canonicalize()?);
assert_eq!(yaml.canonical_digest()?, toml.canonical_digest()?);

// Structured diff across formats: XML vs its JSON projection.
let projected_xml = json.project(Format::Xml)?;
assert!(xml.diff(&projected_xml)?.is_empty());
```

Key rules and limitations (documented in full in
[docs/unified-model.md](docs/unified-model.md) and the `moxml::unified`
module docs):

- **Projections are lossy and explicit.** JSON/YAML/TOML map through a
  unified value tree (`null`, booleans, exact integers, floats, strings,
  arrays, ordered string-keyed objects). XML/HTML map to an element-tree
  object (`{"root": {"@attr": ..., "@xmlns:p": ..., "#text": ...,
  "child": ...}}` with repeated children as arrays), and back. Comments,
  PIs, mixed-content ordering, CDATA distinction, empty arrays and scalar
  types across XML are documented losses; invalid XML names, unbound
  prefixes, TOML `null` values, non-table TOML roots, out-of-range
  integers and non-finite floats projected to JSON return structured
  errors rather than silently mangling data.
- **Queries**: `xpath(expr, &namespaces)` on XML/HTML; RFC 6901
  `pointer("/a/b/0")` on every format's unified value tree; `jsonpath`
  supports `$`, `.name`, `['name']`, `[n]`, `.*`, `[*]`, `..name`, `..*`;
  `query(expr)` dispatches `$...` to JSONPath for every format, otherwise
  XPath on XML/HTML and JSON Pointer on data formats.
- **Canonical forms**: XML/HTML use inclusive W3C C14N 1.0 (comments
  dropped) + SHA-256, identical to `Document::canonical_digest`. JSON/YAML/
  TOML use a moxml-defined canonical JSON form (JCS-shaped: UTF-16 key
  sorting, minimal escaping, ECMAScript-style shortest numbers, exact
  integers, no non-finite floats), so equivalent data in those three
  formats digest identically; XML ⇄ data digest equality is not claimed
  because the projection is lossy.
- **Diff**: XML/HTML pairs compare element trees with XPath-like paths
  (`/root[1]/a[1]`, `/root[1]/@id`, `/root[1]/text()[1]`); every other
  pair compares unified value trees with JSON Pointer paths. Changes are
  `Added` / `Removed` / `Changed` with `old` and `new` unified values.

## Feature combinations

`default` = `["wasm-bindings", "strict-admission"]`.

| Consumer | Cargo features | Dependency path |
|---|---|---|
| Default native / wasm32 | `default` | model + document (ReferenceEngine XML) + strict wildcard admission (quick-xml); `wasm-bindings` exports the standalone JS faces on wasm32 |
| Embedded WASM library (no JS exports) | `default-features = false` | model + document XML; no `wasm-bindgen`/`js-sys`, no quick-xml |
| Embedded native engine (XML/HTML/YAML/JSON/TOML via leptris-rs/yeptris-rs/teptris-rs) | `default-features = false` | engine family native; **no quick-xml**, no `wasm-bindgen`/`js-sys` |
| Embedded native engine + strict admission | `default-features = false, features = ["strict-admission"]` | adds the quick-xml strict-admission face |
| Standalone JS model faces (wasm32) | `default` or `features = ["wasm-bindings"]` | `wasm-bindgen`/`js-sys` + strict-admission |
| XML Signature / XAdES / XML Encryption (native) | `features = ["crypto"]` | adds the optional RustCrypto stack (`base64`, `dsa`, `hmac`, `p256`/`p384`/`p521` with `ecdh`, `rsa`, `rsa-sha1`, `sha1`, `sha3`, `aes`, `aes-gcm`, `cbc`, `getrandom`, `ml-kem`, `ml-dsa`, `slh-dsa`); raises the MSRV to Rust 1.87 |

- On native targets the engine family is unconditional: `leptris-rs` (vendored engine build) backs `LeptrisEngine` and the HTML face (`Document::parse_html`, `parse_html4`, `parse_html_with`, `to_html`, `to_html_with`); `yeptris-rs` (vendored) backs `moxml::json` and `moxml::yaml`; `teptris-rs` (vendored) backs `moxml::toml`. The legacy `leptris-engine` feature name remains accepted as an alias.
- `strict-admission` is the only face that uses quick-xml. Embedded production
  builds that do not need it should leave it off (the engine-family native
  build without `strict-admission` carries no quick-xml dependency at all).
- `wasm-bindings` implies `strict-admission` because the wasm face exports
  `strict_admission_findings`.
- `crypto` is **not** in the default feature set. XML Signature (`moxml::signature`),
  XAdES, XML Encryption (`moxml::encryption`), the CLI `verify` command and the
  MCP `sign_xml` / `verify_signature` tools require `--features crypto`. The
  default build is Rust 1.85 MSRV-compatible (`resolver = "3"` selects
  1.85-compatible dependency versions); `crypto` raises the MSRV to Rust 1.87
  because `rsa` 0.10, `ml-dsa` and `slh-dsa` require it. The capability report
  reports `signature: false` without `crypto`.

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

## Streaming pipeline

`moxml::pipeline` drives a sync `std::io::Read` through an incremental
XML scanner into composable `EventSink` stages without ever holding the
document. Every pipeline-owned buffer is accounted against
`PipelineConfig::max_buffer_bytes` (default 1 MiB) and reported in
`PipelineStats::peak_buffered_bytes`; exceeding the cap fails with
`PipelineError::BufferLimit`.

```rust
use moxml::pipeline::{C14nSink, Pipeline, Selector};

let xml = br#"<catalog xmlns="urn:c"><item id="1">one</item><item id="2">two</item></catalog>"#;

// Streaming canonical digest (no document materialized).
let (digest, stats) = Pipeline::new()
    .with_chunk_size(64 * 1024)
    .with_max_buffer_bytes(256 * 1024)
    .digest(&xml[..])?;
assert_eq!(stats.bytes_in, xml.len() as u64);

// Streaming canonical bytes to any writer.
let mut out = Vec::new();
Pipeline::new().canonicalize(&xml[..], &mut out)?;

// Streaming records for matched subtrees (post-order MaterializedRecord,
// depths relative to each matched root).
let selector = Selector::parse("//item")?;
Pipeline::new().select_records(&xml[..], &selector, |record| {
    let _ = record;
})?;

// Filter stage composed with any downstream stage.
let selector = Selector::parse("/catalog/item")?;
let mut out = Vec::new();
let (sink, _stats) = Pipeline::new().filter(
    &xml[..],
    &selector,
    C14nSink::new(&mut out, false),
)?;
let _ = sink;
```

Bounded-memory matrix:

| stage | memory | bounded by |
|---|---|---|
| scanner / `Pipeline::run` | bounded | `chunk_size` + `max_buffer_bytes` (one token must fit) |
| `C14nSink` / `DigestWriter` / `Pipeline::digest` / `canonicalize` | bounded | nesting depth + namespace scope + fixed output staging buffer; text streams un-buffered |
| `RecordSink` / `Pipeline::materialize` | bounded (record-windowed) | open-element frames + coalesced text node <= `max_buffer_bytes` |
| `FilterSink` / `Pipeline::select_records` | bounded | wrapped sink + selector state |
| XML Signature verification, XSD validation | not streaming | require a whole DOM (`signature`, `xsd` modules) |

`Selector` is a documented streaming subset of XPath: optional leading
`/` or `//`, then `/`- or `//`-separated steps of `*`, `prefix:local`
(lexical match) or `local` (local-name match). Predicates, axes,
functions and namespace-URI resolution are rejected at parse time; full
XPath 1.0 evaluation needs a materialized document (`moxml::xpath`).
`FilterSink` forwards outermost matches and preserves path, depth and
in-scope namespace scope, so `RecordSink` matches
`Document::materialize_node` and `C14nSink` matches
`c14n::canonicalize_node` for each matched element.

Benchmark harness: `cargo run --release --example streaming_bench --
--size 100000000` streams a procedurally generated 100 MB catalog and
reports throughput and peak memory per stage. Measured on Apple M1 Max
(`rustc 1.98.0`, release, default config): `digest` 92.5 MB/s,
`canonicalize` 125.5 MB/s, `materialize` 149.8 MB/s, `select_records`
142.3 MB/s; `peak_buffered_bytes` 140,811 (`digest`/`canonicalize`) and
132,925/132,854 (`materialize`/`select_records`); peak RSS 2.5–4.6 MB.
CI runs a 25 MB `--ci` assertion (`peak_buffered_bytes <=
max_buffer_bytes`, heap delta <= 32 MiB, RSS <= 128 MiB; no timing
assertions). Peak buffers are independent of input size (debug tests:
5.58 MB and 55.8 MB catalogs both `digest` at 140,811; 1.1 MB and
10.0 MB both `materialize` at 132,921). See
[docs/streaming-pipeline.md](docs/streaming-pipeline.md) for the full
results table, parser semantics, error taxonomy and memory matrix.

## Supply chain

- The security and assurance model — safe defaults, resource limits, the audited `unsafe` FFI inventory, dependency policy and verification gates — is documented in [docs/security-assurance.md](docs/security-assurance.md) and enforced by `scripts/check-assurance.sh` in CI.
- Releases publish to crates.io through GitHub OIDC (`rust-lang/crates-io-auth-action@v1` in `.github/workflows/release.yml`); no long-lived registry token is stored. GitHub releases also carry a source archive, `SHA256SUMS`, and a build-provenance attestation (`actions/attest-build-provenance`) generated by the release workflow.
- `.github/workflows/sbom.yml` generates a CycloneDX SBOM (`sbom.cdx.json`, Syft) weekly, on demand and on releases, uploads it as the `sbom-cyclonedx` workflow artifact and attaches it to GitHub releases.
- `.github/workflows/scorecard.yml` runs OpenSSF Scorecard weekly and on default-branch pushes, publishes results to [api.scorecard.dev](https://scorecard.dev/viewer/?uri=github.com/moxml/moxml-rs) and uploads SARIF to GitHub code scanning.
- `.github/workflows/coverage.yml` measures Rust line/region coverage with `cargo-llvm-cov` and uploads `lcov.info` plus a text summary as the `rust-coverage` artifact; deterministic invariant/property tests live in `tests/invariants.rs`.
- The full supply-chain story and reporting policy are in [moxml/moxml-ruby SECURITY.md](https://github.com/moxml/moxml-ruby/blob/main/SECURITY.md).
- Continuous defect-finding gates — cargo-fuzz targets (`fuzz/`, 8 targets), the differential oracle harness against libxml2/expat (`differential/`, with `dispositions.tsv`), and the ASan/UBSan/TSan sanitizer workflows — are documented in [docs/security-testing.md](docs/security-testing.md).
- The libxml2-compatible C ABI migration lane is scoped and implemented in [moxml/moxml-c](https://github.com/moxml/moxml-c) (see moxml/moxml-c#1 and moxml/moxml-rs#87 for the decision record and compatibility subset).

## Source spans and diagnostics

Positions are 1-based: `line` splits on `\n` and `column` counts
Unicode scalar values from the line start; byte offsets and spans are
half-open ranges into the bytes passed to the parser (a leading UTF-8
BOM counts as input bytes). Missing engine data is `None`, never a
guessed placeholder.

```rust
use moxml::document::{line_column, Document};
use moxml::xsd::Schema;

let source = b"<a>\n  <b>\n</a>";
match Document::parse(source) {
    Err(e) => {
        assert_eq!(e.offset(), Some(13));
        assert_eq!(e.line_column(source), Some((3, 4)));
    }
    Ok(_) => unreachable!(),
}
assert_eq!(line_column(source, 6), (2, 3));

// XSD structural findings carry the offending element's byte span;
// validate_xml fills line/column from span.start.
let schema = Schema::compile(xsd_source)?;
for finding in schema.validate_xml("<note>\n  <wrong/>\n</note>")? {
    let _ = (finding.line, finding.column, finding.path, finding.span);
}

// XSD version selection: Auto follows vc:minVersion / @version; Xsd10
// and Xsd11 pin the version the compile gate and Schema::version use.
use moxml::xsd::SchemaVersion;
let schema11 = Schema::compile_with_version(xsd11_source, SchemaVersion::Xsd11)?;
assert_eq!(schema11.version(), "1.1");
let parsed = SchemaVersion::parse("auto")?;
let _ = (parsed, schema11);
```

- `moxml::document::line_column(source, offset)` — the shared 1-based
  helper (same contract as the Python, Ruby and TypeScript tiers).
- `Error::Malformed { at, message }` keeps its shape and Display text;
  `Error::offset()` returns the byte offset and
  `Error::line_column(source)` the 1-based position for malformed
  input (`None` for non-positional errors such as `DoctypeForbidden`).
- `ParseDiagnostic` (recover mode) carries `at`, `line` and `column`
  (`line`/`column` are `None` when the diagnostic is not positional).
- `xsd::ValidationError` carries `message`, `line`, `column`, `path`
  and `span` (the offending element's byte range for structural
  findings); `Schema::validate_xml` fills `line`/`column` from
  `span.start`. Native-engine findings carry `line`/`column` where the
  engine reports them.
- `schematron::Location` carries `path`, `span`, `line`, `column`
  (populated by the `validate_xml` entry points).
- Node spans: `Document::node_span`, `node_source_span`,
  `start_tag_span`, `end_tag_span`, `attribute_spans`,
  `attribute_value_span`; `ElementRow::span` and
  `ElementRow::attribute_spans`.

Cross-runtime capability matrix (1-based line/column; byte spans are
half-open ranges into the bytes passed to the parser):

| Location face | moxml-rs | moxml-py | moxml-ruby | moxml-ts |
|---|---|---|---|---|
| Parse error line/column | `Error::line_column(source)` | `MoxmlError.line` / `.column` | `ParseError#line` / `#column` where engine reports | `ParseError.line` / `.column` |
| Parse error byte offset | `Error::offset()` | `MoxmlError.offset` | `ParseError#offset` where engine reports | `ParseError.offset` |
| Recover diagnostics | `ParseDiagnostic.line` / `.column` | — | `parse_diagnostics` entries with `:line` / `:column` where engine reports | — |
| Node full byte spans | `Document::node_span` / `node_source_span` / `attribute_spans`; `ElementRow.span` | `Document.node_span` / `node_source_span` / `attribute_spans`; `element_rows()` `span` / `attribute_spans` | `Node#source_span` nil (`source_spans: false` capability gate) | not exposed |
| Node start byte offset | `Document::start_tag_span` | `Document.start_tag_span` | `Node#byte_offset` (leptris only) | not exposed |
| Validation findings | XSD `line`/`column`/`path`/`span`; Schematron `location`; RELAX NG `line`/`column` | XSD/RELAX NG/Schematron dicts `line`/`column`/`path` | XSD `line`/`column`/`path` where engine reports | `Schema.validate` returns string rows only |

## Runtime capability report

`moxml::capabilities()` returns the faces this build serves as
`(capability name, served)` pairs in `CAPABILITY_KEYS` order — the same
key set every moxml runtime reports (`parse`, `dom`, `xpath`, `xpath2`,
`css`, `xsd`, `xsd_set`, `relaxng`, `schematron`, `xslt`, `c14n`,
`streaming`, `digest`, `html`, `signature`, `source_spans`,
`parse_error_positions`, `recover_diagnostics`, `untrusted_profile`,
`data_plane_rows`, `unified`, `yaml`, `json`, `toml`). Native builds serve
every face when built with `--features crypto`; default native builds report
`signature: false` and wasm builds report the native-gated faces as `false`.

Cross-runtime feature matrix (moxml#922):

| Face | moxml-rs | moxml-py | moxml-ruby | moxml-ts |
|---|---|---|---|---|
| XPath 1.0 evaluation | `Document::xpath` / `XPathEvaluator` | `Document.xpath` / `xpath()` | `Document#xpath` | `Document.xpath` / `xpathTyped` |
| XPath 2.0 / 3.1 lane | `xpath2::evaluate*` / `XPath2Item` / `XPath2SequenceItem` (#135, #136) | gap | `Moxml::XPath2` (#897) | gap |
| CSS selectors | `at_css` / `css` | `Document.css` / `css_to_xpath` | `Moxml::Css` / `#at_css` | `cssToXPath` / `querySelector` |
| XSD validation | `xsd::Schema` | `XsdSchema` / `xsd_validate` | `Context#xsd` / `Moxml::XSD` | `compileXsd` / `Schema` |
| XSD schema sets | `Schema::compile_set` | `XsdSchema.from_set` / `from_file` | `Context#xsd_set` / `xsd_file` | `compileXsdSet` |
| RELAX NG | `relaxng::Schema` | `RelaxNgSchema` / `relaxng_validate` / `from_file` | `Context#relaxng` | gap (wasm export) |
| ISO Schematron | `schematron::SchematronSchema` | `SchematronSchema` / `schematron_validate` | gap | gap |
| Streaming C14N + digest | `pipeline::Pipeline` | `Streaming.canonicalize` / `Streaming.digest` | `Moxml::Streaming` (#894) | gap |
| HTML5 parse | `Document::parse_html` | `parse_html` | `Context#parse_html` | `parseHtml` (engine tier) |
| Source spans | `Document::node_span` etc. | `Document.node_span` etc. | gap (`source_spans: false`) | gap |
| Parse error positions | `Error::line_column` | `MoxmlError.line` / `.column` / `.offset` | `ParseError#line` etc. | `ParseError.line` / `.column` / `.offset` |
| Recover diagnostics | `ParseDiagnostic` | gap | `parse_diagnostics` | gap |
| Untrusted-document profile | `ParserPolicy` | `parse(..., allow_doctype, max_entity_expansion, max_depth)` | `ParsePolicy` (#896) | `parse(xml, options)` (#64/#68) |
| XML Signature | `signature::*` (#72) | `sign_xml` / `verify_signature` / `Key` | `Moxml::Signature` | gap |
| XSLT | `xslt::Stylesheet` + `ExtensionFunctions` + `TypedExtensionFunctions` + native result-document output-sink collection + `RecordStreamer` + `SchemaAwareStylesheet` | `Stylesheet` / `xslt_transform` / `ExtensionFunction` / `xslt_stream_records` | `Context#xslt` / `Moxml::XSLT::RecordStreamer` | `Stylesheet` / `xsltTransform` / `ExtensionFunctionTable` / streaming / schema-aware validation over the leptris-rs wasm bundle (`moxml-ts#88`); record-window streaming native-only |
| Runtime capability report | `moxml::capabilities()` | `moxml.capabilities()` | `Moxml.capabilities()` | `capabilities()` |
| Data plane rows | `Document::element_rows` | `Document.element_rows()` | gap (`data_plane_rows: false`) | `Document.elementRows()` |

## Roadmap

See [docs/architecture.md](docs/architecture.md) for the layered architecture and phased plan (shared across moxml, moxml-rs, moxml-ts).

## Team

Permissions mirror [moxml/moxml-ruby](https://github.com/moxml/moxml-ruby) (staff admin; developers/ci/editors push). All changes via PRs.
