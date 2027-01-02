# moxml-ruby → moxml-rs feature-parity audit

Issue: `moxml/moxml-rs#130`.

Baseline: moxml-ruby `0.6.98` (`origin/main` at `9de321ee`, `lib/moxml.rb`
autoloads + `lib/moxml/**`) compared against moxml-rs `0.1.29`
(`origin/main` at `82ef66d` unless noted) plus the parity PRs listed below.

Status legend:

- **present** — the Rust face exists with equivalent public semantics and
  tests.
- **partial** — the face exists with documented differences/limits.
- **missing** — no Rust face yet.
- **blocked** — the Rust facade/model exists, but the implementation is
  blocked on an upstream engine or dependency decision (the Ruby side is
  blocked on the same engine).
- **n/a** — Ruby-runtime-specific (Ractor/FFI adapter/magnus shim) or a
  Rust-only extra that has no Ruby counterpart.

Note: `#128` (borrowed text/attribute accessors) and `#129` (streaming push XML writer) are additional Rust host-binding performance APIs with no Ruby counterpart; they are not parity gaps.

Parity PRs opened for this audit:

| PR | Scope |
|---|---|
| `moxml/moxml-rs#131` | `moxml::catalog` (OASIS XML Catalogs 1.1), `moxml::xinclude` (XInclude 1.0), `moxml::namespace_fixup` |
| `moxml/moxml-rs#132` | schema-aware XSLT 3.0, XSLT 3.0 streaming mode, `apply`/`apply_with_params` aliases, XSLT capability report |
| `moxml/moxml-rs#135` | moxml::xpath2 lane (XPath 2.0/3.1) and xpath2: true capability |
| `moxml/moxml-rs#141` | this parity audit document |
| `moxml/moxml-rs#142` | XML Encryption 1.1 model/parser/serializer + RSA-OAEP/RSAES-PKCS1-v1_5 key transport (existing `rsa` 0.10 dependency only) |
| `moxml/moxml-rs#161` (issue `#137`) | XML Encryption 1.1 completion: AES-GCM/CBC content ciphers, AES KeyWrap, ECDH-ES/ConcatKDF, direct ML-KEM, CipherReference, element in-place encrypt/decrypt, `EncryptOptions`/`DecryptOptions` facade (new deps: `aes`, `aes-gcm`, `cbc`, `ml-kem`, `getrandom`, `ecdh` feature on `p256`/`p384`/`p521`) |

Follow-up issues for the remaining deltas: `#136` (XPath2 typed values)
and the `#130` audit notes. `#137` (XML Encryption 1.1 completion),
`#138` (XAdES), `#139` (XSLT surface completion), `#140` (catalog
integration/loader) have landed.

### XPath2 / XSLT2 lane design context (`#897`)

moxml-ruby's XPath 2.0/3.1 and XSLT 2.0/3.0 lanes are **pure-Ruby
reference engines** (`Moxml::XPath2`, `Moxml::XSLT2`, #897) that run on
every adapter with typed Ruby exports. moxml-rs does not have a pure-Rust
reference implementation of those two lanes; its lane is the engine's
XPath 3.1 evaluator plus libleptris's engine-backed XSLT processor, with
the value-model and surface deltas below. Options for closing the
remaining gap:

1. **Upstream engine result API (`#136`)**: libleptris 1.10.44 /
   leptris 1.10.47 added the typed result view, function-item
   introspection, injected evaluation clock/timezone and base-URI
   resolution for relative `xsl:include`/`xsl:import`/`document()`, plus
   the native `xsl:result-document` output-sink registry; libleptris
   1.10.45 / leptris 1.10.48 added sequence-valued external variables
   (`LeptrisXPathSeq` / `leptris_xpath_variable_set_sequence`) and the
   `LEPTRIS_XPATH_20`/`_30` grammar selectors (moxml-rs now binds all of
   these). The lane side decodes top-level/sequence typed atoms,
   maps/arrays, function items, map keys, document base URI functions
   and `current_datetime`, binds sequence-valued external variables and
   passes the 2.0/3.0/3.1 selector to the engine versioned entry point
   alongside its lexical construct gate. Remaining engine gaps (map leaf
   typed atoms, numeric subtype collapse, untyped `implicit-timezone()`,
   runtime `map:*`/`array:*` lexical gating) are listed in
   `docs/xpath2.md`.
2. **Pure-Rust reference lane**: port the Ruby XPath2/XSLT2 engine subset
   to Rust (large; would give wasm parity and typed exports, but duplicates
   engine logic).
3. **Keep the engine-backed lane with documented limits**: current state;
   `moxml::xpath2` reports `xpath2: true` for expression evaluation while
   `docs/xpath2.md` records the typed-value delta; XSLT 2.0/3.0 runs
   engine-backed on native targets with the streaming/schema-aware faces
   from #132.

## 1. Core document model and parsing

| moxml-ruby face (module/lib) | moxml-rs face | Status | Notes |
|---|---|---|---|
| `Document`, `Element`, `Text`, `Cdata`, `Comment`, `Attribute`, `ProcessingInstruction`, `Declaration`, `Namespace`, `Doctype`, `EntityReference` | `document::{Document, NodeId, QName, Attribute, NamespaceDecl, Declaration, Doctype, NodeKind}` + arena methods | present | Flat `NodeId` arena instead of Ruby wrapper objects; all node operations, traversal, attributes/namespaces, mutation, prolog/epilog, declaration/DOCTYPE, entity references, fragments (`parse_fragment`/`append_fragment`/`Fragment`). |
| `Document` parse options (strict/recover, base_uri, `ParsePolicy`/`StrictWF`, entity modes, `huge`) | `Document::parse`, `parse_with(ParserPolicy)`, `parse_with_config(ParseConfig) { allow_doctype, max_entity_expansion, max_depth, base_uri, strict, entity_mode, huge, entities, allow_external_references }`, `parse_diagnostics`, `parse_with_text_recovery` | present | Safe defaults (DOCTYPE rejected, external entities never resolved, depth/entity limits). |
| `Builder`, `DocumentBuilder` | `builder::Builder` (document + fragment modes), `Document::build(ElementSpec)`, `ElementSpec` | present | |
| `Context`, `Config`, `with_config` | `ParseConfig`/`ParserPolicy` per call; `engine_registry` env override (`MOXML_ENGINE_XML`); no global mutable config | n/a | Rust passes explicit config; global Ruby configuration has no equivalent (by design). |
| `Node`, `Wrappers`, `NodeSet`, `LazyNodeSet`, `LazyBulkRows` | `NodeId` + `ElementRow`/`ContentRow`/`Document::element_rows`, `xpath::XPathValue::NodeSet`, `lsp/scan` | present | Rust uses typed handles/results, not Ruby wrapper classes; element-rows data plane is the Rust-native bulk contract (`data_plane_rows: true`). |
| `Materializer`, `Plan`, `StructPlan` | `materializer::{materialize, MaterializedRecord}`, `plan::{Plan, StructPlan}` | present | |
| `Reader`, `SAX` (`Handler`, block/element handlers) | `reader::{Reader, iterparse, IterparseMode, iterparse_collect}`, `sax::{Handler, parse, parse_events, SaxEvent}` | present | |
| `Streaming` (`ChunkReader`, `C14nWriter`) | `pipeline` (bounded-memory incremental scanner, `C14nSink`, `DigestWriter`, `RecordSink`, `FilterSink`, `Selector`), `Document::canonicalize*` | present | |
| `HtmlFragment`, `HtmlFragmentContext`, `HtmlEncoding`, `HtmlSerializer`, `HtmlTokenizer`, `HtmlScripting` | `document/html_fragment.rs` (`HtmlFragment`, `parse_html_fragment*`), `html_encoding::{sniff, decode}`, `html_serializer::{serialize*}`, `html_tokenizer::tokenize`, `document/html_scripting.rs`, `Document::parse_html*`/`to_html*`/`to_xhtml*` | present | |
| `XmlUtils`, `XmlEmitter` | `xml_utils` (lexical validators/entity encoding), `xml_emitter::XmlEmitter` | present | |
| `Entity`, `EntityRegistry`, `Entity::Reference`, `Entity::Restorer` | `entity_registry`, `document::{EntityMode, entities}`, entity-reference nodes | present | External entities intentionally never resolved (safe posture). |
| `Reference` (parser/normalizer/writer) | `reference::{parse, element_names, ...}`, `Document::parse`/`to_xml` | present | |
| Source spans (`Node#source_span`, `byte_offset`) | `Document::{node_span, node_source_span, start_tag_span, end_tag_span, attribute_spans, attribute_value_span}`, `ElementRow.span` | present | Ruby reports `source_spans: false` by explicit decision; Rust serves full spans (`source_spans: true`). |
| Recover diagnostics / parse-error positions | `ParseConfig { strict: false }`, `ParseDiagnostic`, `Error::{offset, line_column}` | present | |
| `StrictWF`, `ParsePolicy` / `Guard` | `strict_admission`, `ParserPolicy`, `Error` taxonomy | present | |
| `Diagnostics` / `Precono` profile + channels (`Diagnostics.profile`, `.channels`) | — | missing | No Rust Precono provider profile/channel face. Low priority; not referenced by #130's named gaps. |
| `VersionCompare` | crate version / `engine_registry::parse_version` (internal) | partial | No public version-comparison helper; not part of the document model. |
| `RactorLocal`, `Thread safety` | Rust `Send`/`Sync` types; no Ractor equivalent | n/a | Ruby-only concurrency model. |
| `NativeAttachment`, `Native`, `Adapter*`, `Context#adapter` | `Document` arena + `engine_registry` (engine selection/env/ABI/capability manifests) | n/a/partial | Ruby adapter/magnus plumbing is runtime-specific; moxml-ruby#1016 wires the native lane. moxml-rs `engine_registry` covers engine selection. |
| `SerializationCases`, `C14nCases`, `IdentityCases`, `XsdStructuralCases` | conformance data under `tests/data/` + `tests/*` runners (`conformance.rs`, `ruby_parity.rs`, `custom` etc.) | n/a | Ruby public test-case constants; equivalent corpora are test fixtures in Rust, not public API. |

## 2. Query, transform and canonicalization

| moxml-ruby face | moxml-rs face | Status | Notes |
|---|---|---|---|
| `XPath` (XPath 1.0), `XPath::Engine`, `XPath::Compiler`, cache | `xpath::{evaluate, evaluate_from, evaluate_with_variables, evaluate_with_functions, XPathEvaluator, XPathValue, XPathNode, XPathVariable}`, `Document::xpath*` | present | Namespaces, variables, extension functions, cached `XPathEvaluator`; C engine lanes. |
| `XPath2` (XPath 2.0/3.1), `XPath.evaluate(..., version: 2.0)` | `xpath2::{evaluate, evaluate_sequence, evaluate_from*, evaluate_with_variables, evaluate_with_sequence_variables, evaluate_with_options, XPath2Result, XPath2Item, XPath2Function, XPath2FunctionKind, XPath2Atom, XPath2AtomKind, XPath2Options, XPath2CurrentDateTime, XPath2Sequence, XPath2SequenceItem, XPathVersion}`, capability `xpath2: true` (PR #135, #136) | partial | Engine-evaluated XPath 3.1 expression lane, not a pure-Rust port of the Ruby reference lane (`#897` design context above). Served: sequences, FLWOR, quantified/conditional, comparisons, constructors, function library, maps/arrays, extension functions, URI functions against the document base URI; leptris 1.10.47 bindings add typed result items (single and top-level sequence members: booleans, numbers, strings, typed atoms date/dateTime/time/duration/QName/binary, map/array/sequence carriers, map key lexical decoding), engine function-item introspection (`bound_values()` and `raw_carrier()`), injected `current_datetime`/timezone, and lexical version enforcement for 2.0/3.0/3.1; leptris 1.10.48 bindings add sequence-valued external variables (`XPath2SequenceItem`/`XPath2Sequence` via `LeptrisXPathSeq` / `leptris_xpath_variable_set_sequence`: strings, typed strings/atoms, booleans, integers, doubles, source-document nodes, raw carriers, mapped maps/arrays/function items/nested sequences, binding replacement and error cleanup) and engine 2.0/3.0/3.1 grammar selectors (`LEPTRIS_XPATH_20`/`_30`/`_31`, rejecting 3.0+ at 2.0 and 3.1+/4.0 string templates at 3.0). Remaining engine-boundary gaps: scalar map leaf typed atoms and parse-json numeric leaves, numeric subtype collapse to `Number(f64)`, untyped `implicit-timezone()`, and runtime `map:*`/`array:*` lexical gating — tracked in `#136` and `docs/xpath2.md`; the capability reports lane presence, not full typed parity. |
| `Css` | `css::{to_xpath, ...}`, `Document::css*`, `at_css` | present | |
| `XSLT` 1.0 native engine surface (`Stylesheet`, params, apply/apply_to/apply_to_string, `supported?`) | `xslt::{Stylesheet, supported, capabilities, TransformOptions, ExtensionFunction(s), TypedExtensionFunction(s), Arity, ExtensionError}`, `apply/apply_with_params/apply_to*/apply_to_string*`, `apply_to_string_with_documents`, `apply_to_string_with_typed_functions`, `apply_with_typed_functions` (PR #132 adds aliases; #139 adds typed/result-document faces) | present | Engine-backed XSLT 1.0–3.0; params, per-transform string and typed extension functions, `xsl:result-document` secondary-output collection (`href => serialized`) over the engine's native catch-all output-sink registry (libleptris 1.10.44 / #2760: AVT hrefs, merged output properties, native serializer incl. cdata-section-elements/item-separator, engine- and moxml-resolved modules, no file writes), `RecordStreamer` (forwards string and typed functions); `CompileOptions::base_uri`/`catalog` resolve relative `xsl:include`/`xsl:import`, `schema-location` and (libleptris 1.10.44 / #2762) relative `document()` hrefs and `file://` URIs; Document base URIs drive `base-uri()`/`document-uri()`/`static-base-uri()`; `document()` still does not consult the catalog — see `docs/xslt.md`. |
| `XSLT` XSLT 2.0/3.0 pure-Ruby lane (`XSLT2`, `XSLT.compile`) | Engine-backed `xslt::Stylesheet` evaluates XSLT 2.0/3.0 stylesheets (probed: `sum`, `string-join`, FLWOR; tests); `apply_to_string_with_documents` collects `xsl:result-document` outputs | partial | No pure-Rust XSLT2 lane (`#897` design context above): `moxml::xslt` is native-only (no engine in the moxml-rs wasm bundle), whereas Ruby's pure-Ruby lane runs on every adapter; engine supports XSLT 2.0/3.0 semantics through libleptris. Wasm XSLT is served by the engine wasm bundle and bound by moxml-ts (`moxml-ts#88`). Result-document capture uses the engine's native output-sink registry (engine- and moxml-resolved modules included; native serializer output properties; `apply_stream*`/`RecordStreamer` do not collect secondary documents), documented in `docs/xslt.md`. |
| `XSLT` extension functions (typed/focus/state in Ruby pure lane) | `extension::{ExtensionFunction, ExtensionFunctions, TypedExtensionFunction, TypedExtensionFunctions, FunctionCall, FunctionValue, FunctionNode, FunctionArgKind, FunctionNodeKind, Arity, ExtensionError}` | present | String-valued `leptris_xpath_register_function` callbacks plus typed XSLT transform-scoped callbacks via `leptris_xslt_register_function_ex`: typed args/returns, node-set/sequence accessors, focus/`current()`, namespace URI resolution, per-transform state, `xsl:try`-catchable coded failures; engine limits (sequence carrier representation, no typed XPath face) documented in `docs/xslt.md`. |
| `XSLT::RecordStreamer` | `xslt::{RecordStreamer, RecordStreamResult, RecordStreamError}`, `Stylesheet::stream_records` | present | |
| XSLT schema-aware (`SchemaAwareStylesheet` contract in Ruby docs; no Ruby class implementation) | `xslt::{SchemaAwareStylesheet, CompileOptions, SchemaResolver, ValidationMode, StreamOptions}`, `Stylesheet::{compile_with_options, compile_file_with_options, is_schema_aware, validate_source*, into_schema_aware}`, `capabilities().schema_aware == true` (PR #132; #139 schema follow-ups) | present | Engine-backed `xsl:import-schema` (inline/schema-location/resolver), strict/lax validation, XSD 1.1 dialect flag; `xsl:validate` instruction (incl. local element/attribute declarations), schema-element/schema-attribute node tests and template patterns, typed `data()`/`instance of`/`cast as`/`castable as`, `xsl:mode typed="strict"` (XTTE0590) — engine #2692 closed in engine v1.10.38. Remaining engine gap: typed `element(name, type)`/`attribute(name, type)` matching (engine checks name/kind only; `element(name, type)` in a template pattern reports `Unknown function: element`) tracked at leptris/leptris#2784 and documented in `docs/xslt.md`. |
| XSLT 3.0 streaming mode (`xsl:mode streamable`) | `Stylesheet::{apply_stream, apply_stream_file, apply_to_writer, check_streamable}`, `StreamOptions`, `capabilities().streaming_mode == true` (PR #132) | present | Engine pull-parser streaming walker; grounded-expression `XTSE3430` diagnostics; sink error containment. Core XSLT 3.0 streaming subset complete in engine v1.10.38 (#2691 closed): `xsl:stream`/`xsl:source-document`, postfix `copy-of`/`snapshot`, accumulators and streaming `xsl:output` serialization (html/text/XML declaration/encoding, cdata-section-elements, character maps). |
| `C14n`, `C14n::Processor`, exclusive/inclusive 1.0/1.1, `C14n::Writer` | `c14n::{canonicalize, canonical_digest, canonicalize_exclusive, ...}`, `c14n_extra::{canonicalize_with_algorithm, C14nAlgorithm, C14nOptions, canonicalize_subset, canonicalize_node, equivalent, same_canonical_form, SubsetOptions, SubsetItem}`, `Document::canonicalize*`/`canonical_digest*` | present | Inclusive 1.0/1.1, exclusive 1.0, with-comments, subset/node canonicalization, equivalence, SHA-256 digest. |
| `Streaming::C14nWriter`, chunked digest | `pipeline::{C14nSink, DigestWriter, PipelineStats, ...}`, `examples/streaming_bench.rs` | present | Bounded-memory streaming C14N/digest. |

## 3. Schemas, validation and introspection

| moxml-ruby face | moxml-rs face | Status | Notes |
|---|---|---|---|
| `XSD` (`Schema::compile`, 1.0/1.1, schema sets, `BuiltinLexical`, `SchemaRules`/`SchemaCheck`) | `xsd::{Schema, SchemaVersion, compile_xsd, ValidationError, ElementModel, ...}`, `xsd_constraints::check_schema`, `lexical::valid`, `xsd_regex`, `wildcard`, `strict_admission` | present | Includes XSD 1.1 core constructs (`xs:assert`, `xs:alternative`, `xs:openContent`, `xs:override`, `explicitTimezone`), version selection, schema-component constraints, structured findings. |
| `RelaxNG` | `relaxng::{Schema, RelaxNgError, supported}` | present | Engine-backed compile/validate, source/file, structured errors. |
| `Schematron` (`compiler`, `evaluator`, `schema`) | `schematron::{SchematronSchema, Finding, ValidationSummary, ValidateOptions, QueryBinding, PatternInfo, PhaseInfo}` | present | Native ISO/IEC 19757-3 over the model/XPath 1.0; phases, abstract patterns/rules, `let`, include/extends, structured findings. XPath 2.0 query bindings refused loudly in both runtimes. |
| `DTD` (`DTD::Parser`, `Reader`, `Validator`, `ContentModel`, `Resolver`, `SourceTree`, `Encoding`) | `dtd::{Dtd, DtdError, validate_internal_subset, introspect_dtd, DtdInventory, introspect_inventory}`, `document/dtd.rs` | present | Validation through engine + source-level introspection; opt-in external DTD subset / general-entity resolution through the OASIS XML Catalog (`ParseConfig::{catalog, resolve_external, untrusted_profile}`; untrusted profile keeps catalogs inert) — see `docs/catalog-xinclude.md`. |
| `Validation` (multi-schema runner, `Result`/`Finding`, SARIF/JSON/text) + `moxml-validate` CLI | `validation::{Request, Report, Finding, ValidationError, validate_bytes, validate_file, validate_document, sarif, json, text, order_findings, VALIDATOR_ORDER}`, CLI `moxml validate` (XSD/RELAX NG/Schematron, multiple schema options, `--json`, `--sarif`, `--phase`), MCP `validate` tool with SARIF 2.1.0 (`mcp::sarif`) | present | Same validator order, kinds (`parse-error`, `validation-error`, `failed-assert`, `successful-report`), severity mapping, deterministic ordering and SARIF 2.1.0 layout as `Moxml::Validation`; parse failures are `parse` findings. Tests: `tests/validation_sarif.rs` (6) + CLI `validate`/`validate_sarif_output`. |
| Schema introspection (`Moxml::XSD` introspection / canon Schema IR) | `introspection::{SchemaDescription, INTROSPECTION_SCHEMA, introspect_xsd, introspect_json_schema, introspect_toml, introspect_schematron, introspection_json_schema}`, `data/schema-introspection.schema.json` | present | Versioned `moxml.schema-introspection/1` document (Rust side; `moxml-ruby#1004` tracks exposing it through Ruby). |
| JSON Schema 2020-12 (`moxml-ruby#1004`) | `jsonschema::{compile, validate*, is_valid}`, `introspection::introspect_json_schema` | present | Engine `yeptris::schema` compile-once plans; violations with JSON Pointer paths; Rust side implemented (`#110`). |
| TOML↔JSON Schema 2020-12 mapping | `toml_schema::{infer_schema*, toml_to_json*, validate_document, validate_text}` | present | |
| SHACL/ShEx model + validation (`moxml-ruby#1004`) | `shacl` (shape/dataset model; `capability()` reports blocked on leptris/reptirs#3) | blocked | Both runtimes wait on reptirs; Rust facade/model exists, validation reports unsupported. |
| DTD introspection (`Moxml::DTD::ContentModel`) | `introspection::introspect_dtd`, `dtd::introspect_inventory` | present | |

## 4. Format faces

| moxml-ruby face | moxml-rs face | Status | Notes |
|---|---|---|---|
| `JSON` strict duplicate-key rejection with spans, raw tokens, NaN/Infinity policy, JSON Lines (`Moxml::JSON`, `parse_json`) | `formats::json::{parse, serialize*, parse_document, parse_strict, ParseOptions, DuplicateKeys, NonFinitePolicy, RawToken, JsonDocument, JsonErrorKind, JsonLinesReader, lines, parse_lines*}` | present | Full strict face (duplicate spans, raw tokens, non-finite policy, JSONL lazy reader). |
| `YAML` 1.2 document model, anchors/aliases/merge keys, multi-doc streams, spans (`Moxml::YAML`, `YAML::Node`) | `formats::yaml::{parse, parse_stream, serialize, document, parse_documents*, YamlDocument, YamlNode, YamlNodeKind, YamlStreamOptions, YamlSchema, StreamError, DocumentStream, write_documents, TagId}` | present | Tags, anchors/aliases, merge keys, explicit markers, multi-doc stream + writer, 1-based spans, limits. |
| `TOML` 1.1 document model, tables/AoT/datetimes, spans, comments, preserving edit (`Moxml::TOML`, `TOML::Span`) | `formats::toml::{parse, parse_with, serialize*, document, parse_document_with, LoadOptions, EmitOptions, sourcemap, span, diagnostics*, serialize_preserving, document_to_string, document_to_json*}` | present | Full TOML 1.1 model, byte-exact spans/comments, preserving edits, diagnostics, deterministic hooks, TOML 1.0 strict option. |
| `CBOR` value model, codec, deterministic encoding, tags, diagnostics (`Moxml::CBOR`) | `cbor::{decode, decode_with, encode, encode_with, DecodeOptions, EncodeOptions, diagnostic, diagnostic_with, from_diagnostic, round_trip_yaml, CborError}` | present | RFC 8949 §4.2 canonical mode, diagnostic notation, limits/errors. |
| `JSONLD` processor (`moxml-ruby#1003`) | `jsonld::{capability, supported, JsonLdVersion, DocumentLoaderPolicy, ProcessorOptions, expand, to_rdf}` | blocked | Facade + loader policy + error model; `supported() == false` pending leptris/reptirs#1/#2. Ruby `Formats` reports `jsonld: false` and raises named error — parity on the blocker. |
| `RDF` dataset model + syntaxes (`moxml-ruby#1003`) | `rdf::{Dataset, Quad, Triple, Term, Literal, TextDirection, RdfSyntax, capability, supported}` | blocked | Model complete; parsers serialization blocked on leptris/reptirs#1/#2; Ruby `rdf: false` — parity on the blocker. |
| `Formats.capabilities` (`yaml`, `json`, `toml`, `cbor`, `jsonld`, `rdf`, `json_lines`) | `capabilities()` keys `yaml/json/toml`; `formats` modules; `cbor` face | present | Rust capability report uses the 24 cross-runtime keys (format faces `yaml/json/toml`; CBOR is a module face outside the 24 keys in both). |
| `UnifiedDocument` five-format model | `unified::{UnifiedDocument, Format, UnifiedValue, QueryResult, Change, ChangeKind}` | n/a | Rust serves unified model (`unified: true`); Ruby explicitly declares `unified: false` by design. Rust extra. |
| Data-plane element rows / lazy bulk | `Document::element_rows`, `ElementRow`, `ContentRow`, `reader::{Reader, iterparse}` | present | Rust serves `data_plane_rows: true`; Ruby declares false by design. |
| `moxml-ruby#1002` JSON/YAML/TOML faces | same surface as rows above | present | Ruby added `Moxml::JSON/YAML/TOML` over yeptris/teptris; Rust wraps the same engines. |

## 5. Security: XML Signature, XAdES, XML Encryption

| moxml-ruby face | moxml-rs face | Status | Notes |
|---|---|---|---|
| `Signature` model/parser/serializer/signer/verifier (xmldsig-core 1.1), algorithms (RSA PKCS#1/PSS, HMAC, ECDSA, DSA, EdDSA, PQ ML-DSA/SLH-DSA, SHA-1/2/3), `ContextPolicy`, `KeyExtractor`, `KeyInfoBuilder`, `TransformPipeline`, verification results | `signature::{sign, verify*, SignOptions, VerificationResult, SingleVerificationResult, ReferenceResult, VerificationCode, Coverage, Key, EcdsaCurve, EcdsaMaterial, KeyInfo, ...}`, `signature::pq`, `signature::context_policy` | present | Rust adds hardened transform allowlist, ambiguous-ID rejection, coverage/wrapping policy; 24 OR13 classical vectors + PQ tests. |
| `Signature::XAdES` (B-B, B-T, B-LT, B-LTA, `RenewedDigestsV2`, timestamp tokens, renewal) | `signature::xades::{sign, verify, verify_with_key_map, SignOptions, VerifyOptions, SigningResult, VerificationResult, TimestampToken, X509Certificate, Profile, QualifyingProperties, Parser, Serializer, renew_digests, verify_renewed_digests, RenewedDigestsV2, DetachedResolver, FnResolver, XadesError}` (#138) | present | Full model/parser/serializer/signer/verifier and profile detection over the existing signature/c14n faces, offline only with caller-supplied RFC 3161 tokens, CRLs/OCSP responses and certificates; `RenewedDigestsV2` emitted in the XAdES 1.4.1 namespace. Differences: Ed25519/Ed448 signature methods remain outside the classical XMLDSig table (#96); X.509/CRL/OCSP DER is validated structurally without chain/signature verification (offline caller-trust model); TSA CMS signatures verified for RSA PKCS#1 v1.5 and ECDSA. CLI/MCP `sign_xml`/`verify_signature` stay XMLDSig; MCP `features.xades` is `true` when built with the `crypto` feature. Tests: `tests/xades.rs` (49, including moxml-ruby cross-runtime fixtures) + `tests/xades_renewal.rs` (8). |
| `Encryption` (W3C XML Encryption 1.1: AES-GCM/CBC, RSA-OAEP/PKCS1v15, ECDH-ES/ConcatKDF/AES-KW, ML-KEM, model/parser/serializer/encrypt/decrypt/decrypt_key, CipherReference, element encrypt/decrypt) | `encryption::{encrypt, encrypt_with_rng, encrypt_element, encrypt_element_with_rng, decrypt, decrypt_document, decrypt_model, decrypt_element, decrypt_key*, wrap_key*, unwrap_key, encrypt_key*, encrypt_content*, decrypt_content, EncryptOptions, DecryptOptions, DecryptedElement, EncryptionModel, serialize, to_xml, parse*, serialize*, algorithm_uri, alias_uri, is_content_cipher_uri, EncryptedData, EncryptedKey, EncryptedType, EncryptionMethod, CipherReference, KeyInfo, ReferenceList, AgreementMethod, KeyDerivationMethod, ConcatKdfParams, CiphertextCallback, CipherReferenceResolver}`, `encryption::algorithms::{aes_gcm, aes_cbc, aes_key_wrap, concat_kdf, ecdh_es, ml_kem::{MlKemParam, ...}}` (PR #142 + #161; native, non-default `crypto` feature) | present | Full W3C XML Encryption 1.1 parity with moxml-ruby: model/parser/serializer; AES-128/192/256-GCM and -CBC (XML Encryption padding, explicit IV/RNG hooks, NIST vectors); AES KeyWrap (RFC 3394 vectors); RSA-OAEP (`rsa-oaep-mgf1p`, `rsa-oaep` with `ds:DigestMethod`/`xenc11:MGF`/`xenc:OAEPparams` label) and RSAES-PKCS1-v1_5; ECDH-ES + ConcatKDF + AES KeyWrap over P-256/P-384/P-521 with `xenc:AgreementMethod`/`OriginatorKeyInfo`/`ConcatKDFParams`; direct ML-KEM-512/768/1024 key transport (`ml-kem` + `pkcs8`, `Key::MlKem`, OR13 deterministic vectors and all six OR13 ML-KEM XML fixtures); caller-resolved `CipherReference` (base64/C14N transforms, `EncryptionError::CipherReference`, no network); in-place element/root/content encrypt and decrypt over inclusive C14N 1.0; key-map/key-name resolution; deterministic `*_with_rng` APIs; `EncryptOptions`/`DecryptOptions` facade mirroring moxml-ruby's encryptor/decryptor options. Dependencies added with owner approval (#137) and optional under the `crypto` feature: `aes` 0.9, `aes-gcm` 0.11, `cbc` 0.2, `ml-kem` 0.3, `getrandom` 0.4, `ecdh` feature on `p256`/`p384`/`p521` (all native-gated; MSRV-compatible resolution via `resolver = "3"`). Differences: `Key::Hmac` carries raw symmetric CEK/KEK bytes and the CipherReference resolver is a closure; RSAES-PKCS1-v1_5 wrong-key unwrap follows `rsa` 0.10 implicit rejection (integrity must be checked by the content cipher) instead of OpenSSL's padding-error raise. moxml-ruby-generated fixtures (symmetric, ECDH-ES P-256/P-384/P-521, custom ConcatKDF parameters, RSA-OAEP label) decrypt in Rust and Rust-generated XML decrypts in moxml-ruby. Tests: `tests/xml_encryption.rs` (11), `xml_encryption_ciphers.rs` (16), `xml_encryption_ecdh_mlkem.rs` (10), `xml_encryption_interop.rs` (3). |

## 6. Catalogs, XInclude and namespace fixup

| moxml-ruby face | moxml-rs face | Status | Notes |
|---|---|---|---|
| `Catalog` (`Resolver`, `Document`, `Entry`, `Cache`, `Preprocessor`, `Composition`, `URIUtils`, `Catalog.resolve`/`default`/`from_env`) | `catalog::{Resolver, CatalogDocument, Entry, EntryKind, Prefer, CatalogError, CatalogErrorReason, URIUtils, ResourceLoader, Preprocessor, Composition, PreparedXsd}`, `catalog::resolver::{clear_cache, cache_len}` (PR #131, #140) | present | Full OASIS XML Catalogs 1.1 entry set (`system`, `rewriteSystem`, `systemSuffix`, `public`, `rewriteURI`, `uri`, `uriSuffix`, `delegate*`, `nextCatalog`, `group`, `prefer`, `xml:base`), `XML_CATALOG_FILES`, pre-parsed documents, fingerprinted process-wide cache, host `ResourceLoader` (`Resolver::with_resource_loader`) and local/no-network/policy posture; `Preprocessor` (external DTD/entity resolution) and `Composition` (`prepare_xsd`/`prepare_xslt`). Wired into `ParseConfig` (`catalog`, `resolve_external`, `xinclude`, `untrusted_profile`), XSD include/import/redefine/override and schema sets, XSLT include/import, and XInclude. Differences: transform-time `document()` calls do not consult the catalog (catalog-only `urn:` hrefs yield an empty node-set, see `docs/xslt.md`); remote reads require a host loader (no built-in HTTP client). |
| `XInclude` (`Processor`, `XPointer`, `process`, parse option `xinclude: true`) | `xinclude::{process, process_with_options, XIncludeOptions, XIncludeError, XIncludeErrorReason}`, `xinclude::xpointer::{XPointer, XPointerNode, evaluate}` (PR #131, #140) | present | Full Ruby-parity semantics: `href`, `parse="xml"|"text"` with encoding decoding, `xpointer` (`element()`, `xpointer()`, `xpath()`, `xmlns()`, `id()`), `xi:fallback`, `xml:base` fixup, namespace fixup, inclusion-loop detection, root-level include, catalog resolver integration. Native-only (uses `xpath`); `xinclude::process*` or `ParseConfig.xinclude = true` (inert under `untrusted_profile`) — see `docs/catalog-xinclude.md`. Differs intentionally from engine C `leptris_xinclude_process*` (model-level harmonized semantics). |
| `NamespaceFixup` (`markup`, `copy`, `needed_bindings`, `in_scope_bindings`) | `namespace_fixup::{markup, markup_for, copy, needed_bindings, in_scope_bindings, default_binding, declared_prefixes}` (PR #131) | present | In-scope binding propagation onto the copy's top element; host default-namespace handling including `xmlns=""`. |

## 7. Compat, tooling and other faces

| moxml-ruby face | moxml-rs face | Status | Notes |
|---|---|---|---|
| `Compat::Nokogiri` shim (`require "moxml/compat/nokogiri"`) | — | n/a | Ruby ecosystem shim; no Rust equivalent needed. |
| `Moxml::Formats` capability report | `capabilities()` (24 cross-runtime keys) + module-level `supported()`/`capability()` | present | Rust capability report is the cross-runtime source of truth (`examples/capabilities`). |
| `Moxml::Capabilities` (`report(adapter:)`) | `capabilities::{capabilities, CAPABILITY_KEYS}` | present | `xpath2` now `true` in Rust (PR #135); Ruby requires adapter :leptris, Rust reports native build faces. |
| CLI `moxml-validate`, `moxml` formatter | `moxml` CLI (`xpath`, `validate`, `c14n`, `format`, `diff`, `sign`, `verify`, `schema` oracle, `lsp`, `mcp`, `rows`), `formatter`, `lsp`, `mcp` | present | Rust-only extras (formatter/LSP/MCP) plus validation; see `docs/cli.md`, `docs/lsp.md`, `docs/mcp.md`. |
| `XSD::BuiltinLexical`, `XSD::SchemaRules`, `XSD::SchemaCheck` | `lexical`, `xsd_constraints`, `strict_admission` | present | |
| `SerializationCases`, `C14nCases`, `IdentityCases`, `XsdStructuralCases` | tests/data conformance families | n/a | |
| `Precono` diagnostics profile/channels | — | missing | See §1; not a named #130 gap. |

## 8. Summary of remaining gaps

Ordered by parity impact (all tracked as focused issues):

1. **XML Encryption 1.1 (`#137`, PR #161) — landed** — model/parser/serializer
   (#142) plus AES-GCM/CBC content ciphers, AES KeyWrap, ECDH-ES +
   ConcatKDF (P-256/P-384/P-521), direct ML-KEM key transport,
   caller-resolved CipherReference, in-place element encrypt/decrypt and
   the `EncryptOptions`/`DecryptOptions` facade (#137). Dependencies added
   with owner approval: `aes`, `aes-gcm`, `cbc`, `ml-kem`, `getrandom`
   and the `ecdh` feature on `p256`/`p384`/`p521`, all optional under the
   non-default `crypto` feature (`resolver = "3"` keeps resolution
   MSRV-aware). Remaining differences are small:
   RSAES-PKCS1-v1_5 wrong-key unwrap follows `rsa` 0.10 implicit
   rejection and the CipherReference resolver is a caller closure.
2. **XAdES (`#138`) — landed** — baseline profiles B-B/B-T/B-LT/B-LTA,
   `TimeStampToken` handling and `RenewedDigestsV2` over the existing
   signature/c14n faces. Remaining differences are small: Ed25519/Ed448
   signature methods stay outside the classical XMLDSig table (#96), and
   X.509/CRL/OCSP DER is validated structurally under the offline
   caller-trust model.
3. **XPath 2.0/3.1 typed value fidelity (`#136`)** — engine-backed lane
   present (`xpath2: true` reports lane presence per #135), not a pure-Rust
   port of Ruby's `XPath2` reference lane (`#897` context and options
   above). With leptris 1.10.47 the lane decodes the engine's typed
   result view (top-level and sequence-member atoms, typed
   date/time/duration/QName/binary atoms, maps/arrays/sequences, map
   keys), engine function-item introspection, injected
   `current_datetime`/timezone and document base URI functions; leptris
   1.10.48 adds sequence-valued external variables (`XPath2SequenceItem`
   / `XPath2Sequence` over `LeptrisXPathSeq`, including typed atoms,
   source-document nodes, raw carriers, mapped maps/arrays/function
   items/nested sequences and binding replacement) and passes the
   requested 2.0/3.0/3.1 selector to `leptris_xpath_eval_with_options`
   (`LEPTRIS_XPATH_20`/`_30`/`_31`, with the lane lexical gate as
   complement and valid sequence-type `?` occurrences falling back to
   the full grammar). Remaining: scalar map leaf typed atoms/parse-json
   numeric leaves, numeric subtype collapse to `Number(f64)`, untyped
   `implicit-timezone()`, runtime `map:*`/`array:*` lexical gating (or a
   pure-Rust value layer).
4. **XSLT surface completion (`#139`)** — delivered: typed/focus/state/typed-return
   extension callbacks over `leptris_xslt_register_function_ex`,
   `xsl:result-document` documents collection over the native engine
   output-sink registry (leptris 1.10.47 / #2760, incl. modules and native
   serializer output properties), base-URI `document()` resolution
   (libleptris 1.10.44 / #2762), wasm lane status (engine wasmface XSLT
   bound by moxml-ts `#88`; moxml-rs wasm bundle stays model-only),
   schema-aware follow-ups (`xsl:validate` incl. local declarations,
   schema-element/schema-attribute node tests and template patterns,
   typed atomization/casts) — engine #2691/#2692 closed in engine
   v1.10.38. Remaining: typed `element(name, type)`/`attribute(name,
   type)` pattern matching (name/kind only today; leptris/leptris#2784),
   typed XPath face, typed wasm extension callbacks.
5. **Catalog integration/loader (`#140`)** — delivered: `moxml::catalog`
   is wired into `ParseConfig` external DTD/entity resolution, XSD
   include/import/redefine/override and schema sets, XSLT include/import,
   and XInclude; host `ResourceLoader`, `Preprocessor` and `Composition`
   are exposed (see `docs/catalog-xinclude.md`). Remaining difference:
   transform-time `document()` does not consult the catalog.
6. **Validation facade/SARIF (`#130` audit note)** — CLI + MCP SARIF exist;
   public `Validation::Result`/SARIF renderer parity and `--sarif` CLI flag
   would complete the Ruby `Moxml::Validation` surface.
5. **Catalog integration/loader (`#140`)** — wire `moxml::catalog` into XSD
   includes/imports, XSLT include/import and external DTD/entity resolution
   (Ruby accepts `catalog:` on those faces); host resource loader for remote
   reads; XInclude activation/policy integration.
6. **Validation facade/SARIF** — delivered: public `moxml::validation`
   facade (`Report`/`Finding`, JSON/SARIF/text renderers) and CLI `--sarif`
   match `Moxml::Validation` (`tests/validation_sarif.rs`).
7. **Diagnostics/Precono profile** — Rust has no Precono provider profile
   or channel API (not in the #130 named gap list).

## 9. Verification evidence

- `cargo test --test catalog_xinclude` — 18 passed (PR #131).
- `cargo test --test xslt_schema_streaming` — 8 passed; `--test xslt_extensions`
  — 14 passed; `--lib xslt` — 6 passed (PR #132).
- `cargo test --test xslt_typed_extensions` — 16 passed; `--test
  xslt_result_documents` — 13 passed (native output-sink capture, engine-
  and moxml-resolved modules, cdata sections); `--test xslt_schema_followups`
  — 6 passed (XSLT surface completion, #139; native sink + base URI in
  leptris 1.10.47).
- `cargo test --test xslt_base_uri_document` — 4 passed (`base_uri` +
  relative `xsl:include`/`xsl:import` with typed functions; absolute
  `document()` + `document('')`; relative `document()`/`file://` against the
  base URI; Document base URI visible to XSLT/XPath URI functions).
- `cargo test --test xpath2` — 19 passed (typed top-level/sequence items,
  typed atoms, map keys, function introspection `bound_values()` and
  `raw_carrier()`, sequence-valued external variables incl. typed
  values/maps/arrays/function items/source-document nodes/nested
  sequences, binding replacement and error paths, engine 2.0/3.0/3.1
  selectors and 4.0 string-template rejection, injected clock/timezone,
  document base URI functions, version gate); `--test capabilities` —
  2 passed (PR #135/#136).
- `cargo test --all-targets` — 73 test binaries, 594 tests passed (leptris
  1.10.48 bindings, default features); `cargo +1.85.0 check --all-targets`
  clean; `cargo test --all-features --test xpath2 --test
  xslt_result_documents --test xslt_base_uri_document --test
  xslt_typed_extensions` — 52 passed.
- `cargo test --test xml_encryption --test xml_encryption_ciphers --test
  xml_encryption_ecdh_mlkem --test xml_encryption_interop` — 40 passed
  (11 + 16 + 10 + 3, PR #161): NIST AES-GCM/CBC and RFC 3394 vectors,
  ConcatKDF vectors, OR13 ML-KEM deterministic vectors and all six OR13
  ML-KEM XML fixtures, moxml-ruby-generated interop fixtures.
- `cargo test --test xades --test xades_renewal` — 57 passed
  (49 + 8, #138); cross-runtime B-B/B-LT/B-LTA fixtures generated by
  moxml-ruby verify, and Rust B-B/B-LT/B-LTA output verifies in
  moxml-ruby (including OpenSSL TSA CMS signature checks).
- `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`,
  `bash scripts/check-assurance.sh`, `cargo check --target
  wasm32-unknown-unknown` (no-default-features and default) — clean on each
  PR branch.
- Existing conformance suites referenced by the audit remain the regression
  gate for the already-present faces (`cargo test --all-targets`).
