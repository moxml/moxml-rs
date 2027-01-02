# Native document API (`moxml::document`)

Needed by lutaml/lutaml-model#1033 (Rust XML codecs). Follows the
direction of moxml-rs#2 and [data-plane.md](data-plane.md).

## Shape

| face | surface |
|---|---|
| parse + policy | `Document::parse`, `Document::parse_with(&ParserPolicy)` |
| batch read (primary) | `Document::element_rows() -> Vec<ElementRow>`: one row per element, document order; name (prefix/local/URI), namespace declarations, attributes (with namespace), and the ordered `content` run (`Text`, `CData`, `Comment`, `ProcessingInstruction`, `Element(ordinal)`) |
| batch write (primary) | `ElementSpec` (fluent, owned) -> `Document::build` (iterative, unbounded depth) |
| serialize | `Document::to_xml`, `to_xml_with(&SerializeOptions)` |
| streaming push writer (moxml-rs#129) | `XmlWriter<W: io::Write>` with the engine-family event shape: `XmlWriterOptions` (`options`, `encoding`, `xml_version`, `standalone`, `indent_unit`, `line_ending`, `bom`), `new`, `with_buffer`, `start_document`, `declaration`, `doctype`, `doctype_raw`, `start_element`, `start_element_mixed`, `start_element_flags`, `end_element`, `empty_element`, `ns_decl`/`namespace_decl`, `attribute`, `text`, `text_bytes`, `cdata`, `comment`, `pi`, `processing_instruction`, `entity_reference`, `raw`, `flush`, `finish`, `into_bytes`, `into_string`; `Document::write_xml_to` / `to_xml_bytes` |
| source spans | `Document::node_span`, `node_source_span`, `start_tag_span`, `end_tag_span`, `attribute_spans`, `attribute_value_span`; `ElementRow::span` / `attribute_spans` |
| HTML parse (leptris-rs) | `Document::parse_html`, `parse_html4`, `parse_html_with(&HtmlParseOptions)` |
| HTML serialize (leptris-rs) | `Document::to_html`, `to_html_with(&HtmlSerializeOptions)` |
| XSD structural validation | `moxml::xsd::{Schema, compile_xsd}`; `Schema::compile`, `validate`, `is_valid`, `validate_xml`, `simple_valid`, `content_valid` |
| Schematron validation | `moxml::schematron::{SchematronSchema, ValidateOptions, Finding, FindingKind, Location, ValidationSummary, QueryBinding}`; `SchematronSchema::parse`, `parse_str`, `parse_file`, `validate`, `validate_xml`, `validate_with_options`, `validate_xml_with_options`, `check`, `check_xml`, `is_valid`, `is_valid_xml` |
| Unified five-format model | `moxml::unified::{Format, UnifiedDocument, UnifiedValue, QueryResult, Change, ChangeKind, Error}` — see [unified-model.md](unified-model.md) |
| canonicalize (C14N) | `Document::canonicalize`, `canonicalize_with(&CanonicalizeOptions)`; `Document::canonicalize_exclusive`, `canonicalize_exclusive_with(&ExclusiveOptions)`; `moxml::c14n::{canonicalize, canonicalize_xml, canonicalize_exclusive, canonicalize_exclusive_xml}` |
| canonical digest | `Document::canonical_digest`, `canonical_digest_with(&CanonicalizeOptions)`; `moxml::c14n::{canonical_digest, canonical_digest_xml}` |
| subtree digest | `Document::node_digest(id, drop_ws_text)`, `node_digest_with_flags(id, DigestFlags)`; `moxml::document::DigestFlags` (`DROP_WS_TEXT`, `ATTR_ORDER`) |
| handle layer (convenience) | `NodeId`: `root`, `name`, `attributes`, `children`, `text`, `parent`, `append_element/text/cdata`, `set_attribute`, `declare_namespace` |
| borrowed reads (moxml-rs#128) | `text_ref`, `content_ref`, `descendant_text_ref`, `attribute_ref`, `attribute_value_ref`, `attributes_ref`, `attribute_pairs_ref`, `local_name_ref`, `prefix_ref`, `namespace_uri_ref`, `node_name_ref`, `attribute_value_source_ref`, `node_source_ref`, `inner_source_ref` |
| backend seam | `trait Engine { parse, serialize }`; `ReferenceEngine` (XML, dependency-free) and `LeptrisEngine` (leptris-rs XML + HTML, native targets) |

Row contract: rows are in pre-order; `ordinal` is the row index (root 0);
`ElementRow.content` keeps child order, with text and CDATA distinct;
`xmlns` declarations are listed in `namespaces`, never in `attributes`;
unprefixed attributes are in no namespace. `span` and `attribute_spans`
carry parse-source provenance and are excluded from row equality so
engine tiers without source offsets compare equal.

## Schematron validation (moxml-rs#883)

`moxml::schematron` is a native ISO/IEC 19757-3 validator built over the
document arena and the crate's XPath 1.0 engine (no Saxon/XSLT pipeline).
A compiled `SchematronSchema` validates any number of documents:

- `SchematronSchema::parse(&[u8])` / `parse_str(&str)` compile a schema;
  `parse_file(path)` also resolves `sch:include href` and
  `sch:extends href` local fragments relative to the schema file (cycle
  detected).
- `validate(&Document) -> Result<Vec<Finding>>`, `validate_xml(&[u8])`,
  `validate_with_options(&Document, &ValidateOptions)` (phase id,
  `#DEFAULT`, `#ALL`), and the `check*` / `is_valid*` summary shortcuts.
- `Finding`: `kind` (`FindingKind::Assert` failed or `Report` fired),
  `pattern_id`, `pattern_title`, `rule_id`, `rule_context`,
  `assertion_id`, `role`, `flag`, `test`, rendered `message`, and
  `location` (`path`, source-byte `span`, and `line`/`column` populated
  by the `validate_xml` entry points).
- `ValidationSummary`: `valid` (zero failed asserts; reports are
  informational), `failed_assertions`, `reports`, `total`.
- `PatternInfo` / `PhaseInfo` expose compiled pattern metadata (`id`,
  `title`, `documents`, `active`, `is_a`, rule count) and phase
  activations.

Schema vocabulary: patterns (first-rule-wins per node, abstract patterns
via `is-a` + `param`), rules (`context` including `/`, attributes, text,
comment, PI; abstract rules via `extends rule`, same-pattern), `assert` /
`report` (message content with `sch:name` / `sch:value-of`), `ns` (plus
schema-root `xmlns` prefixes), phases with `defaultPhase` and phase
`let`s, and `let` variables at schema/pattern/rule scope with ISO 2016
shadowing and pattern-to-pattern visibility. `queryBinding` accepts the
XPath 1.0 bindings (`xslt`, `xslt1`, `xpath`, `xpath1`); `xslt2` /
`xpath2` / unknown bindings fail loudly at parse time.

Limitations: XPath 1.0 only (no XPath 2.0 constructs or XSLT functions
such as `key()`/`document()`); `let` values are scalar (node-set values
coerce to string value); element-content `sch:let` is rejected;
non-element context tests evaluate through a value/name proxy on the
owner/parent element; `pattern/@documents` is recorded but subordinate
documents are not loaded; findings are structured instead of SVRL.

## Source byte ranges (moxml-rs#51)

The ReferenceEngine parser records half-open byte ranges into the original
UTF-8 input for every element:

- `Document::node_span(id) -> Option<Range<usize>>` — the whole element
  (`<a/>` or `<a ...>...</a>`);
- `Document::node_source_span(id) -> Option<SourceSpan>` — the full range,
  the qualified start tag range, the end tag range (`None` for self-closing
  elements) and the `self_closing` flag;
- `Document::start_tag_span` / `Document::end_tag_span`;
- `Document::attribute_spans(id)` — the literal value range of each
  attribute (between the quotes), aligned with `Document::attributes`;
  `Document::attribute_value_span(id, "p:name")` — lookup by qualified name;
- `ElementRow::span` and `ElementRow::attribute_spans` expose the same
  ranges through the row-shaped API.

A leading UTF-8 BOM (`EF BB BF`) counts as input: the first element after
a BOM starts at byte 3. Built elements and elements parsed through
`LeptrisEngine` (whose DOM carries no source offsets) report `None`.
Attribute edits on the handle layer clear the affected value ranges.

## Streaming push writer (moxml-rs#129)

`moxml::document::XmlWriter<W: io::Write>` emits the committed moxml
serialization contract directly into any `io::Write` sink without building a
DOM or an owned output `String`. Its event surface mirrors the engine
family's streaming writer (`leptris::XmlWriter` / libleptris
`leptris_xml_writer_*`, leptris-rs#215) so host bindings see the same
names and option block across the engine and moxml layers.

```rust
use moxml::document::{SerializeOptions, XmlWriter, XmlWriterOptions};

let mut w = XmlWriter::with_buffer(&XmlWriterOptions::default())?;
w.start_element(None, "catalog")?;
w.start_element(Some("m"), "item")?;
w.attribute("m:id", "7")?;
w.ns_decl(Some("m"), "urn:meta")?; // ns declarations emit before attributes
w.text("a & b")?;
w.empty_element(None, "note")?;
w.end_element()?;
w.end_element()?;
let xml = w.into_string()?;
// <catalog><m:item xmlns:m="urn:meta" m:id="7">a &amp; b<note></note></m:item></catalog>
```

API contract:

- **Options** (`XmlWriterOptions`, mirroring `leptris::XmlWriterOptions`):
  `options: SerializeOptions` (moxml serializer block with `indent`,
  `indent_text`, `expand_empty`, declaration/prolog/epilog flags,
  `line_ending`), `encoding: Option<String>` (default `Some("UTF-8")`;
  `None`/empty omits the declaration encoding), `xml_version: Option<String>`
  (`None` = `1.0`; empty is rejected), `standalone: Option<bool>`
  (`Some(true)` = `"yes"`, `Some(false)` = `"no"`), `indent_unit:
  Option<String>` (engine semantics: one copy per depth level replacing
  indent spaces), `line_ending: Option<String>` (`None` uses
  `options.line_ending`; `\n`/`\r\n` accepted), `bom: bool`. Defaults:
  compact, no declaration, long-form empty elements (`expand_empty: true`,
  the committed moxml contract), `UTF-8` declaration encoding, LF, no BOM.
- **Elements**: `start_element(prefix, local)` opens a pending start tag;
  `ns_decl(prefix, uri)` / `namespace_decl` and `attribute(name, value)`
  attach to it and emit namespace declarations before attributes regardless
  of call order. The tag closes on the first content event or
  `end_element`; an element with no content collapses according to
  `expand_empty` (`<a></a>` vs `<a/>`). `empty_element(prefix, local)`
  writes a complete empty element. `start_element_mixed(prefix, local)` /
  `start_element_flags(prefix, local, mixed)` declare mixed content up
  front (`mixed` 0 or 1); with indentation, an element-only element receives
  one indented line per child, text-first content stays inline, and late
  text after indented markup keeps the already-emitted padding and switches
  the element inline from that point (engine behavior). `ElementLayout` was
  replaced by the engine's flag form.
- **Leaves**: `text` (escaped `& < >` and CR, characters validated; empty
  string is a no-op like the engine), `text_bytes` (raw UTF-8 bytes without
  validation), `cdata` (`]]>` split into adjacent sections),
  `comment` (`--`/trailing `-` rejected), `pi(target, Option<&str>)` (empty
  data omits the space; target `xml` and `?>` rejected),
  `processing_instruction(target, &str)` (string-data convenience),
  `entity_reference(name)` (`&name;`, valid XML name required) and
  `raw(bytes)` (verbatim, no escaping; counts as text content for layout).
- **Document level**: `start_document()` writes the UTF-8 BOM when `bom` is
  set and the declaration when `xml_declaration` is set, always followed by
  a newline (moxml contract; the engine backend bridges its compact-mode
  newline omission). `declaration()` writes the declaration unconditionally
  from the options fields plus newline. `doctype(name, public_id, system_id,
  internal_subset)` builds the canonical declaration (matching
  `Doctype::new` plus a verbatim internal subset) and emits it plus newline;
  `doctype_raw(raw)` emits a complete raw declaration plus newline. Both
  honour `include_doctype`. `prolog_comment` /
  `prolog_processing_instruction` emit the node plus newline (honour
  `include_prolog`); the epilog helpers emit newline plus node (honour
  `include_epilog`).
- **Misuse and validation** follow the engine writer's structural rules and
  the serializer's content rules: `end_element` with no open element,
  `attribute`/`ns_decl` outside a pending start tag, `declaration`/`doctype`
  inside an element, `start_document` twice, and empty/invalid names fail
  with `XmlWriteError::Xml(Error::...)`; rejected events do not leave
  wrapper state broken. Invalid XML characters, comment/PI rules and
  namespace declaration rules match `Document::to_xml_with`.
- **Indentation** follows the moxml Reference contract byte-for-byte:
  `SerializeOptions::indent`/`indent_text` (`indent * level` copies of
  `indent_text`, or that many spaces) when `indent_unit` is `None`;
  `XmlWriterOptions::indent_unit` uses the engine's one-copy-per-level
  spelling. `indent: Some(0)` emits newlines without spaces;
  `indent: None` is compact.
- **Line endings**: LF and CRLF (`LineEnding::Lf`/`CrLf`, or the
  `XmlWriterOptions::line_ending` spelling) apply the document serializer's
  whole-output conversion online (LF -> CRLF, CRLF stays CRLF, lone CR
  stays CR) with state across chunk flushes and writes; `flush` retains a
  trailing CR until the next byte or `finish`. Other line-ending strings are
  rejected.
- **Buffers and byte sink**: `XmlWriter::with_buffer(&options)` writes into
  a `Vec<u8>` with `into_bytes()` / `into_string()`.
  `Document::write_xml_to(&mut sink, &opts)` streams an existing document
  through the same writer; `Document::to_xml_bytes(&opts)` returns a
  `Vec<u8>` without the intermediate `String` of `to_xml_with`.
  `XmlWriteError` distinguishes serialization errors (`Xml(Error)`) from
  sink errors (`Io(io::Error)`).

Parity is pinned by `tests/xml_writer.rs`: parsed, built and mutated
documents (namespaces, escaping, CDATA splitting, comments/PIs/entity
references, declaration/DOCTYPE/prolog/epilog, mixed content, empty text
nodes, deep trees) are pushed through the public writer and compared
byte-for-byte with `Document::to_xml_with` across every combination of
indent/indent_text/expand_empty/line endings/declaration flags;
`examples/xml_writer_bench.rs` reports throughput and allocations for DOM
build + serialize versus direct push emission.

### Engine writer coordination (leptris-rs#215)

The engine-family streaming sink is implemented as:

- libleptris C API `leptris_xml_writer_*` in
  `src/include/leptris/dom/serialize.h` + `src/leptris/serialize/writer.c`
  (leptris/leptris#2719, merged; ships in engine v1.10.38);
- the safe Rust wrapper `leptris::XmlWriter` / `XmlWriterOptions`
  (leptris-rs#215, implemented in leptris-rs#220 and merged with engine
  v1.10.38; published as leptris crate **1.10.41**).

moxml's `XmlWriter` compiles the engine-backed implementation
(`src/document/xml_writer/engine_sink.rs`) only when built with
`MOXML_LEPTRIS_XML_WRITER=1` against leptris crate **>= 1.10.41** (verified
against the crates.io 1.10.41 release). The default build keeps the pure-Rust
Reference backend, so it links against any older leptris that satisfies
`leptris = "1.10.6"` and needs no `Cargo.toml` dependency, feature or MSRV
change. Fresh resolution of that caret constraint now selects 1.10.41, so
the engine path can be enabled without changing the public API.

The engine path stays opt-in. Cargo does not expose resolved dependency
versions to build scripts (and leptris 1.10.41 emits no `links` metadata
carrying its version), so a build.rs version probe would be heuristic only;
making the engine path automatic or feature-gated requires an owner-approved
`Cargo.toml` change (raising the leptris floor or adding a feature).
`examples/xml_writer_bench.rs` currently measures the pure-Rust Reference
push path faster than the engine sink, so the Reference fallback also stays
the recommended default.

Automatic engine routing is limited to contracts where the engine writer
and `Document::to_xml_with` are byte-identical: compact LF output with no
`indent_unit` and no empty-string declaration encoding (declaration,
DOCTYPE, prolog/epilog and empty-text bridges are applied by the adapter).
Pretty layout (engine #534 whitespace/mixed-subtree rules differ from the
moxml Reference contract), `indent: Some(0)`, CRLF whole-output conversion
and empty-encoding declarations stay on the pure-Rust Reference fallback.
`XmlWriter::backend()` reports `"leptris"` or `"reference"`, and the parity
suite exercises both when the engine hook is enabled.

## Borrowed accessors (moxml-rs#128)

Parsed and built documents live in an arena of owned strings. The owned
accessors (`text`, `content`, `descendant_text`, `attribute`,
`attribute_value`, `attribute_pairs`, `node_name`, `local_name`, `prefix`,
`namespace_uri`) stay unchanged; the `*_ref` family below reads the same
arena without allocating new strings, which removes a copy per node for
host bindings that walk a parsed `Document`.

| accessor | return | borrows when |
|---|---|---|
| `text_ref(id)` | `Result<Cow<'_, str>>` | the element has zero or one direct Text/CDATA child (the common case); `Cow::Owned` only when several direct Text/CDATA runs are joined |
| `descendant_text_ref(id)` | `Result<Cow<'_, str>>` | the node is a leaf Text/CDATA node, has no descendant text, or has one descendant Text/CDATA run |
| `content_ref(id)` | `Result<Cow<'_, str>>` | leaf content (Text, CDATA, Comment, PI data, empty EntityReference) is always borrowed; elements forward to `descendant_text_ref` |
| `attribute_ref(id, name)` | `Result<Option<AttributeRef<'_>>>` | always: `prefix`, `local`, `namespace`, `value` are borrowed; `qualified()` is borrowed for unprefixed names and owned only for prefixed ones |
| `attribute_value_ref(id, name)` | `Result<Option<&str>>` | always; lookup uses the same qualified-or-bare-local first-match rule as `attribute` and allocates nothing |
| `attributes_ref(id)` | `Result<AttributesRef<'_>>` | always: an `ExactSizeIterator + DoubleEndedIterator` over `AttributeRef` in document order (`xmlns` declarations excluded) |
| `attribute_pairs_ref(id)` | `Result<Vec<(Cow<'_, str>, &str)>>` | values and unprefixed qualified names; a Vec is allocated for the pair list |
| `local_name_ref`, `prefix_ref`, `namespace_uri_ref`, `node_name_ref` | `Result<&str>` / `Result<Option<&str>>` | always |

Decoding and lifetime contract:

- Parsed node text is decoded once at parse time. The borrowed slice
  therefore carries the same text as the owned accessor: entities and
  character references expanded, line endings normalised (`\r\n`/`\r`
  to `\n`), attribute whitespace normalised, CDATA delimiters removed, and
  the declared input encoding decoded. No decoding or source slicing happens
  on access.
- Keep-mode entity references are separate nodes: `text_ref` skips them
  exactly like `text`, so text split by a reference becomes `Cow::Owned`
  when two Text nodes must be joined, and a single Text run beside a
  reference stays borrowed.
- `text_ref` covers direct Text/CDATA children only, matching `text`;
  `descendant_text_ref`/`content_ref` cover descendant character data.
- Borrowed values live as long as the immutable `&Document` borrow. All
  mutations take `&mut Document`, so the borrow checker prevents a live
  borrowed slice from outrunning a mutation; after a mutation, a fresh
  `*_ref` call sees the new value.
- `AttributeRef::qualified()` borrows the local name when unprefixed and
  formats `prefix:local` into an owned `String` only when prefixed (the
  arena stores prefix and local separately).

### Source-slice accessors

A document records element and attribute value spans as byte ranges into
the parse input (`node_span`, `node_source_span`, `attribute_spans`,
`attribute_value_span`). The document does not retain a copy of the input,
so these accessors take the caller's original parse buffer and borrow from
it:

- `attribute_value_source_ref(source, id, name) -> Option<&str>` — the raw
  literal bytes between the quotes for an unchanged parsed attribute
  (`x &amp; y` stays escaped), or `None` if the attribute is absent, its
  span was cleared by an attribute edit, the slice is out of bounds, or it
  is not valid UTF-8.
- `node_source_ref(source, id) -> Option<&str>` — the raw element markup
  (`node_span` range); `None` for built elements, non-elements or invalid
  slices.
- `inner_source_ref(source, id) -> Option<&str>` — the raw bytes between the
  start tag and the end tag (`Some("")` for a parsed self-closing element),
  preserving entities/CDATA delimiters/tags verbatim; use `text_ref` for
  the decoded character data. Span provenance is not moved by child edits
  (attribute spans are cleared by attribute edits), so rely on the result
  only while the element is unchanged.

`LeptrisEngine` parses carry no source offsets, so source-slice accessors
return `None` for them; decoded borrowed text and attribute accessors work
on every engine's `Document` because they read the moxml arena.

## Deep documents (moxml-rs#52)

`Document::build` is iterative and has no depth ceiling: a 20,000-level
`ElementSpec` chain builds, serializes and reparses under a raised
`ParserPolicy::max_depth` without recursion. `ElementSpec::drop` is
iterative too, so deep specs are safe to drop without a build.
`Document::append_element` is O(1) (no ancestor walk, no depth cap). Parsing
still enforces `ParserPolicy::max_depth`.

## Parser policy

Default: **DOCTYPE is rejected** (`Error::DoctypeForbidden`), so no XXE and
no entity expansion can start. `allow_doctype: true` accepts an internal
subset with general internal entities only, bounded by
`max_entity_expansion` (bytes produced) and a nesting cap. External
entities, external subsets and parameter entities are rejected by default
(`Error::ExternalEntity`). `max_depth` bounds element nesting; the parser
is iterative.

`ParseConfig::allow_external_references: true` (default `false`) is the
explicit non-validating conformance mode: the parser records a DOCTYPE
external identifier, accepts external entity declarations and parameter
entity references, and treats references to external (or
externally-declared) entities as opaque without reading any file or
network resource. External entity references in attribute values remain
forbidden (XML 1.0 WFC: No External Entity References). This never enables
external resolution or entity substitution; it exists so fixture-scoped
XML conformance runs can exercise documents declared against external
subsets without weakening the safe default.

## Deterministic serialization

Declarations first (document order), then attributes in order; fixed
escaping; long-form empty elements (`<a></a>`) by default, matching the
Ruby facade's committed serialization family (`expand_empty: false` emits
`<a/>`); missing namespace declarations for built names are added on the
element that needs them; optional two-space-style indent only for
element-only content.

## Canonicalization (C14N) and canonical digest

`moxml::c14n` emits Inclusive Canonical XML 1.0/1.1, the committed
form Ruby moxml's `Moxml::C14n` and lutaml/canon's C14N produce:
namespace declarations render where a binding first differs from the
parent scope (default namespace first, then prefixes lexicographically),
attributes sort by namespace URI then local name, empty elements expand
to start/end pairs, text escapes `&`, `<`, `>` and CR, attribute values
also escape `"`, tab and LF. Comments drop unless
`CanonicalizeOptions::with_comments` is set; processing instructions are
kept. Document-level comments and PIs retained by the parser render in
document order separated by single newlines; whitespace-only character
data inside elements is preserved.

Exclusive XML Canonicalization 1.0 (REC-xml-exc-c14n-20020718) rides
the same module: `moxml::c14n::canonicalize_exclusive` /
`canonicalize_exclusive_xml` and `Document::canonicalize_exclusive` /
`canonicalize_exclusive_with(&ExclusiveOptions)` render only the
namespaces visibly utilized by each element and attribute (plus the
optional `inclusive_namespaces` PrefixList, with `"#default"` naming the
default namespace). `tests/c14n_exclusive.rs` pins the exclusive shapes.

The canonical digest is the lowercase SHA-256 hex digest of that form
(comments dropped by default) — the `Canon.digest_xml` shape. The
conformance dataset's `c14n` family and `tests/c14n.rs` pin both the
bytes and digests against Ruby moxml/canon vectors.

## Subtree digest (`Document::node_digest`)

`Document::node_digest(id, drop_ws_text) -> Result<u64>` binds
libleptris's `leptris_node_digest` (engine #869): an on-demand,
content-defined 64-bit Merkle hash of one subtree — the moxml-ruby
`Node#digest(drop_ws_text:)` semantics. Element name, prefix, resolved
namespace URI, namespace declarations on the element, attributes
(sorted by (namespace URI, local name), first-wins deduplicated) and
children (document order) participate; text, CDATA, comment and PI
nodes hash their content. No pointers or addresses participate, so
digests are stable across processes: equality implies subtree
equivalence under the flag semantics, inequality implies nothing.
`drop_ws_text: true` skips whitespace-only text nodes.

`Document::node_digest_with_flags(id, DigestFlags)` exposes the engine
flag set — `DigestFlags::DROP_WS_TEXT` and `DigestFlags::ATTR_ORDER`
(document-order attribute hashing instead of the sorted canonical
order); the engine's `LEPTRIS_DIGEST_ATTR_ORDER` environment opt-in is
honored on every call. The moxml arena is bridged to the engine the
same way XPath and XSD validation are: the document is serialized
(prolog/root/epilog without separator newlines), re-parsed by
libleptris, and the target node matched by preorder position with its
node kind checked; unmapped arena nodes (detached nodes, or nodes the
engine cannot hash) answer `Error::InvalidNode`. Native targets only;
`tests/node_digest.rs` pins the semantics.

## Deviations from the data-plane proposal, and why

- `plan`, `visit` and `xpath_full` are not here: they are engine faces
  (leptris descriptor ABI / XPath) and need the leptris backend.
- Writes are one batch call (`ElementSpec`), not the leptris-ruby#204
  bulk-build crossing, which does not exist yet.
- No benchmark gate: there is no language boundary on the native path.

## Why the backend is not leptris yet

The `leptris` crate (1.6.5) exposes a safe `Document`/`Element`/`attributes`
read surface only. Namespace URI/prefix, text and CDATA nodes, element
construction and `add_child`/`set_attribute` exist solely in its private
`ffi` module and its wasm32 `wasmface`. It also links a system
`libleptris`, which `cargo test` here cannot assume. Once leptris-rs
publishes those as safe native APIs, a `LeptrisEngine: Engine` slots in
behind the same `Document` and the same tests. Parsing policy for that
backend also needs an engine-side entity-expansion option; until then the
default policy ("reject DOCTYPE") is the guard.

## The leptris engine backend

`LeptrisEngine` — an `Engine` implementation over libleptris through the
`leptris` crate (native targets) (the
native safe faces ride the 1.10.x patch line). It parses through
libleptris's DOM (parse options, node kinds, namespaces, attribute
snapshot) and serializes by building a libleptris document from the
arena.

It requires libleptris at link time (`LEPTRIS_LIB_PATH` or a system
install). `ReferenceEngine` remains the default until the remaining
parity gaps close: error-taxonomy classification (the engine's parse
message vs `UnboundPrefix`/`DuplicateAttribute`/`EntityLimit`), plus the
engine-side reject-DOCTYPE flag and entity-expansion cap
(leptris/leptris#2386, fixed in the engine; not yet exposed by the
`leptris` crate), prolog comments (leptris/leptris#2387, fixed in the
engine; not yet exposed by the crate), and the >255-attribute count wrap
(leptris/leptris#2394; `attribute_rows` falls back to the handle walk
past the wrap).

## HTML processing-model face (moxml-rs#37)

leptris-rs backs the HTML face over the same harmonized arena on native
targets:

- `Document::parse_html(html)` — leptris's WHATWG-conformant lane;
  malformed input degrades to text and the document always carries the
  `<html><head/><body>` shape.
- `Document::parse_html4(html)` — the libxml2/Nokogiri compatibility
  lane (no synthesized `<head>`, leading `script`/`style` stay in
  `body`, no implied `<tbody>`).
- `Document::parse_html_with(html, &HtmlParseOptions)` — explicit lane
  selection (`HtmlParseMode::Whatwg` default, `HtmlParseMode::Html4`).
- `Document::to_html()` / `to_html_with(&HtmlSerializeOptions)` — HTML
  method serialization: void elements unclosed (`<br>`), raw
  `script`/`style` text, no XML declaration. It works on HTML-parsed,
  built and XML documents alike (the method is a serialization
  choice, not a property of the parse lane). `HtmlSerializeOptions`
  carries the `indent` and `xhtml` knobs.
- `Document::to_xhtml()` / `to_xhtml_with(&HtmlSerializeOptions)` (or
  `to_html_with` with `xhtml: true`) — XHTML shape: void elements
  self-closed (`<br/>`), non-void elements paired, raw text XML-escaped,
  no declaration unless asked.
- `LeptrisEngine::parse_html` / `serialize_html` expose the same engine
  calls directly.

The HTML tree is the same arena representation as XML (elements,
attributes, text, comments, PIs), so `element_rows`, node handles, row
writes and canonicalization work unchanged. The engine's HTML parse
lane does not carry a DOCTYPE node in the arena; serialization is over
the arena content.

`moxml::xsd` compiles an XSD schema source and validates documents
against it: named and inline element declarations, complex-type
sequence/choice/all content models, local/global attributes, strict,
lax and skip wildcards (including `notNamespace`/`notQName`),
substitution groups, abstract declarations, and the built-in lexical
table. `Schema::compile` (or `compile_xsd`) returns a `Schema`;
`Schema::validate` returns the `ValidationError` rows (empty when
valid), with `is_valid`/`valid` and `validate_xml` convenience forms.
Schemas outside this tier-1 subset validate laxly — the face never
false-reports. The `xsd_structural` conformance family runs row-for-row
through `tests/conformance.rs`.

Schema compilation applies the Schema Component Constraints (#916):
`Schema::compile`, `compile_file` and `compile_set` reject schemas
with naming, occurrence, wildcard, annotation, identity-constraint,
derivation, facet, reference, include/import and content-model
violations through `moxml::xsd_constraints::check_schema` (the pure
Rust mirror of moxml/moxml-ruby's `SchemaCheck`; findings are
`"<rule>: <message>"` strings). Engine compile-error classes the
facade re-evaluates (unsupported-pattern, UPA, facet applicability
and lexical value, identity-constraint XPath subset, substitution
group, derivation, annotation/include/import source errors) are
classified by `xsd::untrusted_engine_error` and refuted when the
constraint checker finds no violation, so valid schemas the engine
rejects still compile. Engine lexical findings that schema pattern
facets accept are dismissed.

Schema version selection is exposed through `xsd::SchemaVersion`
(`Auto`, `Xsd10`, `Xsd11`; `SchemaVersion::parse("auto" | "1.0" |
"1.1")`) and the `compile_with_version`, `compile_file_with_version`
and `compile_set_with_version` entry points; `Schema::version()`
reports the effective version (`Auto` follows `vc:minVersion="1.1"`
or `@version="1.1"`). XSD 1.1 core constructs — `xs:assert`,
`xs:assertion`, `xs:alternative` conditional type assignment,
`xs:openContent`/`xs:defaultOpenContent`, `xs:override` and the
`explicitTimezone` facet — compile under the 1.1 selection, and the
explicit 1.1 selection arms the engine's 1.1 processor dialect
(`leptris_xsd_set_processor_dialect`).

## Feature combinations (native and wasm32)

| Build | Features | Contents |
|---|---|---|
| Default | `default` (= `wasm-bindings`, `strict-admission`) | model + document (ReferenceEngine XML) + strict wildcard admission; standalone JS faces on wasm32 |
| Embedded WASM library | `default-features = false` | model + document XML; no `wasm-bindgen`/`js-sys`, no quick-xml |
| Embedded native engine | `default-features = false` | leptris-rs XML + HTML face, yeptris-rs JSON/YAML, teptris-rs TOML; **no quick-xml**, no `wasm-bindgen`/`js-sys` |
| Embedded native engine + strict admission | `default-features = false, features = ["strict-admission"]` | adds the quick-xml strict-admission face |
| Standalone JS model faces | `wasm-bindings` (wasm32) | `wasm-bindgen`/`js-sys` + strict-admission |

Native builds link the vendored leptris-rs/yeptris-rs engines and
`teptris-rs` (install libteptris or set `TEPTRIS_LIB_PATH`, or rely on
the sibling build discovery in `build.rs`); wasm32 embedded builds omit
the native engine family. `wasm-bindings` implies `strict-admission`
because the wasm face exports the strict-admission rows; embedded
builds without `strict-admission` carry no quick-xml.

## Engine family interface

moxml-rs is the full Rust interface for the engine family (moxml-rs#46):

- `moxml::leptris`, `moxml::yeptris`, `moxml::teptris` re-export the
  three engine crates intact.
- `moxml::json` and `moxml::yaml` delegate to `yeptris-rs`.
- `moxml::toml` delegates to `teptris-rs`.
- `LeptrisEngine` and the HTML/XSD faces use `leptris-rs`.
