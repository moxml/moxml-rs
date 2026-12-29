# Unified five-format document model (`moxml::unified`)

Issue: moxml/moxml-ruby#890.

`moxml::unified` exposes one document model spanning XML, HTML, JSON, YAML
and TOML. A [`UnifiedDocument`] wraps the native representation of its
format and provides one API for parsing, serialization, cross-format
projection, querying, canonicalization/digesting and diffing. The module
is native-gated (the JSON/YAML/TOML engines are native-only).

| format | underlying representation | accessor |
|---|---|---|
| XML | `Document` (moxml arena, `Document::parse`) | `as_xml()` |
| HTML | `Document` (WHATWG arena, `Document::parse_html`) | `as_html()` |
| JSON | `yeptris::Value` | `as_json()` |
| YAML | `yeptris::Value` | `as_yaml()` |
| TOML | `teptris::Value` | `as_toml()` |

`as_document()` returns the arena for XML or HTML; `into_xml()` /
`into_html()` / `into_document()` / `into_json()` / `into_yaml()` /
`into_toml()` consume the wrapper. `from_xml`, `from_html`, `from_json`,
`from_yaml`, `from_toml` wrap parsed representations.

```rust
use moxml::unified::{Format, QueryResult, UnifiedDocument, UnifiedValue};

let doc = UnifiedDocument::parse(Format::Xml, r#"<root id="1"><item>a</item><item>b</item></root>"#)?;
assert_eq!(doc.format(), Format::Xml);
assert_eq!(doc.serialize()?, r#"<root id="1"><item>a</item><item>b</item></root>"#);
```

## Parsing and format detection

- `UnifiedDocument::parse(format, &str)` and `parse_bytes(format, &[u8])`
  parse in an explicit format. XML uses `Document::parse` (safe default
  policy: DOCTYPE is rejected), HTML uses `Document::parse_html` (WHATWG
  lane), JSON/YAML use `yeptris`, TOML uses `teptris`.
- `Format::parse` parses names (`xml`, `html`/`htm`, `json`, `yaml`/`yml`,
  `toml`, case-insensitive).
- `Format::detect(&str)` and `UnifiedDocument::parse_auto(&str)` use a
  documented heuristic:
  1. leading `<?xml` → XML;
  2. leading `<!doctype html` (case-insensitive) or `<html` → HTML; any
     other leading `<` → XML;
  3. leading `{`: JSON when it parses as JSON, else YAML;
  4. leading `[`: JSON when it parses as JSON, else the line heuristic;
  5. leading `---` or `%` → YAML;
  6. first meaningful line: a TOML table header (`[...]` without commas),
     `- ` list item or `:` before `=` → YAML; `=` before `:` → TOML;
  7. fallback: JSON if it parses, else YAML if it parses, else TOML.
  `parse_auto` retries the other formats in the same family (XML/HTML;
  JSON/YAML/TOML) if parsing under the detected format fails. Ambiguous
  inputs should use an explicit format.

`serialize()` uses the native serializer for the document's own format:
`Document::to_xml` / `Document::to_html` (long-form empty elements for
XML, HTML method for HTML), `yeptris::json::serialize` (compact JSON, with
the engine's trailing newline for container roots), `yeptris::to_string`
(YAML, no trailing newline), and `teptris::dump` (TOML).

## Unified value tree

`UnifiedValue` is the format-neutral bridge used by projections,
data-format queries, canonicalization and diffs:

```rust
pub enum UnifiedValue {
    Null,
    Bool(bool),
    Integer(i64),
    Unsigned(u64),   // values above i64::MAX
    Float(f64),
    String(String),
    Array(Vec<UnifiedValue>),
    Object(Vec<(String, UnifiedValue)>),
}
```

Objects are insertion-ordered with unique string keys: duplicate source
keys collapse **last-value-wins** while keeping the first occurrence's
position (matching the engines' lookup semantics). `to_value()` converts
any document to this tree and `from_value(format, &value)` builds a
document of any format from it.

Conversions:

- **JSON/YAML → unified**: `yeptris::Value` maps directly. YAML tags are
  unwrapped (tags do not survive projections, canonicalization or diff).
  YAML mapping keys are stringified: strings stay, `true`/`false`/`null`
  and numbers use their canonical text; collection keys fail with
  `Error::UnsupportedValue`. Unsigned integers at most `i64::MAX` are
  normalized to `Integer`.
- **TOML → unified**: strings, booleans, integers, floats, arrays and
  tables map directly. TOML datetimes become their RFC 3339 string
  spelling (`teptris::Datetime`'s `Display`, e.g.
  `1979-05-27T07:32:00+00:00`); native TOML serialization preserves the
  original datetime type.
- **unified → JSON/YAML**: `yeptris::Value`. Non-finite floats reject JSON
  projection (`Error::NotRepresentable`) instead of emitting the engine's
  YAML-flavoured `.nan`/`.inf` spelling; YAML projection keeps them.
- **unified → TOML**: the root must be an object (table), `null` anywhere
  is rejected (`Error::NotRepresentable`, with a JSON Pointer path),
  unsigned integers above `i64::MAX` are rejected; nested objects become
  tables, arrays become arrays (including arrays of tables and mixed
  arrays).

## Projection rules

Projections are **not lossless**; these are the exact rules.

### XML/HTML → unified value

A document maps to `{"<root-qualified-name>": <element-content>}`. An
element's content value is:

- `null` — empty element with no attributes, namespace declarations,
  child elements or text;
- a string — a leaf element's direct text content (Text and CDATA
  concatenated, whitespace preserved);
- an object otherwise, in this entry order:
  - `"@xmlns"` / `"@xmlns:p"` — namespace declarations written on this
    element (URI string);
  - `"@attr"` / `"@p:attr"` — attributes (value strings, qualified names);
  - `"#text"` — direct text content when the element has child elements
    and the text contains non-whitespace characters (whitespace-only
    inter-element text is dropped). For a leaf with attributes (no child
    elements) the exact direct text is emitted when non-empty;
  - `"<qualified-name>"` — child elements grouped by qualified name in
    first-appearance order: one child → its content value, repeated
    children → an array of content values.

Losses: comments, processing instructions, mixed-content ordering (text is
concatenated and emitted before children), CDATA-vs-text distinction, and
child element interleaving order (`<a/><b/><a/>` groups the two `a`s).
Namespaces are represented by qualified names plus `@xmlns` declarations.

### Unified value → XML/HTML

- An object with exactly one non-reserved key that is a valid XML
  qualified name is the root element: `{"root": ...}` → `<root>...</root>`.
- Any other root value is wrapped in `<root>...</root>`: objects map to
  the root's attributes/text/children, arrays to repeated `<item>`
  children, scalars to text, `null` to empty.
- Inside an element object:
  - `@xmlns` / `@xmlns:p` declare the default namespace / prefix on the
    element (the element's own name resolves under these declarations);
  - `@name` keys become attributes; scalar values are stringified
    (`true`/`false`, canonical number spelling, `null` → `""`);
  - `#text` becomes text (must be scalar);
  - every other key must be a valid XML qualified name and becomes a
    child element; an array repeats the element once per item; a nested
    object recurses; `null` is an empty element.
- An array as an element's own content produces repeated `<item>`
  children.
- Namespace prefixes must be bound by an `@xmlns:p` on the element or an
  ancestor, names must be valid XML qualified names, and prefixed
  declarations cannot bind an empty URI — otherwise the projection fails
  with `Error::NotRepresentable`. Unprefixed attributes are in no
  namespace (XML rules); unprefixed elements inherit the default
  namespace.
- Losses: empty arrays disappear, `null` and empty strings both produce
  empty elements, duplicate keys collapse last-value-wins, and JSON shapes
  without a single valid root key gain a `<root>` wrapper.

XML → JSON → XML round-trips element names, attributes, namespace
declarations, text and child grouping with an equal C14N digest for trees
without grouping/whitespace losses.

### XML ↔ HTML

XML and HTML are both arena documents. Projecting XML to HTML (or HTML to
XML) keeps the parsed arena unchanged and only changes the serialization
method: `to_xml()` expands empty/void elements as XML, `to_html()` uses
the HTML method (unclosed void elements, raw `script`/`style`). Data → HTML
builds the projected arena and serializes it with the HTML method.

### Data formats

JSON/YAML/TOML → JSON/YAML/TOML goes through the unified value tree, so
e.g. JSON → YAML, TOML → JSON, YAML → TOML all share the conversion rules
above. Projecting to the same format clones the document and uses native
serialization.

## Queries

### XPath (XML/HTML)

`xpath(expression, &namespaces) -> Result<XPathValue>` evaluates XPath 1.0
against the document node with prefix bindings (the crate's existing
engine). Other formats return `Error::InvalidQuery`.

### JSON Pointer (all formats)

`pointer("/a/b/0") -> Result<Option<UnifiedValue>>` evaluates RFC 6901
against the unified value tree (the element-tree projection for
XML/HTML):

- `""` addresses the whole document;
- `~1` unescapes to `/`, `~0` to `~`; tokens are otherwise literal;
- a syntactically invalid pointer (not empty, not starting with `/`, or a
  malformed `~` escape) returns `Error::InvalidQuery`;
- a valid pointer that resolves to nothing (missing key, out-of-range
  index, non-container intermediate, `-`, leading-zero or non-numeric array
  index) returns `Ok(None)`.

### JSONPath subset (all formats)

`jsonpath(expression) -> Result<Vec<UnifiedValue>>` evaluates against the
unified value tree and returns every match in traversal order. Supported
grammar, starting with `$` (root):

| form | meaning |
|---|---|
| `.name` | object member `name` (bare name runs to `.`, `[`, `]`, whitespace) |
| `['name']`, `["name"]` | quoted member name; escapes `\\`, `\'`, `\"`, `\/`, `\n`, `\t`, `\r`, `\b`, `\f`, `\uXXXX` |
| `[n]` | non-negative array index |
| `.*`, `[*]` | wildcard: every array item or every object value |
| `..name` | every object member named `name` anywhere in the subtree (pre-order, including through arrays) |
| `..['name']` | same, quoted name |
| `..*` | every descendant value (all object values and array items) except the root |

`$` alone yields the root value. Filters (`[?...]`), slices (`[a:b]`),
unions and negative indices are rejected with `Error::InvalidQuery`, as
are expressions that do not start with `$` or have trailing/invalid
syntax.

### Unified query dispatch

`query(expression) -> Result<QueryResult>`:

- trimmed expression starts with `$` → JSONPath for **every** format
  (evaluated over the unified value tree);
- otherwise XML/HTML → XPath (empty namespace map);
- otherwise JSON/YAML/TOML → JSON Pointer.

`QueryResult` is `XPath(XPathValue)`, `Pointer(Option<UnifiedValue>)` or
`JsonPath(Vec<UnifiedValue>)`, with `xpath()`, `pointer()` and
`jsonpath()` accessors.

## Canonicalization and digest

`canonicalize() -> Result<String>` and `canonical_digest() -> Result<String>`
(lowercase SHA-256 hex of the canonical form bytes):

- **XML and HTML — standard algorithm**: inclusive W3C Canonical XML 1.0
  with comments dropped, from the document model's committed C14N
  implementation (`Document::canonicalize`). The XML digest equals
  `Document::canonical_digest`. For HTML this is the moxml-defined
  application of C14N to the WHATWG-parsed arena tree (e.g. `<br>`
  canonicalizes as `<br></br>`); attribute order and comments do not
  affect the digest.
- **JSON, YAML and TOML — moxml canonical data form**: a canonical JSON
  rendering of the unified value tree (JCS/RFC 8785-shaped; this is a
  moxml-defined canonical form, not claimed as full RFC 8785 conformance):
  - no insignificant whitespace; `,` between array items/object members,
    `:` between key and value; no trailing newline;
  - object keys sorted by **UTF-16 code units**; duplicate keys collapse
    last-value-wins;
  - strings: minimal escaping — `\"`, `\\`, `\b`, `\t`, `\n`, `\f`, `\r`,
    and other control characters below U+0020 as lowercase `\u00xx`; `/`
    and non-ASCII characters are emitted raw as UTF-8;
  - numbers: integers (including `u64`) emit exact decimal digits; floats
    use ECMAScript-style shortest-round-trip formatting (`1.0` → `1`,
    `-0.0` → `0`, `1e21` → `1e+21`, `1e-7` → `1e-7`, decimal form for
    decimal exponents in `[-6, 21)`); non-finite floats are rejected with
    `Error::NotRepresentable`.

Digest equality rules:

- any JSON, YAML or TOML documents with the same unified value tree
  digest identically across formats (including `1 == 1.0`, `-0 == 0`,
  duplicate-key last-wins, YAML tags dropped, and TOML datetime ↔ JSON
  string with the same RFC 3339 spelling);
- XML and HTML documents canonicalize with C14N and are comparable with
  each other (including across an XML ↔ HTML projection of the same
  arena);
- XML/HTML are not claimed to share a digest with the data formats
  because the XML ⇄ data projections are lossy. Use `diff()` or compare
  projections when crossing that boundary.

## Diff

`UnifiedDocument::diff(&other) -> Result<Vec<Change>>`, where

```rust
pub struct Change {
    pub path: String,
    pub kind: ChangeKind,   // Added | Removed | Changed
    pub old: Option<UnifiedValue>,
    pub new: Option<UnifiedValue>,
}
```

### XML/HTML vs XML/HTML (element-tree diff)

Paths are XPath-like: elements `/root[1]/item[2]`, attributes and namespace
declarations `/root[1]/@id`, `/root[1]/@xmlns:p`, text
`/root[1]/text()[1]`. Element values in `old`/`new` for added/removed
subtrees are the element-tree content values.

- Attributes and namespace declarations compare by name (order
  independent); added/removed/changed values are string values.
- Child elements are matched by qualified name, index within the name
  group in document order (`/root[1]/item[2]`); relative order between
  different element names is not reported.
- Text uses the element-tree projection normalization: whitespace-only
  text in an element with child elements is ignored; leaf and mixed
  content text is compared exactly (Text + CDATA concatenated).
- Comments, processing instructions and CDATA-vs-text are not compared.
- If root element names differ, one `Changed` change is reported at `/`
  with `old`/`new` = `{"<root-name>": content}` objects.

### Everything else (unified value diff)

Any pair involving a data format (data-vs-data or XML/HTML-vs-data)
compares unified value trees with JSON Pointer paths (`/a/0/b`, `~0`/`~1`
escaped):

- object key order is not a change; keys are matched by name;
- added or removed members/subtrees are reported once at their path;
- arrays compare by index: common indices recurse; extra old indices are
  `Removed`, extra new indices are `Added`;
- numbers compare by canonical numeric value (`1 == 1.0`, `-0 == 0`;
  all NaNs compare equal);
- values or types that differ report one `Changed` at the current path.

For example, XML `<root><a>1</a></root>` and JSON
`{"root":{"a":"1"}}` have equal unified values, so their cross-format
diff is empty.
