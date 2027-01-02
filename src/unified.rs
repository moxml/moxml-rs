//! One document model across XML, HTML, JSON, YAML and TOML (moxml-rs#890).
//!
//! [`UnifiedDocument`] wraps a parsed document in any of the five formats
//! ([`Format`]) and exposes one API for parsing, serialization, cross-format
//! projection, querying, canonicalization/digesting and diffing:
//!
//! ```no_run
//! use moxml::unified::{Format, UnifiedDocument};
//!
//! # fn main() -> Result<(), moxml::unified::Error> {
//! let json = UnifiedDocument::parse(Format::Json, r#"{"root":{"item":["a","b"]}}"#)?;
//! // Project JSON to XML, query it with XPath, then back to YAML.
//! let xml = json.project(Format::Xml)?;
//! assert_eq!(
//!     xml.xpath("count(//item)", &Default::default())?,
//!     moxml::xpath::XPathValue::Number(2.0)
//! );
//! let result = json.query("/root/item/0")?;
//! assert_eq!(
//!     result.pointer().flatten().and_then(|value| value.as_str()),
//!     Some("a")
//! );
//! assert!(xml.canonical_digest()?.len() == 64);
//! # Ok(())
//! # }
//! ```
//!
//! # Formats and representations
//!
//! | format | underlying representation | accessor |
//! |---|---|---|
//! | XML | [`crate::document::Document`] (moxml arena) | [`UnifiedDocument::as_xml`] |
//! | HTML | [`crate::document::Document`] (WHATWG-parsed arena) | [`UnifiedDocument::as_html`] |
//! | JSON | `yeptris::Value` | [`UnifiedDocument::as_json`] |
//! | YAML | `yeptris::Value` | [`UnifiedDocument::as_yaml`] |
//! | TOML | `teptris::Value` | [`UnifiedDocument::as_toml`] |
//!
//! [`UnifiedDocument::serialize`] uses the native serializer for the
//! document's own format; `to_xml` / `to_html` / `to_json` / `to_yaml` /
//! `to_toml` project to a target format and serialize it natively. A
//! format-neutral value tree ([`UnifiedValue`]) is the bridge used by
//! projections, data-format queries, canonicalization and diffs
//! ([`UnifiedDocument::to_value`] / [`UnifiedDocument::from_value`]).
//!
//! # Projection rules
//!
//! Projections are **not lossless**; each rule below is exact.
//!
//! ## XML/HTML ⇄ data value tree
//!
//! One document maps to an object keyed by the root element's qualified
//! name: `{"root": <element-content>}` (or `{"p:root": ...}`). An element's
//! content value is:
//!
//! - `null` — an empty element with no attributes, namespace declarations,
//!   child elements or text;
//! - a string — a leaf element's direct text content (text and CDATA
//!   concatenated; whitespace preserved);
//! - an object otherwise, with entries in this order:
//!   - `"@xmlns"` / `"@xmlns:p"` — namespace declarations written on this
//!     element (the URI string);
//!   - `"@attr"` / `"@p:attr"` — attributes (value strings, qualified
//!     names);
//!   - `"#text"` — direct text content when the element has child elements
//!     and the text contains non-whitespace characters (whitespace-only
//!     inter-element text is dropped);
//!   - `"<qualified-name>"` — child elements grouped by qualified name in
//!     order of first appearance: a single child is its content value,
//!     repeated children are an array of content values.
//!
//! Comments, processing instructions and the interleaving order of text and
//! elements inside mixed content are not represented; CDATA becomes text;
//! child elements are grouped by name (so `<a/><b/><a/>` becomes two `a`
//! entries then `b` in the resulting object). Namespaces are carried by
//! qualified names plus `@xmlns` declarations.
//!
//! The reverse mapping (data value tree → XML/HTML) is:
//!
//! - An object with exactly one non-reserved key that is a valid XML
//!   qualified name is the root element: `{"root": ...}` becomes
//!   `<root>...</root>`.
//! - Any other root value is wrapped in `<root>...</root>`: objects become
//!   the root's attributes/text/children, arrays become repeated `<item>`
//!   children, scalars become text (`null` is empty).
//! - Inside an element's object: `@xmlns` / `@xmlns:p` declare namespaces;
//!   `@name` keys become attributes (scalars stringified; `null` is `""`);
//!   `#text` becomes text; every other key must be a valid XML qualified
//!   name and becomes a child element. An array value repeats the element
//!   once per item; an array as an element's own content produces repeated
//!   `<item>` children; objects nest recursively; booleans become
//!   `true`/`false`, numbers use the canonical number spelling.
//! - Prefixes must be bound by an `@xmlns:p` declaration on the element or
//!   an ancestor, and every element/attribute name must be a valid XML
//!   qualified name, otherwise the projection fails with
//!   [`Error::NotRepresentable`]. Empty arrays produce no elements, an empty
//!   string and `null` both produce an empty element, and duplicate object
//!   keys collapse last-value-wins — these are documented losses.
//! - XML → JSON → XML round-trips element names, attributes, namespace
//!   declarations, text and child grouping; comments, PIs, mixed content
//!   order and the distinction between `null`/empty string are lost.
//!
//! ## JSON / YAML / TOML ⇄ unified value
//!
//! - JSON and YAML parse to the same `yeptris::Value` tree; YAML tags are
//!   unwrapped (they do not survive projections, canonicalization or diff);
//!   YAML mapping keys are stringified (`true`, `false`, `null` and numbers
//!   use their canonical text; collection keys fail with
//!   [`Error::UnsupportedValue`]); duplicate object keys collapse
//!   last-value-wins while keeping the first occurrence's position.
//! - TOML tables are objects, arrays are arrays, strings/booleans/integers/
//!   floats map directly. TOML datetimes become their RFC 3339 string
//!   spelling (`Datetime`'s `Display`, e.g. `1979-05-27T07:32:00+00:00`);
//!   the native TOML type is preserved by `serialize()`.
//! - Value → JSON/YAML uses `yeptris::Value`; value → TOML requires an
//!   object root, rejects `null` anywhere, rejects unsigned integers above
//!   `i64::MAX`, and otherwise builds `teptris::Value`. Value → JSON rejects
//!   non-finite floats (YAML `.nan`/`.inf`, TOML `nan`/`inf`) with
//!   [`Error::NotRepresentable`] rather than emitting non-JSON text.
//! - Projecting XML/HTML to XML/HTML keeps the parsed document arena
//!   unchanged (XML and HTML serialization of the same tree); projecting a
//!   data document to HTML builds the projected arena and serializes it
//!   with the HTML method.
//!
//! # Queries
//!
//! - [`UnifiedDocument::xpath`] (XML/HTML only) delegates to the crate's
//!   XPath 1.0 engine against the document node with namespace bindings.
//! - [`UnifiedDocument::pointer`] evaluates RFC 6901 JSON Pointers against
//!   the unified value tree (for XML/HTML, the element-tree projection):
//!   `""` is the whole document; `~1` and `~0` unescape to `/` and `~`;
//!   a syntactically invalid pointer is [`Error::InvalidQuery`], while a
//!   valid pointer that resolves to nothing (missing member, out-of-range
//!   index, scalar intermediate, `-`) returns `Ok(None)`.
//! - [`UnifiedDocument::jsonpath`] evaluates a documented JSONPath subset
//!   against the unified value tree and returns every matched value in
//!   traversal order. Grammar: `$` (root) followed by `.name`, `.*`,
//!   `['name']` / `["name"]` (with `\\`, `\'`, `\"`, `\/`, `\n`, `\t`,
//!   `\r`, `\b`, `\f`, `\uXXXX` escapes), `[n]` (non-negative array
//!   index), `[*]`, `..name`, `..*`, `..['name']`. Filters (`[?...]`),
//!   slices (`[a:b]`), unions and negative indices are rejected with
//!   [`Error::InvalidQuery`]. `..name` matches every object member with
//!   that key in pre-order (including matches nested inside arrays and
//!   objects); `..*` yields every descendant value except the root.
//! - [`UnifiedDocument::query`] dispatches: an expression whose trimmed
//!   form starts with `$` is JSONPath for every format (evaluated over the
//!   unified value tree); otherwise XML/HTML evaluate XPath (empty
//!   namespace map) and JSON/YAML/TOML evaluate JSON Pointer. Results are
//!   wrapped in [`QueryResult`].
//!
//! # Canonicalization and digest
//!
//! - **XML** and **HTML**: W3C Canonical XML 1.0 (inclusive, comments
//!   dropped) via the document model's committed C14N implementation
//!   (`Document::canonicalize`). For HTML this is the moxml-defined
//!   application of C14N to the WHATWG-parsed arena tree (e.g. void
//!   elements canonicalize as empty paired elements). The digest is the
//!   lowercase SHA-256 hex of the canonical bytes, identical to
//!   `Document::canonical_digest`.
//! - **JSON, YAML and TOML**: the moxml canonical data form — a canonical
//!   JSON rendering of the unified value tree, so any two documents among
//!   these three formats with the same unified value digest identically.
//!   Rules (JCS-shaped, RFC 8785-style, implemented here rather than
//!   claimed as full RFC 8785 conformance):
//!   - no insignificant whitespace; object members separated by `,`, key
//!     and value by `:`;
//!   - object keys sorted by UTF-16 code units; duplicate keys collapse
//!     last-value-wins;
//!   - strings: minimal escaping (`\"`, `\\`, `\b`, `\t`, `\n`, `\f`,
//!     `\r`, other control characters below U+0020 as lowercase `\u00xx`);
//!     `/` and non-ASCII characters are emitted directly as UTF-8;
//!   - numbers: integers (including `u64`) emit exact decimal digits;
//!     floats use ECMAScript-style shortest-round-trip formatting
//!     (`1.0` → `1`, `-0.0` → `0`, `1e21` → `1e+21`, `1e-7` → `1e-7`,
//!     decimal form for decimal exponents in `[-6, 21)`); non-finite floats
//!     are rejected with [`Error::NotRepresentable`];
//!   - no trailing newline.
//! - **Cross-format**: two JSON/YAML/TOML documents with equal unified
//!   value trees (including TOML datetime ↔ JSON string with the same
//!   RFC 3339 spelling) have the same canonical form and digest. XML/HTML
//!   canonical forms are C14N documents and are compared with each other
//!   (e.g. XML and HTML projections of the same arena share a digest);
//!   XML/HTML are **not** claimed to share a digest with the data formats
//!   because the XML⇄data projections are lossy.
//!
//! # Diff
//!
//! [`UnifiedDocument::diff`] returns a structured [`Change`] list:
//!
//! - **XML/HTML vs XML/HTML**: compares the element trees. Paths are
//!   XPath-like (`/root[1]/item[2]`, attributes and namespace declarations
//!   as `/root[1]/@id`, `/root[1]/@xmlns:p`, text as
//!   `/root[1]/text()[1]`). Attributes and namespace declarations are
//!   compared by name (order-independent); child elements are matched by
//!   qualified name in document order within each name group (relative
//!   order between different element names is not reported); text uses the
//!   same normalization as the element-tree projection (whitespace-only
//!   inter-element text is ignored, leaf and mixed text is exact).
//!   Comments, PIs and CDATA-vs-text distinction are not compared. When the
//!   root element names differ a single `Changed` change is reported at
//!   `/` with the old and new `{root-name: content}` objects.
//! - **Any other pair** (data formats and mixed XML/HTML vs data): compares
//!   the unified value trees with JSON Pointer paths (`/a/0/b`, `~0`/`~1`
//!   escaped). Object key order is not a change; added/removed subtrees are
//!   reported once at their path; arrays compare by index; numbers compare
//!   by canonical numeric value (`1 == 1.0`, `-0 == 0`); added entries map
//!   to `Added`, missing entries to `Removed`, and differing values or
//!   types to `Changed`.

#![cfg(not(target_arch = "wasm32"))]

use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt;

use sha2::{Digest, Sha256};
use teptris::{Table as TomlTable, Value as TomlValue};
use yeptris::{Mapping as YeptrisMapping, Number as YeptrisNumber, Value as YeptrisValue};

use crate::document::{valid_name, Document, ElementSpec, Error as DocumentError, NodeId, QName};
use crate::formats;
use crate::xpath::XPathValue;

/// A document format handled by the unified model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    /// XML.
    Xml,
    /// HTML (WHATWG parse lane).
    Html,
    /// JSON.
    Json,
    /// YAML.
    Yaml,
    /// TOML.
    Toml,
}

impl Format {
    /// Parse a format name (`xml`, `html`/`htm`, `json`, `yaml`/`yml`,
    /// `toml`; ASCII case-insensitive).
    pub fn parse(name: &str) -> Option<Format> {
        match name.trim().to_ascii_lowercase().as_str() {
            "xml" => Some(Format::Xml),
            "html" | "htm" => Some(Format::Html),
            "json" => Some(Format::Json),
            "yaml" | "yml" => Some(Format::Yaml),
            "toml" => Some(Format::Toml),
            _ => None,
        }
    }

    /// The canonical lowercase format name.
    pub fn as_str(self) -> &'static str {
        match self {
            Format::Xml => "xml",
            Format::Html => "html",
            Format::Json => "json",
            Format::Yaml => "yaml",
            Format::Toml => "toml",
        }
    }

    /// Whether the format is an XML-family arena document (XML or HTML).
    pub fn is_markup(self) -> bool {
        matches!(self, Format::Xml | Format::Html)
    }

    /// Best-effort format detection from document text.
    ///
    /// Rules (documented heuristic; explicit [`UnifiedDocument::parse`]
    /// should be used when the format is known):
    /// 1. a leading `<?xml` → XML;
    /// 2. `<!doctype html` (case-insensitive) or `<html` → HTML, any other
    ///    leading `<` → XML;
    /// 3. a leading `{` (valid JSON object) → JSON, otherwise YAML;
    /// 4. a leading `[`: JSON when it parses as JSON, otherwise YAML or
    ///    TOML by the line heuristic below;
    /// 5. `---` or `%` at the start → YAML;
    /// 6. the first meaningful line: a TOML table header (`[...]`, not a
    ///    flow list with commas), `- ` list item or `:` before any `=`
    ///    → YAML; `=` before any `:` → TOML;
    /// 7. fallback: JSON if it parses as JSON, else YAML if it parses as
    ///    YAML, else TOML.
    pub fn detect(input: &str) -> Format {
        let text = input.strip_prefix('\u{feff}').unwrap_or(input).trim_start();
        let lower = text.to_ascii_lowercase();
        if text.starts_with("<?xml") {
            return Format::Xml;
        }
        if lower.starts_with("<!doctype html") || lower.starts_with("<html") {
            return Format::Html;
        }
        if text.starts_with('<') {
            return Format::Xml;
        }
        if text.starts_with('{') {
            return if formats::json::parse(text).is_ok() {
                Format::Json
            } else {
                Format::Yaml
            };
        }
        if text.starts_with('[') {
            if formats::json::parse(text).is_ok() {
                return Format::Json;
            }
        } else if text.starts_with("---") || text.starts_with('%') {
            return Format::Yaml;
        }
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') && !line.contains(',') {
                return Format::Toml;
            }
            if line.starts_with("- ") || line == "-" {
                return Format::Yaml;
            }
            let eq = line.find('=');
            let colon = line.find(':');
            match (eq, colon) {
                (Some(e), Some(c)) => {
                    return if e < c { Format::Toml } else { Format::Yaml };
                }
                (Some(_), None) => return Format::Toml,
                (None, Some(_)) => return Format::Yaml,
                (None, None) => break,
            }
        }
        if formats::json::parse(text).is_ok() {
            Format::Json
        } else if formats::yaml::parse(text).is_ok() {
            Format::Yaml
        } else {
            Format::Toml
        }
    }
}

impl fmt::Display for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Unified-model failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// XML/HTML document parse, serialize, build or XPath failure.
    Document(DocumentError),
    /// JSON engine failure.
    Json(String),
    /// YAML engine failure.
    Yaml(String),
    /// TOML engine failure.
    Toml(String),
    /// The source value has no representation in the requested target
    /// format (e.g. `null` in TOML, a non-finite float in JSON, an invalid
    /// or unbound XML name in a data-to-XML projection).
    NotRepresentable(String),
    /// A query expression is invalid or unsupported.
    InvalidQuery(String),
    /// A source data value cannot be converted to the unified value tree
    /// (e.g. a YAML mapping key that is a collection).
    UnsupportedValue(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Document(error) => write!(f, "document error: {error}"),
            Error::Json(message) => write!(f, "JSON error: {message}"),
            Error::Yaml(message) => write!(f, "YAML error: {message}"),
            Error::Toml(message) => write!(f, "TOML error: {message}"),
            Error::NotRepresentable(message) => write!(f, "not representable: {message}"),
            Error::InvalidQuery(message) => write!(f, "invalid query: {message}"),
            Error::UnsupportedValue(message) => write!(f, "unsupported value: {message}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<DocumentError> for Error {
    fn from(error: DocumentError) -> Error {
        Error::Document(error)
    }
}

/// Result type for the unified model.
pub type Result<T> = std::result::Result<T, Error>;

/// A format-neutral value tree: the bridge for projections, data-format
/// queries, canonicalization and diffs.
#[derive(Debug, Clone, PartialEq)]
pub enum UnifiedValue {
    /// JSON `null`.
    Null,
    /// Boolean.
    Bool(bool),
    /// Signed integer.
    Integer(i64),
    /// Unsigned integer above `i64::MAX` (YAML/JSON can carry `u64`).
    Unsigned(u64),
    /// Floating-point number (may be non-finite when sourced from YAML/TOML).
    Float(f64),
    /// String.
    String(String),
    /// Array (order significant).
    Array(Vec<UnifiedValue>),
    /// Object, insertion-ordered entries with unique string keys (duplicate
    /// source keys collapse last-value-wins).
    Object(Vec<(String, UnifiedValue)>),
}

impl UnifiedValue {
    /// The string value, if this is a string.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            UnifiedValue::String(value) => Some(value),
            _ => None,
        }
    }

    /// The array items, if this is an array.
    pub fn as_array(&self) -> Option<&[UnifiedValue]> {
        match self {
            UnifiedValue::Array(items) => Some(items),
            _ => None,
        }
    }

    /// Whether this is `null`.
    pub fn is_null(&self) -> bool {
        matches!(self, UnifiedValue::Null)
    }

    /// Member lookup on an object (last duplicate wins).
    pub fn get(&self, key: &str) -> Option<&UnifiedValue> {
        match self {
            UnifiedValue::Object(entries) => entries
                .iter()
                .rev()
                .find(|(entry_key, _)| entry_key == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }
}

/// The result of [`UnifiedDocument::query`].
#[derive(Debug, Clone, PartialEq)]
pub enum QueryResult {
    /// XML/HTML XPath result (see [`crate::xpath::XPathValue`]).
    XPath(XPathValue),
    /// JSON Pointer result (`None` when the pointer resolves to nothing).
    Pointer(Option<UnifiedValue>),
    /// JSONPath matches in traversal order.
    JsonPath(Vec<UnifiedValue>),
}

impl QueryResult {
    /// The XPath result, when this came from XPath.
    pub fn xpath(&self) -> Option<&XPathValue> {
        match self {
            QueryResult::XPath(value) => Some(value),
            _ => None,
        }
    }

    /// The JSON Pointer result, when this came from a pointer.
    pub fn pointer(&self) -> Option<Option<&UnifiedValue>> {
        match self {
            QueryResult::Pointer(value) => Some(value.as_ref()),
            _ => None,
        }
    }

    /// The JSONPath matches, when this came from JSONPath.
    pub fn jsonpath(&self) -> Option<&[UnifiedValue]> {
        match self {
            QueryResult::JsonPath(values) => Some(values),
            _ => None,
        }
    }
}

/// The kind of a [`Change`] in a unified diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    /// Present only in the new document.
    Added,
    /// Present only in the old document.
    Removed,
    /// Present in both with a different value.
    Changed,
}

/// One structured change produced by [`UnifiedDocument::diff`].
#[derive(Debug, Clone, PartialEq)]
pub struct Change {
    /// XPath-like path for XML/HTML tree diffs, JSON Pointer path for
    /// unified value diffs.
    pub path: String,
    /// Added, removed or changed.
    pub kind: ChangeKind,
    /// Old value (`None` for `Added`).
    pub old: Option<UnifiedValue>,
    /// New value (`None` for `Removed`).
    pub new: Option<UnifiedValue>,
}

#[derive(Debug, Clone)]
enum Inner {
    Xml(Document),
    Html(Document),
    Json(YeptrisValue),
    Yaml(YeptrisValue),
    Toml(TomlValue),
}

/// A document in any of the five supported formats.
#[derive(Debug, Clone)]
pub struct UnifiedDocument {
    inner: Inner,
}

impl UnifiedDocument {
    /// Wraps a parsed XML document.
    pub fn from_xml(document: Document) -> UnifiedDocument {
        UnifiedDocument {
            inner: Inner::Xml(document),
        }
    }

    /// Wraps a parsed HTML document arena.
    pub fn from_html(document: Document) -> UnifiedDocument {
        UnifiedDocument {
            inner: Inner::Html(document),
        }
    }

    /// Wraps a parsed JSON value.
    pub fn from_json(value: YeptrisValue) -> UnifiedDocument {
        UnifiedDocument {
            inner: Inner::Json(value),
        }
    }

    /// Wraps a parsed YAML value.
    pub fn from_yaml(value: YeptrisValue) -> UnifiedDocument {
        UnifiedDocument {
            inner: Inner::Yaml(value),
        }
    }

    /// Wraps a parsed TOML value.
    pub fn from_toml(value: TomlValue) -> UnifiedDocument {
        UnifiedDocument {
            inner: Inner::Toml(value),
        }
    }

    /// The document's format.
    pub fn format(&self) -> Format {
        match &self.inner {
            Inner::Xml(_) => Format::Xml,
            Inner::Html(_) => Format::Html,
            Inner::Json(_) => Format::Json,
            Inner::Yaml(_) => Format::Yaml,
            Inner::Toml(_) => Format::Toml,
        }
    }

    /// The underlying XML document, when this is an XML document.
    pub fn as_xml(&self) -> Option<&Document> {
        match &self.inner {
            Inner::Xml(document) => Some(document),
            _ => None,
        }
    }

    /// The underlying HTML document arena, when this is an HTML document.
    pub fn as_html(&self) -> Option<&Document> {
        match &self.inner {
            Inner::Html(document) => Some(document),
            _ => None,
        }
    }

    /// The underlying arena document for XML or HTML.
    pub fn as_document(&self) -> Option<&Document> {
        match &self.inner {
            Inner::Xml(document) | Inner::Html(document) => Some(document),
            _ => None,
        }
    }

    /// The underlying JSON value, when this is a JSON document.
    pub fn as_json(&self) -> Option<&YeptrisValue> {
        match &self.inner {
            Inner::Json(value) => Some(value),
            _ => None,
        }
    }

    /// The underlying YAML value, when this is a YAML document.
    pub fn as_yaml(&self) -> Option<&YeptrisValue> {
        match &self.inner {
            Inner::Yaml(value) => Some(value),
            _ => None,
        }
    }

    /// The underlying TOML value, when this is a TOML document.
    pub fn as_toml(&self) -> Option<&TomlValue> {
        match &self.inner {
            Inner::Toml(value) => Some(value),
            _ => None,
        }
    }

    /// Consumes the wrapper, returning the XML document when this is XML.
    pub fn into_xml(self) -> Option<Document> {
        match self.inner {
            Inner::Xml(document) => Some(document),
            _ => None,
        }
    }

    /// Consumes the wrapper, returning the HTML arena when this is HTML.
    pub fn into_html(self) -> Option<Document> {
        match self.inner {
            Inner::Html(document) => Some(document),
            _ => None,
        }
    }

    /// Consumes the wrapper, returning the arena document for XML or HTML.
    pub fn into_document(self) -> Option<Document> {
        match self.inner {
            Inner::Xml(document) | Inner::Html(document) => Some(document),
            _ => None,
        }
    }

    /// Consumes the wrapper, returning the JSON value when this is JSON.
    pub fn into_json(self) -> Option<YeptrisValue> {
        match self.inner {
            Inner::Json(value) => Some(value),
            _ => None,
        }
    }

    /// Consumes the wrapper, returning the YAML value when this is YAML.
    pub fn into_yaml(self) -> Option<YeptrisValue> {
        match self.inner {
            Inner::Yaml(value) => Some(value),
            _ => None,
        }
    }

    /// Consumes the wrapper, returning the TOML value when this is TOML.
    pub fn into_toml(self) -> Option<TomlValue> {
        match self.inner {
            Inner::Toml(value) => Some(value),
            _ => None,
        }
    }

    /// Parses `input` in `format`.
    pub fn parse(format: Format, input: &str) -> Result<UnifiedDocument> {
        UnifiedDocument::parse_bytes(format, input.as_bytes())
    }

    /// Parses `input` bytes in `format` (data formats must be UTF-8).
    pub fn parse_bytes(format: Format, input: &[u8]) -> Result<UnifiedDocument> {
        Ok(match format {
            Format::Xml => UnifiedDocument {
                inner: Inner::Xml(Document::parse(input)?),
            },
            Format::Html => UnifiedDocument {
                inner: Inner::Html(Document::parse_html(input)?),
            },
            Format::Json => {
                let value = formats::json::parse(
                    std::str::from_utf8(input)
                        .map_err(|_| Error::Document(DocumentError::Encoding))?,
                )
                .map_err(|error| Error::Json(error.to_string()))?;
                UnifiedDocument {
                    inner: Inner::Json(value),
                }
            }
            Format::Yaml => {
                let value = formats::yaml::parse(
                    std::str::from_utf8(input)
                        .map_err(|_| Error::Document(DocumentError::Encoding))?,
                )
                .map_err(|error| Error::Yaml(error.to_string()))?;
                UnifiedDocument {
                    inner: Inner::Yaml(value),
                }
            }
            Format::Toml => {
                let value = formats::toml::parse(
                    std::str::from_utf8(input)
                        .map_err(|_| Error::Document(DocumentError::Encoding))?,
                )
                .map_err(|error| Error::Toml(error.to_string()))?;
                UnifiedDocument {
                    inner: Inner::Toml(value),
                }
            }
        })
    }

    /// Detects the format with [`Format::detect`] and parses it.
    ///
    /// When parsing under the detected format fails, the other formats in
    /// the same family are tried (XML/HTML; JSON/YAML/TOML) before the
    /// original error is returned. Ambiguous inputs are best parsed with
    /// an explicit format.
    pub fn parse_auto(input: &str) -> Result<UnifiedDocument> {
        let detected = Format::detect(input);
        match UnifiedDocument::parse(detected, input) {
            Ok(document) => Ok(document),
            Err(primary) => {
                let fallbacks: &[Format] = match detected {
                    Format::Xml => &[Format::Html],
                    Format::Html => &[Format::Xml],
                    Format::Json => &[Format::Yaml, Format::Toml],
                    Format::Yaml => &[Format::Toml, Format::Json],
                    Format::Toml => &[Format::Yaml, Format::Json],
                };
                for &candidate in fallbacks {
                    if let Ok(document) = UnifiedDocument::parse(candidate, input) {
                        return Ok(document);
                    }
                }
                Err(primary)
            }
        }
    }

    /// Native serialization for the document's own format.
    pub fn serialize(&self) -> Result<String> {
        match &self.inner {
            Inner::Xml(document) => document.to_xml().map_err(Error::Document),
            Inner::Html(document) => document.to_html().map_err(Error::Document),
            Inner::Json(value) => {
                formats::json::serialize(value).map_err(|error| Error::Json(error.to_string()))
            }
            Inner::Yaml(value) => {
                formats::yaml::serialize(value).map_err(|error| Error::Yaml(error.to_string()))
            }
            Inner::Toml(value) => {
                formats::toml::serialize(value).map_err(|error| Error::Toml(error.to_string()))
            }
        }
    }

    /// Converts the document to the format-neutral [`UnifiedValue`] tree
    /// (the element-tree projection for XML/HTML).
    pub fn to_value(&self) -> Result<UnifiedValue> {
        match &self.inner {
            Inner::Xml(document) | Inner::Html(document) => xml_document_to_value(document),
            Inner::Json(value) | Inner::Yaml(value) => yeptris_to_unified(value),
            Inner::Toml(value) => Ok(teptris_to_unified(value)),
        }
    }

    /// Builds a document of `format` from a [`UnifiedValue`] tree, using the
    /// projection rules documented at the module level.
    pub fn from_value(format: Format, value: &UnifiedValue) -> Result<UnifiedDocument> {
        Ok(match format {
            Format::Xml => UnifiedDocument {
                inner: Inner::Xml(value_to_xml_document(value)?),
            },
            Format::Html => UnifiedDocument {
                inner: Inner::Html(value_to_xml_document(value)?),
            },
            Format::Json => {
                ensure_json_representable(value, "")?;
                UnifiedDocument {
                    inner: Inner::Json(unified_to_yeptris(value)),
                }
            }
            Format::Yaml => UnifiedDocument {
                inner: Inner::Yaml(unified_to_yeptris(value)),
            },
            Format::Toml => UnifiedDocument {
                inner: Inner::Toml(unified_to_teptris_root(value)?),
            },
        })
    }

    /// Projects the document to `target` format.
    ///
    /// Projecting to the same format clones the document. XML ↔ HTML keep
    /// the parsed arena document and change only the serialization method;
    /// all other pairs go through the unified value tree (`to_value` +
    /// `from_value`), so the projection rules and losses documented at the
    /// module level apply.
    pub fn project(&self, target: Format) -> Result<UnifiedDocument> {
        if target == self.format() {
            return Ok(self.clone());
        }
        match (&self.inner, target) {
            (Inner::Xml(document), Format::Html) => Ok(UnifiedDocument {
                inner: Inner::Html(document.clone()),
            }),
            (Inner::Html(document), Format::Xml) => Ok(UnifiedDocument {
                inner: Inner::Xml(document.clone()),
            }),
            _ => {
                let value = self.to_value()?;
                UnifiedDocument::from_value(target, &value)
            }
        }
    }

    /// Projects to XML and serializes natively.
    pub fn to_xml(&self) -> Result<String> {
        self.project(Format::Xml)?.serialize()
    }

    /// Projects to HTML and serializes natively.
    pub fn to_html(&self) -> Result<String> {
        self.project(Format::Html)?.serialize()
    }

    /// Projects to JSON and serializes natively.
    pub fn to_json(&self) -> Result<String> {
        self.project(Format::Json)?.serialize()
    }

    /// Projects to YAML and serializes natively.
    pub fn to_yaml(&self) -> Result<String> {
        self.project(Format::Yaml)?.serialize()
    }

    /// Projects to TOML and serializes natively.
    pub fn to_toml(&self) -> Result<String> {
        self.project(Format::Toml)?.serialize()
    }

    /// Evaluates an XPath 1.0 expression against an XML/HTML document.
    ///
    /// Only XML and HTML documents support XPath; other formats return
    /// [`Error::InvalidQuery`]. The expression evaluates against the
    /// document node with the supplied namespace prefix bindings.
    pub fn xpath(
        &self,
        expression: &str,
        namespaces: &HashMap<String, String>,
    ) -> Result<XPathValue> {
        match &self.inner {
            Inner::Xml(document) | Inner::Html(document) => document
                .xpath_with(expression, namespaces)
                .map_err(Error::Document),
            _ => Err(Error::InvalidQuery(format!(
                "xpath is only available for XML and HTML documents (this document is {})",
                self.format()
            ))),
        }
    }

    /// Evaluates an RFC 6901 JSON Pointer against the unified value tree.
    ///
    /// Works for every format (XML/HTML use the element-tree projection).
    /// `""` addresses the whole document. A syntactically invalid pointer
    /// (not empty and not starting with `/`, or a malformed `~` escape)
    /// returns [`Error::InvalidQuery`]; a valid pointer that resolves to
    /// nothing returns `Ok(None)`.
    pub fn pointer(&self, pointer: &str) -> Result<Option<UnifiedValue>> {
        let tokens = parse_pointer(pointer).map_err(Error::InvalidQuery)?;
        let value = self.to_value()?;
        Ok(pointer_get(&value, &tokens))
    }

    /// Evaluates the documented JSONPath subset against the unified value
    /// tree.
    ///
    /// Works for every format (XML/HTML use the element-tree projection).
    /// See the module documentation for the exact grammar and semantics.
    pub fn jsonpath(&self, expression: &str) -> Result<Vec<UnifiedValue>> {
        let steps = parse_jsonpath(expression).map_err(Error::InvalidQuery)?;
        let value = self.to_value()?;
        Ok(eval_jsonpath(&value, &steps))
    }

    /// Unified query entry point.
    ///
    /// Dispatch rule: an expression whose trimmed form starts with `$` is a
    /// JSONPath for every format (evaluated over the unified value tree);
    /// otherwise XML/HTML documents evaluate XPath with an empty namespace
    /// map and JSON/YAML/TOML documents evaluate a JSON Pointer (so `/a/b`
    /// is XPath on XML/HTML and a pointer on data formats).
    pub fn query(&self, expression: &str) -> Result<QueryResult> {
        let trimmed = expression.trim();
        if trimmed.starts_with('$') {
            return Ok(QueryResult::JsonPath(self.jsonpath(trimmed)?));
        }
        match self.format() {
            Format::Xml | Format::Html => {
                Ok(QueryResult::XPath(self.xpath(trimmed, &HashMap::new())?))
            }
            _ => Ok(QueryResult::Pointer(self.pointer(expression)?)),
        }
    }

    /// The canonical form for this document's format.
    ///
    /// - XML and HTML: inclusive W3C Canonical XML 1.0 (comments dropped)
    ///   from the document model's C14N implementation.
    /// - JSON, YAML and TOML: the canonical JSON rendering of the unified
    ///   value tree (see the module documentation for the exact rules).
    pub fn canonicalize(&self) -> Result<String> {
        match &self.inner {
            Inner::Xml(document) | Inner::Html(document) => {
                document.canonicalize().map_err(Error::Document)
            }
            Inner::Json(_) | Inner::Yaml(_) | Inner::Toml(_) => {
                let value = self.to_value()?;
                canonical_json(&value)
            }
        }
    }

    /// Lowercase SHA-256 hex digest of [`UnifiedDocument::canonicalize`].
    pub fn canonical_digest(&self) -> Result<String> {
        let canonical = self.canonicalize()?;
        Ok(sha256_hex(canonical.as_bytes()))
    }

    /// Structured diff against another document.
    ///
    /// XML/HTML pairs compare element trees with XPath-like paths; every
    /// other pair (data formats, and mixed XML/HTML vs data) compares
    /// unified value trees with JSON Pointer paths. See the module
    /// documentation for the exact comparison rules.
    pub fn diff(&self, other: &UnifiedDocument) -> Result<Vec<Change>> {
        let self_arena = matches!(self.inner, Inner::Xml(_) | Inner::Html(_));
        let other_arena = matches!(other.inner, Inner::Xml(_) | Inner::Html(_));
        let mut changes = Vec::new();
        if self_arena && other_arena {
            let left = self.as_document().expect("arena document");
            let right = other.as_document().expect("arena document");
            diff_xml_documents(left, right, &mut changes)?;
        } else {
            let left = self.to_value()?;
            let right = other.to_value()?;
            diff_values(&left, &right, "", &mut changes);
        }
        Ok(changes)
    }
}

// ---------------------------------------------------------------------
// Projection: XML/HTML element tree <-> unified value
// ---------------------------------------------------------------------

fn xml_document_to_value(document: &Document) -> Result<UnifiedValue> {
    let root = document.root();
    let name = document.name(root)?.qualified();
    let content = xml_element_content(document, root)?;
    Ok(UnifiedValue::Object(vec![(name, content)]))
}

fn xml_element_content(document: &Document, id: NodeId) -> Result<UnifiedValue> {
    let attributes = document.attributes(id)?;
    let xmlns = document.namespace_declarations(id)?;
    let children = document.child_elements(id)?;
    let text = document.text(id)?;

    if attributes.is_empty() && xmlns.is_empty() && children.is_empty() {
        return Ok(if text.is_empty() {
            UnifiedValue::Null
        } else {
            UnifiedValue::String(text)
        });
    }

    let mut entries: Vec<(String, UnifiedValue)> = Vec::new();
    for declaration in xmlns {
        let key = match declaration.prefix {
            Some(prefix) => format!("@xmlns:{prefix}"),
            None => "@xmlns".to_string(),
        };
        entries.push((key, UnifiedValue::String(declaration.uri)));
    }
    for attribute in attributes {
        entries.push((
            format!("@{}", attribute.name.qualified()),
            UnifiedValue::String(attribute.value.clone()),
        ));
    }
    let significant_text = if children.is_empty() {
        !text.is_empty()
    } else {
        !text.trim().is_empty()
    };
    if significant_text {
        entries.push(("#text".to_string(), UnifiedValue::String(text)));
    }

    let mut groups: Vec<(String, Vec<NodeId>)> = Vec::new();
    for child in children {
        let name = document.name(child)?.qualified();
        if let Some((_, ids)) = groups.iter_mut().find(|(group, _)| group == &name) {
            ids.push(child);
        } else {
            groups.push((name, vec![child]));
        }
    }
    for (name, ids) in groups {
        let mut values = Vec::with_capacity(ids.len());
        for child_id in ids {
            values.push(xml_element_content(document, child_id)?);
        }
        let value = if values.len() == 1 {
            values.pop().expect("one value")
        } else {
            UnifiedValue::Array(values)
        };
        entries.push((name, value));
    }
    Ok(UnifiedValue::Object(entries))
}

#[derive(Debug, Clone, Default)]
struct XmlScope {
    default_ns: Option<String>,
    prefixes: HashMap<String, String>,
}

impl XmlScope {
    fn with_declarations(&self, declarations: &[(Option<String>, String)]) -> XmlScope {
        let mut scope = self.clone();
        for (prefix, uri) in declarations {
            match prefix {
                None => {
                    scope.default_ns = if uri.is_empty() {
                        None
                    } else {
                        Some(uri.clone())
                    };
                }
                Some(prefix) => {
                    scope.prefixes.insert(prefix.clone(), uri.clone());
                }
            }
        }
        scope
    }

    fn resolve_element(&self, prefix: Option<&str>, local: &str, qualified: &str) -> Result<QName> {
        match prefix {
            Some(prefix) => {
                let uri = self.prefixes.get(prefix).ok_or_else(|| {
                    Error::NotRepresentable(format!(
                        "unbound namespace prefix '{prefix}' in element name '{qualified}'"
                    ))
                })?;
                Ok(QName::ns(Some(prefix), local, uri))
            }
            None => match &self.default_ns {
                Some(uri) => Ok(QName::ns(None, local, uri)),
                None => Ok(QName::local(local)),
            },
        }
    }

    fn resolve_attribute(
        &self,
        prefix: Option<&str>,
        local: &str,
        qualified: &str,
    ) -> Result<QName> {
        match prefix {
            Some(prefix) => {
                let uri = self.prefixes.get(prefix).ok_or_else(|| {
                    Error::NotRepresentable(format!(
                        "unbound namespace prefix '{prefix}' in attribute name '{qualified}'"
                    ))
                })?;
                Ok(QName::ns(Some(prefix), local, uri))
            }
            // Unprefixed attributes are never in the default namespace.
            None => Ok(QName::local(local)),
        }
    }
}

fn parse_qname(name: &str) -> Option<(Option<&str>, &str)> {
    if name.is_empty() {
        return None;
    }
    match name.split_once(':') {
        Some((prefix, local)) => {
            if prefix.is_empty() || local.contains(':') {
                return None;
            }
            if valid_name(prefix) && valid_name(local) && prefix != "xmlns" {
                Some((Some(prefix), local))
            } else {
                None
            }
        }
        None => {
            if valid_name(name) {
                Some((None, name))
            } else {
                None
            }
        }
    }
}

fn is_element_key(key: &str) -> bool {
    !key.starts_with('@') && !key.starts_with('#') && parse_qname(key).is_some()
}

fn value_to_xml_document(value: &UnifiedValue) -> Result<Document> {
    let (root_name, root_content) = match value {
        UnifiedValue::Object(entries) if entries.len() == 1 && is_element_key(&entries[0].0) => {
            (entries[0].0.as_str(), &entries[0].1)
        }
        other => ("root", other),
    };
    let spec = build_xml_element(root_name, root_content, &XmlScope::default())?;
    Document::build(spec).map_err(Error::Document)
}

fn build_xml_element(
    name: &str,
    content: &UnifiedValue,
    inherited: &XmlScope,
) -> Result<ElementSpec> {
    let (prefix, local) = parse_qname(name)
        .ok_or_else(|| Error::NotRepresentable(format!("invalid XML element name '{name}'")))?;

    let mut declarations: Vec<(Option<String>, String)> = Vec::new();
    if let UnifiedValue::Object(entries) = content {
        for (key, value) in deduped_refs(entries) {
            if key == "@xmlns" {
                declarations.push((None, scalar_to_text(value)?));
            } else if let Some(prefix) = key.strip_prefix("@xmlns:") {
                if prefix.is_empty() || !valid_name(prefix) || prefix == "xmlns" {
                    return Err(Error::NotRepresentable(format!(
                        "invalid namespace prefix '{prefix}' in '{key}'"
                    )));
                }
                let uri = scalar_to_text(value)?;
                if uri.is_empty() {
                    return Err(Error::NotRepresentable(format!(
                        "namespace prefix '{prefix}' cannot bind an empty URI"
                    )));
                }
                declarations.push((Some(prefix.to_string()), uri));
            }
        }
    }
    let scope = inherited.with_declarations(&declarations);
    let qname = scope.resolve_element(prefix, local, name)?;
    let mut spec = ElementSpec::new(qname);
    for (prefix, uri) in &declarations {
        spec = spec.declare(prefix.as_deref(), uri);
    }

    match content {
        UnifiedValue::Null => {}
        UnifiedValue::Bool(value) => {
            spec = spec.text(if *value { "true" } else { "false" });
        }
        UnifiedValue::Integer(value) => {
            spec = spec.text(&value.to_string());
        }
        UnifiedValue::Unsigned(value) => {
            spec = spec.text(&value.to_string());
        }
        UnifiedValue::Float(value) => {
            let text = if value.is_finite() {
                format_js_number(*value)
            } else {
                value.to_string()
            };
            spec = spec.text(&text);
        }
        UnifiedValue::String(value) => {
            if !value.is_empty() {
                spec = spec.text(value);
            }
        }
        UnifiedValue::Array(items) => {
            for item in items {
                spec = spec.child(build_xml_element("item", item, &scope)?);
            }
        }
        UnifiedValue::Object(entries) => {
            for (key, value) in deduped_refs(entries) {
                if key == "@xmlns" || key.starts_with("@xmlns:") {
                    continue;
                }
                if key == "#text" {
                    let text = scalar_to_text(value)?;
                    if !text.is_empty() {
                        spec = spec.text(&text);
                    }
                } else if let Some(attribute_name) = key.strip_prefix('@') {
                    let (prefix, local) = parse_qname(attribute_name).ok_or_else(|| {
                        Error::NotRepresentable(format!(
                            "invalid XML attribute name '{attribute_name}'"
                        ))
                    })?;
                    let qname = scope.resolve_attribute(prefix, local, attribute_name)?;
                    let text = scalar_to_text(value)?;
                    spec = spec.attr(qname, &text);
                } else {
                    if !is_element_key(key) {
                        return Err(Error::NotRepresentable(format!(
                            "invalid XML element name '{key}'"
                        )));
                    }
                    match value {
                        UnifiedValue::Array(items) => {
                            for item in items {
                                spec = spec.child(build_xml_element(key, item, &scope)?);
                            }
                        }
                        other => {
                            spec = spec.child(build_xml_element(key, other, &scope)?);
                        }
                    }
                }
            }
        }
    }
    Ok(spec)
}

fn scalar_to_text(value: &UnifiedValue) -> Result<String> {
    match value {
        UnifiedValue::Null => Ok(String::new()),
        UnifiedValue::Bool(value) => Ok(if *value { "true" } else { "false" }.to_string()),
        UnifiedValue::Integer(value) => Ok(value.to_string()),
        UnifiedValue::Unsigned(value) => Ok(value.to_string()),
        UnifiedValue::Float(value) => Ok(if value.is_finite() {
            format_js_number(*value)
        } else {
            value.to_string()
        }),
        UnifiedValue::String(value) => Ok(value.clone()),
        UnifiedValue::Array(_) | UnifiedValue::Object(_) => Err(Error::NotRepresentable(
            "expected a scalar value (string, number, boolean or null)".into(),
        )),
    }
}

// ---------------------------------------------------------------------
// Projection: JSON/YAML/TOML value trees <-> unified value
// ---------------------------------------------------------------------

fn deduped_refs(entries: &[(String, UnifiedValue)]) -> Vec<(&str, &UnifiedValue)> {
    let mut out: Vec<(&str, &UnifiedValue)> = Vec::with_capacity(entries.len());
    for (key, value) in entries {
        if let Some(slot) = out.iter_mut().find(|(seen, _)| *seen == key.as_str()) {
            slot.1 = value;
        } else {
            out.push((key.as_str(), value));
        }
    }
    out
}

fn yeptris_to_unified(value: &YeptrisValue) -> Result<UnifiedValue> {
    match value {
        YeptrisValue::Null => Ok(UnifiedValue::Null),
        YeptrisValue::Bool(value) => Ok(UnifiedValue::Bool(*value)),
        YeptrisValue::Number(number) => Ok(match number {
            YeptrisNumber::I64(value) => UnifiedValue::Integer(*value),
            YeptrisNumber::U64(value) => {
                if *value <= i64::MAX as u64 {
                    UnifiedValue::Integer(*value as i64)
                } else {
                    UnifiedValue::Unsigned(*value)
                }
            }
            YeptrisNumber::F64(value) => UnifiedValue::Float(*value),
        }),
        YeptrisValue::String(value) => Ok(UnifiedValue::String(value.clone())),
        YeptrisValue::Sequence(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(yeptris_to_unified(item)?);
            }
            Ok(UnifiedValue::Array(out))
        }
        YeptrisValue::Mapping(mapping) => {
            let mut entries: Vec<(String, UnifiedValue)> = Vec::new();
            for (key, value) in &mapping.0 {
                let key = yeptris_key_to_string(key)?;
                let value = yeptris_to_unified(value)?;
                if let Some(slot) = entries.iter_mut().find(|(seen, _)| *seen == key) {
                    slot.1 = value;
                } else {
                    entries.push((key, value));
                }
            }
            Ok(UnifiedValue::Object(entries))
        }
        YeptrisValue::Tagged(tagged) => yeptris_to_unified(&tagged.value),
    }
}

fn yeptris_key_to_string(key: &YeptrisValue) -> Result<String> {
    match key {
        YeptrisValue::String(value) => Ok(value.clone()),
        YeptrisValue::Bool(value) => Ok(if *value { "true" } else { "false" }.to_string()),
        YeptrisValue::Null => Ok("null".to_string()),
        YeptrisValue::Number(number) => Ok(match number {
            YeptrisNumber::I64(value) => value.to_string(),
            YeptrisNumber::U64(value) => value.to_string(),
            YeptrisNumber::F64(value) => {
                if value.is_finite() {
                    format_js_number(*value)
                } else {
                    value.to_string()
                }
            }
        }),
        YeptrisValue::Tagged(tagged) => yeptris_key_to_string(&tagged.value),
        YeptrisValue::Sequence(_) | YeptrisValue::Mapping(_) => Err(Error::UnsupportedValue(
            "YAML mapping key is a collection; unified object keys must be strings".into(),
        )),
    }
}

fn unified_to_yeptris(value: &UnifiedValue) -> YeptrisValue {
    match value {
        UnifiedValue::Null => YeptrisValue::Null,
        UnifiedValue::Bool(value) => YeptrisValue::Bool(*value),
        UnifiedValue::Integer(value) => YeptrisValue::Number(YeptrisNumber::I64(*value)),
        UnifiedValue::Unsigned(value) => YeptrisValue::Number(YeptrisNumber::U64(*value)),
        UnifiedValue::Float(value) => YeptrisValue::Number(YeptrisNumber::F64(*value)),
        UnifiedValue::String(value) => YeptrisValue::String(value.clone()),
        UnifiedValue::Array(items) => {
            YeptrisValue::Sequence(items.iter().map(unified_to_yeptris).collect())
        }
        UnifiedValue::Object(entries) => {
            let mut pairs = Vec::new();
            for (key, value) in deduped_refs(entries) {
                pairs.push((
                    YeptrisValue::String(key.to_string()),
                    unified_to_yeptris(value),
                ));
            }
            YeptrisValue::Mapping(YeptrisMapping(pairs))
        }
    }
}

fn ensure_json_representable(value: &UnifiedValue, path: &str) -> Result<()> {
    match value {
        UnifiedValue::Float(number) if !number.is_finite() => {
            Err(Error::NotRepresentable(format!(
                "non-finite number has no JSON representation at '{}'",
                if path.is_empty() { "/" } else { path }
            )))
        }
        UnifiedValue::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                ensure_json_representable(item, &format!("{path}/{index}"))?;
            }
            Ok(())
        }
        UnifiedValue::Object(entries) => {
            for (key, item) in deduped_refs(entries) {
                ensure_json_representable(item, &pointer_join(path, key))?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn raw_toml_number_to_unified(lexeme: &str) -> UnifiedValue {
    let cleaned = lexeme.replace('_', "");
    let lower = cleaned.to_ascii_lowercase();
    let prefixed = lower.starts_with("0x") || lower.starts_with("0o") || lower.starts_with("0b");
    let float_lexeme = !prefixed
        && (lower.contains('.')
            || lower.contains('e')
            || matches!(
                lower.as_str(),
                "inf" | "+inf" | "-inf" | "nan" | "+nan" | "-nan"
            ));
    if float_lexeme {
        return cleaned
            .parse::<f64>()
            .map(UnifiedValue::Float)
            .unwrap_or_else(|_| UnifiedValue::String(lexeme.to_string()));
    }
    let radix = if let Some(rest) = lower.strip_prefix("0x") {
        Some((rest, 16))
    } else if let Some(rest) = lower.strip_prefix("0o") {
        Some((rest, 8))
    } else {
        lower.strip_prefix("0b").map(|rest| (rest, 2))
    };
    if let Some((digits, radix)) = radix {
        if let Ok(value) = u64::from_str_radix(digits, radix) {
            return i64::try_from(value)
                .map(UnifiedValue::Integer)
                .unwrap_or(UnifiedValue::Unsigned(value));
        }
        return UnifiedValue::String(lexeme.to_string());
    }
    if let Ok(value) = cleaned.parse::<i64>() {
        return UnifiedValue::Integer(value);
    }
    if let Ok(value) = cleaned.parse::<u64>() {
        return UnifiedValue::Unsigned(value);
    }
    UnifiedValue::String(lexeme.to_string())
}

fn teptris_to_unified(value: &TomlValue) -> UnifiedValue {
    match value {
        TomlValue::String(value) => UnifiedValue::String(value.clone()),
        TomlValue::Integer(value) => UnifiedValue::Integer(*value),
        TomlValue::Float(value) => UnifiedValue::Float(*value),
        TomlValue::RawNumber(lexeme) => raw_toml_number_to_unified(lexeme),
        TomlValue::Boolean(value) => UnifiedValue::Bool(*value),
        TomlValue::Datetime(value) => UnifiedValue::String(value.to_string()),
        TomlValue::Array(items) => {
            UnifiedValue::Array(items.iter().map(teptris_to_unified).collect())
        }
        TomlValue::Table(table) => UnifiedValue::Object(
            table
                .iter()
                .map(|(key, value)| (key.to_string(), teptris_to_unified(value)))
                .collect(),
        ),
    }
}

fn unified_to_teptris_root(value: &UnifiedValue) -> Result<TomlValue> {
    match value {
        UnifiedValue::Object(entries) => {
            let mut items = Vec::new();
            for (key, value) in deduped_refs(entries) {
                items.push((
                    key.to_string(),
                    unified_to_teptris(value, &pointer_join("", key))?,
                ));
            }
            Ok(TomlValue::Table(TomlTable::from_entries(items)))
        }
        _ => Err(Error::NotRepresentable(
            "TOML document root must be an object (table)".into(),
        )),
    }
}

fn unified_to_teptris(value: &UnifiedValue, path: &str) -> Result<TomlValue> {
    match value {
        UnifiedValue::Null => Err(Error::NotRepresentable(format!(
            "TOML has no null value at '{}' (project to JSON or YAML instead)",
            if path.is_empty() { "/" } else { path }
        ))),
        UnifiedValue::Bool(value) => Ok(TomlValue::Boolean(*value)),
        UnifiedValue::Integer(value) => Ok(TomlValue::Integer(*value)),
        UnifiedValue::Unsigned(value) => {
            i64::try_from(*value).map(TomlValue::Integer).map_err(|_| {
                Error::NotRepresentable(format!(
                    "integer {value} at '{path}' exceeds the TOML 64-bit signed range"
                ))
            })
        }
        UnifiedValue::Float(value) => Ok(TomlValue::Float(*value)),
        UnifiedValue::String(value) => Ok(TomlValue::String(value.clone())),
        UnifiedValue::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (index, item) in items.iter().enumerate() {
                out.push(unified_to_teptris(item, &format!("{path}/{index}"))?);
            }
            Ok(TomlValue::Array(out))
        }
        UnifiedValue::Object(entries) => {
            let mut out = Vec::new();
            for (key, item) in deduped_refs(entries) {
                out.push((
                    key.to_string(),
                    unified_to_teptris(item, &pointer_join(path, key))?,
                ));
            }
            Ok(TomlValue::Table(TomlTable::from_entries(out)))
        }
    }
}

// ---------------------------------------------------------------------
// Queries: JSON Pointer and JSONPath
// ---------------------------------------------------------------------

fn parse_pointer(pointer: &str) -> std::result::Result<Vec<String>, String> {
    if pointer.is_empty() {
        return Ok(Vec::new());
    }
    let Some(rest) = pointer.strip_prefix('/') else {
        return Err("JSON Pointer must be empty or start with '/'".into());
    };
    let mut tokens = Vec::new();
    for raw in rest.split('/') {
        let mut token = String::with_capacity(raw.len());
        let mut chars = raw.chars();
        while let Some(c) = chars.next() {
            if c == '~' {
                match chars.next() {
                    Some('0') => token.push('~'),
                    Some('1') => token.push('/'),
                    Some(other) => return Err(format!("invalid JSON Pointer escape '~{other}'")),
                    None => return Err("invalid JSON Pointer escape '~' at end".into()),
                }
            } else {
                token.push(c);
            }
        }
        tokens.push(token);
    }
    Ok(tokens)
}

fn pointer_get(value: &UnifiedValue, tokens: &[String]) -> Option<UnifiedValue> {
    let mut current = value;
    for token in tokens {
        match current {
            UnifiedValue::Object(entries) => {
                let (_, next) = entries.iter().rev().find(|(key, _)| key == token)?;
                current = next;
            }
            UnifiedValue::Array(items) => {
                if token == "-" {
                    return None;
                }
                if token.is_empty()
                    || !token.chars().all(|c| c.is_ascii_digit())
                    || (token.len() > 1 && token.starts_with('0'))
                {
                    return None;
                }
                let index: usize = token.parse().ok()?;
                current = items.get(index)?;
            }
            _ => return None,
        }
    }
    Some(current.clone())
}

#[derive(Debug, Clone, PartialEq)]
enum JsonPathStep {
    Key(String),
    Index(usize),
    Wildcard,
    DescendantKey(String),
    DescendantWildcard,
}

enum BracketSelector {
    Key(String),
    Index(usize),
    Wildcard,
}

fn parse_jsonpath(expression: &str) -> std::result::Result<Vec<JsonPathStep>, String> {
    let expression = expression.trim();
    let bytes = expression.as_bytes();
    if bytes.first() != Some(&b'$') {
        return Err("JSONPath must start with '$'".into());
    }
    let mut steps = Vec::new();
    let mut index = 1usize;
    while index < bytes.len() {
        match bytes[index] {
            b'.' => {
                if bytes.get(index + 1) == Some(&b'.') {
                    index += 2;
                    if index >= bytes.len() {
                        return Err("expected a selector after '..'".into());
                    }
                    if bytes[index] == b'*' {
                        index += 1;
                        steps.push(JsonPathStep::DescendantWildcard);
                        continue;
                    }
                    if bytes[index] == b'[' {
                        let (selector, next) = parse_bracket_selector(expression, index)?;
                        match selector {
                            BracketSelector::Key(key) => {
                                steps.push(JsonPathStep::DescendantKey(key));
                            }
                            BracketSelector::Wildcard => {
                                steps.push(JsonPathStep::DescendantWildcard);
                            }
                            BracketSelector::Index(_) => {
                                return Err("unsupported array-index selector after '..'".into());
                            }
                        }
                        index = next;
                        continue;
                    }
                    let start = index;
                    while index < bytes.len() && !is_jsonpath_delimiter(bytes[index]) {
                        index += 1;
                    }
                    if start == index {
                        return Err("expected a member name after '..'".into());
                    }
                    steps.push(JsonPathStep::DescendantKey(
                        expression[start..index].to_string(),
                    ));
                } else {
                    index += 1;
                    if index >= bytes.len() {
                        return Err("expected a member name after '.'".into());
                    }
                    if bytes[index] == b'*' {
                        index += 1;
                        steps.push(JsonPathStep::Wildcard);
                        continue;
                    }
                    let start = index;
                    while index < bytes.len() && !is_jsonpath_delimiter(bytes[index]) {
                        index += 1;
                    }
                    if start == index {
                        return Err("expected a member name after '.'".into());
                    }
                    steps.push(JsonPathStep::Key(expression[start..index].to_string()));
                }
            }
            b'[' => {
                let (selector, next) = parse_bracket_selector(expression, index)?;
                match selector {
                    BracketSelector::Key(key) => steps.push(JsonPathStep::Key(key)),
                    BracketSelector::Index(index) => steps.push(JsonPathStep::Index(index)),
                    BracketSelector::Wildcard => steps.push(JsonPathStep::Wildcard),
                }
                index = next;
            }
            _ => {
                let ch = expression[index..].chars().next().unwrap_or('?');
                return Err(format!(
                    "unexpected character '{ch}' in JSONPath at byte {index}"
                ));
            }
        }
    }
    Ok(steps)
}

fn is_jsonpath_delimiter(byte: u8) -> bool {
    matches!(byte, b'.' | b'[' | b']' | b' ' | b'\t' | b'\n' | b'\r')
}

fn parse_bracket_selector(
    expression: &str,
    start: usize,
) -> std::result::Result<(BracketSelector, usize), String> {
    let bytes = expression.as_bytes();
    let mut index = start + 1;
    if index >= bytes.len() {
        return Err("unterminated '[' in JSONPath".into());
    }
    if bytes[index] == b'*' {
        index += 1;
        if bytes.get(index) != Some(&b']') {
            return Err("expected ']' after '*' in JSONPath".into());
        }
        return Ok((BracketSelector::Wildcard, index + 1));
    }
    if bytes[index] == b'\'' || bytes[index] == b'"' {
        let quote = bytes[index];
        index += 1;
        let mut key = String::new();
        let mut closed = false;
        while index < bytes.len() {
            let ch = expression[index..].chars().next().expect("char boundary");
            if ch == quote as char {
                index += 1;
                closed = true;
                break;
            }
            if ch == '\\' {
                index += 1;
                let escaped = expression[index..]
                    .chars()
                    .next()
                    .ok_or_else(|| "dangling escape in JSONPath key".to_string())?;
                index += escaped.len_utf8();
                match escaped {
                    '\\' => key.push('\\'),
                    '\'' => key.push('\''),
                    '"' => key.push('"'),
                    '/' => key.push('/'),
                    'n' => key.push('\n'),
                    't' => key.push('\t'),
                    'r' => key.push('\r'),
                    'b' => key.push('\u{0008}'),
                    'f' => key.push('\u{000C}'),
                    'u' => {
                        if index + 4 > expression.len() {
                            return Err("invalid \\u escape in JSONPath key".into());
                        }
                        let hex = &expression[index..index + 4];
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| "invalid \\u escape in JSONPath key".to_string())?;
                        let decoded = char::from_u32(code)
                            .ok_or_else(|| "invalid \\u escape in JSONPath key".to_string())?;
                        key.push(decoded);
                        index += 4;
                    }
                    other => return Err(format!("unsupported escape '\\{other}' in JSONPath key")),
                }
                continue;
            }
            key.push(ch);
            index += ch.len_utf8();
        }
        if !closed {
            return Err("unterminated quoted key in JSONPath".into());
        }
        if bytes.get(index) != Some(&b']') {
            return Err("expected ']' after quoted key in JSONPath".into());
        }
        return Ok((BracketSelector::Key(key), index + 1));
    }
    if bytes[index] == b'?' {
        return Err("JSONPath filter expressions ('[?...]') are not supported".into());
    }
    if bytes[index] == b'-' {
        return Err("negative JSONPath array indices are not supported".into());
    }
    if bytes[index].is_ascii_digit() {
        let start_digits = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if bytes.get(index) != Some(&b']') {
            return Err("expected ']' after JSONPath array index".into());
        }
        let parsed: usize = expression[start_digits..index]
            .parse()
            .map_err(|_| "invalid JSONPath array index".to_string())?;
        return Ok((BracketSelector::Index(parsed), index + 1));
    }
    let ch = expression[index..].chars().next().unwrap_or('?');
    Err(format!(
        "unsupported JSONPath bracket selector starting with '{ch}'"
    ))
}

fn eval_jsonpath(root: &UnifiedValue, steps: &[JsonPathStep]) -> Vec<UnifiedValue> {
    let mut current = vec![root.clone()];
    for step in steps {
        let mut next = Vec::new();
        for value in &current {
            match step {
                JsonPathStep::Key(key) => {
                    if let UnifiedValue::Object(entries) = value {
                        if let Some((_, found)) =
                            entries.iter().rev().find(|(entry_key, _)| entry_key == key)
                        {
                            next.push(found.clone());
                        }
                    }
                }
                JsonPathStep::Index(index) => {
                    if let UnifiedValue::Array(items) = value {
                        if let Some(found) = items.get(*index) {
                            next.push(found.clone());
                        }
                    }
                }
                JsonPathStep::Wildcard => match value {
                    UnifiedValue::Array(items) => next.extend(items.iter().cloned()),
                    UnifiedValue::Object(entries) => {
                        for (_, found) in deduped_refs(entries) {
                            next.push(found.clone());
                        }
                    }
                    _ => {}
                },
                JsonPathStep::DescendantKey(key) => {
                    collect_descendant_key(value, key, &mut next);
                }
                JsonPathStep::DescendantWildcard => {
                    collect_descendant_wildcard(value, &mut next);
                }
            }
        }
        current = next;
        if current.is_empty() {
            break;
        }
    }
    current
}

fn collect_descendant_key(value: &UnifiedValue, key: &str, out: &mut Vec<UnifiedValue>) {
    match value {
        UnifiedValue::Object(entries) => {
            for (entry_key, entry_value) in deduped_refs(entries) {
                if entry_key == key {
                    out.push(entry_value.clone());
                }
                collect_descendant_key(entry_value, key, out);
            }
        }
        UnifiedValue::Array(items) => {
            for item in items {
                collect_descendant_key(item, key, out);
            }
        }
        _ => {}
    }
}

fn collect_descendant_wildcard(value: &UnifiedValue, out: &mut Vec<UnifiedValue>) {
    match value {
        UnifiedValue::Object(entries) => {
            for (_, entry_value) in deduped_refs(entries) {
                out.push(entry_value.clone());
                collect_descendant_wildcard(entry_value, out);
            }
        }
        UnifiedValue::Array(items) => {
            for item in items {
                out.push(item.clone());
                collect_descendant_wildcard(item, out);
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------
// Canonicalization and digest
// ---------------------------------------------------------------------

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn utf16_cmp(left: &str, right: &str) -> Ordering {
    left.encode_utf16().cmp(right.encode_utf16())
}

fn pointer_join(base: &str, token: &str) -> String {
    let mut out = String::with_capacity(base.len() + token.len() + 1);
    out.push_str(base);
    out.push('/');
    for ch in token.chars() {
        match ch {
            '~' => out.push_str("~0"),
            '/' => out.push_str("~1"),
            other => out.push(other),
        }
    }
    out
}

fn canonical_json(value: &UnifiedValue) -> Result<String> {
    let mut out = String::new();
    write_canonical_json(value, &mut out)?;
    Ok(out)
}

fn write_canonical_json(value: &UnifiedValue, out: &mut String) -> Result<()> {
    match value {
        UnifiedValue::Null => out.push_str("null"),
        UnifiedValue::Bool(true) => out.push_str("true"),
        UnifiedValue::Bool(false) => out.push_str("false"),
        UnifiedValue::Integer(value) => out.push_str(&value.to_string()),
        UnifiedValue::Unsigned(value) => out.push_str(&value.to_string()),
        UnifiedValue::Float(value) => {
            if !value.is_finite() {
                return Err(Error::NotRepresentable(format!(
                    "non-finite number {value} has no canonical JSON form"
                )));
            }
            out.push_str(&format_js_number(*value));
        }
        UnifiedValue::String(value) => write_canonical_json_string(value, out),
        UnifiedValue::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_canonical_json(item, out)?;
            }
            out.push(']');
        }
        UnifiedValue::Object(entries) => {
            let mut refs = deduped_refs(entries);
            refs.sort_by(|left, right| utf16_cmp(left.0, right.0));
            out.push('{');
            for (index, (key, item)) in refs.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_canonical_json_string(key, out);
                out.push(':');
                write_canonical_json(item, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_canonical_json_string(value: &str, out: &mut String) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{0009}' => out.push_str("\\t"),
            '\u{000A}' => out.push_str("\\n"),
            '\u{000C}' => out.push_str("\\f"),
            '\u{000D}' => out.push_str("\\r"),
            ch if (ch as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", ch as u32);
            }
            ch => out.push(ch),
        }
    }
    out.push('"');
}

/// ECMAScript-style shortest number formatting (JSON.stringify-shaped).
fn format_js_number(value: f64) -> String {
    if value == 0.0 {
        return "0".to_string();
    }
    let negative = value.is_sign_negative();
    let abs = value.abs();
    let scientific = format!("{abs:e}");
    let (mantissa, exponent_text) = scientific.split_once('e').expect("scientific notation");
    let exponent: i32 = exponent_text.parse().expect("scientific exponent");
    let digits: String = mantissa.chars().filter(|ch| *ch != '.').collect();
    let digit_count = digits.len() as i32;
    let point = exponent + 1;
    let mut out = String::new();
    if negative {
        out.push('-');
    }
    if digit_count <= point && point <= 21 {
        out.push_str(&digits);
        for _ in 0..(point - digit_count) {
            out.push('0');
        }
    } else if 0 < point && point <= 21 {
        out.push_str(&digits[..point as usize]);
        out.push('.');
        out.push_str(&digits[point as usize..]);
    } else if -6 < point && point <= 0 {
        out.push_str("0.");
        for _ in 0..(-point) {
            out.push('0');
        }
        out.push_str(&digits);
    } else {
        out.push_str(&digits[..1]);
        if digit_count > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        let exponent = point - 1;
        if exponent >= 0 {
            out.push('+');
        } else {
            out.push('-');
        }
        out.push_str(&exponent.abs().to_string());
    }
    out
}

// ---------------------------------------------------------------------
// Diff
// ---------------------------------------------------------------------

fn diff_xml_documents(left: &Document, right: &Document, out: &mut Vec<Change>) -> Result<()> {
    let left_root = left.root();
    let right_root = right.root();
    let left_name = left.name(left_root)?.qualified();
    let right_name = right.name(right_root)?.qualified();
    if left_name != right_name {
        let old = UnifiedValue::Object(vec![(
            left_name.clone(),
            xml_element_content(left, left_root)?,
        )]);
        let new = UnifiedValue::Object(vec![(
            right_name.clone(),
            xml_element_content(right, right_root)?,
        )]);
        out.push(Change {
            path: "/".to_string(),
            kind: ChangeKind::Changed,
            old: Some(old),
            new: Some(new),
        });
        return Ok(());
    }
    diff_xml_elements(
        left,
        left_root,
        right,
        right_root,
        &format!("/{left_name}[1]"),
        out,
    )
}

fn xml_attribute_map(document: &Document, id: NodeId) -> Result<Vec<(String, String)>> {
    let mut map: Vec<(String, String)> = Vec::new();
    for declaration in document.namespace_declarations(id)? {
        let key = match declaration.prefix {
            Some(prefix) => format!("@xmlns:{prefix}"),
            None => "@xmlns".to_string(),
        };
        map.push((key, declaration.uri));
    }
    for attribute in document.attributes(id)? {
        map.push((
            format!("@{}", attribute.name.qualified()),
            attribute.value.clone(),
        ));
    }
    map.sort_by(|left, right| left.0.cmp(&right.0));
    map.dedup_by(|left, right| left.0 == right.0);
    Ok(map)
}

fn xml_direct_text(document: &Document, id: NodeId) -> Result<String> {
    let text = document.text(id)?;
    let has_children = !document.child_elements(id)?.is_empty();
    Ok(if has_children && text.trim().is_empty() {
        String::new()
    } else {
        text
    })
}

fn xml_child_groups(document: &Document, id: NodeId) -> Result<Vec<(String, Vec<NodeId>)>> {
    let mut groups: Vec<(String, Vec<NodeId>)> = Vec::new();
    for child in document.child_elements(id)? {
        let name = document.name(child)?.qualified();
        if let Some((_, ids)) = groups.iter_mut().find(|(group, _)| group == &name) {
            ids.push(child);
        } else {
            groups.push((name, vec![child]));
        }
    }
    Ok(groups)
}

fn diff_xml_elements(
    left: &Document,
    left_id: NodeId,
    right: &Document,
    right_id: NodeId,
    path: &str,
    out: &mut Vec<Change>,
) -> Result<()> {
    let left_attrs = xml_attribute_map(left, left_id)?;
    let right_attrs = xml_attribute_map(right, right_id)?;
    for (key, left_value) in &left_attrs {
        let attribute_path = format!("{path}/{key}");
        match right_attrs.iter().find(|(name, _)| name == key) {
            Some((_, right_value)) if right_value == left_value => {}
            Some((_, right_value)) => out.push(Change {
                path: attribute_path,
                kind: ChangeKind::Changed,
                old: Some(UnifiedValue::String(left_value.clone())),
                new: Some(UnifiedValue::String(right_value.clone())),
            }),
            None => out.push(Change {
                path: attribute_path,
                kind: ChangeKind::Removed,
                old: Some(UnifiedValue::String(left_value.clone())),
                new: None,
            }),
        }
    }
    for (key, right_value) in &right_attrs {
        if !left_attrs.iter().any(|(name, _)| name == key) {
            out.push(Change {
                path: format!("{path}/{key}"),
                kind: ChangeKind::Added,
                old: None,
                new: Some(UnifiedValue::String(right_value.clone())),
            });
        }
    }

    let left_text = xml_direct_text(left, left_id)?;
    let right_text = xml_direct_text(right, right_id)?;
    if left_text != right_text {
        let text_path = format!("{path}/text()[1]");
        match (left_text.is_empty(), right_text.is_empty()) {
            (true, false) => out.push(Change {
                path: text_path,
                kind: ChangeKind::Added,
                old: None,
                new: Some(UnifiedValue::String(right_text)),
            }),
            (false, true) => out.push(Change {
                path: text_path,
                kind: ChangeKind::Removed,
                old: Some(UnifiedValue::String(left_text)),
                new: None,
            }),
            _ => out.push(Change {
                path: text_path,
                kind: ChangeKind::Changed,
                old: Some(UnifiedValue::String(left_text)),
                new: Some(UnifiedValue::String(right_text)),
            }),
        }
    }

    let left_groups = xml_child_groups(left, left_id)?;
    let right_groups = xml_child_groups(right, right_id)?;
    for (name, left_ids) in &left_groups {
        match right_groups.iter().find(|(group, _)| group == name) {
            Some((_, right_ids)) => {
                let common = left_ids.len().min(right_ids.len());
                for index in 0..common {
                    let child_path = format!("{path}/{name}[{}]", index + 1);
                    diff_xml_elements(
                        left,
                        left_ids[index],
                        right,
                        right_ids[index],
                        &child_path,
                        out,
                    )?;
                }
                for (index, left_child) in left_ids.iter().enumerate().skip(common) {
                    out.push(Change {
                        path: format!("{path}/{name}[{}]", index + 1),
                        kind: ChangeKind::Removed,
                        old: Some(xml_element_content(left, *left_child)?),
                        new: None,
                    });
                }
                for (index, right_child) in right_ids.iter().enumerate().skip(common) {
                    out.push(Change {
                        path: format!("{path}/{name}[{}]", index + 1),
                        kind: ChangeKind::Added,
                        old: None,
                        new: Some(xml_element_content(right, *right_child)?),
                    });
                }
            }
            None => {
                for (index, left_child) in left_ids.iter().enumerate() {
                    out.push(Change {
                        path: format!("{path}/{name}[{}]", index + 1),
                        kind: ChangeKind::Removed,
                        old: Some(xml_element_content(left, *left_child)?),
                        new: None,
                    });
                }
            }
        }
    }
    for (name, right_ids) in &right_groups {
        if left_groups.iter().any(|(group, _)| group == name) {
            continue;
        }
        for (index, right_child) in right_ids.iter().enumerate() {
            out.push(Change {
                path: format!("{path}/{name}[{}]", index + 1),
                kind: ChangeKind::Added,
                old: None,
                new: Some(xml_element_content(right, *right_child)?),
            });
        }
    }
    Ok(())
}

fn diff_values(left: &UnifiedValue, right: &UnifiedValue, path: &str, out: &mut Vec<Change>) {
    if values_semantically_equal(left, right) {
        return;
    }
    match (left, right) {
        (UnifiedValue::Object(left_entries), UnifiedValue::Object(right_entries)) => {
            let left_refs = deduped_refs(left_entries);
            let right_refs = deduped_refs(right_entries);
            for (key, left_value) in &left_refs {
                let child_path = pointer_join(path, key);
                match right_refs.iter().find(|(name, _)| name == key) {
                    Some((_, right_value)) => {
                        diff_values(left_value, right_value, &child_path, out);
                    }
                    None => out.push(Change {
                        path: child_path,
                        kind: ChangeKind::Removed,
                        old: Some((*left_value).clone()),
                        new: None,
                    }),
                }
            }
            for (key, right_value) in &right_refs {
                if !left_refs.iter().any(|(name, _)| name == key) {
                    out.push(Change {
                        path: pointer_join(path, key),
                        kind: ChangeKind::Added,
                        old: None,
                        new: Some((*right_value).clone()),
                    });
                }
            }
        }
        (UnifiedValue::Array(left_items), UnifiedValue::Array(right_items)) => {
            let common = left_items.len().min(right_items.len());
            for index in 0..common {
                diff_values(
                    &left_items[index],
                    &right_items[index],
                    &pointer_join(path, &index.to_string()),
                    out,
                );
            }
            for (index, item) in left_items.iter().enumerate().skip(common) {
                out.push(Change {
                    path: pointer_join(path, &index.to_string()),
                    kind: ChangeKind::Removed,
                    old: Some(item.clone()),
                    new: None,
                });
            }
            for (index, item) in right_items.iter().enumerate().skip(common) {
                out.push(Change {
                    path: pointer_join(path, &index.to_string()),
                    kind: ChangeKind::Added,
                    old: None,
                    new: Some(item.clone()),
                });
            }
        }
        _ => out.push(Change {
            path: path.to_string(),
            kind: ChangeKind::Changed,
            old: Some(left.clone()),
            new: Some(right.clone()),
        }),
    }
}

fn values_semantically_equal(left: &UnifiedValue, right: &UnifiedValue) -> bool {
    match (left, right) {
        (UnifiedValue::Null, UnifiedValue::Null) => true,
        (UnifiedValue::Bool(left), UnifiedValue::Bool(right)) => left == right,
        (UnifiedValue::String(left), UnifiedValue::String(right)) => left == right,
        (
            UnifiedValue::Integer(_) | UnifiedValue::Unsigned(_) | UnifiedValue::Float(_),
            UnifiedValue::Integer(_) | UnifiedValue::Unsigned(_) | UnifiedValue::Float(_),
        ) => number_key(left) == number_key(right),
        (UnifiedValue::Array(left), UnifiedValue::Array(right)) => {
            left.len() == right.len()
                && left
                    .iter()
                    .zip(right)
                    .all(|(left, right)| values_semantically_equal(left, right))
        }
        (UnifiedValue::Object(left), UnifiedValue::Object(right)) => {
            let left_refs = deduped_refs(left);
            let right_refs = deduped_refs(right);
            left_refs.len() == right_refs.len()
                && left_refs.iter().all(|(key, left_value)| {
                    right_refs
                        .iter()
                        .find(|(right_key, _)| right_key == key)
                        .is_some_and(|(_, right_value)| {
                            values_semantically_equal(left_value, right_value)
                        })
                })
        }
        _ => false,
    }
}

fn number_key(value: &UnifiedValue) -> Option<String> {
    match value {
        UnifiedValue::Integer(value) => Some(value.to_string()),
        UnifiedValue::Unsigned(value) => Some(value.to_string()),
        UnifiedValue::Float(value) => Some(if value.is_finite() {
            format_js_number(*value)
        } else if value.is_nan() {
            "NaN".to_string()
        } else if value.is_sign_positive() {
            "Infinity".to_string()
        } else {
            "-Infinity".to_string()
        }),
        _ => None,
    }
}
