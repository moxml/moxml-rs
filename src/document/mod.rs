//! The native (non-wasm) document API: parse, read, build, serialize,
//! parser policy.
//!
//! Direction (moxml-rs#2, `docs/data-plane.md`): the **primary surface
//! is row/batch-shaped**. [`Document::element_rows`] reads the whole
//! tree in one pass as flat [`ElementRow`]s (document order; names,
//! namespaces, attributes and the ordered content run ride the same
//! row), and [`ElementSpec`] writes a whole tree in one call
//! ([`Document::build`]). [`NodeId`] handles ([`Document::root`],
//! [`Document::name`], [`Document::children`], [`Document::append_element`],
//! ...) are the convenience layer over the same arena, never the only
//! path.
//!
//! Engine: parsing and serialization go through the [`Engine`] trait.
//! [`ReferenceEngine`] is the dependency-free XML 1.0 reader/writer;
//! with the `leptris-engine` feature, [`LeptrisEngine`] provides the
//! primary leptris XML backend and the HTML processing-model face
//! ([`Document::parse_html`], [`Document::parse_html4`],
//! [`Document::to_html`]). See `docs/native-document.md`.

use std::borrow::Cow;
use std::collections::HashMap;
use std::ops::Range;
use std::sync::Arc;

use crate::catalog::Resolver;

#[cfg(not(target_arch = "wasm32"))]
mod digest;
mod dtd;
mod error;
#[cfg(not(target_arch = "wasm32"))]
mod html;
#[cfg(not(target_arch = "wasm32"))]
mod html_fragment;
#[cfg(not(target_arch = "wasm32"))]
mod html_input;
#[cfg(not(target_arch = "wasm32"))]
mod html_scripting;
#[cfg(not(target_arch = "wasm32"))]
mod leptris_engine;
mod parse;
mod write;
mod xml_writer;

#[cfg(not(target_arch = "wasm32"))]
pub use digest::DigestFlags;
pub use error::{Error, Result};
#[cfg(not(target_arch = "wasm32"))]
pub use html::{HtmlFragment, HtmlParseMode, HtmlParseOptions, HtmlSerializeOptions};
#[cfg(not(target_arch = "wasm32"))]
pub use leptris_engine::LeptrisEngine;
pub use write::{LineEnding, SerializeOptions};
pub use xml_writer::{XmlWriteError, XmlWriteResult, XmlWriter, XmlWriterOptions};

/// The XML namespace bound to the reserved `xml` prefix.
pub const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";

/// The namespace of `xmlns` attributes; it can never be declared.
pub(crate) const XMLNS_NS: &str = "http://www.w3.org/2000/xmlns/";

/// The XML Namespaces rules for one declaration (`xmlns[:prefix]="uri"`).
pub(crate) fn check_decl(prefix: Option<&str>, uri: &str) -> Result<()> {
    if let Some(p) = prefix {
        if !valid_name(p) || p == "xmlns" || uri.is_empty() {
            return Err(Error::InvalidName(p.into()));
        }
        if (p == "xml") != (uri == XML_NS) {
            return Err(Error::InvalidName(format!(
                "{p} (the xml prefix and namespace are reserved)"
            )));
        }
    } else if uri == XML_NS {
        return Err(Error::InvalidContent(
            "the xml namespace cannot be the default namespace".into(),
        ));
    }
    if uri == XMLNS_NS {
        return Err(Error::InvalidContent(
            "the xmlns namespace cannot be declared".into(),
        ));
    }
    Ok(())
}

/// Parser safety policy. The default is the safe one: DOCTYPE is
/// rejected outright, so neither XXE nor entity-expansion attacks can
/// start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParserPolicy {
    /// Accept a DOCTYPE with an *internal* subset (general internal
    /// entities only). External entities, external subsets and
    /// parameter entities are rejected whatever this says.
    pub allow_doctype: bool,
    /// Cap on total bytes produced by entity expansion (only relevant
    /// when `allow_doctype`). Exceeding it is [`Error::EntityLimit`].
    pub max_entity_expansion: usize,
    /// Cap on element nesting.
    pub max_depth: usize,
}

impl Default for ParserPolicy {
    fn default() -> Self {
        ParserPolicy {
            allow_doctype: false,
            max_entity_expansion: 1 << 20,
            max_depth: 256,
        }
    }
}

impl ParserPolicy {
    /// Builds a policy from optional overrides: every `None` keeps the
    /// [`ParserPolicy::default()`] value for that knob. The language
    /// bindings (moxml-py's keyword arguments, the wasm face's parse
    /// options) forward their optional arguments through here, so the
    /// default stays the one safe profile.
    pub fn with_overrides(
        allow_doctype: Option<bool>,
        max_entity_expansion: Option<usize>,
        max_depth: Option<usize>,
    ) -> ParserPolicy {
        let defaults = ParserPolicy::default();
        ParserPolicy {
            allow_doctype: allow_doctype.unwrap_or(defaults.allow_doctype),
            max_entity_expansion: max_entity_expansion.unwrap_or(defaults.max_entity_expansion),
            max_depth: max_depth.unwrap_or(defaults.max_depth),
        }
    }
}

/// A parse/serialize backend.
pub trait Engine {
    /// Parses UTF-8 XML bytes under `policy`.
    fn parse(&self, xml: &[u8], policy: &ParserPolicy) -> Result<Document>;
    /// Serializes a document deterministically.
    fn serialize(&self, doc: &Document, opts: &SerializeOptions) -> Result<String>;
}

/// Opt-in recovery for malformed ampersands in character data. Attributes,
/// XML scalar validity, namespace rules and all parser safety limits retain
/// their ordinary behavior. This is not a general Ox recovery mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TextReferenceRecovery {
    #[default]
    Strict,
    /// Match Ox's 31-byte lookahead in the remaining document: an unknown
    /// semicolon form, or a full window without a semicolon, is literal text.
    /// EOF/NUL before the window completes is still a malformed reference.
    /// Invalid scalar numeric references remain errors, including Ox's
    /// historical NUL truncation and overflow behavior.
    OxLookahead31,
}

/// Treatment of literal whitespace inside attribute values. Character
/// references are decoded separately and are not affected by this option.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AttributeWhitespace {
    /// XML 1.0 attribute-value normalization (the existing default).
    #[default]
    Normalize,
    /// Preserve literal CR/LF/tab bytes as exposed by the source Ox reader.
    Preserve,
}

/// Non-safety decoding choices for the reference reader. Safety remains in
/// `ParserPolicy`; choosing a source decoding behavior never relaxes it.
///
/// The supported Ox compatibility shapes are explicitly limited to the
/// 31-byte character-data reference lookahead (`TextReferenceRecovery::OxLookahead31`)
/// and preservation of literal CR/LF/tab bytes in attribute values
/// (`AttributeWhitespace::Preserve`). The two options are independent; neither
/// provides general Ox recovery semantics. Attribute references remain strict,
/// and entity expansion retains the ordinary size and nesting limits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReferenceDecodingOptions {
    pub text_references: TextReferenceRecovery,
    pub attribute_whitespace: AttributeWhitespace,
}

/// The dependency-free reference backend.
#[derive(Debug, Clone, Copy, Default)]
pub struct ReferenceEngine;

impl ReferenceEngine {
    /// Parse with explicit lexical decoding options. All existing entrypoints
    /// retain their defaults; attributes/scalars still undergo XML validation.
    pub fn parse_with_decoding_options(
        &self,
        xml: &[u8],
        policy: &ParserPolicy,
        options: ReferenceDecodingOptions,
    ) -> Result<Document> {
        parse::parse_with_decoding_options(xml, policy, options)
    }

    /// Parse with an explicit text-reference recovery mode. Existing parse
    /// entrypoints remain strict. `policy` is enforced identically in both
    /// modes; recovery never enables DTDs, external entities or larger limits.
    pub fn parse_with_text_recovery(
        &self,
        xml: &[u8],
        policy: &ParserPolicy,
        recovery: TextReferenceRecovery,
    ) -> Result<Document> {
        parse::parse_with_text_recovery(xml, policy, recovery)
    }
}

impl Engine for ReferenceEngine {
    fn parse(&self, xml: &[u8], policy: &ParserPolicy) -> Result<Document> {
        parse::parse(xml, policy)
    }
    fn serialize(&self, doc: &Document, opts: &SerializeOptions) -> Result<String> {
        write::serialize(doc, opts)
    }
}

/// An element or attribute name with its resolved namespace.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QName {
    pub prefix: Option<String>,
    pub local: String,
    /// Namespace URI; `None` = no namespace.
    /// Shared between every name bound to the same declaration, so
    /// memory stays linear in the input however many names use a URI.
    pub namespace: Option<Arc<str>>,
}

impl QName {
    /// A name in no namespace.
    pub fn local(local: &str) -> QName {
        QName {
            prefix: None,
            local: local.into(),
            namespace: None,
        }
    }

    /// A name in a namespace, written with `prefix` (`None` = default namespace).
    pub fn ns(prefix: Option<&str>, local: &str, uri: &str) -> QName {
        QName {
            prefix: prefix.map(String::from),
            local: local.into(),
            namespace: Some(Arc::from(uri)),
        }
    }

    /// `prefix:local` or `local`.
    pub fn qualified(&self) -> String {
        match &self.prefix {
            Some(p) => format!("{p}:{}", self.local),
            None => self.local.clone(),
        }
    }
}

/// Source byte ranges of one parsed element in the original input.
///
/// Ranges are half-open (`start..end`) and index the bytes passed to the
/// parser: a leading UTF-8 BOM (`EF BB BF`) is counted, so the first element
/// after a BOM starts at byte 3. Elements in built (not parsed) documents
/// have no source span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceSpan {
    /// The whole element: `<a/>` or `<a ...>...</a>`.
    pub full: Range<usize>,
    /// The qualified start tag `<a ...>` or `<a .../>` (includes `<` and `>`).
    pub start_tag: Range<usize>,
    /// The end tag `</a>`; `None` for a self-closing element.
    pub end_tag: Option<Range<usize>>,
    /// True when the element was written as an empty-element tag (`<a/>`).
    pub self_closing: bool,
}

/// A (non-`xmlns`) attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    pub name: QName,
    pub value: String,
}

impl Attribute {
    pub fn new(name: QName, value: &str) -> Attribute {
        Attribute {
            name,
            value: value.into(),
        }
    }
}

/// A borrowed view of a (non-`xmlns`) attribute.
///
/// Every field borrows from the document arena: reading an attribute through
/// [`Document::attributes_ref`] / [`Document::attribute_ref`] allocates
/// nothing. Qualify the name with [`AttributeRef::qualified`] where needed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttributeRef<'a> {
    /// Namespace prefix, when the attribute is prefixed.
    pub prefix: Option<&'a str>,
    /// Local name.
    pub local: &'a str,
    /// Resolved namespace URI, when the attribute is in a namespace.
    pub namespace: Option<&'a str>,
    /// Decoded attribute value.
    pub value: &'a str,
}

impl<'a> AttributeRef<'a> {
    /// The qualified name (`prefix:local`, or `local` when unprefixed).
    ///
    /// Borrowed for an unprefixed attribute; an owned `String` is built only
    /// for a prefixed name (the stored prefix and local name are separate).
    pub fn qualified(&self) -> Cow<'a, str> {
        match self.prefix {
            Some(prefix) => Cow::Owned(format!("{prefix}:{}", self.local)),
            None => Cow::Borrowed(self.local),
        }
    }

    fn from_attribute(attribute: &'a Attribute) -> AttributeRef<'a> {
        AttributeRef {
            prefix: attribute.name.prefix.as_deref(),
            local: attribute.name.local.as_str(),
            namespace: attribute.name.namespace.as_deref(),
            value: attribute.value.as_str(),
        }
    }
}

/// Borrowed iterator over an element's attributes in document order
/// (`xmlns` declarations are not attributes and are not yielded).
///
/// Returned by [`Document::attributes_ref`]; yields [`AttributeRef`] values
/// that borrow the document with no per-attribute allocation.
#[derive(Debug, Clone)]
pub struct AttributesRef<'a> {
    inner: std::slice::Iter<'a, Attribute>,
}

impl<'a> Iterator for AttributesRef<'a> {
    type Item = AttributeRef<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(AttributeRef::from_attribute)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl<'a> DoubleEndedIterator for AttributesRef<'a> {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.inner.next_back().map(AttributeRef::from_attribute)
    }
}

impl<'a> ExactSizeIterator for AttributesRef<'a> {}

impl<'a> std::iter::FusedIterator for AttributesRef<'a> {}

/// Whether `q`'s qualified spelling equals `name` (no allocation).
fn qualified_name_matches(q: &QName, name: &str) -> bool {
    match q.prefix.as_deref() {
        Some(prefix) => name
            .strip_prefix(prefix)
            .and_then(|rest| rest.strip_prefix(':'))
            .is_some_and(|local| local == q.local),
        None => name == q.local,
    }
}

/// The attribute lookup rule of [`Document::attribute`]: qualified name or,
/// for a name without a colon, bare local name (no allocation).
fn attribute_name_matches(q: &QName, name: &str) -> bool {
    qualified_name_matches(q, name) || (!name.contains(':') && q.local == name)
}

/// Borrows `source[range]` when the range is in bounds and valid UTF-8.
fn utf8_source_slice(source: &[u8], range: Range<usize>) -> Option<&str> {
    std::str::from_utf8(source.get(range)?).ok()
}

/// A namespace declaration (`xmlns` / `xmlns:p`) on an element.
/// `uri == ""` with `prefix == None` is `xmlns=""` (undeclare default).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamespaceDecl {
    pub prefix: Option<String>,
    pub uri: String,
}

/// The XML declaration (`<?xml ...?>`) of a parsed document.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Declaration {
    pub version: String,
    pub encoding: Option<String>,
    pub standalone: Option<String>,
    /// The source spelling (when parsed).
    pub raw: Option<String>,
}

/// The document type declaration (`<!DOCTYPE ...>`) of a parsed document.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Doctype {
    pub name: String,
    /// Public identifier (`PUBLIC "..." "..."`), `None` when absent.
    pub external_id: Option<String>,
    /// System identifier (`SYSTEM "..."`), `None` when absent.
    pub system_id: Option<String>,
    /// Internal subset source text (without the enclosing brackets).
    pub internal_subset: Option<String>,
    /// Source spelling of the complete declaration.
    pub raw: String,
}

impl Doctype {
    /// Builds a DOCTYPE declaration from its parts.
    pub fn new(name: &str, external_id: Option<&str>, system_id: Option<&str>) -> Doctype {
        let mut raw = format!("<!DOCTYPE {name}");
        if let Some(public) = external_id {
            raw.push_str(&format!(" PUBLIC \"{public}\""));
            if let Some(system) = system_id {
                raw.push_str(&format!(" \"{system}\""));
            }
        } else if let Some(system) = system_id {
            raw.push_str(&format!(" SYSTEM \"{system}\""));
        }
        raw.push('>');
        Doctype {
            name: name.into(),
            external_id: external_id.map(String::from),
            system_id: system_id.map(String::from),
            internal_subset: None,
            raw,
        }
    }

    /// Whether this DOCTYPE declares an external identifier.
    pub fn is_external(&self) -> bool {
        self.external_id.is_some() || self.system_id.is_some()
    }
}

/// Computes the 1-based line and column of a byte `offset` in an XML
/// source buffer.
///
/// Lines split on `\n` (a `\r\n` pair ends the line at the `\r`, so the
/// column is unaffected by it); the column counts Unicode scalar values
/// from the start of the line, so it is a character column, not a byte
/// column. A leading UTF-8 BOM counts as a column on line 1 (matching
/// the byte spans, which count it). Offsets past the end of `source`
/// clamp to the end. The first position is `(1, 1)`.
pub fn line_column(source: &[u8], offset: usize) -> (usize, usize) {
    let offset = offset.min(source.len());
    let prefix = &source[..offset];
    let line = prefix.iter().filter(|&&b| b == b'\n').count() + 1;
    let line_start = prefix
        .iter()
        .rposition(|&b| b == b'\n')
        .map(|index| index + 1)
        .unwrap_or(0);
    let column = String::from_utf8_lossy(&prefix[line_start..])
        .chars()
        .count()
        + 1;
    (line, column)
}

/// One parse-time diagnostic (recover mode; empty in strict mode).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseDiagnostic {
    pub kind: String,
    pub message: String,
    /// Byte offset of the error in the input (0 when the failure has no
    /// positional offset, e.g. a policy rejection).
    pub at: usize,
    /// 1-based line of `at`, computed from the input source; `None` when
    /// the diagnostic is not positional.
    pub line: Option<usize>,
    /// 1-based column of `at` (character column, see [`line_column`]);
    /// `None` when the diagnostic is not positional.
    pub column: Option<usize>,
}

/// How entity references are treated while parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EntityMode {
    /// Resolve predefined and DTD-declared general entities (the default).
    #[default]
    Expand,
    /// Keep declared entity references as entity-reference nodes.
    Keep,
    /// Refuse entity references other than the five predefined ones.
    Disabled,
}

/// Full parse configuration (the Rust mirror of the Ruby parse options).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseConfig {
    pub allow_doctype: bool,
    pub max_entity_expansion: usize,
    pub max_depth: usize,
    /// Document base URI recorded on the document (`None` when absent).
    pub base_uri: Option<String>,
    /// Strict parsing (the default); `false` recovers with diagnostics.
    pub strict: bool,
    pub entity_mode: EntityMode,
    /// Lift the default entity expansion cap (equivalent to Ruby's huge mode).
    pub huge: bool,
    /// Custom general-entity declarations (name -> replacement text).
    pub entities: HashMap<String, String>,
    /// Accept external DTD subsets and external entity declarations by
    /// reference without resolving them (non-validating parser mode).
    /// Default `false`: external subsets and external entities are
    /// rejected with `Error::ExternalEntity`. When `true`, the parser
    /// records the DOCTYPE external identifier, accepts external
    /// entity declarations, and treats references to external or
    /// externally-declared entities as opaque (not loaded). This
    /// matches the XML 1.0 non-validating processor contract and is
    /// intended for fixture-scoped conformance runs; it never enables
    /// network or filesystem access.
    pub allow_external_references: bool,
    /// OASIS XML Catalog resolver used by catalog-aware external DTD /
    /// entity resolution and (when `xinclude` is set) XInclude
    /// processing. `None` (the default) never consults a catalog.
    pub catalog: Option<Resolver>,
    /// Whether to resolve the external DTD subset and external entities
    /// through the catalog preprocessor before parsing. `None` (the
    /// default) resolves when `catalog` is set and leaves external
    /// references to the parser's ordinary policy otherwise;
    /// `Some(false)` disables resolution even with a catalog, and
    /// `Some(true)` resolves relative references through an empty
    /// resolver when no catalog is set.
    pub resolve_external: Option<bool>,
    /// Run XInclude 1.0 processing (`moxml::xinclude`) on the parsed
    /// document. Default `false`: XInclude remains opt-in through an
    /// explicit `xinclude::process_with_options` call.
    pub xinclude: bool,
    /// Whether the parse is under the untrusted-document profile. When
    /// set, catalogs and XInclude stay inert and external subsets are
    /// never resolved, mirroring moxml-ruby's `ParsePolicy`. Default
    /// `false`; [`ParseConfig::from_policy`] sets it because every
    /// `ParserPolicy`-guarded parse is under the profile.
    pub untrusted_profile: bool,
}

impl Default for ParseConfig {
    fn default() -> Self {
        ParseConfig {
            allow_doctype: false,
            max_entity_expansion: 1 << 20,
            max_depth: 256,
            base_uri: None,
            strict: true,
            entity_mode: EntityMode::Expand,
            huge: false,
            entities: HashMap::new(),
            allow_external_references: false,
            catalog: None,
            resolve_external: None,
            xinclude: false,
            untrusted_profile: false,
        }
    }
}

impl ParseConfig {
    pub fn from_policy(policy: &ParserPolicy) -> ParseConfig {
        ParseConfig {
            allow_doctype: policy.allow_doctype,
            max_entity_expansion: policy.max_entity_expansion,
            max_depth: policy.max_depth,
            // Every ParserPolicy-guarded parse is under the
            // untrusted-document profile: catalogs and XInclude stay
            // inert (moxml-ruby's ParsePolicy semantics).
            untrusted_profile: true,
            ..ParseConfig::default()
        }
    }

    /// Whether catalog-driven external DTD/entity resolution is in
    /// effect: requested explicitly, or implied by a catalog, and not
    /// disabled by the untrusted-document profile.
    pub fn resolve_external_requested(&self) -> bool {
        !self.untrusted_profile && self.resolve_external.unwrap_or(self.catalog.is_some())
    }

    /// Sets the catalog resolver.
    pub fn with_catalog(mut self, resolver: Resolver) -> Self {
        self.catalog = Some(resolver);
        self
    }

    /// Enables or disables catalog-driven external resolution explicitly.
    pub fn with_resolve_external(mut self, enabled: bool) -> Self {
        self.resolve_external = Some(enabled);
        self
    }

    /// Enables or disables XInclude processing after parse.
    pub fn with_xinclude(mut self, enabled: bool) -> Self {
        self.xinclude = enabled;
        self
    }

    /// Marks the parse as under the untrusted-document profile.
    pub fn with_untrusted_profile(mut self) -> Self {
        self.untrusted_profile = true;
        self
    }

    pub fn to_policy(&self) -> ParserPolicy {
        ParserPolicy {
            allow_doctype: self.allow_doctype,
            max_entity_expansion: if self.huge {
                usize::MAX
            } else {
                self.max_entity_expansion
            },
            max_depth: self.max_depth,
        }
    }
}

/// The kind of a node in the document arena.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NodeKind {
    Element,
    Text,
    CData,
    Comment,
    ProcessingInstruction,
    EntityReference,
}

impl NodeKind {
    pub fn name(self) -> &'static str {
        match self {
            NodeKind::Element => "element",
            NodeKind::Text => "text",
            NodeKind::CData => "cdata",
            NodeKind::Comment => "comment",
            NodeKind::ProcessingInstruction => "processing_instruction",
            NodeKind::EntityReference => "entity_reference",
        }
    }
}

// ---- the arena -------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NodeId(pub(crate) usize);

/// Reference to an element's provenance record in `Document::sources`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SourceId(u32);

impl SourceId {
    /// Index of a new provenance record (stored biased by one so `0` is
    /// never a valid id). Returns `None` past the `u32` capacity.
    pub(crate) fn new(index: usize) -> Option<SourceId> {
        u32::try_from(index.checked_add(1)?).ok().map(SourceId)
    }

    pub(crate) fn index(self) -> usize {
        (self.0 - 1) as usize
    }
}

/// Compact parent pointer: `0` means "no parent" (document-level nodes and
/// roots); otherwise it stores `NodeId(index)` as `index + 1`. Documents
/// cannot approach `u32::MAX` nodes (each node is over a hundred bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ParentSlot(u32);

impl ParentSlot {
    pub(crate) fn new(parent: Option<NodeId>) -> ParentSlot {
        parent
            .and_then(|id| u32::try_from(id.0).ok())
            .and_then(|index| index.checked_add(1))
            .map_or(ParentSlot(0), ParentSlot)
    }

    pub(crate) fn get(self) -> Option<NodeId> {
        self.0.checked_sub(1).map(|index| NodeId(index as usize))
    }
}

/// Ordered child node list, stored inline while it has zero or one child.
///
/// Most elements in parsed markup hold a single text child or a handful of
/// element children; replacing `Vec<NodeId>` with this enum removes the
/// per-element heap allocation in the common one-child case without
/// changing the 24-byte footprint of the field.
#[derive(Debug, Clone, Default)]
pub(crate) enum Children {
    #[default]
    Empty,
    One(NodeId),
    Many(Vec<NodeId>),
}

impl Children {
    pub(crate) fn new() -> Children {
        Children::Empty
    }

    pub(crate) fn push(&mut self, id: NodeId) {
        match self {
            Children::Empty => *self = Children::One(id),
            Children::One(first) => {
                // Match `Vec`'s first-growth capacity (4 elements) so an
                // element with up to four children allocates once.
                let first = *first;
                let mut children = Vec::with_capacity(4);
                children.push(first);
                children.push(id);
                *self = Children::Many(children);
            }
            Children::Many(children) => children.push(id),
        }
    }

    pub(crate) fn insert(&mut self, pos: usize, id: NodeId) {
        match self {
            Children::Empty => {
                assert_eq!(pos, 0, "children insertion index out of bounds");
                *self = Children::One(id);
            }
            Children::One(first) => {
                assert!(pos <= 1, "children insertion index out of bounds");
                let first = *first;
                let mut children = Vec::with_capacity(4);
                if pos == 0 {
                    children.push(id);
                    children.push(first);
                } else {
                    children.push(first);
                    children.push(id);
                }
                *self = Children::Many(children);
            }
            Children::Many(children) => children.insert(pos, id),
        }
    }

    pub(crate) fn retain(&mut self, mut keep: impl FnMut(&NodeId) -> bool) {
        match self {
            Children::Empty => {}
            Children::One(id) => {
                if !keep(id) {
                    *self = Children::Empty;
                }
            }
            Children::Many(children) => {
                children.retain(&mut keep);
                match children.len() {
                    0 => *self = Children::Empty,
                    1 => *self = Children::One(children[0]),
                    _ => {}
                }
            }
        }
    }

    pub(crate) fn clear(&mut self) {
        *self = Children::Empty;
    }
}

impl std::ops::Deref for Children {
    type Target = [NodeId];

    fn deref(&self) -> &[NodeId] {
        match self {
            Children::Empty => &[],
            Children::One(id) => std::slice::from_ref(id),
            Children::Many(children) => children.as_slice(),
        }
    }
}

impl From<Vec<NodeId>> for Children {
    fn from(children: Vec<NodeId>) -> Children {
        match children.len() {
            0 => Children::Empty,
            1 => Children::One(children[0]),
            _ => Children::Many(children),
        }
    }
}

pub(crate) enum ChildrenIntoIter {
    Empty,
    One(Option<NodeId>),
    Many(std::vec::IntoIter<NodeId>),
}

impl Iterator for ChildrenIntoIter {
    type Item = NodeId;

    fn next(&mut self) -> Option<NodeId> {
        match self {
            ChildrenIntoIter::Empty => None,
            ChildrenIntoIter::One(slot) => slot.take(),
            ChildrenIntoIter::Many(iter) => iter.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            ChildrenIntoIter::Empty => (0, Some(0)),
            ChildrenIntoIter::One(slot) => {
                let n = usize::from(slot.is_some());
                (n, Some(n))
            }
            ChildrenIntoIter::Many(iter) => iter.size_hint(),
        }
    }
}

impl IntoIterator for Children {
    type Item = NodeId;
    type IntoIter = ChildrenIntoIter;

    fn into_iter(self) -> ChildrenIntoIter {
        match self {
            Children::Empty => ChildrenIntoIter::Empty,
            Children::One(id) => ChildrenIntoIter::One(Some(id)),
            Children::Many(children) => ChildrenIntoIter::Many(children.into_iter()),
        }
    }
}

impl<'a> IntoIterator for &'a Children {
    type Item = &'a NodeId;
    type IntoIter = std::slice::Iter<'a, NodeId>;

    fn into_iter(self) -> std::slice::Iter<'a, NodeId> {
        self.iter()
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ElementData {
    pub name: QName,
    pub namespaces: Vec<(Option<String>, String)>,
    pub attributes: Vec<Attribute>,
    pub children: Children,
    /// Source provenance for a parsed element; `None` for built elements.
    /// The record lives in `Document::sources`.
    pub source: Option<SourceId>,
}

/// Parse-source provenance for one element: the element span and the
/// literal value ranges of its attributes (aligned with `attributes`).
#[derive(Debug, Clone)]
pub(crate) struct ElementSource {
    /// Qualified start tag `<a ...>` / `<a .../>`.
    pub start_tag: Range<usize>,
    /// Start of the end tag `</a>`; [`usize::MAX`] while open or for a
    /// self-closing element.
    pub end_tag_start: usize,
    /// End of the end tag `</a>` (meaningful only when
    /// `end_tag_start != usize::MAX`).
    pub end_tag_end: usize,
    /// Literal value ranges of the element's non-`xmlns` attributes. An
    /// empty slice for elements without attributes (no allocation); boxed
    /// to exact length so the record stays small.
    pub attribute_value_spans: Box<[Option<Range<usize>>]>,
}

impl ElementSource {
    /// The whole element: the start tag for a self-closing element, or
    /// from the first `<` of the start tag to the end of the end tag.
    pub(crate) fn full(&self) -> Range<usize> {
        if self.end_tag_start == usize::MAX {
            self.start_tag.clone()
        } else {
            self.start_tag.start..self.end_tag_end
        }
    }

    /// Materializes the public [`SourceSpan`]. A parsed element has no
    /// end-tag range exactly when it was written self-closing.
    pub(crate) fn span(&self) -> SourceSpan {
        SourceSpan {
            full: self.full(),
            start_tag: self.start_tag.clone(),
            end_tag: self.end_tag(),
            self_closing: self.end_tag_start == usize::MAX,
        }
    }

    fn end_tag(&self) -> Option<Range<usize>> {
        (self.end_tag_start != usize::MAX).then_some(self.end_tag_start..self.end_tag_end)
    }

    fn span_at(&self, index: usize) -> Option<Range<usize>> {
        self.attribute_value_spans.get(index).cloned().flatten()
    }

    fn set_span_none(&mut self, index: usize) {
        if let Some(slot) = self.attribute_value_spans.get_mut(index) {
            *slot = None;
        }
    }

    fn push_span_none(&mut self) {
        let mut spans = std::mem::take(&mut self.attribute_value_spans).into_vec();
        spans.push(None);
        self.attribute_value_spans = spans.into_boxed_slice();
    }

    fn remove_span(&mut self, index: usize) {
        let mut spans = std::mem::take(&mut self.attribute_value_spans).into_vec();
        if index < spans.len() {
            spans.remove(index);
        }
        self.attribute_value_spans = spans.into_boxed_slice();
    }

    fn clear_spans(&mut self) {
        self.attribute_value_spans = Box::new([]);
    }
}

pub(crate) type AttrKey = (Option<Arc<str>>, String);

/// Attribute count from which `set_attribute` switches from a scan to
/// the index.
const ATTR_INDEX_MIN: usize = 16;

#[derive(Debug, Clone)]
pub(crate) enum Node {
    Element(ElementData),
    Text(String),
    CData(String),
    Comment(String),
    Pi { target: String, data: String },
    EntityReference(String),
}

/// A parsed or built document: one root element.
#[derive(Debug, Clone)]
pub struct Document {
    pub(crate) nodes: Vec<Node>,
    pub(crate) root: NodeId,
    /// Document-level comment/PI nodes before the root element, in order.
    pub(crate) prolog: Vec<NodeId>,
    /// Document-level comment/PI nodes after the root element, in order.
    pub(crate) epilog: Vec<NodeId>,
    /// Document-level parse state (not nodes).
    pub(crate) declaration: Option<Declaration>,
    pub(crate) doctype: Option<Doctype>,
    pub(crate) base_uri: Option<String>,
    pub(crate) diagnostics: Vec<ParseDiagnostic>,
    /// General-entity declarations (name -> literal replacement text)
    /// in scope for this document: an internal DTD subset's
    /// `<!ENTITY>` declarations plus any custom entities configured
    /// for the parse. Lets consumers that walk the tree after a
    /// keep-mode parse (notably C14N) resolve `EntityReference` nodes.
    pub(crate) entities: HashMap<String, String>,
    /// Cap on bytes produced by entity expansion during the parse
    /// (or, for keep-mode documents, by a later expansion pass).
    pub(crate) entity_expansion_limit: usize,
    /// Parent of every node in `nodes` (document-level nodes have None).
    pub(crate) parents: Vec<ParentSlot>,
    /// Parse-source provenance records for parsed elements, addressed by
    /// `ElementData::source`.
    pub(crate) sources: Vec<ElementSource>,
    /// Lazily built expanded-name -> position indexes for elements with
    /// many attributes (see [`ATTR_INDEX_MIN`]). Kept out of
    /// `ElementData` so it does not inflate every arena node.
    pub(crate) attr_indices: HashMap<NodeId, HashMap<AttrKey, usize>>,
}

// ---- the batch read plane --------------------------------------------

/// One entry of an element's ordered content run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContentRow {
    Text(String),
    CData(String),
    Comment(String),
    ProcessingInstruction {
        target: String,
        data: String,
    },
    EntityReference(String),
    /// The child element's `ordinal` in the row list.
    Element(usize),
}

/// Row contract: one row per element in document (pre-)order.
/// `ordinal` is the row index (root = 0); `parent`/`depth` locate it;
/// `content` is the ordered children, text and CDATA kept distinct.
/// `span` and `attribute_spans` carry source provenance when parsed;
/// they are not part of row equality (engine tiers without source
/// offsets compare equal to the reference tier).
#[derive(Debug, Clone)]
pub struct ElementRow {
    pub ordinal: usize,
    pub parent: Option<usize>,
    pub depth: usize,
    pub name: QName,
    pub namespaces: Vec<NamespaceDecl>,
    pub attributes: Vec<Attribute>,
    pub content: Vec<ContentRow>,
    /// Full source byte range when parsed (`None` for built documents).
    pub span: Option<Range<usize>>,
    /// Source byte ranges of each attribute's value content (between the
    /// quotes), aligned with `attributes`.
    pub attribute_spans: Vec<Option<Range<usize>>>,
}

impl PartialEq for ElementRow {
    fn eq(&self, other: &Self) -> bool {
        self.ordinal == other.ordinal
            && self.parent == other.parent
            && self.depth == other.depth
            && self.name == other.name
            && self.namespaces == other.namespaces
            && self.attributes == other.attributes
            && self.content == other.content
    }
}

impl Eq for ElementRow {}

// ---- the batch write plane -------------------------------------------

/// Owned description of a subtree, built fluently and turned into a
/// document in one call ([`Document::build`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElementSpec {
    pub name: QName,
    pub namespaces: Vec<NamespaceDecl>,
    pub attributes: Vec<Attribute>,
    pub content: Vec<ContentSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContentSpec {
    Text(String),
    CData(String),
    Comment(String),
    ProcessingInstruction { target: String, data: String },
    Element(ElementSpec),
}

impl ElementSpec {
    pub fn new(name: QName) -> ElementSpec {
        ElementSpec {
            name,
            namespaces: vec![],
            attributes: vec![],
            content: vec![],
        }
    }
    /// Declares `xmlns[:prefix]="uri"` on this element.
    pub fn declare(mut self, prefix: Option<&str>, uri: &str) -> Self {
        self.namespaces.push(NamespaceDecl {
            prefix: prefix.map(String::from),
            uri: uri.into(),
        });
        self
    }
    pub fn attr(mut self, name: QName, value: &str) -> Self {
        self.attributes.push(Attribute::new(name, value));
        self
    }
    pub fn text(mut self, text: &str) -> Self {
        self.content.push(ContentSpec::Text(text.into()));
        self
    }
    pub fn cdata(mut self, text: &str) -> Self {
        self.content.push(ContentSpec::CData(text.into()));
        self
    }
    pub fn comment(mut self, text: &str) -> Self {
        self.content.push(ContentSpec::Comment(text.into()));
        self
    }
    pub fn child(mut self, child: ElementSpec) -> Self {
        self.content.push(ContentSpec::Element(child));
        self
    }

    /// Moves the parts out without dropping nested specs recursively; the
    /// empty spec left behind drops trivially.
    fn take_parts(&mut self) -> (QName, Vec<NamespaceDecl>, Vec<Attribute>, Vec<ContentSpec>) {
        (
            std::mem::take(&mut self.name),
            std::mem::take(&mut self.namespaces),
            std::mem::take(&mut self.attributes),
            std::mem::take(&mut self.content),
        )
    }
}

impl Drop for ElementSpec {
    fn drop(&mut self) {
        // Deep spec trees are built iteratively; drop them iteratively too so
        // a 20,000-level tree never costs call-stack depth.
        let mut pending = std::mem::take(&mut self.content);
        while let Some(item) = pending.pop() {
            if let ContentSpec::Element(mut child) = item {
                pending.append(&mut std::mem::take(&mut child.content));
            }
        }
    }
}

pub(crate) fn is_xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}')
}

/// XML 1.1 `Char`: #x1-#xD7FF | #xE000-#xFFFD | #x10000-#x10FFFF.
pub(crate) fn is_xml_11_char(c: char) -> bool {
    matches!(c, '\u{1}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}')
}

/// XML 1.1 literal character: `Char` minus the restricted C0/C1 controls
/// (#x1-#x8, #xB, #xC, #xE-#x1F, #x7F-#x84, #x86-#x9F), which are allowed
/// only as character references.
pub(crate) fn is_xml_11_literal_char(c: char) -> bool {
    is_xml_11_char(c)
        && !matches!(
            c,
            '\u{1}'..='\u{8}'
                | '\u{B}'
                | '\u{C}'
                | '\u{E}'..='\u{1F}'
                | '\u{7F}'..='\u{84}'
                | '\u{86}'..='\u{9F}'
        )
}

pub(crate) fn is_name_start(c: char) -> bool {
    matches!(
        c,
        'A'..='Z'
            | 'a'..='z'
            | '_'
            | '\u{C0}'..='\u{D6}'
            | '\u{D8}'..='\u{F6}'
            | '\u{F8}'..='\u{2FF}'
            | '\u{370}'..='\u{37D}'
            | '\u{37F}'..='\u{1FFF}'
            | '\u{200C}'..='\u{200D}'
            | '\u{2070}'..='\u{218F}'
            | '\u{2C00}'..='\u{2FEF}'
            | '\u{3001}'..='\u{D7FF}'
            | '\u{F900}'..='\u{FDCF}'
            | '\u{FDF0}'..='\u{FFFD}'
            | '\u{10000}'..='\u{EFFFF}'
    )
}

pub(crate) fn is_name_char(c: char) -> bool {
    is_name_start(c)
        || matches!(
            c,
            '-' | '.' | '0'..='9' | '\u{B7}' | '\u{300}'..='\u{36F}' | '\u{203F}'..='\u{2040}'
        )
}

/// An NCName (no colon).
pub(crate) fn valid_name(s: &str) -> bool {
    let mut it = s.chars();
    matches!(it.next(), Some(c) if is_name_start(c)) && it.all(is_name_char)
}

impl Document {
    // -- parse / serialize (default engine) ---------------------------

    /// Parses with the default (safe) policy.
    pub fn parse(xml: &[u8]) -> Result<Document> {
        Document::parse_with(xml, &ParserPolicy::default())
    }

    /// Parses under an explicit policy with the XML backend selected by
    /// the engine registry (`MOXML_ENGINE_XML` overrides the default;
    /// moxml-rs#106).
    pub fn parse_with(xml: &[u8], policy: &ParserPolicy) -> Result<Document> {
        #[cfg(target_arch = "wasm32")]
        {
            ReferenceEngine.parse(xml, policy)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            match crate::engine_registry::selected_xml_backend() {
                Ok(crate::engine_registry::XmlBackend::Leptris) => LeptrisEngine.parse(xml, policy),
                Ok(crate::engine_registry::XmlBackend::Reference) => {
                    ReferenceEngine.parse(xml, policy)
                }
                Err(error) => Err(Error::Engine(error.to_string())),
            }
        }
    }

    /// Serializes with default options (no declaration, no indent).
    pub fn to_xml(&self) -> Result<String> {
        self.to_xml_with(&SerializeOptions::default())
    }

    pub fn to_xml_with(&self, opts: &SerializeOptions) -> Result<String> {
        #[cfg(target_arch = "wasm32")]
        {
            ReferenceEngine.serialize(self, opts)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            match crate::engine_registry::selected_xml_backend() {
                Ok(crate::engine_registry::XmlBackend::Leptris) => {
                    LeptrisEngine.serialize(self, opts)
                }
                Ok(crate::engine_registry::XmlBackend::Reference) => {
                    ReferenceEngine.serialize(self, opts)
                }
                Err(error) => Err(Error::Engine(error.to_string())),
            }
        }
    }

    // -- canonicalization (c14n) ---------------------------------------

    /// Serializes one node subtree (element, text, comment, ...) as
    /// standalone XML — no document declaration, prolog or epilog.
    pub fn to_xml_node(&self, id: NodeId) -> Result<String> {
        write::serialize_node(self, id, &SerializeOptions::default())
    }

    /// Serializes one node subtree with explicit options.
    pub fn to_xml_node_with(&self, id: NodeId, opts: &SerializeOptions) -> Result<String> {
        write::serialize_node(self, id, opts)
    }

    /// Serializes a sequence of sibling nodes (fragment serialization).
    pub fn to_xml_nodes(&self, ids: &[NodeId]) -> Result<String> {
        write::serialize_nodes(self, ids, &SerializeOptions::default())
    }

    /// Serializes a sequence of sibling nodes with explicit options.
    pub fn to_xml_nodes_with(&self, ids: &[NodeId], opts: &SerializeOptions) -> Result<String> {
        write::serialize_nodes(self, ids, opts)
    }

    /// Canonical XML (C14N) serialization, comments dropped — the
    /// canonical form the `Canon.digest_xml` digest hashes.
    pub fn canonicalize(&self) -> Result<String> {
        self.canonicalize_with(&crate::c14n::CanonicalizeOptions::default())
    }

    /// Canonical XML (C14N) serialization with explicit options.
    pub fn canonicalize_with(&self, opts: &crate::c14n::CanonicalizeOptions) -> Result<String> {
        crate::c14n::canonicalize(self, opts)
    }

    /// Exclusive XML Canonicalization 1.0, comments dropped.
    pub fn canonicalize_exclusive(&self) -> Result<String> {
        self.canonicalize_exclusive_with(&crate::c14n::ExclusiveOptions::default())
    }

    /// Exclusive XML Canonicalization 1.0 with explicit options.
    pub fn canonicalize_exclusive_with(
        &self,
        opts: &crate::c14n::ExclusiveOptions,
    ) -> Result<String> {
        crate::c14n::canonicalize_exclusive(self, opts)
    }

    /// Lowercase SHA-256 hex digest of the canonical form (comments
    /// dropped), matching Ruby `Canon.digest_xml`.
    pub fn canonical_digest(&self) -> Result<String> {
        self.canonical_digest_with(&crate::c14n::CanonicalizeOptions::default())
    }

    /// Lowercase SHA-256 hex digest of the canonical form with options.
    pub fn canonical_digest_with(&self, opts: &crate::c14n::CanonicalizeOptions) -> Result<String> {
        crate::c14n::canonical_digest(self, opts)
    }

    // -- batch write ---------------------------------------------------

    /// Builds a document from a spec tree in one call. Iterative and
    /// unbounded: tree depth costs heap, not call stack, and there is no
    /// built-document depth ceiling (the parser policy still bounds
    /// `parse_with`).
    pub fn build(mut spec: ElementSpec) -> Result<Document> {
        let (name, namespaces, attributes, content) = spec.take_parts();
        let mut doc = Document::with_root(name)?;
        let root = doc.root();
        for d in namespaces {
            doc.declare_namespace(root, d.prefix.as_deref(), &d.uri)?;
        }
        doc.set_attributes(root, attributes)?;

        let mut work: Vec<(NodeId, ContentSpec)> =
            content.into_iter().rev().map(|item| (root, item)).collect();
        while let Some((parent, item)) = work.pop() {
            match item {
                ContentSpec::Text(t) => {
                    doc.append_text(parent, &t)?;
                }
                ContentSpec::CData(t) => {
                    doc.append_cdata(parent, &t)?;
                }
                ContentSpec::Comment(t) => {
                    doc.push_child(parent, Node::Comment(t))?;
                }
                ContentSpec::ProcessingInstruction { target, data } => {
                    doc.push_child(parent, Node::Pi { target, data })?;
                }
                ContentSpec::Element(mut child) => {
                    let (cname, cns, cattrs, ccontent) = child.take_parts();
                    let cid = doc.append_element(parent, cname)?;
                    for d in cns {
                        doc.declare_namespace(cid, d.prefix.as_deref(), &d.uri)?;
                    }
                    doc.set_attributes(cid, cattrs)?;
                    for item in ccontent.into_iter().rev() {
                        work.push((cid, item));
                    }
                }
            }
        }
        Ok(doc)
    }

    // -- batch read ----------------------------------------------------

    /// Reads the whole tree as flat rows in document order, one pass.
    pub fn element_rows(&self) -> Vec<ElementRow> {
        // Pass 1: pre-order, assigning ordinals.
        let mut order: Vec<(NodeId, Option<usize>, usize)> = Vec::new();
        let mut ordinal_of = vec![usize::MAX; self.nodes.len()];
        let mut stack = vec![(self.root, None, 0usize)];
        while let Some((id, parent, depth)) = stack.pop() {
            let Node::Element(e) = &self.nodes[id.0] else {
                continue;
            };
            let ordinal = order.len();
            ordinal_of[id.0] = ordinal;
            order.push((id, parent, depth));
            for c in e.children.iter().rev() {
                stack.push((*c, Some(ordinal), depth + 1));
            }
        }
        // Pass 2: materialize.
        order
            .into_iter()
            .enumerate()
            .map(|(ordinal, (id, parent, depth))| {
                let Node::Element(e) = &self.nodes[id.0] else {
                    unreachable!("pass 1 only records elements")
                };
                let content = e
                    .children
                    .iter()
                    .map(|c| match &self.nodes[c.0] {
                        Node::Text(t) => ContentRow::Text(t.clone()),
                        Node::CData(t) => ContentRow::CData(t.clone()),
                        Node::Comment(t) => ContentRow::Comment(t.clone()),
                        Node::Pi { target, data } => ContentRow::ProcessingInstruction {
                            target: target.clone(),
                            data: data.clone(),
                        },
                        Node::EntityReference(name) => ContentRow::EntityReference(name.clone()),
                        Node::Element(_) => ContentRow::Element(ordinal_of[c.0]),
                    })
                    .collect();
                let attribute_spans = e
                    .attributes
                    .iter()
                    .enumerate()
                    .map(|(i, _)| {
                        e.source
                            .and_then(|s| self.sources.get(s.index()))
                            .and_then(|s| s.span_at(i))
                    })
                    .collect();
                ElementRow {
                    ordinal,
                    parent,
                    depth,
                    name: e.name.clone(),
                    namespaces: e
                        .namespaces
                        .iter()
                        .map(|(p, u)| NamespaceDecl {
                            prefix: p.clone(),
                            uri: u.clone(),
                        })
                        .collect(),
                    attributes: e.attributes.clone(),
                    content,
                    span: e
                        .source
                        .and_then(|s| self.sources.get(s.index()))
                        .map(|s| s.full()),
                    attribute_spans,
                }
            })
            .collect()
    }

    // -- node-handle convenience layer ----------------------------------

    /// A new document whose root is an empty element.
    pub fn with_root(name: QName) -> Result<Document> {
        check_qname(&name)?;
        Ok(Document {
            nodes: vec![Node::Element(ElementData {
                name,
                namespaces: vec![],
                attributes: vec![],
                children: Children::new(),
                source: None,
            })],
            root: NodeId(0),
            prolog: Vec::new(),
            epilog: Vec::new(),
            declaration: None,
            doctype: None,
            base_uri: None,
            diagnostics: Vec::new(),
            entities: HashMap::new(),
            entity_expansion_limit: ParserPolicy::default().max_entity_expansion,
            parents: vec![ParentSlot::default()],
            sources: Vec::new(),
            attr_indices: HashMap::new(),
        })
    }

    pub fn root(&self) -> NodeId {
        self.root
    }

    /// Recomputes the parent map from the element tree (document-level
    /// nodes and the root have no parent).
    pub(crate) fn sync_parents(&mut self) {
        self.parents = vec![ParentSlot::default(); self.nodes.len()];
        for (index, node) in self.nodes.iter().enumerate() {
            if let Node::Element(e) = node {
                let parent = NodeId(index);
                for child in &e.children {
                    if let Some(slot) = self.parents.get_mut(child.0) {
                        *slot = ParentSlot::new(Some(parent));
                    }
                }
            }
        }
    }

    /// Provenance record for a parsed element, if any.
    fn element_source(&self, id: NodeId) -> Option<&ElementSource> {
        let Node::Element(e) = self.nodes.get(id.0)? else {
            return None;
        };
        self.sources.get(e.source?.index())
    }

    /// The XML declaration of a parsed document, when present.
    pub fn declaration(&self) -> Option<&Declaration> {
        self.declaration.as_ref()
    }

    /// The DOCTYPE declaration of a parsed document, when present.
    pub fn doctype(&self) -> Option<&Doctype> {
        self.doctype.as_ref()
    }

    /// General-entity declarations in scope for this document
    /// (name -> replacement source text), from the internal DTD
    /// subset and any custom entities configured for the parse.
    pub fn entities(&self) -> &HashMap<String, String> {
        &self.entities
    }

    /// Whether the source carried an XML declaration.
    pub fn has_xml_declaration(&self) -> bool {
        self.declaration.is_some()
    }

    /// The document's base URI (`None` when absent).
    pub fn base_uri(&self) -> Option<&str> {
        self.base_uri.as_deref()
    }

    pub fn set_base_uri(&mut self, uri: Option<&str>) {
        self.base_uri = uri.map(str::to_string);
    }

    /// Recover-mode parse diagnostics (empty for a strict parse).
    pub fn parse_diagnostics(&self) -> &[ParseDiagnostic] {
        &self.diagnostics
    }

    /// Parses an XML fragment (zero or more top-level nodes) into a
    /// container document. The returned [`Fragment`] owns the nodes and
    /// serializes them without any synthetic root.
    pub fn parse_fragment(xml: &[u8]) -> Result<Fragment> {
        const CONTAINER: &str = "moxml-fragment";
        let src = std::str::from_utf8(xml).map_err(|_| Error::Encoding)?;
        let wrapped = format!("<{CONTAINER}>{src}</{CONTAINER}>");
        let doc = Document::parse(wrapped.as_bytes())?;
        let container = doc.root();
        let nodes = doc.element(container)?.children.to_vec();
        Ok(Fragment {
            document: doc,
            container,
            nodes,
        })
    }

    /// Copies a node subtree from another document into this one and
    /// returns the new handle. The copied node is detached.
    pub fn import_node(&mut self, source: &Document, id: NodeId) -> Result<NodeId> {
        source.node_exists(id)?;
        let root = self.clone_shallow(source, id)?;
        let mut stack = vec![(id, root)];
        while let Some((src_id, dst_id)) = stack.pop() {
            let children = match &source.nodes[src_id.0] {
                Node::Element(e) => e.children.clone(),
                _ => continue,
            };
            for child in children {
                let dst_child = self.clone_shallow(source, child)?;
                self.parents[dst_child.0] = ParentSlot::new(Some(dst_id));
                if let Some(Node::Element(parent)) = self.nodes.get_mut(dst_id.0) {
                    parent.children.push(dst_child);
                }
                if matches!(source.nodes[child.0], Node::Element(_)) {
                    stack.push((child, dst_child));
                }
            }
        }
        Ok(root)
    }

    fn clone_shallow(&mut self, source: &Document, id: NodeId) -> Result<NodeId> {
        let node = match &source.nodes[id.0] {
            Node::Element(e) => Node::Element(ElementData {
                name: e.name.clone(),
                namespaces: e.namespaces.clone(),
                attributes: e.attributes.clone(),
                children: Children::new(),
                source: None,
            }),
            Node::Text(t) => Node::Text(t.clone()),
            Node::CData(t) => Node::CData(t.clone()),
            Node::Comment(t) => Node::Comment(t.clone()),
            Node::Pi { target, data } => Node::Pi {
                target: target.clone(),
                data: data.clone(),
            },
            Node::EntityReference(name) => Node::EntityReference(name.clone()),
        };
        Ok(self.push_detached(node))
    }

    /// Appends every node of a fragment to `parent` as copies and
    /// returns the new handles.
    pub fn append_fragment(&mut self, fragment: &Fragment, parent: NodeId) -> Result<Vec<NodeId>> {
        self.element(parent)?;
        let mut out = Vec::new();
        for id in &fragment.nodes {
            let imported = self.import_node(&fragment.document, *id)?;
            self.append_child(parent, imported)?;
            out.push(imported);
        }
        Ok(out)
    }

    /// Parses under the full parse configuration (base URI, recovery,
    /// entity mode, custom entities, huge mode).
    pub fn parse_with_config(xml: &[u8], config: &ParseConfig) -> Result<Document> {
        parse::parse_with_config(xml, config)
    }

    fn element(&self, id: NodeId) -> Result<&ElementData> {
        match self.nodes.get(id.0) {
            Some(Node::Element(e)) => Ok(e),
            _ => Err(Error::InvalidNode),
        }
    }

    fn element_mut(&mut self, id: NodeId) -> Result<&mut ElementData> {
        match self.nodes.get_mut(id.0) {
            Some(Node::Element(e)) => Ok(e),
            _ => Err(Error::InvalidNode),
        }
    }

    pub fn name(&self, id: NodeId) -> Result<&QName> {
        Ok(&self.element(id)?.name)
    }

    pub fn attributes(&self, id: NodeId) -> Result<&[Attribute]> {
        Ok(&self.element(id)?.attributes)
    }

    pub fn namespace_declarations(&self, id: NodeId) -> Result<Vec<NamespaceDecl>> {
        Ok(self
            .element(id)?
            .namespaces
            .iter()
            .map(|(p, u)| NamespaceDecl {
                prefix: p.clone(),
                uri: u.clone(),
            })
            .collect())
    }

    pub fn parent(&self, id: NodeId) -> Result<Option<NodeId>> {
        self.node_exists(id)?;
        Ok(self.parents.get(id.0).copied().and_then(ParentSlot::get))
    }

    fn node_exists(&self, id: NodeId) -> Result<()> {
        if self.nodes.get(id.0).is_some() {
            Ok(())
        } else {
            Err(Error::InvalidNode)
        }
    }

    /// The kind of node the handle refers to.
    pub fn node_kind(&self, id: NodeId) -> Result<NodeKind> {
        Ok(match self.nodes.get(id.0).ok_or(Error::InvalidNode)? {
            Node::Element(_) => NodeKind::Element,
            Node::Text(_) => NodeKind::Text,
            Node::CData(_) => NodeKind::CData,
            Node::Comment(_) => NodeKind::Comment,
            Node::Pi { .. } => NodeKind::ProcessingInstruction,
            Node::EntityReference(_) => NodeKind::EntityReference,
        })
    }

    /// The Ruby-model node name: the bare element name, the PI target, the
    /// entity name, or the node-kind name (`text`, `cdata`, `comment`).
    pub fn node_name(&self, id: NodeId) -> Result<String> {
        Ok(self.node_name_ref(id)?.to_string())
    }

    /// Borrowed form of [`Document::node_name`]: the returned slice points
    /// into the document arena (no allocation).
    pub fn node_name_ref(&self, id: NodeId) -> Result<&str> {
        Ok(match self.nodes.get(id.0).ok_or(Error::InvalidNode)? {
            Node::Element(e) => e.name.local.as_str(),
            Node::Text(_) => "text",
            Node::CData(_) => "cdata",
            Node::Comment(_) => "comment",
            Node::Pi { target, .. } => target.as_str(),
            Node::EntityReference(name) => name.as_str(),
        })
    }

    /// The node's own content (descendant character data for elements).
    pub fn content(&self, id: NodeId) -> Result<String> {
        Ok(self.content_ref(id)?.into_owned())
    }

    /// Borrowed form of [`Document::content`].
    ///
    /// Leaf content (Text, CDATA, Comment, PI data) is borrowed from the
    /// arena and never allocates; an element's concatenated descendant text
    /// is borrowed when it comes from a single Text/CDATA descendant, and
    /// owned only when several descendant runs must be joined (or when the
    /// element has no descendant text: an empty borrowed slice). The value
    /// is always identical to [`Document::content`].
    pub fn content_ref(&self, id: NodeId) -> Result<Cow<'_, str>> {
        match self.nodes.get(id.0).ok_or(Error::InvalidNode)? {
            Node::Element(_) => self.descendant_text_ref(id),
            Node::Text(t) | Node::CData(t) | Node::Comment(t) => Ok(Cow::Borrowed(t.as_str())),
            Node::Pi { data, .. } => Ok(Cow::Borrowed(data.as_str())),
            Node::EntityReference(_) => Ok(Cow::Borrowed("")),
        }
    }

    /// Concatenated descendant character data (Text, CDATA and preserved
    /// entity references), document order, iterative.
    pub fn descendant_text(&self, id: NodeId) -> Result<String> {
        Ok(self.descendant_text_ref(id)?.into_owned())
    }

    /// Borrowed form of [`Document::descendant_text`].
    ///
    /// Returns `Cow::Borrowed` when the descendant character data is empty or
    /// held in a single Text/CDATA node (including a leaf Text/CDATA node
    /// itself); `Cow::Owned` is returned only when two or more descendant
    /// Text/CDATA nodes must be concatenated. The value is always identical
    /// to [`Document::descendant_text`].
    pub fn descendant_text_ref(&self, id: NodeId) -> Result<Cow<'_, str>> {
        match self.nodes.get(id.0).ok_or(Error::InvalidNode)? {
            Node::Text(t) | Node::CData(t) => return Ok(Cow::Borrowed(t.as_str())),
            Node::Element(_) => {}
            _ => return Ok(Cow::Borrowed("")),
        }
        let mut owned: Option<String> = None;
        let mut first: Option<&str> = None;
        let mut stack = vec![id];
        while let Some(current) = stack.pop() {
            match &self.nodes[current.0] {
                Node::Text(t) | Node::CData(t) => {
                    if let Some(out) = owned.as_mut() {
                        out.push_str(t);
                    } else if let Some(head) = first {
                        let mut out = String::with_capacity(head.len() + t.len());
                        out.push_str(head);
                        out.push_str(t);
                        owned = Some(out);
                    } else {
                        first = Some(t.as_str());
                    }
                }
                Node::Element(e) => {
                    for child in e.children.iter().rev() {
                        stack.push(*child);
                    }
                }
                _ => {}
            }
        }
        Ok(match owned {
            Some(out) => Cow::Owned(out),
            None => Cow::Borrowed(first.unwrap_or("")),
        })
    }

    pub fn previous_sibling(&self, id: NodeId) -> Result<Option<NodeId>> {
        let parent = self.parent(id)?;
        let Some(parent) = parent else {
            return Ok(None);
        };
        let Node::Element(e) = &self.nodes[parent.0] else {
            return Ok(None);
        };
        let Some(pos) = e.children.iter().position(|c| *c == id) else {
            return Ok(None);
        };
        Ok(pos.checked_sub(1).map(|p| e.children[p]))
    }

    pub fn next_sibling(&self, id: NodeId) -> Result<Option<NodeId>> {
        let parent = self.parent(id)?;
        let Some(parent) = parent else {
            return Ok(None);
        };
        let Node::Element(e) = &self.nodes[parent.0] else {
            return Ok(None);
        };
        let Some(pos) = e.children.iter().position(|c| *c == id) else {
            return Ok(None);
        };
        Ok(e.children.get(pos + 1).copied())
    }

    pub fn local_name(&self, id: NodeId) -> Result<String> {
        Ok(self.local_name_ref(id)?.to_string())
    }

    /// Borrowed form of [`Document::local_name`].
    pub fn local_name_ref(&self, id: NodeId) -> Result<&str> {
        match self.nodes.get(id.0).ok_or(Error::InvalidNode)? {
            Node::Element(e) => Ok(e.name.local.as_str()),
            _ => self.node_name_ref(id),
        }
    }

    pub fn prefix(&self, id: NodeId) -> Result<Option<String>> {
        Ok(self.prefix_ref(id)?.map(str::to_string))
    }

    /// Borrowed form of [`Document::prefix`].
    pub fn prefix_ref(&self, id: NodeId) -> Result<Option<&str>> {
        Ok(match self.nodes.get(id.0).ok_or(Error::InvalidNode)? {
            Node::Element(e) => e.name.prefix.as_deref(),
            _ => None,
        })
    }

    pub fn namespace_uri(&self, id: NodeId) -> Result<Option<String>> {
        Ok(self.namespace_uri_ref(id)?.map(str::to_string))
    }

    /// Borrowed form of [`Document::namespace_uri`].
    pub fn namespace_uri_ref(&self, id: NodeId) -> Result<Option<&str>> {
        Ok(match self.nodes.get(id.0).ok_or(Error::InvalidNode)? {
            Node::Element(e) => e.name.namespace.as_deref(),
            _ => None,
        })
    }

    /// `{uri}local` or `local` (the element's expanded name).
    pub fn expanded_name(&self, id: NodeId) -> Result<String> {
        let Node::Element(e) = self.nodes.get(id.0).ok_or(Error::InvalidNode)? else {
            return self.node_name(id);
        };
        Ok(match &e.name.namespace {
            Some(uri) => format!("{{{}}}{}", uri, e.name.local),
            None => e.name.local.clone(),
        })
    }

    /// Every namespace binding in scope on an element (including the
    /// implicit `xml` binding), outermost declarations first.
    pub fn in_scope_namespaces(&self, id: NodeId) -> Result<Vec<NamespaceDecl>> {
        self.node_exists(id)?;
        let mut chain = Vec::new();
        let mut cur = Some(id);
        while let Some(node) = cur {
            chain.push(node);
            cur = self.parent(node)?;
        }
        let mut bindings: Vec<(Option<String>, String)> = vec![(Some("xml".into()), XML_NS.into())];
        for node in chain.into_iter().rev() {
            if let Node::Element(e) = &self.nodes[node.0] {
                for (prefix, uri) in &e.namespaces {
                    if let Some(slot) = bindings.iter_mut().find(|(p, _)| p == prefix) {
                        slot.1 = uri.clone();
                    } else {
                        bindings.push((prefix.clone(), uri.clone()));
                    }
                }
            }
        }
        Ok(bindings
            .into_iter()
            .filter(|(p, _)| p.as_deref() != Some("xml"))
            .map(|(prefix, uri)| NamespaceDecl { prefix, uri })
            .collect())
    }

    /// An attribute by qualified or bare local name (namespace declarations
    /// excluded).
    pub fn attribute(&self, id: NodeId, name: &str) -> Result<Option<Attribute>> {
        let e = self.element(id)?;
        let found = e
            .attributes
            .iter()
            .find(|a| attribute_name_matches(&a.name, name));
        Ok(found.cloned())
    }

    /// Borrowed lookup of an attribute by qualified or bare local name
    /// (namespace declarations excluded), using the same first-match rule as
    /// [`Document::attribute`]. Allocates nothing.
    pub fn attribute_ref(&self, id: NodeId, name: &str) -> Result<Option<AttributeRef<'_>>> {
        let e = self.element(id)?;
        Ok(e.attributes
            .iter()
            .find(|a| attribute_name_matches(&a.name, name))
            .map(AttributeRef::from_attribute))
    }

    /// The attribute `(name, value)` pairs in document order.
    pub fn attribute_pairs(&self, id: NodeId) -> Result<Vec<(String, String)>> {
        Ok(self
            .element(id)?
            .attributes
            .iter()
            .map(|a| (a.name.qualified(), a.value.clone()))
            .collect())
    }

    /// Borrowed form of [`Document::attribute_pairs`]: `(name, value)` pairs
    /// in document order. Values are borrowed; a qualified name is borrowed
    /// when the attribute is unprefixed and owned only when prefixed.
    pub fn attribute_pairs_ref(&self, id: NodeId) -> Result<Vec<(Cow<'_, str>, &str)>> {
        Ok(self
            .attributes_ref(id)?
            .map(|a| (a.qualified(), a.value))
            .collect())
    }

    /// Borrowed iterator over an element's attributes in document order
    /// (`xmlns` declarations excluded). Allocates nothing.
    pub fn attributes_ref(&self, id: NodeId) -> Result<AttributesRef<'_>> {
        Ok(AttributesRef {
            inner: self.element(id)?.attributes.iter(),
        })
    }

    pub fn remove_attribute(&mut self, id: NodeId, name: &str) -> Result<Option<Attribute>> {
        let (removed, source, pos) = {
            let e = self.element_mut(id)?;
            let pos = e
                .attributes
                .iter()
                .position(|a| attribute_name_matches(&a.name, name));
            let Some(pos) = pos else {
                return Ok(None);
            };
            let removed = e.attributes.remove(pos);
            (removed, e.source, pos)
        };
        self.attr_indices.remove(&id);
        if let Some(source) = source {
            if let Some(record) = self.sources.get_mut(source.index()) {
                record.remove_span(pos);
            }
        }
        Ok(Some(removed))
    }

    /// Removes a namespace declaration by prefix (`None` = default).
    pub fn remove_namespace(&mut self, id: NodeId, prefix: Option<&str>) -> Result<bool> {
        let e = self.element_mut(id)?;
        let pos = e
            .namespaces
            .iter()
            .position(|(p, _)| p.as_deref() == prefix);
        let Some(pos) = pos else {
            return Ok(false);
        };
        e.namespaces.remove(pos);
        Ok(true)
    }

    /// Creates a detached element node (not attached to the tree).
    pub fn create_element(&mut self, name: QName) -> Result<NodeId> {
        check_qname(&name)?;
        let id = NodeId(self.nodes.len());
        self.nodes.push(Node::Element(ElementData {
            name,
            namespaces: Vec::new(),
            attributes: Vec::new(),
            children: Children::new(),
            source: None,
        }));
        self.parents.push(ParentSlot::default());
        Ok(id)
    }

    pub fn create_text(&mut self, text: &str) -> Result<NodeId> {
        Ok(self.push_detached(Node::Text(text.into())))
    }

    pub fn create_cdata(&mut self, text: &str) -> Result<NodeId> {
        Ok(self.push_detached(Node::CData(text.into())))
    }

    pub fn create_comment(&mut self, text: &str) -> Result<NodeId> {
        if text.contains("--") || text.ends_with('-') {
            return Err(Error::InvalidContent(
                "comment contains '--' or ends with '-'".into(),
            ));
        }
        Ok(self.push_detached(Node::Comment(text.into())))
    }

    pub fn create_processing_instruction(&mut self, target: &str, data: &str) -> Result<NodeId> {
        if !valid_name(target) || target.eq_ignore_ascii_case("xml") || data.contains("?>") {
            return Err(Error::InvalidContent(
                "invalid processing instruction".into(),
            ));
        }
        Ok(self.push_detached(Node::Pi {
            target: target.into(),
            data: data.into(),
        }))
    }

    pub fn create_entity_reference(&mut self, name: &str) -> Result<NodeId> {
        if !valid_name(name) {
            return Err(Error::InvalidName(name.into()));
        }
        Ok(self.push_detached(Node::EntityReference(name.into())))
    }

    fn push_detached(&mut self, node: Node) -> NodeId {
        let id = NodeId(self.nodes.len());
        self.nodes.push(node);
        self.parents.push(ParentSlot::default());
        id
    }

    pub(crate) fn detach(&mut self, id: NodeId) -> Result<()> {
        let Some(parent) = self.parents.get(id.0).copied().and_then(ParentSlot::get) else {
            return Ok(());
        };
        if let Some(Node::Element(e)) = self.nodes.get_mut(parent.0) {
            e.children.retain(|c| *c != id);
        }
        if let Some(slot) = self.parents.get_mut(id.0) {
            *slot = ParentSlot::default();
        }
        Ok(())
    }

    /// Attaches a detached node as the last child of `parent` (moving it
    /// from any previous parent).
    pub fn append_child(&mut self, parent: NodeId, child: NodeId) -> Result<()> {
        self.element(parent)?;
        self.node_exists(child)?;
        if parent == child {
            return Err(Error::InvalidContent(
                "cannot attach a node to itself".into(),
            ));
        }
        // Refuse cycles: child must not be an ancestor of parent.
        let mut walk = Some(parent);
        while let Some(cur) = walk {
            if cur == child {
                return Err(Error::InvalidContent("cannot create a cycle".into()));
            }
            walk = self.parent(cur)?;
        }
        self.detach(child)?;
        self.element_mut(parent)?.children.push(child);
        if let Some(slot) = self.parents.get_mut(child.0) {
            *slot = ParentSlot::new(Some(parent));
        }
        Ok(())
    }

    /// Inserts a detached node immediately before `anchor` in its parent.
    pub fn insert_before(&mut self, anchor: NodeId, node: NodeId) -> Result<()> {
        self.node_exists(anchor)?;
        self.node_exists(node)?;
        let Some(parent) = self.parent(anchor)? else {
            return Err(Error::InvalidContent("anchor has no parent".into()));
        };
        if anchor == node {
            return Ok(());
        }
        let mut walk = Some(parent);
        while let Some(cur) = walk {
            if cur == node {
                return Err(Error::InvalidContent("cannot create a cycle".into()));
            }
            walk = self.parent(cur)?;
        }
        self.detach(node)?;
        let Node::Element(e) = self.nodes.get_mut(parent.0).ok_or(Error::InvalidNode)? else {
            return Err(Error::InvalidNode);
        };
        let Some(pos) = e.children.iter().position(|c| *c == anchor) else {
            return Err(Error::InvalidNode);
        };
        e.children.insert(pos, node);
        if let Some(slot) = self.parents.get_mut(node.0) {
            *slot = ParentSlot::new(Some(parent));
        }
        Ok(())
    }

    /// Inserts a detached node immediately after `anchor` in its parent.
    pub fn insert_after(&mut self, anchor: NodeId, node: NodeId) -> Result<()> {
        self.node_exists(anchor)?;
        self.node_exists(node)?;
        let Some(parent) = self.parent(anchor)? else {
            return Err(Error::InvalidContent("anchor has no parent".into()));
        };
        if anchor == node {
            return Ok(());
        }
        let mut walk = Some(parent);
        while let Some(cur) = walk {
            if cur == node {
                return Err(Error::InvalidContent("cannot create a cycle".into()));
            }
            walk = self.parent(cur)?;
        }
        self.detach(node)?;
        let Node::Element(e) = self.nodes.get_mut(parent.0).ok_or(Error::InvalidNode)? else {
            return Err(Error::InvalidNode);
        };
        let Some(pos) = e.children.iter().position(|c| *c == anchor) else {
            return Err(Error::InvalidNode);
        };
        e.children.insert(pos + 1, node);
        if let Some(slot) = self.parents.get_mut(node.0) {
            *slot = ParentSlot::new(Some(parent));
        }
        Ok(())
    }

    /// Detaches a node from its parent (the node stays in the arena).
    pub fn remove_node(&mut self, id: NodeId) -> Result<()> {
        self.node_exists(id)?;
        self.detach(id)
    }

    /// Replaces `target` with a detached `replacement` node.
    pub fn replace_node(&mut self, target: NodeId, replacement: NodeId) -> Result<()> {
        self.insert_before(target, replacement)?;
        self.remove_node(target)
    }

    /// Renames an element node.
    pub fn set_node_name(&mut self, id: NodeId, name: QName) -> Result<()> {
        check_qname(&name)?;
        let e = self.element_mut(id)?;
        e.name = name;
        Ok(())
    }

    /// Alias for [`Document::set_content`].
    pub fn set_text(&mut self, id: NodeId, content: &str) -> Result<()> {
        self.set_content(id, content)
    }

    /// Removes all children of an element.
    pub fn clear_children(&mut self, id: NodeId) -> Result<()> {
        let children = self.element(id)?.children.clone();
        for child in children {
            self.detach(child)?;
        }
        Ok(())
    }

    /// Removes all attributes of an element.
    pub fn clear_attributes(&mut self, id: NodeId) -> Result<()> {
        let source = {
            let e = self.element_mut(id)?;
            e.attributes.clear();
            e.source
        };
        self.attr_indices.remove(&id);
        if let Some(source) = source {
            if let Some(src) = self.sources.get_mut(source.index()) {
                src.clear_spans();
            }
        }
        Ok(())
    }

    /// Replaces a node's content (`Text`/`CData`/`Comment`/`PI` mutate,
    /// elements get a single text child, entity references are refused).
    pub fn set_content(&mut self, id: NodeId, content: &str) -> Result<()> {
        self.node_exists(id)?;
        match self.nodes.get_mut(id.0).ok_or(Error::InvalidNode)? {
            Node::Element(_) => {
                let child_index = self.nodes.len();
                if content.is_empty() {
                    if let Node::Element(e) = self.nodes.get_mut(id.0).ok_or(Error::InvalidNode)? {
                        e.children.clear();
                    }
                } else {
                    self.nodes.push(Node::Text(content.into()));
                    self.parents.push(ParentSlot::new(Some(id)));
                    if let Node::Element(e) = self.nodes.get_mut(id.0).ok_or(Error::InvalidNode)? {
                        e.children = Children::One(NodeId(child_index));
                    }
                }
                Ok(())
            }
            Node::Text(t) | Node::CData(t) | Node::Comment(t) => {
                *t = content.into();
                Ok(())
            }
            Node::Pi { data, .. } => {
                *data = content.into();
                Ok(())
            }
            Node::EntityReference(_) => Err(Error::InvalidContent(
                "cannot set content on an entity reference".into(),
            )),
        }
    }

    pub fn append_comment(&mut self, parent: NodeId, text: &str) -> Result<NodeId> {
        if text.contains("--") || text.ends_with('-') {
            return Err(Error::InvalidContent(
                "comment contains '--' or ends with '-'".into(),
            ));
        }
        self.push_child(parent, Node::Comment(text.into()))
    }

    pub fn append_processing_instruction(
        &mut self,
        parent: NodeId,
        target: &str,
        data: &str,
    ) -> Result<NodeId> {
        if !valid_name(target) || target.eq_ignore_ascii_case("xml") || data.contains("?>") {
            return Err(Error::InvalidContent(
                "invalid processing instruction".into(),
            ));
        }
        self.push_child(
            parent,
            Node::Pi {
                target: target.into(),
                data: data.into(),
            },
        )
    }

    pub fn append_entity_reference(&mut self, parent: NodeId, name: &str) -> Result<NodeId> {
        if !valid_name(name) {
            return Err(Error::InvalidName(name.into()));
        }
        self.push_child(parent, Node::EntityReference(name.into()))
    }

    /// First direct child node handle.
    pub fn first_child(&self, id: NodeId) -> Result<Option<NodeId>> {
        Ok(self.element(id)?.children.first().copied())
    }

    /// Last direct child node handle.
    pub fn last_child(&self, id: NodeId) -> Result<Option<NodeId>> {
        Ok(self.element(id)?.children.last().copied())
    }

    pub fn has_children(&self, id: NodeId) -> Result<bool> {
        Ok(!self.element(id)?.children.is_empty())
    }

    /// Direct child element handles.
    pub fn child_elements(&self, id: NodeId) -> Result<Vec<NodeId>> {
        let mut out = Vec::new();
        for child in self.child_ids(id)? {
            if self.node_kind(child)? == NodeKind::Element {
                out.push(child);
            }
        }
        Ok(out)
    }

    pub fn next_element(&self, id: NodeId) -> Result<Option<NodeId>> {
        let mut current = self.next_sibling(id)?;
        while let Some(node) = current {
            if self.node_kind(node)? == NodeKind::Element {
                return Ok(Some(node));
            }
            current = self.next_sibling(node)?;
        }
        Ok(None)
    }

    pub fn previous_element(&self, id: NodeId) -> Result<Option<NodeId>> {
        let mut current = self.previous_sibling(id)?;
        while let Some(node) = current {
            if self.node_kind(node)? == NodeKind::Element {
                return Ok(Some(node));
            }
            current = self.previous_sibling(node)?;
        }
        Ok(None)
    }

    /// Ancestor handles from parent to root.
    pub fn ancestors(&self, id: NodeId) -> Result<Vec<NodeId>> {
        let mut out = Vec::new();
        let mut current = self.parent(id)?;
        while let Some(node) = current {
            out.push(node);
            current = self.parent(node)?;
        }
        Ok(out)
    }

    /// Descendant handles in document order (pre-order, excluding self).
    pub fn descendants(&self, id: NodeId) -> Result<Vec<NodeId>> {
        let mut out = Vec::new();
        let mut stack = Vec::new();
        if let Ok(children) = self.child_ids(id) {
            for child in children.into_iter().rev() {
                stack.push(child);
            }
        }
        while let Some(node) = stack.pop() {
            out.push(node);
            if let Ok(children) = self.child_ids(node) {
                for child in children.into_iter().rev() {
                    stack.push(child);
                }
            }
        }
        Ok(out)
    }

    pub fn following_siblings(&self, id: NodeId) -> Result<Vec<NodeId>> {
        let parent = self.parent(id)?;
        let Some(parent) = parent else {
            return Ok(Vec::new());
        };
        let children = self.element(parent)?.children.clone();
        let Some(pos) = children.iter().position(|c| *c == id) else {
            return Ok(Vec::new());
        };
        Ok(children[pos + 1..].to_vec())
    }

    pub fn preceding_siblings(&self, id: NodeId) -> Result<Vec<NodeId>> {
        let parent = self.parent(id)?;
        let Some(parent) = parent else {
            return Ok(Vec::new());
        };
        let children = self.element(parent)?.children.clone();
        let Some(pos) = children.iter().position(|c| *c == id) else {
            return Ok(Vec::new());
        };
        Ok(children[..pos].to_vec())
    }

    /// Element children and text/comment/PI siblings as handles, in order.
    pub fn siblings(&self, id: NodeId) -> Result<Vec<NodeId>> {
        let parent = self.parent(id)?;
        let Some(parent) = parent else {
            return Ok(Vec::new());
        };
        Ok(self
            .element(parent)?
            .children
            .iter()
            .copied()
            .filter(|c| *c != id)
            .collect())
    }

    /// Outer XML of a node/subtree.
    pub fn outer_xml(&self, id: NodeId) -> Result<String> {
        self.to_xml_node(id)
    }

    /// Serializes a node's children (inner XML).
    pub fn inner_xml(&self, id: NodeId) -> Result<String> {
        let children = self.child_ids(id)?;
        self.to_xml_nodes(&children)
    }

    /// Replaces a node's children with a parsed XML fragment.
    pub fn set_inner_xml(&mut self, id: NodeId, xml: &str) -> Result<Vec<NodeId>> {
        self.element(id)?;
        let fragment = Document::parse_fragment(xml.as_bytes())?;
        self.clear_children(id)?;
        self.append_fragment(&fragment, id)
    }

    /// Appends a parsed XML fragment to an element.
    pub fn append_xml(&mut self, id: NodeId, xml: &str) -> Result<Vec<NodeId>> {
        self.element(id)?;
        let fragment = Document::parse_fragment(xml.as_bytes())?;
        self.append_fragment(&fragment, id)
    }

    /// Concatenated descendant text content.
    pub fn inner_text(&self, id: NodeId) -> Result<String> {
        self.descendant_text(id)
    }

    /// Sets a plain or prefix:local attribute on an element using the
    /// in-scope namespace bindings.
    pub fn set_attribute_str(&mut self, id: NodeId, name: &str, value: &str) -> Result<()> {
        let qname = if let Some((prefix, local)) = name.split_once(':') {
            if prefix.is_empty() || local.is_empty() {
                return Err(Error::InvalidName(name.into()));
            }
            let uri = self
                .in_scope_namespaces(id)?
                .into_iter()
                .rev()
                .find(|d| d.prefix.as_deref() == Some(prefix))
                .map(|d| d.uri)
                .ok_or_else(|| Error::UnboundPrefix(prefix.into()))?;
            QName::ns(Some(prefix), local, &uri)
        } else {
            QName::local(name)
        };
        self.set_attribute(id, qname, value)
    }

    pub fn attribute_value(&self, id: NodeId, name: &str) -> Result<Option<String>> {
        Ok(self.attribute_value_ref(id, name)?.map(str::to_string))
    }

    /// Borrowed form of [`Document::attribute_value`]: returns the decoded
    /// attribute value by qualified or bare local name, borrowed from the
    /// document arena. Allocates nothing (including the name lookup).
    pub fn attribute_value_ref(&self, id: NodeId, name: &str) -> Result<Option<&str>> {
        Ok(self.attribute_ref(id, name)?.map(|a| a.value))
    }

    /// A simple XPath-like path for an element node (`/root[1]/a[2]`).
    pub fn node_path(&self, id: NodeId) -> Result<String> {
        let mut segments = Vec::new();
        let mut current = Some(id);
        while let Some(node) = current {
            if self.node_kind(node)? == NodeKind::Element {
                let local = self.name(node)?.local.clone();
                let mut index = 1;
                if let Some(parent) = self.parent(node)? {
                    if self.node_kind(parent)? == NodeKind::Element {
                        for sib in self.child_elements(parent)? {
                            if sib == node {
                                break;
                            }
                            if self.name(sib)?.local == local {
                                index += 1;
                            }
                        }
                    }
                }
                segments.push(format!("{local}[{index}]"));
            }
            current = self.parent(node)?;
        }
        segments.reverse();
        Ok(format!("/{}", segments.join("/")))
    }

    /// Ordered content as rows (child elements are handles).
    pub fn children(&self, id: NodeId) -> Result<Vec<Child>> {
        Ok(self
            .element(id)?
            .children
            .iter()
            .map(|c| match &self.nodes[c.0] {
                Node::Element(_) => Child::Element(*c),
                Node::Text(t) => Child::Text(t.clone()),
                Node::CData(t) => Child::CData(t.clone()),
                Node::Comment(t) => Child::Comment(t.clone()),
                Node::Pi { target, data } => Child::ProcessingInstruction {
                    target: target.clone(),
                    data: data.clone(),
                },
                Node::EntityReference(name) => Child::EntityReference(name.clone()),
            })
            .collect())
    }

    /// Concatenated direct Text and CDATA content.
    pub fn text(&self, id: NodeId) -> Result<String> {
        Ok(self.text_ref(id)?.into_owned())
    }

    /// Borrowed form of [`Document::text`]: concatenated direct Text and
    /// CDATA content (`text`/`cdata` nodes only; child elements, comments,
    /// PIs and entity references are not included, exactly like
    /// [`Document::text`]).
    ///
    /// Returns `Cow::Borrowed` when the element has no direct Text/CDATA
    /// content (an empty borrowed slice) or exactly one such node, which is
    /// the common case. `Cow::Owned` is returned only when two or more
    /// Text/CDATA children must be concatenated (mixed content, adjacent
    /// CDATA, or text split by entity references in keep mode). Parsed
    /// content is already decoded at parse time — entities expanded,
    /// character references resolved, line endings normalised, CDATA
    /// unwrapped — so the borrowed slice carries the same decoded text as
    /// the owned accessor. The borrow is tied to `&self`; any mutation
    /// requires `&mut self` and therefore cannot race a live borrow.
    pub fn text_ref(&self, id: NodeId) -> Result<Cow<'_, str>> {
        let e = self.element(id)?;
        let mut first: Option<&str> = None;
        let mut owned: Option<String> = None;
        for c in &e.children {
            if let Node::Text(t) | Node::CData(t) = &self.nodes[c.0] {
                if let Some(out) = owned.as_mut() {
                    out.push_str(t);
                } else if let Some(head) = first {
                    let mut out = String::with_capacity(head.len() + t.len());
                    out.push_str(head);
                    out.push_str(t);
                    owned = Some(out);
                } else {
                    first = Some(t.as_str());
                }
            }
        }
        Ok(match owned {
            Some(out) => Cow::Owned(out),
            None => Cow::Borrowed(first.unwrap_or("")),
        })
    }

    /// Full source byte range of a parsed element (`<a/>` or
    /// `<a ...>...</a>`), or `None` for a built element or invalid handle.
    pub fn node_span(&self, id: NodeId) -> Option<Range<usize>> {
        self.element_source(id).map(ElementSource::full)
    }

    /// Complete source byte ranges of a parsed element (full range,
    /// start tag, end tag, self-closing form); `None` for a built element.
    pub fn node_source_span(&self, id: NodeId) -> Option<SourceSpan> {
        self.element_source(id).map(ElementSource::span)
    }

    /// Source byte range of a parsed element's qualified start tag
    /// (`<a ...>` or `<a .../>`).
    pub fn start_tag_span(&self, id: NodeId) -> Option<Range<usize>> {
        self.node_source_span(id).map(|s| s.start_tag)
    }

    /// Source byte range of a parsed element's end tag (`</a>`); `None`
    /// for a self-closing element or a built element.
    pub fn end_tag_span(&self, id: NodeId) -> Option<Range<usize>> {
        self.node_source_span(id).and_then(|s| s.end_tag)
    }

    /// Source byte ranges of each attribute's literal value content
    /// (between the quotes), aligned with [`Document::attributes`];
    /// `None` entries are values not taken verbatim from source (such as
    /// attributes set on the handle layer).
    pub fn attribute_spans(&self, id: NodeId) -> Result<Vec<Option<Range<usize>>>> {
        let e = self.element(id)?;
        let source = e.source.and_then(|s| self.sources.get(s.index()));
        Ok((0..e.attributes.len())
            .map(|i| source.and_then(|s| s.span_at(i)))
            .collect())
    }

    /// Source byte range of one attribute's literal value content by
    /// qualified name (`r:id` or `plain`).
    pub fn attribute_value_span(&self, id: NodeId, name: &str) -> Option<Range<usize>> {
        let e = self.element(id).ok()?;
        let index = e
            .attributes
            .iter()
            .position(|a| a.name.qualified() == name)?;
        self.sources.get(e.source?.index())?.span_at(index)
    }

    /// Borrowed raw source slice of an unchanged parsed attribute's literal
    /// value (the bytes between the quotes in `source`), looked up with the
    /// same qualified-or-bare-local rule as [`Document::attribute_value_ref`].
    ///
    /// `source` must be the UTF-8 parse input the document came from (the
    /// document does not retain a copy of the input, so the borrow is tied
    /// to the caller's buffer). Returns `None` when the attribute is absent,
    /// when its span is gone (built documents, `LeptrisEngine` parses, or an
    /// attribute edited through [`Document::set_attribute`] /
    /// [`Document::remove_attribute`]), when the range is out of bounds for
    /// `source`, or when the slice is not valid UTF-8 (for example a
    /// non-UTF-8 encoded input whose spans index decoded text). The literal
    /// slice keeps its source spelling (`&amp;` stays `&amp;`), unlike
    /// [`Document::attribute_value_ref`], which returns the decoded value.
    pub fn attribute_value_source_ref<'a>(
        &self,
        source: &'a [u8],
        id: NodeId,
        name: &str,
    ) -> Option<&'a str> {
        let e = self.element(id).ok()?;
        let index = e
            .attributes
            .iter()
            .position(|a| attribute_name_matches(&a.name, name))?;
        let span = self.sources.get(e.source?.index())?.span_at(index)?;
        utf8_source_slice(source, span)
    }

    /// Borrowed raw source slice of a parsed element's complete markup (the
    /// same range as [`Document::node_span`]) from the caller's parse
    /// input. `None` for built elements, non-element handles, ranges out of
    /// bounds for `source`, or non-UTF-8 slices.
    pub fn node_source_ref<'a>(&self, source: &'a [u8], id: NodeId) -> Option<&'a str> {
        let span = self.node_span(id)?;
        utf8_source_slice(source, span)
    }

    /// Borrowed raw source slice of a parsed element's content — the bytes
    /// between the end of the start tag and the start of the end tag — from
    /// the caller's parse input (empty for a parsed self-closing element).
    ///
    /// This is the raw text/markup spelling (entities, CDATA delimiters and
    /// tags kept verbatim), unlike [`Document::text_ref`], which returns the
    /// decoded character data. `None` for built elements, non-element
    /// handles, elements without a closed content span, out-of-bounds
    /// ranges, or non-UTF-8 slices. The spans are parse provenance: they
    /// are not moved by later child edits (attribute spans are cleared by
    /// attribute edits), so only rely on the result for unmodified elements.
    pub fn inner_source_ref<'a>(&self, source: &'a [u8], id: NodeId) -> Option<&'a str> {
        let record = self.element_source(id)?;
        if record.end_tag_start == usize::MAX {
            source.get(record.start_tag.clone())?;
            return Some("");
        }
        utf8_source_slice(source, record.start_tag.end..record.end_tag_start)
    }

    pub fn append_element(&mut self, parent: NodeId, name: QName) -> Result<NodeId> {
        check_qname(&name)?;
        self.element(parent)?;
        let id = NodeId(self.nodes.len());
        self.nodes.push(Node::Element(ElementData {
            name,
            namespaces: vec![],
            attributes: vec![],
            children: Children::new(),
            source: None,
        }));
        self.element_mut(parent)?.children.push(id);
        self.parents.push(ParentSlot::new(Some(parent)));
        Ok(id)
    }

    fn push_child(&mut self, parent: NodeId, node: Node) -> Result<NodeId> {
        self.element(parent)?;
        let id = NodeId(self.nodes.len());
        self.nodes.push(node);
        self.parents.push(ParentSlot::new(Some(parent)));
        self.element_mut(parent)?.children.push(id);
        Ok(id)
    }

    pub fn append_text(&mut self, parent: NodeId, text: &str) -> Result<NodeId> {
        self.push_child(parent, Node::Text(text.into()))
    }

    pub fn append_cdata(&mut self, parent: NodeId, text: &str) -> Result<NodeId> {
        self.push_child(parent, Node::CData(text.into()))
    }

    /// Replaces the document's XML declaration.
    pub fn set_declaration(&mut self, declaration: Declaration) {
        self.declaration = Some(declaration);
    }

    /// Creates and installs an XML declaration.
    pub fn create_declaration(
        &mut self,
        version: &str,
        encoding: Option<&str>,
        standalone: Option<&str>,
    ) -> Result<&Declaration> {
        if version.is_empty() {
            return Err(Error::InvalidContent(
                "XML declaration requires a version".into(),
            ));
        }
        if let Some(standalone) = standalone {
            if standalone != "yes" && standalone != "no" {
                return Err(Error::InvalidContent(
                    "standalone must be 'yes' or 'no'".into(),
                ));
            }
        }
        self.declaration = Some(Declaration {
            version: version.into(),
            encoding: encoding.map(String::from),
            standalone: standalone.map(String::from),
            raw: None,
        });
        Ok(self.declaration.as_ref().expect("just set"))
    }

    pub fn remove_declaration(&mut self) -> Option<Declaration> {
        self.declaration.take()
    }

    /// Replaces/sets the document's DOCTYPE declaration.
    pub fn set_doctype(&mut self, doctype: Doctype) {
        self.doctype = Some(doctype);
    }

    /// Creates and installs a DOCTYPE declaration.
    pub fn create_doctype(
        &mut self,
        name: &str,
        external_id: Option<&str>,
        system_id: Option<&str>,
    ) -> Result<&Doctype> {
        if !valid_name(name) {
            return Err(Error::InvalidName(name.into()));
        }
        self.doctype = Some(Doctype::new(name, external_id, system_id));
        Ok(self.doctype.as_ref().expect("just set"))
    }

    pub fn remove_doctype(&mut self) -> Option<Doctype> {
        self.doctype.take()
    }

    /// Document base URI (`None` when absent).
    pub fn url(&self) -> Option<&str> {
        self.base_uri()
    }

    /// Replaces the document root element with `id`. The previous
    /// root stays in the arena but is detached from the document.
    pub fn set_root(&mut self, id: NodeId) -> Result<()> {
        if !matches!(self.nodes.get(id.0), Some(Node::Element(_))) {
            return Err(Error::InvalidNode);
        }
        let old = self.root;
        if old == id {
            return Ok(());
        }
        self.detach(id)?;
        if let Some(parent) = self.parents.get_mut(id.0) {
            *parent = ParentSlot::default();
        }
        if let Some(parent) = self.parents.get_mut(old.0) {
            *parent = ParentSlot::default();
        }
        self.root = id;
        Ok(())
    }

    /// Direct child node handles of an element, in order.
    pub fn child_ids(&self, id: NodeId) -> Result<Vec<NodeId>> {
        Ok(self.element(id)?.children.to_vec())
    }

    /// Moves an existing node handle into the document prolog.
    pub(crate) fn make_prolog(&mut self, id: NodeId) {
        self.prolog.push(id);
    }

    /// Moves an existing node handle into the document epilog.
    pub(crate) fn make_epilog(&mut self, id: NodeId) {
        self.epilog.push(id);
    }

    /// Appends a document-level comment before the root element.
    pub fn add_prolog_comment(&mut self, text: &str) -> Result<NodeId> {
        if text.contains("--") || text.ends_with('-') {
            return Err(Error::InvalidContent(
                "comment contains '--' or ends with '-'".into(),
            ));
        }
        let id = self.push_detached(Node::Comment(text.into()));
        self.prolog.push(id);
        Ok(id)
    }

    /// Appends a document-level comment after the root element.
    pub fn add_epilog_comment(&mut self, text: &str) -> Result<NodeId> {
        if text.contains("--") || text.ends_with('-') {
            return Err(Error::InvalidContent(
                "comment contains '--' or ends with '-'".into(),
            ));
        }
        let id = self.push_detached(Node::Comment(text.into()));
        self.epilog.push(id);
        Ok(id)
    }

    /// Appends a document-level processing instruction before the root.
    pub fn add_prolog_pi(&mut self, target: &str, data: &str) -> Result<NodeId> {
        let id = self.create_processing_instruction(target, data)?;
        self.prolog.push(id);
        Ok(id)
    }

    /// Appends a document-level processing instruction after the root.
    pub fn add_epilog_pi(&mut self, target: &str, data: &str) -> Result<NodeId> {
        let id = self.create_processing_instruction(target, data)?;
        self.epilog.push(id);
        Ok(id)
    }

    /// Document-level comments and PIs before the root, in order.
    pub fn prolog(&self) -> &[NodeId] {
        &self.prolog
    }

    /// Document-level comments and PIs after the root, in order.
    pub fn epilog(&self) -> &[NodeId] {
        &self.epilog
    }

    /// Sets (or replaces, keeping position) an attribute by expanded name.
    pub fn set_attribute(&mut self, id: NodeId, name: QName, value: &str) -> Result<()> {
        check_qname(&name)?;
        let source = match self.nodes.get(id.0) {
            Some(Node::Element(e)) => e.source,
            _ => return Err(Error::InvalidNode),
        };
        let mut source_record = source.and_then(|s| self.sources.get_mut(s.index()));
        let Some(Node::Element(e)) = self.nodes.get_mut(id.0) else {
            return Err(Error::InvalidNode);
        };
        if e.attributes.len() < ATTR_INDEX_MIN {
            let key = (&name.namespace, &name.local);
            if let Some(i) = e
                .attributes
                .iter()
                .position(|a| (&a.name.namespace, &a.name.local) == key)
            {
                e.attributes[i].name = name;
                e.attributes[i].value = value.into();
                if let Some(src) = source_record.as_deref_mut() {
                    src.set_span_none(i);
                }
            } else {
                e.attributes.push(Attribute::new(name, value));
                if let Some(src) = source_record.as_deref_mut() {
                    src.push_span_none();
                }
            }
            return Ok(());
        }
        let index = match self.attr_indices.entry(id) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => entry.insert(
                e.attributes
                    .iter()
                    .enumerate()
                    .map(|(i, a)| ((a.name.namespace.clone(), a.name.local.clone()), i))
                    .collect(),
            ),
        };
        let key = (name.namespace.clone(), name.local.clone());
        match index.get(&key).copied() {
            Some(i) => {
                let a = &mut e.attributes[i];
                a.name = name;
                a.value = value.into();
                if let Some(src) = source_record.as_deref_mut() {
                    src.set_span_none(i);
                }
            }
            None => {
                index.insert(key, e.attributes.len());
                e.attributes.push(Attribute::new(name, value));
                if let Some(src) = source_record {
                    src.push_span_none();
                }
            }
        }
        Ok(())
    }

    /// Sets many attributes at once with the same semantics as calling
    /// [`Document::set_attribute`] for each in order (a repeated expanded
    /// name replaces the value in its first position), in linear time.
    fn set_attributes(&mut self, id: NodeId, attrs: Vec<Attribute>) -> Result<()> {
        for a in &attrs {
            check_qname(&a.name)?;
        }
        let source = match self.nodes.get(id.0) {
            Some(Node::Element(e)) => e.source,
            _ => return Err(Error::InvalidNode),
        };
        let mut source_record = source.and_then(|s| self.sources.get_mut(s.index()));
        let Some(Node::Element(e)) = self.nodes.get_mut(id.0) else {
            return Err(Error::InvalidNode);
        };
        let mut index: HashMap<(Option<Arc<str>>, String), usize> = e
            .attributes
            .iter()
            .enumerate()
            .map(|(i, a)| ((a.name.namespace.clone(), a.name.local.clone()), i))
            .collect();
        for a in attrs {
            let key = (a.name.namespace.clone(), a.name.local.clone());
            match index.get(&key).copied() {
                Some(i) => {
                    e.attributes[i] = a;
                    if let Some(src) = source_record.as_deref_mut() {
                        src.set_span_none(i);
                    }
                }
                None => {
                    index.insert(key, e.attributes.len());
                    e.attributes.push(a);
                    if let Some(src) = source_record.as_deref_mut() {
                        src.push_span_none();
                    }
                }
            }
        }
        self.attr_indices.remove(&id);
        Ok(())
    }

    /// Declares `xmlns[:prefix]` on an element. Declaring a prefix the
    /// element already declares is refused (`DuplicateAttribute`), like
    /// the parser does; reserved prefixes and namespaces are refused.
    pub fn declare_namespace(&mut self, id: NodeId, prefix: Option<&str>, uri: &str) -> Result<()> {
        check_decl(prefix, uri)?;
        let e = self.element_mut(id)?;
        let p = prefix.map(String::from);
        if e.namespaces.iter().any(|(q, _)| *q == p) {
            return Err(Error::DuplicateAttribute(match prefix {
                Some(p) => format!("xmlns:{p}"),
                None => "xmlns".into(),
            }));
        }
        e.namespaces.push((p, uri.into()));
        Ok(())
    }
}

/// A parsed XML fragment: zero or more top-level nodes owned by a
/// container document, serializing as concatenated markup.
#[derive(Debug, Clone)]
pub struct Fragment {
    document: Document,
    container: NodeId,
    nodes: Vec<NodeId>,
}

impl Fragment {
    pub(crate) fn from_parts(
        document: Document,
        container: NodeId,
        nodes: Vec<NodeId>,
    ) -> Fragment {
        Fragment {
            document,
            container,
            nodes,
        }
    }

    /// The supporting document (used with [`Document::import_node`]).
    pub fn document(&self) -> &Document {
        &self.document
    }

    /// The top-level node handles, in document order.
    pub fn nodes(&self) -> &[NodeId] {
        &self.nodes
    }

    /// The synthetic container element (not part of fragment output).
    pub fn container(&self) -> NodeId {
        self.container
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Serializes the fragment nodes (no declaration, no container).
    pub fn to_xml(&self) -> Result<String> {
        self.document.to_xml_nodes(&self.nodes)
    }

    pub fn to_xml_with(&self, opts: &SerializeOptions) -> Result<String> {
        self.document.to_xml_nodes_with(&self.nodes, opts)
    }

    /// Serializes one fragment node.
    pub fn node_to_xml(&self, index: usize) -> Result<String> {
        let id = *self.nodes.get(index).ok_or(Error::InvalidNode)?;
        self.document.to_xml_node(id)
    }
}

/// A child in the handle layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Child {
    Element(NodeId),
    Text(String),
    CData(String),
    Comment(String),
    ProcessingInstruction { target: String, data: String },
    EntityReference(String),
}

fn check_qname(n: &QName) -> Result<()> {
    if !valid_name(&n.local) || n.prefix.as_deref().is_some_and(|p| !valid_name(p)) {
        return Err(Error::InvalidName(n.qualified()));
    }
    if n.prefix.as_deref() == Some("xmlns") {
        return Err(Error::InvalidName(n.qualified()));
    }
    if n.prefix.is_some() && n.namespace.is_none() {
        return Err(Error::InvalidName(n.qualified()));
    }
    Ok(())
}
