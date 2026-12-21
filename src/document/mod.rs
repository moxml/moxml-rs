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

use std::collections::HashMap;
use std::ops::Range;
use std::sync::Arc;

mod error;
#[cfg(not(target_arch = "wasm32"))]
mod html;
#[cfg(not(target_arch = "wasm32"))]
mod leptris_engine;
mod parse;
mod write;

pub use error::{Error, Result};
#[cfg(not(target_arch = "wasm32"))]
pub use html::{HtmlParseMode, HtmlParseOptions, HtmlSerializeOptions};
#[cfg(not(target_arch = "wasm32"))]
pub use leptris_engine::LeptrisEngine;
pub use write::SerializeOptions;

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

/// A namespace declaration (`xmlns` / `xmlns:p`) on an element.
/// `uri == ""` with `prefix == None` is `xmlns=""` (undeclare default).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamespaceDecl {
    pub prefix: Option<String>,
    pub uri: String,
}

// ---- the arena -------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NodeId(pub(crate) usize);

#[derive(Debug, Clone)]
pub(crate) struct ElementData {
    pub name: QName,
    pub namespaces: Vec<(Option<String>, String)>,
    pub attributes: Vec<Attribute>,
    pub children: Vec<NodeId>,
    pub parent: Option<NodeId>,
    /// Lazily built expanded-name -> position index over `attributes`,
    /// used by `set_attribute` once an element has many attributes.
    /// `None` means "not built"; every in-place edit of `attributes`
    /// either keeps it in sync or resets it.
    pub attr_index: Option<HashMap<AttrKey, usize>>,
    /// Source provenance for a parsed element; `None` for built elements.
    pub source: Option<Box<ElementSource>>,
}

/// Parse-source provenance for one element: the element span and the
/// literal value ranges of its attributes (aligned with `attributes`).
#[derive(Debug, Clone)]
pub(crate) struct ElementSource {
    pub span: SourceSpan,
    pub attribute_value_spans: Vec<Option<Range<usize>>>,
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

pub(crate) fn is_name_start(c: char) -> bool {
    c == '_' || c.is_alphabetic() || (c as u32) >= 0x80 && !c.is_whitespace()
}

pub(crate) fn is_name_char(c: char) -> bool {
    is_name_start(c) || c.is_ascii_digit() || c == '-' || c == '.'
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

    /// Parses under an explicit policy.
    pub fn parse_with(xml: &[u8], policy: &ParserPolicy) -> Result<Document> {
        ReferenceEngine.parse(xml, policy)
    }

    /// Serializes with default options (no declaration, no indent).
    pub fn to_xml(&self) -> Result<String> {
        self.to_xml_with(&SerializeOptions::default())
    }

    pub fn to_xml_with(&self, opts: &SerializeOptions) -> Result<String> {
        ReferenceEngine.serialize(self, opts)
    }

    // -- canonicalization (c14n) ---------------------------------------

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
                        Node::Element(_) => ContentRow::Element(ordinal_of[c.0]),
                    })
                    .collect();
                let attribute_spans = e
                    .attributes
                    .iter()
                    .enumerate()
                    .map(|(i, _)| {
                        e.source
                            .as_ref()
                            .and_then(|s| s.attribute_value_spans.get(i).cloned().flatten())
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
                    span: e.source.as_ref().map(|s| s.span.full.clone()),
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
                children: vec![],
                parent: None,
                attr_index: None,
                source: None,
            })],
            root: NodeId(0),
            prolog: Vec::new(),
            epilog: Vec::new(),
        })
    }

    pub fn root(&self) -> NodeId {
        self.root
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
        Ok(self.element(id)?.parent)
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
            })
            .collect())
    }

    /// Concatenated direct Text and CDATA content.
    pub fn text(&self, id: NodeId) -> Result<String> {
        let mut s = String::new();
        for c in &self.element(id)?.children {
            if let Node::Text(t) | Node::CData(t) = &self.nodes[c.0] {
                s.push_str(t);
            }
        }
        Ok(s)
    }

    /// Full source byte range of a parsed element (`<a/>` or
    /// `<a ...>...</a>`), or `None` for a built element or invalid handle.
    pub fn node_span(&self, id: NodeId) -> Option<Range<usize>> {
        let Node::Element(e) = self.nodes.get(id.0)? else {
            return None;
        };
        e.source.as_ref().map(|s| s.span.full.clone())
    }

    /// Complete source byte ranges of a parsed element (full range,
    /// start tag, end tag, self-closing form); `None` for a built element.
    pub fn node_source_span(&self, id: NodeId) -> Option<SourceSpan> {
        let Node::Element(e) = self.nodes.get(id.0)? else {
            return None;
        };
        e.source.as_ref().map(|s| s.span.clone())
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
        Ok((0..e.attributes.len())
            .map(|i| {
                e.source
                    .as_ref()
                    .and_then(|s| s.attribute_value_spans.get(i).cloned().flatten())
            })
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
        e.source
            .as_ref()
            .and_then(|s| s.attribute_value_spans.get(index).cloned().flatten())
    }

    pub fn append_element(&mut self, parent: NodeId, name: QName) -> Result<NodeId> {
        check_qname(&name)?;
        self.element(parent)?;
        let id = NodeId(self.nodes.len());
        self.nodes.push(Node::Element(ElementData {
            name,
            namespaces: vec![],
            attributes: vec![],
            children: vec![],
            parent: Some(parent),
            attr_index: None,
            source: None,
        }));
        self.element_mut(parent)?.children.push(id);
        Ok(id)
    }

    fn push_child(&mut self, parent: NodeId, node: Node) -> Result<NodeId> {
        self.element(parent)?;
        let id = NodeId(self.nodes.len());
        self.nodes.push(node);
        self.element_mut(parent)?.children.push(id);
        Ok(id)
    }

    pub fn append_text(&mut self, parent: NodeId, text: &str) -> Result<NodeId> {
        self.push_child(parent, Node::Text(text.into()))
    }

    pub fn append_cdata(&mut self, parent: NodeId, text: &str) -> Result<NodeId> {
        self.push_child(parent, Node::CData(text.into()))
    }

    /// Sets (or replaces, keeping position) an attribute by expanded name.
    pub fn set_attribute(&mut self, id: NodeId, name: QName, value: &str) -> Result<()> {
        check_qname(&name)?;
        let e = self.element_mut(id)?;
        if e.attributes.len() < ATTR_INDEX_MIN {
            let key = (&name.namespace, &name.local);
            if let Some(i) = e
                .attributes
                .iter()
                .position(|a| (&a.name.namespace, &a.name.local) == key)
            {
                e.attributes[i].name = name;
                e.attributes[i].value = value.into();
                if let Some(src) = e.source.as_mut() {
                    if let Some(slot) = src.attribute_value_spans.get_mut(i) {
                        *slot = None;
                    }
                }
            } else {
                e.attributes.push(Attribute::new(name, value));
                if let Some(src) = e.source.as_mut() {
                    src.attribute_value_spans.push(None);
                }
            }
            return Ok(());
        }
        let attrs = &e.attributes;
        let index = e.attr_index.get_or_insert_with(|| {
            attrs
                .iter()
                .enumerate()
                .map(|(i, a)| ((a.name.namespace.clone(), a.name.local.clone()), i))
                .collect()
        });
        let key = (name.namespace.clone(), name.local.clone());
        match index.get(&key).copied() {
            Some(i) => {
                let a = &mut e.attributes[i];
                a.name = name;
                a.value = value.into();
                if let Some(src) = e.source.as_mut() {
                    if let Some(slot) = src.attribute_value_spans.get_mut(i) {
                        *slot = None;
                    }
                }
            }
            None => {
                index.insert(key, e.attributes.len());
                e.attributes.push(Attribute::new(name, value));
                if let Some(src) = e.source.as_mut() {
                    src.attribute_value_spans.push(None);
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
        let e = self.element_mut(id)?;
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
                    if let Some(src) = e.source.as_mut() {
                        if let Some(slot) = src.attribute_value_spans.get_mut(i) {
                            *slot = None;
                        }
                    }
                }
                None => {
                    index.insert(key, e.attributes.len());
                    e.attributes.push(a);
                    if let Some(src) = e.source.as_mut() {
                        src.attribute_value_spans.push(None);
                    }
                }
            }
        }
        e.attr_index = None;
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

/// A child in the handle layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Child {
    Element(NodeId),
    Text(String),
    CData(String),
    Comment(String),
    ProcessingInstruction { target: String, data: String },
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
