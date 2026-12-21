//! HTML processing-model face (moxml-rs#37).
//!
//! Backed by leptris-rs's HTML lanes: [`Document::parse_html`] is the
//! WHATWG-conformant engine and [`Document::parse_html4`] the
//! libxml2/Nokogiri compatibility lane. The parsed tree is the same
//! harmonized moxml arena as XML — `element_rows`, node handles and
//! canonicalization work unchanged — and [`Document::to_html`]
//! serializes any arena document through the leptris HTML method (void
//! elements unclosed, raw `script`/`style` text, no XML declaration).
//!
//! Available with the `leptris-engine` feature (requires libleptris at
//! link time).

use super::leptris_engine;
use super::{write, Document, Fragment, NodeKind, Result, SerializeOptions};

/// The HTML parse lane.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum HtmlParseMode {
    /// The WHATWG-conformant HTML engine (`leptris::Document::parse_html`).
    #[default]
    Whatwg,
    /// The libxml2/Nokogiri compatibility lane (`leptris::Document::parse_html4`).
    Html4,
}

/// Options for [`Document::parse_html_with`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HtmlParseOptions {
    /// The parse lane; defaults to [`HtmlParseMode::Whatwg`].
    pub mode: HtmlParseMode,
}

/// Options for [`Document::to_html_with`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HtmlSerializeOptions {
    /// Indent block layout by this many spaces per level; `None` uses
    /// the engine's default layout.
    pub indent: Option<usize>,
    /// Select the XHTML shape (void elements self-closed, non-void
    /// paired, raw text XML-escaped, no declaration).
    pub xhtml: bool,
}

impl Document {
    /// Parses HTML through the WHATWG-conformant leptris lane.
    ///
    /// Malformed input degrades to text instead of failing (the HTML
    /// tolerant-parse contract); the document always carries the
    /// `<html><head/><body>` shape.
    pub fn parse_html(html: &[u8]) -> Result<Document> {
        Document::parse_html_with(html, &HtmlParseOptions::default())
    }

    /// Parses HTML through the libxml2/Nokogiri compatibility lane.
    pub fn parse_html4(html: &[u8]) -> Result<Document> {
        Document::parse_html_with(
            html,
            &HtmlParseOptions {
                mode: HtmlParseMode::Html4,
            },
        )
    }

    /// Parses HTML under explicit options.
    pub fn parse_html_with(html: &[u8], opts: &HtmlParseOptions) -> Result<Document> {
        leptris_engine::parse_html(html, opts)
    }

    /// Serializes with the HTML method: void elements unclosed
    /// (`<br>`), raw text (`script`/`style`) verbatim, no XML
    /// declaration.
    pub fn to_html(&self) -> Result<String> {
        self.to_html_with(&HtmlSerializeOptions::default())
    }

    /// HTML-method serialization with explicit options.
    pub fn to_html_with(&self, opts: &HtmlSerializeOptions) -> Result<String> {
        if opts.xhtml {
            return self.to_xhtml_with(opts);
        }
        leptris_engine::serialize_html(self, opts)
    }

    /// XHTML-shaped serialization (XML method on HTML trees): void
    /// elements self-closed (`<br/>`), non-void elements paired, raw
    /// text XML-escaped, no declaration.
    pub fn to_xhtml(&self) -> Result<String> {
        self.to_xhtml_with(&HtmlSerializeOptions::default())
    }

    /// XHTML-shaped serialization with explicit options.
    pub fn to_xhtml_with(&self, opts: &HtmlSerializeOptions) -> Result<String> {
        write::serialize_xhtml(
            self,
            &SerializeOptions {
                xml_declaration: false,
                indent: opts.indent,
                expand_empty: true,
                ..SerializeOptions::default()
            },
        )
    }
}

/// An HTML fragment: the top-level nodes of a WHATWG fragment parse
/// with a context element (body by default), serializing through the
/// HTML method.
#[derive(Debug, Clone)]
pub struct HtmlFragment {
    fragment: Fragment,
}

impl HtmlFragment {
    /// Top-level node handles in tree order.
    pub fn children(&self) -> &[super::NodeId] {
        self.fragment.nodes()
    }

    pub fn size(&self) -> usize {
        self.fragment.len()
    }

    pub fn is_empty(&self) -> bool {
        self.fragment.is_empty()
    }

    /// The supporting document.
    pub fn document(&self) -> &Document {
        self.fragment.document()
    }

    /// Serializes the fragment with the HTML method.
    pub fn to_html(&self) -> Result<String> {
        let mut doc = self.fragment.document().clone();
        let container = self.fragment.container();
        if doc.node_kind(container).ok() != Some(NodeKind::Element) {
            return Err(super::Error::InvalidNode);
        }
        doc.set_root(container)?;
        let html = doc.to_html()?;
        let Some(start) = html.find('>') else {
            return Ok(html);
        };
        let inner_start = start + 1;
        let close = doc
            .name(container)
            .map(|q| format!("</{}>", q.qualified()))
            .unwrap_or_default();
        let inner_end = if close.is_empty() {
            html.len()
        } else {
            html.rfind(&close).unwrap_or(html.len())
        };
        Ok(html[inner_start..inner_end].to_string())
    }
}

impl Document {
    /// Parses an HTML fragment (context element body by default) and
    /// returns its top-level nodes.
    pub fn parse_html_fragment(html: &[u8]) -> Result<HtmlFragment> {
        Document::parse_html_fragment_with(html, "body")
    }

    /// Parses an HTML fragment with an explicit context tag name.
    pub fn parse_html_fragment_with(html: &[u8], context_tag: &str) -> Result<HtmlFragment> {
        if !context_tag
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(super::Error::InvalidName(context_tag.into()));
        }
        let source = std::str::from_utf8(html).map_err(|_| super::Error::Encoding)?;
        let wrapped = format!("<!DOCTYPE html><html><head></head><body><{context_tag}>{source}</{context_tag}></body></html>");
        let doc = Document::parse_html(wrapped.as_bytes())?;
        let container = find_element(&doc, context_tag)?.ok_or_else(|| {
            super::Error::InvalidContent(format!("fragment context <{context_tag}> not found"))
        })?;
        let nodes = doc.child_ids(container)?;
        Ok(HtmlFragment {
            fragment: Fragment::from_parts(doc, container, nodes),
        })
    }
}

fn find_element(doc: &Document, local: &str) -> Result<Option<super::NodeId>> {
    let mut stack = vec![doc.root()];
    while let Some(id) = stack.pop() {
        if doc.node_kind(id)? == NodeKind::Element
            && doc.name(id)?.local.eq_ignore_ascii_case(local)
        {
            return Ok(Some(id));
        }
        for child in doc.child_ids(id)?.into_iter().rev() {
            stack.push(child);
        }
    }
    Ok(None)
}
