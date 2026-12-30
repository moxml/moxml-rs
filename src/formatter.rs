//! Deterministic XML pretty-printer (`moxml fmt`).
//!
//! The formatter is a pure function of the document and its
//! [`Options`]: formatting is idempotent (`format(format(x)) ==
//! format(x)`) and round-trip safe (re-parsing the output yields the
//! same element/attribute/namespace structure and the same significant
//! character data).
//!
//! Whitespace rules:
//! - Element-only content (children are elements, comments or
//!   processing instructions, with at most whitespace-only text
//!   between them) is re-indented: each child goes on its own line and
//!   the inter-element whitespace is normalised.
//! - Mixed content and text-only content are preserved verbatim: no
//!   whitespace is added or removed inside such an element.
//! - `xml:space="preserve"` disables whitespace normalisation for the
//!   element and its descendants; a descendant `xml:space="default"`
//!   re-enables formatting inside that descendant.
//! - Nothing inside a CDATA section is ever changed.
//! - Empty elements serialize in short form (`<a/>`); an element that
//!   contains only whitespace text keeps that text (`<a>  </a>`).

use crate::document::{is_xml_char, valid_name, Child, Document, Error, NodeId, NodeKind, Result};
use crate::document::{Attribute, ParserPolicy, XML_NS};

/// Formatter options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Spaces of indentation per nesting level. `0` disables indentation
    /// and whitespace normalisation (the output keeps the document's text
    /// verbatim, like [`Options::preserve_whitespace`]).
    pub indent: usize,
    /// Place every attribute of a block-level element on its own line,
    /// indented one level deeper than the element.
    pub attribute_wrap: bool,
    /// Sort attributes (not namespace declarations) lexicographically by
    /// qualified name.
    pub sort_attributes: bool,
    /// Do not add or remove any whitespace anywhere (implies no
    /// indentation and no attribute wrapping).
    pub preserve_whitespace: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            indent: 2,
            attribute_wrap: false,
            sort_attributes: false,
            preserve_whitespace: false,
        }
    }
}

/// Maximum indentation accepted (mirrors the CLI's `--indent` bound).
pub const MAX_INDENT: usize = 64;

/// Parses `xml` (accepting a DOCTYPE with an internal subset) and
/// formats it with `options`.
pub fn format_bytes(xml: &[u8], options: &Options) -> Result<String> {
    let policy = ParserPolicy {
        allow_doctype: true,
        ..ParserPolicy::default()
    };
    let doc = Document::parse_with(xml, &policy)?;
    format_document(&doc, options)
}

/// Parses and formats an XML string (see [`format_bytes`]).
pub fn format_str(xml: &str, options: &Options) -> Result<String> {
    format_bytes(xml.as_bytes(), options)
}

/// Formats a parsed document. The output ends with a newline.
pub fn format_document(doc: &Document, options: &Options) -> Result<String> {
    let pretty = !options.preserve_whitespace && options.indent > 0;
    let ctx = Context {
        doc,
        options,
        pretty,
    };
    let mut out = String::new();
    if let Some(decl) = doc.declaration() {
        write_declaration(decl, &mut out);
        out.push('\n');
    }
    if let Some(doctype) = doc.doctype() {
        let raw = if doctype.raw.is_empty() {
            crate::xml_emitter::doctype_xml(
                &doctype.name,
                doctype.external_id.as_deref(),
                doctype.system_id.as_deref(),
                doctype.internal_subset.as_deref(),
            )
        } else {
            doctype.raw.clone()
        };
        out.push_str(&raw);
        out.push('\n');
    }
    for &id in doc.prolog() {
        write_misc(doc, id, &mut out)?;
        out.push('\n');
    }
    ctx.write_element(doc.root(), 0, Layout::Block, false, &mut out)?;
    out.push('\n');
    for &id in doc.epilog() {
        write_misc(doc, id, &mut out)?;
        out.push('\n');
    }
    Ok(out)
}

struct Context<'a> {
    doc: &'a Document,
    options: &'a Options,
    /// Indentation and attribute wrapping are active.
    pretty: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layout {
    /// The element starts on its own line at its indentation depth.
    Block,
    /// The element appears inside inline content.
    Inline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Content {
    Empty,
    /// Re-indent: one child per line.
    Block,
    /// Serialize children verbatim, inline.
    Inline,
}

struct OutAttribute {
    name: String,
    value: String,
}

impl<'a> Context<'a> {
    fn write_element(
        &self,
        id: NodeId,
        depth: usize,
        layout: Layout,
        inherited_preserve: bool,
        out: &mut String,
    ) -> Result<()> {
        let doc = self.doc;
        let qname = doc.name(id)?;
        if !valid_name(&qname.local)
            || qname
                .prefix
                .as_deref()
                .is_some_and(|prefix| !valid_name(prefix))
        {
            return Err(Error::InvalidName(qname.qualified()));
        }
        let name = qname.qualified();
        let preserve = self.options.preserve_whitespace
            || explicit_xml_space(doc, id).unwrap_or(inherited_preserve);
        let children = doc.children(id)?;
        let content = classify(&children, preserve, self.pretty);

        let mut attributes: Vec<OutAttribute> = Vec::new();
        for decl in doc.namespace_declarations(id)? {
            let attr_name = match decl.prefix {
                Some(prefix) => format!("xmlns:{prefix}"),
                None => "xmlns".to_string(),
            };
            attributes.push(OutAttribute {
                name: attr_name,
                value: decl.uri,
            });
        }
        let mut element_attributes: Vec<&Attribute> = doc.attributes(id)?.iter().collect();
        if self.options.sort_attributes {
            element_attributes.sort_by_key(|attribute| attribute.name.qualified());
        }
        for attribute in element_attributes {
            attributes.push(OutAttribute {
                name: attribute.name.qualified(),
                value: attribute.value.clone(),
            });
        }

        out.push('<');
        out.push_str(&name);
        let wrap = self.options.attribute_wrap
            && self.pretty
            && layout == Layout::Block
            && !attributes.is_empty();
        if wrap {
            for attribute in &attributes {
                out.push('\n');
                push_indent(out, depth + 1, self.options.indent);
                write_attribute(attribute, out)?;
            }
        } else {
            for attribute in &attributes {
                out.push(' ');
                write_attribute(attribute, out)?;
            }
        }

        match content {
            Content::Empty => {
                out.push_str("/>");
            }
            Content::Block => {
                out.push('>');
                for child in &children {
                    match child {
                        Child::Text(text) => {
                            // Whitespace-only text is formatting whitespace;
                            // `classify` only selects Block when none of the
                            // text children carries content.
                            check_chars(text, "text")?;
                        }
                        Child::Comment(text) => {
                            newline_indent(out, depth + 1, self.options.indent);
                            write_comment(text, out)?;
                        }
                        Child::ProcessingInstruction { target, data } => {
                            newline_indent(out, depth + 1, self.options.indent);
                            write_pi(target, data, out)?;
                        }
                        Child::Element(child_id) => {
                            newline_indent(out, depth + 1, self.options.indent);
                            self.write_element(*child_id, depth + 1, Layout::Block, preserve, out)?;
                        }
                        Child::CData(text) => {
                            newline_indent(out, depth + 1, self.options.indent);
                            write_cdata(text, out)?;
                        }
                        Child::EntityReference(entity) => {
                            write_entity_reference(entity, out)?;
                        }
                    }
                }
                newline_indent(out, depth, self.options.indent);
                out.push_str("</");
                out.push_str(&name);
                out.push('>');
            }
            Content::Inline => {
                out.push('>');
                for child in &children {
                    self.write_child_inline(child, depth, preserve, out)?;
                }
                out.push_str("</");
                out.push_str(&name);
                out.push('>');
            }
        }
        Ok(())
    }

    fn write_child_inline(
        &self,
        child: &Child,
        depth: usize,
        preserve: bool,
        out: &mut String,
    ) -> Result<()> {
        match child {
            Child::Text(text) => {
                check_chars(text, "text")?;
                escape_text(text, out);
            }
            Child::CData(text) => write_cdata(text, out)?,
            Child::Comment(text) => write_comment(text, out)?,
            Child::ProcessingInstruction { target, data } => write_pi(target, data, out)?,
            Child::EntityReference(name) => write_entity_reference(name, out)?,
            Child::Element(child_id) => {
                self.write_element(*child_id, depth, Layout::Inline, preserve, out)?;
            }
        }
        Ok(())
    }
}

fn classify(children: &[Child], preserve: bool, pretty: bool) -> Content {
    if children.is_empty() {
        return Content::Empty;
    }
    if preserve || !pretty {
        return Content::Inline;
    }
    let mut has_markup = false;
    let mut has_text = false;
    for child in children {
        match child {
            Child::Element(_) | Child::Comment(_) | Child::ProcessingInstruction { .. } => {
                has_markup = true
            }
            Child::Text(text) => {
                if text.chars().any(|c| !c.is_ascii_whitespace()) {
                    has_text = true;
                }
            }
            Child::CData(_) | Child::EntityReference(_) => has_text = true,
        }
    }
    if has_text {
        Content::Inline
    } else if has_markup {
        Content::Block
    } else {
        // Whitespace-only text: real text content, keep it verbatim.
        Content::Inline
    }
}

/// Explicit `xml:space` value on the element: `Some(true)` for
/// `preserve`, `Some(false)` for `default`, `None` when absent or not a
/// recognised value (then the inherited setting applies).
fn explicit_xml_space(doc: &Document, id: NodeId) -> Option<bool> {
    doc.attributes(id).ok()?.iter().find_map(|attribute| {
        let is_xml_space = attribute.name.local == "space"
            && (attribute.name.namespace.as_deref() == Some(XML_NS)
                || attribute.name.prefix.as_deref() == Some("xml"));
        if !is_xml_space {
            return None;
        }
        match attribute.value.trim() {
            "preserve" => Some(true),
            "default" => Some(false),
            _ => None,
        }
    })
}

fn write_declaration(decl: &crate::document::Declaration, out: &mut String) {
    let version = if decl.version.is_empty() {
        "1.0"
    } else {
        decl.version.as_str()
    };
    out.push_str("<?xml version=\"");
    out.push_str(version);
    out.push('"');
    if let Some(encoding) = decl.encoding.as_deref().filter(|value| !value.is_empty()) {
        out.push_str(" encoding=\"");
        out.push_str(encoding);
        out.push('"');
    }
    if let Some(standalone) = decl.standalone.as_deref().filter(|value| !value.is_empty()) {
        out.push_str(" standalone=\"");
        out.push_str(standalone);
        out.push('"');
    }
    out.push_str("?>");
}

fn write_misc(doc: &Document, id: NodeId, out: &mut String) -> Result<()> {
    match doc.node_kind(id)? {
        NodeKind::Comment => {
            let text = doc.content(id)?;
            write_comment(&text, out)
        }
        NodeKind::ProcessingInstruction => {
            let target = doc.node_name(id)?;
            let data = doc.content(id)?;
            write_pi(&target, &data, out)
        }
        _ => Err(Error::InvalidContent(
            "document-level node is not a comment or processing instruction".into(),
        )),
    }
}

fn write_attribute(attribute: &OutAttribute, out: &mut String) -> Result<()> {
    check_chars(&attribute.value, "attribute value")?;
    out.push_str(&attribute.name);
    out.push_str("=\"");
    escape_attribute(&attribute.value, out);
    out.push('"');
    Ok(())
}

fn write_comment(text: &str, out: &mut String) -> Result<()> {
    check_chars(text, "comment")?;
    if text.contains("--") || text.ends_with('-') {
        return Err(Error::InvalidContent(
            "comment contains '--' or ends with '-'".into(),
        ));
    }
    out.push_str("<!--");
    out.push_str(text);
    out.push_str("-->");
    Ok(())
}

fn write_pi(target: &str, data: &str, out: &mut String) -> Result<()> {
    if !valid_name(target) || target.eq_ignore_ascii_case("xml") || data.contains("?>") {
        return Err(Error::InvalidContent(
            "invalid processing instruction".into(),
        ));
    }
    check_chars(data, "processing instruction")?;
    out.push_str("<?");
    out.push_str(target);
    if !data.is_empty() {
        out.push(' ');
        out.push_str(data);
    }
    out.push_str("?>");
    Ok(())
}

fn write_cdata(text: &str, out: &mut String) -> Result<()> {
    check_chars(text, "CDATA")?;
    out.push_str("<![CDATA[");
    out.push_str(&text.replace("]]>", "]]]]><![CDATA[>"));
    out.push_str("]]>");
    Ok(())
}

fn write_entity_reference(name: &str, out: &mut String) -> Result<()> {
    if !valid_name(name) {
        return Err(Error::InvalidName(name.to_string()));
    }
    out.push('&');
    out.push_str(name);
    out.push(';');
    Ok(())
}

fn newline_indent(out: &mut String, depth: usize, indent: usize) {
    out.push('\n');
    push_indent(out, depth, indent);
}

fn push_indent(out: &mut String, depth: usize, indent: usize) {
    for _ in 0..depth.saturating_mul(indent) {
        out.push(' ');
    }
}

fn check_chars(text: &str, what: &str) -> Result<()> {
    if text.chars().all(is_xml_char) {
        Ok(())
    } else {
        Err(Error::InvalidContent(format!(
            "{what} has a character illegal in XML 1.0"
        )))
    }
}

fn escape_text(text: &str, out: &mut String) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#13;"),
            c => out.push(c),
        }
    }
}

fn escape_attribute(value: &str, out: &mut String) {
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\n' => out.push_str("&#10;"),
            '\r' => out.push_str("&#13;"),
            '\t' => out.push_str("&#9;"),
            c => out.push(c),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_options_are_two_space_indent() {
        let options = Options::default();
        assert_eq!(options.indent, 2);
        assert!(!options.attribute_wrap);
        assert!(!options.sort_attributes);
        assert!(!options.preserve_whitespace);
    }

    #[test]
    fn escape_rules_match_the_serializer_contract() {
        let mut out = String::new();
        escape_text("a < b & c > d\r", &mut out);
        assert_eq!(out, "a &lt; b &amp; c &gt; d&#13;");
        let mut out = String::new();
        escape_attribute("a\"b\nc\td&e<f", &mut out);
        assert_eq!(out, "a&quot;b&#10;c&#9;d&amp;e&lt;f");
    }
}
