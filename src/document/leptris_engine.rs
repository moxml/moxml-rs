//! The leptris engine backend: libleptris through the `leptris` crate.
//!
//! Enabled with the `leptris-engine` feature (requires libleptris at
//! link time). Parse reads libleptris's DOM into the moxml arena;
//! serialize builds a libleptris document from the arena. The engine
//! is the primary XML engine — policies it cannot express yet are
//! tracked upstream (leptris/leptris#2386).

use std::collections::HashMap;
use std::sync::{Arc, Once};

use leptris::NodeKind;

use super::html_input::{self, Prepared};
use super::Engine;
use super::{
    check_decl, Attribute, Doctype, Document, ElementData, Error, HtmlParseMode, HtmlParseOptions,
    HtmlSerializeOptions, Node, NodeId, ParserPolicy, QName, Result, SerializeOptions, XML_NS,
};
use crate::leptris_ffi as ffi;

/// The leptris (libleptris) backend — the primary XML and HTML engine.
#[derive(Debug, Clone, Copy, Default)]
pub struct LeptrisEngine;

impl LeptrisEngine {
    /// Parse HTML through leptris (WHATWG lane by default; see
    /// [`HtmlParseOptions`]).
    pub fn parse_html(&self, html: &[u8], options: &HtmlParseOptions) -> Result<Document> {
        parse_html(html, options)
    }

    /// Serialize a document with the HTML method...
    pub fn serialize_html(&self, doc: &Document, options: &HtmlSerializeOptions) -> Result<String> {
        serialize_html(doc, options)
    }
}

impl Engine for LeptrisEngine {
    fn parse(&self, xml: &[u8], policy: &ParserPolicy) -> Result<Document> {
        parse(xml, policy)
    }

    fn serialize(&self, doc: &Document, opts: &SerializeOptions) -> Result<String> {
        serialize(doc, opts)
    }
}

fn parse(xml: &[u8], policy: &ParserPolicy) -> Result<Document> {
    if std::str::from_utf8(xml).is_err() {
        return Err(Error::Encoding);
    }
    // Propagate the policy's limits to the engine (moxml-rs#106): the
    // nesting cap (the engine counts levels as E+1, so pass L-1), the
    // entity-expansion budget and the engine-side REJECT_DOCTYPE flag so
    // a forbidden DOCTYPE's internal subset is never processed. The
    // engine's own libleptris >= 1.10.6 implements all three
    // (leptris/leptris#2386).
    let limits = crate::engine_registry::EngineLimits::from_policy(policy);
    let (options, parse_limits) = limits.leptris_options(policy.allow_doctype);
    let ldoc = match leptris::Document::parse_with_limits(xml, &options, &parse_limits) {
        Ok(document) => document,
        Err(error) => {
            // A depth-cap breach surfaces as a plain parse failure (the
            // engine carries no dedicated status); a probe parse with the
            // nesting cap lifted proves the cap was the cause.
            if policy.max_depth > 0 {
                let relaxed = crate::engine_registry::EngineLimits {
                    max_depth: None,
                    ..limits.clone()
                };
                let (relaxed_options, relaxed_limits) =
                    relaxed.leptris_options(policy.allow_doctype);
                if leptris::Document::parse_with_limits(xml, &relaxed_options, &relaxed_limits)
                    .is_ok()
                {
                    return Err(Error::DepthLimit);
                }
            }
            return Err(map_parse_error(error));
        }
    };
    convert_document(&ldoc, policy.max_depth)
}

/// Converts a libleptris document tree into the moxml arena.
fn convert_document(ldoc: &leptris::Document, max_levels: usize) -> Result<Document> {
    let mut out = Document {
        nodes: Vec::new(),
        root: NodeId(0),
        prolog: Vec::new(),
        epilog: Vec::new(),
        declaration: None,
        doctype: None,
        base_uri: None,
        diagnostics: Vec::new(),
        entities: HashMap::new(),
        entity_expansion_limit: ParserPolicy::default().max_entity_expansion,
        parents: Vec::new(),
    };
    let mut root: Option<NodeId> = None;
    for node in ldoc.children() {
        match node.kind() {
            NodeKind::Element => {
                let elem = node.element().ok_or(Error::InvalidNode)?;
                let id = convert_element(&mut out, &elem, 1, max_levels)?;
                root = Some(id);
            }
            NodeKind::Comment => {
                let id = push_node(
                    &mut out,
                    Node::Comment(node.text().unwrap_or("").to_string()),
                );
                if root.is_some() {
                    out.epilog.push(id);
                } else {
                    out.prolog.push(id);
                }
            }
            NodeKind::Pi => {
                let id = push_node(
                    &mut out,
                    Node::Pi {
                        target: node.pi_target().unwrap_or("").to_string(),
                        data: node.text().unwrap_or("").to_string(),
                    },
                );
                if root.is_some() {
                    out.epilog.push(id);
                } else {
                    out.prolog.push(id);
                }
            }
            _ => {}
        }
    }
    out.root = root.ok_or(Error::Malformed {
        at: 0,
        message: "document has no root element".into(),
    })?;
    out.sync_parents();
    Ok(out)
}

/// libleptris fills its HTML tag-id lookup tables on first use behind a
/// non-atomic one-shot guard (`h_id_luts_init` in html_parse.c). Run one
/// parse through `std::sync::Once` so concurrent callers never read the
/// tables while another thread is writing them.
fn initialize_html_tables() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let _ = leptris::Document::parse_html(
            b"<!DOCTYPE html><html><head></head><body><p>x</p></body></html>",
        );
    });
}

/// HTML parse through leptris (moxml-rs#37): WHATWG or HTML4 lane,
/// with the WHATWG input preparation, scripting flag and doctype
/// preservation of moxml/moxml-ruby#915.
pub(super) fn parse_html(html: &[u8], options: &HtmlParseOptions) -> Result<Document> {
    let source = std::str::from_utf8(html).map_err(|_| Error::Encoding)?;
    let prepared = html_input::prepare(source, options.scripting);
    initialize_html_tables();
    let ldoc = match options.mode {
        HtmlParseMode::Whatwg => leptris::Document::parse_html(prepared.text.as_bytes()),
        HtmlParseMode::Html4 => leptris::Document::parse_html4(prepared.text.as_bytes()),
    }
    .map_err(map_parse_error)?;
    let mut doc = convert_document(&ldoc, usize::MAX)?;
    if contains_doctype_marker(&prepared.text) {
        doc.doctype = extract_doctype(&prepared, options.mode);
    }
    html_input::restore_document(&mut doc, &prepared);
    Ok(doc)
}

fn contains_doctype_marker(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() >= 9
        && bytes
            .windows(9)
            .any(|window| window.eq_ignore_ascii_case(b"<!doctype"))
}

/// The HTML tokenizer/tree builder gives the doctype its WHATWG
/// semantics (missing quotes, bogus declarations, EOF). The leptris
/// crate exposes no doctype getter, so re-run the engine through the
/// C entry point on the prepared source and read the declaration; the
/// temporary document is freed immediately.
fn extract_doctype(prepared: &Prepared, mode: HtmlParseMode) -> Option<Doctype> {
    let text = &prepared.text;
    let mut status: ffi::LeptrisStatus = ffi::LEPTRIS_OK;
    let raw_doc = unsafe {
        let ptr = text.as_ptr() as *const std::os::raw::c_char;
        match mode {
            HtmlParseMode::Whatwg => ffi::leptris_parse_html_string(ptr, text.len(), &mut status),
            HtmlParseMode::Html4 => ffi::leptris_parse_html4_string(ptr, text.len(), &mut status),
        }
    };
    if raw_doc.is_null() {
        return None;
    }
    let doctype = unsafe {
        let dt = ffi::leptris_document_internal_subset(raw_doc);
        if dt.is_null() {
            None
        } else {
            let name = ffi::cstr_to_string(ffi::leptris_doctype_get_name(dt)).unwrap_or_default();
            let public_id = ffi::cstr_to_string(ffi::leptris_doctype_get_public_id(dt))
                .filter(|value| !value.is_empty());
            let system_id = ffi::cstr_to_string(ffi::leptris_doctype_get_system_id(dt))
                .filter(|value| !value.is_empty());
            let subset = ffi::cstr_to_string(ffi::leptris_doctype_get_internal_subset(dt));
            let mut parsed = Doctype::new(&name, public_id.as_deref(), system_id.as_deref());
            parsed.internal_subset = subset;
            Some(parsed)
        }
    };
    unsafe { ffi::leptris_document_free(raw_doc) };
    doctype
}

fn push_node(out: &mut Document, node: Node) -> NodeId {
    let id = NodeId(out.nodes.len());
    out.nodes.push(node);
    id
}

fn convert_element(
    out: &mut Document,
    elem: &leptris::Element<'_>,
    level: usize,
    max_levels: usize,
) -> Result<NodeId> {
    if level > max_levels {
        return Err(Error::DepthLimit);
    }
    let name = QName {
        prefix: elem.prefix().map(str::to_string),
        local: elem.name().to_string(),
        namespace: elem.namespace_uri().map(Arc::from),
    };
    let namespaces = elem
        .namespace_declarations()
        .into_iter()
        .map(|d| (d.prefix.map(str::to_string), d.uri.to_string()))
        .collect();
    let attributes: Vec<Attribute> = elem
        .attribute_rows()
        .map_err(|_| Error::InvalidContent("attribute snapshot failed".into()))?
        .into_iter()
        .map(|row| {
            let (prefix, local) = match row.prefix.as_deref() {
                Some(p) => {
                    let stripped = row
                        .name
                        .strip_prefix(p)
                        .and_then(|rest| rest.strip_prefix(':'))
                        .unwrap_or(&row.name)
                        .to_string();
                    (Some(p.to_string()), stripped)
                }
                None => (None, row.name.clone()),
            };
            Attribute {
                name: QName {
                    prefix,
                    local,
                    namespace: row.namespace.map(Arc::from),
                },
                value: row.value,
            }
        })
        .collect();
    let id = NodeId(out.nodes.len());
    out.nodes.push(Node::Element(ElementData {
        name,
        namespaces,
        attributes,
        children: Vec::new(),
        parent: None,
        attr_index: None,
        source: None,
    }));
    let mut children = Vec::new();
    for cn in elem.child_nodes() {
        match cn.kind() {
            NodeKind::Element => {
                let child = cn.element().ok_or(Error::InvalidNode)?;
                let cid = convert_element(out, &child, level + 1, max_levels)?;
                if let Some(Node::Element(e)) = out.nodes.get_mut(cid.0) {
                    e.parent = Some(id);
                }
                children.push(cid);
            }
            NodeKind::Text => children.push(push_node(
                out,
                Node::Text(cn.text().unwrap_or("").to_string()),
            )),
            NodeKind::CData => children.push(push_node(
                out,
                Node::CData(cn.text().unwrap_or("").to_string()),
            )),
            NodeKind::Comment => children.push(push_node(
                out,
                Node::Comment(cn.text().unwrap_or("").to_string()),
            )),
            NodeKind::Pi => children.push(push_node(
                out,
                Node::Pi {
                    target: cn.pi_target().unwrap_or("").to_string(),
                    data: cn.text().unwrap_or("").to_string(),
                },
            )),
            _ => {}
        }
    }
    if let Some(Node::Element(e)) = out.nodes.get_mut(id.0) {
        e.children = children;
    }
    Ok(id)
}

fn map_parse_error(err: leptris::Error) -> Error {
    if let Some(e) = leptris::last_parse_error() {
        let lower = e.message.to_ascii_lowercase();
        if lower.contains("doctype is forbidden") {
            return Error::DoctypeForbidden;
        }
        if lower.contains("entity expansion limit") {
            return Error::EntityLimit;
        }
        if lower.contains("depth") {
            return Error::DepthLimit;
        }
        return Error::Malformed {
            at: 0,
            message: e.message,
        };
    }
    Error::Malformed {
        at: 0,
        message: format!("leptris parse failed: {err}"),
    }
}

fn serialize(doc: &Document, opts: &SerializeOptions) -> Result<String> {
    let ldoc =
        leptris::Document::new().map_err(|_| Error::InvalidContent("out of memory".into()))?;
    let mut scope = vec![(Some("xml".to_string()), XML_NS.to_string())];
    let root = build_element(&ldoc, doc, doc.root, &mut scope)?;
    ldoc.set_root(root).map_err(|_| Error::InvalidNode)?;
    let indent = match opts.indent {
        Some(n) => {
            i32::try_from(n).map_err(|_| Error::InvalidContent("invalid argument".into()))?
        }
        None => 0,
    };
    let mut out = leptris::serialize_with_options(&ldoc, indent, false, opts.expand_empty)
        .map_err(|_| Error::InvalidContent("leptris serialization failed".into()))?;
    if opts.xml_declaration {
        out.insert_str(0, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    }
    Ok(out)
}

/// HTML-method serialization through leptris (moxml-rs#37).
///
/// The document is rebuilt into an HTML-mode libleptris document
/// (obtained from an empty HTML parse, whose mode survives `set_root`)
/// so the HTML serializer's void elements, raw text (script/style) and
/// attribute rules apply, with no XML declaration.
pub(super) fn serialize_html(doc: &Document, opts: &HtmlSerializeOptions) -> Result<String> {
    let ldoc = leptris::Document::parse_html(b"")
        .map_err(|_| Error::InvalidContent("leptris HTML document init failed".into()))?;
    let mut scope = vec![(Some("xml".to_string()), XML_NS.to_string())];
    let root = build_element(&ldoc, doc, doc.root, &mut scope)?;
    ldoc.set_root(root).map_err(|_| Error::InvalidNode)?;
    let indent = match opts.indent {
        Some(n) => {
            i32::try_from(n).map_err(|_| Error::InvalidContent("invalid argument".into()))?
        }
        None => 0,
    };
    leptris::serialize_with_options(&ldoc, indent, false, false)
        .map_err(|_| Error::InvalidContent("leptris HTML serialization failed".into()))
}

fn lookup<'s>(scope: &'s [(Option<String>, String)], prefix: Option<&str>) -> Option<&'s str> {
    scope
        .iter()
        .rev()
        .find(|(p, _)| p.as_deref() == prefix)
        .map(|(_, u)| u.as_str())
}

fn build_element<'a>(
    ldoc: &'a leptris::Document,
    src: &Document,
    id: NodeId,
    scope: &mut Vec<(Option<String>, String)>,
) -> Result<leptris::Node<'a>> {
    let Node::Element(e) = &src.nodes[id.0] else {
        return Err(Error::InvalidNode);
    };
    let mark = scope.len();
    let mut decls: Vec<(Option<String>, String)> = e.namespaces.clone();
    for (p, u) in &decls {
        scope.push((p.clone(), u.clone()));
    }
    let need = |prefix: Option<&str>,
                uri: Option<&str>,
                scope: &mut Vec<(Option<String>, String)>,
                decls: &mut Vec<(Option<String>, String)>|
     -> Result<()> {
        let want = uri.unwrap_or("");
        let have = lookup(scope, prefix).unwrap_or("");
        if have != want && !(prefix == Some("xml") && want == XML_NS) {
            if decls.iter().any(|(p, _)| p.as_deref() == prefix) {
                return Err(Error::InvalidContent(format!(
                    "prefix '{}' is bound to two different namespaces on one element",
                    prefix.unwrap_or("")
                )));
            }
            check_decl(prefix, want)?;
            decls.push((prefix.map(String::from), want.to_string()));
            scope.push((prefix.map(String::from), want.to_string()));
        }
        Ok(())
    };
    if let Some(p) = e.name.prefix.as_deref() {
        if e.name.namespace.is_none() {
            return Err(Error::InvalidName(e.name.qualified()));
        }
        need(Some(p), e.name.namespace.as_deref(), scope, &mut decls)?;
    } else {
        need(None, e.name.namespace.as_deref(), scope, &mut decls)?;
    }
    for a in &e.attributes {
        match (&a.name.prefix, &a.name.namespace) {
            (Some(p), Some(_)) => need(Some(p), a.name.namespace.as_deref(), scope, &mut decls)?,
            (None, None) => {}
            _ => return Err(Error::InvalidName(a.name.qualified())),
        }
    }
    for (p, u) in &decls {
        check_decl(p.as_deref(), u)?;
    }
    let qn = e.name.qualified();
    let node = ldoc
        .create_element(&qn)
        .map_err(|_| Error::InvalidName(qn.clone()))?;
    let elem = node.element().ok_or(Error::InvalidNode)?;
    for (p, u) in &decls {
        elem.add_namespace_definition(p.as_deref(), u)
            .map_err(|_| Error::InvalidContent(format!("namespace declaration failed: {u}")))?;
    }
    for a in &e.attributes {
        let aqn = a.name.qualified();
        elem.set_attribute(&aqn, &a.value)
            .map_err(|_| Error::InvalidName(aqn.clone()))?;
    }
    for c in &e.children {
        let child = match &src.nodes[c.0] {
            Node::Element(_) => build_element(ldoc, src, *c, scope)?,
            Node::Text(t) => ldoc
                .create_text(t)
                .map_err(|_| Error::InvalidContent("text node failed".into()))?,
            Node::CData(t) => ldoc
                .create_cdata(t)
                .map_err(|_| Error::InvalidContent("CDATA node failed".into()))?,
            Node::Comment(t) => ldoc
                .create_comment(t)
                .map_err(|_| Error::InvalidContent("comment node failed".into()))?,
            Node::Pi { target, data } => ldoc
                .create_pi(target, data)
                .map_err(|_| Error::InvalidContent("processing instruction failed".into()))?,
            Node::EntityReference(name) => ldoc
                .create_text(&format!("&{name};"))
                .map_err(|_| Error::InvalidContent("entity reference fallback failed".into()))?,
        };
        elem.add_child(child)
            .map_err(|_| Error::InvalidContent("child attach failed".into()))?;
    }
    scope.truncate(mark);
    Ok(node)
}
