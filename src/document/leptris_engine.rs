//! The leptris engine backend: libleptris through the `leptris` crate.
//!
//! Enabled with the `leptris-engine` feature (requires libleptris at
//! link time). Parse reads libleptris's DOM into the moxml arena;
//! serialize builds a libleptris document from the arena. The engine
//! is the primary XML engine — policies it cannot express yet are
//! tracked upstream (leptris/leptris#2386).

use std::sync::Arc;

use leptris::{NodeKind, ParseOptions};

use super::Engine;
use super::{
    check_decl, Attribute, Document, ElementData, Error, Node, NodeId, ParserPolicy, QName, Result,
    SerializeOptions, XML_NS,
};

/// The leptris (libleptris) backend — the primary XML engine.
#[derive(Debug, Clone, Copy, Default)]
pub struct LeptrisEngine;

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
    // The engine's max_depth cap counts levels as E+1 (E = 1 allows a
    // root and one child); the moxml policy allows `policy.max_depth`
    // element levels (root = level 1), so pass L-1 and enforce the exact
    // bound while converting.
    let engine_cap = policy.max_depth.saturating_sub(1).max(1);
    let engine_cap =
        u32::try_from(engine_cap).map_err(|_| Error::InvalidContent("invalid argument".into()))?;
    let options = ParseOptions {
        max_depth: engine_cap,
        strict_mode: -1,
        recover: false,
        flags: 0,
    };
    let ldoc = leptris::Document::parse_with_options(xml, &options).map_err(map_parse_error)?;
    if !policy.allow_doctype && ldoc.has_doctype() {
        // No reject-DOCTYPE parse flag exists yet (leptris/leptris#2386):
        // the engine parses the document (its billion-laughs guard bounds
        // any expansion), then the policy rejects it.
        return Err(Error::DoctypeForbidden);
    }

    let mut out = Document {
        nodes: Vec::new(),
        root: NodeId(0),
        prolog: Vec::new(),
        epilog: Vec::new(),
    };
    let mut root: Option<NodeId> = None;
    for node in ldoc.children() {
        match node.kind() {
            NodeKind::Element => {
                let elem = node.element().ok_or(Error::InvalidNode)?;
                let id = convert_element(&mut out, &elem, 1, policy.max_depth)?;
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
    Ok(out)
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
    let attributes = elem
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
        if e.message.to_ascii_lowercase().contains("depth") {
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
    let mut out = leptris::serialize_with_options(&ldoc, indent, false, false)
        .map_err(|_| Error::InvalidContent("leptris serialization failed".into()))?;
    if opts.xml_declaration {
        out.insert_str(0, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    }
    Ok(out)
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
        };
        elem.add_child(child)
            .map_err(|_| Error::InvalidContent("child attach failed".into()))?;
    }
    scope.truncate(mark);
    Ok(node)
}
