//! Normalized recover-mode tree shape for the moxml side, matching the
//! dump `oracles/libxml2_oracle.py` produces from libxml2's recovered
//! tree.
//!
//! Format (one flat string, no whitespace):
//!   E("name";ns=["p"="uri",...];attrs=["k"="v",...];children=[...])
//!   T("merged text")   C("comment")   P("target","data")   R("entity")
//! Namespace declarations are the declarations introduced on the
//! element (a declaration equal to the inherited binding is not
//! repeated, matching libxml2's namespace map), sorted by (prefix,
//! uri); attributes sorted by Clark name; CDATA merges into text;
//! adjacent text merges; the XML declaration and DOCTYPE are not tree
//! shape; document-level comments/PIs wrap the root in document order.

use std::collections::BTreeMap;

use moxml::document::{Child, Document, NodeId, NodeKind, XML_NS};

use crate::json_escape;
use crate::normalize::clark_qname;

type Scope = BTreeMap<Option<String>, String>;

pub fn document_dump(doc: &Document) -> String {
    let mut out = String::new();
    for id in doc.prolog() {
        render_node(doc, *id, &mut out);
    }
    render_element(doc, doc.root(), &Scope::new(), &mut out);
    for id in doc.epilog() {
        render_node(doc, *id, &mut out);
    }
    out
}

fn render_node(doc: &Document, id: NodeId, out: &mut String) {
    match doc.node_kind(id) {
        Ok(NodeKind::Element) => render_element(doc, id, &Scope::new(), out),
        Ok(NodeKind::Comment) => {
            out.push_str("C(");
            out.push_str(&json_escape(&doc.content(id).unwrap_or_default()));
            out.push(')');
        }
        Ok(NodeKind::ProcessingInstruction) => {
            out.push_str("P(");
            out.push_str(&json_escape(&doc.node_name(id).unwrap_or_default()));
            out.push(',');
            out.push_str(&json_escape(&doc.content(id).unwrap_or_default()));
            out.push(')');
        }
        Ok(NodeKind::Text) | Ok(NodeKind::CData) => {
            out.push_str("T(");
            out.push_str(&json_escape(&doc.content(id).unwrap_or_default()));
            out.push(')');
        }
        Ok(NodeKind::EntityReference) => {
            out.push_str("R(");
            out.push_str(&json_escape(&doc.node_name(id).unwrap_or_default()));
            out.push(')');
        }
        Err(_) => out.push_str("O(\"invalid\")"),
    }
}

fn render_element(doc: &Document, id: NodeId, parent_scope: &Scope, out: &mut String) {
    let name = doc
        .name(id)
        .map(clark_qname)
        .unwrap_or_else(|_| "?".to_string());
    let mut attrs: Vec<(String, String)> = doc
        .attributes(id)
        .unwrap_or(&[])
        .iter()
        .map(|attr| (clark_qname(&attr.name), attr.value.clone()))
        .collect();
    attrs.sort();

    // Apply this element's declarations to the inherited scope and emit
    // only the ones that change the binding (libxml2's nsmap reports
    // the in-scope map, not redundant re-declarations).
    let mut scope = parent_scope.clone();
    let mut namespaces: Vec<(String, String)> = Vec::new();
    for decl in doc.namespace_declarations(id).unwrap_or_default() {
        let prefix = decl.prefix.unwrap_or_default();
        if prefix == "xml" && decl.uri == XML_NS {
            continue;
        }
        let key = if prefix.is_empty() {
            None
        } else {
            Some(prefix.clone())
        };
        if parent_scope.get(&key).map(String::as_str) != Some(decl.uri.as_str()) {
            namespaces.push((prefix, decl.uri.clone()));
        }
        scope.insert(key, decl.uri);
    }
    namespaces.sort();

    out.push_str("E(");
    out.push_str(&json_escape(&name));
    out.push_str(";ns=[");
    for (index, (prefix, uri)) in namespaces.iter().enumerate() {
        if index > 0 {
            out.push_str(", ");
        }
        out.push_str(&json_escape(prefix));
        out.push('=');
        out.push_str(&json_escape(uri));
    }
    out.push_str("];attrs=[");
    for (index, (name, value)) in attrs.iter().enumerate() {
        if index > 0 {
            out.push_str(", ");
        }
        out.push_str(&json_escape(name));
        out.push('=');
        out.push_str(&json_escape(value));
    }
    out.push_str("];children=[");

    let mut text_run = String::new();
    let mut first = true;
    let children = doc.children(id).unwrap_or_default();
    for child in children {
        match child {
            Child::Text(text) | Child::CData(text) => text_run.push_str(&text),
            other => {
                flush_text(&mut text_run, &mut first, out);
                if !first {
                    out.push_str(", ");
                }
                first = false;
                match other {
                    Child::Element(child_id) => render_element(doc, child_id, &scope, out),
                    Child::Comment(text) => {
                        out.push_str("C(");
                        out.push_str(&json_escape(&text));
                        out.push(')');
                    }
                    Child::ProcessingInstruction { target, data } => {
                        out.push_str("P(");
                        out.push_str(&json_escape(&target));
                        out.push(',');
                        out.push_str(&json_escape(&data));
                        out.push(')');
                    }
                    Child::EntityReference(name) => {
                        out.push_str("R(");
                        out.push_str(&json_escape(&name));
                        out.push(')');
                    }
                    Child::Text(_) | Child::CData(_) => {}
                }
            }
        }
    }
    flush_text(&mut text_run, &mut first, out);
    out.push_str("])");
}

fn flush_text(text_run: &mut String, first: &mut bool, out: &mut String) {
    if text_run.is_empty() {
        return;
    }
    if !*first {
        out.push_str(", ");
    }
    *first = false;
    out.push_str("T(");
    out.push_str(&json_escape(text_run));
    out.push(')');
    text_run.clear();
}
