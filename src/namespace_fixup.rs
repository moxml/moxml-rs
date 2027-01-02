//! Namespace fixup for moving a subtree into another document
//! (XInclude 1.0 §4.5.4, and the same need when inlining XSLT
//! stylesheet modules).
//!
//! A subtree's own namespace declarations travel with the copy;
//! declarations inherited from ancestors in the source document are
//! carried on the copy's top element so inclusion into a host tree with
//! different bindings keeps every qualified name resolving to the same
//! namespace URI. This mirrors `Moxml::NamespaceFixup` in moxml-ruby.

use crate::catalog::URIUtils;
use crate::document::{Document, NodeId, NodeKind, Result};

const RESERVED_PREFIXES: [&str; 2] = ["xml", "xmlns"];

fn lookup<'a>(bindings: &'a [(String, String)], prefix: &str) -> Option<&'a str> {
    bindings
        .iter()
        .find(|(candidate, _)| candidate == prefix)
        .map(|(_, uri)| uri.as_str())
}

/// Namespace bindings in scope on `element` (the default binding uses
/// the empty prefix; `xml`/`xmlns` are excluded).
pub fn in_scope_bindings(document: &Document, element: NodeId) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    for declaration in document.in_scope_namespaces(element)? {
        let prefix = declaration.prefix.unwrap_or_default();
        if RESERVED_PREFIXES.contains(&prefix.as_str()) {
            continue;
        }
        out.push((prefix, declaration.uri));
    }
    Ok(out)
}

/// Namespace bindings the subtree actually uses: the non-empty default
/// binding when present, plus every prefix carried by an element or
/// attribute QName in the subtree.
pub fn needed_bindings(
    document: &Document,
    element: NodeId,
    in_scope: &[(String, String)],
) -> Result<Vec<(String, String)>> {
    let mut selected: Vec<(String, String)> = Vec::new();
    let mut insert = |prefix: &str, uri: &str| {
        if let Some(slot) = selected.iter_mut().find(|(p, _)| p == prefix) {
            slot.1 = uri.to_string();
        } else {
            selected.push((prefix.to_string(), uri.to_string()));
        }
    };
    if let Some(default) = lookup(in_scope, "") {
        if !default.is_empty() {
            insert("", default);
        }
    }
    let mut stack = vec![element];
    while let Some(current) = stack.pop() {
        if document.node_kind(current)? != NodeKind::Element {
            continue;
        }
        if let Some(prefix) = document.prefix(current)? {
            if !prefix.is_empty() && document.namespace_uri(current)?.is_some() {
                if let Some(uri) = lookup(in_scope, &prefix) {
                    insert(&prefix, uri);
                }
            }
        }
        for attribute in document.attributes(current)? {
            let Some(attr_prefix) = attribute.name.prefix.as_deref() else {
                continue;
            };
            if attribute.name.namespace.is_none()
                || attr_prefix.is_empty()
                || matches!(attr_prefix, "xml" | "xmlns")
            {
                continue;
            }
            if let Some(uri) = lookup(in_scope, attr_prefix) {
                insert(attr_prefix, uri);
            }
        }
        for child in document.child_elements(current)? {
            stack.push(child);
        }
    }
    selected.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(selected)
}

/// The default namespace binding in scope on `element` (empty when none).
pub fn default_binding(document: &Document, element: NodeId) -> String {
    document
        .in_scope_namespaces(element)
        .unwrap_or_default()
        .into_iter()
        .find(|declaration| declaration.prefix.is_none())
        .map(|declaration| declaration.uri)
        .unwrap_or_default()
}

/// Prefixes explicitly declared on `element` (the empty string names the
/// default declaration).
pub fn declared_prefixes(document: &Document, element: NodeId) -> Vec<String> {
    document
        .namespace_declarations(element)
        .unwrap_or_default()
        .into_iter()
        .map(|declaration| declaration.prefix.unwrap_or_default())
        .collect()
}

/// Serialized markup for `node` with the namespace declarations its
/// subtree needs to resolve standalone.
pub fn markup(document: &Document, node: NodeId) -> Result<String> {
    markup_with(document, node, None, false)
}

/// Serialized markup for `node` carrying every in-scope namespace
/// binding (the `all: true` form used when inlining stylesheet modules).
pub fn markup_all(document: &Document, node: NodeId) -> Result<String> {
    markup_with(document, node, None, true)
}

/// Serialized markup for `node` with namespace fixup aware of the host
/// parent it will be placed under (`host`/`parent`).
pub fn markup_for(
    document: &Document,
    node: NodeId,
    host: &Document,
    parent: NodeId,
    all: bool,
) -> Result<String> {
    markup_with(document, node, Some((host, parent)), all)
}

fn markup_with(
    document: &Document,
    node: NodeId,
    host: Option<(&Document, NodeId)>,
    all: bool,
) -> Result<String> {
    let serialized = document.to_xml_node(node)?;
    if document.node_kind(node)? != NodeKind::Element {
        return Ok(serialized);
    }
    let bindings = in_scope_bindings(document, node)?;
    let mut selected = if all {
        bindings.clone()
    } else {
        needed_bindings(document, node, &bindings)?
    };
    if let Some((host_doc, parent)) = host {
        let host_default = default_binding(host_doc, parent);
        let element_default = lookup(&bindings, "").unwrap_or("").to_string();
        if element_default == host_default {
            selected.retain(|(prefix, _)| !prefix.is_empty());
        } else if let Some(slot) = selected.iter_mut().find(|(prefix, _)| prefix.is_empty()) {
            slot.1 = element_default;
        } else {
            selected.push((String::new(), element_default));
        }
    }
    let declared = declared_prefixes(document, node);
    let additions: Vec<(String, String)> = selected
        .into_iter()
        .filter(|(prefix, uri)| {
            !declared.contains(prefix)
                && !RESERVED_PREFIXES.contains(&prefix.as_str())
                && (prefix.is_empty() || !uri.is_empty())
        })
        .collect();
    if additions.is_empty() {
        return Ok(serialized);
    }
    Ok(inject_declarations(&serialized, &additions))
}

fn inject_declarations(markup: &str, bindings: &[(String, String)]) -> String {
    let Some(insert_at) = start_tag_end(markup) else {
        return markup.to_string();
    };
    let existing = existing_namespace_prefixes(&markup[..insert_at]);
    let already_declared = |prefix: &str| {
        existing.iter().any(|existing| match existing {
            None => prefix.is_empty(),
            Some(candidate) => candidate == prefix,
        })
    };
    let mut sorted: Vec<(String, String)> = bindings
        .iter()
        .filter(|(prefix, _)| !already_declared(prefix))
        .cloned()
        .collect();
    if sorted.is_empty() {
        return markup.to_string();
    }
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut declarations = String::new();
    for (prefix, uri) in sorted {
        let escaped = URIUtils::escape_attr(&uri);
        if prefix.is_empty() {
            declarations.push_str(&format!(" xmlns=\"{escaped}\""));
        } else {
            declarations.push_str(&format!(" xmlns:{prefix}=\"{escaped}\""));
        }
    }
    let self_closing = insert_at > 0 && markup.as_bytes()[insert_at - 1] == b'/';
    let position = if self_closing {
        insert_at - 1
    } else {
        insert_at
    };
    format!(
        "{}{}{}",
        &markup[..position],
        declarations,
        &markup[position..]
    )
}

/// Namespace prefixes already declared in a start tag (`None` for the
/// default `xmlns` declaration).
fn existing_namespace_prefixes(start_tag: &str) -> Vec<Option<String>> {
    let bytes = start_tag.as_bytes();
    let mut decls = Vec::new();
    let mut pos = 1usize;
    while pos < bytes.len() && !matches!(bytes[pos], b' ' | b'\t' | b'\r' | b'\n' | b'/' | b'>') {
        pos += 1;
    }
    while pos < bytes.len() {
        while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b'\r' | b'\n' | b'/') {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let name_start = pos;
        while pos < bytes.len()
            && bytes[pos] != b'='
            && !matches!(bytes[pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            pos += 1;
        }
        let name = &start_tag[name_start..pos];
        while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b'\r' | b'\n') {
            pos += 1;
        }
        if bytes.get(pos) == Some(&b'=') {
            pos += 1;
        }
        while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b'\r' | b'\n') {
            pos += 1;
        }
        if let Some(&quote) = bytes.get(pos) {
            if quote == b'"' || quote == b'\'' {
                pos += 1;
                while pos < bytes.len() && bytes[pos] != quote {
                    pos += 1;
                }
                if pos < bytes.len() {
                    pos += 1;
                }
            }
        }
        if name == "xmlns" {
            decls.push(None);
        } else if let Some(prefix) = name.strip_prefix("xmlns:") {
            decls.push(Some(prefix.to_string()));
        }
    }
    decls
}

/// Index of the closing `>` of the first start tag.
fn start_tag_end(markup: &str) -> Option<usize> {
    let bytes = markup.as_bytes();
    let index = markup.find('<')?;
    if matches!(bytes.get(index + 1), Some(b'!') | Some(b'?')) {
        return None;
    }
    let mut pos = index + 1;
    let mut quote: Option<u8> = None;
    while pos < bytes.len() {
        let byte = bytes[pos];
        if let Some(active) = quote {
            if byte == active {
                quote = None;
            }
        } else if byte == b'"' || byte == b'\'' {
            quote = Some(byte);
        } else if byte == b'>' {
            return Some(pos);
        }
        pos += 1;
    }
    None
}

/// Copies `node` from `document` into `target` with namespace fixup and
/// returns the new handle. `parent` is the host element the copy will be
/// placed under, when known. Element copies carry the namespace
/// declarations their subtree needs; non-element nodes are imported
/// unchanged.
pub fn copy(
    document: &Document,
    node: NodeId,
    target: &mut Document,
    parent: Option<NodeId>,
    all: bool,
) -> Result<NodeId> {
    if document.node_kind(node)? != NodeKind::Element {
        return target.import_node(document, node);
    }
    let bindings = in_scope_bindings(document, node)?;
    let mut selected = if all {
        bindings.clone()
    } else {
        needed_bindings(document, node, &bindings)?
    };
    if let Some(parent) = parent {
        let host_default = default_binding(target, parent);
        let element_default = lookup(&bindings, "").unwrap_or("").to_string();
        if element_default == host_default {
            selected.retain(|(prefix, _)| !prefix.is_empty());
        } else if let Some(slot) = selected.iter_mut().find(|(prefix, _)| prefix.is_empty()) {
            slot.1 = element_default;
        } else {
            selected.push((String::new(), element_default));
        }
    }
    let declared = declared_prefixes(document, node);
    let additions: Vec<(String, String)> = selected
        .into_iter()
        .filter(|(prefix, uri)| {
            !declared.contains(prefix)
                && !RESERVED_PREFIXES.contains(&prefix.as_str())
                && (prefix.is_empty() || !uri.is_empty())
        })
        .collect();
    let imported = target.import_node(document, node)?;
    for (prefix, uri) in additions {
        if prefix.is_empty() {
            target.declare_namespace(imported, None, &uri)?;
        } else {
            target.declare_namespace(imported, Some(&prefix), &uri)?;
        }
    }
    Ok(imported)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markup_carries_inherited_prefix_onto_the_copy() {
        let doc =
            Document::parse(b"<r xmlns:p=\"urn:src\"><wrap><p:b>hi</p:b></wrap></r>").unwrap();
        let wrap = doc.child_elements(doc.root()).unwrap()[0];
        let b = doc.child_elements(wrap).unwrap()[0];
        let out = markup(&doc, b).unwrap();
        assert!(out.starts_with("<p:b xmlns:p=\"urn:src\""), "{out}");
    }

    #[test]
    fn copy_into_host_with_conflicting_prefix_shadows_correctly() {
        let src = Document::parse(b"<p:inc xmlns:p=\"urn:src\"><p:b>hi</p:b></p:inc>").unwrap();
        let host = Document::parse(b"<r xmlns:p=\"urn:host\"/>").unwrap();
        let mut host = host;
        let root = host.root();
        let copied = copy(&src, src.root(), &mut host, Some(root), false).unwrap();
        host.append_child(root, copied).unwrap();
        let out = host.to_xml().unwrap();
        assert!(out.contains("xmlns:p=\"urn:src\""), "{out}");
        assert_eq!(
            host.namespace_uri(copied).unwrap().as_deref(),
            Some("urn:src")
        );
    }

    #[test]
    fn copy_undeclares_default_namespace_against_host_default() {
        let src = Document::parse(b"<inc xmlns=\"urn:src\"><b>hi</b></inc>").unwrap();
        let mut host = Document::parse(b"<r xmlns=\"urn:host\"/>").unwrap();
        let root = host.root();
        let copied = copy(&src, src.root(), &mut host, Some(root), false).unwrap();
        host.append_child(root, copied).unwrap();
        let out = host.to_xml().unwrap();
        assert!(out.contains("xmlns=\"urn:src\""), "{out}");
        let child = host.child_elements(copied).unwrap()[0];
        assert_eq!(
            host.namespace_uri(child).unwrap().as_deref(),
            Some("urn:src")
        );
        // A no-namespace element under a host default namespace gets
        // an explicit xmlns="".
        let src = Document::parse(b"<plain><b>hi</b></plain>").unwrap();
        let mut host = Document::parse(b"<r xmlns=\"urn:host\"/>").unwrap();
        let root = host.root();
        let copied = copy(&src, src.root(), &mut host, Some(root), false).unwrap();
        host.append_child(root, copied).unwrap();
        let out = host.to_xml().unwrap();
        assert!(out.contains("xmlns=\"\""), "{out}");
    }
}
