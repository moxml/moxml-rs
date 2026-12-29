//! Canonical XML (C14N) serialization and canonical digest.
//!
//! Emits Inclusive Canonical XML 1.0/1.1 — the canonical form Ruby
//! moxml's `Moxml::C14n` and lutaml/canon's `Canon::Xml::C14n`
//! produce: namespace declarations and attributes sorted per the
//! spec, empty elements expanded to start/end tag pairs, text and
//! attribute escaping per §2.4, comments dropped unless requested,
//! processing instructions preserved. The canonical digest is the
//! lowercase SHA-256 hex digest of that canonical form, the shape
//! `Canon.digest_xml` pins.
//!
//! Document-level comments and processing instructions kept by the
//! parser ride the canonical form in document order with the single
//! newline separators the moxml model specifies; character data
//! outside the document element has no canonical form and is not
//! represented.

use std::collections::{HashMap, HashSet};

use sha2::{Digest, Sha256};

use crate::document::{
    check_decl, is_xml_char, valid_name, Attribute, Document, ElementData, Error, Node, NodeId,
    Result, XML_NS,
};

/// Options controlling canonical XML serialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CanonicalizeOptions {
    /// Include comment nodes in the canonical form. The default
    /// (`false`) drops comments — the canonical digest shape.
    pub with_comments: bool,
}

impl CanonicalizeOptions {
    /// Options with comments retained.
    pub fn with_comments() -> Self {
        CanonicalizeOptions {
            with_comments: true,
        }
    }
}

/// Canonicalizes a document to Inclusive C14N 1.0/1.1 form.
///
/// Namespace declarations render where their binding first differs
/// from the parent's in-scope bindings (default namespace first, then
/// prefixes in lexicographic order); attributes sort by namespace URI
/// then local name; empty elements expand to `<x></x>`; text escapes
/// `&`, `<`, `>` and CR; attribute values escape `&`, `<`, `"`, tab,
/// LF and CR. Comments are included only when `options.with_comments`.
pub fn canonicalize(doc: &Document, options: &CanonicalizeOptions) -> Result<String> {
    let mut out = String::new();
    let mut scope: NamespaceMap = HashMap::new();
    scope.insert(Some("xml".into()), XML_NS.into());

    for id in &doc.prolog {
        emit_document_node(doc, *id, options, &mut out)?;
    }

    let mut tasks = vec![Task::Node { id: doc.root }];
    let mut entity_budget = doc.entity_expansion_limit;
    while let Some(task) = tasks.pop() {
        match task {
            Task::Node { id } => match &doc.nodes[id.0] {
                Node::Element(e) => {
                    let (qname, undo) = render_open(e, &mut scope, &mut out)?;
                    tasks.push(Task::Close { qname, undo });
                    for child in e.children.iter().rev() {
                        tasks.push(Task::Node { id: *child });
                    }
                }
                Node::Text(t) => {
                    check_chars(t, "text")?;
                    escape_text_into(t, &mut out);
                }
                Node::CData(t) => {
                    check_chars(t, "CDATA")?;
                    // CDATA sections are character data: escaped text.
                    escape_text_into(t, &mut out);
                }
                Node::Comment(t) => {
                    check_comment(t)?;
                    if options.with_comments {
                        out.push_str("<!--");
                        out.push_str(t);
                        out.push_str("-->");
                    }
                }
                Node::Pi { target, data } => {
                    check_pi(target, data)?;
                    write_pi(target, data, &mut out);
                }
                Node::EntityReference(name) => {
                    if !valid_name(name) {
                        return Err(Error::InvalidName(name.clone()));
                    }
                    // C14N replaces entity references with their
                    // replacement text (REC-xml-c14n11 §2.3); the
                    // text escapes like any other character data.
                    let expanded = expand_entity(doc, name, &mut entity_budget)?;
                    escape_text_into(&expanded, &mut out);
                }
            },
            Task::Close { qname, undo } => {
                out.push_str("</");
                out.push_str(&qname);
                out.push('>');
                restore_scope(&mut scope, undo);
            }
        }
    }

    for id in &doc.epilog {
        emit_document_node(doc, *id, options, &mut out)?;
    }

    // Document-level PIs and comments separate with newlines; the
    // canonical form neither starts nor ends with one.
    if out.ends_with('\n') {
        out.pop();
    }
    Ok(out)
}

/// Canonicalizes a document and returns the lowercase SHA-256 hex
/// digest of the canonical form — the `Canon.digest_xml` format.
pub fn canonical_digest(doc: &Document, options: &CanonicalizeOptions) -> Result<String> {
    let canonical = canonicalize(doc, options)?;
    Ok(sha256_hex(canonical.as_bytes()))
}

/// Parses XML bytes with the default parser policy and canonicalizes
/// the resulting document.
pub fn canonicalize_xml(xml: &[u8], options: &CanonicalizeOptions) -> Result<String> {
    Document::parse(xml)?.canonicalize_with(options)
}

/// Parses XML bytes with the default parser policy and returns the
/// lowercase SHA-256 hex digest of the canonical form.
pub fn canonical_digest_xml(xml: &[u8], options: &CanonicalizeOptions) -> Result<String> {
    Document::parse(xml)?.canonical_digest_with(options)
}

/// Options for Exclusive XML Canonicalization 1.0.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExclusiveOptions {
    /// Include comment nodes in the canonical form.
    pub with_comments: bool,
    /// Prefixes to always render (the InclusiveNamespaces PrefixList;
    /// `"#default"` names the default namespace).
    pub inclusive_namespaces: Vec<String>,
}

impl ExclusiveOptions {
    /// Options with comments retained.
    pub fn with_comments() -> Self {
        ExclusiveOptions {
            with_comments: true,
            ..Default::default()
        }
    }
}

/// Canonicalizes a document to Exclusive XML Canonicalization 1.0
/// (REC-xml-exc-c14n-20020718): only namespaces visibly utilized by
/// each element/attribute (plus the inclusive prefix list) render.
pub fn canonicalize_exclusive(doc: &Document, options: &ExclusiveOptions) -> Result<String> {
    let mut out = String::new();
    let inclusive = CanonicalizeOptions {
        with_comments: options.with_comments,
    };
    for id in &doc.prolog {
        emit_document_node(doc, *id, &inclusive, &mut out)?;
    }
    let mut scope: NamespaceMap = HashMap::new();
    scope.insert(Some("xml".into()), XML_NS.into());
    let mut rendered: HashMap<Option<String>, String> = HashMap::new();
    rendered.insert(Some("xml".into()), XML_NS.to_string());
    let mut entity_budget = doc.entity_expansion_limit;
    render_exclusive_node(
        doc,
        doc.root,
        options,
        &scope,
        &rendered,
        &mut entity_budget,
        &mut out,
    )?;
    for id in &doc.epilog {
        emit_document_node(doc, *id, &inclusive, &mut out)?;
    }
    if out.ends_with('\n') {
        out.pop();
    }
    Ok(out)
}

/// Parses XML bytes with the default parser policy and canonicalizes
/// with Exclusive C14N 1.0.
pub fn canonicalize_exclusive_xml(xml: &[u8], options: &ExclusiveOptions) -> Result<String> {
    Document::parse(xml)?.canonicalize_exclusive_with(options)
}

fn render_exclusive_node(
    doc: &Document,
    id: NodeId,
    options: &ExclusiveOptions,
    parent_scope: &NamespaceMap,
    parent_rendered: &HashMap<Option<String>, String>,
    entity_budget: &mut usize,
    out: &mut String,
) -> Result<()> {
    match &doc.nodes[id.0] {
        Node::Element(e) => {
            let qname = e.name.qualified();
            if !valid_name(&e.name.local) {
                return Err(Error::InvalidName(qname));
            }
            if let Some(p) = &e.name.prefix {
                if !valid_name(p) || p == "xmlns" {
                    return Err(Error::InvalidName(qname));
                }
            }
            let mut scope = parent_scope.clone();
            let mut declared_here: HashSet<Option<String>> = HashSet::new();
            for (prefix, uri) in &e.namespaces {
                if !declared_here.insert(prefix.clone()) {
                    return Err(Error::DuplicateAttribute(match prefix {
                        Some(p) => format!("xmlns:{p}"),
                        None => "xmlns".into(),
                    }));
                }
                check_decl(prefix.as_deref(), uri)?;
                check_chars(uri, "namespace URI")?;
                scope.insert(prefix.clone(), uri.clone());
            }
            match (&e.name.prefix, e.name.namespace.as_deref()) {
                (Some(p), Some(uri)) => {
                    if !valid_name(p) || p == "xmlns" {
                        return Err(Error::InvalidName(qname));
                    }
                    let key = Some(p.to_string());
                    if scope.get(&key).map(String::as_str) != Some(uri) {
                        if declared_here.contains(&key) {
                            return Err(Error::InvalidContent(format!(
                                "prefix '{p}' is bound to two different namespaces on one element"
                            )));
                        }
                        check_decl(Some(p), uri)?;
                        check_chars(uri, "namespace URI")?;
                        scope.insert(key, uri.to_string());
                    }
                }
                (None, uri) => {
                    let want = uri.unwrap_or("");
                    if scope.get(&None).map(String::as_str).unwrap_or("") != want {
                        if declared_here.contains(&None) {
                            return Err(Error::InvalidContent(
                                "the default namespace is bound to two different URIs on one element"
                                    .into(),
                            ));
                        }
                        check_decl(None, want)?;
                        check_chars(want, "namespace URI")?;
                        scope.insert(None, want.to_string());
                    }
                }
                _ => return Err(Error::InvalidName(qname)),
            }
            for a in &e.attributes {
                if !valid_name(&a.name.local) {
                    return Err(Error::InvalidName(a.name.qualified()));
                }
                match (&a.name.prefix, a.name.namespace.as_deref()) {
                    (Some(p), Some(uri)) => {
                        if !valid_name(p) || p == "xmlns" {
                            return Err(Error::InvalidName(a.name.qualified()));
                        }
                        let key = Some(p.to_string());
                        if scope.get(&key).map(String::as_str) != Some(uri) {
                            if declared_here.contains(&key) {
                                return Err(Error::InvalidContent(format!(
                                    "prefix '{p}' is bound to two different namespaces on one element"
                                )));
                            }
                            check_decl(Some(p), uri)?;
                            check_chars(uri, "namespace URI")?;
                            scope.insert(key, uri.to_string());
                        }
                    }
                    (None, None) => {}
                    _ => return Err(Error::InvalidName(a.name.qualified())),
                }
                check_chars(&a.value, "attribute value")?;
            }

            let mut visible: HashSet<Option<String>> = HashSet::new();
            if e.name.namespace.is_some() {
                visible.insert(e.name.prefix.clone());
            }
            for a in &e.attributes {
                if a.name.namespace.is_some() {
                    visible.insert(a.name.prefix.clone());
                }
            }
            for token in &options.inclusive_namespaces {
                if token == "#default" || token == "xmlns" {
                    visible.insert(None);
                } else {
                    visible.insert(Some(token.clone()));
                }
            }
            if e.name.prefix.is_none()
                && e.name.namespace.is_none()
                && parent_rendered
                    .get(&None)
                    .is_some_and(|uri| !uri.is_empty())
            {
                visible.insert(None);
            }

            let mut ns: Vec<(Option<String>, String)> = visible
                .into_iter()
                .filter_map(|p| {
                    let uri = scope.get(&p)?.clone();
                    if p.as_deref() == Some("xml") && uri == XML_NS {
                        return None;
                    }
                    if parent_rendered.get(&p) == Some(&uri) {
                        return None;
                    }
                    Some((p, uri))
                })
                .collect();
            ns.sort_by(|a, b| {
                a.0.as_deref()
                    .unwrap_or("")
                    .cmp(b.0.as_deref().unwrap_or(""))
            });
            let mut attrs: Vec<&Attribute> = e.attributes.iter().collect();
            attrs.sort_by(|a, b| {
                (
                    a.name.namespace.as_deref().unwrap_or(""),
                    a.name.local.as_str(),
                )
                    .cmp(&(
                        b.name.namespace.as_deref().unwrap_or(""),
                        b.name.local.as_str(),
                    ))
            });

            out.push('<');
            out.push_str(&qname);
            for (prefix, uri) in &ns {
                match prefix {
                    Some(p) => {
                        out.push_str(" xmlns:");
                        out.push_str(p);
                    }
                    None => out.push_str(" xmlns"),
                }
                out.push_str("=\"");
                escape_attribute_into(uri, out);
                out.push('"');
            }
            for a in &attrs {
                out.push(' ');
                out.push_str(&a.name.qualified());
                out.push_str("=\"");
                escape_attribute_into(&a.value, out);
                out.push('"');
            }
            out.push('>');

            let mut rendered = parent_rendered.clone();
            for (prefix, uri) in ns {
                rendered.insert(prefix, uri);
            }
            for child in &e.children {
                render_exclusive_node(doc, *child, options, &scope, &rendered, entity_budget, out)?;
            }
            out.push_str("</");
            out.push_str(&qname);
            out.push('>');
        }
        Node::Text(t) => {
            check_chars(t, "text")?;
            escape_text_into(t, out);
        }
        Node::CData(t) => {
            check_chars(t, "CDATA")?;
            escape_text_into(t, out);
        }
        Node::Comment(t) => {
            check_comment(t)?;
            if options.with_comments {
                out.push_str("<!--");
                out.push_str(t);
                out.push_str("-->");
            }
        }
        Node::Pi { target, data } => {
            check_pi(target, data)?;
            write_pi(target, data, out);
        }
        Node::EntityReference(name) => {
            if !valid_name(name) {
                return Err(Error::InvalidName(name.clone()));
            }
            let expanded = expand_entity(doc, name, entity_budget)?;
            escape_text_into(&expanded, out);
        }
    }
    Ok(())
}

/// Maximum entity nesting depth for C14N expansion (matches the
/// reference parser's parse-time bound).
const MAX_ENTITY_NESTING: usize = 16;

/// Resolves one entity reference to its replacement character data.
///
/// The five predefined entities resolve inline; internal general
/// entities resolve recursively from the document's declarations
/// under the same nesting and total-expansion bounds the parser
/// applies. An undeclared entity is an error — canonical XML has no
/// entity-reference node.
pub(crate) fn expand_entity(doc: &Document, name: &str, budget: &mut usize) -> Result<String> {
    let mut out = String::new();
    expand_named(doc, name, 0, budget, &mut out)?;
    Ok(out)
}

fn expand_named(
    doc: &Document,
    name: &str,
    depth: usize,
    budget: &mut usize,
    out: &mut String,
) -> Result<()> {
    let predefined = match name {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ => None,
    };
    if let Some(c) = predefined {
        charge_entity_budget(budget, c.len_utf8())?;
        out.push(c);
        return Ok(());
    }
    let Some(raw) = doc.entities.get(name) else {
        return Err(Error::UndefinedEntity(name.to_string()));
    };
    if depth >= MAX_ENTITY_NESTING {
        return Err(Error::EntityLimit);
    }
    expand_entity_value(doc, raw, depth, budget, out)
}

fn expand_entity_value(
    doc: &Document,
    raw: &str,
    depth: usize,
    budget: &mut usize,
    out: &mut String,
) -> Result<()> {
    let mut rest = raw;
    loop {
        let (lit, tail) = match rest.find('&') {
            Some(i) => (&rest[..i], Some(&rest[i + 1..])),
            None => (rest, None),
        };
        if !lit.is_empty() {
            if !lit.chars().all(is_xml_char) {
                return Err(Error::InvalidContent(
                    "entity replacement text has a character illegal in XML 1.0".into(),
                ));
            }
            let normalized = lit.replace("\r\n", "\n").replace('\r', "\n");
            charge_entity_budget(budget, normalized.len())?;
            out.push_str(&normalized);
        }
        let Some(tail) = tail else { return Ok(()) };
        let Some(semi) = tail.find(';') else {
            return Err(Error::InvalidContent(
                "malformed reference in entity replacement text".into(),
            ));
        };
        let body = &tail[..semi];
        rest = &tail[semi + 1..];
        if let Some(num) = body.strip_prefix('#') {
            let n = if let Some(hex) = num.strip_prefix('x') {
                u32::from_str_radix(hex, 16)
            } else {
                num.parse::<u32>()
            };
            let Some(c) = n.ok().and_then(char::from_u32).filter(|c| is_xml_char(*c)) else {
                return Err(Error::InvalidContent(
                    "invalid character reference in entity replacement text".into(),
                ));
            };
            charge_entity_budget(budget, c.len_utf8())?;
            out.push(c);
        } else {
            expand_named(doc, body, depth + 1, budget, out)?;
        }
    }
}

fn charge_entity_budget(budget: &mut usize, bytes: usize) -> Result<()> {
    if bytes > *budget {
        return Err(Error::EntityLimit);
    }
    *budget -= bytes;
    Ok(())
}

type NamespaceMap = HashMap<Option<String>, String>;

/// `(prefix, previous value)` entries restoring a scope on close.
type Undo = Vec<(Option<String>, Option<String>)>;

enum Task {
    Node { id: NodeId },
    Close { qname: String, undo: Undo },
}

/// Emits one element's start tag, returning the closing qname and the
/// scope undo log for the matching end tag.
fn render_open(
    e: &ElementData,
    scope: &mut NamespaceMap,
    out: &mut String,
) -> Result<(String, Undo)> {
    let qname = e.name.qualified();
    if !valid_name(&e.name.local) {
        return Err(Error::InvalidName(qname));
    }
    if let Some(p) = &e.name.prefix {
        if !valid_name(p) || p == "xmlns" {
            return Err(Error::InvalidName(qname));
        }
    }

    let mut declared_here: HashSet<Option<String>> = HashSet::new();
    let mut undo: Undo = Vec::new();
    let mut emitted_ns: Vec<(Option<String>, String)> = Vec::new();

    // Explicit declarations on this element first (conflict detection
    // for synthesized bindings below must see them).
    for (prefix, uri) in &e.namespaces {
        if !declared_here.insert(prefix.clone()) {
            return Err(Error::DuplicateAttribute(match prefix {
                Some(p) => format!("xmlns:{p}"),
                None => "xmlns".into(),
            }));
        }
        check_decl(prefix.as_deref(), uri)?;
        check_chars(uri, "namespace URI")?;
        bind(
            scope,
            &mut undo,
            &mut emitted_ns,
            prefix.clone(),
            uri.clone(),
        );
    }

    // Bind the element name and attribute prefixes, synthesizing the
    // declaration when a built document's name is not yet bound.
    match (&e.name.prefix, e.name.namespace.as_deref()) {
        (Some(p), Some(uri)) => ensure_binding(
            Some(p),
            uri,
            &mut declared_here,
            scope,
            &mut undo,
            &mut emitted_ns,
        )?,
        (None, uri) => ensure_binding(
            None,
            uri.unwrap_or(""),
            &mut declared_here,
            scope,
            &mut undo,
            &mut emitted_ns,
        )?,
        _ => return Err(Error::InvalidName(qname)),
    }

    for a in &e.attributes {
        if !valid_name(&a.name.local) {
            return Err(Error::InvalidName(a.name.qualified()));
        }
        match (&a.name.prefix, a.name.namespace.as_deref()) {
            (Some(p), Some(uri)) => {
                if !valid_name(p) || p == "xmlns" {
                    return Err(Error::InvalidName(a.name.qualified()));
                }
                ensure_binding(
                    Some(p),
                    uri,
                    &mut declared_here,
                    scope,
                    &mut undo,
                    &mut emitted_ns,
                )?;
            }
            (None, None) => {}
            _ => return Err(Error::InvalidName(a.name.qualified())),
        }
        check_chars(&a.value, "attribute value")?;
    }

    emitted_ns.sort_by(|(a, _), (b, _)| a.as_deref().unwrap_or("").cmp(b.as_deref().unwrap_or("")));

    let mut attrs: Vec<&Attribute> = e.attributes.iter().collect();
    attrs.sort_by(|a, b| {
        (
            a.name.namespace.as_deref().unwrap_or(""),
            a.name.local.as_str(),
        )
            .cmp(&(
                b.name.namespace.as_deref().unwrap_or(""),
                b.name.local.as_str(),
            ))
    });

    out.push('<');
    out.push_str(&qname);
    for (prefix, uri) in &emitted_ns {
        match prefix {
            Some(p) => {
                out.push_str(" xmlns:");
                out.push_str(p);
            }
            None => out.push_str(" xmlns"),
        }
        out.push_str("=\"");
        escape_attribute_into(uri, out);
        out.push('"');
    }
    for a in &attrs {
        out.push(' ');
        out.push_str(&a.name.qualified());
        out.push_str("=\"");
        escape_attribute_into(&a.value, out);
        out.push('"');
    }
    out.push('>');
    Ok((qname, undo))
}

fn ensure_binding(
    prefix: Option<&str>,
    uri: &str,
    declared_here: &mut HashSet<Option<String>>,
    scope: &mut NamespaceMap,
    undo: &mut Undo,
    emitted_ns: &mut Vec<(Option<String>, String)>,
) -> Result<()> {
    let key = prefix.map(String::from);
    let have = scope.get(&key).map(String::as_str).unwrap_or("");
    if have == uri {
        return Ok(());
    }
    if declared_here.contains(&key) {
        return Err(Error::InvalidContent(format!(
            "prefix '{}' is bound to two different namespaces on one element",
            prefix.unwrap_or("")
        )));
    }
    check_decl(prefix, uri)?;
    check_chars(uri, "namespace URI")?;
    declared_here.insert(key.clone());
    bind(scope, undo, emitted_ns, key, uri.to_string());
    Ok(())
}

fn bind(
    scope: &mut NamespaceMap,
    undo: &mut Undo,
    emitted_ns: &mut Vec<(Option<String>, String)>,
    prefix: Option<String>,
    uri: String,
) {
    let previous = scope.get(&prefix).cloned();
    if previous.as_deref() == Some(uri.as_str()) {
        return;
    }
    undo.push((prefix.clone(), previous));
    scope.insert(prefix.clone(), uri.clone());
    emitted_ns.push((prefix, uri));
}

fn restore_scope(scope: &mut NamespaceMap, undo: Undo) {
    for (prefix, previous) in undo.into_iter().rev() {
        match previous {
            Some(value) => {
                scope.insert(prefix, value);
            }
            None => {
                scope.remove(&prefix);
            }
        }
    }
}

fn emit_document_node(
    doc: &Document,
    id: NodeId,
    options: &CanonicalizeOptions,
    out: &mut String,
) -> Result<()> {
    match &doc.nodes[id.0] {
        Node::Comment(t) => {
            check_comment(t)?;
            if options.with_comments {
                ensure_separator(out);
                out.push_str("<!--");
                out.push_str(t);
                out.push_str("-->");
                out.push('\n');
            }
        }
        Node::Pi { target, data } => {
            check_pi(target, data)?;
            ensure_separator(out);
            write_pi(target, data, out);
            out.push('\n');
        }
        _ => return Err(Error::InvalidNode),
    }
    Ok(())
}

fn ensure_separator(out: &mut String) {
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
}

fn write_pi(target: &str, data: &str, out: &mut String) {
    let data = data.trim_start_matches([' ', '\t', '\r', '\n']);
    out.push_str("<?");
    out.push_str(target);
    if !data.is_empty() {
        out.push(' ');
        out.push_str(data);
    }
    out.push_str("?>");
}

fn check_comment(t: &str) -> Result<()> {
    check_chars(t, "comment")?;
    if t.contains("--") || t.ends_with('-') {
        return Err(Error::InvalidContent(
            "comment contains '--' or ends with '-'".into(),
        ));
    }
    Ok(())
}

fn check_pi(target: &str, data: &str) -> Result<()> {
    if !valid_name(target) || target.eq_ignore_ascii_case("xml") || data.contains("?>") {
        return Err(Error::InvalidContent(
            "invalid processing instruction".into(),
        ));
    }
    check_chars(data, "processing instruction")
}

fn check_chars(s: &str, what: &str) -> Result<()> {
    if s.chars().all(is_xml_char) {
        Ok(())
    } else {
        Err(Error::InvalidContent(format!(
            "{what} has a character illegal in XML 1.0"
        )))
    }
}

/// Escapes character data per C14N §2.4.
pub fn escape_text(text: &str) -> String {
    let mut out = String::new();
    escape_text_into(text, &mut out);
    out
}

/// Escapes an attribute value per C14N §2.4.
pub fn escape_attribute(value: &str) -> String {
    let mut out = String::new();
    escape_attribute_into(value, &mut out);
    out
}

fn escape_text_into(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
}

pub(crate) fn escape_attribute_into(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(not(target_arch = "wasm32"))]
pub use crate::c14n_extra::{
    canonicalize_node, canonicalize_subset, canonicalize_subset_from_node,
    canonicalize_subset_nodes, canonicalize_with_algorithm, canonicalize_xml_with_algorithm,
    equivalent, equivalent_with_algorithm, same_canonical_form, C14nAlgorithm, C14nOptions,
    SubsetItem, SubsetOptions,
};
