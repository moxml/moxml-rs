//! Ruby-parity C14N surface: algorithm selection, equivalence, and
//! node-set subset canonicalization (inclusive 1.0/1.1 and exclusive 1.0).

#![cfg(not(target_arch = "wasm32"))]

use std::collections::{HashMap, HashSet};

use crate::c14n::{
    canonicalize, canonicalize_exclusive, canonicalize_exclusive_xml, canonicalize_xml,
    escape_attribute, escape_text, CanonicalizeOptions, ExclusiveOptions,
};
use crate::document::{Document, NodeId, NodeKind, Result, XML_NS};
use crate::xpath::{evaluate, evaluate_from, XPathNode, XPathNodeKind, XPathValue};

/// C14N algorithm selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum C14nAlgorithm {
    #[default]
    Inclusive10,
    Inclusive11,
    Exclusive10,
}

/// Combined canonicalization options.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct C14nOptions {
    pub with_comments: bool,
    pub algorithm: C14nAlgorithm,
    pub inclusive_namespaces: Vec<String>,
}

/// Canonicalizes a document with algorithm and prefix-list selection.
pub fn canonicalize_with_algorithm(doc: &Document, opts: &C14nOptions) -> Result<String> {
    match opts.algorithm {
        C14nAlgorithm::Inclusive10 | C14nAlgorithm::Inclusive11 => canonicalize(
            doc,
            &CanonicalizeOptions {
                with_comments: opts.with_comments,
            },
        ),
        C14nAlgorithm::Exclusive10 => canonicalize_exclusive(
            doc,
            &ExclusiveOptions {
                with_comments: opts.with_comments,
                inclusive_namespaces: opts.inclusive_namespaces.clone(),
            },
        ),
    }
}

/// Parses XML and canonicalizes with algorithm selection.
pub fn canonicalize_xml_with_algorithm(xml: &[u8], opts: &C14nOptions) -> Result<String> {
    match opts.algorithm {
        C14nAlgorithm::Inclusive10 | C14nAlgorithm::Inclusive11 => canonicalize_xml(
            xml,
            &CanonicalizeOptions {
                with_comments: opts.with_comments,
            },
        ),
        C14nAlgorithm::Exclusive10 => canonicalize_exclusive_xml(
            xml,
            &ExclusiveOptions {
                with_comments: opts.with_comments,
                inclusive_namespaces: opts.inclusive_namespaces.clone(),
            },
        ),
    }
}

/// Whether two documents share the same canonical form under `opts`.
pub fn equivalent_with_algorithm(
    left: &Document,
    right: &Document,
    opts: &C14nOptions,
) -> Result<bool> {
    Ok(canonicalize_with_algorithm(left, opts)? == canonicalize_with_algorithm(right, opts)?)
}

/// The default canonical-form equality (Inclusive 1.0, no comments).
pub fn equivalent(left: &Document, right: &Document) -> Result<bool> {
    equivalent_with_algorithm(left, right, &C14nOptions::default())
}

/// Alias matching Ruby's `same_canonical_form?`.
pub fn same_canonical_form(left: &Document, right: &Document) -> Result<bool> {
    equivalent(left, right)
}

/// An explicit node-set item for subset canonicalization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubsetItem {
    /// A tree node (element, text, comment, PI, ...).
    Node(NodeId),
    /// One attribute on an element (matched by qualified or local name).
    Attribute { owner: NodeId, name: String },
    /// One namespace node on an element (`prefix = None` is default).
    Namespace {
        owner: NodeId,
        prefix: Option<String>,
    },
}

/// Options for subset canonicalization.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SubsetOptions {
    pub with_comments: bool,
    pub algorithm: C14nAlgorithm,
    pub inclusive_namespaces: Vec<String>,
}

/// Canonicalizes an XPath-selected subset of a document.
pub fn canonicalize_subset(doc: &Document, xpath: &str, opts: &SubsetOptions) -> Result<String> {
    canonicalize_subset_from(doc, doc.root(), xpath, opts, true)
}

/// Canonicalizes a single node/subtree (Ruby's `C14n.canonicalize(node)`
/// form): the subtree's element retains its in-scope namespace bindings,
/// and only the subtree is emitted.
pub fn canonicalize_node(doc: &Document, node: NodeId, opts: &C14nOptions) -> Result<String> {
    let mut model = C14nModel::build_from(doc, Some(node))?;
    model.mark_all(true);
    model.carry_inheritable(false);
    let subset_opts = SubsetOptions {
        with_comments: opts.with_comments,
        algorithm: opts.algorithm,
        inclusive_namespaces: opts.inclusive_namespaces.clone(),
    };
    model.render(&subset_opts, None)
}

/// Canonicalizes an XPath-selected subset relative to an element
/// context (Ruby's element source form; xpath paths may be relative).
pub fn canonicalize_subset_from_node(
    doc: &Document,
    source: NodeId,
    xpath: &str,
    opts: &SubsetOptions,
) -> Result<String> {
    canonicalize_subset_from(doc, source, xpath, opts, false)
}

fn canonicalize_subset_from(
    doc: &Document,
    source: NodeId,
    xpath: &str,
    opts: &SubsetOptions,
    document_context: bool,
) -> Result<String> {
    let value = if document_context {
        evaluate(doc, xpath, &HashMap::new())?
    } else {
        evaluate_from(doc, source, xpath, &HashMap::new())?
    };
    let items = items_from_xpath(doc, &value, opts);
    let all = !document_context && subset_contains_node(&value, source);
    canonicalize_items_inner_source(
        doc,
        &items,
        opts,
        all,
        false,
        document_context.then_some(source),
        if document_context { None } else { Some(source) },
    )
}

fn subset_contains_node(value: &XPathValue, id: NodeId) -> bool {
    matches!(value, XPathValue::NodeSet(nodes) if nodes.iter().any(|n| n.node == Some(id)))
}

fn items_from_xpath(doc: &Document, value: &XPathValue, _opts: &SubsetOptions) -> Vec<SubsetItem> {
    let mut items = Vec::new();
    let Some(nodes) = value.nodes() else {
        return items;
    };
    for node in nodes {
        items.push(item_from_xpath(doc, node));
    }
    items
}

fn item_from_xpath(doc: &Document, node: &XPathNode) -> SubsetItem {
    match node.kind {
        XPathNodeKind::Attribute => SubsetItem::Attribute {
            owner: node.owner.unwrap_or(doc.root()),
            name: node.name.clone().unwrap_or_default(),
        },
        XPathNodeKind::Namespace => SubsetItem::Namespace {
            owner: node.owner.unwrap_or(doc.root()),
            prefix: node.name.clone().filter(|n| !n.is_empty()),
        },
        XPathNodeKind::Element | XPathNodeKind::Text => {
            SubsetItem::Node(node.node.unwrap_or_else(|| doc.root()))
        }
        XPathNodeKind::Other => {
            if let Some(id) = node.node {
                SubsetItem::Node(id)
            } else if let (Some(owner), Some(name)) = (node.owner, node.name.clone()) {
                SubsetItem::Namespace {
                    owner,
                    prefix: if name.is_empty() { None } else { Some(name) },
                }
            } else {
                SubsetItem::Node(node.node.unwrap_or_else(|| doc.root()))
            }
        }
    }
}

/// Canonicalizes an explicit node-set subset.
pub fn canonicalize_subset_nodes(
    doc: &Document,
    items: &[SubsetItem],
    opts: &SubsetOptions,
) -> Result<String> {
    canonicalize_items_inner_source(doc, items, opts, false, true, None, None)
}

#[allow(clippy::too_many_arguments)]
fn canonicalize_items_inner_source(
    doc: &Document,
    items: &[SubsetItem],
    opts: &SubsetOptions,
    mark_all: bool,
    strict: bool,
    document_source: Option<NodeId>,
    model_source: Option<NodeId>,
) -> Result<String> {
    let mut model = C14nModel::build_from(doc, model_source)?;
    if mark_all {
        model.mark_all(true);
    } else {
        model.mark_items(items, strict);
    }
    model.carry_inheritable(opts.algorithm != C14nAlgorithm::Exclusive10);
    model.render(opts, document_source)
}

// ---- the C14N data model ---------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum CKind {
    Root,
    Element,
    Text,
    Comment,
    Pi,
}

#[derive(Debug, Clone)]
struct CNamespace {
    prefix: String,
    uri: String,
    in_set: bool,
}

#[derive(Debug, Clone)]
struct CAttribute {
    local: String,
    prefix: String,
    ns_uri: String,
    value: String,
    in_set: bool,
}

impl CAttribute {
    fn qname(&self) -> String {
        if self.prefix.is_empty() {
            self.local.clone()
        } else {
            format!("{}:{}", self.prefix, self.local)
        }
    }

    fn simple_inheritable(&self) -> bool {
        self.ns_uri == XML_NS && (self.local == "lang" || self.local == "space")
    }

    fn xml_base(&self) -> bool {
        self.ns_uri == XML_NS && self.local == "base"
    }
}

#[derive(Debug, Clone)]
struct CNode {
    kind: CKind,
    local: String,
    prefix: String,
    ns_uri: String,
    value: String,
    target: String,
    parent: Option<usize>,
    children: Vec<usize>,
    namespaces: Vec<CNamespace>,
    attributes: Vec<CAttribute>,
    in_set: bool,
}

struct C14nModel {
    nodes: Vec<CNode>,
    by_id: HashMap<NodeId, usize>,
    root: usize,
}

impl C14nModel {
    fn build_from(doc: &Document, source: Option<NodeId>) -> Result<C14nModel> {
        let root = CNode {
            kind: CKind::Root,
            local: String::new(),
            prefix: String::new(),
            ns_uri: String::new(),
            value: String::new(),
            target: String::new(),
            parent: None,
            children: Vec::new(),
            namespaces: Vec::new(),
            attributes: Vec::new(),
            in_set: false,
        };
        let mut model = C14nModel {
            nodes: vec![root],
            by_id: HashMap::new(),
            root: 0,
        };
        let mut top: Vec<NodeId> = Vec::new();
        if let Some(source) = source {
            top.push(source);
        } else {
            top.extend(doc.prolog().iter().copied());
            top.push(doc.root());
            top.extend(doc.epilog().iter().copied());
        }
        let mut pending: Vec<(usize, NodeId)> = Vec::new();
        let mut entity_budget = doc.entity_expansion_limit;
        for id in top {
            if let Some(index) = model.add_node_shallow(doc, id, Some(0), &mut entity_budget)? {
                model.nodes[0].children.push(index);
                if model.nodes[index].kind == CKind::Element {
                    pending.push((index, id));
                }
            }
        }
        while let Some((parent_index, parent_id)) = pending.pop() {
            let children = doc.child_ids(parent_id)?;
            for child in children {
                if let Some(index) =
                    model.add_node_shallow(doc, child, Some(parent_index), &mut entity_budget)?
                {
                    model.nodes[parent_index].children.push(index);
                    if model.nodes[index].kind == CKind::Element {
                        pending.push((index, child));
                    }
                }
            }
        }
        Ok(model)
    }

    fn add_node_shallow(
        &mut self,
        doc: &Document,
        id: NodeId,
        parent: Option<usize>,
        entity_budget: &mut usize,
    ) -> Result<Option<usize>> {
        let kind = doc.node_kind(id)?;
        let mut node = CNode {
            kind: CKind::Text,
            local: String::new(),
            prefix: String::new(),
            ns_uri: String::new(),
            value: String::new(),
            target: String::new(),
            parent,
            children: Vec::new(),
            namespaces: Vec::new(),
            attributes: Vec::new(),
            in_set: true,
        };
        match kind {
            NodeKind::Element => {
                let q = doc.name(id)?;
                node.kind = CKind::Element;
                node.local = q.local.clone();
                node.prefix = q.prefix.clone().unwrap_or_default();
                node.ns_uri = q.namespace.as_deref().unwrap_or("").to_string();
                let mut namespaces: Vec<CNamespace> = doc
                    .in_scope_namespaces(id)?
                    .into_iter()
                    .map(|d| CNamespace {
                        prefix: d.prefix.unwrap_or_default(),
                        uri: d.uri,
                        in_set: true,
                    })
                    .collect();
                if !namespaces
                    .iter()
                    .any(|n| n.prefix == "xml" && n.uri == XML_NS)
                {
                    namespaces.push(CNamespace {
                        prefix: "xml".into(),
                        uri: XML_NS.into(),
                        in_set: true,
                    });
                }
                namespaces.sort_by(|a, b| a.prefix.cmp(&b.prefix));
                node.namespaces = namespaces;
                let mut attrs = Vec::new();
                for a in doc.attributes(id)? {
                    let mut prefix = a.name.prefix.clone().unwrap_or_default();
                    let mut ns_uri = a.name.namespace.as_deref().unwrap_or("").to_string();
                    if ns_uri == XML_NS {
                        prefix = "xml".into();
                    } else if prefix == "xml" && ns_uri.is_empty() {
                        ns_uri = XML_NS.into();
                    }
                    attrs.push(CAttribute {
                        local: a.name.local.clone(),
                        prefix,
                        ns_uri,
                        value: a.value.clone(),
                        in_set: true,
                    });
                }
                node.attributes = attrs;
            }
            NodeKind::Text | NodeKind::CData => {
                node.kind = CKind::Text;
                node.value = doc.content(id)?;
            }
            NodeKind::Comment => {
                node.kind = CKind::Comment;
                node.value = doc.content(id)?;
            }
            NodeKind::ProcessingInstruction => {
                node.kind = CKind::Pi;
                node.target = doc.node_name(id)?;
                node.value = doc.content(id)?;
            }
            NodeKind::EntityReference => {
                // Canonical XML has no entity-reference node: the
                // reference resolves to its replacement text, which
                // escapes like any other character data.
                let name = doc.node_name(id)?;
                node.kind = CKind::Text;
                node.value = crate::c14n::expand_entity(doc, &name, entity_budget)?;
            }
        }
        let index = self.nodes.len();
        self.nodes.push(node);
        self.by_id.insert(id, index);
        Ok(Some(index))
    }

    fn is_element(&self, index: usize) -> bool {
        self.nodes[index].kind == CKind::Element
    }

    fn mark_all(&mut self, value: bool) {
        let mut stack = vec![self.root];
        while let Some(index) = stack.pop() {
            self.nodes[index].in_set = value;
            if self.nodes[index].kind == CKind::Element {
                for ns in &mut self.nodes[index].namespaces {
                    ns.in_set = value;
                }
                for attr in &mut self.nodes[index].attributes {
                    attr.in_set = value;
                }
                // save children indices
            }
            let children = self.nodes[index].children.clone();
            for child in children {
                stack.push(child);
            }
        }
    }

    fn mark_items(&mut self, items: &[SubsetItem], strict: bool) {
        self.mark_all(false);
        for item in items {
            match item {
                SubsetItem::Node(id) => {
                    if let Some(&index) = self.by_id.get(id) {
                        if !strict && self.is_element(index) {
                            self.nodes[index].in_set = true;
                            for ns in &mut self.nodes[index].namespaces {
                                ns.in_set = true;
                            }
                            for attr in &mut self.nodes[index].attributes {
                                attr.in_set = true;
                            }
                            for child in self.nodes[index].children.clone() {
                                if self.nodes[child].kind == CKind::Text {
                                    self.nodes[child].in_set = true;
                                }
                            }
                        } else {
                            self.nodes[index].in_set = true;
                        }
                    }
                }
                SubsetItem::Attribute { owner, name } => {
                    if let Some(&index) = self.by_id.get(owner) {
                        for attr in &mut self.nodes[index].attributes {
                            if attr.qname() == *name || (!name.contains(':') && attr.local == *name)
                            {
                                attr.in_set = true;
                                break;
                            }
                        }
                    }
                }
                SubsetItem::Namespace { owner, prefix } => {
                    if let Some(&index) = self.by_id.get(owner) {
                        let want = prefix.clone().unwrap_or_default();
                        for ns in &mut self.nodes[index].namespaces {
                            if ns.prefix == want {
                                ns.in_set = true;
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    fn carry_inheritable(&mut self, carry: bool) {
        if !carry {
            return;
        }
        for index in 0..self.nodes.len() {
            if self.nodes[index].kind != CKind::Element || !self.nodes[index].in_set {
                continue;
            }
            if let Some(parent) = self.nodes[index].parent {
                if self.is_element(parent) && self.nodes[parent].in_set {
                    continue;
                }
            }
            let mut inherited: Vec<CAttribute> = Vec::new();
            let mut ancestor = self.nodes[index].parent;
            while let Some(a) = ancestor {
                if self.nodes[a].kind == CKind::Element {
                    for attr in &self.nodes[a].attributes {
                        if attr.simple_inheritable()
                            && !inherited.iter().any(|i| i.local == attr.local)
                        {
                            let mut clone = attr.clone();
                            clone.in_set = true;
                            inherited.push(clone);
                        }
                    }
                }
                ancestor = self.nodes[a].parent;
            }
            for attr in inherited {
                let own = self.nodes[index]
                    .attributes
                    .iter()
                    .any(|a| a.ns_uri == XML_NS && a.local == attr.local);
                if !own {
                    self.nodes[index].attributes.push(attr);
                }
            }
        }
    }

    fn render(&self, opts: &SubsetOptions, document_source: Option<NodeId>) -> Result<String> {
        let _ = document_source;
        let mut out = String::new();
        match opts.algorithm {
            C14nAlgorithm::Exclusive10 => {
                let inclusive: Vec<String> = opts
                    .inclusive_namespaces
                    .iter()
                    .map(|p| {
                        if p == "#default" {
                            String::new()
                        } else {
                            p.clone()
                        }
                    })
                    .collect();
                let rendered = HashMap::new();
                for child in &self.nodes[self.root].children {
                    self.render_exclusive(*child, opts, &inclusive, None, &rendered, &mut out)?;
                }
            }
            _ => {
                for child in &self.nodes[self.root].children {
                    self.render_inclusive(*child, opts, None, &[], &mut out)?;
                }
            }
        }
        if out.ends_with('\n') {
            out.pop();
        }
        Ok(out)
    }

    fn qname(node: &CNode) -> String {
        if node.prefix.is_empty() {
            node.local.clone()
        } else {
            format!("{}:{}", node.prefix, node.local)
        }
    }

    fn render_inclusive(
        &self,
        index: usize,
        opts: &SubsetOptions,
        parent_element: Option<usize>,
        omitted: &[usize],
        out: &mut String,
    ) -> Result<()> {
        let node = &self.nodes[index];
        match node.kind {
            CKind::Element => {
                if node.in_set {
                    self.render_inclusive_element(index, opts, parent_element, omitted, out)?;
                } else {
                    self.render_orphan_namespaces(index, parent_element, out)?;
                    let mut new_omitted = omitted.to_vec();
                    new_omitted.push(index);
                    for child in &node.children {
                        self.render_inclusive(*child, opts, parent_element, &new_omitted, out)?;
                    }
                }
            }
            CKind::Text => {
                if node.in_set {
                    out.push_str(&escape_text(&node.value));
                }
            }
            CKind::Comment => {
                if opts.with_comments && node.in_set {
                    if parent_element.is_none() {
                        ensure_separator(out);
                    }
                    out.push_str("<!--");
                    out.push_str(&node.value);
                    out.push_str("-->");
                    if parent_element.is_none() {
                        out.push('\n');
                    }
                }
            }
            CKind::Pi => {
                if node.in_set && !node.target.eq_ignore_ascii_case("xml") {
                    if parent_element.is_none() {
                        ensure_separator(out);
                    }
                    out.push_str("<?");
                    out.push_str(&node.target);
                    if !node.value.is_empty() {
                        out.push(' ');
                        out.push_str(&node.value);
                    }
                    out.push_str("?>");
                    if parent_element.is_none() {
                        out.push('\n');
                    }
                }
            }
            CKind::Root => {}
        }
        Ok(())
    }

    fn render_inclusive_element(
        &self,
        index: usize,
        opts: &SubsetOptions,
        parent_element: Option<usize>,
        omitted: &[usize],
        out: &mut String,
    ) -> Result<()> {
        let node = &self.nodes[index];
        let qname = Self::qname(node);
        out.push('<');
        out.push_str(&qname);

        let mut namespaces: Vec<&CNamespace> =
            node.namespaces.iter().filter(|n| n.in_set).collect();
        namespaces.sort_by(|a, b| a.prefix.cmp(&b.prefix));

        if self.should_emit_empty_default(namespaces.as_slice(), parent_element) {
            out.push_str(" xmlns=\"\"");
        }
        for ns in namespaces {
            if ns.prefix == "xml" && ns.uri == XML_NS {
                continue;
            }
            if self.ancestor_declares(parent_element, &ns.prefix, &ns.uri, false) {
                continue;
            }
            if ns.prefix.is_empty() {
                out.push_str(" xmlns=\"");
            } else {
                out.push_str(" xmlns:");
                out.push_str(&ns.prefix);
                out.push_str("=\"");
            }
            out.push_str(&escape_attribute(&ns.uri));
            out.push('"');
        }

        self.render_attributes(index, omitted, out);

        out.push('>');
        for child in &node.children {
            self.render_inclusive(*child, opts, Some(index), &[], out)?;
        }
        out.push_str("</");
        out.push_str(&qname);
        out.push('>');
        Ok(())
    }

    fn render_orphan_namespaces(
        &self,
        index: usize,
        parent_element: Option<usize>,
        out: &mut String,
    ) -> Result<()> {
        let node = &self.nodes[index];
        let mut namespaces: Vec<&CNamespace> =
            node.namespaces.iter().filter(|n| n.in_set).collect();
        namespaces.sort_by(|a, b| a.prefix.cmp(&b.prefix));
        for ns in namespaces {
            if ns.prefix == "xml" && ns.uri == XML_NS {
                continue;
            }
            if self.ancestor_declares(parent_element, &ns.prefix, &ns.uri, false) {
                continue;
            }
            if ns.prefix.is_empty() {
                out.push_str(" xmlns=\"");
            } else {
                out.push_str(" xmlns:");
                out.push_str(&ns.prefix);
                out.push_str("=\"");
            }
            out.push_str(&escape_attribute(&ns.uri));
            out.push('"');
        }
        Ok(())
    }

    fn should_emit_empty_default(
        &self,
        in_set_namespaces: &[&CNamespace],
        parent_element: Option<usize>,
    ) -> bool {
        if in_set_namespaces.iter().any(|n| n.prefix.is_empty()) {
            return false;
        }
        let Some(parent) = parent_element else {
            return false;
        };
        self.nodes[parent]
            .namespaces
            .iter()
            .any(|n| n.in_set && n.prefix.is_empty() && !n.uri.is_empty())
    }

    fn ancestor_declares(
        &self,
        parent_element: Option<usize>,
        prefix: &str,
        uri: &str,
        any_value: bool,
    ) -> bool {
        let Some(parent) = parent_element else {
            return false;
        };
        self.nodes[parent]
            .namespaces
            .iter()
            .any(|n| n.in_set && n.prefix == prefix && (any_value || n.uri == uri))
    }

    fn render_attributes(&self, index: usize, omitted: &[usize], out: &mut String) {
        let node = &self.nodes[index];
        let mut attrs: Vec<&CAttribute> = node.attributes.iter().filter(|a| a.in_set).collect();
        if !omitted.is_empty() {
            let mut seen: HashSet<String> = node
                .attributes
                .iter()
                .filter(|a| a.simple_inheritable())
                .map(|a| a.local.clone())
                .collect();
            for ancestor in omitted.iter().rev() {
                for attr in &self.nodes[*ancestor].attributes {
                    if attr.simple_inheritable() && !seen.contains(&attr.local) {
                        seen.insert(attr.local.clone());
                        attrs.push(attr);
                    }
                }
            }
            // merge: all attrs sorted by namespace URI then local name
            attrs.sort_by(|a, b| {
                (a.ns_uri.as_str(), a.local.as_str()).cmp(&(b.ns_uri.as_str(), b.local.as_str()))
            });
        } else {
            attrs.sort_by(|a, b| {
                (a.ns_uri.as_str(), a.local.as_str()).cmp(&(b.ns_uri.as_str(), b.local.as_str()))
            });
        }
        for attr in attrs {
            out.push(' ');
            out.push_str(&attr.qname());
            out.push_str("=\"");
            out.push_str(&escape_attribute(&attr.value));
            out.push('"');
        }
        if !omitted.is_empty() {
            if let Some(fixed) = self.fixup_xml_base(index, omitted) {
                if !fixed.is_empty() && !node.attributes.iter().any(|a| a.xml_base()) {
                    out.push_str(" xml:base=\"");
                    out.push_str(&escape_attribute(&fixed));
                    out.push('"');
                }
            }
        }
    }

    fn fixup_xml_base(&self, index: usize, omitted: &[usize]) -> Option<String> {
        let mut values: Vec<String> = Vec::new();
        for ancestor in omitted {
            if let Some(attr) = self.nodes[*ancestor]
                .attributes
                .iter()
                .find(|a| a.xml_base())
            {
                values.push(attr.value.clone());
            }
        }
        if let Some(attr) = self.nodes[index].attributes.iter().find(|a| a.xml_base()) {
            values.push(attr.value.clone());
        }
        if values.is_empty() {
            return None;
        }
        let mut result = values[0].clone();
        for next in &values[1..] {
            result = join_uri_references(&result, next);
        }
        Some(result)
    }

    fn nearest_in_set_ancestor(&self, index: usize) -> Option<usize> {
        let mut ancestor = self.nodes[index].parent;
        while let Some(a) = ancestor {
            if self.nodes[a].kind == CKind::Element {
                if self.nodes[a].in_set {
                    return Some(a);
                }
                ancestor = self.nodes[a].parent;
            } else {
                return None;
            }
        }
        None
    }

    fn visibly_utilizes(&self, index: usize, prefix: &str) -> bool {
        let node = &self.nodes[index];
        if prefix.is_empty() {
            return node.prefix.is_empty();
        }
        if node.prefix == prefix {
            return true;
        }
        node.attributes
            .iter()
            .any(|a| a.in_set && a.prefix == prefix)
    }

    fn nearest_utilizing_ancestor_lacks_binding(
        &self,
        index: usize,
        prefix: &str,
        uri: &str,
    ) -> bool {
        let mut ancestor = self.nodes[index].parent;
        while let Some(a) = ancestor {
            if self.nodes[a].kind != CKind::Element {
                break;
            }
            if self.nodes[a].in_set && self.visibly_utilizes(a, prefix) {
                return !self.nodes[a]
                    .namespaces
                    .iter()
                    .any(|n| n.in_set && n.prefix == prefix && n.uri == uri);
            }
            ancestor = self.nodes[a].parent;
        }
        false
    }

    fn nearest_utilizing_ancestor_has_default(&self, index: usize) -> bool {
        let mut ancestor = self.nodes[index].parent;
        while let Some(a) = ancestor {
            if self.nodes[a].kind != CKind::Element {
                break;
            }
            if self.nodes[a].in_set && self.visibly_utilizes(a, "") {
                return self.nodes[a]
                    .namespaces
                    .iter()
                    .any(|n| n.in_set && n.prefix.is_empty());
            }
            ancestor = self.nodes[a].parent;
        }
        false
    }

    fn render_exclusive(
        &self,
        index: usize,
        opts: &SubsetOptions,
        inclusive: &[String],
        parent_element: Option<usize>,
        rendered: &HashMap<String, String>,
        out: &mut String,
    ) -> Result<()> {
        let node = &self.nodes[index];
        match node.kind {
            CKind::Element => {
                if node.in_set {
                    self.render_exclusive_element(index, opts, inclusive, rendered, out)?;
                } else {
                    self.render_exclusive_orphan_namespaces(index, inclusive, out);
                    for child in &node.children {
                        self.render_exclusive(
                            *child,
                            opts,
                            inclusive,
                            parent_element,
                            rendered,
                            out,
                        )?;
                    }
                }
            }
            CKind::Text => {
                if node.in_set {
                    out.push_str(&escape_text(&node.value));
                }
            }
            CKind::Comment => {
                if opts.with_comments && node.in_set {
                    if parent_element.is_none() {
                        ensure_separator(out);
                    }
                    out.push_str("<!--");
                    out.push_str(&node.value);
                    out.push_str("-->");
                    if parent_element.is_none() {
                        out.push('\n');
                    }
                }
            }
            CKind::Pi => {
                if node.in_set && !node.target.eq_ignore_ascii_case("xml") {
                    if parent_element.is_none() {
                        ensure_separator(out);
                    }
                    out.push_str("<?");
                    out.push_str(&node.target);
                    if !node.value.is_empty() {
                        out.push(' ');
                        out.push_str(&node.value);
                    }
                    out.push_str("?>");
                    if parent_element.is_none() {
                        out.push('\n');
                    }
                }
            }
            CKind::Root => {}
        }
        Ok(())
    }

    fn render_exclusive_element(
        &self,
        index: usize,
        opts: &SubsetOptions,
        inclusive: &[String],
        rendered_parent: &HashMap<String, String>,
        out: &mut String,
    ) -> Result<()> {
        let node = &self.nodes[index];
        let qname = Self::qname(node);
        out.push('<');
        out.push_str(&qname);

        let mut rendered = rendered_parent.clone();
        let ancestor = self.nearest_in_set_ancestor(index);
        let mut utilized: HashSet<String> = HashSet::new();
        if !node.ns_uri.is_empty() {
            utilized.insert(node.prefix.clone());
        }
        for attr in &node.attributes {
            if attr.in_set && !attr.ns_uri.is_empty() {
                utilized.insert(attr.prefix.clone());
            }
        }
        let default_listed = inclusive.iter().any(|p| p.is_empty());

        let mut namespaces: Vec<&CNamespace> =
            node.namespaces.iter().filter(|n| n.in_set).collect();
        namespaces.sort_by(|a, b| a.prefix.cmp(&b.prefix));
        for ns in namespaces {
            if ns.prefix == "xml" && ns.uri == XML_NS {
                continue;
            }
            let prefix = ns.prefix.as_str();
            if inclusive.iter().any(|p| p == prefix) {
                if self.ancestor_declares(ancestor, prefix, &ns.uri, false) {
                    continue;
                }
            } else {
                if !utilized.contains(prefix) {
                    continue;
                }
                if rendered.get(prefix).map(String::as_str) == Some(ns.uri.as_str())
                    && !self.nearest_utilizing_ancestor_lacks_binding(index, prefix, &ns.uri)
                {
                    continue;
                }
            }
            if prefix.is_empty() {
                out.push_str(" xmlns=\"");
            } else {
                out.push_str(" xmlns:");
                out.push_str(prefix);
                out.push_str("=\"");
            }
            out.push_str(&escape_attribute(&ns.uri));
            out.push('"');
            rendered.insert(prefix.to_string(), ns.uri.clone());
        }

        let has_in_set_default = node
            .namespaces
            .iter()
            .any(|n| n.in_set && n.prefix.is_empty());
        if !has_in_set_default {
            let emits = if default_listed {
                self.ancestor_declares(ancestor, "", "", true)
            } else {
                utilized.contains("") && self.nearest_utilizing_ancestor_has_default(index)
            };
            if emits {
                out.push_str(" xmlns=\"\"");
                rendered.insert(String::new(), String::new());
            }
        }

        let mut attrs: Vec<&CAttribute> = node.attributes.iter().filter(|a| a.in_set).collect();
        attrs.sort_by(|a, b| {
            (a.ns_uri.as_str(), a.local.as_str()).cmp(&(b.ns_uri.as_str(), b.local.as_str()))
        });
        for attr in attrs {
            out.push(' ');
            out.push_str(&attr.qname());
            out.push_str("=\"");
            out.push_str(&escape_attribute(&attr.value));
            out.push('"');
        }
        out.push('>');
        for child in &node.children {
            self.render_exclusive(*child, opts, inclusive, Some(index), &rendered, out)?;
        }
        out.push_str("</");
        out.push_str(&qname);
        out.push('>');
        Ok(())
    }

    fn render_exclusive_orphan_namespaces(
        &self,
        index: usize,
        inclusive: &[String],
        out: &mut String,
    ) {
        if inclusive.is_empty() {
            return;
        }
        let node = &self.nodes[index];
        let ancestor = self.nearest_in_set_ancestor(index);
        let mut namespaces: Vec<&CNamespace> =
            node.namespaces.iter().filter(|n| n.in_set).collect();
        namespaces.sort_by(|a, b| a.prefix.cmp(&b.prefix));
        for ns in namespaces {
            if !inclusive.iter().any(|p| p == &ns.prefix) {
                continue;
            }
            if self.ancestor_declares(ancestor, &ns.prefix, &ns.uri, false) {
                continue;
            }
            if ns.prefix.is_empty() {
                out.push_str(" xmlns=\"");
            } else {
                out.push_str(" xmlns:");
                out.push_str(&ns.prefix);
                out.push_str("=\"");
            }
            out.push_str(&escape_attribute(&ns.uri));
            out.push('"');
        }
    }
}

fn ensure_separator(out: &mut String) {
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
}

// ---- RFC 3986 xml:base joining (C14N 1.1 §2.4) ------------------------

#[derive(Default)]
struct UriParts {
    scheme: Option<String>,
    authority: Option<String>,
    path: Option<String>,
    query: Option<String>,
}

fn parse_uri(uri: &str) -> UriParts {
    let mut parts = UriParts::default();
    let without_fragment = uri.split('#').next().unwrap_or("");
    let (before_query, query) = match without_fragment.split_once('?') {
        Some((a, b)) => (a, Some(b.to_string())),
        None => (without_fragment, None),
    };
    parts.query = query;
    let mut rest = before_query;
    if let Some(idx) = rest.find(':') {
        let scheme = &rest[..idx];
        if !scheme.is_empty()
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        {
            parts.scheme = Some(scheme.to_string());
            rest = &rest[idx + 1..];
        }
    }
    if let Some(after) = rest.strip_prefix("//") {
        let (authority, path) = match after.find('/') {
            Some(i) => (&after[..i], &after[i..]),
            None => (after, ""),
        };
        parts.authority = Some(authority.to_string());
        parts.path = Some(path.to_string());
    } else {
        parts.path = Some(rest.to_string());
    }
    parts
}

fn merge_paths(base_path: &str, ref_path: &str) -> String {
    match base_path.rfind('/') {
        Some(i) => format!("{}/{}", &base_path[..i], ref_path),
        None => ref_path.to_string(),
    }
}

fn remove_dot_segments(path: &str) -> String {
    let mut input = path.to_string();
    if input.ends_with("/..") {
        input.push('/');
    }
    let mut output = String::new();
    while !input.is_empty() {
        if input.starts_with("../") {
            input = input[3..].to_string();
        } else if input.starts_with("./") {
            input = input[2..].to_string();
        } else if input.starts_with("/./") {
            input = format!("/{}", &input[3..]);
        } else if input == "/." {
            input = "/".to_string();
        } else if input.starts_with("/../") {
            input = format!("/{}", &input[4..]);
            if let Some(i) = output.rfind('/') {
                output.truncate(i);
            }
        } else if input == "/.." {
            input = "/".to_string();
            if let Some(i) = output.rfind('/') {
                output.truncate(i);
            }
        } else if input == "." || input == ".." {
            input.clear();
        } else {
            let seg_len = if let Some(rest) = input.strip_prefix('/') {
                match rest.find('/') {
                    Some(i) => i + 1,
                    None => input.len(),
                }
            } else {
                match input.find('/') {
                    Some(i) => i,
                    None => input.len(),
                }
            };
            output.push_str(&input[..seg_len]);
            input = input[seg_len..].to_string();
        }
    }
    // squeeze "/"
    let mut squeezed = String::new();
    let mut prev_slash = false;
    for c in output.chars() {
        if c == '/' {
            if prev_slash {
                continue;
            }
            prev_slash = true;
        } else {
            prev_slash = false;
        }
        squeezed.push(c);
    }
    if squeezed.ends_with("/..") {
        squeezed.push('/');
    }
    squeezed
}

fn reconstruct_uri(parts: &UriParts) -> String {
    let mut out = String::new();
    if let Some(scheme) = &parts.scheme {
        out.push_str(scheme);
        out.push(':');
    }
    if let Some(authority) = &parts.authority {
        out.push_str("//");
        out.push_str(authority);
    }
    if let Some(path) = &parts.path {
        out.push_str(path);
    }
    if let Some(query) = &parts.query {
        out.push('?');
        out.push_str(query);
    }
    out
}

fn join_uri_references(base: &str, reference: &str) -> String {
    let ref_parts = parse_uri(reference);
    if ref_parts.scheme.is_some() {
        return remove_dot_segments(ref_parts.path.as_deref().unwrap_or(""));
    }
    let base_parts = parse_uri(base);
    let mut result = UriParts::default();
    if ref_parts.authority.is_some() {
        result.authority = ref_parts.authority.clone();
        result.path = Some(remove_dot_segments(ref_parts.path.as_deref().unwrap_or("")));
        result.query = ref_parts.query.clone();
    } else {
        let ref_path = ref_parts.path.as_deref().unwrap_or("");
        if ref_path.is_empty() {
            result.path = base_parts.path.clone();
            result.query = ref_parts.query.clone().or(base_parts.query.clone());
        } else if ref_path.starts_with('/') {
            result.path = Some(remove_dot_segments(ref_path));
        } else {
            result.path = Some(remove_dot_segments(&merge_paths(
                base_parts.path.as_deref().unwrap_or(""),
                ref_path,
            )));
        }
        result.query = ref_parts.query.clone();
        result.authority = base_parts.authority.clone();
    }
    result.scheme = base_parts.scheme.clone();
    reconstruct_uri(&result)
}

impl Document {
    /// Canonicalizes with algorithm selection.
    pub fn canonicalize_with_opts(&self, opts: &C14nOptions) -> Result<String> {
        canonicalize_with_algorithm(self, opts)
    }

    /// Canonical form equality under options.
    pub fn equivalent_to(&self, other: &Document, opts: &C14nOptions) -> Result<bool> {
        equivalent_with_algorithm(self, other, opts)
    }

    /// XPath-selected subset canonicalization.
    pub fn canonicalize_subset(&self, xpath: &str, opts: &SubsetOptions) -> Result<String> {
        canonicalize_subset(self, xpath, opts)
    }

    /// Explicit node-set subset canonicalization.
    pub fn canonicalize_subset_nodes(
        &self,
        items: &[SubsetItem],
        opts: &SubsetOptions,
    ) -> Result<String> {
        canonicalize_subset_nodes(self, items, opts)
    }
}
