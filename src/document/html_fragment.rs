//! WHATWG fragment parsing with a context element
//! (moxml/moxml-ruby#915).
//!
//! libleptris has no fragment-context parse entry: the engine's
//! WHATWG tree builder only runs in document mode. This module
//! composes the fragment parse over the document lane by wrapping
//! the fragment source in the context element (plus its structural
//! ancestors for table-context elements and the namespace root for
//! foreign contexts), then extracting the nodes the fragment
//! algorithm would have appended to the fragment root:
//!
//! - HTML body-like contexts use a body wrapper, which keeps the
//!   parser in "in body" and suppresses frameset replacement;
//! - table contexts whose element is not on the fragment stack in
//!   the WHATWG algorithm (caption, td, tbody, ...) also use the
//!   body wrapper; row context lifts cells that the document lane
//!   wrapped in implied rows; table/colgroup use their ancestor
//!   chain (in-table insertion rules) and collect foster-parented
//!   siblings;
//! - html/head/frameset/template/raw-text/RCDATA contexts wrap in
//!   the context element itself; the html context flattens the
//!   document root;
//! - foreign (svg/math) contexts wrap in the namespace root plus
//!   the context element, including SVG and MathML integration
//!   points, and lift breakout nodes that escaped the wrapper.
//!
//! Wrapper elements carry an internal marker attribute so their
//! identity is tracked regardless of parser restructuring.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use super::html_input::{coalesce_nodes, element_children, MATHML_NS, SVG_NS, XHTML_NS};
use super::leptris_engine;
use super::{
    Document, Error, Fragment, HtmlFragment, HtmlParseOptions, Node, NodeId, QName, Result,
};

/// Internal marker attribute carried by the wrapper elements.
const MARKER_ATTR: &str = "data-moxml-fctx";

/// Table-context ancestor chains (outermost first).
const TABLE_CHAINS: &[(&str, &[&str])] = &[
    ("table", &["table"]),
    ("tbody", &["table", "tbody"]),
    ("thead", &["table", "thead"]),
    ("tfoot", &["table", "tfoot"]),
    ("tr", &["table", "tbody", "tr"]),
    ("td", &["table", "tbody", "tr", "td"]),
    ("th", &["table", "tbody", "tr", "th"]),
    ("caption", &["table", "caption"]),
    ("colgroup", &["table", "colgroup"]),
];

/// Contexts whose WHATWG insertion rules behave like "in body"
/// once the context element is off the stack: the fragment algorithm
/// does not push the context element itself, so a body wrapper
/// reproduces the scope checks (no table/select in scope). These
/// contexts also avoid the wrapper element being closed by the
/// fragment's own end tags.
const BODY_WRAPPER_CONTEXTS: &[&str] =
    &["caption", "td", "th", "tbody", "thead", "tfoot", "select"];

const RAW_TEXT_TAGS: &[&str] = &[
    "style",
    "xmp",
    "iframe",
    "noembed",
    "noframes",
    "script",
    "plaintext",
];
const RCDATA_TAGS: &[&str] = &["title", "textarea"];

const HTML_SCAFFOLDING: &[&str] = &["html", "head", "body"];

/// Foreign elements that are HTML integration points: their tag name
/// changes tokenizer/tree-builder behaviour, so the wrapper must use
/// the real context tag. Other foreign contexts get a synthetic tag
/// so content end tags matching the context (for example `</path>`)
/// do not close the wrapper.
const FOREIGN_INTEGRATION_POINTS: &[(&str, &[&str])] = &[
    ("svg", &["desc", "title", "foreignobject"]),
    ("math", &["annotation-xml", "mi", "mo", "mn", "ms", "mtext"]),
];
const SYNTHETIC_FOREIGN_CONTEXT: &str = "x-moxml-context";
const FCTX_ROOT_ATTR: &str = "data-moxml-fctx-root";

fn is_element_wrapper(tag: &str) -> bool {
    matches!(tag, "html" | "head" | "frameset" | "template")
        || RAW_TEXT_TAGS.contains(&tag)
        || RCDATA_TAGS.contains(&tag)
}

/// A WHATWG fragment parsing context: the context element's tag name
/// and namespace. Built from the html5lib test format (`"body"`,
/// `"td"`, `"svg path"`, `"math mtext"`) or a tag name in the HTML
/// namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HtmlFragmentContext {
    pub(crate) tag: String,
    pub(crate) namespace: Option<String>,
}

impl HtmlFragmentContext {
    /// Parses a fragment context specification.
    pub(crate) fn parse(context_tag: &str) -> Result<Self> {
        let source = context_tag.trim();
        let mut parts = source.split_whitespace();
        let Some(first) = parts.next() else {
            return Err(invalid_context(source));
        };
        let rest: Vec<&str> = parts.collect();
        let (prefix, tag) = if rest.is_empty() {
            (None, first)
        } else if rest.len() == 1 {
            (Some(first.to_ascii_lowercase()), rest[0])
        } else {
            return Err(invalid_context(source));
        };
        let namespace = match prefix.as_deref() {
            None | Some("html") => None,
            Some("svg") => Some(SVG_NS.to_string()),
            Some("math") => Some(MATHML_NS.to_string()),
            Some(other) => {
                return Err(Error::InvalidContent(format!(
                    "unknown HTML fragment context namespace {other:?} \
                     (supported: html, svg, math; got {source:?})"
                )));
            }
        };
        if !valid_tag(tag) {
            return Err(invalid_context(source));
        }
        let tag = if namespace.is_none() {
            tag.to_ascii_lowercase()
        } else {
            tag.to_string()
        };
        Ok(HtmlFragmentContext { tag, namespace })
    }

    fn html(&self) -> bool {
        matches!(self.namespace.as_deref(), None | Some(XHTML_NS))
    }

    fn svg(&self) -> bool {
        self.namespace.as_deref() == Some(SVG_NS)
    }
}

fn valid_tag(tag: &str) -> bool {
    let mut chars = tag.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic() && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn invalid_context(source: &str) -> Error {
    Error::InvalidContent(format!(
        "invalid HTML fragment context {source:?} \
         (expected a tag name, optionally prefixed with html, svg, or math)"
    ))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PlanKind {
    Html,
    Context,
    Table,
    RowGroup,
    Foreign,
}

struct Plan {
    context: HtmlFragmentContext,
    source: String,
    kind: PlanKind,
    chain: Vec<String>,
}

impl Plan {
    fn new(context: HtmlFragmentContext, source: &str) -> Plan {
        let row_group = context.html() && context.tag == "tbody" && has_row_token(source);
        let (kind, chain) = if !context.html() {
            let root = if context.svg() { "svg" } else { "math" };
            let lower_tag = context.tag.to_ascii_lowercase();
            let integration = FOREIGN_INTEGRATION_POINTS
                .iter()
                .find(|(ns, _)| *ns == root)
                .map(|(_, tags)| tags.contains(&lower_tag.as_str()))
                .unwrap_or(false);
            let chain = if context.tag.eq_ignore_ascii_case(root) {
                vec![root.to_string()]
            } else if integration {
                vec![root.to_string(), context.tag.clone()]
            } else {
                vec![root.to_string(), SYNTHETIC_FOREIGN_CONTEXT.to_string()]
            };
            (PlanKind::Foreign, chain)
        } else {
            let tag = context.tag.as_str();
            if row_group {
                (
                    PlanKind::RowGroup,
                    vec!["table".to_string(), tag.to_string()],
                )
            } else if tag == "script" {
                // Script-context fragments tokenize as script data
                // with no appropriate end tag (the context element is
                // not a start tag), so </script> is text. A <plaintext>
                // wrapper consumes to EOF as raw text and reproduces
                // that shape without the wrapper setting last-start-tag.
                (PlanKind::Context, vec!["plaintext".to_string()])
            } else if tag == "html" {
                (PlanKind::Html, vec!["html".to_string()])
            } else if is_element_wrapper(tag) {
                (PlanKind::Context, vec![tag.to_string()])
            } else if let Some((_, ancestors)) = TABLE_CHAINS
                .iter()
                .find(|(name, _)| *name == tag)
                .filter(|_| !BODY_WRAPPER_CONTEXTS.contains(&tag))
            {
                let chain = ancestors.iter().map(|s| s.to_string()).collect();
                (PlanKind::Table, chain)
            } else {
                (PlanKind::Context, vec!["body".to_string()])
            }
        };
        Plan {
            context,
            source: source.to_string(),
            kind,
            chain,
        }
    }

    fn wrapper(&self, data: &str, token: &str) -> String {
        let mut out = String::with_capacity(data.len() + self.chain.len() * 64);
        if self.kind == PlanKind::Foreign {
            out.push_str("<body>");
        }
        for (index, tag) in self.chain.iter().enumerate() {
            out.push('<');
            out.push_str(tag);
            out.push(' ');
            out.push_str(MARKER_ATTR);
            out.push_str("=\"");
            out.push_str(token);
            out.push('-');
            out.push_str(&index.to_string());
            out.push('"');
            if self.kind == PlanKind::Foreign && self.chain.len() == 1 && index == 0 {
                out.push(' ');
                out.push_str(FCTX_ROOT_ATTR);
                out.push_str("=\"1\"");
            }
            out.push('>');
        }
        out.push_str(data);
        out
    }
}

/// True when a source test data contains a row/cell start tag.
fn has_row_token(data: &str) -> bool {
    tokenize(data).iter().any(|tok| {
        tag_parts(tok)
            .map(|(closing, name)| !closing && matches!(name.as_str(), "tr" | "td" | "th"))
            .unwrap_or(false)
    })
}

/// Parses an HTML fragment under the given context.
pub(crate) fn parse(
    html: &[u8],
    context_tag: &str,
    opts: &HtmlParseOptions,
) -> Result<HtmlFragment> {
    let source = std::str::from_utf8(html).map_err(|_| Error::Encoding)?;
    let context = HtmlFragmentContext::parse(context_tag)?;
    let plan = Plan::new(context, source);
    let data = filter_fragment_data(&plan);
    let token = marker_token(source);
    let wrapped = plan.wrapper(&data, &token);
    let doc = leptris_engine::parse_html(wrapped.as_bytes(), opts)?;
    let nodes = extract(&plan, &doc, &token);
    finish_fragment(doc, nodes)
}

/// Context-specific token filtering that reproduces the fragment
/// algorithm's "context element is not on the stack" rule for tokens
/// that would otherwise close or mutate the wrapper element.
fn filter_fragment_data(plan: &Plan) -> String {
    if !plan.context.html() {
        return plan.source.clone();
    }
    match plan.kind {
        PlanKind::RowGroup => filter_tbody_rows(&plan.source),
        PlanKind::Table => match plan.context.tag.as_str() {
            "table" => filter_table_context(&plan.source),
            "tr" => filter_tr_context(&plan.source),
            "colgroup" => filter_colgroup(&plan.source),
            "frameset" => filter_frameset_context(&plan.source),
            _ => plan.source.clone(),
        },
        _ => match plan.context.tag.as_str() {
            "table" => filter_table_context(&plan.source),
            "tr" => filter_tr_context(&plan.source),
            "colgroup" => filter_colgroup(&plan.source),
            "frameset" => filter_frameset_context(&plan.source),
            "select" => filter_select_context(&plan.source),
            _ => plan.source.clone(),
        },
    }
}

fn tokenize(data: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = data.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        if bytes[i] == b'<' {
            let rest = &data[i..];
            if let Some(inner) = rest.strip_prefix("<!--") {
                let end = inner.find("-->").map(|p| i + 4 + p + 3).unwrap_or(len);
                out.push(&data[i..end]);
                i = end;
                continue;
            }
            if let Some(inner) = rest.strip_prefix("<![CDATA[") {
                let end = inner.find("]]>").map(|p| i + 9 + p + 3).unwrap_or(len);
                out.push(&data[i..end]);
                i = end;
                continue;
            }
            if rest.starts_with("<!") || is_tag_open(bytes, i) {
                if let Some(p) = rest.find('>') {
                    let end = i + p + 1;
                    out.push(&data[i..end]);
                    i = end;
                    continue;
                }
            }
        }
        let step = data[i..].chars().next().map_or(1, char::len_utf8);
        let next = data[i + step..]
            .find('<')
            .map(|p| i + step + p)
            .unwrap_or(len);
        out.push(&data[i..next]);
        i = next;
    }
    out
}

fn is_tag_open(bytes: &[u8], i: usize) -> bool {
    let n = bytes.len();
    i + 1 < n
        && (bytes[i + 1].is_ascii_alphabetic()
            || (bytes[i + 1] == b'/' && i + 2 < n && bytes[i + 2].is_ascii_alphabetic()))
}

fn tag_parts(token: &str) -> Option<(bool, String)> {
    if !token.starts_with('<') || !token.ends_with('>') {
        return None;
    }
    let inner = &token[1..token.len() - 1];
    let (closing, rest) = match inner.strip_prefix('/') {
        Some(r) => (true, r),
        None => (false, inner),
    };
    let mut chars = rest.chars();
    let first = chars.next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    let name: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '-' | '_'))
        .collect();
    Some((closing, name.to_ascii_lowercase()))
}

fn filter_tbody_rows(data: &str) -> String {
    let mut depth = 0usize;
    let mut out = String::new();
    for tok in tokenize(data) {
        let parts = tag_parts(tok);
        if let Some((closing, name)) = &parts {
            if name == "table" {
                if *closing {
                    if depth == 0 {
                        continue;
                    }
                    depth -= 1;
                } else {
                    depth += 1;
                }
            } else if !*closing
                && matches!(
                    name.as_str(),
                    "caption" | "col" | "colgroup" | "tbody" | "thead" | "tfoot"
                )
            {
                continue;
            }
        }
        out.push_str(tok);
    }
    out
}

fn filter_colgroup(data: &str) -> String {
    let mut out = String::new();
    for tok in tokenize(data) {
        if tok.starts_with("<!--") || tok.starts_with("<![CDATA[") || tok.starts_with("<!") {
            out.push_str(tok);
            continue;
        }
        if let Some((closing, name)) = tag_parts(tok) {
            if !closing && name == "col" {
                out.push_str(tok);
            }
        } else if tok
            .chars()
            .all(|c| matches!(c, '\t' | '\n' | '\x0C' | '\r' | ' '))
        {
            out.push_str(tok);
        }
    }
    out
}

fn filter_table_context(data: &str) -> String {
    let mut depth = 0usize;
    let mut out = String::new();
    for tok in tokenize(data) {
        if let Some((closing, name)) = tag_parts(tok) {
            if name == "table" {
                if closing {
                    if depth == 0 {
                        continue;
                    }
                    depth -= 1;
                } else if depth == 0 {
                    continue;
                } else {
                    depth += 1;
                }
            }
        }
        out.push_str(tok);
    }
    out
}

fn filter_tr_context(data: &str) -> String {
    let mut depth = 0usize;
    let mut out = String::new();
    for tok in tokenize(data) {
        if let Some((closing, name)) = tag_parts(tok) {
            if name == "table" {
                if closing {
                    if depth == 0 {
                        continue;
                    }
                    depth -= 1;
                } else {
                    depth += 1;
                }
            }
        }
        out.push_str(tok);
    }
    out
}

fn filter_frameset_context(data: &str) -> String {
    let mut depth = 0usize;
    let mut out = String::new();
    for tok in tokenize(data) {
        if let Some((closing, name)) = tag_parts(tok) {
            if name == "frameset" {
                if closing {
                    if depth == 0 {
                        continue;
                    }
                    depth -= 1;
                } else {
                    depth += 1;
                }
            }
        }
        out.push_str(tok);
    }
    out
}

fn filter_select_context(data: &str) -> String {
    let mut out = String::new();
    for tok in tokenize(data) {
        if let Some((closing, name)) = tag_parts(tok) {
            if !closing && name == "input" {
                continue;
            }
        }
        out.push_str(tok);
    }
    out
}

fn marker_token(data: &str) -> String {
    let mut hasher = DefaultHasher::new();
    data.hash(&mut hasher);
    format!("m{:x}", hasher.finish())
}

fn finish_fragment(mut doc: Document, nodes: Vec<NodeId>) -> Result<HtmlFragment> {
    let nodes = coalesce_nodes(&mut doc, nodes);
    let container = doc.create_element(QName::local("moxml-html-fragment"))?;
    doc.set_root(container)?;
    for node in &nodes {
        doc.append_child(container, *node)?;
    }
    Ok(HtmlFragment::new(Fragment::from_parts(
        doc, container, nodes,
    )))
}

fn extract(plan: &Plan, doc: &Document, token: &str) -> Vec<NodeId> {
    match plan.kind {
        PlanKind::Html => extract_html_root(doc, token),
        PlanKind::Table => extract_table(plan, doc, token),
        PlanKind::Foreign => extract_foreign(plan, doc, token),
        PlanKind::RowGroup => extract_row_group(doc, token),
        PlanKind::Context => {
            let marker = format!("{token}-{}", plan.chain.len() - 1);
            find_marker(doc, &marker)
                .map(|element| element_children(doc, element))
                .unwrap_or_default()
        }
    }
}

fn extract_row_group(doc: &Document, token: &str) -> Vec<NodeId> {
    let Some(outer) = find_marker(doc, &format!("{token}-0")) else {
        return Vec::new();
    };
    if find_marker(doc, &format!("{token}-1")).is_none() {
        return Vec::new();
    }
    let mut rows = Vec::new();
    for child in element_children(doc, outer) {
        if !html_element(doc, child) {
            continue;
        }
        let name = element_name(doc, child).unwrap_or_default();
        if matches!(name.as_str(), "tbody" | "thead" | "tfoot") {
            rows.extend(element_children(doc, child));
        }
    }
    let mut result = foster_siblings(doc, outer);
    result.extend(rows);
    result
}

fn extract_html_root(doc: &Document, token: &str) -> Vec<NodeId> {
    let marker = format!("{token}-0");
    let Some(root) = find_marker(doc, &marker) else {
        return Vec::new();
    };
    if root == doc.root() {
        let mut nodes = Vec::new();
        nodes.extend(doc.prolog().iter().copied());
        nodes.extend(element_children(doc, root));
        nodes.extend(doc.epilog().iter().copied());
        nodes
    } else {
        element_children(doc, root)
    }
}

fn extract_table(plan: &Plan, doc: &Document, token: &str) -> Vec<NodeId> {
    let Some(outer) = find_marker(doc, &format!("{token}-0")) else {
        return Vec::new();
    };
    let context_marker = format!("{token}-{}", plan.chain.len() - 1);
    let Some(context_element) = find_marker(doc, &context_marker) else {
        return Vec::new();
    };
    let mut result = foster_siblings(doc, outer);
    result.extend(element_children(doc, context_element));
    if plan.context.tag == "tr" {
        result.extend(lifted_cells(doc, outer, context_element));
    }
    result
}

/// Nodes the tree builder inserted next to the table wrapper (foster
/// parenting inserts before the table in its parent).
fn foster_siblings(doc: &Document, outer: NodeId) -> Vec<NodeId> {
    let Ok(Some(parent)) = doc.parent(outer) else {
        return Vec::new();
    };
    element_children(doc, parent)
        .into_iter()
        .filter(|child| *child != outer)
        .collect()
}

/// In the fragment algorithm a row context is not on the stack: cell
/// tokens insert into the fragment root, while the document wrapper
/// nests them in an implied row/table-body. Lift HTML cells outside
/// the context element to the fragment top level.
fn lifted_cells(doc: &Document, outer: NodeId, context_element: NodeId) -> Vec<NodeId> {
    let mut descendants = Vec::new();
    each_descendant(doc, outer, &mut descendants);
    let mut cells = Vec::new();
    for node in descendants {
        if !html_element(doc, node) {
            continue;
        }
        let name = element_name(doc, node).unwrap_or_default();
        if name != "td" && name != "th" {
            continue;
        }
        if descendant_of(doc, node, context_element) {
            continue;
        }
        cells.push(node);
    }
    prune_nested(doc, cells)
}

fn extract_foreign(plan: &Plan, doc: &Document, token: &str) -> Vec<NodeId> {
    let Some(outer) = find_marker(doc, &format!("{token}-0")) else {
        return Vec::new();
    };
    let children = if plan.chain.len() == 1 {
        element_children(doc, outer)
    } else {
        let Some(context_element) = find_marker(doc, &format!("{token}-1")) else {
            return Vec::new();
        };
        replace_in_list(
            element_children(doc, outer),
            context_element,
            &element_children(doc, context_element),
        )
    };
    replace_outer(doc, outer, children)
}

fn replace_in_list(list: Vec<NodeId>, target: NodeId, replacement: &[NodeId]) -> Vec<NodeId> {
    let mut nodes = Vec::with_capacity(list.len());
    for child in list {
        if child == target {
            nodes.extend_from_slice(replacement);
        } else {
            nodes.push(child);
        }
    }
    nodes
}

/// Replaces the outer namespace wrapper by its children in the
/// document tree, so breakout nodes that escaped the foreign wrapper
/// stay as fragment siblings and the wrapper scaffolding
/// (html/head/body) is dropped.
fn replace_outer(doc: &Document, outer: NodeId, children: Vec<NodeId>) -> Vec<NodeId> {
    let nodes = match doc.parent(outer) {
        Ok(Some(parent)) => replace_in_list(element_children(doc, parent), outer, &children),
        _ => children,
    };
    nodes
        .into_iter()
        .filter(|node| !html_scaffolding(doc, *node))
        .collect()
}

fn html_scaffolding(doc: &Document, id: NodeId) -> bool {
    if !html_element(doc, id) {
        return false;
    }
    element_name(doc, id)
        .map(|name| HTML_SCAFFOLDING.contains(&name.as_str()))
        .unwrap_or(false)
}

fn find_marker(doc: &Document, marker: &str) -> Option<NodeId> {
    let mut stack: Vec<NodeId> = Vec::new();
    stack.extend(doc.epilog().iter().rev().copied());
    stack.push(doc.root());
    stack.extend(doc.prolog().iter().rev().copied());
    while let Some(id) = stack.pop() {
        if marker_matches(doc, id, marker) {
            return Some(id);
        }
        if matches!(doc.nodes.get(id.0), Some(Node::Element(_))) {
            for child in element_children(doc, id).into_iter().rev() {
                stack.push(child);
            }
        }
    }
    None
}

fn marker_matches(doc: &Document, id: NodeId, marker: &str) -> bool {
    let Some(Node::Element(element)) = doc.nodes.get(id.0) else {
        return false;
    };
    element
        .attributes
        .iter()
        .any(|attr| attr.name.local == MARKER_ATTR && attr.value == marker)
}

fn each_descendant(doc: &Document, id: NodeId, out: &mut Vec<NodeId>) {
    for child in element_children(doc, id) {
        if matches!(doc.nodes.get(child.0), Some(Node::Element(_))) {
            out.push(child);
            each_descendant(doc, child, out);
        }
    }
}

fn prune_nested(doc: &Document, nodes: Vec<NodeId>) -> Vec<NodeId> {
    let mut result: Vec<NodeId> = Vec::new();
    for node in nodes {
        if result.iter().any(|kept| descendant_of(doc, node, *kept)) {
            continue;
        }
        result.push(node);
    }
    result
}

fn descendant_of(doc: &Document, node: NodeId, ancestor: NodeId) -> bool {
    let mut current = doc.parent(node).ok().flatten();
    while let Some(parent) = current {
        if parent == ancestor {
            return true;
        }
        current = doc.parent(parent).ok().flatten();
    }
    false
}

fn element_name(doc: &Document, id: NodeId) -> Option<String> {
    match doc.nodes.get(id.0) {
        Some(Node::Element(element)) => Some(element.name.local.to_ascii_lowercase()),
        _ => None,
    }
}

fn html_element(doc: &Document, id: NodeId) -> bool {
    matches!(doc.nodes.get(id.0), Some(Node::Element(element)) if element.name.namespace.is_none())
}
