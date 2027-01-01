//! Bounded XPointer evaluator for the XInclude 1.0 `xpointer`
//! attribute (mirrors `Moxml::XInclude::XPointer`).
//!
//! Supported schemes:
//!
//! * `element()` — child sequence `element(/1/2)` and ID-rooted
//!   `element(id/1)` (XML/XPointer element() scheme)
//! * `xpointer()` — XPointer framework full pointers, including leading
//!   `xmlns()` pointer parts and an XPath expression
//!   (`xpointer(/root/item)`, `xmlns(p=urn:p)xpointer(//p:x)`)
//! * `xpath()` — the same XPath subset under the `xpath()` scheme name
//!
//! Evaluation failures raise an [`XPointerError`], which the XInclude
//! processor reports as a resource error (enabling `xi:fallback`).

use std::collections::{HashMap, HashSet};
use std::fmt;

use crate::document::{Document, NodeId, NodeKind};
use crate::xpath::{evaluate as xpath_evaluate, XPathNodeKind, XPathValue};

/// A selected XPointer target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XPointerNode {
    /// A real node in the evaluated document.
    Node(NodeId),
    /// An attribute node (fatal for XInclude).
    Attribute,
    /// A namespace node (fatal for XInclude).
    Namespace,
}

impl XPointerNode {
    /// The node handle for a real node selection.
    pub fn node(self) -> Option<NodeId> {
        match self {
            XPointerNode::Node(id) => Some(id),
            _ => None,
        }
    }
}

/// An XPointer parse or evaluation failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XPointerError {
    message: String,
}

impl XPointerError {
    fn new(message: impl Into<String>) -> XPointerError {
        XPointerError {
            message: message.into(),
        }
    }

    /// The diagnostic message.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for XPointerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for XPointerError {}

/// An XPointer evaluator bound to one acquired document.
pub struct XPointer<'a> {
    document: &'a Document,
}

impl<'a> XPointer<'a> {
    /// Builds an evaluator over `document`.
    pub fn new(document: &'a Document) -> XPointer<'a> {
        XPointer { document }
    }

    /// Evaluates `pointer` and returns the selected nodes in document
    /// order, deduplicated.
    pub fn evaluate(&self, pointer: &str) -> Result<Vec<XPointerNode>, XPointerError> {
        let text = pointer;
        if text.trim().is_empty() {
            return Err(XPointerError::new("empty XPointer"));
        }
        let parts = parse_pointer_parts(text)?;
        if parts.is_empty() {
            return Err(XPointerError::new(format!(
                "malformed XPointer: {pointer:?}"
            )));
        }
        let mut namespaces: HashMap<String, String> = HashMap::new();
        for (scheme, data) in &parts {
            if scheme == "xmlns" {
                let (prefix, uri) = parse_xmlns(data)?;
                namespaces.insert(prefix, uri);
            }
        }
        let mut results: Vec<XPointerNode> = Vec::new();
        let mut selected = false;
        for (scheme, data) in &parts {
            if scheme == "xmlns" {
                continue;
            }
            selected = true;
            results.extend(self.evaluate_part(scheme, data, &namespaces)?);
        }
        if !selected {
            return Err(XPointerError::new("XPointer has no pointer part"));
        }
        Ok(dedupe(results))
    }

    fn evaluate_part(
        &self,
        scheme: &str,
        data: &str,
        namespaces: &HashMap<String, String>,
    ) -> Result<Vec<XPointerNode>, XPointerError> {
        match scheme {
            "element" => self.evaluate_element(data),
            "xpointer" | "xpath" => self.evaluate_xpath(data, namespaces),
            other => Err(XPointerError::new(format!(
                "unsupported XPointer scheme '{other}'"
            ))),
        }
    }

    fn evaluate_element(&self, data: &str) -> Result<Vec<XPointerNode>, XPointerError> {
        let path = data.trim();
        if path.is_empty() {
            return Err(XPointerError::new("empty element() pointer"));
        }
        if path == "/" {
            return Err(XPointerError::new("element() must start with an id or '/'"));
        }
        let (mut current, components): (Option<NodeId>, Vec<&str>) = if let Some(rest) =
            path.strip_prefix('/')
        {
            (None, rest.split('/').collect())
        } else {
            let mut parts = path.split('/');
            let first = parts.next().unwrap_or("");
            let found = find_by_id(self.document, first)
                .ok_or_else(|| XPointerError::new(format!("element() id '{first}' not found")))?;
            (Some(found), parts.collect())
        };
        for component in components {
            let index = child_sequence_index(component)?;
            current = Some(nth_element_child(self.document, current, index)?);
        }
        Ok(vec![XPointerNode::Node(
            current.expect("element() always selects a node"),
        )])
    }

    fn evaluate_xpath(
        &self,
        expression: &str,
        namespaces: &HashMap<String, String>,
    ) -> Result<Vec<XPointerNode>, XPointerError> {
        let expr = expression.trim();
        if expr.is_empty() {
            return Err(XPointerError::new("empty XPointer expression"));
        }
        if expr == "/" {
            return Ok(vec![XPointerNode::Node(self.document.root())]);
        }
        if let Some(id) = parse_id_function(expr) {
            let found = find_by_id(self.document, id).ok_or_else(|| {
                XPointerError::new(format!("id('{id}') did not match an element"))
            })?;
            return Ok(vec![XPointerNode::Node(found)]);
        }
        let result = xpath_evaluate(self.document, expr, namespaces)
            .map_err(|err| XPointerError::new(format!("XPointer evaluation failed: {err}")))?;
        match result {
            XPathValue::NodeSet(nodes) => {
                let mut out = Vec::new();
                for node in nodes {
                    match node.kind {
                        XPathNodeKind::Attribute => out.push(XPointerNode::Attribute),
                        XPathNodeKind::Namespace => out.push(XPointerNode::Namespace),
                        _ => match node.node {
                            Some(id) => out.push(XPointerNode::Node(id)),
                            None => {
                                return Err(XPointerError::new(
                                    "XPointer expression did not select nodes (atomic result)",
                                ));
                            }
                        },
                    }
                }
                Ok(out)
            }
            _ => Err(XPointerError::new(
                "XPointer expression did not select nodes",
            )),
        }
    }
}

/// Evaluates `pointer` against `document` (the free-function form).
pub fn evaluate(document: &Document, pointer: &str) -> Result<Vec<XPointerNode>, XPointerError> {
    XPointer::new(document).evaluate(pointer)
}

fn dedupe(nodes: Vec<XPointerNode>) -> Vec<XPointerNode> {
    let mut seen = HashSet::new();
    nodes
        .into_iter()
        .filter(|node| seen.insert(*node))
        .collect()
}

fn parse_pointer_parts(text: &str) -> Result<Vec<(String, String)>, XPointerError> {
    let chars: Vec<char> = text.chars().collect();
    let mut parts = Vec::new();
    let mut index = 0usize;
    let length = chars.len();
    while index < length {
        while index < length && is_whitespace(chars[index]) {
            index += 1;
        }
        if index >= length {
            break;
        }
        let start = index;
        while index < length && is_scheme_char(chars[index]) {
            index += 1;
        }
        let scheme: String = chars[start..index].iter().collect();
        if scheme.is_empty() {
            return Err(XPointerError::new("malformed XPointer pointer part"));
        }
        while index < length && is_whitespace(chars[index]) {
            index += 1;
        }
        if index >= length || chars[index] != '(' {
            return Err(XPointerError::new(format!(
                "expected '(' after XPointer scheme '{scheme}'"
            )));
        }
        index += 1;
        let data_start = index;
        let mut depth = 1usize;
        let mut quote: Option<char> = None;
        while index < length && depth > 0 {
            let ch = chars[index];
            if let Some(active) = quote {
                if ch == active {
                    quote = None;
                }
            } else if ch == '"' || ch == '\'' {
                quote = Some(ch);
            } else if ch == '(' {
                depth += 1;
            } else if ch == ')' {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            index += 1;
        }
        if depth != 0 {
            return Err(XPointerError::new("unterminated XPointer pointer part"));
        }
        let data: String = chars[data_start..index].iter().collect();
        parts.push((scheme, data.trim().to_string()));
        index += 1;
    }
    Ok(parts)
}

fn is_whitespace(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\r' | '\n')
}

fn is_scheme_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-')
}

fn parse_xmlns(data: &str) -> Result<(String, String), XPointerError> {
    let Some((prefix, uri)) = data.split_once('=') else {
        return Err(XPointerError::new("malformed xmlns() pointer part"));
    };
    let prefix = prefix.trim();
    let uri = uri.trim();
    if prefix.is_empty() || uri.is_empty() {
        return Err(XPointerError::new("malformed xmlns() pointer part"));
    }
    Ok((prefix.to_string(), uri.to_string()))
}

fn parse_id_function(expr: &str) -> Option<&str> {
    let after = expr.strip_prefix("id(")?;
    let inner = after.strip_suffix(')')?;
    let inner = inner.trim();
    let bytes = inner.as_bytes();
    if bytes.len() < 2 {
        return None;
    }
    let quote = bytes[0];
    if quote != b'\'' && quote != b'"' {
        return None;
    }
    if bytes[bytes.len() - 1] != quote {
        return None;
    }
    let id = &inner[1..inner.len() - 1];
    if id.contains(quote as char) {
        return None;
    }
    Some(id)
}

fn child_sequence_index(component: &str) -> Result<usize, XPointerError> {
    let bytes = component.as_bytes();
    let valid = !bytes.is_empty()
        && bytes[0].is_ascii_digit()
        && bytes[0] != b'0'
        && bytes.iter().all(|b| b.is_ascii_digit());
    if !valid {
        return Err(XPointerError::new(format!(
            "invalid element() child sequence step {component:?}"
        )));
    }
    component.parse::<usize>().map_err(|_| {
        XPointerError::new(format!(
            "invalid element() child sequence step {component:?}"
        ))
    })
}

fn nth_element_child(
    document: &Document,
    current: Option<NodeId>,
    one_based_index: usize,
) -> Result<NodeId, XPointerError> {
    let elements: Vec<NodeId> = match current {
        None => vec![document.root()],
        Some(node) => document.child_elements(node).unwrap_or_default(),
    };
    elements
        .get(one_based_index - 1)
        .copied()
        .ok_or_else(|| XPointerError::new(format!("element() step {one_based_index} out of range")))
}

fn find_by_id(document: &Document, id: &str) -> Option<NodeId> {
    let mut queue = std::collections::VecDeque::new();
    queue.push_back(document.root());
    while let Some(element) = queue.pop_front() {
        if document.node_kind(element).ok() != Some(NodeKind::Element) {
            continue;
        }
        if element_id(document, element).as_deref() == Some(id) {
            return Some(element);
        }
        for child in document.child_elements(element).unwrap_or_default() {
            queue.push_back(child);
        }
    }
    None
}

fn element_id(document: &Document, element: NodeId) -> Option<String> {
    for name in ["xml:id", "id", "ID"] {
        if let Ok(Some(attribute)) = document.attribute(element, name) {
            if !attribute.value.is_empty() {
                return Some(attribute.value);
            }
        }
    }
    None
}
