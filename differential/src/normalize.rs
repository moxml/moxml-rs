//! Normalized XPath result values: the shape both moxml and the libxml2
//! oracle are reduced to before comparison.
//!
//! Node-set entries carry a document-order identity path in Clark
//! notation (`/{urn:a}root[1]/{urn:p}child[1]/@{urn:p}x`), the node
//! kind, its name and its string value. Scalars compare by type and
//! value (numbers normalized through `NaN` / `Infinity` sentinels in
//! the JSON bridge).

use moxml::document::{Document, NodeId, NodeKind, QName};
use moxml::xpath::{XPathNode, XPathNodeKind, XPathValue};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq)]
pub struct NormalizedNode {
    pub kind: String,
    pub path: String,
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum NormalizedXPath {
    NodeSet(Vec<NormalizedNode>),
    Boolean(bool),
    Number(f64),
    String(String),
}

/// Clark notation: `{uri}local` when the name is in a namespace, else
/// `local` — the same spelling lxml uses for tags and attribute keys.
pub fn clark_qname(qname: &QName) -> String {
    match &qname.namespace {
        Some(uri) if !uri.is_empty() => format!("{{{}}}", uri) + &qname.local,
        _ => qname.local.clone(),
    }
}

/// Decodes the oracle's JSON result shape.
pub fn from_json(value: &Value) -> Result<NormalizedXPath, String> {
    let kind = value
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| "xpath result missing type".to_string())?;
    match kind {
        "boolean" => Ok(NormalizedXPath::Boolean(
            value
                .get("value")
                .and_then(Value::as_bool)
                .ok_or_else(|| "boolean result missing value".to_string())?,
        )),
        "number" => {
            let raw = value
                .get("value")
                .and_then(Value::as_str)
                .ok_or_else(|| "number result missing value".to_string())?;
            Ok(NormalizedXPath::Number(parse_number(raw)?))
        }
        "string" => Ok(NormalizedXPath::String(
            value
                .get("value")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        )),
        "nodeset" => {
            let nodes = value
                .get("nodes")
                .and_then(Value::as_array)
                .ok_or_else(|| "nodeset result missing nodes".to_string())?;
            let mut out = Vec::with_capacity(nodes.len());
            for node in nodes {
                out.push(NormalizedNode {
                    kind: node
                        .get("kind")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    path: node
                        .get("path")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    name: node
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    value: node
                        .get("value")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                });
            }
            Ok(NormalizedXPath::NodeSet(out))
        }
        other => Err(format!("unknown xpath result type '{other}'")),
    }
}

fn parse_number(text: &str) -> Result<f64, String> {
    match text {
        "NaN" | "nan" => Ok(f64::NAN),
        "Infinity" | "inf" => Ok(f64::INFINITY),
        "-Infinity" | "-inf" => Ok(f64::NEG_INFINITY),
        other => other
            .parse::<f64>()
            .map_err(|_| format!("invalid xpath number '{other}'")),
    }
}

/// XPath value equality: numbers compare bit-for-bit with NaN equal to
/// NaN (both engines returned "not a number"); everything else compares
/// structurally.
pub fn equal(left: &NormalizedXPath, right: &NormalizedXPath) -> bool {
    match (left, right) {
        (NormalizedXPath::Boolean(a), NormalizedXPath::Boolean(b)) => a == b,
        (NormalizedXPath::Number(a), NormalizedXPath::Number(b)) => {
            (a.is_nan() && b.is_nan()) || a == b
        }
        (NormalizedXPath::String(a), NormalizedXPath::String(b)) => a == b,
        (NormalizedXPath::NodeSet(a), NormalizedXPath::NodeSet(b)) => a == b,
        _ => false,
    }
}

/// A compact type-tagged description used in mismatch reports.
pub fn describe(value: &NormalizedXPath) -> String {
    let text = match value {
        NormalizedXPath::Boolean(b) => format!("boolean({b})"),
        NormalizedXPath::Number(n) => format!("number({n})"),
        NormalizedXPath::String(s) => format!("string({:?})", truncate(s, 60)),
        NormalizedXPath::NodeSet(nodes) => {
            let listed: Vec<String> = nodes
                .iter()
                .take(4)
                .map(|n| format!("{}={:?}", n.path, truncate(&n.value, 24)))
                .collect();
            let suffix = if nodes.len() > 4 { ", ..." } else { "" };
            format!(
                "nodeset({}: [{}]{})",
                nodes.len(),
                listed.join(", "),
                suffix
            )
        }
    };
    truncate(&text, 240)
}

fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let t: String = text.chars().take(max).collect();
    format!("{t}...")
}

/// Reduces an moxml XPath result to the oracle's normalized shape.
pub fn normalize_moxml(doc: &Document, value: &XPathValue) -> NormalizedXPath {
    match value {
        XPathValue::Boolean(b) => NormalizedXPath::Boolean(*b),
        XPathValue::Number(n) => NormalizedXPath::Number(*n),
        XPathValue::String(s) => NormalizedXPath::String(s.clone()),
        XPathValue::NodeSet(nodes) => {
            NormalizedXPath::NodeSet(nodes.iter().map(|n| normalize_node(doc, n)).collect())
        }
    }
}

fn normalize_node(doc: &Document, node: &XPathNode) -> NormalizedNode {
    let arena_kind = node.node.and_then(|id| doc.node_kind(id).ok());
    let kind = match node.kind {
        XPathNodeKind::Element => "element",
        XPathNodeKind::Attribute => "attribute",
        XPathNodeKind::Namespace => "namespace",
        XPathNodeKind::Text => "text",
        XPathNodeKind::Other => match arena_kind {
            Some(NodeKind::Comment) => "comment",
            Some(NodeKind::ProcessingInstruction) => "pi",
            Some(NodeKind::Text) | Some(NodeKind::CData) => "text",
            Some(NodeKind::EntityReference) => "entity",
            _ => "other",
        },
    };
    match kind {
        "element" => {
            let id = node.node;
            let path = id
                .and_then(|id| element_path(doc, id))
                .unwrap_or_else(|| "/".to_string());
            let name = id
                .and_then(|id| doc.name(id).ok().map(clark_qname))
                .unwrap_or_else(|| node.name.clone().unwrap_or_default());
            let value = node
                .value
                .clone()
                .or_else(|| id.and_then(|id| doc.descendant_text(id).ok()))
                .unwrap_or_default();
            NormalizedNode {
                kind: kind.to_string(),
                path,
                name,
                value,
            }
        }
        "attribute" => {
            let owner = node.owner.or(node.node);
            let base = owner
                .and_then(|id| element_path(doc, id))
                .unwrap_or_else(|| "/".to_string());
            let name = attribute_clark(doc, owner, node.name.as_deref());
            let path = format!("{base}/@{name}");
            let value = node
                .value
                .clone()
                .or_else(|| {
                    owner.and_then(|oid| {
                        doc.attributes(oid).ok().and_then(|attrs| {
                            attrs
                                .iter()
                                .find(|a| clark_qname(&a.name) == name)
                                .map(|a| a.value.clone())
                        })
                    })
                })
                .unwrap_or_default();
            NormalizedNode {
                kind: kind.to_string(),
                path,
                name,
                value,
            }
        }
        "namespace" => {
            let owner = node.owner.or(node.node);
            let base = owner
                .and_then(|id| element_path(doc, id))
                .unwrap_or_else(|| "/".to_string());
            let prefix = node.name.clone().unwrap_or_default();
            NormalizedNode {
                kind: kind.to_string(),
                path: format!("{base}/namespace::{prefix}"),
                name: prefix,
                value: node.value.clone().unwrap_or_default(),
            }
        }
        "text" | "comment" | "pi" => {
            let id = node.node;
            let parent = id.and_then(|id| doc.parent(id).ok().flatten());
            let base = parent
                .and_then(|pid| element_path(doc, pid))
                .unwrap_or_else(|| "/".to_string());
            let (name, path) = match kind {
                "comment" => (String::new(), format!("{base}/comment()")),
                "pi" => {
                    let target = node
                        .name
                        .clone()
                        .or_else(|| id.and_then(|id| doc.node_name(id).ok()))
                        .unwrap_or_default();
                    (
                        target.clone(),
                        format!("{base}/processing-instruction({target})"),
                    )
                }
                _ => (String::new(), format!("{base}/text()")),
            };
            let value = node
                .value
                .clone()
                .or_else(|| id.and_then(|id| doc.content(id).ok()))
                .unwrap_or_default();
            NormalizedNode {
                kind: kind.to_string(),
                path,
                name,
                value,
            }
        }
        other => NormalizedNode {
            kind: other.to_string(),
            path: String::new(),
            name: node.name.clone().unwrap_or_default(),
            value: node.value.clone().unwrap_or_default(),
        },
    }
}

fn attribute_clark(doc: &Document, owner: Option<NodeId>, name: Option<&str>) -> String {
    let wanted = name.unwrap_or("");
    if let Some(owner) = owner {
        if let Ok(attrs) = doc.attributes(owner) {
            for attr in attrs {
                let clark = clark_qname(&attr.name);
                if clark == wanted || attr.name.qualified() == wanted || attr.name.local == wanted {
                    return clark;
                }
            }
        }
    }
    wanted.to_string()
}

fn element_path(doc: &Document, id: NodeId) -> Option<String> {
    let mut parts = Vec::new();
    let mut current = Some(id);
    while let Some(node) = current {
        if doc.node_kind(node).ok()? == NodeKind::Element {
            let clark = clark_qname(doc.name(node).ok()?);
            let mut index = 1;
            let mut sibling = doc.previous_sibling(node).ok()?;
            while let Some(sib) = sibling {
                if doc.node_kind(sib).ok()? == NodeKind::Element
                    && clark_qname(doc.name(sib).ok()?) == clark
                {
                    index += 1;
                }
                sibling = doc.previous_sibling(sib).ok()?;
            }
            parts.push(format!("{clark}[{index}]"));
        }
        current = doc.parent(node).ok()?;
    }
    parts.reverse();
    Some(format!("/{}", parts.join("/")))
}
