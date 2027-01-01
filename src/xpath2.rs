//! XPath 2.0 / 3.1 lane over the libleptris XPath 3.1 engine.
//!
//! The XPath 1.0 lane remains [`crate::xpath::evaluate`]. This module is
//! the opt-in XPath 2.0/3.1 lane mirroring moxml-ruby's
//! `Moxml::XPath2`: sequences, FLWOR (`for`/`let`), quantified and
//! conditional expressions, value/general/node comparisons, sequence
//! types and constructors, the 2.0 function library and the XPath 3.1
//! map/array/JSON expressions evaluated by the engine.
//!
//! ```
//! use moxml::document::Document;
//! use moxml::xpath2::{evaluate_sequence, XPath2Item};
//!
//! let doc = Document::parse(b"<r><a>1</a><a>2</a></r>").unwrap();
//! let items = evaluate_sequence(&doc, "for $a in //a return string($a)", &Default::default()).unwrap();
//! assert_eq!(items, vec![XPath2Item::String("1".into()), XPath2Item::String("2".into())]);
//! ```
//!
//! # Value model and engine boundary
//!
//! The engine evaluates the full XPath 3.1 grammar (including XPath 2.0
//! constructs). Its public result boundary however classifies a result
//! as nodeset / boolean / number / string:
//!
//! * Single atomic results keep their type: `Boolean`, `Number`,
//!   `String`.
//! * A sequence of atomic items is returned as synthetic text members
//!   whose type markers are stripped by the engine accessor, so sequence
//!   members surface as [`XPath2Item::String`] (their lexical value).
//! * A map is decoded from the engine's aggregate carrier (`\x03MAP`
//!   entries with `\x02key\x01value`, one-level escape/unescape for
//!   nested aggregates) into [`XPath2Item::Map`]; an array decodes from
//!   `\x03LST` into [`XPath2Item::Array`]. Leaf values inside carriers
//!   are decoded as strings unless a typed marker survived inside a
//!   sequence-valued entry. Sequence-valued map entries (the engine's
//!   `\x05` framing) are not decoded and surface as strings.
//! * Function items (`fn:name#arity`) are classified as
//!   `LEPTRIS_XPATH_FUNCTION` by the engine and not yet mapped by the
//!   base XPath reader; they return `Error::XPath` until the upstream
//!   typed-result API lands (tracked on moxml/moxml-rs#130).
//! * `XPathVersion::V20` / `V30` / `V31` are accepted for API parity
//!   with moxml-ruby; the engine evaluates the full 3.1 grammar for all
//!   three (version-specific rejection of newer constructs is an
//!   upstream engine API gap).
//!
//! External variables use [`XPathVariable`] (`Boolean`, `Number`,
//! `String`); sequence-valued variables and `current_datetime`
//! injection need the same upstream typed-result API.

use std::collections::HashMap;

use crate::document::{Document, NodeId, Result};
use crate::extension::ExtensionFunctions;
use crate::xpath::{
    evaluate as xpath_evaluate, evaluate_with_functions as xpath_evaluate_with_functions,
    evaluate_with_variables as xpath_evaluate_with_variables, XPathNode, XPathNodeKind, XPathValue,
    XPathVariable,
};

/// The default XPath version of this lane (matching moxml-ruby's
/// `Moxml::XPath2::DEFAULT_VERSION`).
pub const DEFAULT_VERSION: XPathVersion = XPathVersion::V31;

/// The XPath language level requested by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum XPathVersion {
    /// XPath 2.0.
    V20,
    /// XPath 3.0.
    V30,
    /// XPath 3.1 (default).
    #[default]
    V31,
}

impl XPathVersion {
    /// Parses `2.0`, `3.0`, `3.1` (or `2`/`3`).
    pub fn parse(value: &str) -> Option<XPathVersion> {
        match value.trim() {
            "2" | "2.0" => Some(XPathVersion::V20),
            "3" | "3.0" | "3.1" => {
                if value.trim() == "3.0" || value.trim() == "3" {
                    Some(XPathVersion::V30)
                } else {
                    Some(XPathVersion::V31)
                }
            }
            _ => None,
        }
    }

    /// The numeric spelling (`2.0`, `3.0`, `3.1`).
    pub fn as_str(self) -> &'static str {
        match self {
            XPathVersion::V20 => "2.0",
            XPathVersion::V30 => "3.0",
            XPathVersion::V31 => "3.1",
        }
    }
}

/// One item of an XPath 2.0/3.1 result sequence.
#[derive(Debug, Clone, PartialEq)]
pub enum XPath2Item {
    /// A real document node (element/text/comment/PI) or a synthetic
    /// attribute/namespace node (`XPathNode.kind == Attribute` /
    /// `Namespace`, with `owner` set).
    Node(XPathNode),
    /// A string / untypedAtomic / anyURI (or a sequence member whose
    /// engine boundary type was erased).
    String(String),
    /// An `xs:double` / `xs:float` / `xs:numeric` value.
    Number(f64),
    /// An `xs:boolean` value.
    Boolean(bool),
    /// An XPath 3.1 map (insertion order preserved).
    Map(Vec<(String, XPath2Item)>),
    /// An XPath 3.1 array.
    Array(Vec<XPath2Item>),
}

impl XPath2Item {
    /// The engine node, when this item is a node.
    pub fn node(&self) -> Option<&XPathNode> {
        match self {
            XPath2Item::Node(node) => Some(node),
            _ => None,
        }
    }

    /// The arena node handle, when this item is a real node.
    pub fn node_id(&self) -> Option<NodeId> {
        match self {
            XPath2Item::Node(node) => node.node,
            _ => None,
        }
    }

    /// The string value of a string item.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            XPath2Item::String(value) => Some(value),
            _ => None,
        }
    }

    /// The numeric value of a number item.
    pub fn as_number(&self) -> Option<f64> {
        match self {
            XPath2Item::Number(value) => Some(*value),
            _ => None,
        }
    }

    /// The boolean value of a boolean item.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            XPath2Item::Boolean(value) => Some(*value),
            _ => None,
        }
    }
}

/// The ergonomic XPath 2.0/3.1 result: nil/empty, a single item, or a
/// sequence (matching moxml-ruby's `XPath2.evaluate` shape, where an
/// empty sequence is `nil`, one item is the item, and several items are
/// an Array).
#[derive(Debug, Clone, PartialEq)]
pub enum XPath2Result {
    /// The empty sequence `()`.
    Empty,
    /// A one-item sequence.
    Item(XPath2Item),
    /// A sequence of two or more items.
    Sequence(Vec<XPath2Item>),
}

impl XPath2Result {
    /// The items as a vector (`[]` for empty, one element for `Item`).
    pub fn into_sequence(self) -> Vec<XPath2Item> {
        match self {
            XPath2Result::Empty => Vec::new(),
            XPath2Result::Item(item) => vec![item],
            XPath2Result::Sequence(items) => items,
        }
    }

    /// The number of items.
    pub fn len(&self) -> usize {
        match self {
            XPath2Result::Empty => 0,
            XPath2Result::Item(_) => 1,
            XPath2Result::Sequence(items) => items.len(),
        }
    }

    /// True for the empty sequence.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The single item, when the result has exactly one item.
    pub fn item(&self) -> Option<&XPath2Item> {
        match self {
            XPath2Result::Item(item) => Some(item),
            _ => None,
        }
    }
}

/// Options for an XPath 2.0/3.1 evaluation.
#[derive(Debug, Clone, Default)]
pub struct XPath2Options {
    context: Option<NodeId>,
    variables: HashMap<String, XPathVariable>,
    functions: Option<ExtensionFunctions>,
    version: XPathVersion,
}

impl XPath2Options {
    /// Default options: document root context, no variables, version 3.1.
    pub fn new() -> XPath2Options {
        XPath2Options::default()
    }

    /// Sets the context node (default: the document node).
    pub fn with_context(mut self, node: NodeId) -> XPath2Options {
        self.context = Some(node);
        self
    }

    /// Binds an external variable.
    pub fn with_variable(mut self, name: impl Into<String>, value: XPathVariable) -> XPath2Options {
        self.variables.insert(name.into(), value);
        self
    }

    /// Sets all external variables.
    pub fn with_variables(mut self, variables: &HashMap<String, XPathVariable>) -> XPath2Options {
        self.variables = variables.clone();
        self
    }

    /// Registers custom extension functions for this evaluation.
    pub fn with_functions(mut self, functions: ExtensionFunctions) -> XPath2Options {
        self.functions = Some(functions);
        self
    }

    /// Selects the language level (2.0 / 3.0 / 3.1).
    pub fn with_version(mut self, version: XPathVersion) -> XPath2Options {
        self.version = version;
        self
    }

    /// The selected language level.
    pub fn version(&self) -> XPathVersion {
        self.version
    }
}

/// Evaluates an XPath 2.0/3.1 expression against the document root and
/// returns the ergonomic result (`Empty`, `Item` or `Sequence`).
pub fn evaluate(
    doc: &Document,
    expression: &str,
    namespaces: &HashMap<String, String>,
) -> Result<XPath2Result> {
    evaluate_with_options(doc, expression, namespaces, &XPath2Options::new())
}

/// Evaluates an XPath 2.0/3.1 expression with `node` as the context
/// item.
pub fn evaluate_from(
    doc: &Document,
    node: NodeId,
    expression: &str,
    namespaces: &HashMap<String, String>,
) -> Result<XPath2Result> {
    evaluate_with_options(
        doc,
        expression,
        namespaces,
        &XPath2Options::new().with_context(node),
    )
}

/// Evaluates an XPath 2.0/3.1 expression and always returns a sequence
/// (the `evaluate_sequence` form: `[]` for an empty sequence).
pub fn evaluate_sequence(
    doc: &Document,
    expression: &str,
    namespaces: &HashMap<String, String>,
) -> Result<Vec<XPath2Item>> {
    Ok(evaluate(doc, expression, namespaces)?.into_sequence())
}

/// Evaluates with an explicit context node and always returns a
/// sequence.
pub fn evaluate_from_sequence(
    doc: &Document,
    node: NodeId,
    expression: &str,
    namespaces: &HashMap<String, String>,
) -> Result<Vec<XPath2Item>> {
    Ok(evaluate_from(doc, node, expression, namespaces)?.into_sequence())
}

/// Evaluates an XPath 2.0/3.1 expression with explicit options.
pub fn evaluate_with_options(
    doc: &Document,
    expression: &str,
    namespaces: &HashMap<String, String>,
    options: &XPath2Options,
) -> Result<XPath2Result> {
    // The engine evaluates the full XPath 3.1 grammar for every
    // requested version; the version selector is carried for API
    // parity and future version-specific enforcement.
    let _ = options.version;
    let value = if let Some(functions) = &options.functions {
        xpath_evaluate_with_functions(
            doc,
            options.context,
            expression,
            namespaces,
            &options.variables,
            functions,
        )?
    } else if !options.variables.is_empty() || options.context.is_some() {
        xpath_evaluate_with_variables(
            doc,
            options.context,
            expression,
            namespaces,
            &options.variables,
        )?
    } else {
        xpath_evaluate(doc, expression, namespaces)?
    };
    Ok(value_to_result(value))
}

/// The legacy free function form (`evaluate(doc, expr, ns)` with no
/// options) is [`evaluate`]; this helper exposes variable binding with
/// the same ergonomic result shape.
pub fn evaluate_with_variables(
    doc: &Document,
    expression: &str,
    namespaces: &HashMap<String, String>,
    variables: &HashMap<String, XPathVariable>,
) -> Result<XPath2Result> {
    evaluate_with_options(
        doc,
        expression,
        namespaces,
        &XPath2Options::new().with_variables(variables),
    )
}

fn value_to_result(value: XPathValue) -> XPath2Result {
    match value {
        XPathValue::Boolean(boolean) => XPath2Result::Item(XPath2Item::Boolean(boolean)),
        XPathValue::Number(number) => XPath2Result::Item(XPath2Item::Number(number)),
        XPathValue::String(string) => XPath2Result::Item(XPath2Item::String(string)),
        XPathValue::NodeSet(nodes) => {
            let items: Vec<XPath2Item> = nodes.into_iter().map(node_to_item).collect();
            match items.len() {
                0 => XPath2Result::Empty,
                1 => XPath2Result::Item(items.into_iter().next().expect("len 1")),
                _ => XPath2Result::Sequence(items),
            }
        }
    }
}

fn node_to_item(node: XPathNode) -> XPath2Item {
    // Real nodes (arena identity) and synthetic attribute/namespace
    // nodes (owner element) keep their node shape.
    if node.node.is_some() || node.owner.is_some() {
        return XPath2Item::Node(node);
    }
    if node.kind == XPathNodeKind::Text {
        if let Some(value) = node.value.as_deref() {
            if let Some(item) = decode_carrier(value) {
                return item;
            }
            return XPath2Item::String(value.to_string());
        }
    }
    XPath2Item::Node(node)
}

/// Decodes an engine aggregate carrier ("\x03MAP" / "\x03LST") into a
/// structured map/array item. Returns `None` when `value` is not one.
fn decode_carrier(value: &str) -> Option<XPath2Item> {
    let bytes = value.as_bytes();
    if bytes.len() < 4 || bytes[0] != 0x03 {
        return None;
    }
    let is_map = &bytes[1..4] == b"MAP";
    let is_array = &bytes[1..4] == b"LST";
    if !is_map && !is_array {
        return None;
    }
    let entries = parse_entries(&value[4..]);
    if is_array {
        Some(XPath2Item::Array(
            entries.into_iter().map(|(_, item)| item).collect(),
        ))
    } else {
        Some(XPath2Item::Map(entries))
    }
}

fn parse_entries(body: &str) -> Vec<(String, XPath2Item)> {
    let bytes = body.as_bytes();
    let mut entries = Vec::new();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] != 0x02 {
            break;
        }
        index += 1;
        let key_start = index;
        while index < bytes.len() && bytes[index] != 0x01 {
            index += 1;
        }
        if index >= bytes.len() {
            break;
        }
        let key = String::from_utf8_lossy(&bytes[key_start..index]).into_owned();
        index += 1;
        let value_start = index;
        while index < bytes.len() && bytes[index] != 0x02 {
            index += 1;
        }
        let value = decode_entry_value(&bytes[value_start..index]);
        entries.push((key, value));
    }
    entries
}

fn decode_entry_value(raw: &[u8]) -> XPath2Item {
    let unescaped = if raw.contains(&0x0e) {
        unescape_aggregate(raw)
    } else {
        raw.to_vec()
    };
    let text = String::from_utf8_lossy(&unescaped).into_owned();
    if let Some(item) = decode_carrier(&text) {
        return item;
    }
    if let Some(item) = decode_typed_marker(&text) {
        return item;
    }
    XPath2Item::String(text)
}

fn unescape_aggregate(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut index = 0usize;
    while index < raw.len() {
        if raw[index] == 0x0e && index + 1 < raw.len() {
            match raw[index + 1] {
                b'0' => {
                    out.push(0x02);
                    index += 2;
                    continue;
                }
                b'1' => {
                    out.push(0x01);
                    index += 2;
                    continue;
                }
                b'E' => {
                    out.push(0x0e);
                    index += 2;
                    continue;
                }
                _ => {
                    index += 1;
                    continue;
                }
            }
        }
        out.push(raw[index]);
        index += 1;
    }
    out
}

/// Decodes the engine's two-byte typed atom markers when they survived
/// inside an aggregate entry (single-result markers are stripped by the
/// engine accessor, but sequence-valued entries keep them).
fn decode_typed_marker(text: &str) -> Option<XPath2Item> {
    let bytes = text.as_bytes();
    if bytes.len() < 2 || bytes[0] != 0x03 {
        return None;
    }
    let marker = bytes[1] as char;
    let rest = &text[2..];
    match marker {
        'B' => Some(XPath2Item::Boolean(rest.starts_with('t'))),
        'N' | 'O' | 'D' | 'F' => rest.parse::<f64>().ok().map(XPath2Item::Number),
        _ => Some(XPath2Item::String(rest.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_parse_and_spelling() {
        assert_eq!(XPathVersion::parse("2.0"), Some(XPathVersion::V20));
        assert_eq!(XPathVersion::parse("3.0"), Some(XPathVersion::V30));
        assert_eq!(XPathVersion::parse("3.1"), Some(XPathVersion::V31));
        assert_eq!(XPathVersion::parse("4.0"), None);
        assert_eq!(XPathVersion::V20.as_str(), "2.0");
        assert_eq!(DEFAULT_VERSION.as_str(), "3.1");
    }

    #[test]
    fn decodes_flat_and_nested_carriers() {
        // map { 'a': 1, 'b': 'x' }
        let map = "\u{3}MAP\u{2}a\u{1}1\u{2}b\u{1}x";
        assert_eq!(
            decode_carrier(map),
            Some(XPath2Item::Map(vec![
                ("a".into(), XPath2Item::String("1".into())),
                ("b".into(), XPath2Item::String("x".into())),
            ]))
        );
        // map { 'a': map { 'b': 'c' } }
        let nested = "\u{3}MAP\u{2}a\u{1}\u{3}MAP\u{e}0b\u{e}1c";
        assert_eq!(
            decode_carrier(nested),
            Some(XPath2Item::Map(vec![(
                "a".into(),
                XPath2Item::Map(vec![("b".into(), XPath2Item::String("c".into()))])
            )]))
        );
        // array { 1, 2 }
        let array = "\u{3}LST\u{2}1\u{1}1\u{2}2\u{1}2";
        assert_eq!(
            decode_carrier(array),
            Some(XPath2Item::Array(vec![
                XPath2Item::String("1".into()),
                XPath2Item::String("2".into()),
            ]))
        );
    }
}
