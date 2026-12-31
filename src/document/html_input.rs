//! Input normalisation for the HTML lanes (moxml/moxml-ruby#915).
//!
//! The WHATWG HTML parsing algorithm preprocesses the input stream
//! before tokenising and the tree builder maps U+0000 NULL differently
//! per insertion context (ignored in HTML content, U+FFFD in foreign
//! content, raw-text and attributes). The libleptris binding rejects
//! NUL bytes at the FFI boundary and the engine does not preprocess
//! CR/CRLF, so moxml prepares the input and restores the NUL semantics
//! on the parsed arena:
//!
//! - CRLF and lone CR normalise to LF (WHATWG §13.2.3.5);
//! - U+0000 is parsed through a sentinel and then turned into U+FFFD
//!   or dropped per element context (foreign content, raw text and
//!   attributes -> U+FFFD; HTML content -> ignored);
//! - `scripting: true` emulates the scripting flag for engines
//!   without one by parsing `noscript` as RAWTEXT (a `noframes`
//!   stand-in carrying an internal marker that is renamed back);
//! - adjacent text nodes produced by the engine are coalesced
//!   (WHATWG DOM character insertion merges into the preceding Text
//!   node).

use super::html_scripting;
use super::{Document, Node, NodeId};

/// The replacement a NUL becomes inside foreign content, raw text,
/// comments and attribute values (WHATWG tokenizer).
pub(crate) const REPLACEMENT: &str = "\u{FFFD}";

/// ASCII whitespace characters that can stand in for U+0000 without
/// disturbing the tree builder wherever the WHATWG treats the two the
/// same way: NUL character tokens are ignored in HTML content and a
/// whitespace token there does not clear the frameset-ok flag, so
/// frameset documents keep their frameset. A character absent from
/// the input is chosen so restoration never collides with real text.
const WHITESPACE_SENTINELS: [char; 4] = ['\u{000C}', '\t', ' ', '\n'];

/// Private-use fallback when the input carries every ASCII whitespace
/// character.
const SENTINEL_RANGE: std::ops::RangeInclusive<u32> = 0xE000..=0xF8FF;

pub(crate) const XHTML_NS: &str = "http://www.w3.org/1999/xhtml";
pub(crate) const SVG_NS: &str = "http://www.w3.org/2000/svg";
pub(crate) const MATHML_NS: &str = "http://www.w3.org/1998/Math/MathML";

/// Elements whose character data is emitted by the tokenizer's
/// RCDATA/RAWTEXT/script data/plaintext states (NUL -> U+FFFD).
const RAW_TEXT_ELEMENTS: &[&str] = &[
    "script",
    "style",
    "title",
    "textarea",
    "xmp",
    "iframe",
    "noembed",
    "noframes",
    "plaintext",
];

const SVG_HTML_INTEGRATION_POINTS: &[&str] = &["foreignobject", "desc", "title"];
const MATHML_TEXT_INTEGRATION_POINTS: &[&str] = &["mi", "mo", "mn", "ms", "mtext"];

/// The prepared input handed to the engine plus the restoration state
/// carried back to the parsed tree.
pub(crate) struct Prepared {
    pub(crate) text: String,
    pub(crate) sentinel: Option<char>,
    pub(crate) scripting_token: Option<String>,
}

impl Prepared {
    pub(crate) fn changes(&self) -> bool {
        self.sentinel.is_some() || self.scripting_token.is_some()
    }
}

/// Applies the WHATWG input preprocessing and the scripting-flag
/// transform to an HTML source string.
pub(crate) fn prepare(html: &str, scripting: bool) -> Prepared {
    let normalized = normalize_newlines(html);
    let (mut text, token) = if scripting {
        html_scripting::transform(&normalized)
    } else {
        (normalized, None)
    };
    let sentinel = embed_nuls(&mut text);
    Prepared {
        text,
        sentinel,
        scripting_token: token,
    }
}

fn normalize_newlines(source: &str) -> String {
    if !source.contains('\r') {
        return source.to_string();
    }
    let mut out = String::with_capacity(source.len());
    let mut chars = source.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push('\n');
        } else {
            out.push(c);
        }
    }
    out
}

fn embed_nuls(text: &mut String) -> Option<char> {
    if !text.contains('\0') {
        return None;
    }
    if let Some(sentinel) = pick_sentinel(text) {
        *text = text.replace('\0', &sentinel.to_string());
        Some(sentinel)
    } else {
        // Every private-use code point occurs in the input: fall back
        // to a plain replacement rather than failing the parse.
        *text = text.replace('\0', REPLACEMENT);
        None
    }
}

fn pick_sentinel(text: &str) -> Option<char> {
    for candidate in WHITESPACE_SENTINELS {
        if !text.contains(candidate) {
            return Some(candidate);
        }
    }
    for codepoint in SENTINEL_RANGE {
        if let Some(candidate) = char::from_u32(codepoint) {
            if !text.contains(candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

/// Restores NUL semantics, scripting stand-ins and text coalescing on
/// a freshly parsed arena document.
pub(crate) fn restore_document(doc: &mut Document, prepared: &Prepared) {
    if prepared.changes() {
        let mut roots: Vec<NodeId> = doc.prolog().to_vec();
        roots.push(doc.root());
        roots.extend(doc.epilog().iter().copied());
        for id in roots {
            restore_node(doc, id, prepared, Mode::Html);
        }
    }
    coalesce_tree(doc, doc.root());
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Html,
    Foreign,
    RawText,
}

fn restore_node(doc: &mut Document, id: NodeId, prepared: &Prepared, mode: Mode) {
    enum Kind {
        Element,
        Text,
        CData,
        Comment,
        Other,
    }
    let kind = match doc.nodes.get(id.0) {
        Some(Node::Element(_)) => Kind::Element,
        Some(Node::Text(_)) => Kind::Text,
        Some(Node::CData(_)) => Kind::CData,
        Some(Node::Comment(_)) => Kind::Comment,
        _ => Kind::Other,
    };
    match kind {
        Kind::Element => {
            if let Some(sentinel) = prepared.sentinel {
                restore_attribute_values(doc, id, sentinel);
            }
            let child_mode = child_mode_for(doc, id);
            let children = element_children(doc, id);
            for child in children {
                restore_node(doc, child, prepared, child_mode);
            }
            if let Some(token) = prepared.scripting_token.as_deref() {
                html_scripting::restore_element(doc, id, token);
            }
        }
        Kind::Text => {
            if let Some(sentinel) = prepared.sentinel {
                restore_content(doc, id, sentinel, mode != Mode::Html);
            }
        }
        Kind::CData | Kind::Comment => {
            if let Some(sentinel) = prepared.sentinel {
                restore_content(doc, id, sentinel, true);
            }
        }
        Kind::Other => {}
    }
}

fn restore_content(doc: &mut Document, id: NodeId, sentinel: char, replacement: bool) {
    let current = match doc.nodes.get(id.0) {
        Some(Node::Text(content)) | Some(Node::CData(content)) | Some(Node::Comment(content)) => {
            content.clone()
        }
        _ => return,
    };
    if !current.contains(sentinel) {
        return;
    }
    if replacement {
        let replaced = current.replace(sentinel, REPLACEMENT);
        let _ = doc.set_content(id, &replaced);
    } else {
        let remaining: String = current.chars().filter(|c| *c != sentinel).collect();
        if remaining.is_empty() {
            let _ = doc.remove_node(id);
        } else {
            let _ = doc.set_content(id, &remaining);
        }
    }
}

fn restore_attribute_values(doc: &mut Document, id: NodeId, sentinel: char) {
    if let Some(Node::Element(element)) = doc.nodes.get_mut(id.0) {
        for attr in element.attributes.iter_mut() {
            if attr.value.contains(sentinel) {
                attr.value = attr.value.replace(sentinel, REPLACEMENT);
            }
        }
    }
}

/// The insertion context governing how a NUL character token in this
/// element's character data is handled.
fn child_mode_for(doc: &Document, id: NodeId) -> Mode {
    let Some(Node::Element(element)) = doc.nodes.get(id.0) else {
        return Mode::Html;
    };
    let namespace = element.name.namespace.as_deref();
    let name = element.name.local.to_ascii_lowercase();
    if namespace.is_none() || namespace == Some(XHTML_NS) {
        if RAW_TEXT_ELEMENTS.contains(&name.as_str()) {
            Mode::RawText
        } else {
            Mode::Html
        }
    } else if namespace == Some(SVG_NS) {
        if SVG_HTML_INTEGRATION_POINTS.contains(&name.as_str()) {
            Mode::Html
        } else {
            Mode::Foreign
        }
    } else if namespace == Some(MATHML_NS) {
        if MATHML_TEXT_INTEGRATION_POINTS.contains(&name.as_str()) {
            return Mode::Html;
        }
        if name == "annotation-xml" {
            let encoding = element
                .attributes
                .iter()
                .find(|attr| attr.name.local.eq_ignore_ascii_case("encoding"))
                .map(|attr| attr.value.trim().to_ascii_lowercase())
                .unwrap_or_default();
            if encoding == "text/html" || encoding == "application/xhtml+xml" {
                return Mode::Html;
            }
        }
        Mode::Foreign
    } else {
        Mode::Html
    }
}

/// Coalesces adjacent text nodes in every element of the tree, from
/// the root down.
pub(crate) fn coalesce_tree(doc: &mut Document, id: NodeId) {
    let children = element_children(doc, id);
    if children.is_empty() {
        return;
    }
    let mut merged: Vec<NodeId> = Vec::with_capacity(children.len());
    let mut absorbed: Vec<NodeId> = Vec::new();
    for child in children {
        if let Some(text) = text_content(doc, child) {
            if let Some(&previous) = merged.last() {
                if let Some(previous_text) = text_content(doc, previous) {
                    let mut combined = previous_text;
                    combined.push_str(&text);
                    set_node_text(doc, previous, &combined);
                    absorbed.push(child);
                    continue;
                }
            }
        }
        merged.push(child);
    }
    if !absorbed.is_empty() {
        if let Some(Node::Element(element)) = doc.nodes.get_mut(id.0) {
            element.children = merged.clone();
        }
        for child in absorbed {
            detach_child(doc, child);
        }
    }
    for child in merged {
        if matches!(doc.nodes.get(child.0), Some(Node::Element(_))) {
            coalesce_tree(doc, child);
        }
    }
}

/// Coalesces adjacent top-level text nodes in a fragment's node list.
pub(crate) fn coalesce_nodes(doc: &mut Document, nodes: Vec<NodeId>) -> Vec<NodeId> {
    let mut merged: Vec<NodeId> = Vec::with_capacity(nodes.len());
    let mut absorbed: Vec<NodeId> = Vec::new();
    for node in nodes {
        if let Some(text) = text_content(doc, node) {
            if let Some(&previous) = merged.last() {
                if let Some(previous_text) = text_content(doc, previous) {
                    let mut combined = previous_text;
                    combined.push_str(&text);
                    set_node_text(doc, previous, &combined);
                    absorbed.push(node);
                    continue;
                }
            }
        }
        merged.push(node);
    }
    for node in absorbed {
        let _ = doc.remove_node(node);
    }
    merged
}

/// The node's string when it is a text or CDATA node.
pub(crate) fn text_content(doc: &Document, id: NodeId) -> Option<String> {
    match doc.nodes.get(id.0) {
        Some(Node::Text(text)) | Some(Node::CData(text)) => Some(text.clone()),
        _ => None,
    }
}

fn set_node_text(doc: &mut Document, id: NodeId, content: &str) {
    match doc.nodes.get_mut(id.0) {
        Some(Node::Text(text)) | Some(Node::CData(text)) => *text = content.to_string(),
        _ => {}
    }
}

/// Detaches a node from its parent directly on the arena (children
/// lists are rebuilt by the caller).
fn detach_child(doc: &mut Document, id: NodeId) {
    if let Some(slot) = doc.parents.get_mut(id.0) {
        *slot = None;
    }
    if let Some(Node::Element(element)) = doc.nodes.get_mut(id.0) {
        element.parent = None;
    }
}

/// Direct child node IDs of an element (empty for non-elements).
pub(crate) fn element_children(doc: &Document, id: NodeId) -> Vec<NodeId> {
    match doc.nodes.get(id.0) {
        Some(Node::Element(element)) => element.children.clone(),
        _ => Vec::new(),
    }
}
