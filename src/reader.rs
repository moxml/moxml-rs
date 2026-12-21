//! Pull-style streaming reader (Rust mirror of Ruby's `Moxml::Reader`).
//!
//! The walk visits start elements, character data and synthesized end
//! markers with depths, attributes, empty-element detection and
//! `outer_xml` subtree serialization.

#![cfg(not(target_arch = "wasm32"))]

use crate::document::{Document, NodeId, NodeKind, Result, SerializeOptions};

/// Nokogiri-compatible node type values.
pub const TYPE_ELEMENT: u8 = 1;
pub const TYPE_TEXT: u8 = 3;
pub const TYPE_END_ELEMENT: u8 = 15;

#[derive(Debug, Clone)]
enum Step {
    Start {
        id: NodeId,
        name: String,
        depth: usize,
        empty: bool,
    },
    Text {
        value: String,
        depth: usize,
    },
    End {
        name: String,
        depth: usize,
    },
}

/// Streaming pull reader over an XML document.
#[derive(Debug)]
pub struct Reader {
    document: Document,
    steps: Vec<Step>,
    index: isize,
    node_type: Option<u8>,
    name: Option<String>,
    value: Option<String>,
    node_depth: usize,
    empty_element: bool,
    current_id: Option<NodeId>,
}

impl Reader {
    /// Parses XML source for pull reading.
    pub fn new(source: &[u8]) -> Result<Reader> {
        Reader::from_document(Document::parse(source)?)
    }

    /// Builds a reader over an already-parsed document.
    pub fn from_document(document: Document) -> Result<Reader> {
        let steps = build_steps(&document)?;
        Ok(Reader {
            document,
            steps,
            index: -1,
            node_type: None,
            name: None,
            value: None,
            node_depth: 0,
            empty_element: false,
            current_id: None,
        })
    }

    /// Advances to the next node. Returns false at end of stream.
    pub fn read(&mut self) -> bool {
        self.index += 1;
        if self.index < 0 || self.index as usize >= self.steps.len() {
            return false;
        }
        let step = self.steps[self.index as usize].clone();
        match step {
            Step::Start {
                id,
                name,
                depth,
                empty,
            } => {
                self.node_type = Some(TYPE_ELEMENT);
                self.name = Some(name);
                self.value = None;
                self.node_depth = depth;
                self.empty_element = empty;
                self.current_id = Some(id);
            }
            Step::Text { value, depth } => {
                self.node_type = Some(TYPE_TEXT);
                self.name = None;
                self.value = Some(value);
                self.node_depth = depth;
                self.empty_element = false;
                self.current_id = None;
            }
            Step::End { name, depth } => {
                self.node_type = Some(TYPE_END_ELEMENT);
                self.name = Some(name);
                self.value = None;
                self.node_depth = depth;
                self.empty_element = false;
                self.current_id = None;
            }
        }
        true
    }

    /// Whether iteration has already reached the end.
    pub fn is_done(&self) -> bool {
        self.index >= self.steps.len() as isize
    }

    pub fn node_type(&self) -> Option<u8> {
        self.node_type
    }

    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    pub fn value(&self) -> Option<&str> {
        self.value.as_deref()
    }

    pub fn node_depth(&self) -> usize {
        self.node_depth
    }

    pub fn empty_element(&self) -> bool {
        self.empty_element
    }

    pub fn element(&self) -> bool {
        self.node_type == Some(TYPE_ELEMENT)
    }

    pub fn end_element(&self) -> bool {
        self.node_type == Some(TYPE_END_ELEMENT)
    }

    pub fn text(&self) -> bool {
        self.node_type == Some(TYPE_TEXT)
    }

    /// The current element's attributes as `(qualified name, value)`.
    pub fn attribute_pairs(&self) -> Vec<(String, String)> {
        if !self.element() {
            return Vec::new();
        }
        let Some(id) = self.current_id else {
            return Vec::new();
        };
        self.document.attribute_pairs(id).unwrap_or_default()
    }

    /// Current element attribute by qualified name, or by local name
    /// after the prefix when the qualified name is absent.
    pub fn attribute(&self, name: &str) -> Option<String> {
        if !self.element() {
            return None;
        }
        let pairs = self.attribute_pairs();
        let find = |key: &str| pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone());
        find(name)
            .or_else(|| name.split_once(':').and_then(|(_, local)| find(local)))
            .or_else(|| {
                if name.contains(':') {
                    None
                } else {
                    pairs
                        .iter()
                        .find(|(k, _)| k.split_once(':').is_some_and(|(_, local)| local == name))
                        .map(|(_, v)| v.clone())
                }
            })
    }

    /// Attribute pairs as a map.
    pub fn attributes(&self) -> Vec<(String, String)> {
        self.attribute_pairs()
    }

    /// Serializes the current element subtree (or returns `None` when
    /// the current node is not an element).
    pub fn outer_xml(&self) -> Option<String> {
        if !self.element() {
            return None;
        }
        let id = self.current_id?;
        self.document
            .to_xml_node_with(id, &SerializeOptions::default())
            .ok()
    }

    /// Serializes the current element subtree with explicit options.
    pub fn outer_xml_with(&self, opts: &SerializeOptions) -> Option<String> {
        if !self.element() {
            return None;
        }
        let id = self.current_id?;
        self.document.to_xml_node_with(id, opts).ok()
    }

    /// The underlying document.
    pub fn document(&self) -> &Document {
        &self.document
    }
}

fn build_steps(doc: &Document) -> Result<Vec<Step>> {
    let mut steps = Vec::new();
    // Work stack of instructions: either visit a node or emit an End.
    enum Action {
        Visit(NodeId, usize),
        End(String, usize),
    }
    let mut actions = vec![Action::Visit(doc.root(), 0)];
    while let Some(action) = actions.pop() {
        match action {
            Action::End(name, depth) => steps.push(Step::End { name, depth }),
            Action::Visit(id, depth) => match doc.node_kind(id)? {
                NodeKind::Element => {
                    let name = doc.name(id)?.qualified();
                    let children = doc.child_ids(id)?;
                    let empty = children.is_empty();
                    steps.push(Step::Start {
                        id,
                        name: name.clone(),
                        depth,
                        empty,
                    });
                    actions.push(Action::End(name, depth));
                    for child in children.into_iter().rev() {
                        actions.push(Action::Visit(child, depth + 1));
                    }
                }
                NodeKind::Text | NodeKind::CData => {
                    steps.push(Step::Text {
                        value: doc.content(id)?,
                        depth: depth.saturating_sub(1),
                    });
                }
                _ => {}
            },
        }
    }
    Ok(steps)
}

impl Document {
    /// Creates a pull reader over this document.
    pub fn reader(&self) -> Result<Reader> {
        Reader::from_document(self.clone())
    }
}

/// Iterparse mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IterparseMode {
    /// Yield the root's child elements as they complete.
    #[default]
    TopLevel,
    /// Yield every element in completion (post-order) order.
    FullDocument,
}

/// One iterparse element record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IterparseElement {
    pub name: String,
    pub qname: String,
    pub depth: usize,
    pub outer_xml: String,
}

/// Streaming incremental parse: invokes `callback` for completed
/// elements under `mode`.
pub fn iterparse<F>(xml: &[u8], mode: IterparseMode, mut callback: F) -> Result<()>
where
    F: FnMut(&Document, NodeId),
{
    let doc = Document::parse(xml)?;
    let root = doc.root();
    match mode {
        IterparseMode::TopLevel => {
            for child in doc.child_elements(root)? {
                callback(&doc, child);
            }
        }
        IterparseMode::FullDocument => {
            let mut stack: Vec<(NodeId, bool)> = vec![(root, false)];
            while let Some((node, expanded)) = stack.pop() {
                if expanded {
                    callback(&doc, node);
                    continue;
                }
                stack.push((node, true));
                let children = doc.child_elements(node)?;
                for child in children.into_iter().rev() {
                    stack.push((child, false));
                }
            }
        }
    }
    Ok(())
}

/// Collects iterparse elements (name, prefix-qualified name, depth,
/// serialized subtree) instead of invoking a callback.
pub fn iterparse_collect(xml: &[u8], mode: IterparseMode) -> Result<Vec<IterparseElement>> {
    let doc = Document::parse(xml)?;
    let root = doc.root();
    let mut ids = Vec::new();
    match mode {
        IterparseMode::TopLevel => {
            ids = doc.child_elements(root)?;
        }
        IterparseMode::FullDocument => {
            let mut stack: Vec<(NodeId, bool)> = vec![(root, false)];
            while let Some((node, expanded)) = stack.pop() {
                if expanded {
                    ids.push(node);
                    continue;
                }
                stack.push((node, true));
                let children = doc.child_elements(node)?;
                for child in children.into_iter().rev() {
                    stack.push((child, false));
                }
            }
        }
    }
    let mut out = Vec::new();
    for id in ids {
        let q = doc.name(id)?.clone();
        let depth = doc.ancestors(id)?.len().saturating_sub(1);
        out.push(IterparseElement {
            name: q.local.clone(),
            qname: q.qualified(),
            depth,
            outer_xml: doc.to_xml_node(id)?,
        });
    }
    Ok(out)
}

impl Document {
    /// Iterparse a document's elements.
    pub fn iterparse<F>(xml: &[u8], mode: IterparseMode, callback: F) -> Result<()>
    where
        F: FnMut(&Document, NodeId),
    {
        iterparse(xml, mode, callback)
    }
}
