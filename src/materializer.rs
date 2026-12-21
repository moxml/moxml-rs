//! Flattened subtree records (Rust mirror of `Moxml::Materializer`).
//!
//! One record per node in post-order (children before parents), with
//! kind, qname, prefix, namespace URI, own namespace declarations,
//! attributes, text and depth.

use crate::document::{Document, NodeId, NodeKind, Result};

/// Node kind in a materialized record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaterializedKind {
    Element,
    Text,
    CData,
    Comment,
    ProcessingInstruction,
    EntityReference,
}

impl MaterializedKind {
    pub fn as_str(self) -> &'static str {
        match self {
            MaterializedKind::Element => "element",
            MaterializedKind::Text => "text",
            MaterializedKind::CData => "cdata",
            MaterializedKind::Comment => "comment",
            MaterializedKind::ProcessingInstruction => "processing_instruction",
            MaterializedKind::EntityReference => "entity_reference",
        }
    }
}

/// One attribute tuple in a materialized record: local name, value,
/// namespace URI and prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaterializedAttribute {
    pub name: String,
    pub value: String,
    pub namespace_uri: Option<String>,
    pub prefix: Option<String>,
}

/// One flattened node record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaterializedRecord {
    pub kind: MaterializedKind,
    pub qname: Option<String>,
    pub prefix: Option<String>,
    pub namespace_uri: Option<String>,
    /// Own namespace declarations `(prefix, uri)`; `None` prefix is the
    /// default namespace.
    pub namespaces: Vec<(Option<String>, String)>,
    pub attributes: Vec<MaterializedAttribute>,
    pub text: Option<String>,
    pub depth: usize,
}

/// Buffers reused across streaming `materialize_fields` calls.
#[derive(Debug, Default)]
pub struct Buffers {
    pub attributes: Vec<MaterializedAttribute>,
    pub namespaces: Vec<(Option<String>, String)>,
}

/// Materializes a document, scoped to the root subtree, in post-order.
pub fn materialize(doc: &Document) -> Result<Vec<MaterializedRecord>> {
    materialize_node(doc, doc.root())
}

/// Materializes an element/subtree (or any node) in post-order.
pub fn materialize_node(doc: &Document, root: NodeId) -> Result<Vec<MaterializedRecord>> {
    enum Action {
        Visit(NodeId, usize),
        Emit(MaterializedRecord),
    }
    let mut out = Vec::new();
    let mut stack = vec![Action::Visit(root, 0)];
    while let Some(action) = stack.pop() {
        match action {
            Action::Emit(record) => out.push(record),
            Action::Visit(id, depth) => {
                let kind = doc.node_kind(id)?;
                match kind {
                    NodeKind::Element => {
                        let name = doc.name(id)?;
                        let attrs = doc
                            .attributes(id)?
                            .iter()
                            .map(|a| MaterializedAttribute {
                                name: a.name.local.clone(),
                                value: a.value.clone(),
                                namespace_uri: a.name.namespace.as_deref().map(str::to_string),
                                prefix: a.name.prefix.clone(),
                            })
                            .collect();
                        let namespaces = doc
                            .namespace_declarations(id)?
                            .into_iter()
                            .map(|d| (d.prefix, d.uri))
                            .collect();
                        let record = MaterializedRecord {
                            kind: MaterializedKind::Element,
                            qname: Some(name.local.clone()),
                            prefix: name.prefix.clone(),
                            namespace_uri: name.namespace.as_deref().map(str::to_string),
                            namespaces,
                            attributes: attrs,
                            text: None,
                            depth,
                        };
                        stack.push(Action::Emit(record));
                        let children = doc.child_ids(id)?;
                        for child in children.into_iter().rev() {
                            stack.push(Action::Visit(child, depth + 1));
                        }
                    }
                    other => {
                        let record = match other {
                            NodeKind::Text => MaterializedRecord {
                                kind: MaterializedKind::Text,
                                qname: None,
                                prefix: None,
                                namespace_uri: None,
                                namespaces: Vec::new(),
                                attributes: Vec::new(),
                                text: Some(doc.content(id)?),
                                depth,
                            },
                            NodeKind::CData => MaterializedRecord {
                                kind: MaterializedKind::CData,
                                qname: None,
                                prefix: None,
                                namespace_uri: None,
                                namespaces: Vec::new(),
                                attributes: Vec::new(),
                                text: Some(doc.content(id)?),
                                depth,
                            },
                            NodeKind::Comment => MaterializedRecord {
                                kind: MaterializedKind::Comment,
                                qname: None,
                                prefix: None,
                                namespace_uri: None,
                                namespaces: Vec::new(),
                                attributes: Vec::new(),
                                text: Some(doc.content(id)?),
                                depth,
                            },
                            NodeKind::ProcessingInstruction => MaterializedRecord {
                                kind: MaterializedKind::ProcessingInstruction,
                                qname: Some(doc.node_name(id)?),
                                prefix: None,
                                namespace_uri: None,
                                namespaces: Vec::new(),
                                attributes: Vec::new(),
                                text: Some(doc.content(id)?),
                                depth,
                            },
                            NodeKind::EntityReference => MaterializedRecord {
                                kind: MaterializedKind::EntityReference,
                                qname: Some(doc.node_name(id)?),
                                prefix: None,
                                namespace_uri: None,
                                namespaces: Vec::new(),
                                attributes: Vec::new(),
                                text: Some(format!("&{};", doc.node_name(id)?)),
                                depth,
                            },
                            NodeKind::Element => unreachable!(),
                        };
                        out.push(record);
                    }
                }
            }
        }
    }
    Ok(out)
}

impl Document {
    /// Post-order records for the root subtree.
    pub fn materialize(&self) -> Result<Vec<MaterializedRecord>> {
        materialize(self)
    }

    /// Post-order records for any node subtree.
    pub fn materialize_node(&self, id: NodeId) -> Result<Vec<MaterializedRecord>> {
        materialize_node(self, id)
    }

    /// Streaming field form: invokes `f` for each post-order record.
    pub fn materialize_fields<F>(&self, mut f: F) -> Result<()>
    where
        F: FnMut(&MaterializedRecord),
    {
        for record in materialize(self)? {
            f(&record);
        }
        Ok(())
    }
}
