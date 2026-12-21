//! Reference-model helper faces (element/document-order queries) over
//! the moxml document arena. The reference parser/writer are the
//! dependency-free `Document::parse` / `to_xml` implementation.

use crate::document::{Document, NodeId, NodeKind, Result};

/// Parses XML with the reference reader.
pub fn parse(xml: &str) -> Result<Document> {
    Document::parse(xml.as_bytes())
}

/// Document-order element local names (pre-order).
pub fn element_names(document: &Document) -> Result<Vec<String>> {
    let mut names = Vec::new();
    walk(document, document.root(), &mut |doc, id| {
        if doc.node_kind(id)? == NodeKind::Element {
            names.push(doc.name(id)?.local.clone());
        }
        Ok(())
    })?;
    Ok(names)
}

/// Child element local names for each element in pre-order.
pub fn child_element_names(document: &Document) -> Result<Vec<Vec<String>>> {
    let mut rows = Vec::new();
    walk(document, document.root(), &mut |doc, id| {
        if doc.node_kind(id)? == NodeKind::Element {
            let mut names = Vec::new();
            for child in doc.child_elements(id)? {
                names.push(doc.name(child)?.local.clone());
            }
            rows.push(names);
        }
        Ok(())
    })?;
    Ok(rows)
}

/// Access truth table: `(name, text, content)` per element.
pub fn element_access_rows(document: &Document) -> Result<Vec<(String, String, String)>> {
    let mut rows = Vec::new();
    walk(document, document.root(), &mut |doc, id| {
        if doc.node_kind(id)? == NodeKind::Element {
            let name = doc.name(id)?.local.clone();
            let text = doc.descendant_text(id)?;
            let content = doc.content(id)?;
            rows.push((name, text, content));
        }
        Ok(())
    })?;
    Ok(rows)
}

/// Processing instruction `(target, data)` rows in document order.
pub fn processing_instructions(document: &Document) -> Result<Vec<(String, String)>> {
    let mut rows = Vec::new();
    for id in document_order(document)? {
        if document.node_kind(id)? == NodeKind::ProcessingInstruction {
            rows.push((document.node_name(id)?, document.content(id)?));
        }
    }
    Ok(rows)
}

/// Comment data in document order.
pub fn comments(document: &Document) -> Result<Vec<String>> {
    let mut rows = Vec::new();
    for id in document_order(document)? {
        if document.node_kind(id)? == NodeKind::Comment {
            rows.push(document.content(id)?);
        }
    }
    Ok(rows)
}

pub fn to_xml(document: &Document) -> Result<String> {
    document.to_xml()
}

pub fn to_html(document: &Document) -> Result<String> {
    document.to_html()
}

pub fn to_xhtml(document: &Document) -> Result<String> {
    document.to_xhtml()
}

/// XML 1.0 §2.11 end-of-line normalization.
pub fn normalize_eol(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

fn document_order(document: &Document) -> Result<Vec<NodeId>> {
    let mut ids = Vec::new();
    for id in document.prolog() {
        ids.push(*id);
    }
    for id in preorder(document, document.root())? {
        ids.push(id);
    }
    for id in document.epilog() {
        ids.push(*id);
    }
    Ok(ids)
}

fn preorder(document: &Document, root: NodeId) -> Result<Vec<NodeId>> {
    let mut out = Vec::new();
    walk(document, root, &mut |_, id| {
        out.push(id);
        Ok(())
    })?;
    Ok(out)
}

fn walk<F>(document: &Document, root: NodeId, f: &mut F) -> Result<()>
where
    F: FnMut(&Document, NodeId) -> Result<()>,
{
    let mut stack = vec![root];
    while let Some(id) = stack.pop() {
        f(document, id)?;
        if document.node_kind(id)? == NodeKind::Element {
            let children = document.child_ids(id)?;
            for child in children.into_iter().rev() {
                stack.push(child);
            }
        }
    }
    Ok(())
}

/// Compatibility parse façade (deprecated in Ruby; delegates to parse).
#[derive(Debug, Default)]
pub struct DocumentBuilder;

impl DocumentBuilder {
    pub fn new() -> DocumentBuilder {
        DocumentBuilder
    }

    pub fn build(&self, xml: &str) -> Result<Document> {
        parse(xml)
    }
}
