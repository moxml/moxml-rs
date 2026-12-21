//! The fluent builder DSL (Rust mirror of Ruby's `Moxml::Builder`).
//!
//! ```ignore
//! let mut b = Builder::new();
//! b.element("root", &[("version", "1")], |b| {
//!     b.namespace(Some("x"), "urn:x")?;
//!     b.element("x:item", &[], |b| b.text("value"))?;
//!     b.comment("note")?;
//!     Ok(())
//! })?;
//! let doc = b.into_document()?;
//! ```

use crate::document::{
    Document, Error, Fragment, NodeId, NodeKind, QName, Result, SerializeOptions,
};

const CONTAINER: &str = "moxml-builder";

/// Fluent document/fragment builder.
#[derive(Debug)]
pub struct Builder {
    document: Document,
    stack: Vec<NodeId>,
    scopes: Vec<Vec<(Option<String>, String)>>,
    fragment: bool,
}

impl Default for Builder {
    fn default() -> Self {
        Builder::new()
    }
}

impl Builder {
    /// A builder that produces a document (one root element).
    pub fn new() -> Builder {
        Builder::with_mode(false)
    }

    /// A builder that produces a fragment (sibling top-level nodes).
    pub fn fragment() -> Builder {
        Builder::with_mode(true)
    }

    fn with_mode(fragment: bool) -> Builder {
        let document = Document::with_root(QName::local(CONTAINER))
            .expect("the builder container name is a valid XML name");
        let container = document.root();
        Builder {
            document,
            stack: vec![container],
            scopes: vec![Vec::new()],
            fragment,
        }
    }

    /// Whether this builder is in fragment mode.
    pub fn is_fragment(&self) -> bool {
        self.fragment
    }

    fn container(&self) -> NodeId {
        self.stack[0]
    }

    fn current(&self) -> NodeId {
        *self.stack.last().expect("container is always on the stack")
    }

    fn resolve_prefix(&self, prefix: &str) -> Option<String> {
        for scope in self.scopes.iter().rev() {
            if let Some((_, uri)) = scope
                .iter()
                .rev()
                .find(|(p, _)| p.as_deref() == Some(prefix))
            {
                return Some(uri.clone());
            }
        }
        None
    }

    fn resolve_default(&self) -> Option<String> {
        for scope in self.scopes.iter().rev() {
            if let Some((_, uri)) = scope.iter().rev().find(|(p, _)| p.is_none()) {
                return Some(uri.clone());
            }
        }
        None
    }

    fn parse_qname(&self, name: &str, attribute: bool) -> Result<QName> {
        match name.split_once(':') {
            Some((prefix, local)) => {
                if prefix.is_empty() || local.is_empty() || local.contains(':') {
                    return Err(Error::InvalidName(name.into()));
                }
                let uri = self
                    .resolve_prefix(prefix)
                    .ok_or_else(|| Error::UnboundPrefix(prefix.into()))?;
                Ok(QName::ns(Some(prefix), local, &uri))
            }
            None => {
                if attribute {
                    Ok(QName::local(name))
                } else if let Some(uri) = self.resolve_default() {
                    if uri.is_empty() {
                        Ok(QName::local(name))
                    } else {
                        Ok(QName::ns(None, name, &uri))
                    }
                } else {
                    Ok(QName::local(name))
                }
            }
        }
    }

    /// Opens an element with optional attributes and a nested closure
    /// that builds its content.
    pub fn element<F>(&mut self, name: &str, attrs: &[(&str, &str)], f: F) -> Result<NodeId>
    where
        F: FnOnce(&mut Builder) -> Result<()>,
    {
        let id = self.start_element(name, attrs)?;
        let result = f(self);
        self.stack.pop();
        self.scopes.pop();
        result?;
        Ok(id)
    }

    /// Alias for `empty_element` (Ruby's `Builder#create_tag`).
    pub fn create_tag(&mut self, name: &str, attrs: &[(&str, &str)]) -> Result<NodeId> {
        self.empty_element(name, attrs)
    }

    /// Opens an element with no children.
    pub fn empty_element(&mut self, name: &str, attrs: &[(&str, &str)]) -> Result<NodeId> {
        self.start_element(name, attrs)
    }

    /// Opens an element with a text child.
    pub fn element_with_text(
        &mut self,
        name: &str,
        attrs: &[(&str, &str)],
        text: &str,
    ) -> Result<NodeId> {
        let id = self.start_element(name, attrs)?;
        self.text(text)?;
        self.stack.pop();
        self.scopes.pop();
        Ok(id)
    }

    fn start_element(&mut self, name: &str, attrs: &[(&str, &str)]) -> Result<NodeId> {
        let pending: Vec<(Option<String>, String)> = attrs
            .iter()
            .filter_map(|(an, av)| {
                if *an == "xmlns" {
                    Some((None, (*av).to_string()))
                } else {
                    an.strip_prefix("xmlns:")
                        .map(|p| (Some(p.to_string()), (*av).to_string()))
                }
            })
            .collect();
        let qname = if let Some((prefix, local)) = name.split_once(':') {
            if prefix.is_empty() || local.is_empty() || local.contains(':') {
                return Err(Error::InvalidName(name.into()));
            }
            let uri = pending
                .iter()
                .rev()
                .find(|(p, _)| p.as_deref() == Some(prefix))
                .map(|(_, u)| u.clone())
                .or_else(|| self.resolve_prefix(prefix))
                .ok_or_else(|| Error::UnboundPrefix(prefix.into()))?;
            QName::ns(Some(prefix), local, &uri)
        } else if let Some((_, uri)) = pending.iter().rev().find(|(p, _)| p.is_none()) {
            if uri.is_empty() {
                QName::local(name)
            } else {
                QName::ns(None, name, uri)
            }
        } else if let Some(uri) = self.resolve_default() {
            if uri.is_empty() {
                QName::local(name)
            } else {
                QName::ns(None, name, &uri)
            }
        } else {
            QName::local(name)
        };
        let parent = self.current();
        let id = self.document.append_element(parent, qname)?;
        let mut scope = Vec::new();
        for (prefix, uri) in &pending {
            self.document
                .declare_namespace(id, prefix.as_deref(), uri)?;
            scope.push((prefix.clone(), uri.clone()));
        }
        self.scopes.push(scope);
        for (an, av) in attrs {
            if *an == "xmlns" || an.starts_with("xmlns:") {
                continue;
            }
            let aq = self.parse_qname(an, true)?;
            self.document.set_attribute(id, aq, av)?;
        }
        self.stack.push(id);
        Ok(id)
    }

    /// Declares a namespace on the current element (or the fragment /
    /// document container before the first element).
    pub fn namespace(&mut self, prefix: Option<&str>, uri: &str) -> Result<()> {
        let current = self.current();
        self.document.declare_namespace(current, prefix, uri)?;
        if let Some(scope) = self.scopes.last_mut() {
            scope.push((prefix.map(String::from), uri.to_string()));
        }
        Ok(())
    }

    /// Appends a text node to the current element.
    pub fn text(&mut self, content: &str) -> Result<()> {
        self.document.append_text(self.current(), content)?;
        Ok(())
    }

    /// Appends a CDATA section.
    pub fn cdata(&mut self, content: &str) -> Result<()> {
        self.document.append_cdata(self.current(), content)?;
        Ok(())
    }

    /// Appends a comment.
    pub fn comment(&mut self, content: &str) -> Result<()> {
        self.document.append_comment(self.current(), content)?;
        Ok(())
    }

    /// Appends an entity reference node.
    pub fn entity_reference(&mut self, name: &str) -> Result<()> {
        self.document
            .append_entity_reference(self.current(), name)?;
        Ok(())
    }

    /// Appends a processing instruction.
    pub fn processing_instruction(&mut self, target: &str, data: &str) -> Result<()> {
        self.document
            .append_processing_instruction(self.current(), target, data)?;
        Ok(())
    }

    /// Appends raw XML parsed as a fragment to the current element.
    pub fn append_xml(&mut self, xml: &str) -> Result<()> {
        let fragment = Document::parse_fragment(xml.as_bytes())?;
        self.document.append_fragment(&fragment, self.current())?;
        Ok(())
    }

    /// Sets (or replaces) an attribute on the current element.
    pub fn attribute(&mut self, name: &str, value: &str) -> Result<()> {
        let current = self.current();
        let qname = self.parse_qname(name, true)?;
        self.document.set_attribute(current, qname, value)
    }

    /// Sets the document XML declaration.
    pub fn declaration(
        &mut self,
        version: &str,
        encoding: Option<&str>,
        standalone: Option<&str>,
    ) -> Result<()> {
        self.document
            .create_declaration(version, encoding, standalone)?;
        Ok(())
    }

    /// Sets the document DOCTYPE declaration.
    pub fn doctype(
        &mut self,
        name: &str,
        external_id: Option<&str>,
        system_id: Option<&str>,
    ) -> Result<()> {
        self.document.create_doctype(name, external_id, system_id)?;
        Ok(())
    }

    /// Runs a closure with this builder (Ruby's `Builder#build`).
    pub fn build<F>(&mut self, f: F) -> Result<&mut Builder>
    where
        F: FnOnce(&mut Builder) -> Result<()>,
    {
        f(self)?;
        Ok(self)
    }

    /// Access the underlying document.
    pub fn document(&self) -> &Document {
        &self.document
    }

    /// Serializes the built document/fragment.
    pub fn to_xml(&self) -> Result<String> {
        self.to_xml_with(&SerializeOptions::default())
    }

    pub fn to_xml_with(&self, opts: &SerializeOptions) -> Result<String> {
        if self.fragment {
            let ids = self.document.child_ids(self.container())?;
            self.document.to_xml_nodes_with(&ids, opts)
        } else {
            let doc = self.preview_document()?;
            doc.to_xml_with(opts)
        }
    }

    fn preview_document(&self) -> Result<Document> {
        let mut doc = self.document.clone();
        doc.finalize_builder_children(self.container())?;
        Ok(doc)
    }

    /// Finishes the builder: in document mode installs the single root
    /// element (moving other top-level nodes to prolog/epilog).
    pub fn into_document(mut self) -> Result<Document> {
        if self.fragment {
            return Err(Error::InvalidContent(
                "a fragment builder does not produce a document".into(),
            ));
        }
        self.document.finalize_builder_children(self.container())?;
        Ok(self.document)
    }

    /// Finishes a fragment builder as a [`Fragment`].
    pub fn into_fragment(self) -> Result<Fragment> {
        if !self.fragment {
            return Err(Error::InvalidContent(
                "a document builder does not produce a fragment".into(),
            ));
        }
        let container = self.container();
        let nodes = self.document.child_ids(container)?;
        Ok(Fragment::from_parts(self.document, container, nodes))
    }
}

impl Document {
    pub(crate) fn finalize_builder_children(&mut self, container: NodeId) -> Result<()> {
        let ids = self.child_ids(container)?;
        let mut elements = Vec::new();
        for id in &ids {
            if self.node_kind(*id)? == NodeKind::Element {
                elements.push(*id);
            }
        }
        if elements.len() != 1 {
            return Err(Error::InvalidContent(format!(
                "a document builder needs exactly one root element (got {})",
                elements.len()
            )));
        }
        let root = elements[0];
        // Top-level builder namespace declarations move to the root.
        let container_namespaces = self.namespace_declarations(container)?;
        for decl in container_namespaces {
            let already = self
                .namespace_declarations(root)?
                .iter()
                .any(|d| d.prefix == decl.prefix);
            if !already {
                self.declare_namespace(root, decl.prefix.as_deref(), &decl.uri)?;
            }
        }
        let mut root_seen = false;
        for id in ids {
            if id == root {
                root_seen = true;
                self.detach(id)?;
                self.set_root(id)?;
            } else if matches!(
                self.node_kind(id)?,
                NodeKind::Comment | NodeKind::ProcessingInstruction
            ) {
                self.detach(id)?;
                if root_seen {
                    self.make_epilog(id);
                } else {
                    self.make_prolog(id);
                }
            } else if matches!(self.node_kind(id)?, NodeKind::Text | NodeKind::CData)
                && self.content(id)?.chars().all(char::is_whitespace)
            {
                self.detach(id)?;
            } else {
                return Err(Error::InvalidContent(
                    "top-level nodes beside the root must be comments or processing instructions"
                        .into(),
                ));
            }
        }
        Ok(())
    }
}
