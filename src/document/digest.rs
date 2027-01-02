//! Content-defined subtree digest (libleptris `leptris_node_digest`).
//!
//! [`Document::node_digest`] binds the engine's on-demand 64-bit
//! Merkle hash of a subtree's content: element name/prefix/resolved
//! namespace URI, namespace declarations on the element, attributes
//! (sorted by (namespace URI, local name), first-wins deduplicated)
//! and children in document order participate; text, CDATA, comment
//! and PI nodes hash their content. No pointers or addresses
//! participate, so the value is stable across processes. Equality
//! implies subtree equivalence under the flag semantics; inequality
//! implies nothing (descend and decide).
//!
//! The moxml arena is bridged to the engine the same way XPath and
//! XSD validation are: the document's prolog comments/PIs, root
//! subtree and epilog comments/PIs are serialized, re-parsed by
//! libleptris, and the target node is matched by document-order
//! preorder position with its node kind checked before the engine
//! call.

#![cfg(not(target_arch = "wasm32"))]

use std::os::raw::c_int;

use crate::document::{Document, Error, NodeId, NodeKind, Result, SerializeOptions};
use crate::leptris_ffi as ffi;
use crate::native_raw::RawDoc;

/// Flags for the content-defined subtree digest
/// ([`Document::node_digest_with_flags`]).
///
/// Mirrors libleptris's `LeptrisDigestFlags`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct DigestFlags(u32);

impl DigestFlags {
    /// No flags: attributes hash in canonical sorted order and
    /// whitespace-only text nodes participate.
    pub const NONE: DigestFlags = DigestFlags(0);
    /// Skip whitespace-only text nodes entirely.
    pub const DROP_WS_TEXT: DigestFlags = DigestFlags(1);
    /// Hash attributes in document order instead of the sorted
    /// canonical order, so documents differing only in attribute
    /// order digest differently.
    pub const ATTR_ORDER: DigestFlags = DigestFlags(2);

    /// The raw flag bits.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Builds flags from raw bits, dropping unknown bits.
    pub const fn from_bits_truncate(bits: u32) -> DigestFlags {
        DigestFlags(bits & 0b11)
    }

    /// Whether every flag in `other` is set in `self`.
    pub const fn contains(self, other: DigestFlags) -> bool {
        self.0 & other.0 == other.0
    }

    /// The union of two flag sets.
    pub const fn union(self, other: DigestFlags) -> DigestFlags {
        DigestFlags(self.0 | other.0)
    }
}

impl std::ops::BitOr for DigestFlags {
    type Output = DigestFlags;

    fn bitor(self, rhs: DigestFlags) -> DigestFlags {
        self.union(rhs)
    }
}

impl Document {
    /// Content-defined 64-bit Merkle digest of the subtree rooted at
    /// `id` (libleptris `leptris_node_digest`).
    ///
    /// Element name/prefix/resolved namespace URI, namespace
    /// declarations on the element, attributes (sorted by (namespace
    /// URI, local name), first-wins deduplicated) and children in
    /// document order participate; text, CDATA, comment and PI nodes
    /// hash their content. No pointers or addresses participate, so
    /// the value is stable across processes.
    ///
    /// `drop_ws_text` skips whitespace-only text nodes — matching
    /// moxml-ruby's `Node#digest(drop_ws_text:)`. Equality implies
    /// subtree equivalence under the flag semantics; inequality
    /// implies nothing (descend and decide). The engine's
    /// `LEPTRIS_DIGEST_ATTR_ORDER` environment opt-in is honored on
    /// every call.
    ///
    /// Returns [`Error::InvalidNode`] when `id` is not a node of this
    /// document that the engine can hash, or an error when the
    /// document cannot be prepared for the engine.
    pub fn node_digest(&self, id: NodeId, drop_ws_text: bool) -> Result<u64> {
        let flags = if drop_ws_text {
            ffi::LEPTRIS_DIGEST_DROP_WS_TEXT
        } else {
            ffi::LEPTRIS_DIGEST_DEFAULT
        };
        self.digest_with_raw_flags(id, flags)
    }

    /// Content-defined subtree digest with explicit [`DigestFlags`].
    pub fn node_digest_with_flags(&self, id: NodeId, flags: DigestFlags) -> Result<u64> {
        self.digest_with_raw_flags(id, flags.bits() as ffi::LeptrisDigestFlags)
    }

    fn digest_with_raw_flags(&self, id: NodeId, flags: ffi::LeptrisDigestFlags) -> Result<u64> {
        if id.0 >= self.nodes.len() {
            return Err(Error::InvalidNode);
        }
        let xml = self.engine_preparation_xml()?;
        let raw = RawDoc::from_xml(&xml).map_err(|error| {
            Error::InvalidContent(format!("cannot prepare document for digest: {error}"))
        })?;
        let target = self.map_node(&raw, id)?;
        Ok(unsafe { ffi::leptris_node_digest(target, flags) })
    }

    /// Serializes the document for the engine bridge: prolog nodes,
    /// root subtree and epilog nodes concatenated without the newline
    /// separators `serialize` inserts, because the engine reader keeps
    /// whitespace after a prolog comment/PI as a document-level text
    /// node, which would shift the arena/raw node mapping (the XPath
    /// bridge's rule).
    fn engine_preparation_xml(&self) -> Result<String> {
        let opts = SerializeOptions {
            xml_declaration: false,
            preserve_declaration: false,
            include_doctype: false,
            ..SerializeOptions::default()
        };
        let mut xml = String::new();
        for id in self.prolog() {
            xml.push_str(&self.to_xml_node_with(*id, &opts)?);
        }
        xml.push_str(&self.to_xml_node_with(self.root(), &opts)?);
        for id in self.epilog() {
            xml.push_str(&self.to_xml_node_with(*id, &opts)?);
        }
        Ok(xml)
    }

    fn map_node(&self, raw: &RawDoc, id: NodeId) -> Result<ffi::LeptrisNodeRef> {
        let ours = self.arena_preorder();
        let mut raw_nodes = unsafe { raw_preorder(raw.ptr) };
        raw_nodes.retain(
            |node| unsafe { ffi::leptris_node_get_type(*node) } != ffi::LEPTRIS_NODE_TYPE_DOCTYPE,
        );
        let arena_kind = self.node_kind_code(id)?;
        if raw_nodes.len() == ours.len() {
            for (index, arena_id) in ours.iter().enumerate() {
                if *arena_id != id {
                    continue;
                }
                let node = raw_nodes[index];
                if unsafe { ffi::leptris_node_get_type(node) } == arena_kind {
                    return Ok(node);
                }
                return Err(Error::InvalidNode);
            }
            return Err(Error::InvalidNode);
        }
        // Different shaping (e.g. engine-side entity expansion or a
        // dropped empty text node): map by document-order position
        // where the node kinds agree, as the XPath bridge does.
        let common = raw_nodes.len().min(ours.len());
        for index in 0..common {
            if ours[index] != id {
                continue;
            }
            let node = raw_nodes[index];
            if unsafe { ffi::leptris_node_get_type(node) } == arena_kind {
                return Ok(node);
            }
            return Err(Error::InvalidNode);
        }
        Err(Error::InvalidNode)
    }

    fn node_kind_code(&self, id: NodeId) -> Result<c_int> {
        Ok(match self.node_kind(id)? {
            NodeKind::Element => ffi::LEPTRIS_NODE_TYPE_ELEMENT,
            NodeKind::Text => ffi::LEPTRIS_NODE_TYPE_TEXT,
            NodeKind::CData => ffi::LEPTRIS_NODE_TYPE_CDATA,
            NodeKind::Comment => ffi::LEPTRIS_NODE_TYPE_COMMENT,
            NodeKind::ProcessingInstruction => ffi::LEPTRIS_NODE_TYPE_PI,
            NodeKind::EntityReference => ffi::LEPTRIS_NODE_TYPE_ENTITY_REF,
        })
    }

    /// Arena node order matching the serialized document: prolog
    /// nodes, root subtree (preorder), epilog nodes.
    fn arena_preorder(&self) -> Vec<NodeId> {
        let mut out = Vec::new();
        for id in self.prolog() {
            out.push(*id);
        }
        let mut stack = vec![self.root()];
        while let Some(id) = stack.pop() {
            out.push(id);
            if let Ok(children) = self.child_ids(id) {
                for child in children.into_iter().rev() {
                    stack.push(child);
                }
            }
        }
        for id in self.epilog() {
            out.push(*id);
        }
        out
    }
}

unsafe fn raw_subtree_preorder(node: ffi::LeptrisNodeRef, out: &mut Vec<ffi::LeptrisNodeRef>) {
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        if current.is_null() {
            continue;
        }
        out.push(current);
        let mut children = Vec::new();
        let mut child = ffi::leptris_node_first_child(current);
        while !child.is_null() {
            children.push(child);
            child = ffi::leptris_node_next_sibling(child);
        }
        for child in children.into_iter().rev() {
            stack.push(child);
        }
    }
}

unsafe fn raw_preorder(doc: *mut ffi::LeptrisDocument) -> Vec<ffi::LeptrisNodeRef> {
    let mut tops = Vec::new();
    let mut node = ffi::leptris_document_first_child(doc);
    while !node.is_null() {
        tops.push(node);
        node = ffi::leptris_node_next_sibling(node);
    }
    let mut out = Vec::new();
    for top in tops {
        raw_subtree_preorder(top, &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_engine_digest_of_the_original_document() {
        let xml =
            r#"<r xmlns:p="urn:p" a="1" p:b="2"><!-- c --><p:x y="1">t</p:x> <e/><?pi data?></r>"#;
        let raw = RawDoc::from_xml(xml).unwrap();
        let raw_root = unsafe { ffi::leptris_document_first_child(raw.ptr) };
        assert!(!raw_root.is_null());
        let doc = Document::parse(xml.as_bytes()).unwrap();
        for drop_ws in [false, true] {
            let flags = if drop_ws {
                ffi::LEPTRIS_DIGEST_DROP_WS_TEXT
            } else {
                ffi::LEPTRIS_DIGEST_DEFAULT
            };
            let direct = unsafe { ffi::leptris_node_digest(raw_root, flags) };
            assert_eq!(doc.node_digest(doc.root(), drop_ws).unwrap(), direct);
        }
        let all = [
            DigestFlags::NONE,
            DigestFlags::DROP_WS_TEXT,
            DigestFlags::ATTR_ORDER,
            DigestFlags::DROP_WS_TEXT | DigestFlags::ATTR_ORDER,
        ];
        for flags in all {
            let direct = unsafe {
                ffi::leptris_node_digest(raw_root, flags.bits() as ffi::LeptrisDigestFlags)
            };
            assert_eq!(
                doc.node_digest_with_flags(doc.root(), flags).unwrap(),
                direct
            );
        }
    }
}
