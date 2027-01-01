//! A parsed OASIS XML Catalogs 1.1 catalog entry file.
//!
//! The catalog document is parsed with the moxml document arena; only
//! the flattened, normalized entries in document order are retained.
//! Resolution semantics live in [`super::Resolver`].

use super::uri::{Prefer, URIUtils};
use super::{CatalogError, CatalogErrorReason};

/// The catalog namespace (`urn:oasis:names:tc:entity:xmlns:xml:catalog`).
pub const CATALOG_NS: &str = "urn:oasis:names:tc:entity:xmlns:xml:catalog";

/// The OASIS XML Catalogs 1.1 entry kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryKind {
    System,
    RewriteSystem,
    SystemSuffix,
    Public,
    RewriteUri,
    Uri,
    UriSuffix,
    DelegateSystem,
    DelegatePublic,
    DelegateUri,
    NextCatalog,
}

/// One flattened catalog entry. `match_value` is the normalized
/// comparison value (`systemId`, `systemIdStartString`, `publicId`,
/// `name`, ...); `value` is the absolutized target (`uri`,
/// `rewritePrefix`, `catalog`); `prefer` is the effective `prefer`
/// value in force where the entry occurred.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    kind: EntryKind,
    match_value: Option<String>,
    value: String,
    prefer: Option<Prefer>,
    order: usize,
}

impl Entry {
    /// The entry kind.
    pub fn kind(&self) -> EntryKind {
        self.kind
    }

    /// The normalized comparison value (`None` for `nextCatalog`).
    pub fn match_value(&self) -> Option<&str> {
        self.match_value.as_deref()
    }

    /// The absolutized target value.
    pub fn value(&self) -> &str {
        &self.value
    }

    /// The effective `prefer` in force where the entry occurred.
    pub fn prefer(&self) -> Option<Prefer> {
        self.prefer
    }

    /// The entry's document order index.
    pub fn order(&self) -> usize {
        self.order
    }
}

/// A parsed OASIS XML Catalogs 1.1 catalog document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogDocument {
    uri: Option<String>,
    entries: Vec<Entry>,
}

enum ValueKind {
    Uri,
    Prefix,
}

struct Shape {
    kind: EntryKind,
    match_key: Option<&'static str>,
    value_key: &'static str,
    value_kind: ValueKind,
}

fn entry_shape(local: &str) -> Option<Shape> {
    Some(match local {
        "system" => Shape {
            kind: EntryKind::System,
            match_key: Some("systemId"),
            value_key: "uri",
            value_kind: ValueKind::Uri,
        },
        "rewriteSystem" => Shape {
            kind: EntryKind::RewriteSystem,
            match_key: Some("systemIdStartString"),
            value_key: "rewritePrefix",
            value_kind: ValueKind::Prefix,
        },
        "systemSuffix" => Shape {
            kind: EntryKind::SystemSuffix,
            match_key: Some("systemIdSuffix"),
            value_key: "uri",
            value_kind: ValueKind::Uri,
        },
        "public" => Shape {
            kind: EntryKind::Public,
            match_key: Some("publicId"),
            value_key: "uri",
            value_kind: ValueKind::Uri,
        },
        "rewriteURI" => Shape {
            kind: EntryKind::RewriteUri,
            match_key: Some("uriStartString"),
            value_key: "rewritePrefix",
            value_kind: ValueKind::Prefix,
        },
        "uri" => Shape {
            kind: EntryKind::Uri,
            match_key: Some("name"),
            value_key: "uri",
            value_kind: ValueKind::Uri,
        },
        "uriSuffix" => Shape {
            kind: EntryKind::UriSuffix,
            match_key: Some("uriSuffix"),
            value_key: "uri",
            value_kind: ValueKind::Uri,
        },
        "delegateSystem" => Shape {
            kind: EntryKind::DelegateSystem,
            match_key: Some("systemIdStartString"),
            value_key: "catalog",
            value_kind: ValueKind::Uri,
        },
        "delegatePublic" => Shape {
            kind: EntryKind::DelegatePublic,
            match_key: Some("publicIdStartString"),
            value_key: "catalog",
            value_kind: ValueKind::Uri,
        },
        "delegateURI" => Shape {
            kind: EntryKind::DelegateUri,
            match_key: Some("uriStartString"),
            value_key: "catalog",
            value_kind: ValueKind::Uri,
        },
        "nextCatalog" => Shape {
            kind: EntryKind::NextCatalog,
            match_key: None,
            value_key: "catalog",
            value_kind: ValueKind::Uri,
        },
        _ => return None,
    })
}

impl CatalogDocument {
    /// Parses `source` (catalog XML) into a [`CatalogDocument`] whose base
    /// URI is `uri`. Returns an error when the source is not well-formed
    /// or is not a catalog in the OASIS catalog namespace (the resolver
    /// ignores such resources per XML Catalogs 1.1 §8).
    pub fn parse(source: &str, uri: Option<&str>) -> Result<CatalogDocument, CatalogError> {
        let document = crate::document::Document::parse(source.as_bytes()).map_err(|err| {
            CatalogError::new(
                CatalogErrorReason::Malformed,
                format!("catalog is not well-formed XML: {err}"),
            )
        })?;
        let root = document.root();
        let is_catalog = document.local_name(root).ok().as_deref() == Some("catalog")
            && document.namespace_uri(root).ok().flatten().as_deref() == Some(CATALOG_NS);
        if !is_catalog {
            return Err(CatalogError::new(
                CatalogErrorReason::Malformed,
                "not an OASIS XML Catalog document",
            ));
        }
        let mut base = uri.map(str::to_string);
        if let Some(root_base) = attribute(&document, root, "xml:base") {
            if !root_base.is_empty() {
                base = Some(URIUtils::resolve(&root_base, base.as_deref()));
            }
        }
        let prefer = attribute(&document, root, "prefer").and_then(|value| Prefer::parse(&value));
        let mut entries = Vec::new();
        let mut order = 0usize;
        walk(&document, root, base, prefer, &mut entries, &mut order);
        Ok(CatalogDocument {
            uri: uri.map(str::to_string),
            entries,
        })
    }

    /// The catalog document base URI.
    pub fn uri(&self) -> Option<&str> {
        self.uri.as_deref()
    }

    /// Every entry in document order.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Entries of one kind, in document order.
    pub fn entries_of(&self, kind: EntryKind) -> Vec<&Entry> {
        self.entries
            .iter()
            .filter(|entry| entry.kind == kind)
            .collect()
    }
}

fn walk(
    document: &crate::document::Document,
    parent: crate::document::NodeId,
    base: Option<String>,
    prefer: Option<Prefer>,
    entries: &mut Vec<Entry>,
    order: &mut usize,
) {
    let children = document.child_elements(parent).unwrap_or_default();
    for child in children {
        let namespace = document.namespace_uri(child).ok().flatten();
        if namespace.as_deref() != Some(CATALOG_NS) {
            continue;
        }
        let child_base = match attribute(document, child, "xml:base") {
            Some(value) if !value.is_empty() => Some(URIUtils::resolve(&value, base.as_deref())),
            _ => base.clone(),
        };
        let child_prefer = attribute(document, child, "prefer")
            .and_then(|value| Prefer::parse(&value))
            .or(prefer);
        let local = document.local_name(child).unwrap_or_default();
        match local.as_str() {
            // An embedded catalog element behaves like a group.
            "group" | "catalog" => {
                walk(document, child, child_base, child_prefer, entries, order);
            }
            _ => add_entry(
                document,
                child,
                &local,
                child_base.as_deref(),
                child_prefer,
                entries,
                order,
            ),
        }
    }
}

fn add_entry(
    document: &crate::document::Document,
    node: crate::document::NodeId,
    local: &str,
    base: Option<&str>,
    prefer: Option<Prefer>,
    entries: &mut Vec<Entry>,
    order: &mut usize,
) {
    let Some(shape) = entry_shape(local) else {
        return;
    };
    let match_raw = match shape.match_key {
        Some(key) => match attribute(document, node, key) {
            Some(value) if !value.is_empty() => Some(value),
            _ => return,
        },
        None => None,
    };
    let Some(raw_value) = attribute(document, node, shape.value_key) else {
        return;
    };
    if raw_value.is_empty() {
        return;
    }
    let value = absolutize(&raw_value, base, &shape.value_kind);
    let match_value = match_raw
        .as_deref()
        .map(|raw| normalize_match(shape.kind, raw));
    entries.push(Entry {
        kind: shape.kind,
        match_value,
        value,
        prefer,
        order: *order,
    });
    *order += 1;
}

fn normalize_match(kind: EntryKind, raw: &str) -> String {
    match kind {
        EntryKind::Public | EntryKind::DelegatePublic => {
            if URIUtils::publicid_urn(raw) {
                URIUtils::unwrap_publicid_urn(raw)
            } else {
                URIUtils::normalize_public_id(raw)
            }
        }
        _ => URIUtils::normalize_uri(raw),
    }
}

fn absolutize(value: &str, base: Option<&str>, kind: &ValueKind) -> String {
    let Some(base) = base else {
        return value.to_string();
    };
    if base.is_empty() {
        return value.to_string();
    }
    match kind {
        ValueKind::Uri => URIUtils::resolve(value, Some(base)),
        ValueKind::Prefix => {
            if value.is_empty() {
                value.to_string()
            } else {
                URIUtils::resolve(value, Some(base))
            }
        }
    }
}

fn attribute(
    document: &crate::document::Document,
    node: crate::document::NodeId,
    name: &str,
) -> Option<String> {
    document
        .attribute(node, name)
        .ok()
        .flatten()
        .map(|attribute| attribute.value)
}
