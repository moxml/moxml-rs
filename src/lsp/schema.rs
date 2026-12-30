//! Schema discovery and compilation for the language server.
//!
//! Schemas come from three sources, in order:
//! 1. the document's `xsi:schemaLocation` /
//!    `xsi:noNamespaceSchemaLocation` attributes (resolved through XML
//!    catalogs first, then relative to the document);
//! 2. configured catalog entries mapping a location or namespace URI to
//!    a local schema;
//! 3. `moxml.schemas` pattern associations from the server settings.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::document::Document;
use crate::lsp::catalog::{file_uri_to_path, Catalog};
use crate::lsp::config::{glob_matches, Settings};
use crate::{relaxng, schematron, xsd};

/// The XML Schema instance namespace (carries `xsi:schemaLocation`).
pub const XSI_NS: &str = "http://www.w3.org/2001/XMLSchema-instance";
const RELAXNG_NS: &str = "http://relaxng.org/ns/structure/1.0";
const SCHEMATRON_NS: &str = "http://purl.oclc.org/dsdl/schematron";

/// The validator family of a schema file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SchemaKind {
    Xsd,
    RelaxNg,
    Schematron,
}

/// One schema to validate a document against.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SchemaRef {
    pub kind: SchemaKind,
    pub path: PathBuf,
}

/// A compiled schema.
pub enum CompiledSchema {
    Xsd(xsd::Schema),
    RelaxNg(relaxng::Schema),
    Schematron(schematron::SchematronSchema),
}

impl CompiledSchema {
    pub fn kind(&self) -> SchemaKind {
        match self {
            CompiledSchema::Xsd(_) => SchemaKind::Xsd,
            CompiledSchema::RelaxNg(_) => SchemaKind::RelaxNg,
            CompiledSchema::Schematron(_) => SchemaKind::Schematron,
        }
    }
}

/// Discovers the schemas associated with a document.
///
/// `doc` is `None` when the text is not yet well-formed (completion
/// while typing); settings associations and catalogs still apply.
pub fn discover_schema_refs(
    doc: Option<&Document>,
    document_path: Option<&Path>,
    settings: &Settings,
    catalogs: &[Catalog],
    workspace_root: Option<&Path>,
) -> Vec<SchemaRef> {
    let (no_namespace, layered) = match doc {
        Some(doc) => schema_locations(doc),
        None => (Vec::new(), Vec::new()),
    };
    discover_schema_refs_from_locations(
        &no_namespace,
        &layered,
        document_path,
        settings,
        catalogs,
        workspace_root,
    )
}

/// Extracts the `xsi:schemaLocation` / `xsi:noNamespaceSchemaLocation`
/// declarations from a parsed document's root element.
pub fn schema_locations(doc: &Document) -> (Vec<String>, Vec<(Option<String>, String)>) {
    let mut no_namespace: Vec<String> = Vec::new();
    let mut layered: Vec<(Option<String>, String)> = Vec::new();
    let Ok(attributes) = doc.attributes(doc.root()) else {
        return (no_namespace, layered);
    };
    for attribute in attributes {
        if attribute.name.namespace.as_deref() != Some(XSI_NS) {
            continue;
        }
        match attribute.name.local.as_str() {
            "noNamespaceSchemaLocation" => {
                let location = attribute.value.trim();
                if !location.is_empty() {
                    no_namespace.push(location.to_string());
                }
            }
            "schemaLocation" => {
                let tokens: Vec<&str> = attribute.value.split_whitespace().collect();
                for pair in tokens.chunks_exact(2) {
                    layered.push((Some(pair[0].to_string()), pair[1].to_string()));
                }
            }
            _ => {}
        }
    }
    (no_namespace, layered)
}

/// Discovers the schemas associated with a document from explicit
/// schema-location declarations (as extracted by [`schema_locations`]
/// or, for an incomplete document, by the markup scanner), the
/// configured catalogs and the settings associations.
pub fn discover_schema_refs_from_locations(
    no_namespace: &[String],
    layered: &[(Option<String>, String)],
    document_path: Option<&Path>,
    settings: &Settings,
    catalogs: &[Catalog],
    workspace_root: Option<&Path>,
) -> Vec<SchemaRef> {
    let mut refs: Vec<SchemaRef> = Vec::new();
    let doc_dir = document_path.and_then(Path::parent);
    for location in no_namespace {
        if location.is_empty() {
            continue;
        }
        if let Some(path) = resolve_location(location, None, catalogs, doc_dir, workspace_root) {
            push_ref(&mut refs, schema_kind_for_path(&path), &path);
        }
    }
    for (namespace, location) in layered {
        if let Some(path) = resolve_location(
            location,
            namespace.as_deref(),
            catalogs,
            doc_dir,
            workspace_root,
        ) {
            push_ref(&mut refs, schema_kind_for_path(&path), &path);
        }
    }
    if let Some(doc_path) = document_path {
        for association in &settings.associations {
            if !association_matches(&association.pattern, doc_path, workspace_root) {
                continue;
            }
            let base = workspace_root
                .or(doc_dir)
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."));
            for spec in &association.schemas {
                let raw = PathBuf::from(&spec.path);
                let path = if raw.is_absolute() {
                    raw
                } else {
                    base.join(raw)
                };
                let kind = spec.kind.unwrap_or_else(|| schema_kind_for_path(&path));
                push_ref(&mut refs, kind, &path);
            }
        }
    }
    refs
}

fn push_ref(refs: &mut Vec<SchemaRef>, kind: SchemaKind, path: &Path) {
    let reference = SchemaRef {
        kind,
        path: path.to_path_buf(),
    };
    if !refs.contains(&reference) {
        refs.push(reference);
    }
}

fn association_matches(pattern: &str, document_path: &Path, workspace_root: Option<&Path>) -> bool {
    let full = document_path.to_string_lossy().replace('\\', "/");
    if glob_matches(pattern, &full) {
        return true;
    }
    if let Some(name) = document_path.file_name().and_then(|name| name.to_str()) {
        if glob_matches(pattern, name) {
            return true;
        }
    }
    if let Some(root) = workspace_root {
        if let Ok(relative) = document_path.strip_prefix(root) {
            let relative = relative.to_string_lossy().replace('\\', "/");
            if glob_matches(pattern, &relative) {
                return true;
            }
        }
    }
    false
}

fn resolve_location(
    location: &str,
    namespace: Option<&str>,
    catalogs: &[Catalog],
    doc_dir: Option<&Path>,
    workspace_root: Option<&Path>,
) -> Option<PathBuf> {
    for catalog in catalogs {
        if let Some(path) = catalog
            .resolve_system(location)
            .or_else(|| catalog.resolve_uri(location))
        {
            return Some(path);
        }
        if let Some(namespace) = namespace {
            if let Some(path) = catalog.resolve_uri(namespace) {
                return Some(path);
            }
        }
    }
    if let Some(path) = file_uri_to_path(location) {
        return Some(path);
    }
    if location.contains("://") || location.starts_with("urn:") {
        // Remote locations are never fetched; only a catalog can map them.
        return None;
    }
    let path = PathBuf::from(location);
    if path.is_absolute() {
        return Some(path);
    }
    if let Some(dir) = doc_dir {
        let candidate = dir.join(&path);
        if candidate.exists() || workspace_root.is_none() {
            return Some(candidate);
        }
    }
    workspace_root.map(|root| root.join(&path)).or(Some(path))
}

/// Determines the schema kind from the file extension, sniffing the
/// document root namespace for other extensions.
pub fn schema_kind_for_path(path: &Path) -> SchemaKind {
    let extension = path
        .extension()
        .and_then(|extension| extension.to_str())
        .map(str::to_ascii_lowercase);
    match extension.as_deref() {
        Some("xsd") => SchemaKind::Xsd,
        Some("rng") => SchemaKind::RelaxNg,
        Some("sch") => SchemaKind::Schematron,
        _ => sniff_schema_kind(path),
    }
}

fn sniff_schema_kind(path: &Path) -> SchemaKind {
    let Ok(text) = std::fs::read_to_string(path) else {
        return SchemaKind::Xsd;
    };
    let prefix: String = text.chars().take(8192).collect();
    if prefix.contains(RELAXNG_NS) {
        SchemaKind::RelaxNg
    } else if prefix.contains(SCHEMATRON_NS) {
        SchemaKind::Schematron
    } else {
        SchemaKind::Xsd
    }
}

/// Cache of compiled schemas keyed by path and kind.
#[derive(Default)]
pub struct SchemaRegistry {
    entries: HashMap<SchemaRef, Result<CompiledSchema, String>>,
}

impl SchemaRegistry {
    pub fn new() -> SchemaRegistry {
        SchemaRegistry::default()
    }

    /// Drops every compiled schema (used when the configuration
    /// changes the catalog or schema paths).
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Compiles a schema on first use and caches the result (including
    /// compile failures).
    pub fn get_or_compile(&mut self, reference: &SchemaRef) -> &Result<CompiledSchema, String> {
        self.entries
            .entry(reference.clone())
            .or_insert_with(|| compile(reference))
    }

    pub fn get(&self, reference: &SchemaRef) -> Option<&CompiledSchema> {
        self.entries
            .get(reference)
            .and_then(|entry| entry.as_ref().ok())
    }
}

fn compile(reference: &SchemaRef) -> Result<CompiledSchema, String> {
    match reference.kind {
        SchemaKind::Xsd => xsd::Schema::compile_file(&reference.path)
            .map(CompiledSchema::Xsd)
            .map_err(|error| {
                format!(
                    "cannot compile XSD schema {}: {error}",
                    reference.path.display()
                )
            }),
        SchemaKind::RelaxNg => relaxng::Schema::compile_file(&reference.path.to_string_lossy())
            .map(CompiledSchema::RelaxNg)
            .map_err(|error| {
                format!(
                    "cannot compile RELAX NG schema {}: {error}",
                    reference.path.display()
                )
            }),
        SchemaKind::Schematron => schematron::SchematronSchema::parse_file(&reference.path)
            .map(CompiledSchema::Schematron)
            .map_err(|error| {
                format!(
                    "cannot compile Schematron schema {}: {error}",
                    reference.path.display()
                )
            }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_schema_location_pairs_and_settings_associations() {
        let settings = Settings::default();
        let doc = Document::parse(
            br#"<note xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
                     xsi:noNamespaceSchemaLocation="note.xsd"/>"#,
        )
        .unwrap();
        let refs = discover_schema_refs(
            Some(&doc),
            Some(Path::new("/work/note.xml")),
            &settings,
            &[],
            Some(Path::new("/work")),
        );
        assert_eq!(
            refs,
            vec![SchemaRef {
                kind: SchemaKind::Xsd,
                path: PathBuf::from("/work/note.xsd")
            }]
        );

        let mut settings = Settings::default();
        settings.associations.push(crate::lsp::config::Association {
            pattern: "**/*.xml".to_string(),
            schemas: vec![crate::lsp::config::SchemaSpec {
                kind: None,
                path: "schemas/note.xsd".to_string(),
            }],
        });
        let refs = discover_schema_refs(
            None,
            Some(Path::new("/work/docs/note.xml")),
            &settings,
            &[],
            Some(Path::new("/work")),
        );
        assert_eq!(
            refs,
            vec![SchemaRef {
                kind: SchemaKind::Xsd,
                path: PathBuf::from("/work/schemas/note.xsd")
            }]
        );
    }

    #[test]
    fn remote_locations_require_a_catalog() {
        let catalog = Catalog::parse_str(
            r#"<catalog xmlns="urn:oasis:names:tc:entity:xmlns:xml:catalog">
                 <rewriteSystem systemIdStartString="http://example.com/schemas/" rewritePrefix="/local/xsd/"/>
               </catalog>"#,
            Path::new("/"),
        )
        .unwrap();
        let doc = Document::parse(
            br#"<note xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
                     xsi:noNamespaceSchemaLocation="http://example.com/schemas/note.xsd"/>"#,
        )
        .unwrap();
        let refs = discover_schema_refs(
            Some(&doc),
            Some(Path::new("/work/note.xml")),
            &Settings::default(),
            &[catalog],
            Some(Path::new("/work")),
        );
        assert_eq!(refs[0].path, PathBuf::from("/local/xsd/note.xsd"));

        let refs = discover_schema_refs(
            Some(&doc),
            Some(Path::new("/work/note.xml")),
            &Settings::default(),
            &[],
            Some(Path::new("/work")),
        );
        assert!(refs.is_empty());
    }
}
