//! Catalog-driven schema/stylesheet composition (mirroring
//! `Moxml::Catalog::Composition` in moxml-ruby).
//!
//! Engines resolve relative `schemaLocation` / `href` references
//! themselves but accept no catalog resolver callback, so this module
//! prepares sources the engines can consume:
//!
//! * **XSD** — the schema graph (`xs:include`, `xs:import`,
//!   `xs:redefine`, `xs:override`) is resolved through the catalog and
//!   written to a private temporary directory with every
//!   `schemaLocation` rewritten to a sibling file name (engines resolve
//!   relative paths).
//! * **XSLT** — `xsl:include` / `xsl:import` modules are fetched
//!   through the catalog and inlined in document order, preserving the
//!   namespace bindings the module's top-level elements need.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::uri::URIUtils;
use super::{CatalogError, CatalogErrorReason, Resolver};
use crate::document::{Document, Error, NodeId, ParseConfig};
use crate::namespace_fixup;

const XSD_NS: &str = "http://www.w3.org/2001/XMLSchema";
const XSLT_NS: &str = "http://www.w3.org/1999/XSL/Transform";
const XSD_REF_ELEMENTS: [&str; 4] = ["include", "import", "redefine", "override"];
const XSLT_MODULE_ELEMENTS: [&str; 2] = ["include", "import"];
const XSLT_ROOT_ELEMENTS: [&str; 2] = ["stylesheet", "transform"];

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A private temporary directory removed on drop.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> Result<TempDir, CatalogError> {
        for _ in 0..1024 {
            let unique = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
            let path =
                std::env::temp_dir().join(format!("moxml-catalog-{}-{unique}", std::process::id()));
            match std::fs::create_dir(&path) {
                Ok(()) => return Ok(TempDir { path }),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => {
                    return Err(CatalogError::new(
                        CatalogErrorReason::ResourceError,
                        format!(
                            "cannot create temporary schema directory {}: {error}",
                            path.display()
                        ),
                    ));
                }
            }
        }
        Err(CatalogError::new(
            CatalogErrorReason::ResourceError,
            "cannot allocate a temporary schema directory",
        ))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// A prepared XSD schema graph in a private temporary directory. The
/// directory is removed when this value is dropped.
pub struct PreparedXsd {
    _tempdir: TempDir,
    root_paths: Vec<PathBuf>,
    root_sources: Vec<String>,
    root_locations: Vec<String>,
}

impl PreparedXsd {
    /// Filesystem paths of the rewritten root schema documents.
    pub fn root_paths(&self) -> &[PathBuf] {
        &self.root_paths
    }

    /// The original source text of each root schema document.
    pub fn root_sources(&self) -> &[String] {
        &self.root_sources
    }

    /// The resolved locations of the root schema documents.
    pub fn root_locations(&self) -> &[String] {
        &self.root_locations
    }
}

struct XsdRef {
    element: NodeId,
    location: String,
}

struct XsdNode {
    location: String,
    key: String,
    content: String,
    doc: Document,
    refs: Vec<XsdRef>,
}

/// Catalog composition over one resolver.
#[derive(Clone)]
pub struct Composition {
    resolver: Resolver,
}

impl Composition {
    /// Builds a composition helper over `resolver`.
    pub fn new(resolver: Resolver) -> Composition {
        Composition { resolver }
    }

    /// Resolves and prepares an XSD graph for `inputs` (paths or URIs)
    /// into a private temporary directory.
    pub fn prepare_xsd(&self, inputs: &[String]) -> Result<PreparedXsd, CatalogError> {
        if inputs.is_empty() {
            return Err(CatalogError::new(
                CatalogErrorReason::ResourceError,
                "schema set needs at least one path",
            ));
        }
        let tempdir = TempDir::new()?;
        let root_locations: Vec<String> = inputs
            .iter()
            .map(|input| self.resolve_input_location(input))
            .collect();
        let nodes = self.build_xsd_graph(&root_locations)?;
        let filenames = assign_xsd_filenames(&nodes);
        write_xsd_documents(&tempdir, &nodes, &filenames)?;
        let lookup: HashMap<&str, &XsdNode> =
            nodes.iter().map(|node| (node.key.as_str(), node)).collect();
        let mut root_paths = Vec::with_capacity(root_locations.len());
        let mut root_sources = Vec::with_capacity(root_locations.len());
        for location in &root_locations {
            let key = URIUtils::canonical_location(location);
            let node = lookup.get(key.as_str()).ok_or_else(|| {
                CatalogError::new(
                    CatalogErrorReason::ResourceError,
                    format!("prepared schema {location} is missing from the graph"),
                )
                .with_uri(location)
            })?;
            let filename = filenames
                .get(key.as_str())
                .map(String::as_str)
                .unwrap_or("schema.xsd");
            root_paths.push(tempdir.path().join(filename));
            root_sources.push(node.content.clone());
        }
        Ok(PreparedXsd {
            _tempdir: tempdir,
            root_paths,
            root_sources,
            root_locations,
        })
    }

    fn resolve_input_location(&self, input: &str) -> String {
        if URIUtils::has_scheme(input) {
            return self
                .resolver
                .resolve_uri(input, None)
                .unwrap_or_else(|| input.to_string());
        }
        if Path::new(input).exists() {
            let file_uri = URIUtils::path_to_file_uri(input);
            return self
                .resolver
                .resolve_uri(&file_uri, None)
                .unwrap_or(file_uri);
        }
        if let Some(mapped) = self.resolver.resolve_uri(input, None) {
            return mapped;
        }
        URIUtils::path_to_file_uri(input)
    }

    fn build_xsd_graph(&self, root_locations: &[String]) -> Result<Vec<XsdNode>, CatalogError> {
        let mut nodes = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut queue: VecDeque<String> = root_locations.iter().cloned().collect();
        while let Some(location) = queue.pop_front() {
            let key = URIUtils::canonical_location(&location);
            if !seen.insert(key.clone()) {
                continue;
            }
            let content = self.read_xsd_resource(&location)?;
            let doc = self.parse_xsd_document(&content, &location)?;
            let refs = self.collect_xsd_refs(&doc, &location)?;
            for reference in &refs {
                queue.push_back(reference.location.clone());
            }
            nodes.push(XsdNode {
                location,
                key,
                content,
                doc,
                refs,
            });
        }
        Ok(nodes)
    }

    fn read_xsd_resource(&self, location: &str) -> Result<String, CatalogError> {
        self.resolver.read(location).map_err(|error| {
            CatalogError::new(
                error.reason(),
                format!("cannot read schema {location}: {}", error.message()),
            )
            .with_uri(location)
        })
    }

    fn parse_xsd_document(&self, content: &str, location: &str) -> Result<Document, CatalogError> {
        let config = ParseConfig {
            allow_doctype: true,
            ..ParseConfig::default()
        };
        Document::parse_with_config(content.as_bytes(), &config).map_err(|error| {
            CatalogError::new(
                CatalogErrorReason::ResourceError,
                format!("cannot parse schema {location}: {error}"),
            )
            .with_uri(location)
        })
    }

    fn collect_xsd_refs(
        &self,
        document: &Document,
        location: &str,
    ) -> Result<Vec<XsdRef>, CatalogError> {
        let root = document.root();
        if !xsd_root(document, root) {
            return Ok(Vec::new());
        }
        let mut refs = Vec::new();
        let mut stack: Vec<NodeId> = document
            .child_elements(root)
            .unwrap_or_default()
            .into_iter()
            .rev()
            .collect();
        while let Some(element) = stack.pop() {
            if is_element(document, element, XSD_NS)
                && document
                    .local_name_ref(element)
                    .map(|name| XSD_REF_ELEMENTS.contains(&name))
                    .unwrap_or(false)
            {
                let raw = document
                    .attribute_value_ref(element, "schemaLocation")
                    .ok()
                    .flatten()
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if !raw.is_empty() {
                    let base = URIUtils::base_uri_for(document, element, Some(location));
                    let absolute = URIUtils::resolve(&raw, base.as_deref());
                    let mut resolved = self
                        .resolver
                        .resolve_uri(&raw, base.as_deref())
                        .or_else(|| self.resolver.resolve_uri(&absolute, None))
                        .unwrap_or(absolute);
                    if !URIUtils::has_scheme(&resolved) {
                        resolved = URIUtils::path_to_file_uri(&resolved);
                    }
                    refs.push(XsdRef {
                        element,
                        location: resolved,
                    });
                }
            }
            let children = document.child_elements(element).unwrap_or_default();
            for child in children.into_iter().rev() {
                stack.push(child);
            }
        }
        Ok(refs)
    }

    /// Resolves and inlines `xsl:include` / `xsl:import` modules in
    /// `source`, returning the stylesheet XML to compile.
    pub fn prepare_xslt(&self, source: &str, base_uri: Option<&str>) -> Result<String, Error> {
        let location = base_uri.and_then(|base| URIUtils::normalize_location(Some(base)));
        let mut document = self.parse_xslt_source(source, location.as_deref())?;
        let root = document.root();
        if !xslt_root(&document, root) {
            return Ok(source.to_string());
        }
        let has_modules = document
            .child_elements(root)
            .unwrap_or_default()
            .into_iter()
            .any(|child| xslt_module_element(&document, child));
        if !has_modules {
            return Ok(source.to_string());
        }
        self.process_xslt_document(&mut document, location.as_deref(), &mut Vec::new())?;
        document
            .to_xml()
            .map_err(|error| Error::Xslt(format!("cannot serialize stylesheet: {error}")))
    }

    fn parse_xslt_source(&self, source: &str, location: Option<&str>) -> Result<Document, Error> {
        let config = ParseConfig {
            base_uri: location.map(str::to_string),
            ..ParseConfig::default()
        };
        let document = Document::parse_with_config(source.as_bytes(), &config)
            .map_err(|error| Error::Xslt(format!("cannot parse stylesheet: {error}")))?;
        Ok(document)
    }

    fn process_xslt_document(
        &self,
        document: &mut Document,
        doc_location: Option<&str>,
        stack: &mut Vec<String>,
    ) -> Result<(), Error> {
        let root = document.root();
        if !xslt_root(document, root) {
            return Ok(());
        }
        let includes: Vec<NodeId> = document
            .child_elements(root)
            .unwrap_or_default()
            .into_iter()
            .filter(|child| xslt_module_element(document, *child))
            .collect();
        for include_element in includes {
            self.process_xslt_module(document, include_element, doc_location, stack)?;
        }
        Ok(())
    }

    fn process_xslt_module(
        &self,
        document: &mut Document,
        include_element: NodeId,
        doc_location: Option<&str>,
        stack: &mut Vec<String>,
    ) -> Result<(), Error> {
        let href = document
            .attribute_value(include_element, "href")
            .unwrap_or_default()
            .unwrap_or_default();
        if href.is_empty() {
            return Err(Error::Xslt("xsl:include/import without href".into()));
        }
        let include_base = URIUtils::base_uri_for(document, include_element, doc_location);
        let absolute = URIUtils::resolve(&href, include_base.as_deref());
        let mut resolved = self
            .resolver
            .resolve_uri(&href, include_base.as_deref())
            .or_else(|| self.resolver.resolve_uri(&absolute, None))
            .unwrap_or(absolute);
        if !URIUtils::has_scheme(&resolved) {
            resolved = URIUtils::path_to_file_uri(&resolved);
        }
        let key = URIUtils::canonical_location(&resolved);
        if stack.contains(&key) {
            return Err(Error::Xslt(format!("stylesheet inclusion loop: {href}")));
        }
        let content = self.resolver.read(&resolved).map_err(|error| {
            Error::Xslt(format!(
                "cannot resolve stylesheet module {href:?}: {}",
                error.message()
            ))
        })?;
        let mut included_doc = Document::parse_with_config(
            content.as_bytes(),
            &ParseConfig {
                base_uri: Some(resolved.clone()),
                ..ParseConfig::default()
            },
        )
        .map_err(|error| {
            Error::Xslt(format!(
                "cannot parse included stylesheet {resolved}: {error}"
            ))
        })?;
        stack.push(key);
        let outcome = self.process_xslt_document(&mut included_doc, Some(&resolved), stack);
        stack.pop();
        outcome?;

        let included_root = included_doc.root();
        if !xslt_root(&included_doc, included_root) {
            return Err(Error::Xslt(format!(
                "included stylesheet {href:?} is not an xsl:stylesheet"
            )));
        }
        let children = included_doc
            .child_elements(included_root)
            .map_err(|error| Error::Xslt(format!("cannot read included stylesheet: {error}")))?;
        for child in children {
            let markup = namespace_fixup::markup_all(&included_doc, child)
                .map_err(|error| Error::Xslt(format!("cannot copy included module: {error}")))?;
            let fragment = Document::parse_fragment(markup.as_bytes())
                .map_err(|error| Error::Xslt(format!("cannot copy included module: {error}")))?;
            let Some(first) = fragment.nodes().first().copied() else {
                continue;
            };
            let imported = document
                .import_node(fragment.document(), first)
                .map_err(|error| Error::Xslt(format!("cannot import included module: {error}")))?;
            document
                .insert_before(include_element, imported)
                .map_err(|error| Error::Xslt(format!("cannot insert included module: {error}")))?;
        }
        document
            .remove_node(include_element)
            .map_err(|error| Error::Xslt(format!("cannot remove include element: {error}")))?;
        Ok(())
    }
}

fn is_element(document: &Document, element: NodeId, namespace: &str) -> bool {
    document.namespace_uri_ref(element).ok().flatten() == Some(namespace)
}

fn xsd_root(document: &Document, root: NodeId) -> bool {
    is_element(document, root, XSD_NS)
        && document
            .local_name_ref(root)
            .map(|name| name == "schema")
            .unwrap_or(false)
}

fn xslt_root(document: &Document, root: NodeId) -> bool {
    is_element(document, root, XSLT_NS)
        && document
            .local_name_ref(root)
            .map(|name| XSLT_ROOT_ELEMENTS.contains(&name))
            .unwrap_or(false)
}

fn xslt_module_element(document: &Document, element: NodeId) -> bool {
    is_element(document, element, XSLT_NS)
        && document
            .local_name_ref(element)
            .map(|name| XSLT_MODULE_ELEMENTS.contains(&name))
            .unwrap_or(false)
}

fn assign_xsd_filenames(nodes: &[XsdNode]) -> HashMap<String, String> {
    let mut filenames = HashMap::new();
    for (index, node) in nodes.iter().enumerate() {
        let basename =
            URIUtils::file_uri_to_path(&node.location).unwrap_or_else(|| node.location.clone());
        let basename = Path::new(&basename)
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let basename = if basename.is_empty() {
            "schema.xsd".to_string()
        } else {
            basename
        };
        let safe: String = basename
            .chars()
            .map(|character| {
                if character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-') {
                    character
                } else {
                    '_'
                }
            })
            .collect();
        filenames.insert(node.key.clone(), format!("{index}_{safe}"));
    }
    filenames
}

fn write_xsd_documents(
    tempdir: &TempDir,
    nodes: &[XsdNode],
    filenames: &HashMap<String, String>,
) -> Result<(), CatalogError> {
    for (index, node) in nodes.iter().enumerate() {
        let filename = filenames
            .get(&node.key)
            .cloned()
            .unwrap_or_else(|| format!("{index}_schema.xsd"));
        let rewritten = if node.refs.is_empty() {
            node.content.clone()
        } else {
            let mut document = node.doc.clone();
            for reference in &node.refs {
                let target_key = URIUtils::canonical_location(&reference.location);
                let Some(target_filename) = filenames.get(&target_key) else {
                    return Err(CatalogError::new(
                        CatalogErrorReason::ResourceError,
                        format!(
                            "cannot rewrite schemaLocation {}: target is missing from the graph",
                            reference.location
                        ),
                    )
                    .with_uri(reference.location.clone()));
                };
                document
                    .set_attribute_str(reference.element, "schemaLocation", target_filename)
                    .map_err(|error| {
                        CatalogError::new(
                            CatalogErrorReason::ResourceError,
                            format!("cannot rewrite schemaLocation: {error}"),
                        )
                        .with_uri(reference.location.clone())
                    })?;
            }
            document.to_xml().map_err(|error| {
                CatalogError::new(
                    CatalogErrorReason::ResourceError,
                    format!("cannot serialize schema {}: {error}", node.key),
                )
                .with_uri(node.key.clone())
            })?
        };
        let target = tempdir.path().join(&filename);
        std::fs::write(&target, rewritten).map_err(|error| {
            CatalogError::new(
                CatalogErrorReason::ResourceError,
                format!("cannot write prepared schema {}: {error}", target.display()),
            )
            .with_uri(target.to_string_lossy().into_owned())
        })?;
    }
    Ok(())
}
