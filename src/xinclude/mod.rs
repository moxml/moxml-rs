//! XInclude 1.0 processing (mirrors `Moxml::XInclude` in moxml-ruby).
//!
//! Processing is opt-in: nothing is resolved or fetched unless the
//! caller invokes [`process`] / [`process_with_options`].
//!
//! Supported: `href`, `parse="xml"|"text"`, `encoding`, `xpointer`
//! (`element()`, `xpointer()` / `xpath()` and full XPointer `xmlns()`
//! parts), `xi:fallback`, `xml:base` fixup, namespace fixup and
//! inclusion-loop detection. `accept` / `accept-language` are
//! content-negotiation hints and are ignored.
//!
//! When a [`crate::catalog::Resolver`] is supplied, `xi:include` hrefs
//! are mapped through `resolve_uri` and resources are read through the
//! resolver's local-file / no-network policy.

pub mod xpointer;

use std::fmt;

use crate::catalog::uri::{Prefer, URIUtils};
use crate::catalog::Resolver;
use crate::document::{Document, NodeId, NodeKind, ParseConfig, QName, XML_NS};
use crate::namespace_fixup;

/// The XInclude namespace.
pub const XI_NS: &str = "http://www.w3.org/2001/XInclude";

/// Maximum include nesting depth (matches moxml-ruby).
pub const MAX_INCLUDE_DEPTH: usize = 128;

/// The stable XInclude failure reasons (matching moxml-ruby's symbols).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XIncludeErrorReason {
    /// Malformed `xi:include` / `xi:fallback` placement or attributes.
    MalformedInclude,
    /// The resource could not be acquired and no fallback absorbed it.
    ResourceError,
    /// An inclusion loop was detected over (location, xpointer) pairs.
    InclusionLoop,
    /// A fatal XInclude processing error (encoding, node type, depth).
    FatalError,
}

impl XIncludeErrorReason {
    /// The reason code name.
    pub fn as_str(self) -> &'static str {
        match self {
            XIncludeErrorReason::MalformedInclude => "malformed_include",
            XIncludeErrorReason::ResourceError => "resource_error",
            XIncludeErrorReason::InclusionLoop => "inclusion_loop",
            XIncludeErrorReason::FatalError => "fatal_error",
        }
    }
}

/// An XInclude processing failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XIncludeError {
    reason: XIncludeErrorReason,
    href: Option<String>,
    message: String,
}

impl XIncludeError {
    /// Builds an error with a reason and message.
    pub fn new(reason: XIncludeErrorReason, message: impl Into<String>) -> XIncludeError {
        XIncludeError {
            reason,
            href: None,
            message: message.into(),
        }
    }

    /// Attaches the offending `href`.
    pub fn with_href(mut self, href: Option<&str>) -> XIncludeError {
        self.href = href.map(str::to_string);
        self
    }

    /// The reason code.
    pub fn reason(&self) -> XIncludeErrorReason {
        self.reason
    }

    /// The offending `href`, when known.
    pub fn href(&self) -> Option<&str> {
        self.href.as_deref()
    }

    /// The diagnostic message.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for XIncludeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.href {
            Some(href) => write!(f, "{}: {href}", self.message),
            None => f.write_str(&self.message),
        }
    }
}

impl std::error::Error for XIncludeError {}

/// XInclude processing options.
#[derive(Debug, Clone)]
pub struct XIncludeOptions {
    resolver: Option<Resolver>,
    base_uri: Option<String>,
    no_network: bool,
}

impl Default for XIncludeOptions {
    fn default() -> XIncludeOptions {
        XIncludeOptions {
            resolver: None,
            base_uri: None,
            no_network: true,
        }
    }
}

impl XIncludeOptions {
    /// Default options (`no_network = true`, no catalog).
    pub fn new() -> XIncludeOptions {
        XIncludeOptions::default()
    }

    /// Sets the catalog resolver used for href mapping and resource reads.
    pub fn with_resolver(mut self, resolver: Resolver) -> XIncludeOptions {
        self.resolver = Some(resolver);
        self
    }

    /// Sets the document base URI used to resolve relative hrefs.
    pub fn with_base_uri(mut self, base_uri: impl Into<String>) -> XIncludeOptions {
        self.base_uri = Some(base_uri.into());
        self
    }

    /// Sets the network posture of the default file resolver (when no
    /// explicit resolver is supplied).
    pub fn no_network(mut self, no_network: bool) -> XIncludeOptions {
        self.no_network = no_network;
        self
    }
}

/// Processes XInclude elements in `document` in place with default
/// options and returns the document reference for chaining.
pub fn process(document: &mut Document) -> Result<(), XIncludeError> {
    process_with_options(document, &XIncludeOptions::new())
}

/// Processes XInclude elements in `document` in place.
pub fn process_with_options(
    document: &mut Document,
    options: &XIncludeOptions,
) -> Result<(), XIncludeError> {
    let document_base =
        URIUtils::normalize_location(options.base_uri.as_deref().or(document.base_uri()));
    let resolver = options.resolver.clone().unwrap_or_else(|| {
        Resolver::with_catalogs(Vec::<String>::new())
            .with_prefer(Prefer::Public)
            .with_no_network(options.no_network)
            .with_allow_local_files(true)
            .with_cache(true)
    });
    let source_key = document_base
        .as_deref()
        .map(URIUtils::canonical_location)
        .unwrap_or_else(|| "@moxml:xinclude:source".to_string());
    let source_snapshot = if source_reference_needed(document) {
        Some(document.clone())
    } else {
        None
    };
    let mut processor = Processor {
        resolver,
        chain: Vec::new(),
        include_depth: 0,
        source_key,
        source_snapshot,
    };
    processor.process_document(document, &document_base)
}

enum AcquireError {
    Resource(String),
    Fatal(XIncludeError),
}

struct Processor {
    resolver: Resolver,
    chain: Vec<(String, String)>,
    include_depth: usize,
    source_key: String,
    source_snapshot: Option<Document>,
}

impl Processor {
    fn process_document(
        &mut self,
        document: &mut Document,
        document_base: &Option<String>,
    ) -> Result<(), XIncludeError> {
        let root = document.root();
        if is_xi_element(document, root, Some("include")) {
            self.process_include(document, document_base, root, None, true)
        } else if is_xi_element(document, root, Some("fallback")) {
            Err(XIncludeError::new(
                XIncludeErrorReason::MalformedInclude,
                "xi:fallback is not a child of xi:include",
            ))
        } else {
            self.process_children(document, document_base, root)
        }
    }

    fn process_children(
        &mut self,
        document: &mut Document,
        document_base: &Option<String>,
        parent: NodeId,
    ) -> Result<(), XIncludeError> {
        let children = document.child_elements(parent).unwrap_or_default();
        for node in children {
            if document.node_kind(node).ok() != Some(NodeKind::Element) {
                continue;
            }
            if is_xi_element(document, node, Some("include")) {
                self.process_include(document, document_base, node, Some(parent), false)?;
            } else if is_xi_element(document, node, Some("fallback")) {
                return Err(XIncludeError::new(
                    XIncludeErrorReason::MalformedInclude,
                    "xi:fallback is not a child of xi:include",
                ));
            } else {
                self.process_children(document, document_base, node)?;
            }
        }
        Ok(())
    }

    fn process_include(
        &mut self,
        document: &mut Document,
        document_base: &Option<String>,
        node: NodeId,
        parent: Option<NodeId>,
        is_root: bool,
    ) -> Result<(), XIncludeError> {
        self.include_depth += 1;
        let saved_chain = self.chain.len();
        let result = if self.include_depth > MAX_INCLUDE_DEPTH {
            Err(XIncludeError::new(
                XIncludeErrorReason::FatalError,
                format!("XInclude nesting limit exceeded (depth {MAX_INCLUDE_DEPTH})"),
            )
            .with_href(attribute_value(document, node, "href").as_deref()))
        } else {
            self.process_include_inner(document, document_base, node, parent, is_root)
        };
        self.chain.truncate(saved_chain);
        self.include_depth -= 1;
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn process_include_inner(
        &mut self,
        document: &mut Document,
        document_base: &Option<String>,
        node: NodeId,
        parent: Option<NodeId>,
        is_root: bool,
    ) -> Result<(), XIncludeError> {
        let fallback = fallback_child(document, node)?;
        let href = attribute_value(document, node, "href");
        let parse_mode = attribute_value(document, node, "parse").unwrap_or_else(|| "xml".into());
        let xpointer = attribute_value(document, node, "xpointer");
        validate_include(&parse_mode, xpointer.is_some(), href.as_deref())?;
        let include_base = URIUtils::base_uri_for(document, node, document_base.as_deref());

        let href_missing = href.as_deref().is_none_or(str::is_empty);
        let (key, location) = if parse_mode == "text" {
            (None, None)
        } else if href_missing {
            (
                Some((
                    self.source_key.clone(),
                    xpointer.clone().unwrap_or_default(),
                )),
                None,
            )
        } else {
            let location = resolve_location(
                href.as_deref().unwrap_or(""),
                include_base.as_deref(),
                &self.resolver,
            );
            let key = (
                URIUtils::canonical_location(&location),
                xpointer.clone().unwrap_or_default(),
            );
            (Some(key), Some(location))
        };

        if let Some((location_key, _)) = &key {
            if self.chain.iter().any(|(prior, _)| prior == location_key) {
                let detail = xpointer
                    .as_deref()
                    .filter(|value| !value.is_empty())
                    .map(|value| format!(" ({value})"))
                    .unwrap_or_default();
                return Err(XIncludeError::new(
                    XIncludeErrorReason::InclusionLoop,
                    format!(
                        "inclusion loop detected for {:?}{detail}",
                        href.as_deref().unwrap_or("")
                    ),
                )
                .with_href(href.as_deref()));
            }
        }
        let pushed = key.is_some();
        if let Some(key) = key {
            self.chain.push(key);
        }

        let acquired = self.acquire_items(
            document,
            document_base,
            node,
            parent,
            href.as_deref(),
            &parse_mode,
            xpointer.as_deref(),
            location.as_deref(),
            include_base.as_deref(),
        );
        let items = match acquired {
            Ok(items) => items,
            Err(AcquireError::Fatal(error)) => return Err(error),
            Err(AcquireError::Resource(message)) => {
                if pushed {
                    self.chain.pop();
                }
                let Some(fallback) = fallback else {
                    return Err(XIncludeError::new(
                        XIncludeErrorReason::ResourceError,
                        format!(
                            "XInclude failed for {:?}: {message}",
                            href.as_deref().unwrap_or("")
                        ),
                    )
                    .with_href(href.as_deref()));
                };
                let items = document.child_ids(fallback).map_err(|err| {
                    XIncludeError::new(
                        XIncludeErrorReason::FatalError,
                        format!("cannot read xi:fallback content: {err}"),
                    )
                })?;
                return self.insert_and_process(
                    document,
                    document_base,
                    node,
                    parent,
                    is_root,
                    items,
                );
            }
        };
        self.insert_and_process(document, document_base, node, parent, is_root, items)
    }

    #[allow(clippy::too_many_arguments)]
    fn acquire_items(
        &mut self,
        document: &mut Document,
        document_base: &Option<String>,
        node: NodeId,
        parent: Option<NodeId>,
        href: Option<&str>,
        parse_mode: &str,
        xpointer: Option<&str>,
        location: Option<&str>,
        include_base: Option<&str>,
    ) -> Result<Vec<NodeId>, AcquireError> {
        let href_missing = href.is_none_or(str::is_empty);
        if parse_mode == "text" {
            let text = self.acquire_text(document, node, href, include_base)?;
            let id = document.create_text(&text).map_err(|err| {
                AcquireError::Fatal(XIncludeError::new(
                    XIncludeErrorReason::FatalError,
                    format!("cannot insert included text: {err}"),
                ))
            })?;
            return Ok(vec![id]);
        }
        let parent_base = parent_base_uri(document, parent, document_base.as_deref());
        if href_missing {
            if xpointer.is_none_or(str::is_empty) {
                return Err(AcquireError::Resource(
                    "xi:include without href or xpointer has no content".to_string(),
                ));
            }
            let Some(snapshot) = self.source_snapshot.as_ref() else {
                return Err(AcquireError::Resource(
                    "same-document source is unavailable".to_string(),
                ));
            };
            let selected = select_items(
                document,
                snapshot,
                xpointer,
                document_base.as_deref(),
                parent_base.as_deref(),
                parent,
            )?;
            return Ok(selected);
        }
        let location = match location {
            Some(location) => location.to_string(),
            None => resolve_location(href.unwrap_or(""), include_base, &self.resolver),
        };
        let content = self.read_resource(&location)?;
        let mut acquired = parse_acquired(&content, &location)?;
        let acquired_base = Some(location.clone());
        // Nested includes inside the acquired resource resolve against
        // that resource's own URI.
        self.process_document(&mut acquired, &acquired_base)
            .map_err(AcquireError::Fatal)?;
        select_items(
            document,
            &acquired,
            xpointer,
            Some(&location),
            parent_base.as_deref(),
            parent,
        )
    }

    fn acquire_text(
        &self,
        document: &Document,
        node: NodeId,
        href: Option<&str>,
        include_base: Option<&str>,
    ) -> Result<String, AcquireError> {
        let raw: Vec<u8> = if href.is_none_or(str::is_empty) {
            document
                .to_xml()
                .map_err(|err| {
                    AcquireError::Fatal(XIncludeError::new(
                        XIncludeErrorReason::FatalError,
                        format!("cannot serialize source document: {err}"),
                    ))
                })?
                .into_bytes()
        } else {
            let location = resolve_location(href.unwrap_or(""), include_base, &self.resolver);
            self.read_resource(&location)?
        };
        let encoding_attr = attribute_value(document, node, "encoding");
        decode_text(&raw, encoding_attr.as_deref())
    }

    fn read_resource(&self, location: &str) -> Result<Vec<u8>, AcquireError> {
        self.resolver
            .read_bytes(location)
            .map_err(|err| AcquireError::Resource(err.to_string()))
    }

    fn insert_and_process(
        &mut self,
        document: &mut Document,
        document_base: &Option<String>,
        node: NodeId,
        parent: Option<NodeId>,
        is_root: bool,
        items: Vec<NodeId>,
    ) -> Result<(), XIncludeError> {
        if is_root || parent.is_none() {
            let mut elements = Vec::new();
            for item in &items {
                match document.node_kind(*item).ok() {
                    Some(NodeKind::Element) => elements.push(*item),
                    Some(NodeKind::Text) | Some(NodeKind::CData) => {
                        return Err(XIncludeError::new(
                            XIncludeErrorReason::FatalError,
                            "document-level xi:include must produce exactly one element",
                        ));
                    }
                    _ => {}
                }
            }
            if elements.len() != 1 {
                return Err(XIncludeError::new(
                    XIncludeErrorReason::FatalError,
                    "document-level xi:include must produce exactly one element",
                ));
            }
            let replacement = elements[0];
            let extras: Vec<NodeId> = items
                .iter()
                .copied()
                .filter(|item| *item != replacement)
                .collect();
            document.set_root(replacement).map_err(|err| {
                XIncludeError::new(
                    XIncludeErrorReason::FatalError,
                    format!("cannot replace document root: {err}"),
                )
            })?;
            for extra in extras {
                append_document_extra(document, extra)?;
            }
            return self.process_inserted(document, document_base, &items, None);
        }
        let parent = parent.expect("checked above");
        for item in &items {
            if *item != node {
                document.insert_before(node, *item).map_err(|err| {
                    XIncludeError::new(
                        XIncludeErrorReason::FatalError,
                        format!("cannot insert included node: {err}"),
                    )
                })?;
            }
        }
        document.remove_node(node).map_err(|err| {
            XIncludeError::new(
                XIncludeErrorReason::FatalError,
                format!("cannot remove xi:include: {err}"),
            )
        })?;
        self.process_inserted(document, document_base, &items, Some(parent))
    }

    fn process_inserted(
        &mut self,
        document: &mut Document,
        document_base: &Option<String>,
        items: &[NodeId],
        parent: Option<NodeId>,
    ) -> Result<(), XIncludeError> {
        for item in items {
            if document.node_kind(*item).ok() != Some(NodeKind::Element) {
                continue;
            }
            if is_xi_element(document, *item, Some("include")) {
                let is_root = parent.is_none() && document.root() == *item;
                self.process_include(document, document_base, *item, parent, is_root)?;
            } else if is_xi_element(document, *item, Some("fallback")) {
                return Err(XIncludeError::new(
                    XIncludeErrorReason::MalformedInclude,
                    "xi:fallback is not a child of xi:include",
                ));
            } else {
                self.process_children(document, document_base, *item)?;
            }
        }
        Ok(())
    }
}

fn append_document_extra(document: &mut Document, id: NodeId) -> Result<(), XIncludeError> {
    match document.node_kind(id).ok() {
        Some(NodeKind::Comment) => {
            let text = document.content(id).unwrap_or_default();
            document.add_epilog_comment(&text).map_err(|err| {
                XIncludeError::new(
                    XIncludeErrorReason::FatalError,
                    format!("cannot place document-level comment: {err}"),
                )
            })?;
            Ok(())
        }
        Some(NodeKind::ProcessingInstruction) => {
            let target = document.node_name(id).unwrap_or_default();
            let data = document.content(id).unwrap_or_default();
            document.add_epilog_pi(&target, &data).map_err(|err| {
                XIncludeError::new(
                    XIncludeErrorReason::FatalError,
                    format!("cannot place document-level processing instruction: {err}"),
                )
            })?;
            Ok(())
        }
        Some(NodeKind::Element) => Ok(()),
        _ => Err(XIncludeError::new(
            XIncludeErrorReason::FatalError,
            "cannot include node of this type at document level",
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn select_items(
    target: &mut Document,
    acquired: &Document,
    xpointer: Option<&str>,
    acquired_base: Option<&str>,
    parent_base: Option<&str>,
    host_parent: Option<NodeId>,
) -> Result<Vec<NodeId>, AcquireError> {
    let selections = if xpointer.is_none_or(str::is_empty) {
        vec![xpointer::XPointerNode::Node(acquired.root())]
    } else {
        let pointer = xpointer.unwrap_or("");
        let selected = xpointer::evaluate(acquired, pointer)
            .map_err(|err| AcquireError::Resource(err.to_string()))?;
        if selected.is_empty() {
            return Err(AcquireError::Resource(format!(
                "XPointer {pointer:?} matched nothing"
            )));
        }
        selected
    };
    let mut out = Vec::with_capacity(selections.len());
    for selected in selections {
        let id = match selected {
            xpointer::XPointerNode::Attribute | xpointer::XPointerNode::Namespace => {
                return Err(AcquireError::Fatal(XIncludeError::new(
                    XIncludeErrorReason::FatalError,
                    "XPointer selected an attribute or namespace node",
                )));
            }
            xpointer::XPointerNode::Node(id) => id,
        };
        let effective_base = if acquired.node_kind(id).ok() == Some(NodeKind::Element) {
            URIUtils::base_uri_for(acquired, id, acquired_base)
        } else {
            None
        };
        out.push(prepare_item(
            target,
            acquired,
            id,
            effective_base.as_deref(),
            parent_base,
            host_parent,
        )?);
    }
    Ok(out)
}

fn prepare_item(
    target: &mut Document,
    acquired: &Document,
    id: NodeId,
    effective_base: Option<&str>,
    parent_base: Option<&str>,
    host_parent: Option<NodeId>,
) -> Result<NodeId, AcquireError> {
    let fatal = |message: String| {
        AcquireError::Fatal(XIncludeError::new(XIncludeErrorReason::FatalError, message))
    };
    match acquired
        .node_kind(id)
        .map_err(|err| fatal(err.to_string()))?
    {
        NodeKind::Element => {
            let copy = namespace_fixup::copy(acquired, id, target, host_parent, false)
                .map_err(|err| fatal(format!("cannot copy included element: {err}")))?;
            apply_base_fixup(target, copy, effective_base, parent_base)?;
            Ok(copy)
        }
        NodeKind::Text | NodeKind::CData => {
            let text = acquired.content(id).map_err(|err| fatal(err.to_string()))?;
            target
                .create_text(&text)
                .map_err(|err| fatal(format!("cannot create included text: {err}")))
        }
        NodeKind::Comment => {
            let text = acquired.content(id).map_err(|err| fatal(err.to_string()))?;
            target
                .create_comment(&text)
                .map_err(|err| fatal(format!("cannot create included comment: {err}")))
        }
        NodeKind::ProcessingInstruction => {
            let data = acquired.content(id).map_err(|err| fatal(err.to_string()))?;
            let name = acquired
                .node_name(id)
                .map_err(|err| fatal(err.to_string()))?;
            target
                .create_processing_instruction(&name, &data)
                .map_err(|err| {
                    fatal(format!(
                        "cannot create included processing instruction: {err}"
                    ))
                })
        }
        NodeKind::EntityReference => Err(fatal(
            "cannot include node of type entity_reference".to_string(),
        )),
    }
}

fn apply_base_fixup(
    document: &mut Document,
    copy: NodeId,
    effective_base: Option<&str>,
    parent_base: Option<&str>,
) -> Result<(), AcquireError> {
    let Some(effective_base) = effective_base else {
        return Ok(());
    };
    let fatal = |message: String| {
        AcquireError::Fatal(XIncludeError::new(XIncludeErrorReason::FatalError, message))
    };
    let Some(parent_base) = parent_base else {
        return set_xml_base(document, copy, effective_base).map_err(fatal);
    };
    if URIUtils::same_location(Some(effective_base), Some(parent_base)) {
        if document
            .attribute(copy, "xml:base")
            .ok()
            .flatten()
            .is_some()
        {
            document
                .remove_attribute(copy, "xml:base")
                .map_err(|err| fatal(err.to_string()))?;
        }
        return Ok(());
    }
    let target = URIUtils::normalize_location(Some(effective_base))
        .unwrap_or_else(|| effective_base.to_string());
    let parent =
        URIUtils::normalize_location(Some(parent_base)).unwrap_or_else(|| parent_base.to_string());
    let value = URIUtils::relative_reference(&target, Some(&parent));
    set_xml_base(document, copy, &value).map_err(fatal)
}

fn set_xml_base(document: &mut Document, element: NodeId, value: &str) -> Result<(), String> {
    let name = QName::ns(Some("xml"), "base", XML_NS);
    document
        .set_attribute(element, name, value)
        .map_err(|err| err.to_string())
}

fn decode_text(raw: &[u8], encoding_attr: Option<&str>) -> Result<String, AcquireError> {
    let text = match encoding_attr {
        Some(label) if !label.is_empty() => {
            let Some(encoding) = encoding_rs::Encoding::for_label(label.as_bytes()) else {
                return Err(AcquireError::Fatal(XIncludeError::new(
                    XIncludeErrorReason::FatalError,
                    format!("unknown encoding {label:?} on xi:include"),
                )));
            };
            let (decoded, _, had_errors) = encoding.decode(raw);
            if had_errors {
                return Err(AcquireError::Fatal(XIncludeError::new(
                    XIncludeErrorReason::FatalError,
                    format!("text resource is not valid {label}"),
                )));
            }
            decoded.into_owned()
        }
        _ => match std::str::from_utf8(raw) {
            Ok(text) => text.to_string(),
            Err(_) => {
                return Err(AcquireError::Fatal(XIncludeError::new(
                    XIncludeErrorReason::FatalError,
                    "text resource is not valid UTF-8; declare encoding on xi:include",
                )));
            }
        },
    };
    Ok(text.strip_prefix('\u{FEFF}').unwrap_or(&text).to_string())
}

fn resolve_location(href: &str, base: Option<&str>, resolver: &Resolver) -> String {
    let absolute = URIUtils::resolve(href, base);
    let mapped = resolver
        .resolve_uri(href, base)
        .or_else(|| resolver.resolve_uri(&absolute, None))
        .unwrap_or(absolute);
    if URIUtils::has_scheme(&mapped) {
        mapped
    } else {
        URIUtils::path_to_file_uri(&mapped)
    }
}

fn parse_acquired(content: &[u8], location: &str) -> Result<Document, AcquireError> {
    let config = ParseConfig {
        base_uri: Some(location.to_string()),
        ..ParseConfig::default()
    };
    Document::parse_with_config(content, &config).map_err(|err| {
        AcquireError::Resource(format!("cannot parse included resource {location}: {err}"))
    })
}

fn validate_include(
    parse_mode: &str,
    has_xpointer: bool,
    href: Option<&str>,
) -> Result<(), XIncludeError> {
    if !matches!(parse_mode, "xml" | "text") {
        return Err(XIncludeError::new(
            XIncludeErrorReason::MalformedInclude,
            format!("invalid parse attribute {parse_mode:?} on xi:include"),
        )
        .with_href(href));
    }
    if parse_mode == "text" && has_xpointer {
        return Err(XIncludeError::new(
            XIncludeErrorReason::MalformedInclude,
            "xpointer must not be present when parse=\"text\"",
        )
        .with_href(href));
    }
    Ok(())
}

fn fallback_child(document: &Document, node: NodeId) -> Result<Option<NodeId>, XIncludeError> {
    let mut fallbacks: Vec<NodeId> = document
        .child_elements(node)
        .unwrap_or_default()
        .into_iter()
        .filter(|child| is_xi_element(document, *child, Some("fallback")))
        .collect();
    if fallbacks.len() > 1 {
        return Err(XIncludeError::new(
            XIncludeErrorReason::MalformedInclude,
            "xi:include must not contain more than one xi:fallback",
        )
        .with_href(attribute_value(document, node, "href").as_deref()));
    }
    Ok(fallbacks.pop())
}

fn parent_base_uri(
    document: &Document,
    parent: Option<NodeId>,
    document_base: Option<&str>,
) -> Option<String> {
    match parent {
        Some(parent) if document.node_kind(parent).ok() == Some(NodeKind::Element) => {
            URIUtils::base_uri_for(document, parent, document_base)
        }
        _ => document_base.map(str::to_string),
    }
}

fn is_xi_element(document: &Document, node: NodeId, local: Option<&str>) -> bool {
    if document.node_kind(node).ok() != Some(NodeKind::Element) {
        return false;
    }
    if document.namespace_uri(node).ok().flatten().as_deref() != Some(XI_NS) {
        return false;
    }
    match local {
        Some(local) => document.local_name(node).ok().as_deref() == Some(local),
        None => true,
    }
}

fn attribute_value(document: &Document, node: NodeId, name: &str) -> Option<String> {
    document
        .attribute(node, name)
        .ok()
        .flatten()
        .map(|attribute| attribute.value)
}

fn source_reference_needed(document: &Document) -> bool {
    let mut stack = vec![document.root()];
    while let Some(node) = stack.pop() {
        if document.node_kind(node).ok() != Some(NodeKind::Element) {
            continue;
        }
        if is_xi_element(document, node, Some("include")) {
            let href = attribute_value(document, node, "href");
            if href.as_deref().is_none_or(str::is_empty) {
                return true;
            }
        }
        for child in document.child_elements(node).unwrap_or_default() {
            stack.push(child);
        }
    }
    false
}
