//! OASIS XML Catalogs 1.1 resolution (`moxml-ruby#918` parity).
//!
//! A public catalog resolver shared by external DTD/entity resolution,
//! XInclude, and schema/stylesheet include faces:
//!
//! ```
//! use moxml::catalog::{Prefer, Resolver};
//!
//! let resolver = Resolver::with_catalogs(["catalog.xml"])
//!     .with_prefer(Prefer::Public)
//!     .with_no_network(true)
//!     .with_allow_local_files(true);
//! let mapped = resolver.resolve_uri("http://example.com/schema.xsd", None);
//! ```
//!
//! Resolution follows OASIS XML Catalogs 1.1 §7: system identifiers try
//! `system`, `rewriteSystem`, `systemSuffix`, `delegateSystem`; public
//! identifiers try `public`, `delegatePublic` (respecting `prefer` when a
//! system identifier is also present); URI references try `uri`,
//! `rewriteURI`, `uriSuffix`, `delegateURI`; `nextCatalog` catalogs are
//! examined after the current catalog.
//!
//! The resolver mirrors `Moxml::Catalog::Resolver` in moxml-ruby: catalog
//! lists default to `XML_CATALOG_FILES`, catalog documents are parsed from
//! the moxml document arena, `xml:base` and `prefer` inherit through
//! groups and nested catalogs, relative `uri`/`rewritePrefix` targets are
//! absolutized, invalid or non-catalog resources are ignored per §8,
//! delegation and `nextCatalog` cycles are guarded, and local files are
//! read only when `allow_local_files` is enabled.
//!
//! Unlike moxml-ruby, moxml-rs ships no HTTP client: `no_network` defaults
//! to `true` (remote schemes are refused) and the resolver never performs
//! network I/O behind the caller's back. With `no_network(false)` remote
//! reads are handed to the host-supplied [`Resolver::with_resource_loader`]
//! hook (returning bytes or a typed [`CatalogError`], panics contained); without
//! a loader they return a typed `UnsupportedScheme` error telling the host
//! to supply the resource.

pub mod composition;
pub mod document;
pub mod preprocessor;
pub mod resolver;
pub mod uri;

pub use composition::{Composition, PreparedXsd};
pub use document::{CatalogDocument, Entry, EntryKind};
pub use preprocessor::Preprocessor;
pub use resolver::{Resolver, ResourceLoader};
pub use uri::URIUtils;

pub use uri::Prefer;

use std::fmt;

/// One catalog entry kind (OASIS XML Catalogs 1.1 §4.3–§4.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CatalogErrorReason {
    /// The resource could not be read (I/O failure or bad encoding).
    ResourceError,
    /// Network access is disabled (`no_network`).
    NetworkDisabled,
    /// Local file access is disabled (`allow_local_files`).
    LocalFileDisabled,
    /// The URI scheme is unsupported or remote reads are unavailable.
    UnsupportedScheme,
    /// Catalog access is disabled by the untrusted-document profile.
    PolicyDisabled,
    /// A referenced external DTD could not be resolved through a catalog.
    UnresolvedDtd,
    /// A catalog document was not well-formed or not a catalog.
    Malformed,
}

impl CatalogErrorReason {
    /// The reason code name (matching moxml-ruby's symbol names).
    pub fn as_str(self) -> &'static str {
        match self {
            CatalogErrorReason::ResourceError => "resource_error",
            CatalogErrorReason::NetworkDisabled => "network_disabled",
            CatalogErrorReason::LocalFileDisabled => "local_file_disabled",
            CatalogErrorReason::UnsupportedScheme => "unsupported_scheme",
            CatalogErrorReason::PolicyDisabled => "policy_disabled",
            CatalogErrorReason::UnresolvedDtd => "unresolved_dtd",
            CatalogErrorReason::Malformed => "malformed",
        }
    }
}

/// A catalog resolution or resource read failure, carrying the resource
/// URI and a stable reason code (mirroring moxml-ruby's `CatalogError`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogError {
    reason: CatalogErrorReason,
    uri: Option<String>,
    message: String,
}

impl CatalogError {
    /// Builds an error with a reason and message.
    pub fn new(reason: CatalogErrorReason, message: impl Into<String>) -> CatalogError {
        CatalogError {
            reason,
            uri: None,
            message: message.into(),
        }
    }

    /// Attaches the resource URI.
    pub fn with_uri(mut self, uri: impl Into<String>) -> CatalogError {
        self.uri = Some(uri.into());
        self
    }

    /// The reason code.
    pub fn reason(&self) -> CatalogErrorReason {
        self.reason
    }

    /// The resource URI, when known.
    pub fn uri(&self) -> Option<&str> {
        self.uri.as_deref()
    }

    /// The diagnostic message.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for CatalogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.uri {
            Some(uri) => write!(f, "{}: {}", self.message, uri),
            None => write!(f, "{}", self.message),
        }
    }
}

impl std::error::Error for CatalogError {}

/// Splits a catalog list from the `XML_CATALOG_FILES` environment
/// variable (whitespace-separated paths).
pub(crate) fn env_catalog_list() -> Vec<String> {
    match std::env::var("XML_CATALOG_FILES") {
        Ok(raw) => raw
            .split([' ', '\t', '\r', '\n'])
            .filter(|entry| !entry.is_empty())
            .map(str::to_string)
            .collect(),
        Err(_) => Vec::new(),
    }
}
