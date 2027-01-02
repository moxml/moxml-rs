//! The OASIS XML Catalogs 1.1 resolver.
//!
//! Mirrors `Moxml::Catalog::Resolver`: system, rewriteSystem,
//! systemSuffix, public, rewriteURI, uri, uriSuffix, delegate*,
//! nextCatalog, group, prefer, xml:base and XML_CATALOG_FILES.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::SystemTime;

use super::document::{CatalogDocument, Entry, EntryKind};
use super::uri::{Prefer, URIUtils};
use super::{env_catalog_list, CatalogError, CatalogErrorReason};

/// Maximum delegation / nextCatalog chain depth (matches moxml-ruby).
pub const MAX_DELEGATION_DEPTH: i32 = 16;
const NETWORK_SCHEMES: [&str; 2] = ["http", "https"];

#[derive(Debug, Clone, PartialEq, Eq)]
enum CatalogLocation {
    Location(String),
    Preloaded(Arc<CatalogDocument>),
}

impl CatalogLocation {
    fn as_location(&self) -> Option<&str> {
        match self {
            CatalogLocation::Location(location) => Some(location),
            CatalogLocation::Preloaded(_) => None,
        }
    }

    fn key(&self) -> String {
        match self {
            CatalogLocation::Location(location) => URIUtils::canonical_location(location),
            CatalogLocation::Preloaded(document) => {
                format!("preloaded:{:p}", Arc::as_ptr(document))
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileFingerprint {
    len: u64,
    modified: Option<SystemTime>,
}

#[derive(Debug, Clone)]
struct CachedCatalog {
    fingerprint: Option<FileFingerprint>,
    document: Arc<CatalogDocument>,
}

fn global_cache() -> &'static Mutex<HashMap<String, CachedCatalog>> {
    static CACHE: OnceLock<Mutex<HashMap<String, CachedCatalog>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Drops the process-wide parsed-catalog cache (the Rust mirror of
/// `Moxml::Catalog::Cache.clear!`).
pub fn clear_cache() {
    if let Ok(mut cache) = global_cache().lock() {
        cache.clear();
    }
}

/// Number of parsed catalog documents currently cached.
pub fn cache_len() -> usize {
    global_cache().lock().map(|cache| cache.len()).unwrap_or(0)
}

fn file_fingerprint(location: &str) -> Option<FileFingerprint> {
    let path = URIUtils::to_path(location)?;
    let metadata = std::fs::metadata(Path::new(&path)).ok()?;
    Some(FileFingerprint {
        len: metadata.len(),
        modified: metadata.modified().ok(),
    })
}

/// A host-supplied remote resource loader: receives an `http`/`https`
/// location and returns its bytes, or a [`CatalogError`]. Used by
/// [`Resolver::with_resource_loader`].
pub type ResourceLoader =
    Arc<dyn Fn(&str) -> Result<Vec<u8>, CatalogError> + Send + Sync + 'static>;

/// OASIS XML Catalogs 1.1 resolver.
#[derive(Clone)]
pub struct Resolver {
    locations: Vec<CatalogLocation>,
    prefer: Prefer,
    no_network: bool,
    allow_local_files: bool,
    disabled: bool,
    cache: bool,
    resource_loader: Option<ResourceLoader>,
}

impl PartialEq for Resolver {
    fn eq(&self, other: &Self) -> bool {
        self.locations == other.locations
            && self.prefer == other.prefer
            && self.no_network == other.no_network
            && self.allow_local_files == other.allow_local_files
            && self.disabled == other.disabled
            && self.cache == other.cache
            && match (&self.resource_loader, &other.resource_loader) {
                (None, None) => true,
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                _ => false,
            }
    }
}

impl Eq for Resolver {}

impl Default for Resolver {
    fn default() -> Resolver {
        Resolver::new()
    }
}

impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resolver")
            .field("catalog_locations", &self.catalog_locations())
            .field("prefer", &self.prefer)
            .field("no_network", &self.no_network)
            .field("allow_local_files", &self.allow_local_files)
            .field("disabled", &self.disabled)
            .field("cache", &self.cache)
            .field("resource_loader", &self.resource_loader.is_some())
            .finish()
    }
}

impl Resolver {
    /// A resolver over the `XML_CATALOG_FILES` environment variable
    /// (read at construction), `prefer = public`, `no_network = true`,
    /// `allow_local_files = true`.
    pub fn new() -> Resolver {
        let catalogs = env_catalog_list();
        Resolver::with_catalogs(catalogs)
    }

    /// A resolver over the current `XML_CATALOG_FILES` environment
    /// variable, read fresh.
    pub fn from_env() -> Resolver {
        Resolver::new()
    }

    /// A resolver over an explicit catalog list (a path, a URI or both).
    /// Plain paths are normalized to absolute `file:` URIs. An empty
    /// list means no catalogs.
    pub fn with_catalogs<I, S>(catalogs: I) -> Resolver
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let locations = catalogs
            .into_iter()
            .map(Into::into)
            .filter(|entry| !entry.is_empty())
            .map(|entry| CatalogLocation::Location(normalize_catalog_location(&entry)))
            .collect();
        Resolver {
            locations,
            prefer: Prefer::Public,
            no_network: true,
            allow_local_files: true,
            disabled: false,
            cache: true,
            resource_loader: None,
        }
    }

    /// Adds a pre-parsed catalog document to the catalog list.
    pub fn with_document(mut self, document: CatalogDocument) -> Resolver {
        self.locations
            .push(CatalogLocation::Preloaded(Arc::new(document)));
        self
    }

    /// Sets the `prefer` setting.
    pub fn with_prefer(mut self, prefer: Prefer) -> Resolver {
        self.prefer = prefer;
        self
    }

    /// Sets the network posture (`true` refuses http(s) reads; the
    /// default).
    pub fn with_no_network(mut self, no_network: bool) -> Resolver {
        self.no_network = no_network;
        self
    }

    /// Sets the local-file posture (`true` allows `file:` / plain path
    /// reads; the default).
    pub fn with_allow_local_files(mut self, allow_local_files: bool) -> Resolver {
        self.allow_local_files = allow_local_files;
        self
    }

    /// Enables or disables the process-wide parsed-catalog cache.
    pub fn with_cache(mut self, cache: bool) -> Resolver {
        self.cache = cache;
        self
    }

    /// Supplies the host resource loader used for remote (`http`/`https`)
    /// reads when `no_network` is false.
    ///
    /// moxml-rs ships no HTTP client. With the default `no_network = true`
    /// remote reads are refused with `NetworkDisabled` and the loader is
    /// never called; with `with_no_network(false)` remote reads are handed
    /// to this loader, and without a loader they return `UnsupportedScheme`
    /// telling the host to supply the resource. The loader receives the
    /// full remote URI and returns its bytes (or a typed
    /// [`CatalogError`]); a panic is contained and reported as
    /// `ResourceError`.
    pub fn with_resource_loader<F>(mut self, loader: F) -> Resolver
    where
        F: Fn(&str) -> Result<Vec<u8>, CatalogError> + Send + Sync + 'static,
    {
        self.resource_loader = Some(Arc::new(loader));
        self
    }

    /// Whether a host resource loader is configured.
    pub fn has_resource_loader(&self) -> bool {
        self.resource_loader.is_some()
    }

    /// Applies a parse policy: any policy disables catalogs and forces
    /// `no_network` and `allow_local_files` off (the untrusted-document
    /// profile in moxml-ruby).
    pub fn with_policy(mut self, policy: Option<&crate::document::ParserPolicy>) -> Resolver {
        if policy.is_some() {
            self.disabled = true;
            self.no_network = true;
            self.allow_local_files = false;
        }
        self
    }

    /// Whether catalog access is disabled.
    pub fn disabled(&self) -> bool {
        self.disabled
    }

    /// Whether network reads are refused.
    pub fn no_network(&self) -> bool {
        self.no_network
    }

    /// Whether local file reads are allowed.
    pub fn allow_local_files(&self) -> bool {
        self.allow_local_files
    }

    /// The preferred identifier class.
    pub fn prefer(&self) -> Prefer {
        self.prefer
    }

    /// The catalog location strings backing this resolver.
    pub fn catalog_locations(&self) -> Vec<String> {
        self.locations
            .iter()
            .filter_map(|location| match location {
                CatalogLocation::Location(location) => Some(location.clone()),
                CatalogLocation::Preloaded(document) => document.uri().map(str::to_string),
            })
            .collect()
    }

    /// Local filesystem paths of the catalog files backing this resolver.
    pub fn catalog_paths(&self) -> Vec<String> {
        self.locations
            .iter()
            .filter_map(|location| location.as_location().and_then(URIUtils::to_path))
            .collect()
    }

    /// Resolves an external identifier. Returns the mapped URI or `None`
    /// when the catalogs have no match.
    pub fn resolve_external(
        &self,
        public_id: Option<&str>,
        system_id: Option<&str>,
    ) -> Option<String> {
        if self.disabled {
            return None;
        }
        let public_id = public_id.and_then(normalize_public_input);
        let system_id = system_id.and_then(normalize_system_input);
        if public_id.is_none() && system_id.is_none() {
            return None;
        }
        let mut visited = HashSet::new();
        self.resolve_external_list(
            self.locations.clone(),
            public_id.as_deref(),
            system_id.as_deref(),
            self.prefer,
            &mut visited,
            MAX_DELEGATION_DEPTH,
        )
    }

    /// Resolves a system identifier.
    pub fn resolve_system(&self, system_id: &str) -> Option<String> {
        self.resolve_external(None, Some(system_id))
    }

    /// Resolves a public identifier.
    pub fn resolve_public(&self, public_id: &str) -> Option<String> {
        self.resolve_external(Some(public_id), None)
    }

    /// Resolves either a URI reference (`uri`) through the URI resolution
    /// rules or an external identifier (`public_id` / `system_id`).
    pub fn resolve(
        &self,
        uri: Option<&str>,
        public_id: Option<&str>,
        system_id: Option<&str>,
        base_uri: Option<&str>,
    ) -> Option<String> {
        match uri {
            Some(uri) => self.resolve_uri(uri, base_uri),
            None => self.resolve_external(public_id, system_id),
        }
    }

    /// Resolves a URI reference. A relative reference is tried as given
    /// first, then (when `base_uri` is supplied) in its absolute form,
    /// per XML Catalogs 1.1 §7.2.1. A `urn:publicid:` URI is unwrapped
    /// and resolved as a public identifier.
    pub fn resolve_uri(&self, uri: &str, base_uri: Option<&str>) -> Option<String> {
        if self.disabled || uri.is_empty() {
            return None;
        }
        if URIUtils::publicid_urn(uri) {
            return self.resolve_public(&URIUtils::unwrap_publicid_urn(uri));
        }
        let mut visited = HashSet::new();
        if let Some(result) = self.resolve_uri_list(
            self.locations.clone(),
            uri,
            &mut visited,
            MAX_DELEGATION_DEPTH,
        ) {
            return Some(result);
        }
        let base_uri = base_uri?;
        if URIUtils::absolute_reference(uri) {
            return None;
        }
        let absolute = URIUtils::resolve(uri, Some(base_uri));
        if absolute == uri {
            return None;
        }
        let mut visited = HashSet::new();
        self.resolve_uri_list(
            self.locations.clone(),
            &absolute,
            &mut visited,
            MAX_DELEGATION_DEPTH,
        )
    }

    /// Reads the resource at `location` (a `file:` URI, plain path or
    /// http(s) URI) honouring the local-file and network posture.
    pub fn read(&self, location: &str) -> Result<String, CatalogError> {
        let bytes = self.read_bytes(location)?;
        String::from_utf8(bytes).map_err(|_| {
            CatalogError::new(
                CatalogErrorReason::ResourceError,
                format!("resource is not valid UTF-8: {location}"),
            )
            .with_uri(location)
        })
    }

    /// Reads the resource at `location` as bytes (the binary-safe form
    /// used by XInclude `parse="text"` decoding).
    pub fn read_bytes(&self, location: &str) -> Result<Vec<u8>, CatalogError> {
        if self.disabled {
            return Err(self.disabled_error(location));
        }
        if location.is_empty() {
            return Err(CatalogError::new(
                CatalogErrorReason::ResourceError,
                "empty resource location",
            )
            .with_uri(location));
        }
        if !URIUtils::drive_path(location)
            && URIUtils::has_scheme(location)
            && !URIUtils::file_uri(location)
        {
            let scheme = location
                .split(':')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if !NETWORK_SCHEMES.contains(&scheme.as_str()) {
                return Err(CatalogError::new(
                    CatalogErrorReason::UnsupportedScheme,
                    format!("unsupported URI scheme '{scheme}' for {location}"),
                )
                .with_uri(location));
            }
            return self.read_network_bytes(location);
        }
        self.read_file_bytes(location)
    }

    /// Reads a local resource (a `file:` URI or filesystem path) through
    /// the local-file policy.
    pub fn read_local(&self, location: &str) -> Result<String, CatalogError> {
        let bytes = self.read_local_bytes(location)?;
        String::from_utf8(bytes).map_err(|_| {
            CatalogError::new(
                CatalogErrorReason::ResourceError,
                format!("resource is not valid UTF-8: {location}"),
            )
            .with_uri(location)
        })
    }

    /// Reads a local resource as bytes through the local-file policy.
    pub fn read_local_bytes(&self, location: &str) -> Result<Vec<u8>, CatalogError> {
        if self.disabled {
            return Err(self.disabled_error(location));
        }
        if !URIUtils::drive_path(location)
            && URIUtils::has_scheme(location)
            && !URIUtils::file_uri(location)
        {
            return Err(CatalogError::new(
                CatalogErrorReason::UnsupportedScheme,
                format!("unsupported local resource scheme for {location}"),
            )
            .with_uri(location));
        }
        self.read_file_bytes(location)
    }

    /// Reads a remote resource over http(s) through the network policy.
    ///
    /// moxml-rs ships no HTTP client: with `no_network = true` (the
    /// default) the read is refused with `NetworkDisabled`; with
    /// `no_network = false` it returns `UnsupportedScheme` naming the
    /// missing network stack so the host can supply the resource itself.
    pub fn read_remote(&self, location: &str) -> Result<String, CatalogError> {
        let bytes = self.read_remote_bytes(location)?;
        String::from_utf8(bytes).map_err(|_| {
            CatalogError::new(
                CatalogErrorReason::ResourceError,
                format!("resource is not valid UTF-8: {location}"),
            )
            .with_uri(location)
        })
    }

    /// Reads a remote resource as bytes through the network policy.
    pub fn read_remote_bytes(&self, location: &str) -> Result<Vec<u8>, CatalogError> {
        if self.disabled {
            return Err(self.disabled_error(location));
        }
        if !URIUtils::network_uri(location) {
            return Err(CatalogError::new(
                CatalogErrorReason::UnsupportedScheme,
                format!("unsupported remote resource scheme for {location}"),
            )
            .with_uri(location));
        }
        self.read_network_bytes(location)
    }

    fn read_network_bytes(&self, location: &str) -> Result<Vec<u8>, CatalogError> {
        if self.no_network {
            return Err(CatalogError::new(
                CatalogErrorReason::NetworkDisabled,
                format!("network access is disabled for {location}"),
            )
            .with_uri(location));
        }
        let Some(loader) = self.resource_loader.as_ref() else {
            return Err(CatalogError::new(
                CatalogErrorReason::UnsupportedScheme,
                format!(
                    "remote fetching is not bundled in moxml-rs; supply the resource \
                     for {location} from the host"
                ),
            )
            .with_uri(location));
        };
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| loader(location))) {
            Ok(Ok(bytes)) => Ok(bytes),
            Ok(Err(err)) => Err(if err.uri().is_none() {
                err.with_uri(location)
            } else {
                err
            }),
            Err(_) => Err(CatalogError::new(
                CatalogErrorReason::ResourceError,
                format!("resource loader panicked for {location}"),
            )
            .with_uri(location)),
        }
    }

    fn read_file_bytes(&self, location: &str) -> Result<Vec<u8>, CatalogError> {
        if !self.allow_local_files {
            return Err(CatalogError::new(
                CatalogErrorReason::LocalFileDisabled,
                format!("local file access is disabled for {location}"),
            )
            .with_uri(location));
        }
        let path = if URIUtils::file_uri(location) {
            URIUtils::file_uri_to_path(URIUtils::strip_fragment(location))
        } else {
            Some(location.to_string())
        };
        let Some(path) = path else {
            return Err(CatalogError::new(
                CatalogErrorReason::ResourceError,
                format!("cannot resolve local resource path for {location}"),
            )
            .with_uri(location));
        };
        std::fs::read(Path::new(&path)).map_err(|err| {
            CatalogError::new(
                CatalogErrorReason::ResourceError,
                format!("cannot read local resource {path}: {err}"),
            )
            .with_uri(location)
        })
    }

    fn disabled_error(&self, location: &str) -> CatalogError {
        CatalogError::new(
            CatalogErrorReason::PolicyDisabled,
            "catalog access is disabled by the parse policy (untrusted-document profile)",
        )
        .with_uri(location)
    }

    // -- external identifier resolution (XML Catalogs 1.1 §7.1.2) ----

    fn resolve_external_list(
        &self,
        locations: Vec<CatalogLocation>,
        public_id: Option<&str>,
        system_id: Option<&str>,
        prefer: Prefer,
        visited: &mut HashSet<String>,
        depth: i32,
    ) -> Option<String> {
        if depth < 0 {
            return None;
        }
        let mut list = locations;
        let mut index = 0;
        while index < list.len() {
            let location = list[index].clone();
            index += 1;
            let key = location.key();
            if visited.contains(&key) {
                continue;
            }
            visited.insert(key);
            let Some(document) = self.load_catalog(&location) else {
                continue;
            };
            if let Some(system_id) = system_id {
                match self.resolve_external_system(&document, system_id, prefer, visited, depth) {
                    Stage::Found(value) => return Some(value),
                    Stage::Failed => return None,
                    Stage::Continue => {}
                }
            }
            if let Some(public_id) = public_id {
                match self.resolve_external_public(
                    &document, public_id, system_id, prefer, visited, depth,
                ) {
                    Stage::Found(value) => return Some(value),
                    Stage::Failed => return None,
                    Stage::Continue => {}
                }
            }
            insert_next_catalogs(&document, &mut list, index, visited);
        }
        None
    }

    fn resolve_external_system(
        &self,
        document: &CatalogDocument,
        system_id: &str,
        prefer: Prefer,
        visited: &mut HashSet<String>,
        depth: i32,
    ) -> Stage {
        if let Some(exact) = document
            .entries_of(EntryKind::System)
            .into_iter()
            .find(|entry| entry.match_value() == Some(system_id))
        {
            return Stage::Found(exact.value().to_string());
        }
        if let Some(rewrite) =
            best_prefix_match(&document.entries_of(EntryKind::RewriteSystem), system_id)
        {
            let matched = rewrite.match_value().unwrap_or("");
            return Stage::Found(format!(
                "{}{}",
                rewrite.value(),
                &system_id[matched.len()..]
            ));
        }
        if let Some(suffix) =
            best_suffix_match(&document.entries_of(EntryKind::SystemSuffix), system_id)
        {
            return Stage::Found(suffix.value().to_string());
        }
        let delegates: Vec<&Entry> = document
            .entries_of(EntryKind::DelegateSystem)
            .into_iter()
            .filter(|entry| {
                entry
                    .match_value()
                    .is_some_and(|prefix| system_id.starts_with(prefix))
            })
            .collect();
        if !delegates.is_empty() {
            return match self.resolve_delegates(
                delegates,
                None,
                Some(system_id),
                prefer,
                visited,
                depth,
            ) {
                Some(value) => Stage::Found(value),
                None => Stage::Failed,
            };
        }
        Stage::Continue
    }

    fn resolve_external_public(
        &self,
        document: &CatalogDocument,
        public_id: &str,
        system_id: Option<&str>,
        prefer: Prefer,
        visited: &mut HashSet<String>,
        depth: i32,
    ) -> Stage {
        let eligible = |entry: &Entry| -> bool {
            if system_id.is_none() {
                return true;
            }
            entry.prefer().unwrap_or(prefer) == Prefer::Public
        };
        if let Some(exact) = document
            .entries_of(EntryKind::Public)
            .into_iter()
            .find(|entry| entry.match_value() == Some(public_id) && eligible(entry))
        {
            return Stage::Found(exact.value().to_string());
        }
        let delegates: Vec<&Entry> = document
            .entries_of(EntryKind::DelegatePublic)
            .into_iter()
            .filter(|entry| {
                eligible(entry)
                    && entry
                        .match_value()
                        .is_some_and(|prefix| public_id.starts_with(prefix))
            })
            .collect();
        if !delegates.is_empty() {
            return match self.resolve_delegates(
                delegates,
                Some(public_id),
                None,
                prefer,
                visited,
                depth,
            ) {
                Some(value) => Stage::Found(value),
                None => Stage::Failed,
            };
        }
        Stage::Continue
    }

    fn resolve_delegates(
        &self,
        entries: Vec<&Entry>,
        public_id: Option<&str>,
        system_id: Option<&str>,
        prefer: Prefer,
        visited: &mut HashSet<String>,
        depth: i32,
    ) -> Option<String> {
        if depth == 0 {
            return None;
        }
        let mut sorted = entries;
        // Stable sort: longest match first, document order on ties.
        sorted.sort_by(|a, b| {
            b.match_value()
                .unwrap_or("")
                .len()
                .cmp(&a.match_value().unwrap_or("").len())
        });
        let locations = sorted
            .into_iter()
            .map(|entry| CatalogLocation::Location(entry.value().to_string()))
            .collect();
        self.resolve_external_list(locations, public_id, system_id, prefer, visited, depth - 1)
    }

    // -- URI resolution (XML Catalogs 1.1 §7.2.2) --------------------

    fn resolve_uri_list(
        &self,
        locations: Vec<CatalogLocation>,
        uri_reference: &str,
        visited: &mut HashSet<String>,
        depth: i32,
    ) -> Option<String> {
        if depth < 0 {
            return None;
        }
        let target = URIUtils::normalize_uri(uri_reference);
        let mut list = locations;
        let mut index = 0;
        while index < list.len() {
            let location = list[index].clone();
            index += 1;
            let key = location.key();
            if visited.contains(&key) {
                continue;
            }
            visited.insert(key);
            let Some(document) = self.load_catalog(&location) else {
                continue;
            };
            if let Some(exact) = document
                .entries_of(EntryKind::Uri)
                .into_iter()
                .find(|entry| entry.match_value() == Some(target.as_str()))
            {
                return Some(exact.value().to_string());
            }
            if let Some(rewrite) =
                best_prefix_match(&document.entries_of(EntryKind::RewriteUri), &target)
            {
                let matched = rewrite.match_value().unwrap_or("");
                return Some(format!("{}{}", rewrite.value(), &target[matched.len()..]));
            }
            if let Some(suffix) =
                best_suffix_match(&document.entries_of(EntryKind::UriSuffix), &target)
            {
                return Some(suffix.value().to_string());
            }
            let delegates: Vec<&Entry> = document
                .entries_of(EntryKind::DelegateUri)
                .into_iter()
                .filter(|entry| {
                    entry
                        .match_value()
                        .is_some_and(|prefix| target.starts_with(prefix))
                })
                .collect();
            if !delegates.is_empty() {
                if depth == 0 {
                    return None;
                }
                let mut sorted = delegates;
                sorted.sort_by(|a, b| {
                    b.match_value()
                        .unwrap_or("")
                        .len()
                        .cmp(&a.match_value().unwrap_or("").len())
                });
                let delegate_locations = sorted
                    .into_iter()
                    .map(|entry| CatalogLocation::Location(entry.value().to_string()))
                    .collect();
                return self.resolve_uri_list(
                    delegate_locations,
                    uri_reference,
                    visited,
                    depth - 1,
                );
            }
            insert_next_catalogs(&document, &mut list, index, visited);
        }
        None
    }

    fn load_catalog(&self, location: &CatalogLocation) -> Option<Arc<CatalogDocument>> {
        if self.disabled {
            return None;
        }
        match location {
            CatalogLocation::Preloaded(document) => Some(Arc::clone(document)),
            CatalogLocation::Location(location) => {
                let key = URIUtils::canonical_location(location);
                let fingerprint = file_fingerprint(location);
                if self.cache && fingerprint.is_some() {
                    if let Ok(cache) = global_cache().lock() {
                        if let Some(entry) = cache.get(&key) {
                            if entry.fingerprint == fingerprint {
                                return Some(Arc::clone(&entry.document));
                            }
                        }
                    }
                }
                let source = self.read(location).ok()?;
                let document = CatalogDocument::parse(&source, Some(location)).ok()?;
                let document = Arc::new(document);
                if self.cache && fingerprint.is_some() {
                    if let Ok(mut cache) = global_cache().lock() {
                        cache.insert(
                            key,
                            CachedCatalog {
                                fingerprint,
                                document: Arc::clone(&document),
                            },
                        );
                    }
                }
                Some(document)
            }
        }
    }
}

enum Stage {
    Found(String),
    Failed,
    Continue,
}

fn insert_next_catalogs(
    document: &CatalogDocument,
    list: &mut Vec<CatalogLocation>,
    index: usize,
    visited: &HashSet<String>,
) {
    let next_catalogs = document.entries_of(EntryKind::NextCatalog);
    let mut inserted = 0usize;
    for entry in next_catalogs {
        let location = CatalogLocation::Location(entry.value().to_string());
        if visited.contains(&location.key()) {
            continue;
        }
        list.insert(index + inserted, location);
        inserted += 1;
    }
}

fn best_prefix_match<'a>(entries: &[&'a Entry], target: &str) -> Option<&'a Entry> {
    let mut best: Option<&'a Entry> = None;
    let mut best_len = 0usize;
    for entry in entries {
        let Some(matched) = entry.match_value() else {
            continue;
        };
        if target.starts_with(matched) && matched.len() > best_len {
            best = Some(entry);
            best_len = matched.len();
        }
    }
    best
}

fn best_suffix_match<'a>(entries: &[&'a Entry], target: &str) -> Option<&'a Entry> {
    let mut best: Option<&'a Entry> = None;
    let mut best_len = 0usize;
    for entry in entries {
        let Some(matched) = entry.match_value() else {
            continue;
        };
        if target.ends_with(matched) && matched.len() > best_len {
            best = Some(entry);
            best_len = matched.len();
        }
    }
    best
}

fn normalize_catalog_location(value: &str) -> String {
    if URIUtils::has_scheme(value) {
        value.to_string()
    } else {
        URIUtils::path_to_file_uri(value)
    }
}

fn normalize_public_input(value: &str) -> Option<String> {
    if value.trim().is_empty() {
        return None;
    }
    if URIUtils::publicid_urn(value) {
        Some(URIUtils::unwrap_publicid_urn(value))
    } else {
        Some(URIUtils::normalize_public_id(value))
    }
}

fn normalize_system_input(value: &str) -> Option<String> {
    if value.is_empty() {
        None
    } else {
        Some(URIUtils::normalize_uri(value))
    }
}
