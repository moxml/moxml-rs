//! Package face: ZIP / OOXML / ODF / EPUB container model (moxml-rs#109).
//!
//! # Engine boundary (tracked blocker)
//!
//! The byte-level container parsing — ZIP central directory, ZIP64, CRC
//! verification, stored/deflate, encryption detection, streaming entry
//! iteration — belongs to a package engine behind the engine SPI
//! (leptris/leptris#2689). That engine does not exist yet:
//! [`Package::open`] returns [`PackageError::EngineUnavailable`] with
//! that tracked blocker, [`supported`] is `false`, and the engine
//! registry reports the `package` face as blocked.
//!
//! # What is implemented here (model / services)
//!
//! Build a [`Package`] over engine-enumerated [`RawPart`]s with
//! [`Package::from_parts`]; the model then provides:
//!
//! * **container + parts** — validated, canonical [`PartName`]s (zip-slip
//!   refusal: no absolute paths, no `..`/`.` segments, no backslashes,
//!   no drive prefixes, no NUL), stable [`PartId`]s assigned in
//!   normalized-name order, media types, payload bytes and an XML view
//!   that delegates to the moxml XML face;
//! * **safe defaults** — [`PackageLimits`] (entry count, part bytes,
//!   total bytes, compression ratio) enforced while building;
//! * **OPC** — `[Content_Types].xml` defaults/overrides and the
//!   relationships graph (`_rels/.rels` and per-part `.rels`), with
//!   relative/absolute target resolution; `TargetMode="External"`
//!   relationships are recorded as metadata only (never fetched — no
//!   network);
//! * **OOXML** — flavor detection (Word/Excel/PowerPoint), the main
//!   document part, styles, numbering, comments and raw access to the
//!   main document bytes (tracked changes are `w:ins`/`w:del` inside the
//!   main part — raw, no rewriting);
//! * **ODF** — `mimetype`, `META-INF/manifest.xml` entries and the
//!   content/styles/meta parts;
//! * **EPUB** — the `mimetype` first-entry rule, `META-INF/container.xml`,
//!   the OPF package metadata (title/identifier/language/version),
//!   manifest items (id, href, media type, properties) and spine order.
//!
//! Every model failure is a structured [`PackageError`]; XML part
//! failures carry the part name and line/column.

use std::collections::BTreeMap;
use std::fmt;

use crate::document::{Child, Document, NodeId};

/// The tracked engine blocker for the package face.
pub const ENGINE_BLOCKER: &str = "leptris/leptris#2689";
/// The package engine name used in the registry manifest.
pub const ENGINE_NAME: &str = "package-engine";

// ---------------------------------------------------------------------------
// Availability
// ---------------------------------------------------------------------------

/// The package-face engine availability status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineAvailability {
    /// The engine name (the package engine is not named yet upstream).
    pub engine: &'static str,
    /// Whether a package engine is linked into this build.
    pub supported: bool,
    /// The tracked blocker while unsupported.
    pub blocker: &'static str,
}

/// The package-face engine availability.
pub fn engine() -> EngineAvailability {
    EngineAvailability {
        engine: ENGINE_NAME,
        supported: supported(),
        blocker: ENGINE_BLOCKER,
    }
}

/// Whether a package engine is linked into this build.
///
/// No package engine exists yet (leptris/leptris#2689): always `false`
/// until one lands through the moxml-rs#106 registry.
pub fn supported() -> bool {
    false
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// A package model failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageError {
    /// No package engine is linked into this build.
    EngineUnavailable {
        /// The tracked blocker.
        blocker: &'static str,
    },
    /// A part name is not a safe canonical package part name (zip-slip
    /// / path traversal / invalid form).
    InvalidPartName {
        /// The offending name.
        name: String,
        /// Why it was refused.
        reason: String,
    },
    /// The same part name appears twice.
    DuplicatePart {
        /// The duplicated name.
        name: String,
    },
    /// A requested part does not exist.
    PartNotFound {
        /// The requested name.
        name: String,
    },
    /// A package limit was exceeded.
    LimitExceeded {
        /// The limit name (`max_entries`, `max_part_bytes`,
        /// `max_total_bytes`, `max_compression_ratio`).
        limit: &'static str,
        /// The observed value.
        actual: u64,
        /// The allowed maximum.
        allowed: u64,
        /// The part involved, when any.
        part: Option<String>,
    },
    /// An XML part could not be parsed.
    MalformedXml {
        /// The part name.
        part: String,
        /// 1-based line of the failure (0 when unknown).
        line: usize,
        /// 1-based column of the failure (0 when unknown).
        column: usize,
        /// The parser message.
        message: String,
    },
    /// A required package structure is missing or malformed.
    MalformedPackage {
        /// The part involved, when any.
        part: Option<String>,
        /// What is wrong.
        message: String,
    },
    /// The EPUB `mimetype` first-entry rule is violated.
    EpubMimetypeRule {
        /// The observed first entry, if any.
        first_entry: Option<String>,
    },
}

impl fmt::Display for PackageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PackageError::EngineUnavailable { blocker } => {
                write!(f, "no package engine is linked into this build: {blocker}")
            }
            PackageError::InvalidPartName { name, reason } => {
                write!(f, "invalid package part name {name:?}: {reason}")
            }
            PackageError::DuplicatePart { name } => {
                write!(f, "duplicate package part name {name:?}")
            }
            PackageError::PartNotFound { name } => write!(f, "package part {name:?} not found"),
            PackageError::LimitExceeded {
                limit,
                actual,
                allowed,
                part,
            } => {
                write!(f, "package limit {limit} exceeded: {actual} > {allowed}")?;
                if let Some(part) = part {
                    write!(f, " (part {part:?})")?;
                }
                Ok(())
            }
            PackageError::MalformedXml {
                part,
                line,
                column,
                message,
            } => {
                write!(f, "malformed XML in part {part:?}")?;
                if *line > 0 {
                    write!(f, " at line {line}, column {column}")?;
                }
                write!(f, ": {message}")
            }
            PackageError::MalformedPackage { part, message } => {
                if let Some(part) = part {
                    write!(f, "malformed package part {part:?}: {message}")
                } else {
                    write!(f, "malformed package: {message}")
                }
            }
            PackageError::EpubMimetypeRule { first_entry } => write!(
                f,
                "EPUB requires `mimetype` to be the first entry, got {first_entry:?}"
            ),
        }
    }
}

impl std::error::Error for PackageError {}

impl PackageError {
    fn malformed(part: Option<&str>, message: impl Into<String>) -> PackageError {
        PackageError::MalformedPackage {
            part: part.map(str::to_string),
            message: message.into(),
        }
    }
}

// ---------------------------------------------------------------------------
// Limits
// ---------------------------------------------------------------------------

/// Safe-by-default resource limits enforced while building a package.
#[derive(Debug, Clone, PartialEq)]
pub struct PackageLimits {
    /// Maximum number of entries.
    pub max_entries: usize,
    /// Maximum uncompressed bytes of one part.
    pub max_part_bytes: u64,
    /// Maximum uncompressed bytes across all parts.
    pub max_total_bytes: u64,
    /// Maximum accepted uncompressed/compressed ratio per part.
    pub max_compression_ratio: f64,
}

impl Default for PackageLimits {
    fn default() -> PackageLimits {
        PackageLimits {
            max_entries: 4096,
            max_part_bytes: 64 * 1024 * 1024,
            max_total_bytes: 256 * 1024 * 1024,
            max_compression_ratio: 200.0,
        }
    }
}

impl PackageLimits {
    /// The safe default limits.
    pub fn new() -> PackageLimits {
        PackageLimits::default()
    }

    /// Set the entry-count limit.
    pub fn with_max_entries(mut self, limit: usize) -> PackageLimits {
        self.max_entries = limit;
        self
    }

    /// Set the per-part byte limit.
    pub fn with_max_part_bytes(mut self, limit: u64) -> PackageLimits {
        self.max_part_bytes = limit;
        self
    }

    /// Set the total byte limit.
    pub fn with_max_total_bytes(mut self, limit: u64) -> PackageLimits {
        self.max_total_bytes = limit;
        self
    }

    /// Set the compression-ratio limit.
    pub fn with_max_compression_ratio(mut self, ratio: f64) -> PackageLimits {
        self.max_compression_ratio = ratio;
        self
    }
}

// ---------------------------------------------------------------------------
// Part names and ids
// ---------------------------------------------------------------------------

/// A canonical package part name: forward-slash separated, no leading
/// slash, no `.`/`..` segments, no backslash, no NUL, no drive prefix.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PartName(String);

impl PartName {
    /// Validate and canonicalize a part name.
    ///
    /// Refuses (zip-slip / path traversal defence):
    /// empty names, leading `/`, backslashes, NUL bytes, drive-letter
    /// prefixes (`C:`), any `.` or `..` segment, empty segments (`a//b`),
    /// and trailing `/`.
    pub fn parse(name: &str) -> Result<PartName, PackageError> {
        let invalid = |reason: &str| PackageError::InvalidPartName {
            name: name.to_string(),
            reason: reason.to_string(),
        };
        if name.is_empty() {
            return Err(invalid("empty part name"));
        }
        if name.contains('\0') {
            return Err(invalid("contains a NUL byte"));
        }
        if name.contains('\\') {
            return Err(invalid("contains a backslash"));
        }
        if name.starts_with('/') {
            return Err(invalid("absolute path"));
        }
        if name.ends_with('/') {
            return Err(invalid("directory entry"));
        }
        if name.len() >= 2 && name.as_bytes()[1] == b':' {
            return Err(invalid("drive-letter prefix"));
        }
        for segment in name.split('/') {
            if segment.is_empty() {
                return Err(invalid("empty path segment"));
            }
            if segment == "." || segment == ".." {
                return Err(invalid("path traversal segment"));
            }
        }
        Ok(PartName(name.to_string()))
    }

    /// The canonical name text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PartName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A stable part identifier: the index of the part in normalized-name
/// order (so the id depends only on the part set, not enumeration
/// order).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PartId(pub usize);

/// One raw engine-enumerated entry handed to [`Package::from_parts`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawPart {
    /// The entry name as the engine reported it.
    pub name: String,
    /// The entry payload (already decompressed).
    pub bytes: Vec<u8>,
    /// The engine-declared media type, when it carries one.
    pub media_type: Option<String>,
    /// The stored (compressed) size in the container, when known.
    pub compressed_size: Option<u64>,
    /// The declared uncompressed size, when known.
    pub uncompressed_size: Option<u64>,
}

impl RawPart {
    /// A raw part with just a name and payload.
    pub fn new(name: impl Into<String>, bytes: impl Into<Vec<u8>>) -> RawPart {
        RawPart {
            name: name.into(),
            bytes: bytes.into(),
            media_type: None,
            compressed_size: None,
            uncompressed_size: None,
        }
    }
}

/// A package part with its stable id, name, media type and bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    /// Stable part id.
    pub id: PartId,
    /// Canonical part name.
    pub name: PartName,
    /// Media type (from `[Content_Types].xml` or the engine).
    pub media_type: String,
    /// The part payload.
    pub bytes: Vec<u8>,
}

impl Part {
    /// Parse the part payload as XML through the moxml XML face (the
    /// safe default policy: no DOCTYPE).
    pub fn xml(&self) -> Result<Document, PackageError> {
        parse_xml_part(self.name.as_str(), &self.bytes)
    }
}

fn parse_xml_part(part: &str, bytes: &[u8]) -> Result<Document, PackageError> {
    Document::parse(bytes).map_err(|error| {
        let (line, column) = error.line_column(bytes).unwrap_or((0, 0));
        PackageError::MalformedXml {
            part: part.to_string(),
            line,
            column,
            message: error.to_string(),
        }
    })
}

// ---------------------------------------------------------------------------
// OPC: content types and relationships
// ---------------------------------------------------------------------------

/// The OPC `[Content_Types].xml` model.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContentTypes {
    /// Extension (lowercase, without dot) → media type.
    pub defaults: BTreeMap<String, String>,
    /// Part name → media type (`/`-free canonical name).
    pub overrides: BTreeMap<String, String>,
}

impl ContentTypes {
    /// The media type for a part: an override first, then the
    /// extension default.
    pub fn media_type_for(&self, part: &str) -> Option<&str> {
        let normalized = part.trim_start_matches('/');
        if let Some(media_type) = self.overrides.get(normalized) {
            return Some(media_type);
        }
        let extension = normalized.rsplit('/').next()?.rsplit_once('.')?.1;
        self.defaults
            .get(&extension.to_ascii_lowercase())
            .map(String::as_str)
    }
}

/// One OPC relationship.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Relationship {
    /// The relationship id (`rId1`).
    pub id: String,
    /// The relationship type URI.
    pub rel_type: String,
    /// The target as written in the `.rels` part.
    pub target: String,
    /// `TargetMode`: `Some("External")` for external targets.
    pub target_mode: Option<String>,
    /// The source part name (`""` for the package root `_rels/.rels`).
    pub source: String,
    /// The resolved internal part name, when the target is internal and
    /// resolves inside the package.
    pub resolved: Option<PartName>,
}

impl Relationship {
    /// Whether the relationship targets an external resource (never
    /// fetched: no network).
    pub fn is_external(&self) -> bool {
        self.target_mode
            .as_deref()
            .map(|mode| mode.eq_ignore_ascii_case("External"))
            .unwrap_or(false)
    }
}

/// Resolve a relationship target against its source part.
fn resolve_relationship_target(source: &str, target: &str) -> Result<PartName, PackageError> {
    let invalid = |reason: &str| PackageError::InvalidPartName {
        name: target.to_string(),
        reason: reason.to_string(),
    };
    if target.contains('\\') || target.contains('\0') {
        return Err(invalid("contains a backslash or NUL"));
    }
    let mut segments: Vec<&str> = Vec::new();
    if target.starts_with('/') {
        // Absolute package path.
    } else {
        // Relative to the source part's directory.
        if let Some((dir, _)) = source.rsplit_once('/') {
            segments.extend(dir.split('/').filter(|s| !s.is_empty()));
        }
    }
    for segment in target.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                if segments.pop().is_none() {
                    return Err(invalid("escapes the package root"));
                }
            }
            other => segments.push(other),
        }
    }
    if segments.is_empty() {
        return Err(invalid("empty target"));
    }
    PartName::parse(&segments.join("/"))
}

/// The source part a `.rels` part belongs to (`""` for the package root).
fn rels_source(rels_part: &str) -> Option<String> {
    if rels_part == "_rels/.rels" {
        return Some(String::new());
    }
    let (dir, file) = rels_part.rsplit_once('/')?;
    let file_dir = dir
        .strip_suffix("/_rels")
        .or_else(|| (dir == "_rels").then_some(""))?;
    let source_file = file.strip_suffix(".rels")?;
    if source_file.is_empty() {
        return None;
    }
    Some(if file_dir.is_empty() {
        source_file.to_string()
    } else {
        format!("{file_dir}/{source_file}")
    })
}

fn parse_relationships(
    rels_part: &str,
    source: &str,
    document: &Document,
) -> Result<Vec<Relationship>, PackageError> {
    let root = document.root();
    if document.local_name(root).as_deref() != Ok("Relationships") {
        return Err(PackageError::MalformedPackage {
            part: Some(rels_part.to_string()),
            message: "relationship part root is not Relationships".into(),
        });
    }
    let mut relationships = Vec::new();
    for child in document
        .child_elements(root)
        .map_err(|error| PackageError::MalformedXml {
            part: rels_part.to_string(),
            line: 0,
            column: 0,
            message: error.to_string(),
        })?
    {
        if document.local_name(child).as_deref() != Ok("Relationship") {
            continue;
        }
        let get = |name: &str| document.attribute_value(child, name).ok().flatten();
        let Some(id) = get("Id") else {
            return Err(PackageError::MalformedPackage {
                part: Some(rels_part.to_string()),
                message: "Relationship without Id".into(),
            });
        };
        let Some(rel_type) = get("Type") else {
            return Err(PackageError::MalformedPackage {
                part: Some(rels_part.to_string()),
                message: format!("Relationship {id} without Type"),
            });
        };
        let Some(target) = get("Target") else {
            return Err(PackageError::MalformedPackage {
                part: Some(rels_part.to_string()),
                message: format!("Relationship {id} without Target"),
            });
        };
        let target_mode = get("TargetMode");
        let external = target_mode
            .as_deref()
            .map(|mode| mode.eq_ignore_ascii_case("External"))
            .unwrap_or(false);
        let resolved = if external {
            None
        } else {
            Some(resolve_relationship_target(source, &target)?)
        };
        relationships.push(Relationship {
            id,
            rel_type,
            target,
            target_mode,
            source: source.to_string(),
            resolved,
        });
    }
    Ok(relationships)
}

fn parse_content_types(part: &str, document: &Document) -> Result<ContentTypes, PackageError> {
    let root = document.root();
    if document.local_name(root).as_deref() != Ok("Types") {
        return Err(PackageError::MalformedPackage {
            part: Some(part.to_string()),
            message: "content-types root is not Types".into(),
        });
    }
    let mut content_types = ContentTypes::default();
    let children = document
        .child_elements(root)
        .map_err(|error| PackageError::MalformedXml {
            part: part.to_string(),
            line: 0,
            column: 0,
            message: error.to_string(),
        })?;
    for child in children {
        match document.local_name(child).as_deref() {
            Ok("Default") => {
                let extension = document
                    .attribute_value(child, "Extension")
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                let media_type = document
                    .attribute_value(child, "ContentType")
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                if !extension.is_empty() && !media_type.is_empty() {
                    content_types
                        .defaults
                        .insert(extension.to_ascii_lowercase(), media_type);
                }
            }
            Ok("Override") => {
                let part_name = document
                    .attribute_value(child, "PartName")
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                let media_type = document
                    .attribute_value(child, "ContentType")
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                if !part_name.is_empty() && !media_type.is_empty() {
                    content_types
                        .overrides
                        .insert(part_name.trim_start_matches('/').to_string(), media_type);
                }
            }
            _ => {}
        }
    }
    Ok(content_types)
}

// ---------------------------------------------------------------------------
// OOXML / ODF / EPUB models
// ---------------------------------------------------------------------------

/// The OOXML document family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OoxmlFlavor {
    /// WordprocessingML (`word/document.xml`).
    Word,
    /// SpreadsheetML (`xl/workbook.xml`).
    Excel,
    /// PresentationML (`ppt/presentation.xml`).
    PowerPoint,
    /// Another OPC package.
    Other,
}

impl OoxmlFlavor {
    /// The lowercase name.
    pub fn as_str(self) -> &'static str {
        match self {
            OoxmlFlavor::Word => "word",
            OoxmlFlavor::Excel => "excel",
            OoxmlFlavor::PowerPoint => "powerpoint",
            OoxmlFlavor::Other => "other",
        }
    }
}

/// OOXML part roles resolved from the relationships graph and the
/// conventional part names.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OoxmlInfo {
    /// The detected document family.
    pub flavor: Option<OoxmlFlavor>,
    /// The main document part (`word/document.xml`, `xl/workbook.xml`,
    /// `ppt/presentation.xml`).
    pub main_part: Option<PartId>,
    /// The styles part.
    pub styles: Option<PartId>,
    /// The numbering definitions part.
    pub numbering: Option<PartId>,
    /// The comments part.
    pub comments: Option<PartId>,
    /// The main document part bytes, when present (tracked changes are
    /// `w:ins`/`w:del` inside this raw part).
    pub tracked_changes_raw: Option<PartId>,
}

/// One ODF package manifest entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OdfManifestEntry {
    /// `manifest:full-path`.
    pub full_path: String,
    /// `manifest:media-type`.
    pub media_type: String,
    /// `manifest:version`, when present.
    pub version: Option<String>,
}

/// ODF package structure.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OdfInfo {
    /// The `mimetype` entry content (trimmed).
    pub mimetype: String,
    /// The `META-INF/manifest.xml` entries.
    pub manifest: Vec<OdfManifestEntry>,
    /// The `content.xml` part.
    pub content: Option<PartId>,
    /// The `styles.xml` part.
    pub styles: Option<PartId>,
    /// The `meta.xml` part.
    pub meta: Option<PartId>,
}

/// One EPUB OPF manifest item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpubManifestItem {
    /// The item `id`.
    pub id: String,
    /// The item `href` (relative to the OPF directory).
    pub href: String,
    /// The item `media-type`.
    pub media_type: String,
    /// The `properties` tokens (for example `nav`, `cover-image`).
    pub properties: Vec<String>,
}

/// The EPUB OPF package metadata.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EpubInfo {
    /// The `mimetype` entry content (trimmed).
    pub mimetype: String,
    /// The OPF package document part.
    pub opf: Option<PartId>,
    /// The OPF package version (`2.0`, `3.0`, ...).
    pub version: String,
    /// `dc:title` values.
    pub titles: Vec<String>,
    /// `dc:identifier` values.
    pub identifiers: Vec<String>,
    /// `dc:language` values.
    pub languages: Vec<String>,
    /// OPF manifest items.
    pub manifest: Vec<EpubManifestItem>,
    /// OPF spine item id references in reading order.
    pub spine: Vec<String>,
}

/// The package kind detected from the part set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageKind {
    /// An OOXML (OPC) package.
    Ooxml(OoxmlFlavor),
    /// An OpenDocument package.
    Odf,
    /// An EPUB publication.
    Epub,
    /// A generic ZIP package.
    Generic,
}

impl PackageKind {
    /// The lowercase kind name.
    pub fn as_str(self) -> &'static str {
        match self {
            PackageKind::Ooxml(_) => "ooxml",
            PackageKind::Odf => "odf",
            PackageKind::Epub => "epub",
            PackageKind::Generic => "generic",
        }
    }
}

// ---------------------------------------------------------------------------
// Package
// ---------------------------------------------------------------------------

/// A package container model built over engine-enumerated parts.
#[derive(Debug, Clone, PartialEq)]
pub struct Package {
    parts: Vec<Part>,
    by_name: BTreeMap<String, PartId>,
    content_types: ContentTypes,
    relationships: Vec<Relationship>,
    kind: PackageKind,
    ooxml: Option<OoxmlInfo>,
    odf: Option<OdfInfo>,
    epub: Option<EpubInfo>,
    first_entry: Option<String>,
    limits: PackageLimits,
}

impl Package {
    /// Open a ZIP/OOXML/ODF/EPUB container from bytes.
    ///
    /// Blocked on the package engine (leptris/leptris#2689): returns
    /// [`PackageError::EngineUnavailable`] in this build. When the
    /// engine lands it enumerates the entries and the model is built
    /// with [`Package::from_parts`].
    pub fn open(_bytes: &[u8]) -> Result<Package, PackageError> {
        Err(PackageError::EngineUnavailable {
            blocker: ENGINE_BLOCKER,
        })
    }

    /// Build the package model over engine-enumerated raw parts.
    ///
    /// `raw_parts` must be in physical container order (the EPUB
    /// `mimetype` first-entry rule is checked against the first entry).
    pub fn from_parts(
        raw_parts: Vec<RawPart>,
        limits: &PackageLimits,
    ) -> Result<Package, PackageError> {
        if raw_parts.len() > limits.max_entries {
            return Err(PackageError::LimitExceeded {
                limit: "max_entries",
                actual: raw_parts.len() as u64,
                allowed: limits.max_entries as u64,
                part: None,
            });
        }
        let first_entry = raw_parts.first().map(|part| part.name.clone());

        // Validate names, enforce per-part and total limits.
        let mut entries: Vec<(PartName, RawPart)> = Vec::with_capacity(raw_parts.len());
        let mut total_bytes: u64 = 0;
        let mut seen: BTreeMap<String, ()> = BTreeMap::new();
        for raw in raw_parts {
            let name = PartName::parse(&raw.name)?;
            if seen.insert(name.as_str().to_string(), ()).is_some() {
                return Err(PackageError::DuplicatePart {
                    name: name.as_str().to_string(),
                });
            }
            let length = raw.bytes.len() as u64;
            if length > limits.max_part_bytes {
                return Err(PackageError::LimitExceeded {
                    limit: "max_part_bytes",
                    actual: length,
                    allowed: limits.max_part_bytes,
                    part: Some(name.as_str().to_string()),
                });
            }
            total_bytes = total_bytes.saturating_add(length);
            if total_bytes > limits.max_total_bytes {
                return Err(PackageError::LimitExceeded {
                    limit: "max_total_bytes",
                    actual: total_bytes,
                    allowed: limits.max_total_bytes,
                    part: Some(name.as_str().to_string()),
                });
            }
            if let (Some(compressed), true) = (raw.compressed_size, raw.compressed_size > Some(0)) {
                let ratio = length as f64 / compressed as f64;
                if ratio > limits.max_compression_ratio {
                    return Err(PackageError::LimitExceeded {
                        limit: "max_compression_ratio",
                        actual: ratio.ceil() as u64,
                        allowed: limits.max_compression_ratio.ceil() as u64,
                        part: Some(name.as_str().to_string()),
                    });
                }
            }
            entries.push((name, raw));
        }
        // Stable ids: normalized-name order.
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        // Engine-declared media type by name, before content types.
        let mut engine_media_types: BTreeMap<String, String> = BTreeMap::new();
        let mut payloads: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for (name, raw) in &entries {
            if let Some(media_type) = &raw.media_type {
                engine_media_types.insert(name.as_str().to_string(), media_type.clone());
            }
            payloads.insert(name.as_str().to_string(), raw.bytes.clone());
        }

        // OPC content types, when present.
        let content_types = if let Some(bytes) = payloads.get("[Content_Types].xml") {
            let document = parse_xml_part("[Content_Types].xml", bytes)?;
            parse_content_types("[Content_Types].xml", &document)?
        } else {
            ContentTypes::default()
        };

        // Parts with resolved media types and stable ids.
        let mut parts: Vec<Part> = Vec::with_capacity(entries.len());
        let mut by_name: BTreeMap<String, PartId> = BTreeMap::new();
        for (name, raw) in entries {
            let id = PartId(parts.len());
            let media_type = content_types
                .media_type_for(name.as_str())
                .map(str::to_string)
                .or_else(|| engine_media_types.get(name.as_str()).cloned())
                .unwrap_or_else(|| "application/octet-stream".to_string());
            by_name.insert(name.as_str().to_string(), id);
            parts.push(Part {
                id,
                name,
                media_type,
                bytes: raw.bytes,
            });
        }

        // Relationships graph from every `.rels` part.
        let mut relationships: Vec<Relationship> = Vec::new();
        for part in &parts {
            let name = part.name.as_str();
            let is_rels =
                name == "_rels/.rels" || (name.contains("_rels/") && name.ends_with(".rels"));
            if !is_rels {
                continue;
            }
            let Some(source) = rels_source(name) else {
                continue;
            };
            let document = parse_xml_part(name, &part.bytes)?;
            relationships.extend(parse_relationships(name, &source, &document)?);
        }

        let mimetype = payloads
            .get("mimetype")
            .map(|bytes| String::from_utf8_lossy(bytes).trim().to_string());

        // Detect the package kind.
        let is_ooxml = payloads.contains_key("[Content_Types].xml");
        let is_odf = mimetype
            .as_deref()
            .map(|m| m.starts_with("application/vnd.oasis.opendocument."))
            .unwrap_or(false);
        let is_epub = mimetype.as_deref() == Some("application/epub+zip")
            || (payloads.contains_key("META-INF/container.xml") && mimetype.is_some());

        let mut package = Package {
            parts,
            by_name,
            content_types,
            relationships,
            kind: PackageKind::Generic,
            ooxml: None,
            odf: None,
            epub: None,
            first_entry,
            limits: limits.clone(),
        };

        if is_odf {
            package.kind = PackageKind::Odf;
            package.odf = Some(build_odf(&package, mimetype.clone().unwrap_or_default())?);
        } else if is_epub {
            package.kind = PackageKind::Epub;
            if package.first_entry.as_deref() != Some("mimetype") {
                return Err(PackageError::EpubMimetypeRule {
                    first_entry: package.first_entry.clone(),
                });
            }
            package.epub = Some(build_epub(&package, mimetype.unwrap_or_default())?);
        } else if is_ooxml {
            let info = build_ooxml(&package)?;
            let flavor = info.flavor.unwrap_or(OoxmlFlavor::Other);
            package.kind = PackageKind::Ooxml(flavor);
            package.ooxml = Some(info);
        }

        Ok(package)
    }

    /// The package kind.
    pub fn kind(&self) -> PackageKind {
        self.kind
    }

    /// The parts in stable-id order (normalized-name order).
    pub fn parts(&self) -> &[Part] {
        &self.parts
    }

    /// The part count.
    pub fn len(&self) -> usize {
        self.parts.len()
    }

    /// Whether the package has no parts.
    pub fn is_empty(&self) -> bool {
        self.parts.is_empty()
    }

    /// The part with a stable id.
    pub fn part(&self, id: PartId) -> Option<&Part> {
        self.parts.get(id.0)
    }

    /// The part with a canonical name.
    pub fn part_by_name(&self, name: &str) -> Option<&Part> {
        let normalized = name.trim_start_matches('/');
        self.by_name
            .get(normalized)
            .and_then(|id| self.parts.get(id.0))
    }

    /// The part with a canonical name, or a structured error.
    pub fn require_part(&self, name: &str) -> Result<&Part, PackageError> {
        self.part_by_name(name)
            .ok_or_else(|| PackageError::PartNotFound {
                name: name.to_string(),
            })
    }

    /// The OPC content-types map.
    pub fn content_types(&self) -> &ContentTypes {
        &self.content_types
    }

    /// The media type of a part by name (content types, then engine
    /// declarations, then the part's resolved media type).
    pub fn media_type(&self, name: &str) -> Option<&str> {
        self.part_by_name(name).map(|part| part.media_type.as_str())
    }

    /// Every parsed relationship (internal and external).
    pub fn relationships(&self) -> &[Relationship] {
        &self.relationships
    }

    /// Relationships whose source is `source` (`""` for the package
    /// root).
    pub fn relationships_from<'a>(
        &'a self,
        source: &'a str,
    ) -> impl Iterator<Item = &'a Relationship> + 'a {
        self.relationships
            .iter()
            .filter(move |relationship| relationship.source == source)
    }

    /// Relationships of one type (all sources).
    pub fn relationships_by_type<'a>(
        &'a self,
        rel_type: &'a str,
    ) -> impl Iterator<Item = &'a Relationship> + 'a {
        self.relationships
            .iter()
            .filter(move |relationship| relationship.rel_type == rel_type)
    }

    /// Relationships with an external target (metadata only — never
    /// fetched; no network).
    pub fn external_relationships<'a>(&'a self) -> impl Iterator<Item = &'a Relationship> + 'a {
        self.relationships.iter().filter(|r| r.is_external())
    }

    /// The internal part a relationship points at.
    pub fn related_part(&self, relationship: &Relationship) -> Option<&Part> {
        if relationship.is_external() {
            return None;
        }
        relationship
            .resolved
            .as_ref()
            .and_then(|name| self.part_by_name(name.as_str()))
    }

    /// The first internal target of a relationship of `rel_type` from
    /// `source` (`""` for the package root).
    pub fn related_part_by_type(&self, source: &str, rel_type: &str) -> Option<&Part> {
        self.relationships_from(source)
            .filter(|relationship| relationship.rel_type == rel_type)
            .find_map(|relationship| self.related_part(relationship))
    }

    /// The OOXML role model, when this is an OOXML package.
    pub fn ooxml(&self) -> Option<&OoxmlInfo> {
        self.ooxml.as_ref()
    }

    /// The ODF structure, when this is an ODF package.
    pub fn odf(&self) -> Option<&OdfInfo> {
        self.odf.as_ref()
    }

    /// The EPUB metadata, when this is an EPUB publication.
    pub fn epub(&self) -> Option<&EpubInfo> {
        self.epub.as_ref()
    }

    /// The limits the package was built under.
    pub fn limits(&self) -> &PackageLimits {
        &self.limits
    }
}

fn first_part_by_name(package: &Package, name: &str) -> Option<PartId> {
    package.part_by_name(name).map(|part| part.id)
}

fn main_document_rel(package: &Package) -> Option<&Part> {
    // The package root officeDocument relationship names the main part.
    package
        .relationships_from("")
        .filter(|relationship| {
            relationship.rel_type.ends_with("/officeDocument")
                || relationship
                    .rel_type
                    .ends_with("/officeDocument/2006/relationships/officeDocument")
        })
        .find_map(|relationship| package.related_part(relationship))
}

fn build_ooxml(package: &Package) -> Result<OoxmlInfo, PackageError> {
    let main = main_document_rel(package).or_else(|| {
        [
            "word/document.xml",
            "xl/workbook.xml",
            "ppt/presentation.xml",
        ]
        .iter()
        .find_map(|name| package.part_by_name(name))
    });
    let main_part = main.map(|part| part.id);
    let flavor = match main.map(|part| part.name.as_str()) {
        Some(name) if name.starts_with("word/") => Some(OoxmlFlavor::Word),
        Some(name) if name.starts_with("xl/") => Some(OoxmlFlavor::Excel),
        Some(name) if name.starts_with("ppt/") => Some(OoxmlFlavor::PowerPoint),
        _ => Some(OoxmlFlavor::Other),
    };
    let main_name = main.map(|part| part.name.as_str().to_string());
    let dir = main_name
        .as_deref()
        .and_then(|name| name.rsplit_once('/'))
        .map(|(dir, _)| dir.to_string())
        .unwrap_or_default();

    let rel_part = |suffix: &str| -> Option<PartId> {
        let rel_type =
            format!("http://schemas.openxmlformats.org/officeDocument/2006/relationships/{suffix}");
        let strict = format!("http://purl.oclc.org/ooxml/officeDocument/relationships/{suffix}");
        package
            .relationships_from(&dir)
            .filter(|relationship| {
                relationship.rel_type == rel_type || relationship.rel_type == strict
            })
            .find_map(|relationship| package.related_part(relationship))
            .map(|part| part.id)
    };

    let conventional = |file: &str| -> Option<PartId> {
        if dir.is_empty() {
            None
        } else {
            first_part_by_name(package, &format!("{dir}/{file}"))
        }
    };

    Ok(OoxmlInfo {
        flavor,
        main_part,
        styles: rel_part("styles").or_else(|| conventional("styles.xml")),
        numbering: rel_part("numbering").or_else(|| conventional("numbering.xml")),
        comments: rel_part("comments").or_else(|| conventional("comments.xml")),
        tracked_changes_raw: main_part,
    })
}

fn build_odf(package: &Package, mimetype: String) -> Result<OdfInfo, PackageError> {
    let mut manifest = Vec::new();
    if let Some(part) = package.part_by_name("META-INF/manifest.xml") {
        let document = parse_xml_part(part.name.as_str(), &part.bytes)?;
        let root = document.root();
        let children =
            document
                .child_elements(root)
                .map_err(|error| PackageError::MalformedXml {
                    part: part.name.as_str().to_string(),
                    line: 0,
                    column: 0,
                    message: error.to_string(),
                })?;
        for file_entry in children {
            if document.local_name(file_entry).as_deref() != Ok("file-entry") {
                continue;
            }
            let full_path = document
                .attribute_value(file_entry, "full-path")
                .ok()
                .flatten()
                .unwrap_or_default();
            let media_type = document
                .attribute_value(file_entry, "media-type")
                .ok()
                .flatten()
                .unwrap_or_default();
            let version = document
                .attribute_value(file_entry, "version")
                .ok()
                .flatten();
            if !full_path.is_empty() {
                manifest.push(OdfManifestEntry {
                    full_path,
                    media_type,
                    version,
                });
            }
        }
    }
    Ok(OdfInfo {
        mimetype,
        manifest,
        content: first_part_by_name(package, "content.xml"),
        styles: first_part_by_name(package, "styles.xml"),
        meta: first_part_by_name(package, "meta.xml"),
    })
}

fn build_epub(package: &Package, mimetype: String) -> Result<EpubInfo, PackageError> {
    let mut info = EpubInfo {
        mimetype,
        ..EpubInfo::default()
    };
    let container_part = package
        .part_by_name("META-INF/container.xml")
        .ok_or_else(|| PackageError::malformed(None, "EPUB is missing META-INF/container.xml"))?;
    let container = parse_xml_part(container_part.name.as_str(), &container_part.bytes)?;
    let root = container.root();
    let mut opf_path: Option<String> = None;
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if container.local_name(node).as_deref() == Ok("rootfile") {
            if let Some(full_path) = container.attribute_value(node, "full-path").ok().flatten() {
                opf_path = Some(full_path);
                break;
            }
        }
        if let Ok(children) = container.child_elements(node) {
            stack.extend(children);
        }
    }
    let opf_path = opf_path.ok_or_else(|| {
        PackageError::malformed(
            Some(container_part.name.as_str()),
            "container.xml has no rootfile full-path",
        )
    })?;
    let opf_part = package
        .part_by_name(&opf_path)
        .ok_or_else(|| PackageError::PartNotFound {
            name: opf_path.clone(),
        })?;
    info.opf = Some(opf_part.id);

    let opf = parse_xml_part(opf_part.name.as_str(), &opf_part.bytes)?;
    let root = opf.root();
    info.version = opf
        .attribute_value(root, "version")
        .ok()
        .flatten()
        .unwrap_or_default();

    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        let local = opf.local_name(node).unwrap_or_default();
        match local.as_str() {
            "title" => {
                if let Ok(text) = opf.text(node) {
                    let text = text.trim();
                    if !text.is_empty() {
                        info.titles.push(text.to_string());
                    }
                }
            }
            "identifier" => {
                if let Ok(text) = opf.text(node) {
                    let text = text.trim();
                    if !text.is_empty() {
                        info.identifiers.push(text.to_string());
                    }
                }
            }
            "language" => {
                if let Ok(text) = opf.text(node) {
                    let text = text.trim();
                    if !text.is_empty() {
                        info.languages.push(text.to_string());
                    }
                }
            }
            "item" => {
                let get = |name: &str| opf.attribute_value(node, name).ok().flatten();
                if let (Some(id), Some(href)) = (get("id"), get("href")) {
                    let media_type = get("media-type").unwrap_or_default();
                    let properties = get("properties")
                        .map(|value| value.split_whitespace().map(str::to_string).collect())
                        .unwrap_or_default();
                    info.manifest.push(EpubManifestItem {
                        id,
                        href,
                        media_type,
                        properties,
                    });
                }
            }
            "itemref" => {
                if let Some(idref) = opf.attribute_value(node, "idref").ok().flatten() {
                    info.spine.push(idref);
                }
            }
            _ => {}
        }
        if let Ok(children) = opf.child_elements(node) {
            // Reverse so the document order is preserved by the stack.
            for child in children.into_iter().rev() {
                stack.push(child);
            }
        }
    }
    // Itemref order: the stack walk above visits children in document
    // order, so spine is already ordered.
    Ok(info)
}

// Keep `Child` imported for the XML-view callers documented above.
#[allow(dead_code)]
fn _child_is_element(child: &Child) -> bool {
    matches!(child, Child::Element(_))
}

#[allow(dead_code)]
fn _root_id(document: &Document) -> NodeId {
    document.root()
}
