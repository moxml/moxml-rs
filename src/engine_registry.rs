//! Engine selection registry, capability manifests and the C↔Rust engine
//! swap surface (moxml-rs#106; engine SPI: leptris/leptris#2687).
//!
//! moxml is the model/harmonization layer: format bytes↔structure work
//! belongs to engines. This module records *what* each engine can do (a
//! versioned [capability manifest]), selects a backend per format by
//! priority or environment override, checks the SPI/ABI/version contract,
//! and maps engine status codes onto one typed error taxonomy.
//!
//! # Capability manifests
//!
//! A manifest is a JSON document with schema [`MANIFEST_SCHEMA`]:
//! engine name, implementation language (`c` | `rust`), SPI and ABI
//! version, the minimum engine version the binding was verified against,
//! the formats it serves (with spec versions and feature names), engine
//! features, declared limits and a corpus tag. Built-in manifests ship in
//! `data/engines/` and are compiled into the crate; an external manifest
//! parses and validates through [`EngineManifest::parse`].
//!
//! # Selection
//!
//! [`EngineRegistry`] holds the registered engines and a per-format
//! priority for each. Selection for a format:
//!
//! 1. the environment override `MOXML_ENGINE_<FORMAT>` (e.g.
//!    `MOXML_ENGINE_XML=leptris` or `MOXML_ENGINE_XML=rust`) wins when
//!    set: the value names an engine (`leptris`, `yeptris`, `teptris`,
//!    `reference`, `reptirs`) or an implementation language (`c` |
//!    `rust`); among several matching candidates the highest available
//!    priority wins;
//! 2. otherwise the highest-priority *available* candidate wins.
//!
//! A candidate is available when it is linked into this build and its
//! [`AbiCheck`] passes (SPI version, ABI version, minimum engine version).
//! An engine that is known but not linked (for example the Rust RDF
//! engine `reptirs`) is still reported by [`engines`] with its tracked
//! blocker; selecting it fails loudly with [`SelectionError`].
//!
//! [`engines`] is the capability-discovery API: it returns an
//! [`EngineReport`] listing every manifest, its availability/ABI check,
//! and the selected engine per format (with the override in effect).
//!
//! # C↔Rust swap
//!
//! XML is served by two real engines: `reference` (the dependency-free
//! Rust reader/writer in [`crate::document::ReferenceEngine`]) and
//! `leptris` (the C engine through `leptris-rs`). `reference` carries the
//! higher priority today (it is the default parse/serialize backend);
//! `MOXML_ENGINE_XML=leptris` swaps the XOR of `Document::parse` and
//! `Document::to_xml` to the C engine without any API change. The
//! differential harness and bench gate that gate a permanent swap live
//! in the `moxml-differential` crate (`engine_swap`).
//!
//! # Error mapping
//!
//! Every engine reports status codes in its own C ABI numbering.
//! [`engine_error_name`] is the single mapping table from
//! `(engine, raw code)` to a stable taxonomy name; [`EngineError`]
//! carries the engine, raw code, name, [`EngineErrorKind`], message and
//! the engine's position (when reported). The `from_*` constructors
//! snapshot a failing engine error into that one shape.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::document::{Error as DocumentError, ParserPolicy};

/// The capability-manifest schema identifier this registry reads.
pub const MANIFEST_SCHEMA: &str = "moxml.engine-manifest/1";
/// The report schema identifier [`EngineReport::to_json`] emits.
pub const REPORT_SCHEMA: &str = "moxml.engine-report/1";
/// The engine SPI generation this registry speaks (leptris/leptris#2687).
pub const SPI_VERSION: u32 = 1;
/// The ABI generation the built-in manifests declare.
pub const ABI_VERSION: u32 = 1;
/// Prefix of the per-format environment override
/// (`MOXML_ENGINE_XML`, `MOXML_ENGINE_JSON`, ...).
pub const ENV_PREFIX: &str = "MOXML_ENGINE_";

/// The format keys the report orders first, in report order. Formats
/// declared by a registered engine outside this list follow,
/// alphabetically.
pub const KNOWN_FORMATS: [&str; 13] = [
    "xml",
    "html",
    "json",
    "yaml",
    "toml",
    "cbor",
    "json-schema",
    "jmespath",
    "rdf",
    "jsonld",
    "shacl",
    "shex",
    "package",
];

/// The implementation language of an engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Implementation {
    /// A C engine (libleptris, libyeptris, libteptris).
    C,
    /// A Rust engine (moxml's reference XML engine, reptirs, future Rust
    /// ports of the leptris family).
    Rust,
}

impl Implementation {
    /// The lowercase name used in manifests, reports and overrides.
    pub fn as_str(self) -> &'static str {
        match self {
            Implementation::C => "c",
            Implementation::Rust => "rust",
        }
    }

    /// Parse an implementation name (`c` | `rust`, case-insensitive).
    pub fn parse(value: &str) -> Option<Implementation> {
        match value.trim().to_ascii_lowercase().as_str() {
            "c" => Some(Implementation::C),
            "rust" => Some(Implementation::Rust),
            _ => None,
        }
    }
}

impl fmt::Display for Implementation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One format face an engine serves, with its specification version and
/// feature names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormatCapability {
    /// The registry format key (`xml`, `json`, `cbor`, ...).
    pub format: String,
    /// The specification name ("XML 1.0 (Fifth Edition)", "RFC 8259").
    pub spec: String,
    /// The specification version ("1.0", "2020-12", "1.1/1.2").
    pub spec_version: String,
    /// Feature names served for this format ("parse", "serialize",
    /// "multi-document", ...).
    #[serde(default)]
    pub features: Vec<String>,
}

/// An engine capability manifest (schema [`MANIFEST_SCHEMA`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineManifest {
    /// The manifest schema identifier; must equal [`MANIFEST_SCHEMA`].
    pub schema: String,
    /// The engine name (`leptris`, `yeptris`, `teptris`, `reference`,
    /// `reptirs`).
    pub name: String,
    /// The implementation language.
    pub implementation: Implementation,
    /// The engine SPI generation the engine implements.
    pub spi_version: u32,
    /// The C ABI generation the binding targets.
    pub abi_version: u32,
    /// The minimum engine version the binding was verified against
    /// (`major.minor.patch`; the runtime engine version must be at least
    /// this).
    pub engine_version_min: String,
    /// The Rust binding crate, when the engine is consumed through one.
    #[serde(default)]
    pub crate_name: Option<String>,
    /// The format faces the engine serves.
    pub formats: Vec<FormatCapability>,
    /// Engine-wide feature names.
    #[serde(default)]
    pub features: Vec<String>,
    /// Declared engine limits (name → value; `0` means unlimited).
    #[serde(default)]
    pub limits: BTreeMap<String, u64>,
    /// The conformance-corpus tag the engine release was pinned against,
    /// when one exists.
    #[serde(default)]
    pub corpus_tag: Option<String>,
    /// Optional build metadata recorded in the manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<BTreeMap<String, String>>,
}

/// A manifest that failed to parse or validate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestError {
    /// The JSON could not be parsed into a manifest.
    Json(String),
    /// The manifest is not of the schema this registry reads.
    Schema { found: String, expected: String },
    /// The manifest declares an SPI generation this registry does not speak.
    SpiVersion { found: u32, supported: u32 },
    /// The engine name is empty or not a simple identifier.
    InvalidName(String),
    /// The manifest declares no format faces.
    NoFormats,
    /// A format key is empty or contains invalid characters.
    InvalidFormat(String),
    /// The same format key is declared twice.
    DuplicateFormat(String),
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ManifestError::Json(message) => write!(f, "invalid manifest JSON: {message}"),
            ManifestError::Schema { found, expected } => {
                write!(
                    f,
                    "unsupported manifest schema {found:?} (expected {expected:?})"
                )
            }
            ManifestError::SpiVersion { found, supported } => write!(
                f,
                "manifest declares engine SPI {found}, this registry speaks SPI {supported}"
            ),
            ManifestError::InvalidName(name) => write!(f, "invalid engine name {name:?}"),
            ManifestError::NoFormats => write!(f, "manifest declares no format faces"),
            ManifestError::InvalidFormat(format) => write!(f, "invalid format key {format:?}"),
            ManifestError::DuplicateFormat(format) => {
                write!(f, "format {format:?} is declared more than once")
            }
        }
    }
}

impl std::error::Error for ManifestError {}

fn valid_manifest_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn valid_format_key(format: &str) -> bool {
    !format.is_empty()
        && format
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

impl EngineManifest {
    /// Parse and validate a capability manifest from JSON.
    pub fn parse(json: &str) -> Result<EngineManifest, ManifestError> {
        let manifest: EngineManifest =
            serde_json::from_str(json).map_err(|e| ManifestError::Json(e.to_string()))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Validate the manifest against this registry's contract.
    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.schema != MANIFEST_SCHEMA {
            return Err(ManifestError::Schema {
                found: self.schema.clone(),
                expected: MANIFEST_SCHEMA.to_string(),
            });
        }
        if self.spi_version != SPI_VERSION {
            return Err(ManifestError::SpiVersion {
                found: self.spi_version,
                supported: SPI_VERSION,
            });
        }
        if !valid_manifest_name(&self.name) {
            return Err(ManifestError::InvalidName(self.name.clone()));
        }
        if self.formats.is_empty() {
            return Err(ManifestError::NoFormats);
        }
        let mut seen = std::collections::BTreeSet::new();
        for capability in &self.formats {
            if !valid_format_key(&capability.format) {
                return Err(ManifestError::InvalidFormat(capability.format.clone()));
            }
            if !seen.insert(capability.format.as_str()) {
                return Err(ManifestError::DuplicateFormat(capability.format.clone()));
            }
        }
        Ok(())
    }

    /// Whether the engine declares the format face.
    pub fn supports(&self, format: &str) -> bool {
        self.formats
            .iter()
            .any(|capability| capability.format == format)
    }

    /// The declared capability for a format.
    pub fn capability(&self, format: &str) -> Option<&FormatCapability> {
        self.formats
            .iter()
            .find(|capability| capability.format == format)
    }

    /// Whether the engine declares `feature` for `format`.
    ///
    /// `feature` may be a format-level feature ("multi-document") or an
    /// engine-wide feature ("events"); a format feature or an engine
    /// feature satisfies the query.
    pub fn supports_feature(&self, format: &str, feature: &str) -> bool {
        let Some(capability) = self.capability(format) else {
            return false;
        };
        capability.features.iter().any(|f| f == feature)
            || self.features.iter().any(|f| f == feature)
    }
}

/// Runtime facts of the engine linked into this build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeInfo {
    /// The engine version string the linked library reports
    /// (`leptris_version_components`, `yeptris_version`,
    /// `teptris_version`).
    pub engine_version: String,
    /// The target triple family (`<arch>-<os>`).
    pub target: String,
    /// `debug` or `release`.
    pub profile: String,
}

impl RuntimeInfo {
    /// Runtime facts for the current build and the reported engine version.
    pub fn current(engine_version: impl Into<String>) -> RuntimeInfo {
        RuntimeInfo {
            engine_version: engine_version.into(),
            target: format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
            profile: if cfg!(debug_assertions) {
                "debug".to_string()
            } else {
                "release".to_string()
            },
        }
    }
}

/// The result of checking a manifest against the SPI/ABI/version contract
/// and the linked runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AbiCheck {
    /// The manifest and the linked engine satisfy the contract.
    Ok,
    /// The manifest declares an SPI generation this registry does not speak.
    UnsupportedSpi { manifest: u32, supported: u32 },
    /// The manifest declares an ABI generation the binding does not target.
    AbiMismatch { manifest: u32, expected: u32 },
    /// The linked engine version is older than the manifest requires.
    VersionTooOld { required: String, found: String },
    /// The engine is known but not linked into this build.
    Unavailable { blocker: String },
}

impl AbiCheck {
    /// Whether the check passed.
    pub fn is_ok(&self) -> bool {
        matches!(self, AbiCheck::Ok)
    }

    /// The tracked blocker, when the engine is unavailable.
    pub fn blocker(&self) -> Option<&str> {
        match self {
            AbiCheck::Unavailable { blocker } => Some(blocker),
            _ => None,
        }
    }
}

/// A manifest plus the runtime facts and priority policy for one engine.
#[derive(Debug, Clone)]
pub struct RegisteredEngine {
    /// The engine's capability manifest.
    pub manifest: EngineManifest,
    /// The linked engine's runtime facts; `None` when not linked.
    pub runtime: Option<RuntimeInfo>,
    /// The tracked blocker when the engine is known but not linked.
    pub blocker: Option<String>,
    /// Per-format priority (higher wins); a format with no entry has
    /// priority `0`.
    pub priorities: BTreeMap<String, i32>,
}

impl RegisteredEngine {
    /// An engine linked into this build.
    pub fn linked(
        manifest: EngineManifest,
        runtime: RuntimeInfo,
        priorities: &[(&str, i32)],
    ) -> RegisteredEngine {
        RegisteredEngine {
            manifest,
            runtime: Some(runtime),
            blocker: None,
            priorities: priorities_to_map(priorities),
        }
    }

    /// An engine known to the model but not linked into this build, with
    /// the tracked blocker that prevents it.
    pub fn unavailable(
        manifest: EngineManifest,
        blocker: impl Into<String>,
        priorities: &[(&str, i32)],
    ) -> RegisteredEngine {
        RegisteredEngine {
            manifest,
            runtime: None,
            blocker: Some(blocker.into()),
            priorities: priorities_to_map(priorities),
        }
    }

    /// The PRIORITY for a format (`0` when the manifest/registry records
    /// none).
    pub fn priority(&self, format: &str) -> i32 {
        self.priorities.get(format).copied().unwrap_or(0)
    }

    /// The SPI/ABI/version check for this engine.
    pub fn abi_check(&self) -> AbiCheck {
        if let Some(blocker) = &self.blocker {
            return AbiCheck::Unavailable {
                blocker: blocker.clone(),
            };
        }
        if self.manifest.spi_version != SPI_VERSION {
            return AbiCheck::UnsupportedSpi {
                manifest: self.manifest.spi_version,
                supported: SPI_VERSION,
            };
        }
        if self.manifest.abi_version != ABI_VERSION {
            return AbiCheck::AbiMismatch {
                manifest: self.manifest.abi_version,
                expected: ABI_VERSION,
            };
        }
        let Some(runtime) = &self.runtime else {
            return AbiCheck::Unavailable {
                blocker: format!(
                    "engine {} is not linked into this build",
                    self.manifest.name
                ),
            };
        };
        match (
            parse_version(&self.manifest.engine_version_min),
            parse_version(&runtime.engine_version),
        ) {
            (Some(required), Some(found)) if found < required => AbiCheck::VersionTooOld {
                required: self.manifest.engine_version_min.clone(),
                found: runtime.engine_version.clone(),
            },
            _ => AbiCheck::Ok,
        }
    }

    /// Whether the engine is linked and its contract check passed.
    pub fn is_available(&self) -> bool {
        self.abi_check().is_ok()
    }
}

fn priorities_to_map(priorities: &[(&str, i32)]) -> BTreeMap<String, i32> {
    priorities
        .iter()
        .map(|(format, priority)| ((*format).to_string(), *priority))
        .collect()
}

/// Parse a `major.minor.patch` version, taking the leading numeric run of
/// each component (`"0.6.128"`, `"1.10.32"`, `"0.6.128-rc1"` all parse).
/// Returns `None` when no numeric component is found.
pub fn parse_version(version: &str) -> Option<(u64, u64, u64)> {
    let mut parts = version.split(|c: char| c == '.' || c == '-' || c == '+');
    let leading = |part: Option<&str>| -> Option<u64> {
        let digits: String = part?.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            None
        } else {
            digits.parse().ok()
        }
    };
    let major = leading(parts.next())?;
    let minor = leading(parts.next()).unwrap_or(0);
    let patch = leading(parts.next()).unwrap_or(0);
    Some((major, minor, patch))
}

/// A format name normalised for registry lookup (trimmed, lowercase).
fn normalize_format(format: &str) -> String {
    format.trim().to_ascii_lowercase()
}

/// The environment variable that overrides the engine for `format`
/// (`MOXML_ENGINE_<FORMAT>`, with `-` mapped to `_`).
pub fn env_variable(format: &str) -> String {
    let mut out = String::from(ENV_PREFIX);
    for c in normalize_format(format).chars() {
        out.push(c.to_ascii_uppercase());
    }
    out.replace('-', "_")
}

/// Why a selection won.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SelectionReason {
    /// Highest-priority available candidate.
    Priority,
    /// An environment override selected the candidate.
    EnvOverride {
        /// The environment variable that carried the override.
        variable: String,
        /// Its value.
        value: String,
    },
}

/// The engine selected for a format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Selection {
    /// The format key.
    pub format: String,
    /// The selected engine's manifest name.
    pub engine: String,
    /// The selected engine's implementation language.
    pub implementation: Implementation,
    /// The priority that won.
    pub priority: i32,
    /// Why it won.
    pub reason: SelectionReason,
}

/// A selection that could not be made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectionError {
    /// No registered engine declares the format and no blocker is
    /// recorded for it.
    UnknownFormat { format: String, known: Vec<String> },
    /// The format is known but no candidate is available.
    Unavailable { format: String, blocker: String },
    /// The environment override names no candidate for the format.
    OverrideUnknown {
        format: String,
        variable: String,
        value: String,
        candidates: Vec<String>,
    },
    /// The environment override names an engine that is not available.
    OverrideUnavailable {
        format: String,
        variable: String,
        value: String,
        engine: String,
        blocker: String,
    },
}

impl fmt::Display for SelectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SelectionError::UnknownFormat { format, known } => {
                write!(
                    f,
                    "no engine registered for format {format:?} (known formats: {})",
                    known.join(", ")
                )
            }
            SelectionError::Unavailable { format, blocker } => {
                write!(f, "no available engine for format {format:?}: {blocker}")
            }
            SelectionError::OverrideUnknown {
                format,
                variable,
                value,
                candidates,
            } => write!(
                f,
                "{variable}={value} names no engine for format {format:?} (candidates: {})",
                candidates.join(", ")
            ),
            SelectionError::OverrideUnavailable {
                format,
                variable,
                value,
                engine,
                blocker,
            } => write!(
                f,
                "{variable}={value} selects {engine} for format {format:?}, but it is unavailable: {blocker}"
            ),
        }
    }
}

impl std::error::Error for SelectionError {}

/// One candidate engine in a format's report row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateStatus {
    /// The candidate engine name.
    pub engine: String,
    /// Its implementation language.
    pub implementation: Implementation,
    /// Its priority for the format.
    pub priority: i32,
    /// Whether the candidate is linked and its ABI check passed.
    pub available: bool,
    /// Its SPI/ABI/version check.
    pub abi: AbiCheck,
}

/// The report row for one format: candidates, selection and override.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormatSelection {
    /// The format key.
    pub format: String,
    /// The selected engine name, when one was selected.
    pub selected: Option<String>,
    /// The selected implementation, when one was selected.
    pub implementation: Option<Implementation>,
    /// The selected priority, when one was selected.
    pub priority: Option<i32>,
    /// The selection reason, when one was selected.
    pub reason: Option<SelectionReason>,
    /// The environment override variable name, when it is set for this
    /// format.
    pub override_variable: Option<String>,
    /// The environment override value, when it is set for this format.
    pub override_value: Option<String>,
    /// The selection error, when selection failed.
    pub error: Option<String>,
    /// The tracked blocker when no candidate is available.
    pub blocked: Option<String>,
    /// Every registered candidate for the format, ordered by priority
    /// (highest first, then name).
    pub candidates: Vec<CandidateStatus>,
}

/// One engine status row in the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineStatus {
    /// The engine's capability manifest.
    pub manifest: EngineManifest,
    /// Whether the engine is linked and its contract check passed.
    pub available: bool,
    /// The linked runtime facts, when linked.
    pub runtime: Option<RuntimeInfo>,
    /// The SPI/ABI/version check.
    pub abi: AbiCheck,
    /// Per-format priorities registered for this engine.
    pub priorities: BTreeMap<String, i32>,
}

/// The capability-discovery report returned by [`engines`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineReport {
    /// Always [`REPORT_SCHEMA`].
    pub schema: String,
    /// The SPI generation the registry speaks.
    pub spi_version: u32,
    /// Every registered engine, in registration order.
    pub engines: Vec<EngineStatus>,
    /// Every known format, in report order, with its selection.
    pub formats: Vec<FormatSelection>,
}

impl EngineReport {
    /// The selected engine name for `format`, when one was selected.
    pub fn selected(&self, format: &str) -> Option<&str> {
        let format = normalize_format(format);
        self.formats
            .iter()
            .find(|row| row.format == format)
            .and_then(|row| row.selected.as_deref())
    }

    /// The status row for an engine by manifest name.
    pub fn engine(&self, name: &str) -> Option<&EngineStatus> {
        self.engines
            .iter()
            .find(|status| status.manifest.name == name)
    }

    /// The report as JSON (the cross-runtime capability document).
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("an engine report serialises")
    }
}

/// A candidate view used while selecting.
#[derive(Clone)]
struct Candidate<'a> {
    engine: &'a RegisteredEngine,
    priority: i32,
    available: bool,
    abi: AbiCheck,
}

/// A registry error (registration-side contract violation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryError {
    /// The manifest is invalid.
    Manifest(ManifestError),
    /// An engine with the same name is already registered.
    DuplicateEngine(String),
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegistryError::Manifest(error) => write!(f, "{error}"),
            RegistryError::DuplicateEngine(name) => {
                write!(f, "engine {name:?} is already registered")
            }
        }
    }
}

impl std::error::Error for RegistryError {}

impl From<ManifestError> for RegistryError {
    fn from(value: ManifestError) -> Self {
        RegistryError::Manifest(value)
    }
}

/// The engine registry: registered engines, per-format priorities,
/// blockers and selection.
///
/// [`EngineRegistry::builtin`] returns the registry for this build; a
/// caller may build another with [`EngineRegistry::new`] and
/// [`EngineRegistry::register`] to model a swap before it ships (the
/// differential harness does this).
#[derive(Debug, Clone, Default)]
pub struct EngineRegistry {
    engines: Vec<RegisteredEngine>,
    blockers: BTreeMap<String, String>,
}

impl EngineRegistry {
    /// An empty registry.
    pub fn new() -> EngineRegistry {
        EngineRegistry::default()
    }

    /// The registry for this build: the linked engine family
    /// (`reference`, `leptris`, `yeptris`, `teptris`), the known but
    /// unlinked Rust RDF engine (`reptirs`, tracked at
    /// leptris/reptirs#1–#3) and the blocked package face
    /// (leptris/leptris#2689).
    pub fn builtin() -> EngineRegistry {
        let mut registry = EngineRegistry::new();
        let _ = registry.register(RegisteredEngine::linked(
            reference_manifest().clone(),
            reference_runtime(),
            &[("xml", 20)],
        ));
        let _ = registry.register(RegisteredEngine::linked(
            leptris_manifest().clone(),
            leptris_runtime(),
            &[("xml", 10), ("html", 10)],
        ));
        let _ = registry.register(RegisteredEngine::linked(
            yeptris_manifest().clone(),
            yeptris_runtime(),
            &[
                ("json", 10),
                ("yaml", 10),
                ("cbor", 10),
                ("toml", 10),
                ("json-schema", 10),
                ("jmespath", 10),
            ],
        ));
        let _ = registry.register(RegisteredEngine::linked(
            teptris_manifest().clone(),
            teptris_runtime(),
            &[("toml", 20)],
        ));
        let _ = registry.register(RegisteredEngine::unavailable(
            reptirs_manifest().clone(),
            "leptris/reptirs#1 (Rust RDF/JSON-LD engine not yet implemented)",
            &[("rdf", 10), ("jsonld", 10), ("shacl", 10), ("shex", 10)],
        ));
        registry.set_blocker(
            "rdf",
            "leptris/reptirs#1/#2 (Rust RDF engine not yet implemented)",
        );
        registry.set_blocker(
            "jsonld",
            "leptris/reptirs#1/#2 (Rust JSON-LD processor not yet implemented)",
        );
        registry.set_blocker(
            "shacl",
            "leptris/reptirs#3 (Rust SHACL/ShEx engine not yet implemented)",
        );
        registry.set_blocker(
            "shex",
            "leptris/reptirs#3 (Rust SHACL/ShEx engine not yet implemented)",
        );
        registry.set_blocker(
            "package",
            "leptris/leptris#2689 (package/container engine not yet implemented)",
        );
        registry
    }

    /// Register an engine. The manifest must validate and a manifest
    /// declares each format once.
    pub fn register(&mut self, engine: RegisteredEngine) -> Result<(), RegistryError> {
        engine.manifest.validate()?;
        if self
            .engines
            .iter()
            .any(|existing| existing.manifest.name == engine.manifest.name)
        {
            return Err(RegistryError::DuplicateEngine(engine.manifest.name));
        }
        self.engines.push(engine);
        Ok(())
    }

    /// Record the tracked blocker for a format with no available engine.
    pub fn set_blocker(&mut self, format: &str, blocker: impl Into<String>) {
        self.blockers
            .insert(normalize_format(format), blocker.into());
    }

    /// The registered engines in registration order.
    pub fn engines(&self) -> &[RegisteredEngine] {
        &self.engines
    }

    /// Every format key known to the registry, in report order.
    pub fn known_formats(&self) -> Vec<String> {
        let mut formats: Vec<String> = KNOWN_FORMATS.iter().map(|f| (*f).to_string()).collect();
        let mut extra: Vec<String> = self
            .engines
            .iter()
            .flat_map(|engine| engine.manifest.formats.iter())
            .map(|capability| capability.format.clone())
            .filter(|format| !KNOWN_FORMATS.contains(&format.as_str()))
            .collect();
        extra.sort();
        extra.dedup();
        formats.extend(extra);
        formats
    }

    fn candidates(&self, format: &str) -> Vec<Candidate<'_>> {
        let mut candidates: Vec<Candidate<'_>> = self
            .engines
            .iter()
            .filter(|engine| engine.manifest.supports(format))
            .map(|engine| {
                let abi = engine_abi_check(engine);
                Candidate {
                    engine,
                    priority: engine.priority(format),
                    available: abi.is_ok(),
                    abi,
                }
            })
            .collect();
        candidates.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| a.engine.manifest.name.cmp(&b.engine.manifest.name))
        });
        candidates
    }

    /// Select the backend for `format` using the process environment for
    /// overrides.
    pub fn select(&self, format: &str) -> Result<Selection, SelectionError> {
        self.select_with(format, |name| std::env::var(name).ok())
    }

    /// Select the backend for `format`, reading overrides from `env`
    /// (the variable name is passed; `None` means unset).
    pub fn select_with<F>(&self, format: &str, env: F) -> Result<Selection, SelectionError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let format = normalize_format(format);
        let candidates = self.candidates(&format);
        if candidates.is_empty() {
            if let Some(blocker) = self.blockers.get(&format) {
                return Err(SelectionError::Unavailable {
                    format,
                    blocker: blocker.clone(),
                });
            }
            return Err(SelectionError::UnknownFormat {
                format,
                known: self.known_formats(),
            });
        }
        let variable = env_variable(&format);
        let override_value = env(&variable)
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        if let Some(value) = override_value {
            let by_name: Vec<&Candidate<'_>> = candidates
                .iter()
                .filter(|c| c.engine.manifest.name.eq_ignore_ascii_case(&value))
                .collect();
            let matches: Vec<&Candidate<'_>> = if by_name.is_empty() {
                candidates
                    .iter()
                    .filter(|c| {
                        c.engine
                            .manifest
                            .implementation
                            .as_str()
                            .eq_ignore_ascii_case(&value)
                    })
                    .collect()
            } else {
                by_name
            };
            if matches.is_empty() {
                return Err(SelectionError::OverrideUnknown {
                    format,
                    variable,
                    value,
                    candidates: candidates
                        .iter()
                        .map(|c| c.engine.manifest.name.clone())
                        .collect(),
                });
            }
            let available: Vec<&Candidate<'_>> =
                matches.iter().copied().filter(|c| c.available).collect();
            if available.is_empty() {
                let chosen = matches[0];
                let blocker = chosen.abi.blocker().map(str::to_string).unwrap_or_else(|| {
                    format!("engine {} is unavailable", chosen.engine.manifest.name)
                });
                return Err(SelectionError::OverrideUnavailable {
                    format,
                    variable,
                    value,
                    engine: chosen.engine.manifest.name.clone(),
                    blocker,
                });
            }
            let chosen = available
                .into_iter()
                .reduce(|best, next| {
                    if next.priority > best.priority
                        || (next.priority == best.priority
                            && next.engine.manifest.name < best.engine.manifest.name)
                    {
                        next
                    } else {
                        best
                    }
                })
                .expect("available is non-empty");
            return Ok(Selection {
                format,
                engine: chosen.engine.manifest.name.clone(),
                implementation: chosen.engine.manifest.implementation,
                priority: chosen.priority,
                reason: SelectionReason::EnvOverride { variable, value },
            });
        }
        let Some(chosen) = candidates.iter().find(|c| c.available) else {
            let blocker = self
                .blockers
                .get(&format)
                .cloned()
                .or_else(|| {
                    candidates
                        .iter()
                        .find_map(|c| c.abi.blocker().map(str::to_string))
                })
                .unwrap_or_else(|| format!("no available engine for format {format:?}"));
            return Err(SelectionError::Unavailable { format, blocker });
        };
        Ok(Selection {
            format,
            engine: chosen.engine.manifest.name.clone(),
            implementation: chosen.engine.manifest.implementation,
            priority: chosen.priority,
            reason: SelectionReason::Priority,
        })
    }

    /// The capability-discovery report for this registry, reading
    /// overrides from the process environment.
    pub fn report(&self) -> EngineReport {
        self.report_with(|name| std::env::var(name).ok())
    }

    /// The capability-discovery report for this registry, reading
    /// overrides from `env`.
    pub fn report_with<F>(&self, env: F) -> EngineReport
    where
        F: Fn(&str) -> Option<String> + Copy,
    {
        let engines: Vec<EngineStatus> = self
            .engines
            .iter()
            .map(|engine| {
                let abi = engine_abi_check(engine);
                EngineStatus {
                    manifest: engine.manifest.clone(),
                    available: abi.is_ok(),
                    runtime: engine.runtime.clone(),
                    abi,
                    priorities: engine.priorities.clone(),
                }
            })
            .collect();
        let formats: Vec<FormatSelection> = self
            .known_formats()
            .into_iter()
            .map(|format| {
                let candidates = self.candidates(&format);
                let variable = env_variable(&format);
                let override_value = env(&variable)
                    .map(|value| value.trim().to_string())
                    .filter(|value| !value.is_empty());
                let candidate_rows: Vec<CandidateStatus> = candidates
                    .iter()
                    .map(|candidate| CandidateStatus {
                        engine: candidate.engine.manifest.name.clone(),
                        implementation: candidate.engine.manifest.implementation,
                        priority: candidate.priority,
                        available: candidate.available,
                        abi: candidate.abi.clone(),
                    })
                    .collect();
                let blocked = if candidates.iter().any(|c| c.available) {
                    None
                } else {
                    self.blockers.get(&format).cloned().or_else(|| {
                        candidates
                            .iter()
                            .find_map(|candidate| candidate.abi.blocker().map(str::to_string))
                    })
                };
                match self.select_with(&format, env) {
                    Ok(selection) => FormatSelection {
                        selected: Some(selection.engine),
                        implementation: Some(selection.implementation),
                        priority: Some(selection.priority),
                        reason: Some(selection.reason),
                        override_variable: override_value.as_ref().map(|_| variable.clone()),
                        override_value,
                        error: None,
                        blocked: None,
                        candidates: candidate_rows,
                        format,
                    },
                    Err(error) => FormatSelection {
                        selected: None,
                        implementation: None,
                        priority: None,
                        reason: None,
                        override_variable: override_value.as_ref().map(|_| variable.clone()),
                        override_value,
                        error: Some(error.to_string()),
                        blocked,
                        candidates: candidate_rows,
                        format,
                    },
                }
            })
            .collect();
        EngineReport {
            schema: REPORT_SCHEMA.to_string(),
            spi_version: SPI_VERSION,
            engines,
            formats,
        }
    }
}

/// The ABI check for a registered engine, cached per registry clone is
/// cheap: this recomputes from the manifest and runtime (pure arithmetic
/// plus one version parse).
fn engine_abi_check(engine: &RegisteredEngine) -> AbiCheck {
    engine.abi_check()
}

fn builtin_registry() -> &'static EngineRegistry {
    static REGISTRY: OnceLock<EngineRegistry> = OnceLock::new();
    REGISTRY.get_or_init(EngineRegistry::builtin)
}

/// The capability-discovery API: every registered engine's manifest and
/// availability, and the engine selected per format.
pub fn engines() -> EngineReport {
    builtin_registry().report()
}

/// The XML backends `moxml::document` can dispatch to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlBackend {
    /// The dependency-free Rust reader/writer (`ReferenceEngine`).
    Reference,
    /// The C engine through `leptris-rs` (`LeptrisEngine`).
    Leptris,
}

impl XmlBackend {
    /// Map a registry engine name to the dispatchable XML backend.
    pub fn from_engine(name: &str) -> Option<XmlBackend> {
        match name {
            "reference" => Some(XmlBackend::Reference),
            "leptris" => Some(XmlBackend::Leptris),
            _ => None,
        }
    }
}

/// The XML backend selected by the engine registry, honouring
/// `MOXML_ENGINE_XML`.
///
/// With no override the default priority selection is computed once and
/// cached; an override reads the environment on every call so a process
/// (or a test) can swap the backend at runtime.
pub fn selected_xml_backend() -> Result<XmlBackend, SelectionError> {
    let variable = env_variable("xml");
    let overridden = std::env::var(&variable)
        .ok()
        .map(|value| !value.trim().is_empty())
        .unwrap_or(false);
    if overridden {
        return backend_from_selection(builtin_registry().select("xml"));
    }
    static DEFAULT: OnceLock<Result<XmlBackend, SelectionError>> = OnceLock::new();
    DEFAULT
        .get_or_init(|| backend_from_selection(builtin_registry().select_with("xml", |_| None)))
        .clone()
}

fn backend_from_selection(
    selection: Result<Selection, SelectionError>,
) -> Result<XmlBackend, SelectionError> {
    let selection = selection?;
    XmlBackend::from_engine(&selection.engine).ok_or_else(|| SelectionError::Unavailable {
        format: selection.format.clone(),
        blocker: format!(
            "engine {} has no dispatchable XML backend in moxml",
            selection.engine
        ),
    })
}

// ---------------------------------------------------------------------------
// Engine limits
// ---------------------------------------------------------------------------

/// Format-neutral engine limits propagated to engines on parse/serialize.
///
/// `None` means "engine default / unlimited" for that knob. The default
/// profile is the safe one shared with [`ParserPolicy::default`]:
/// 256 element levels and a 1 MiB entity-expansion budget.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineLimits {
    /// Maximum element nesting depth.
    pub max_depth: Option<usize>,
    /// Maximum input size in bytes.
    pub max_input_bytes: Option<usize>,
    /// Maximum total entity-expansion bytes.
    pub max_entity_expansion: Option<usize>,
    /// Maximum number of documents in a stream.
    pub max_documents: Option<usize>,
}

impl Default for EngineLimits {
    fn default() -> EngineLimits {
        EngineLimits {
            max_depth: Some(256),
            max_input_bytes: None,
            max_entity_expansion: Some(1 << 20),
            max_documents: None,
        }
    }
}

impl EngineLimits {
    /// The default (safe) limits.
    pub fn new() -> EngineLimits {
        EngineLimits::default()
    }

    /// No limits (engine defaults for every knob).
    pub fn unlimited() -> EngineLimits {
        EngineLimits {
            max_depth: None,
            max_input_bytes: None,
            max_entity_expansion: None,
            max_documents: None,
        }
    }

    /// Set [`EngineLimits::max_depth`].
    pub fn with_max_depth(mut self, depth: usize) -> EngineLimits {
        self.max_depth = Some(depth);
        self
    }

    /// Set [`EngineLimits::max_input_bytes`].
    pub fn with_max_input_bytes(mut self, bytes: usize) -> EngineLimits {
        self.max_input_bytes = Some(bytes);
        self
    }

    /// Set [`EngineLimits::max_entity_expansion`].
    pub fn with_max_entity_expansion(mut self, bytes: usize) -> EngineLimits {
        self.max_entity_expansion = Some(bytes);
        self
    }

    /// Set [`EngineLimits::max_documents`].
    pub fn with_max_documents(mut self, documents: usize) -> EngineLimits {
        self.max_documents = Some(documents);
        self
    }

    /// The limits of a document parser policy (depth and entity budget;
    /// the other knobs keep their default).
    pub fn from_policy(policy: &ParserPolicy) -> EngineLimits {
        EngineLimits {
            max_depth: Some(policy.max_depth),
            max_input_bytes: None,
            max_entity_expansion: Some(policy.max_entity_expansion),
            max_documents: None,
        }
    }

    /// The safe document parser policy carrying these limits (DOCTYPE
    /// remains forbidden, as in [`ParserPolicy::default`]).
    pub fn parser_policy(&self) -> ParserPolicy {
        let defaults = ParserPolicy::default();
        ParserPolicy {
            allow_doctype: defaults.allow_doctype,
            max_entity_expansion: self
                .max_entity_expansion
                .unwrap_or(defaults.max_entity_expansion),
            max_depth: self.max_depth.unwrap_or(defaults.max_depth),
        }
    }

    /// The libleptris parse options and per-call limits carrying these
    /// limits (`allow_doctype` controls the engine's REJECT_DOCTYPE flag).
    ///
    /// libleptris counts nesting as levels + 1 (a depth cap of `E`
    /// allows a root and `E` children), so moxml's element-level cap is
    /// passed as `max_depth - 1`; a missing cap passes `0` (the engine
    /// default).
    pub fn leptris_options(
        &self,
        allow_doctype: bool,
    ) -> (leptris::ParseOptions, leptris::ParseLimits) {
        let max_depth = self
            .max_depth
            .map(|depth| u32::try_from(depth.saturating_sub(1).max(1)).unwrap_or(u32::MAX))
            .unwrap_or(0);
        let flags = if allow_doctype {
            0
        } else {
            leptris::parse_flags::REJECT_DOCTYPE
        };
        let options = leptris::ParseOptions {
            max_depth,
            strict_mode: -1,
            recover: false,
            flags,
        };
        let limits = leptris::ParseLimits {
            max_input_bytes: self.max_input_bytes.unwrap_or(0),
            max_entity_expansion: self.max_entity_expansion.unwrap_or(0),
        };
        (options, limits)
    }
}

// ---------------------------------------------------------------------------
// Typed engine-error mapping
// ---------------------------------------------------------------------------

/// The harmonized engine-error taxonomy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineErrorKind {
    /// Malformed input.
    Parse,
    /// Allocation failure.
    Memory,
    /// Nesting or expansion limit.
    Depth,
    /// Encoding or Unicode scalar violation.
    Encoding,
    /// I/O failure.
    Io,
    /// Invalid argument or state.
    Argument,
    /// Construct unsupported by the engine.
    Unsupported,
    /// A referenced resource does not exist.
    NotFound,
    /// XPath compilation/evaluation failure.
    XPath,
    /// Query-expression failure (JMESPath).
    Query,
    /// Schema compile/validation failure.
    Schema,
    /// The value has no representation in the target format.
    NotRepresentable,
    /// Internal engine invariant failure.
    Internal,
    /// A code outside the mapping table.
    Unknown,
}

/// The single error-name mapping table: `(engine, raw C status code)` →
/// stable taxonomy name. Engines not in the table, or codes outside an
/// engine's range, map to `"unknown"`.
pub fn engine_error_name(engine: &str, code: i32) -> &'static str {
    match engine.trim().to_ascii_lowercase().as_str() {
        "leptris" => match code {
            -1 => "memory",
            -2 => "parse",
            -3 => "xpath",
            -4 => "null_argument",
            -5 => "argument",
            -6 => "not_found",
            -7 => "io",
            -8 => "not_implemented",
            -9 => "not_supported",
            0 => "ok",
            _ => "unknown",
        },
        "yeptris" => match code {
            0 => "ok",
            1 => "parse",
            2 => "memory",
            3 => "depth_limit",
            4 => "encoding",
            5 => "io",
            6 => "argument",
            7 => "unsupported",
            8 => "internal",
            9 => "schema",
            12 => "jmespath_syntax",
            13 => "jmespath_unknown_function",
            14 => "jmespath_arity",
            15 => "jmespath_type",
            16 => "jmespath_value",
            _ => "unknown",
        },
        "teptris" => match code {
            0 => "ok",
            1 => "memory",
            2 => "parse",
            3 => "semantic",
            4 => "encoding",
            5 => "depth_limit",
            6 => "argument",
            7 => "state",
            _ => "unknown",
        },
        _ => "unknown",
    }
}

/// Map a taxonomy name onto its [`EngineErrorKind`].
pub fn engine_error_kind_for_name(name: &str) -> EngineErrorKind {
    match name {
        "memory" => EngineErrorKind::Memory,
        "parse" | "semantic" => EngineErrorKind::Parse,
        "depth_limit" | "depth" => EngineErrorKind::Depth,
        "encoding" => EngineErrorKind::Encoding,
        "io" => EngineErrorKind::Io,
        "argument" | "null_argument" | "state" => EngineErrorKind::Argument,
        "unsupported" | "not_implemented" | "not_supported" => EngineErrorKind::Unsupported,
        "not_found" => EngineErrorKind::NotFound,
        "xpath" => EngineErrorKind::XPath,
        "jmespath_syntax"
        | "jmespath_unknown_function"
        | "jmespath_arity"
        | "jmespath_type"
        | "jmespath_value" => EngineErrorKind::Query,
        "schema" => EngineErrorKind::Schema,
        "not_representable" => EngineErrorKind::NotRepresentable,
        "internal" => EngineErrorKind::Internal,
        _ => EngineErrorKind::Unknown,
    }
}

/// The taxonomy kind for an `(engine, raw code)` pair.
pub fn engine_error_kind(engine: &str, code: i32) -> EngineErrorKind {
    engine_error_kind_for_name(engine_error_name(engine, code))
}

/// A typed engine failure: the engine, its raw code, the taxonomy name
/// and kind, the engine message (when any) and the reported position
/// (1-based; `0` when the engine reported none).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineError {
    /// The engine that failed.
    pub engine: String,
    /// The engine's raw status code.
    pub code: i32,
    /// The stable taxonomy name ([`engine_error_name`]).
    pub name: String,
    /// The taxonomy kind.
    pub kind: EngineErrorKind,
    /// The engine's message, when it carries one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// 1-based line reported by the engine (`0` when none).
    pub line: u32,
    /// 1-based column reported by the engine (`0` when none).
    pub col: u32,
}

impl EngineError {
    /// Build a typed error from an `(engine, raw code)` pair.
    pub fn new(
        engine: &str,
        code: i32,
        message: Option<String>,
        line: u32,
        col: u32,
    ) -> EngineError {
        EngineError {
            engine: engine.to_ascii_lowercase(),
            code,
            name: engine_error_name(engine, code).to_string(),
            kind: engine_error_kind(engine, code),
            message,
            line,
            col,
        }
    }

    /// Snapshot a `yeptris` failure into the common taxonomy.
    ///
    /// Binding-side failures (host argument checks, `NotRepresentable`
    /// verdicts) carry status `0`; their taxonomy name comes from the
    /// crate's [`yeptris::ErrorKind`] instead of a C status code.
    pub fn from_yeptris(error: &yeptris::Error) -> EngineError {
        if error.status() != 0 {
            return EngineError::new(
                "yeptris",
                error.status(),
                error.message().map(str::to_string),
                error.line(),
                error.col(),
            );
        }
        let (name, kind) = match error.kind() {
            yeptris::ErrorKind::Parse => ("parse", EngineErrorKind::Parse),
            yeptris::ErrorKind::Memory => ("memory", EngineErrorKind::Memory),
            yeptris::ErrorKind::Depth => ("depth_limit", EngineErrorKind::Depth),
            yeptris::ErrorKind::Encoding => ("encoding", EngineErrorKind::Encoding),
            yeptris::ErrorKind::Io => ("io", EngineErrorKind::Io),
            yeptris::ErrorKind::Arg => ("argument", EngineErrorKind::Argument),
            yeptris::ErrorKind::Unsupported => ("unsupported", EngineErrorKind::Unsupported),
            yeptris::ErrorKind::Internal => ("internal", EngineErrorKind::Internal),
            yeptris::ErrorKind::Schema => ("schema", EngineErrorKind::Schema),
            yeptris::ErrorKind::JmespathSyntax => ("jmespath_syntax", EngineErrorKind::Query),
            yeptris::ErrorKind::JmespathUnknownFunction => {
                ("jmespath_unknown_function", EngineErrorKind::Query)
            }
            yeptris::ErrorKind::JmespathArity => ("jmespath_arity", EngineErrorKind::Query),
            yeptris::ErrorKind::JmespathType => ("jmespath_type", EngineErrorKind::Query),
            yeptris::ErrorKind::JmespathValue => ("jmespath_value", EngineErrorKind::Query),
            yeptris::ErrorKind::NotRepresentable => {
                ("not_representable", EngineErrorKind::NotRepresentable)
            }
            yeptris::ErrorKind::Unknown(code) => (
                engine_error_name("yeptris", code),
                engine_error_kind("yeptris", code),
            ),
        };
        EngineError {
            engine: "yeptris".to_string(),
            code: 0,
            name: name.to_string(),
            kind,
            message: error.message().map(str::to_string),
            line: error.line(),
            col: error.col(),
        }
    }

    /// Snapshot a `teptris` failure into the common taxonomy.
    pub fn from_teptris(error: teptris::Error) -> EngineError {
        EngineError::new("teptris", error.0, Some(error.to_string()), 0, 0)
    }

    /// Snapshot a `teptris` parse failure (status, message, line/column).
    pub fn from_teptris_parse(error: &teptris::ParseError) -> EngineError {
        EngineError::new(
            "teptris",
            error.status,
            Some(error.message.clone()),
            u32::try_from(error.line).unwrap_or(0),
            u32::try_from(error.column).unwrap_or(0),
        )
    }

    /// The raw leptris status code for a `leptris` crate error.
    pub fn leptris_code(error: leptris::Error) -> i32 {
        match error {
            leptris::Error::Memory => -1,
            leptris::Error::Parse => -2,
            leptris::Error::Xpath => -3,
            leptris::Error::NullArg => -4,
            leptris::Error::InvalidArg => -5,
            leptris::Error::NotFound => -6,
            leptris::Error::Io => -7,
            leptris::Error::NotImplemented => -8,
            leptris::Error::Unknown(code) => code,
        }
    }

    /// Snapshot a `leptris` failure into the common taxonomy.
    pub fn from_leptris(error: leptris::Error) -> EngineError {
        EngineError::new(
            "leptris",
            EngineError::leptris_code(error),
            Some(error.message().to_string()),
            0,
            0,
        )
    }

    /// Snapshot a `leptris` parse failure, folding in the engine's
    /// last-parse-error position when present.
    pub fn from_leptris_parse(
        error: leptris::Error,
        parse_error: Option<&leptris::ParseError>,
    ) -> EngineError {
        let mut typed = EngineError::from_leptris(error);
        if let Some(detail) = parse_error {
            typed.message = Some(detail.message.clone());
            typed.line = u32::try_from(detail.line.max(0)).unwrap_or(0);
            typed.col = u32::try_from(detail.column.max(0)).unwrap_or(0);
        }
        typed
    }

    /// Convert to a document-level error (the parse/serialize surface).
    pub fn into_document_error(self) -> DocumentError {
        DocumentError::Engine(self.to_string())
    }
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} engine {} error ({})",
            self.engine, self.name, self.code
        )?;
        if let Some(message) = &self.message {
            write!(f, ": {message}")?;
        }
        if self.line > 0 {
            write!(f, " at line {}, column {}", self.line, self.col)?;
        }
        Ok(())
    }
}

impl std::error::Error for EngineError {}

// ---------------------------------------------------------------------------
// Built-in manifests and runtimes
// ---------------------------------------------------------------------------

fn cached_manifest(
    slot: &'static OnceLock<EngineManifest>,
    json: &'static str,
    name: &str,
) -> &'static EngineManifest {
    slot.get_or_init(|| {
        EngineManifest::parse(json)
            .unwrap_or_else(|error| panic!("built-in {name} manifest is invalid: {error}"))
    })
}

/// The built-in `leptris` manifest (data/engines/leptris.json).
pub fn leptris_manifest() -> &'static EngineManifest {
    static SLOT: OnceLock<EngineManifest> = OnceLock::new();
    cached_manifest(
        &SLOT,
        include_str!("../data/engines/leptris.json"),
        "leptris",
    )
}

/// The built-in `yeptris` manifest (data/engines/yeptris.json).
pub fn yeptris_manifest() -> &'static EngineManifest {
    static SLOT: OnceLock<EngineManifest> = OnceLock::new();
    cached_manifest(
        &SLOT,
        include_str!("../data/engines/yeptris.json"),
        "yeptris",
    )
}

/// The built-in `teptris` manifest (data/engines/teptris.json).
pub fn teptris_manifest() -> &'static EngineManifest {
    static SLOT: OnceLock<EngineManifest> = OnceLock::new();
    cached_manifest(
        &SLOT,
        include_str!("../data/engines/teptris.json"),
        "teptris",
    )
}

/// The built-in `reference` (Rust XML) manifest
/// (data/engines/reference.json).
pub fn reference_manifest() -> &'static EngineManifest {
    static SLOT: OnceLock<EngineManifest> = OnceLock::new();
    cached_manifest(
        &SLOT,
        include_str!("../data/engines/reference.json"),
        "reference",
    )
}

/// The `reptirs` Rust RDF engine example manifest
/// (data/engines/examples/reptirs.json; tracked at leptris/reptirs#1).
pub fn reptirs_manifest() -> &'static EngineManifest {
    static SLOT: OnceLock<EngineManifest> = OnceLock::new();
    cached_manifest(
        &SLOT,
        include_str!("../data/engines/examples/reptirs.json"),
        "reptirs",
    )
}

/// The linked libleptris runtime version (`major.minor.patch`).
pub fn leptris_version() -> String {
    let (mut major, mut minor, mut patch) = (0i32, 0i32, 0i32);
    unsafe {
        crate::leptris_ffi::leptris_version_components(&mut major, &mut minor, &mut patch);
    }
    format!("{major}.{minor}.{patch}")
}

fn leptris_runtime() -> RuntimeInfo {
    RuntimeInfo::current(leptris_version())
}

fn yeptris_runtime() -> RuntimeInfo {
    RuntimeInfo::current(yeptris::version())
}

fn teptris_runtime() -> RuntimeInfo {
    RuntimeInfo::current(teptris::engine_version())
}

fn reference_runtime() -> RuntimeInfo {
    RuntimeInfo::current(env!("CARGO_PKG_VERSION"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_manifests_validate_and_declare_expected_faces() {
        assert!(leptris_manifest().supports("xml"));
        assert!(leptris_manifest().supports("html"));
        assert!(yeptris_manifest().supports("json"));
        assert!(yeptris_manifest().supports("yaml"));
        assert!(yeptris_manifest().supports("cbor"));
        assert!(yeptris_manifest().supports("json-schema"));
        assert!(teptris_manifest().supports("toml"));
        assert!(reference_manifest().supports("xml"));
        assert!(reptirs_manifest().supports("rdf"));
        assert!(reptirs_manifest().supports("jsonld"));
        assert!(reptirs_manifest().supports("shacl"));
        assert!(reptirs_manifest().supports("shex"));
        assert_eq!(leptris_manifest().implementation, Implementation::C);
        assert_eq!(reference_manifest().implementation, Implementation::Rust);
        assert_eq!(reptirs_manifest().implementation, Implementation::Rust);
    }

    #[test]
    fn manifest_rejects_wrong_schema_and_spi() {
        let json = include_str!("../data/engines/leptris.json")
            .replace(MANIFEST_SCHEMA, "moxml.engine-manifest/999");
        assert!(matches!(
            EngineManifest::parse(&json),
            Err(ManifestError::Schema { .. })
        ));
        let json = include_str!("../data/engines/leptris.json")
            .replace("\"spi_version\": 1", "\"spi_version\": 2");
        assert!(matches!(
            EngineManifest::parse(&json),
            Err(ManifestError::SpiVersion {
                found: 2,
                supported: 1
            })
        ));
    }

    #[test]
    fn version_parse_handles_suffixes() {
        assert_eq!(parse_version("0.6.128"), Some((0, 6, 128)));
        assert_eq!(parse_version("1.10.32"), Some((1, 10, 32)));
        assert_eq!(parse_version("0.6.128-rc1"), Some((0, 6, 128)));
        assert_eq!(parse_version("1.10"), Some((1, 10, 0)));
        assert_eq!(parse_version("not-a-version"), None);
    }

    #[test]
    fn builtin_registry_selects_by_priority() {
        let registry = EngineRegistry::builtin();
        let xml = registry.select_with("xml", |_| None).unwrap();
        assert_eq!(xml.engine, "reference");
        assert_eq!(xml.reason, SelectionReason::Priority);
        let html = registry.select_with("html", |_| None).unwrap();
        assert_eq!(html.engine, "leptris");
        let toml = registry.select_with("toml", |_| None).unwrap();
        assert_eq!(toml.engine, "teptris");
        let json = registry.select_with("json", |_| None).unwrap();
        assert_eq!(json.engine, "yeptris");
    }

    #[test]
    fn env_override_selects_engine_by_name_or_implementation() {
        let registry = EngineRegistry::builtin();
        let by_name = registry
            .select_with("xml", |name| {
                (name == "MOXML_ENGINE_XML").then(|| "leptris".to_string())
            })
            .unwrap();
        assert_eq!(by_name.engine, "leptris");
        assert_eq!(
            by_name.reason,
            SelectionReason::EnvOverride {
                variable: "MOXML_ENGINE_XML".into(),
                value: "leptris".into()
            }
        );
        let by_impl = registry
            .select_with("xml", |name| {
                (name == "MOXML_ENGINE_XML").then(|| "rust".to_string())
            })
            .unwrap();
        assert_eq!(by_impl.engine, "reference");
        let from_c = registry
            .select_with("xml", |name| {
                (name == "MOXML_ENGINE_XML").then(|| "c".to_string())
            })
            .unwrap();
        assert_eq!(from_c.engine, "leptris");
    }

    #[test]
    fn env_override_errors_are_loud() {
        let registry = EngineRegistry::builtin();
        let unknown = registry
            .select_with("xml", |_| Some("nope".into()))
            .unwrap_err();
        assert!(matches!(unknown, SelectionError::OverrideUnknown { .. }));
        let unavailable = registry
            .select_with("rdf", |_| Some("reptirs".into()))
            .unwrap_err();
        assert!(matches!(
            unavailable,
            SelectionError::OverrideUnavailable { .. }
        ));
        let blocked = registry.select_with("package", |_| None).unwrap_err();
        assert!(matches!(blocked, SelectionError::Unavailable { .. }));
    }

    #[test]
    fn report_lists_every_known_format_and_blockers() {
        let report = EngineRegistry::builtin().report_with(|_| None);
        assert_eq!(report.schema, REPORT_SCHEMA);
        assert_eq!(report.selected("xml"), Some("reference"));
        assert_eq!(report.selected("toml"), Some("teptris"));
        assert_eq!(report.selected("rdf"), None);
        let rdf = report
            .formats
            .iter()
            .find(|row| row.format == "rdf")
            .unwrap();
        assert!(rdf.blocked.as_deref().unwrap().contains("reptirs"));
        let package = report
            .formats
            .iter()
            .find(|row| row.format == "package")
            .unwrap();
        assert!(package.blocked.as_deref().unwrap().contains("2689"));
        assert!(report.engine("reptirs").is_some());
        assert!(!report.engine("reptirs").unwrap().available);
        assert!(report.engine("leptris").unwrap().available);
    }

    #[test]
    fn abi_check_flags_old_runtime_and_mismatched_abi() {
        let mut manifest = reference_manifest().clone();
        manifest.engine_version_min = "99.0.0".into();
        let engine =
            RegisteredEngine::linked(manifest, RuntimeInfo::current("0.1.27"), &[("xml", 1)]);
        assert!(matches!(engine.abi_check(), AbiCheck::VersionTooOld { .. }));
        let mut manifest = reference_manifest().clone();
        manifest.abi_version = 99;
        let engine = RegisteredEngine::linked(manifest, RuntimeInfo::current("1.0.0"), &[]);
        assert!(matches!(engine.abi_check(), AbiCheck::AbiMismatch { .. }));
    }

    #[test]
    fn error_mapping_table_covers_every_engine_family() {
        assert_eq!(engine_error_name("leptris", -2), "parse");
        assert_eq!(engine_error_kind("leptris", -2), EngineErrorKind::Parse);
        assert_eq!(engine_error_name("leptris", -9), "not_supported");
        assert_eq!(engine_error_name("yeptris", 1), "parse");
        assert_eq!(engine_error_name("yeptris", 3), "depth_limit");
        assert_eq!(engine_error_name("yeptris", 16), "jmespath_value");
        assert_eq!(engine_error_kind("yeptris", 16), EngineErrorKind::Query);
        assert_eq!(engine_error_name("teptris", 2), "parse");
        assert_eq!(engine_error_name("teptris", 7), "state");
        assert_eq!(engine_error_name("other", 1), "unknown");
    }

    #[test]
    fn engine_errors_snapshot_crate_errors() {
        let err = yeptris::json::parse("{").unwrap_err();
        let mapped = EngineError::from_yeptris(&err);
        assert_eq!(mapped.engine, "yeptris");
        assert_eq!(mapped.kind, EngineErrorKind::Parse);
        assert!(!mapped.name.is_empty());

        let err = match teptris::Document::parse(b"a = [") {
            Ok(_) => panic!("expected a teptris parse failure"),
            Err(error) => error,
        };
        let mapped = EngineError::from_teptris(teptris::Error(err.status));
        assert_eq!(mapped.engine, "teptris");
        assert!(matches!(
            mapped.kind,
            EngineErrorKind::Parse | EngineErrorKind::Argument | EngineErrorKind::Unknown
        ));

        let mapped = EngineError::from_leptris(leptris::Error::Parse);
        assert_eq!(mapped.name, "parse");
        assert_eq!(mapped.code, -2);
    }

    #[test]
    fn limits_round_trip_through_parser_policy() {
        let limits = EngineLimits::new()
            .with_max_depth(64)
            .with_max_entity_expansion(4096);
        let policy = limits.parser_policy();
        assert_eq!(policy.max_depth, 64);
        assert_eq!(policy.max_entity_expansion, 4096);
        assert!(!policy.allow_doctype);
        let back = EngineLimits::from_policy(&policy);
        assert_eq!(back.max_depth, Some(64));
        assert_eq!(back.max_entity_expansion, Some(4096));
    }
}
