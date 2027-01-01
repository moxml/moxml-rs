//! JSON-LD 1.1/1.2 processor face (moxml-rs#108).
//!
//! The JSON-LD processor (expansion, toRdf, context processing) is the
//! `reptirs` engine's job (leptris/reptirs#1 bootstraps the Rust-native
//! engine; leptris/reptirs#2 owns JSON-LD 1.1/1.2). That engine is not
//! built yet: `moxml::engine_registry::engines()` reports `reptirs` as
//! known but unavailable with the tracked blocker, and [`expand`] /
//! [`to_rdf`] return [`JsonLdError::EngineUnavailable`] carrying the
//! same blocker.
//!
//! Implemented here is the processor request model the engine and canon
//! consume:
//!
//! * [`JsonLdVersion`] — JSON-LD 1.1 (default) or 1.2;
//! * [`DocumentLoaderPolicy`] — the safe document-loader policy hook:
//!   **no network by default** (`check_fetch` refuses every remote IRI
//!   unless `allow_network(true)` is set explicitly), optional base IRI
//!   and document/depth limits.
//!
//! moxml never implements JSON-LD itself: the algorithm stays in the
//! engine (leptris/reptirs#2).

use std::fmt;

use crate::rdf::{Capability, Dataset};

/// The engine name registered for the JSON-LD face.
pub const ENGINE: &str = "reptirs";
/// The tracked blockers for the JSON-LD processor face.
pub const BLOCKERS: &[&str] = &["leptris/reptirs#1", "leptris/reptirs#2"];

/// The JSON-LD specification version to process against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum JsonLdVersion {
    /// JSON-LD 1.1.
    #[default]
    V1_1,
    /// JSON-LD 1.2 (per the evolving specification status).
    V1_2,
}

impl JsonLdVersion {
    /// The version label (`1.1`, `1.2`).
    pub fn as_str(self) -> &'static str {
        match self {
            JsonLdVersion::V1_1 => "1.1",
            JsonLdVersion::V1_2 => "1.2",
        }
    }
}

/// The safe document-loader policy: no network fetch by default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentLoaderPolicy {
    /// Whether remote contexts/documents may be fetched. Default
    /// `false` — no network.
    pub allow_network: bool,
    /// The base IRI for relative IRIs, when supplied by the caller.
    pub base_iri: Option<String>,
    /// Maximum number of documents (contexts + instance) the loader may
    /// load.
    pub max_documents: Option<usize>,
    /// Maximum recursive context-processing depth.
    pub max_depth: Option<usize>,
}

impl Default for DocumentLoaderPolicy {
    fn default() -> DocumentLoaderPolicy {
        DocumentLoaderPolicy {
            allow_network: false,
            base_iri: None,
            max_documents: Some(64),
            max_depth: Some(128),
        }
    }
}

impl DocumentLoaderPolicy {
    /// The default safe policy: no network, 64 documents, depth 128.
    pub fn no_network() -> DocumentLoaderPolicy {
        DocumentLoaderPolicy::default()
    }

    /// Set whether remote documents may be fetched.
    pub fn with_network(mut self, allow: bool) -> DocumentLoaderPolicy {
        self.allow_network = allow;
        self
    }

    /// Set the base IRI for relative references.
    pub fn with_base_iri(mut self, base_iri: impl Into<String>) -> DocumentLoaderPolicy {
        self.base_iri = Some(base_iri.into());
        self
    }

    /// Set the document limit.
    pub fn with_max_documents(mut self, limit: usize) -> DocumentLoaderPolicy {
        self.max_documents = Some(limit);
        self
    }

    /// Set the context-processing depth limit.
    pub fn with_max_depth(mut self, limit: usize) -> DocumentLoaderPolicy {
        self.max_depth = Some(limit);
        self
    }

    /// The policy hook the engine calls before fetching a remote IRI:
    /// refuses the fetch unless network access was allowed explicitly.
    pub fn check_fetch(&self, iri: &str) -> Result<(), JsonLdError> {
        if !self.allow_network {
            return Err(JsonLdError::NetworkFetchRefused {
                iri: iri.to_string(),
            });
        }
        Ok(())
    }
}

/// Options for a JSON-LD processor run.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProcessorOptions {
    /// The specification version to process against.
    pub version: JsonLdVersion,
    /// The document-loader policy.
    pub loader: DocumentLoaderPolicy,
}

impl ProcessorOptions {
    /// The default options: JSON-LD 1.1, no network.
    pub fn new() -> ProcessorOptions {
        ProcessorOptions::default()
    }

    /// Select the specification version.
    pub fn with_version(mut self, version: JsonLdVersion) -> ProcessorOptions {
        self.version = version;
        self
    }

    /// Set the document-loader policy.
    pub fn with_loader(mut self, loader: DocumentLoaderPolicy) -> ProcessorOptions {
        self.loader = loader;
        self
    }
}

/// The capability status of the JSON-LD face.
pub fn capability() -> Capability {
    Capability {
        face: "jsonld",
        engine: ENGINE,
        supported: supported(),
        blockers: BLOCKERS,
    }
}

/// Whether the JSON-LD processor face is served by this build.
///
/// `reptirs` (leptris/reptirs#1/#2) is not implemented yet: always
/// `false` until the engine lands through the moxml-rs#106 registry.
pub fn supported() -> bool {
    false
}

/// A failure of a JSON-LD processor entry point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonLdError {
    /// The engine that serves the face is not available yet.
    EngineUnavailable(Capability),
    /// The document-loader policy refused a remote fetch.
    NetworkFetchRefused { iri: String },
    /// The requested feature is not supported (documented loudly).
    Unsupported { feature: String },
}

impl fmt::Display for JsonLdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JsonLdError::EngineUnavailable(capability) => write!(
                f,
                "the {} face requires the {} engine, which is not available yet ({})",
                capability.face,
                capability.engine,
                capability.blockers.join(", ")
            ),
            JsonLdError::NetworkFetchRefused { iri } => {
                write!(f, "document loader refuses the remote fetch of {iri:?}")
            }
            JsonLdError::Unsupported { feature } => {
                write!(f, "unsupported JSON-LD feature: {feature}")
            }
        }
    }
}

impl std::error::Error for JsonLdError {}

/// Expand a JSON-LD document to its expanded form.
///
/// Blocked on the `reptirs` engine (leptris/reptirs#1/#2): returns
/// [`JsonLdError::EngineUnavailable`] with the tracked blockers in this
/// build.
pub fn expand(
    input: &str,
    options: &ProcessorOptions,
) -> Result<Vec<serde_json::Value>, JsonLdError> {
    let _ = (input, options);
    Err(JsonLdError::EngineUnavailable(capability()))
}

/// Convert a JSON-LD document to an RDF dataset.
///
/// Blocked on the `reptirs` engine (leptris/reptirs#1/#2): returns
/// [`JsonLdError::EngineUnavailable`] with the tracked blockers in this
/// build.
pub fn to_rdf(input: &str, options: &ProcessorOptions) -> Result<Dataset, JsonLdError> {
    let _ = (input, options);
    Err(JsonLdError::EngineUnavailable(capability()))
}
