//! The moxml XML processing model — Rust implementation.
//!
//! moxml is a *correct/harmonized* XML model engine: engines parse and
//! evaluate; moxml owns the single committed answer to every semantic
//! question. This crate carries the pure-logic model faces (the
//! harmonization machinery) so every language binding answers
//! identically; the conformance dataset in `tests/data/` pins the
//! faces against the Ruby implementation.
//!
//! Phase 1 face: the XSD built-in lexical table
//! ([`lexical::valid`]) — one committed answer for the Datatypes
//! Part 2 lexical spaces, mirrored from moxml/moxml-ruby's
//! `Moxml::XSD::BuiltinLexical` (#496/#498).

pub mod builder;
pub mod c14n;
#[cfg(not(target_arch = "wasm32"))]
pub mod c14n_extra;
pub mod capabilities;
pub mod catalog;
#[cfg(not(target_arch = "wasm32"))]
pub mod cbor;
#[cfg(not(target_arch = "wasm32"))]
pub mod css;
pub mod document;
#[cfg(not(target_arch = "wasm32"))]
pub mod dtd;
#[cfg(all(not(target_arch = "wasm32"), feature = "crypto"))]
pub mod encryption;
pub mod entity_registry;
#[cfg(not(target_arch = "wasm32"))]
pub mod extension;
pub mod html_encoding;
pub mod html_serializer;
pub mod html_tokenizer;
#[cfg(not(target_arch = "wasm32"))]
pub mod introspection;
pub mod jsonld;
#[cfg(not(target_arch = "wasm32"))]
pub mod jsonschema;
pub mod lexical;
pub mod materializer;
pub mod namespace_fixup;
pub mod package;
#[cfg(not(target_arch = "wasm32"))]
pub mod pipeline;
pub mod plan;
pub mod rdf;
#[cfg(not(target_arch = "wasm32"))]
pub mod reader;
#[cfg(not(target_arch = "wasm32"))]
pub mod reference;
#[cfg(not(target_arch = "wasm32"))]
pub mod sax;
pub mod shacl;
#[cfg(all(not(target_arch = "wasm32"), feature = "crypto"))]
pub mod signature;
#[cfg(feature = "strict-admission")]
pub mod strict_admission;
#[cfg(not(target_arch = "wasm32"))]
pub mod toml_schema;
pub mod wildcard;
#[cfg(not(target_arch = "wasm32"))]
pub mod xinclude;
pub mod xml_emitter;
pub mod xml_utils;
pub mod xpath;
#[cfg(not(target_arch = "wasm32"))]
pub mod xpath2;
pub mod xsd;
pub mod xsd_constraints;
pub mod xsd_regex;

#[cfg(not(target_arch = "wasm32"))]
pub mod engine_registry;
#[cfg(not(target_arch = "wasm32"))]
pub mod formats;
#[cfg(not(target_arch = "wasm32"))]
pub mod formatter;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod leptris_ffi;
#[cfg(not(target_arch = "wasm32"))]
pub mod lsp;
#[cfg(not(target_arch = "wasm32"))]
pub mod mcp;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod native_raw;
#[cfg(not(target_arch = "wasm32"))]
pub mod relaxng;
#[cfg(not(target_arch = "wasm32"))]
pub mod schematron;
#[cfg(not(target_arch = "wasm32"))]
pub mod unified;
#[cfg(not(target_arch = "wasm32"))]
pub mod validation;
#[cfg(not(target_arch = "wasm32"))]
pub mod xslt;

#[cfg(not(target_arch = "wasm32"))]
pub use engine_registry::engines;
#[cfg(not(target_arch = "wasm32"))]
pub use formats::engines::{leptris, teptris, yeptris};
#[cfg(not(target_arch = "wasm32"))]
pub use formats::{json, toml, yaml};

#[cfg(all(target_arch = "wasm32", feature = "wasm-bindings"))]
pub mod wasmface;
