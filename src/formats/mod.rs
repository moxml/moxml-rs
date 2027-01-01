//! The engine-family format faces (issues #46, #107): JSON, YAML and
//! TOML over the leptris engine family. The engine crates are
//! re-exported in [`engines`]; each face delegates parsing/serialization
//! to the engine and owns the harmonized document semantics moxml
//! commits to:
//!
//! * [`json`] — strict RFC 8259 JSON with duplicate-key rejection and
//!   spans, raw-token capture, the non-finite policy, and the JSON Lines
//!   multi-document stream face.
//! * [`yaml`] — the YAML 1.2 document model (tags, anchors, aliases,
//!   merge keys, explicit document markers, spans), multi-document
//!   streaming reader/writer and limits.
//! * [`toml`] — the TOML 1.1 document model (tables, arrays of tables,
//!   datetimes, key order, comments, source spans, deterministic
//!   serializer options).

/// Direct access to the underlying engine crates.
pub mod engines;
/// JSON face (strict parse, raw tokens, JSON Lines, serializer options).
pub mod json;
/// TOML 1.1 document model over `teptris`.
pub mod toml;
/// YAML 1.2 document model over `yeptris`.
pub mod yaml;
