//! TOML 1.1 document model over `teptris` (moxml-rs#107).
//!
//! The engine owns the grammar; this face exposes the complete TOML 1.1
//! document model and its deterministic options:
//!
//! * tables (insertion-ordered [`Table`]), arrays of tables, datetimes
//!   ([`Datetime`], [`DatetimeKind`]) and values;
//! * source spans ([`Span`], [`SpanKind`]) through
//!   [`sourcemap`]/[`span`] — key/value lines, table headers, array-of-
//!   tables headers and comments, byte-exact;
//! * collected parse diagnostics ([`Diagnostic`]) through
//!   [`diagnostics`]/[`diagnostics_with`];
//! * comment- and format-preserving edits and emission
//!   ([`Document::emit_preserving`], [`serialize_preserving`]) plus the
//!   document mutators on [`Document`];
//! * deterministic option hooks: [`LoadOptions`] (TOML 1.1 permissive
//!   default vs `LoadOptions::strict_toml_1_0(true)`), [`EmitOptions`]
//!   (string style) and JSON projection options on the document.
//!
//! Existing helpers (`parse`, `serialize`, `serialize_json`, `document`,
//! the `Value`/`Document`/`Table`/`Datetime` re-exports) are unchanged.

use std::fmt;

pub use teptris::{
    Datetime, DatetimeKind, Diagnostic, Document, EmitOptions, Error as EngineError, LoadOptions,
    ParseError, Span, SpanKind, StringStyle, Table, Value,
};

/// A TOML face error: parse failures and engine/emit failures.
#[derive(Debug)]
pub enum Error {
    /// Parse failure with position.
    Parse(ParseError),
    /// Engine/edit/emit failure.
    Engine(EngineError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Parse(e) => e.fmt(f),
            Error::Engine(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

impl From<ParseError> for Error {
    fn from(value: ParseError) -> Self {
        Error::Parse(value)
    }
}

impl From<EngineError> for Error {
    fn from(value: EngineError) -> Self {
        Error::Engine(value)
    }
}

/// Parse TOML into a [`Value`] tree (TOML 1.1 permissive default).
pub fn parse(input: &str) -> Result<Value, Error> {
    let doc = Document::parse(input.as_bytes())?;
    Ok(doc.to_value()?)
}

/// Parse TOML into a [`Value`] tree with explicit load options.
pub fn parse_with(input: &str, options: &LoadOptions) -> Result<Value, Error> {
    teptris::loads_with(input.as_bytes(), options).map_err(Error::Parse)
}

/// Serialize a [`Value`] tree with the default emitter options.
pub fn serialize(value: &Value) -> Result<String, Error> {
    Ok(teptris::dump(value)?)
}

/// Serialize a [`Value`] tree with explicit emitter options
/// (deterministic string-style hook).
pub fn serialize_with(value: &Value, options: &EmitOptions) -> Result<String, Error> {
    Ok(teptris::dump_with(value, options)?)
}

/// Serialize a [`Value`] tree as JSON (the default JSON emitter).
pub fn serialize_json(value: &Value) -> Result<String, Error> {
    Ok(teptris::dump_json(value)?)
}

/// Parse TOML into the 1.1 [`Document`] model (tables, arrays of tables,
/// datetimes, key order, spans, comments).
pub fn document(input: &str) -> Result<Document, ParseError> {
    Document::parse(input.as_bytes())
}

/// Parse TOML into the [`Document`] model with explicit load options.
pub fn parse_document_with(input: &str, options: &LoadOptions) -> Result<Document, ParseError> {
    Document::parse_with(input.as_bytes(), options)
}

/// The byte-exact statement spans of a document's source (key/value
/// lines, `[table]` and `[[array-of-tables]]` headers, comments).
pub fn sourcemap(document: &Document) -> Option<Vec<Span>> {
    document.sourcemap()
}

/// The source byte range `(start, end)` of the statement defining
/// `path` (`a.b`, `"quoted key".c`, `items.0.sku`).
pub fn span(document: &Document, path: &str) -> Option<(usize, usize)> {
    document.span(path)
}

/// Every confirmed parse error of the input, in source order (the
/// recovery pass; an empty vector means the input parsed cleanly).
pub fn diagnostics(input: &[u8]) -> Vec<Diagnostic> {
    teptris::diagnostics(input)
}

/// [`diagnostics`] with explicit load options (for example the strict
/// TOML 1.0 grammar).
pub fn diagnostics_with(input: &[u8], options: &LoadOptions) -> Vec<Diagnostic> {
    teptris::diagnostics_with(input, options)
}

/// Emit a document over its own source bytes: statements untouched by a
/// mutator are written back byte-for-byte (comments, blank lines,
/// indentation, spacing, CRLF included).
pub fn serialize_preserving(document: &Document) -> Result<String, EngineError> {
    document.emit_preserving()
}

/// Emit a document as TOML with explicit emitter options.
pub fn document_to_string(
    document: &Document,
    options: &EmitOptions,
) -> Result<String, EngineError> {
    document.to_toml_string_with(options)
}

/// Emit a document as JSON (the default JSON projection).
pub fn document_to_json(document: &Document) -> Result<String, EngineError> {
    document.to_json_string()
}

/// The natural JSON projection of a document (toml-crate `to_string`
/// shape).
pub fn document_to_json_natural(document: &Document) -> Result<String, EngineError> {
    document.to_json_natural_string()
}
