//! JSON Schema 2020-12 face (moxml-rs#110).
//!
//! Consumes the `yeptris` engine's compiled JSON Schema validator
//! (leptris/yeptris#2021's compile-once face): a schema is compiled once
//! into an immutable plan ([`Schema`]) and validated against many
//! instances. The engine's keyword subset is the JSON Schema draft
//! 2020-12 practical subset documented on [`yeptris::schema::Schema`]:
//! `type`, `enum`, `const`, `pattern`, `minimum`/`maximum`/`exclusive*`,
//! `multipleOf`, `minLength`/`maxLength`, `minItems`/`maxItems`,
//! `uniqueItems`, `contains` (+ `minContains`/`maxContains`),
//! `items`/`prefixItems`, `properties`/`required`/`patternProperties`/
//! `propertyNames`, `additionalProperties`, `minProperties`/
//! `maxProperties`, `dependentRequired`/`dependentSchemas`,
//! `if`/`then`/`else`, `allOf`/`anyOf`/`oneOf`/`not`,
//! `unevaluatedProperties`/`unevaluatedItems`, `$ref`/`$dynamicRef` and
//! the boolean schemas; unknown keywords are ignored per 2020-12.
//!
//! Each violation is a [`Violation`] `{ code, keyword, path, schema_path,
//! message, line, col, offset }` (instance JSON Pointer, keyword,
//! keyword location, position). The face accepts JSON and YAML bytes
//! (the engine's core-12 front door: JSON is YAML flow) — validate a
//! TOML document through the TOML↔JSON Schema mapping in
//! [`crate::toml_schema`].
//!
//! Structured introspection of a schema document lives in
//! [`crate::introspection::introspect_json_schema`].

use std::fmt;

pub use yeptris::schema::{Schema, SchemaCompileError, Violation};

/// Whether the JSON Schema engine is available.
pub fn supported() -> bool {
    true
}

/// A JSON Schema validation failure (a document that could not be
/// parsed, or an engine failure — never a violation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonSchemaError {
    /// The error class.
    pub kind: JsonSchemaErrorKind,
    /// The engine's message.
    pub message: String,
    /// 1-based line reported by the engine (0 when none).
    pub line: u32,
    /// 1-based column reported by the engine (0 when none).
    pub col: u32,
}

/// The JSON Schema error taxonomy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JsonSchemaErrorKind {
    /// The instance document could not be parsed.
    Parse,
    /// Nesting depth limit.
    Depth,
    /// Encoding failure.
    Encoding,
    /// Schema failure.
    Schema,
    /// Any other engine failure.
    Other,
}

impl JsonSchemaError {
    fn from_engine(error: &yeptris::Error) -> JsonSchemaError {
        let kind = match error.kind() {
            yeptris::ErrorKind::Parse => JsonSchemaErrorKind::Parse,
            yeptris::ErrorKind::Depth => JsonSchemaErrorKind::Depth,
            yeptris::ErrorKind::Encoding => JsonSchemaErrorKind::Encoding,
            yeptris::ErrorKind::Schema => JsonSchemaErrorKind::Schema,
            _ => JsonSchemaErrorKind::Other,
        };
        JsonSchemaError {
            kind,
            message: error.message().unwrap_or("").to_string(),
            line: error.line(),
            col: error.col(),
        }
    }
}

impl fmt::Display for JsonSchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)?;
        if self.line > 0 {
            write!(f, " (line {}, column {})", self.line, self.col)?;
        }
        Ok(())
    }
}

impl std::error::Error for JsonSchemaError {}

/// Compile a JSON Schema (draft 2020-12) once into a reusable plan.
pub fn compile(schema_json: &str) -> Result<Schema, SchemaCompileError> {
    Schema::compile(schema_json)
}

/// Validate one instance document (JSON or YAML bytes) against a
/// compiled schema. An empty vector means valid.
pub fn validate(schema: &Schema, instance: &[u8]) -> Result<Vec<Violation>, JsonSchemaError> {
    schema
        .validate(instance)
        .map_err(|error| JsonSchemaError::from_engine(&error))
}

/// Validate a JSON or YAML text instance.
pub fn validate_str(schema: &Schema, instance: &str) -> Result<Vec<Violation>, JsonSchemaError> {
    validate(schema, instance.as_bytes())
}

/// Validate a JSON text instance.
pub fn validate_json(schema: &Schema, instance: &str) -> Result<Vec<Violation>, JsonSchemaError> {
    validate(schema, instance.as_bytes())
}

/// Validate a YAML text instance.
pub fn validate_yaml(schema: &Schema, instance: &str) -> Result<Vec<Violation>, JsonSchemaError> {
    validate(schema, instance.as_bytes())
}

/// Validate a parsed `yeptris::Value` (the JSON/YAML value model)
/// against a compiled schema.
pub fn validate_value(
    schema: &Schema,
    value: &yeptris::Value,
) -> Result<Vec<Violation>, JsonSchemaError> {
    let yaml = yeptris::to_string(value).map_err(|error| JsonSchemaError::from_engine(&error))?;
    validate(schema, yaml.as_bytes())
}

/// Validate an engine document against a compiled schema.
pub fn validate_document(
    schema: &Schema,
    document: &yeptris::Document<'_>,
) -> Result<Vec<Violation>, JsonSchemaError> {
    schema
        .validate_doc(document)
        .map_err(|error| JsonSchemaError::from_engine(&error))
}

/// Whether the instance parses and carries no violations.
pub fn is_valid(schema: &Schema, instance: &str) -> bool {
    schema.is_valid(instance)
}
