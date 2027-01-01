//! TOML ↔ JSON Schema 2020-12 mapping (moxml-rs#110).
//!
//! TOML has no schema language of its own; this module documents and
//! implements the mapping between the TOML 1.1 data model (`teptris`) and
//! JSON Schema 2020-12 so TOML documents can be introspected and
//! validated with the JSON Schema face ([`crate::jsonschema`]).
//!
//! # Mapping table
//!
//! | TOML | JSON | JSON Schema 2020-12 |
//! |---|---|---|
//! | table, inline table | object | `{"type":"object","properties":{...},"required":[...]}` |
//! | array of tables (`[[x]]`) | array of objects | `{"type":"array","items":{"type":"object",...}}` |
//! | array | array | `{"type":"array","items":<element schema>}` (element schemas merged) |
//! | string | string | `{"type":"string"}` |
//! | integer | integer | `{"type":"integer"}` |
//! | float | number | `{"type":"number"}` |
//! | boolean | boolean | `{"type":"boolean"}` |
//! | offset date-time | RFC 3339 string | `{"type":"string","format":"date-time","x-toml-datetime":"offset"}` |
//! | local date-time | string | `{"type":"string","x-toml-datetime":"local-date-time"}` |
//! | local date | string | `{"type":"string","format":"date","x-toml-datetime":"date"}` |
//! | local time | string | `{"type":"string","format":"time","x-toml-datetime":"time"}` |
//!
//! Datetimes are strings in the JSON projection (the engine's
//! `to_json_string` writes RFC 3339 text); the `x-toml-datetime`
//! annotation preserves which of TOML's four datetime shapes produced
//! the string. `format` is an annotation in JSON Schema 2020-12 unless
//! format assertion is enabled.
//!
//! The **introspector** ([`infer_schema`]) derives a JSON Schema 2020-12
//! document from a TOML value/document: tables become objects with
//! every present key marked required, arrays of tables merge into an
//! array of objects (properties union; a key is required only when every
//! element carries it), and heterogeneous arrays become `anyOf`.
//!
//! **Validation**: [`validate_document`] and [`validate_text`] project
//! the TOML document to JSON text with the engine's JSON emitter
//! (`Document::to_json_string`) and validate it against a compiled
//! JSON Schema (`yeptris::schema::Schema`), returning the engine's
//! [`Violation`] rows (JSON Pointer paths inside the projected object).

use std::fmt;

use serde_json::{Map, Value as Json};
use teptris::{DatetimeKind, Document, Value};

use yeptris::schema::{Schema, Violation};

/// A TOML ↔ JSON Schema mapping failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TomlMappingError {
    /// The TOML document could not be parsed.
    Parse(String),
    /// An engine (projection/validation) failure.
    Engine(String),
    /// The projected JSON could not be decoded.
    Json(String),
}

impl fmt::Display for TomlMappingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TomlMappingError::Parse(message) => write!(f, "TOML parse error: {message}"),
            TomlMappingError::Engine(message) => write!(f, "TOML/JSON engine error: {message}"),
            TomlMappingError::Json(message) => write!(f, "JSON projection error: {message}"),
        }
    }
}

impl std::error::Error for TomlMappingError {}

impl From<teptris::ParseError> for TomlMappingError {
    fn from(error: teptris::ParseError) -> Self {
        TomlMappingError::Parse(error.to_string())
    }
}

impl From<teptris::Error> for TomlMappingError {
    fn from(error: teptris::Error) -> Self {
        TomlMappingError::Engine(error.to_string())
    }
}

fn json_type(value: &Value) -> Option<&'static str> {
    match value {
        Value::String(_) => Some("string"),
        Value::Integer(_) => Some("integer"),
        Value::Float(_) => Some("number"),
        Value::Boolean(_) => Some("boolean"),
        Value::Datetime(_) => Some("string"),
        Value::Array(_) | Value::Table(_) => None,
    }
}

fn datetime_schema(datetime: &teptris::Datetime) -> Json {
    let mut schema = Map::new();
    schema.insert("type".into(), Json::String("string".into()));
    match datetime.kind {
        DatetimeKind::Offset => {
            schema.insert("format".into(), Json::String("date-time".into()));
            schema.insert("x-toml-datetime".into(), Json::String("offset".into()));
        }
        DatetimeKind::LocalDateTime => {
            schema.insert(
                "x-toml-datetime".into(),
                Json::String("local-date-time".into()),
            );
        }
        DatetimeKind::Date => {
            schema.insert("format".into(), Json::String("date".into()));
            schema.insert("x-toml-datetime".into(), Json::String("date".into()));
        }
        DatetimeKind::Time => {
            schema.insert("format".into(), Json::String("time".into()));
            schema.insert("x-toml-datetime".into(), Json::String("time".into()));
        }
    }
    Json::Object(schema)
}

fn merge_object_schemas(schemas: &[Json]) -> Json {
    // Merge the object schemas of array elements: properties union (in
    // first-appearance order), a key required only when every element
    // carries it.
    let mut properties: Vec<(String, Json)> = Vec::new();
    let mut required_in_all: Option<Vec<String>> = None;
    let mut total = 0usize;
    for schema in schemas {
        let Some(object) = schema.as_object() else {
            continue;
        };
        if object.get("type").and_then(Json::as_str) != Some("object") {
            continue;
        }
        total += 1;
        let schema_props = object
            .get("properties")
            .and_then(Json::as_object)
            .cloned()
            .unwrap_or_default();
        for (name, property_schema) in &schema_props {
            match properties.iter_mut().find(|(existing, _)| existing == name) {
                Some((_, existing_schema)) => {
                    if existing_schema != property_schema {
                        *existing_schema = merge_schemas(&[
                            existing_schema.clone(),
                            property_schema.clone(),
                        ]);
                    }
                }
                None => properties.push((name.clone(), property_schema.clone())),
            }
        }
        let required: Vec<String> = object
            .get("required")
            .and_then(Json::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        required_in_all = Some(match required_in_all {
            None => required,
            Some(previous) => previous
                .into_iter()
                .filter(|name| required.contains(name))
                .collect(),
        });
    }
    let mut merged = Map::new();
    merged.insert("type".into(), Json::String("object".into()));
    let mut property_map = Map::new();
    for (name, schema) in properties {
        property_map.insert(name, schema);
    }
    if !property_map.is_empty() {
        merged.insert("properties".into(), Json::Object(property_map));
    }
    if total > 0 {
        let required = required_in_all.unwrap_or_default();
        if !required.is_empty() {
            merged.insert(
                "required".into(),
                Json::Array(required.into_iter().map(Json::String).collect()),
            );
        }
    }
    Json::Object(merged)
}

fn merge_schemas(schemas: &[Json]) -> Json {
    let mut unique: Vec<Json> = Vec::new();
    for schema in schemas {
        if !unique.contains(schema) {
            unique.push(schema.clone());
        }
    }
    if unique.len() == 1 {
        return unique.remove(0);
    }
    // All objects: merge structurally; otherwise anyOf.
    let all_objects = unique
        .iter()
        .all(|schema| schema.get("type").and_then(Json::as_str) == Some("object"));
    if all_objects {
        return merge_object_schemas(&unique);
    }
    let mut any_of = Map::new();
    any_of.insert("anyOf".into(), Json::Array(unique));
    Json::Object(any_of)
}

/// Infer a JSON Schema 2020-12 document from a TOML value.
pub fn infer_schema(value: &Value) -> Json {
    match value {
        Value::String(_) => {
            let mut schema = Map::new();
            schema.insert("type".into(), Json::String("string".into()));
            Json::Object(schema)
        }
        Value::Integer(_) => {
            let mut schema = Map::new();
            schema.insert("type".into(), Json::String("integer".into()));
            Json::Object(schema)
        }
        Value::Float(_) => {
            let mut schema = Map::new();
            schema.insert("type".into(), Json::String("number".into()));
            Json::Object(schema)
        }
        Value::Boolean(_) => {
            let mut schema = Map::new();
            schema.insert("type".into(), Json::String("boolean".into()));
            Json::Object(schema)
        }
        Value::Datetime(datetime) => datetime_schema(datetime),
        Value::Array(items) => {
            let mut schema = Map::new();
            schema.insert("type".into(), Json::String("array".into()));
            if !items.is_empty() {
                let element_schemas: Vec<Json> = items.iter().map(infer_schema).collect();
                schema.insert("items".into(), merge_schemas(&element_schemas));
            }
            Json::Object(schema)
        }
        Value::Table(table) => {
            let mut properties = Map::new();
            let mut required = Vec::new();
            for (key, item) in table.iter() {
                properties.insert(key.to_string(), infer_schema(item));
                required.push(Json::String(key.to_string()));
            }
            let mut schema = Map::new();
            schema.insert("type".into(), Json::String("object".into()));
            if !properties.is_empty() {
                schema.insert("properties".into(), Json::Object(properties));
                schema.insert("required".into(), Json::Array(required));
            }
            Json::Object(schema)
        }
    }
}

/// Infer a JSON Schema 2020-12 document from a parsed TOML document.
pub fn infer_schema_from_document(document: &Document) -> Result<Json, TomlMappingError> {
    let value = document.to_value()?;
    Ok(infer_schema(&value))
}

/// Infer a JSON Schema 2020-12 document from TOML text.
pub fn infer_schema_from_text(toml_text: &str) -> Result<Json, TomlMappingError> {
    let document = Document::parse(toml_text.as_bytes())?;
    infer_schema_from_document(&document)
}

/// Project a TOML document to natural JSON text (the engine's natural
/// JSON emitter: tables → objects, arrays of tables → arrays, datetimes →
/// RFC 3339 strings, non-finite floats → null). The tagged
/// `to_json_string` form (toml-crate `{"type":..,"value":..}` objects) is
/// not the mapping target.
pub fn toml_to_json(document: &Document) -> Result<String, TomlMappingError> {
    Ok(document.to_json_natural_string()?)
}

/// Project a TOML document to a `serde_json::Value`.
pub fn toml_to_json_value(document: &Document) -> Result<Json, TomlMappingError> {
    let text = toml_to_json(document)?;
    serde_json::from_str(&text).map_err(|error| TomlMappingError::Json(error.to_string()))
}

/// Validate a TOML document against a compiled JSON Schema 2020-12
/// schema by projecting it to JSON and running the JSON Schema face.
pub fn validate_document(
    schema: &Schema,
    document: &Document,
) -> Result<Vec<Violation>, TomlMappingError> {
    let json = toml_to_json(document)?;
    schema
        .validate(json.as_bytes())
        .map_err(|error| TomlMappingError::Engine(error.to_string()))
}

/// Parse TOML text and validate it against a compiled JSON Schema.
pub fn validate_text(schema: &Schema, toml_text: &str) -> Result<Vec<Violation>, TomlMappingError> {
    let document = Document::parse(toml_text.as_bytes())?;
    validate_document(schema, &document)
}

/// A short human-readable name for a TOML value's mapped JSON type (the
/// mapping's type column).
pub fn mapped_type(value: &Value) -> &'static str {
    match value {
        Value::Datetime(_) => "string (x-toml-datetime)",
        other => json_type(other).unwrap_or(if matches!(other, Value::Array(_)) {
            "array"
        } else {
            "object"
        }),
    }
}
