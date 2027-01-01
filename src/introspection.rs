//! Schema introspection: one versioned, serializable description for
//! canon's Schema IR (moxml-rs#110).
//!
//! `SchemaDescription` (schema `moxml.schema-introspection/1`) carries a
//! structured description of a schema in any of the faces moxml serves:
//!
//! * **XSD** ([`introspect_xsd`]) — element declarations with content
//!   models (particle trees with `minOccurs`/`maxOccurs` cardinality,
//!   choices/sequences/all, wildcards with `processContents`), attributes
//!   (`use`, type, default/fixed, enumerations), simple-type facets
//!   (enumerations, patterns, length/min/max bounds, digit counts),
//!   keys/uniqueness/keyrefs, substitution groups, `nillable`/`abstract`,
//!   defaults/fixed values, mixed content and source locations;
//! * **JSON Schema 2020-12** ([`introspect_json_schema`]) — the core
//!   vocabulary: types, properties + required, enum/const/default,
//!   format, numeric/string/array/object bounds, `items`/`prefixItems`,
//!   `$ref`/`$dynamicRef`, combinators, `additionalProperties`/
//!   `unevaluatedProperties`, `$defs`, with source order preserved;
//! * **TOML mapping** ([`introspect_toml`]) — the JSON Schema 2020-12
//!   document inferred from a TOML document (see
//!   [`crate::toml_schema`] for the documented mapping);
//! * **Schematron** ([`introspect_schematron`]) — query binding, title,
//!   schema id, default phase, namespaces, patterns (rules count,
//!   documents, `is-a`) and phases.
//!
//! SHACL/ShEx introspection is blocked on the `reptirs` engine
//! (leptris/reptirs#3); see [`crate::shacl`].
//!
//! [`introspection_json_schema`] returns the versioned JSON Schema
//! 2020-12 document that describes the introspection document itself; it
//! validates every description this module emits (the test suite
//! compiles it with the JSON Schema face and validates the outputs).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as Json};

use crate::document::{line_column, Document, NodeId};

/// The introspection document schema identifier.
pub const INTROSPECTION_SCHEMA: &str = "moxml.schema-introspection/1";

/// The XSD namespace.
const XSD_NS: &str = "http://www.w3.org/2001/XMLSchema";

/// A source location in the schema document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceLocation {
    /// 1-based line.
    pub line: usize,
    /// 1-based column.
    pub column: usize,
    /// Byte offset in the source.
    pub offset: usize,
}

/// Cardinality (`min`/`max` occurrences; `max: None` = unbounded).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Occurrence {
    /// Minimum occurrences.
    pub min: u64,
    /// Maximum occurrences (`None` = unbounded).
    pub max: Option<u64>,
}

impl Occurrence {
    /// Exactly once.
    pub fn once() -> Occurrence {
        Occurrence {
            min: 1,
            max: Some(1),
        }
    }
}

impl Default for Occurrence {
    fn default() -> Occurrence {
        Occurrence::once()
    }
}

/// Facets of a simple type or attribute declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Facets {
    /// `xs:enumeration` values.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enumerations: Vec<String>,
    /// `xs:pattern` regular expressions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub patterns: Vec<String>,
    /// `xs:minLength`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_length: Option<u64>,
    /// `xs:maxLength`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_length: Option<u64>,
    /// `xs:length`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub length: Option<u64>,
    /// `xs:minInclusive` (lexical form).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_inclusive: Option<String>,
    /// `xs:maxInclusive` (lexical form).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_inclusive: Option<String>,
    /// `xs:minExclusive` (lexical form).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_exclusive: Option<String>,
    /// `xs:maxExclusive` (lexical form).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_exclusive: Option<String>,
    /// `xs:totalDigits`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_digits: Option<u64>,
    /// `xs:fractionDigits`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fraction_digits: Option<u64>,
    /// `xs:whiteSpace` value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub white_space: Option<String>,
}

impl Facets {
    fn is_empty(&self) -> bool {
        self == &Facets::default()
    }
}

/// One content-model particle (wildcards included).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentParticle {
    /// Particle kind: `element`, `sequence`, `choice`, `all`, `any`,
    /// `group_ref`.
    pub kind: String,
    /// Element local name (for `element` particles).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Element namespace (for `element` particles, when qualified).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Referenced or inline type name (for `element` particles).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    /// Cardinality of the particle.
    pub occurrence: Occurrence,
    /// Nested particles (sequence/choice/all).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<ContentParticle>,
    /// Wildcard `processContents` (`strict`, `lax`, `skip`) for `any`
    /// particles.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_contents: Option<String>,
    /// Wildcard namespace constraint text (for `any` particles).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace_constraint: Option<String>,
    /// `xs:annotation/xs:documentation` text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub documentation: Option<String>,
    /// Source location.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceLocation>,
}

/// An attribute wildcard (`xs:anyAttribute`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WildcardDescription {
    /// `processContents`: `strict`, `lax` or `skip`.
    pub process_contents: String,
    /// The `namespace` attribute as written, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace_constraint: Option<String>,
    /// Source location.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceLocation>,
}

/// An attribute declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributeDescription {
    /// Attribute local name.
    pub name: String,
    /// Attribute namespace, when qualified.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Referenced or inline type name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    /// Whether the attribute is required (`use="required"`).
    pub required: bool,
    /// Default value (`default="..."`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    /// Fixed value (`fixed="..."`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixed: Option<String>,
    /// Facets of the attribute's simple type.
    pub facets: Facets,
    /// Documentation text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub documentation: Option<String>,
    /// Source location.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceLocation>,
}

/// An element declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElementDescription {
    /// Element local name.
    pub name: String,
    /// Element namespace, when qualified.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Declared or referenced type name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    /// Whether this is a global (`xs:schema` child) declaration.
    pub global: bool,
    /// `abstract="true"`.
    pub abstract_: bool,
    /// `nillable="true"`.
    pub nillable: bool,
    /// Default value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    /// Fixed value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixed: Option<String>,
    /// `substitutionGroup` head (local name, prefixes stripped).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub substitution_group: Option<String>,
    /// Occurrence (for local particles; globals are `1..1`).
    pub occurrence: Occurrence,
    /// Facets when the element has a simple type.
    pub facets: Facets,
    /// Attribute declarations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attributes: Vec<AttributeDescription>,
    /// Content model particles (`None` for simple/empty content).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<ContentParticle>,
    /// `xs:anyAttribute` wildcard.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub any_attribute: Option<WildcardDescription>,
    /// Whether the complex type is mixed.
    pub mixed: bool,
    /// Documentation text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub documentation: Option<String>,
    /// Source location.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceLocation>,
}

/// A named simple or complex type declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeDescription {
    /// Type local name.
    pub name: String,
    /// Type namespace, when qualified.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// `simple` or `complex`.
    pub kind: String,
    /// Restriction/extension base type name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    /// Facets of a simple type (or simple content).
    pub facets: Facets,
    /// Attribute declarations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attributes: Vec<AttributeDescription>,
    /// Content model particles.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<ContentParticle>,
    /// `xs:anyAttribute` wildcard.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub any_attribute: Option<WildcardDescription>,
    /// Whether the complex type is mixed.
    pub mixed: bool,
    /// Documentation text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub documentation: Option<String>,
    /// Source location.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceLocation>,
}

/// An identity constraint (`xs:key`, `xs:unique`, `xs:keyref`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyDescription {
    /// `key`, `unique` or `keyref`.
    pub kind: String,
    /// Constraint name.
    pub name: String,
    /// `xs:selector/@xpath`.
    pub selector: String,
    /// `xs:field/@xpath` values.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    /// `xs:keyref/@refer`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refer: Option<String>,
    /// Source location.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceLocation>,
}

/// One property of a JSON Schema object node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonSchemaProperty {
    /// Property name.
    pub name: String,
    /// Whether the property is listed in `required`.
    pub required: bool,
    /// The property's schema.
    pub schema: JsonSchemaNode,
}

/// One `$defs` entry of a JSON Schema document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonSchemaDefinition {
    /// Definition name.
    pub name: String,
    /// The definition's schema.
    pub schema: JsonSchemaNode,
}

/// A JSON Schema 2020-12 node (the introspection view).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct JsonSchemaNode {
    /// `type` values (string or array).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub types: Vec<String>,
    /// `properties` in source order (`required` flags resolved).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<JsonSchemaProperty>,
    /// `required` property names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required: Vec<String>,
    /// `enum` values.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enum_values: Vec<Json>,
    /// `const` value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub const_value: Option<Json>,
    /// `default` value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default: Option<Json>,
    /// `format` annotation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    /// `pattern`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    /// `minLength`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_length: Option<u64>,
    /// `maxLength`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_length: Option<u64>,
    /// `minimum`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minimum: Option<f64>,
    /// `maximum`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maximum: Option<f64>,
    /// `exclusiveMinimum`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exclusive_minimum: Option<f64>,
    /// `exclusiveMaximum`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exclusive_maximum: Option<f64>,
    /// `multipleOf`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub multiple_of: Option<f64>,
    /// `minItems`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_items: Option<u64>,
    /// `maxItems`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_items: Option<u64>,
    /// `uniqueItems`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_items: Option<bool>,
    /// `minProperties`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_properties: Option<u64>,
    /// `maxProperties`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_properties: Option<u64>,
    /// `items` schema (object form).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub items: Option<Box<JsonSchemaNode>>,
    /// `prefixItems` schemas.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prefix_items: Vec<JsonSchemaNode>,
    /// `contains` schema.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contains: Option<Box<JsonSchemaNode>>,
    /// `minContains`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_contains: Option<u64>,
    /// `maxContains`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_contains: Option<u64>,
    /// `$ref` target.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ref_target: Option<String>,
    /// `$dynamicRef` target.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dynamic_ref: Option<String>,
    /// `additionalProperties` boolean (`Some(false)` refuses extras).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub additional_properties_allowed: Option<bool>,
    /// `additionalProperties` schema (object form).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub additional_properties_schema: Option<Box<JsonSchemaNode>>,
    /// `unevaluatedProperties` boolean.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unevaluated_properties_allowed: Option<bool>,
    /// `unevaluatedProperties` schema.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unevaluated_properties_schema: Option<Box<JsonSchemaNode>>,
    /// `allOf` branches.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub all_of: Vec<JsonSchemaNode>,
    /// `anyOf` branches.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub any_of: Vec<JsonSchemaNode>,
    /// `oneOf` branches.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub one_of: Vec<JsonSchemaNode>,
    /// `not` schema.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not: Option<Box<JsonSchemaNode>>,
    /// `contentEncoding`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_encoding: Option<String>,
    /// `contentMediaType`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_media_type: Option<String>,
}

/// The JSON Schema 2020-12 introspection view.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct JsonSchemaDescription {
    /// The JSON Schema specification version (`2020-12`).
    pub spec_version: String,
    /// `$id`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// `title`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// `description`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The root schema node.
    pub root: JsonSchemaNode,
    /// `$defs` entries in source order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub definitions: Vec<JsonSchemaDefinition>,
}

/// The TOML-mapping introspection view.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TomlMappingDescription {
    /// The TOML specification version (`1.1`).
    pub spec_version: String,
    /// The JSON Schema 2020-12 document inferred from the TOML document.
    pub inferred_schema: Json,
}

/// One Schematron pattern description.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchematronPatternDescription {
    /// Pattern id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Pattern title.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// `documents` expression as declared.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub documents: Option<String>,
    /// Non-standard `active` attribute.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,
    /// Abstract pattern id for `is-a` instances.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_a: Option<String>,
    /// Number of executable rules.
    pub rule_count: usize,
}

/// One Schematron phase description.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchematronPhaseDescription {
    /// Phase id.
    pub id: String,
    /// Pattern ids activated by the phase.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_patterns: Vec<String>,
    /// Number of phase-scoped `sch:let` declarations.
    pub let_count: usize,
}

/// The Schematron introspection view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SchematronDescription {
    /// `sch:title` text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// `sch:schema/@id`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema_id: Option<String>,
    /// `defaultPhase`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_phase: Option<String>,
    /// Query binding (`xslt`, `xslt2`, `xslt3`, `xpath`, ...).
    pub query_binding: String,
    /// Namespace bindings (`prefix` → URI).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub namespaces: BTreeMap<String, String>,
    /// Patterns in document order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub patterns: Vec<SchematronPatternDescription>,
    /// Phases in document order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub phases: Vec<SchematronPhaseDescription>,
}

/// The unified, versioned schema description (schema
/// [`INTROSPECTION_SCHEMA`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct SchemaDescription {
    /// Always [`INTROSPECTION_SCHEMA`].
    pub schema_version: String,
    /// `xsd`, `json-schema`, `toml-mapping`, `schematron`.
    pub format: String,
    /// The schema-language specification version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spec_version: Option<String>,
    /// Source path/URI, when supplied by the caller.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// The XSD target namespace.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_namespace: Option<String>,
    /// Global element declarations (XSD).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub elements: Vec<ElementDescription>,
    /// Named type declarations (XSD).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub types: Vec<TypeDescription>,
    /// Global attribute declarations (XSD).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attributes: Vec<AttributeDescription>,
    /// Identity constraints (XSD).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<KeyDescription>,
    /// JSON Schema 2020-12 view.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub json_schema: Option<JsonSchemaDescription>,
    /// TOML mapping view.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub toml: Option<TomlMappingDescription>,
    /// Schematron view.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schematron: Option<SchematronDescription>,
}

impl SchemaDescription {
    /// Set the source path/URI.
    pub fn with_source(mut self, source: impl Into<String>) -> SchemaDescription {
        self.source = Some(source.into());
        self
    }

    /// Serialize to compact JSON.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("a schema description serialises")
    }

    /// Serialize to pretty JSON.
    pub fn to_json_pretty(&self) -> String {
        serde_json::to_string_pretty(self).expect("a schema description serialises")
    }

    /// Parse a description from JSON.
    pub fn from_json(json: &str) -> Result<SchemaDescription, IntrospectionError> {
        serde_json::from_str(json).map_err(|error| IntrospectionError::Json(error.to_string()))
    }
}

/// The introspection failure taxonomy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntrospectionError {
    /// The schema source is not well-formed XML.
    Xml(String),
    /// XSD compilation failed.
    Xsd(String),
    /// JSON decoding failed.
    Json(String),
    /// TOML parsing failed.
    Toml(String),
    /// Schematron compilation failed.
    Schematron(String),
    /// The face is not available (blocked engine).
    Unavailable(String),
}

impl fmt::Display for IntrospectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IntrospectionError::Xml(m) => write!(f, "schema XML error: {m}"),
            IntrospectionError::Xsd(m) => write!(f, "XSD error: {m}"),
            IntrospectionError::Json(m) => write!(f, "JSON error: {m}"),
            IntrospectionError::Toml(m) => write!(f, "TOML error: {m}"),
            IntrospectionError::Schematron(m) => write!(f, "Schematron error: {m}"),
            IntrospectionError::Unavailable(m) => write!(f, "introspection unavailable: {m}"),
        }
    }
}

impl std::error::Error for IntrospectionError {}

/// The versioned JSON Schema 2020-12 document describing the
/// introspection document itself.
pub fn introspection_json_schema() -> &'static str {
    include_str!("../data/schema-introspection.schema.json")
}

// ---------------------------------------------------------------------------
// XSD introspection
// ---------------------------------------------------------------------------

struct XsdWalker<'a> {
    doc: &'a Document,
    source: &'a str,
    target_namespace: Option<String>,
    named_simple: BTreeMap<String, NodeId>,
    named_complex: BTreeMap<String, NodeId>,
}

impl<'a> XsdWalker<'a> {
    fn local(&self, id: NodeId) -> String {
        self.doc.local_name(id).unwrap_or_default()
    }

    fn is_xsd(&self, id: NodeId) -> bool {
        self.doc.namespace_uri(id).ok().flatten().as_deref() == Some(XSD_NS)
    }

    fn attr(&self, id: NodeId, name: &str) -> Option<String> {
        self.doc.attribute_value(id, name).ok().flatten()
    }

    fn xsd_children(&self, id: NodeId) -> Vec<NodeId> {
        self.doc
            .child_elements(id)
            .unwrap_or_default()
            .into_iter()
            .filter(|child| self.is_xsd(*child))
            .collect()
    }

    fn first_xsd_child(&self, id: NodeId, local: &str) -> Option<NodeId> {
        self.xsd_children(id)
            .into_iter()
            .find(|child| self.local(*child) == local)
    }

    fn location(&self, id: NodeId) -> Option<SourceLocation> {
        let span = self.doc.node_span(id)?;
        let (line, column) = line_column(self.source.as_bytes(), span.start);
        Some(SourceLocation {
            line,
            column,
            offset: span.start,
        })
    }

    fn documentation(&self, id: NodeId) -> Option<String> {
        for annotation in self.xsd_children(id) {
            if self.local(annotation) != "annotation" {
                continue;
            }
            for child in self.xsd_children(annotation) {
                if self.local(child) == "documentation" {
                    let text = self.doc.text(child).unwrap_or_default();
                    let trimmed = text.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed.to_string());
                    }
                }
            }
        }
        None
    }

    fn strip_prefix(name: &str) -> String {
        name.rsplit(':').next().unwrap_or(name).to_string()
    }

    fn occurrence(&self, id: NodeId) -> Occurrence {
        let min = self
            .attr(id, "minOccurs")
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(1);
        let max = match self.attr(id, "maxOccurs") {
            None => Some(1),
            Some(value) if value == "unbounded" => None,
            Some(value) => Some(value.parse::<u64>().unwrap_or(1)),
        };
        Occurrence { min, max }
    }

    fn collect_facets(&self, restriction: NodeId, facets: &mut Facets) {
        for facet in self.xsd_children(restriction) {
            let value = self.attr(facet, "value").unwrap_or_default();
            match self.local(facet).as_str() {
                "enumeration" => facets.enumerations.push(value),
                "pattern" => facets.patterns.push(value),
                "minLength" => facets.min_length = value.parse().ok(),
                "maxLength" => facets.max_length = value.parse().ok(),
                "length" => facets.length = value.parse().ok(),
                "minInclusive" => facets.min_inclusive = Some(value),
                "maxInclusive" => facets.max_inclusive = Some(value),
                "minExclusive" => facets.min_exclusive = Some(value),
                "maxExclusive" => facets.max_exclusive = Some(value),
                "totalDigits" => facets.total_digits = value.parse().ok(),
                "fractionDigits" => facets.fraction_digits = value.parse().ok(),
                "whiteSpace" => facets.white_space = Some(value),
                _ => {}
            }
        }
    }

    /// Facets of an inline `xs:simpleType`, without resolving its base.
    fn inline_simple_type(&self, simple_type: NodeId) -> (Option<String>, Facets) {
        let mut base = None;
        let mut facets = Facets::default();
        if let Some(restriction) = self.first_xsd_child(simple_type, "restriction") {
            base = self
                .attr(restriction, "base")
                .map(|name| Self::strip_prefix(&name));
            self.collect_facets(restriction, &mut facets);
        } else if let Some(extension) = self.first_xsd_child(simple_type, "extension") {
            base = self
                .attr(extension, "base")
                .map(|name| Self::strip_prefix(&name));
        }
        (base, facets)
    }

    /// Resolve the facets of a named simple type (following base
    /// restrictions up the chain, loop-guarded).
    fn resolve_named_facets(&self, name: &str) -> Facets {
        let mut facets = Facets::default();
        let mut current = Some(Self::strip_prefix(name));
        let mut visited = BTreeSet::new();
        while let Some(name) = current.take() {
            if !visited.insert(name.clone()) {
                break;
            }
            let Some(id) = self.named_simple.get(&name).copied() else {
                break;
            };
            let (base, found) = self.inline_simple_type(id);
            merge_facets(&mut facets, &found);
            current = base;
        }
        facets
    }

    fn attribute(&self, id: NodeId) -> AttributeDescription {
        let reference = self.attr(id, "ref");
        let name = match &reference {
            Some(name) => Self::strip_prefix(name),
            None => self.attr(id, "name").unwrap_or_default(),
        };
        let inline_type = self.first_xsd_child(id, "simpleType");
        let (inline_base, inline_facets) = inline_type
            .map(|simple| self.inline_simple_type(simple))
            .unwrap_or((None, Facets::default()));
        let type_name = self
            .attr(id, "type")
            .map(|name| Self::strip_prefix(&name))
            .or(inline_base.clone());
        let facets = if inline_facets.is_empty() {
            type_name
                .as_deref()
                .map(|name| self.resolve_named_facets(name))
                .unwrap_or_default()
        } else {
            inline_facets
        };
        AttributeDescription {
            name,
            namespace: None,
            type_name,
            required: self.attr(id, "use").as_deref() == Some("required"),
            default: self.attr(id, "default"),
            fixed: self.attr(id, "fixed"),
            facets,
            documentation: self.documentation(id),
            source: self.location(id),
        }
    }

    fn any_attribute(&self, id: NodeId) -> WildcardDescription {
        WildcardDescription {
            process_contents: self
                .attr(id, "processContents")
                .unwrap_or_else(|| "strict".to_string()),
            namespace_constraint: self.attr(id, "namespace"),
            source: self.location(id),
        }
    }

    fn particle(&self, id: NodeId) -> Option<ContentParticle> {
        let local = self.local(id);
        let occurrence = self.occurrence(id);
        match local.as_str() {
            "sequence" | "choice" | "all" => {
                let children = self
                    .xsd_children(id)
                    .into_iter()
                    .filter_map(|child| self.particle(child))
                    .collect();
                Some(ContentParticle {
                    kind: local,
                    name: None,
                    namespace: None,
                    type_name: None,
                    occurrence,
                    children,
                    process_contents: None,
                    namespace_constraint: None,
                    documentation: self.documentation(id),
                    source: self.location(id),
                })
            }
            "element" => {
                let reference = self.attr(id, "ref");
                let name = match &reference {
                    Some(name) => Self::strip_prefix(name),
                    None => self.attr(id, "name").unwrap_or_default(),
                };
                let type_name = self
                    .attr(id, "type")
                    .map(|name| Self::strip_prefix(&name))
                    .or_else(|| {
                        self.first_xsd_child(id, "complexType")
                            .map(|_| "(anonymous)".to_string())
                    })
                    .or_else(|| {
                        self.first_xsd_child(id, "simpleType")
                            .map(|_| "(anonymous)".to_string())
                    });
                Some(ContentParticle {
                    kind: "element".into(),
                    name: Some(name),
                    namespace: None,
                    type_name,
                    occurrence,
                    children: Vec::new(),
                    process_contents: None,
                    namespace_constraint: None,
                    documentation: self.documentation(id),
                    source: self.location(id),
                })
            }
            "any" => Some(ContentParticle {
                kind: "any".into(),
                name: None,
                namespace: None,
                type_name: None,
                occurrence,
                children: Vec::new(),
                process_contents: Some(
                    self.attr(id, "processContents")
                        .unwrap_or_else(|| "strict".to_string()),
                ),
                namespace_constraint: self.attr(id, "namespace"),
                documentation: self.documentation(id),
                source: self.location(id),
            }),
            "group" => Some(ContentParticle {
                kind: "group_ref".into(),
                name: self
                    .attr(id, "ref")
                    .map(|name| Self::strip_prefix(&name))
                    .or_else(|| self.attr(id, "name")),
                namespace: None,
                type_name: None,
                occurrence,
                children: Vec::new(),
                process_contents: None,
                namespace_constraint: None,
                documentation: self.documentation(id),
                source: self.location(id),
            }),
            _ => None,
        }
    }

    fn complex_type_parts(
        &self,
        complex_type: NodeId,
    ) -> (
        Option<ContentParticle>,
        Vec<AttributeDescription>,
        Option<WildcardDescription>,
        bool,
    ) {
        let mixed = self.attr(complex_type, "mixed").as_deref() == Some("true");
        let mut content = None;
        let mut attributes = Vec::new();
        let mut any_attribute = None;
        for child in self.xsd_children(complex_type) {
            match self.local(child).as_str() {
                "sequence" | "choice" | "all" | "group" => {
                    if let Some(particle) = self.particle(child) {
                        match &mut content {
                            Some(existing) => merge_content(existing, particle),
                            None => content = Some(particle),
                        }
                    }
                }
                "complexContent" | "simpleContent" => {
                    let inner_mixed = self.attr(child, "mixed").as_deref() == Some("true");
                    for inner in self.xsd_children(child) {
                        match self.local(inner).as_str() {
                            "extension" | "restriction" => {
                                for item in self.xsd_children(inner) {
                                    match self.local(item).as_str() {
                                        "sequence" | "choice" | "all" | "group" => {
                                            if let Some(particle) = self.particle(item) {
                                                match &mut content {
                                                    Some(existing) => {
                                                        merge_content(existing, particle)
                                                    }
                                                    None => content = Some(particle),
                                                }
                                            }
                                        }
                                        "attribute" => attributes.push(self.attribute(item)),
                                        "anyAttribute" => {
                                            any_attribute = Some(self.any_attribute(item))
                                        }
                                        _ => {}
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    if inner_mixed {
                        return (content, attributes, any_attribute, true);
                    }
                }
                "attribute" => attributes.push(self.attribute(child)),
                "anyAttribute" => any_attribute = Some(self.any_attribute(child)),
                _ => {}
            }
        }
        (content, attributes, any_attribute, mixed)
    }

    fn element_declaration(
        &self,
        id: NodeId,
        global: bool,
        occurrence: Occurrence,
    ) -> ElementDescription {
        let reference = self.attr(id, "ref");
        let name = match &reference {
            Some(name) => Self::strip_prefix(name),
            None => self.attr(id, "name").unwrap_or_default(),
        };
        let inline_complex = self.first_xsd_child(id, "complexType");
        let inline_simple = self.first_xsd_child(id, "simpleType");
        let type_attr = self.attr(id, "type").map(|name| Self::strip_prefix(&name));
        let type_name = type_attr.clone().or_else(|| {
            inline_simple
                .and_then(|simple| self.inline_simple_type(simple).0)
                .or_else(|| inline_complex.map(|_| "(anonymous)".to_string()))
        });

        let mut facets = Facets::default();
        let mut content = None;
        let mut attributes = Vec::new();
        let mut any_attribute = None;
        let mut mixed = false;

        if let Some(complex_type) = inline_complex {
            let (found_content, found_attributes, found_any, found_mixed) =
                self.complex_type_parts(complex_type);
            content = found_content;
            attributes = found_attributes;
            any_attribute = found_any;
            mixed = found_mixed;
        } else if let Some(simple_type) = inline_simple {
            let (base, found) = self.inline_simple_type(simple_type);
            facets = if found.is_empty() {
                base.as_deref()
                    .map(|name| self.resolve_named_facets(name))
                    .unwrap_or_default()
            } else {
                found
            };
        } else if let Some(type_name) = &type_attr {
            if let Some(complex_type) = self.named_complex.get(type_name).copied() {
                let (found_content, found_attributes, found_any, found_mixed) =
                    self.complex_type_parts(complex_type);
                content = found_content;
                attributes = found_attributes;
                any_attribute = found_any;
                mixed = found_mixed;
            } else {
                facets = self.resolve_named_facets(type_name);
            }
        }

        ElementDescription {
            name,
            namespace: self.target_namespace.clone(),
            type_name,
            global,
            abstract_: self.attr(id, "abstract").as_deref() == Some("true"),
            nillable: self.attr(id, "nillable").as_deref() == Some("true"),
            default: self.attr(id, "default"),
            fixed: self.attr(id, "fixed"),
            substitution_group: self
                .attr(id, "substitutionGroup")
                .map(|name| Self::strip_prefix(&name)),
            occurrence,
            facets,
            attributes,
            content,
            any_attribute,
            mixed,
            documentation: self.documentation(id),
            source: self.location(id),
        }
    }

    fn keys(&self, element: NodeId) -> Vec<KeyDescription> {
        let mut keys = Vec::new();
        for child in self.xsd_children(element) {
            let kind = match self.local(child).as_str() {
                "key" => "key",
                "unique" => "unique",
                "keyref" => "keyref",
                other => {
                    let _ = other;
                    continue;
                }
            };
            let selector = self
                .first_xsd_child(child, "selector")
                .and_then(|node| self.attr(node, "xpath"))
                .unwrap_or_default();
            let fields = self
                .xsd_children(child)
                .into_iter()
                .filter(|node| self.local(*node) == "field")
                .filter_map(|node| self.attr(node, "xpath"))
                .collect();
            keys.push(KeyDescription {
                kind: kind.to_string(),
                name: self.attr(child, "name").unwrap_or_default(),
                selector,
                fields,
                refer: self
                    .attr(child, "refer")
                    .map(|name| Self::strip_prefix(&name)),
                source: self.location(child),
            });
        }
        keys
    }
}

fn merge_facets(target: &mut Facets, found: &Facets) {
    if !found.enumerations.is_empty() {
        target.enumerations = found.enumerations.clone();
    }
    if !found.patterns.is_empty() {
        target.patterns.extend(found.patterns.iter().cloned());
    }
    if found.min_length.is_some() {
        target.min_length = found.min_length;
    }
    if found.max_length.is_some() {
        target.max_length = found.max_length;
    }
    if found.length.is_some() {
        target.length = found.length;
    }
    if found.min_inclusive.is_some() {
        target.min_inclusive = found.min_inclusive.clone();
    }
    if found.max_inclusive.is_some() {
        target.max_inclusive = found.max_inclusive.clone();
    }
    if found.min_exclusive.is_some() {
        target.min_exclusive = found.min_exclusive.clone();
    }
    if found.max_exclusive.is_some() {
        target.max_exclusive = found.max_exclusive.clone();
    }
    if found.total_digits.is_some() {
        target.total_digits = found.total_digits;
    }
    if found.fraction_digits.is_some() {
        target.fraction_digits = found.fraction_digits;
    }
    if found.white_space.is_some() {
        target.white_space = found.white_space.clone();
    }
}

fn merge_content(existing: &mut ContentParticle, next: ContentParticle) {
    if existing.kind == "sequence" && next.kind == "sequence" {
        existing.children.extend(next.children);
        return;
    }
    if existing.kind == "sequence" && existing.children.len() == 1 {
        existing.children.push(next);
        return;
    }
    let previous = existing.clone();
    *existing = ContentParticle {
        kind: "sequence".into(),
        name: None,
        namespace: None,
        type_name: None,
        occurrence: Occurrence::once(),
        children: vec![previous, next],
        process_contents: None,
        namespace_constraint: None,
        documentation: None,
        source: None,
    };
}

/// Introspect an XSD schema into the unified description.
pub fn introspect_xsd(xsd: &str) -> Result<SchemaDescription, IntrospectionError> {
    // Validate through the XSD face first (the introspection view is
    // never a bypass for a malformed schema).
    let compiled = crate::xsd::Schema::compile(xsd)
        .map_err(|error| IntrospectionError::Xsd(error.to_string()))?;
    let document = Document::parse(xsd.as_bytes())
        .map_err(|error| IntrospectionError::Xml(error.to_string()))?;
    let root = document.root();
    if document.local_name(root).ok().as_deref() != Some("schema")
        || document.namespace_uri(root).ok().flatten().as_deref() != Some(XSD_NS)
    {
        return Err(IntrospectionError::Xsd(
            "schema root must be xs:schema".into(),
        ));
    }
    let target_namespace = document
        .attribute_value(root, "targetNamespace")
        .ok()
        .flatten();
    let mut named_simple = BTreeMap::new();
    let mut named_complex = BTreeMap::new();
    for child in document.child_elements(root).unwrap_or_default() {
        let local = document.local_name(child).unwrap_or_default();
        let name = document.attribute_value(child, "name").ok().flatten();
        if let Some(name) = name {
            match local.as_str() {
                "simpleType" => {
                    named_simple.insert(name, child);
                }
                "complexType" => {
                    named_complex.insert(name, child);
                }
                _ => {}
            }
        }
    }
    let walker = XsdWalker {
        doc: &document,
        source: xsd,
        target_namespace: target_namespace.clone(),
        named_simple,
        named_complex,
    };

    let mut elements = Vec::new();
    let mut types = Vec::new();
    let mut attributes = Vec::new();
    let mut keys = Vec::new();

    for child in walker.xsd_children(root) {
        match walker.local(child).as_str() {
            "element" => {
                if walker.attr(child, "ref").is_some() {
                    continue;
                }
                elements.push(walker.element_declaration(child, true, Occurrence::once()));
                keys.extend(walker.keys(child));
            }
            "attribute" => attributes.push(walker.attribute(child)),
            "simpleType" => {
                let name = walker.attr(child, "name").unwrap_or_default();
                let (base, mut facets) = walker.inline_simple_type(child);
                if facets.is_empty() {
                    if let Some(base_name) = &base {
                        facets = walker.resolve_named_facets(base_name);
                    }
                }
                types.push(TypeDescription {
                    name,
                    namespace: target_namespace.clone(),
                    kind: "simple".into(),
                    base,
                    facets,
                    attributes: Vec::new(),
                    content: None,
                    any_attribute: None,
                    mixed: false,
                    documentation: walker.documentation(child),
                    source: walker.location(child),
                });
            }
            "complexType" => {
                let name = walker.attr(child, "name").unwrap_or_default();
                let (content, type_attributes, any_attribute, mixed) =
                    walker.complex_type_parts(child);
                types.push(TypeDescription {
                    name,
                    namespace: target_namespace.clone(),
                    kind: "complex".into(),
                    base: None,
                    facets: Facets::default(),
                    attributes: type_attributes,
                    content,
                    any_attribute,
                    mixed,
                    documentation: walker.documentation(child),
                    source: walker.location(child),
                });
            }
            _ => {}
        }
    }

    Ok(SchemaDescription {
        schema_version: INTROSPECTION_SCHEMA.to_string(),
        format: "xsd".to_string(),
        spec_version: Some(compiled.version().to_string()),
        source: None,
        target_namespace,
        elements,
        types,
        attributes,
        keys,
        json_schema: None,
        toml: None,
        schematron: None,
    })
}

// ---------------------------------------------------------------------------
// JSON Schema introspection
// ---------------------------------------------------------------------------

fn json_u64(value: Option<&Json>) -> Option<u64> {
    value.and_then(|value| value.as_u64())
}

fn json_f64(value: Option<&Json>) -> Option<f64> {
    value.and_then(|value| value.as_f64())
}

fn json_bool(value: Option<&Json>) -> Option<bool> {
    value.and_then(|value| value.as_bool())
}

fn json_string(value: Option<&Json>) -> Option<String> {
    value.and_then(|value| value.as_str().map(str::to_string))
}

fn json_nodes(value: Option<&Json>) -> Vec<JsonSchemaNode> {
    value
        .and_then(Json::as_array)
        .map(|items| items.iter().map(describe_json_schema_node).collect())
        .unwrap_or_default()
}

fn describe_json_schema_node(schema: &Json) -> JsonSchemaNode {
    let Some(object) = schema.as_object() else {
        return JsonSchemaNode::default();
    };
    let types = match object.get("type") {
        Some(Json::String(text)) => vec![text.clone()],
        Some(Json::Array(items)) => items
            .iter()
            .filter_map(|item| item.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    };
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
    let properties = object
        .get("properties")
        .and_then(Json::as_object)
        .map(|properties| {
            properties
                .iter()
                .map(|(name, property_schema)| JsonSchemaProperty {
                    name: name.clone(),
                    required: required.contains(name),
                    schema: describe_json_schema_node(property_schema),
                })
                .collect()
        })
        .unwrap_or_default();
    let (additional_properties_allowed, additional_properties_schema) =
        match object.get("additionalProperties") {
            Some(Json::Bool(allowed)) => (Some(*allowed), None),
            Some(Json::Object(_)) => (
                None,
                Some(Box::new(describe_json_schema_node(
                    object.get("additionalProperties").unwrap(),
                ))),
            ),
            _ => (None, None),
        };
    let (unevaluated_properties_allowed, unevaluated_properties_schema) =
        match object.get("unevaluatedProperties") {
            Some(Json::Bool(allowed)) => (Some(*allowed), None),
            Some(Json::Object(_)) => (
                None,
                Some(Box::new(describe_json_schema_node(
                    object.get("unevaluatedProperties").unwrap(),
                ))),
            ),
            _ => (None, None),
        };
    let items = match object.get("items") {
        Some(Json::Object(_)) => Some(Box::new(describe_json_schema_node(
            object.get("items").unwrap(),
        ))),
        _ => None,
    };
    JsonSchemaNode {
        types,
        properties,
        required,
        enum_values: object
            .get("enum")
            .and_then(Json::as_array)
            .cloned()
            .unwrap_or_default(),
        const_value: object.get("const").cloned(),
        default: object.get("default").cloned(),
        format: json_string(object.get("format")),
        pattern: json_string(object.get("pattern")),
        min_length: json_u64(object.get("minLength")),
        max_length: json_u64(object.get("maxLength")),
        minimum: json_f64(object.get("minimum")),
        maximum: json_f64(object.get("maximum")),
        exclusive_minimum: json_f64(object.get("exclusiveMinimum")),
        exclusive_maximum: json_f64(object.get("exclusiveMaximum")),
        multiple_of: json_f64(object.get("multipleOf")),
        min_items: json_u64(object.get("minItems")),
        max_items: json_u64(object.get("maxItems")),
        unique_items: json_bool(object.get("uniqueItems")),
        min_properties: json_u64(object.get("minProperties")),
        max_properties: json_u64(object.get("maxProperties")),
        items,
        prefix_items: json_nodes(object.get("prefixItems")),
        contains: match object.get("contains") {
            Some(Json::Object(_)) => Some(Box::new(describe_json_schema_node(
                object.get("contains").unwrap(),
            ))),
            _ => None,
        },
        min_contains: json_u64(object.get("minContains")),
        max_contains: json_u64(object.get("maxContains")),
        ref_target: json_string(object.get("$ref")),
        dynamic_ref: json_string(object.get("$dynamicRef")),
        additional_properties_allowed,
        additional_properties_schema,
        unevaluated_properties_allowed,
        unevaluated_properties_schema,
        all_of: json_nodes(object.get("allOf")),
        any_of: json_nodes(object.get("anyOf")),
        one_of: json_nodes(object.get("oneOf")),
        not: match object.get("not") {
            Some(Json::Object(_)) => Some(Box::new(describe_json_schema_node(
                object.get("not").unwrap(),
            ))),
            _ => None,
        },
        content_encoding: json_string(object.get("contentEncoding")),
        content_media_type: json_string(object.get("contentMediaType")),
    }
}

/// Introspect a JSON Schema 2020-12 document.
pub fn introspect_json_schema(schema_json: &str) -> Result<SchemaDescription, IntrospectionError> {
    // Validate with the JSON Schema face (compile-once) first.
    crate::jsonschema::compile(schema_json)
        .map_err(|error| IntrospectionError::Json(error.to_string()))?;
    let value: Json = serde_json::from_str(schema_json)
        .map_err(|error| IntrospectionError::Json(error.to_string()))?;
    let Some(object) = value.as_object() else {
        return Err(IntrospectionError::Json(
            "the schema document root must be an object or boolean".into(),
        ));
    };
    let spec_version = object
        .get("$schema")
        .and_then(Json::as_str)
        .map(|uri| {
            // "https://json-schema.org/draft/2020-12/schema" -> "2020-12"
            if let Some(rest) = uri.split("/draft/").nth(1) {
                return rest
                    .split('/')
                    .next()
                    .unwrap_or(rest)
                    .trim_end_matches('#')
                    .to_string();
            }
            uri.rsplit('/')
                .next()
                .unwrap_or(uri)
                .trim_end_matches('#')
                .to_string()
        })
        .unwrap_or_else(|| "2020-12".to_string());
    let definitions = object
        .get("$defs")
        .and_then(Json::as_object)
        .map(|defs| {
            defs.iter()
                .map(|(name, schema)| JsonSchemaDefinition {
                    name: name.clone(),
                    schema: describe_json_schema_node(schema),
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(SchemaDescription {
        schema_version: INTROSPECTION_SCHEMA.to_string(),
        format: "json-schema".to_string(),
        spec_version: Some(spec_version.clone()),
        source: None,
        target_namespace: None,
        elements: Vec::new(),
        types: Vec::new(),
        attributes: Vec::new(),
        keys: Vec::new(),
        json_schema: Some(JsonSchemaDescription {
            spec_version,
            id: json_string(object.get("$id")),
            title: json_string(object.get("title")),
            description: json_string(object.get("description")),
            root: describe_json_schema_node(&value),
            definitions,
        }),
        toml: None,
        schematron: None,
    })
}

// ---------------------------------------------------------------------------
// TOML mapping introspection
// ---------------------------------------------------------------------------

/// Introspect a TOML document into its inferred JSON Schema 2020-12
/// mapping description.
pub fn introspect_toml(toml_text: &str) -> Result<SchemaDescription, IntrospectionError> {
    let document = teptris::Document::parse(toml_text.as_bytes())
        .map_err(|error| IntrospectionError::Toml(error.to_string()))?;
    let inferred = crate::toml_schema::infer_schema_from_document(&document)
        .map_err(|error| IntrospectionError::Toml(error.to_string()))?;
    Ok(SchemaDescription {
        schema_version: INTROSPECTION_SCHEMA.to_string(),
        format: "toml-mapping".to_string(),
        spec_version: Some("1.1".to_string()),
        source: None,
        target_namespace: None,
        elements: Vec::new(),
        types: Vec::new(),
        attributes: Vec::new(),
        keys: Vec::new(),
        json_schema: None,
        toml: Some(TomlMappingDescription {
            spec_version: "1.1".to_string(),
            inferred_schema: inferred,
        }),
        schematron: None,
    })
}

// ---------------------------------------------------------------------------
// Schematron introspection
// ---------------------------------------------------------------------------

/// Introspect an ISO Schematron schema.
pub fn introspect_schematron(xml: &str) -> Result<SchemaDescription, IntrospectionError> {
    let schema = crate::schematron::SchematronSchema::parse_str(xml)
        .map_err(|error| IntrospectionError::Schematron(error.to_string()))?;
    let description = SchematronDescription {
        title: schema.title().map(str::to_string),
        schema_id: schema.schema_id().map(str::to_string),
        default_phase: schema.default_phase().map(str::to_string),
        query_binding: schema.query_binding().as_str().to_string(),
        namespaces: schema
            .namespaces()
            .iter()
            .map(|(prefix, uri)| (prefix.clone(), uri.clone()))
            .collect(),
        patterns: schema
            .patterns()
            .iter()
            .map(|pattern| SchematronPatternDescription {
                id: pattern.id.clone(),
                title: pattern.title.clone(),
                documents: pattern.documents.clone(),
                active: pattern.active,
                is_a: pattern.is_a.clone(),
                rule_count: pattern.rule_count,
            })
            .collect(),
        phases: schema
            .phases()
            .iter()
            .map(|phase| SchematronPhaseDescription {
                id: phase.id.clone(),
                active_patterns: phase.active_patterns.clone(),
                let_count: phase.let_count,
            })
            .collect(),
    };
    Ok(SchemaDescription {
        schema_version: INTROSPECTION_SCHEMA.to_string(),
        format: "schematron".to_string(),
        spec_version: Some("ISO/IEC 19757-3".to_string()),
        source: None,
        target_namespace: None,
        elements: Vec::new(),
        types: Vec::new(),
        attributes: Vec::new(),
        keys: Vec::new(),
        json_schema: None,
        toml: None,
        schematron: Some(description),
    })
}

/// Keep the JSON-object type alias referenced for future extensions.
#[allow(dead_code)]
fn _json_object() -> JsonMap<String, Json> {
    JsonMap::new()
}
