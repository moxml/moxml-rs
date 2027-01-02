//! Tool catalog and deterministic handlers for the MCP server.
//!
//! All tools are pure functions of their arguments: no network access,
//! no ambient filesystem reads except explicitly requested schema/key
//! paths, and XML parsing uses the untrusted-document policy unless
//! `allow_doctype` explicitly opts into an internal DTD subset (external
//! entities remain forbidden).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::c14n::{self, CanonicalizeOptions, ExclusiveOptions};
use crate::document::{line_column, Document, NodeId, ParserPolicy};
use crate::formatter;
use crate::mcp::error::ToolError;
use crate::mcp::sarif;
use crate::mcp::schema_oracle;
use crate::relaxng;
use crate::schematron::{self, ValidateOptions};
#[cfg(feature = "crypto")]
use crate::signature::{self, Key, SignOptions, VerificationCode};
use crate::xpath::{self, XPathNode, XPathNodeKind, XPathValue};
use crate::xsd::{self, SchemaVersion};
use crate::xslt;

/// Version of the tool input/output contract advertised in tools/list.
pub const TOOL_SCHEMA_VERSION: &str = "1.0";

#[cfg(feature = "crypto")]
pub const TOOL_NAMES: &[&str] = &[
    "c14n",
    "capabilities",
    "diff",
    "format",
    "parse",
    "parse_with_spans",
    "schema_oracle",
    "sign_xml",
    "validate",
    "verify_signature",
    "xpath",
    "xslt",
];

#[cfg(not(feature = "crypto"))]
pub const TOOL_NAMES: &[&str] = &[
    "c14n",
    "capabilities",
    "diff",
    "format",
    "parse",
    "parse_with_spans",
    "schema_oracle",
    "validate",
    "xpath",
    "xslt",
];

pub fn has_tool(name: &str) -> bool {
    TOOL_NAMES.contains(&name)
}

/// The MCP `tools/list` tool definitions, in deterministic name order.
pub fn list() -> Vec<Value> {
    let version_meta = json!({"moxml.toolSchemaVersion": TOOL_SCHEMA_VERSION});
    let tools = vec![
        tool(
            "c14n",
            "Canonicalize XML",
            "Canonicalize an XML string with C14N 1.0 (inclusive) or Exclusive C14N 1.0 and \
             return the canonical form plus its lowercase SHA-256 hex digest.",
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "xml": {"type": "string", "description": "XML document source."},
                    "with_comments": {"type": "boolean", "default": false},
                    "exclusive": {"type": "boolean", "default": false},
                    "inclusive_namespaces": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Exclusive C14N InclusiveNamespaces prefixes."
                    },
                    "allow_doctype": {"type": "boolean", "default": false}
                },
                "required": ["xml"],
                "additionalProperties": false,
            }),
            &version_meta,
        ),
        tool(
            "capabilities",
            "Capabilities",
            "Report the server version, tool schema version, supported protocol revisions, \
             available validators/transforms and explicit unsupported features (DTD validation, \
             merge).",
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {},
                "additionalProperties": false,
            }),
            &version_meta,
        ),
        tool(
            "diff",
            "Diff XML documents",
            "Structurally compare two XML documents and return an ordered list of element, \
             namespace, attribute and text changes.",
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "left": {"type": "string"},
                    "right": {"type": "string"},
                    "allow_doctype": {"type": "boolean", "default": false}
                },
                "required": ["left", "right"],
                "additionalProperties": false,
            }),
            &version_meta,
        ),
        tool(
            "format",
            "Format XML",
            "Deterministically pretty-print XML using the moxml formatter (idempotent, \
             whitespace-safe). Safe parser defaults apply unless allow_doctype is true.",
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "xml": {"type": "string"},
                    "indent": {"type": "integer", "minimum": 0, "maximum": 64, "default": 2},
                    "attribute_wrap": {"type": "boolean", "default": false},
                    "sort_attributes": {"type": "boolean", "default": false},
                    "preserve_whitespace": {"type": "boolean", "default": false},
                    "allow_doctype": {"type": "boolean", "default": false}
                },
                "required": ["xml"],
                "additionalProperties": false,
            }),
            &version_meta,
        ),
        tool(
            "parse",
            "Parse XML",
            "Parse XML under the untrusted-document policy (DOCTYPE rejected by default, \
             external entities always refused) and return a deterministic document summary \
             plus normalized XML.",
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "xml": {"type": "string"},
                    "allow_doctype": {"type": "boolean", "default": false},
                    "max_depth": {"type": "integer", "minimum": 1},
                    "max_entity_expansion": {"type": "integer", "minimum": 0},
                    "include_xml": {"type": "boolean", "default": true}
                },
                "required": ["xml"],
                "additionalProperties": false,
            }),
            &version_meta,
        ),
        tool(
            "parse_with_spans",
            "Parse XML with source spans",
            "Parse XML and return every element in document order with byte spans, start/end \
             tag spans, attribute value spans and 1-based line/column positions.",
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "xml": {"type": "string"},
                    "allow_doctype": {"type": "boolean", "default": false},
                    "max_depth": {"type": "integer", "minimum": 1},
                    "max_entity_expansion": {"type": "integer", "minimum": 0}
                },
                "required": ["xml"],
                "additionalProperties": false,
            }),
            &version_meta,
        ),
        tool(
            "schema_oracle",
            "Schema oracle",
            "Explain an XSD schema at an element path: allowed children, content-model \
             order/choice/all summary, required sequence, attributes (required/type/enums), \
             wildcards, documentation and human-readable hints. Omit path/element to list \
             global root elements. Supports XSD today; RELAX NG/DTD introspection is reported \
             as unsupported.",
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "schema": {"type": "string", "description": "Inline XSD schema XML."},
                    "schema_path": {"type": "string", "description": "Path to an XSD schema file."},
                    "path": {"type": "string", "description": "Element path, e.g. /note/item."},
                    "element": {"type": "string", "description": "Single element local name."},
                    "schema_type": {
                        "type": "string",
                        "enum": ["xsd", "relaxng", "dtd"],
                        "default": "xsd"
                    }
                },
                "additionalProperties": false,
            }),
            &version_meta,
        ),
        tool(
            "validate",
            "Validate XML",
            "Validate XML against XSD 1.0/1.1, RELAX NG and/or Schematron (inline source or \
             file path per schema). Returns deterministic JSON findings and a SARIF 2.1.0 log. \
             DTD validation is requested explicitly with dtd/dtd_path and reported as \
             unsupported by moxml-rs.",
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "xml": {"type": "string"},
                    "xsd": {"type": "string"},
                    "xsd_path": {"type": "string"},
                    "schema_version": {"type": "string", "enum": ["auto", "1.0", "1.1"]},
                    "relaxng": {"type": "string"},
                    "relaxng_path": {"type": "string"},
                    "schematron": {"type": "string"},
                    "schematron_path": {"type": "string"},
                    "phase": {"type": "string"},
                    "dtd": {"type": "string"},
                    "dtd_path": {"type": "string"},
                    "artifact_uri": {"type": "string", "default": "input.xml"},
                    "allow_doctype": {"type": "boolean", "default": false}
                },
                "required": ["xml"],
                "additionalProperties": false,
            }),
            &version_meta,
        ),
        tool(
            "xpath",
            "Evaluate XPath",
            "Evaluate an XPath 1.0 expression against the document node and return a \
             deterministic JSON result (node-set objects or scalar).",
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "xml": {"type": "string"},
                    "expression": {"type": "string"},
                    "namespaces": {
                        "type": "object",
                        "additionalProperties": {"type": "string"}
                    },
                    "allow_doctype": {"type": "boolean", "default": false}
                },
                "required": ["xml", "expression"],
                "additionalProperties": false,
            }),
            &version_meta,
        ),
        tool(
            "xslt",
            "Apply XSLT",
            "Compile an XSLT stylesheet and transform an XML document, optionally passing \
             top-level string parameters.",
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "xml": {"type": "string"},
                    "stylesheet": {"type": "string"},
                    "params": {
                        "type": "object",
                        "additionalProperties": {"type": "string"}
                    },
                    "allow_doctype": {"type": "boolean", "default": false}
                },
                "required": ["xml", "stylesheet"],
                "additionalProperties": false,
            }),
            &version_meta,
        ),
    ];
    #[cfg(feature = "crypto")]
    let tools = {
        let mut tools = tools;
        tools.extend(crypto_tool_definitions(&version_meta));
        tools.sort_by(|left, right| {
            left["name"]
                .as_str()
                .unwrap_or_default()
                .cmp(right["name"].as_str().unwrap_or_default())
        });
        tools
    };
    tools
}

/// Signature tool definitions, available when the `crypto` feature is on.
#[cfg(feature = "crypto")]
fn crypto_tool_definitions(version_meta: &Value) -> Vec<Value> {
    vec![
        tool(
            "sign_xml",
            "Sign XML (XMLDSig)",
            "Sign an XML document with XML Signature (XMLDSig) using an explicit PEM key and \
             attach the ds:Signature to the root. XAdES baseline signing is available through the \
             Rust library (moxml::signature::xades), not this tool.",
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "xml": {"type": "string"},
                    "key_pem": {"type": "string", "description": "PEM private key (RSA/ECDSA/DSA)."},
                    "signature_id": {"type": "string"},
                    "reference_uri": {"type": "string"},
                    "canonicalization_method": {"type": "string"},
                    "signature_method": {"type": "string"},
                    "digest_method": {"type": "string"},
                    "transforms": {"type": "array", "items": {"type": "string"}},
                    "allow_doctype": {"type": "boolean", "default": false}
                },
                "required": ["xml", "key_pem"],
                "additionalProperties": false,
            }),
            version_meta,
        ),
        tool(
            "verify_signature",
            "Verify XML Signature",
            "Verify XMLDSig signatures in an XML document using an optional PEM key (or \
             embedded KeyInfo). Reports coverage and per-reference digest status. XAdES baseline \
             verification is available through the Rust library (moxml::signature::xades), \
             not this tool.",
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "xml": {"type": "string"},
                    "key_pem": {"type": "string"},
                    "allow_doctype": {"type": "boolean", "default": false}
                },
                "required": ["xml"],
                "additionalProperties": false,
            }),
            version_meta,
        ),
    ]
}

fn tool(name: &str, title: &str, description: &str, input_schema: Value, meta: &Value) -> Value {
    let mut map = Map::new();
    map.insert("name".to_string(), json!(name));
    map.insert("title".to_string(), json!(title));
    map.insert("description".to_string(), json!(description));
    map.insert("inputSchema".to_string(), input_schema);
    map.insert(
        "annotations".to_string(),
        json!({"readOnlyHint": true, "openWorldHint": false}),
    );
    map.insert("_meta".to_string(), meta.clone());
    Value::Object(map)
}

/// Dispatches a tool call. Unknown tool names are handled by the server
/// as JSON-RPC invalid params; this function returns tool-level results
/// and structured tool errors.
pub fn call(name: &str, arguments: &Value) -> Result<Value, ToolError> {
    let empty = Map::new();
    let args = match arguments {
        Value::Object(map) => map,
        Value::Null => &empty,
        _ => {
            return Err(ToolError::invalid_arguments(
                "tool arguments must be a JSON object",
            ))
        }
    };
    match name {
        "capabilities" => tool_capabilities(args),
        "c14n" => tool_c14n(args),
        "diff" => tool_diff(args),
        "format" => tool_format(args),
        "parse" => tool_parse(args),
        "parse_with_spans" => tool_parse_with_spans(args),
        "schema_oracle" => tool_schema_oracle(args),
        #[cfg(feature = "crypto")]
        "sign_xml" => tool_sign_xml(args),
        "validate" => tool_validate(args),
        #[cfg(feature = "crypto")]
        "verify_signature" => tool_verify_signature(args),
        "xpath" => tool_xpath(args),
        "xslt" => tool_xslt(args),
        _ => Err(ToolError::new(
            "unknown_tool",
            format!("unknown tool '{name}'"),
        )),
    }
}

// ---------------------------------------------------------------------------
// Argument helpers

fn check_keys(args: &Map<String, Value>, allowed: &[&str]) -> Result<(), ToolError> {
    for key in args.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(ToolError::invalid_arguments(format!(
                "unknown argument '{key}'"
            )));
        }
    }
    Ok(())
}

fn require_string<'a>(args: &'a Map<String, Value>, key: &str) -> Result<&'a str, ToolError> {
    match args.get(key) {
        Some(Value::String(value)) => Ok(value),
        Some(_) => Err(ToolError::invalid_arguments(format!(
            "'{key}' must be a string"
        ))),
        None => Err(ToolError::invalid_arguments(format!(
            "missing required argument '{key}'"
        ))),
    }
}

fn optional_string<'a>(
    args: &'a Map<String, Value>,
    key: &str,
) -> Result<Option<&'a str>, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value)),
        Some(_) => Err(ToolError::invalid_arguments(format!(
            "'{key}' must be a string"
        ))),
    }
}

fn optional_bool(args: &Map<String, Value>, key: &str, default: bool) -> Result<bool, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(ToolError::invalid_arguments(format!(
            "'{key}' must be a boolean"
        ))),
    }
}

fn optional_usize(args: &Map<String, Value>, key: &str) -> Result<Option<usize>, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => number
            .as_u64()
            .and_then(|value| usize::try_from(value).ok())
            .map(Some)
            .ok_or_else(|| {
                ToolError::invalid_arguments(format!("'{key}' must be a non-negative integer"))
            }),
        Some(_) => Err(ToolError::invalid_arguments(format!(
            "'{key}' must be a non-negative integer"
        ))),
    }
}

fn optional_string_map(
    args: &Map<String, Value>,
    key: &str,
) -> Result<BTreeMap<String, String>, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(BTreeMap::new()),
        Some(Value::Object(map)) => {
            let mut out = BTreeMap::new();
            for (name, value) in map {
                let Value::String(text) = value else {
                    return Err(ToolError::invalid_arguments(format!(
                        "'{key}.{name}' must be a string"
                    )));
                };
                out.insert(name.clone(), text.clone());
            }
            Ok(out)
        }
        Some(_) => Err(ToolError::invalid_arguments(format!(
            "'{key}' must be an object of string values"
        ))),
    }
}

fn optional_string_vec(args: &Map<String, Value>, key: &str) -> Result<Vec<String>, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(values)) => {
            let mut out = Vec::with_capacity(values.len());
            for value in values {
                let Value::String(text) = value else {
                    return Err(ToolError::invalid_arguments(format!(
                        "'{key}' must be an array of strings"
                    )));
                };
                out.push(text.clone());
            }
            Ok(out)
        }
        Some(_) => Err(ToolError::invalid_arguments(format!(
            "'{key}' must be an array of strings"
        ))),
    }
}

// ---------------------------------------------------------------------------
// Shared parsing helpers

fn parser_policy(args: &Map<String, Value>) -> Result<ParserPolicy, ToolError> {
    let defaults = ParserPolicy::default();
    let allow_doctype = optional_bool(args, "allow_doctype", false)?;
    let max_depth = optional_usize(args, "max_depth")?.unwrap_or(defaults.max_depth);
    let max_entity_expansion =
        optional_usize(args, "max_entity_expansion")?.unwrap_or(defaults.max_entity_expansion);
    if max_depth == 0 {
        return Err(ToolError::invalid_arguments(
            "'max_depth' must be at least 1",
        ));
    }
    Ok(ParserPolicy {
        allow_doctype,
        max_depth,
        max_entity_expansion,
    })
}

fn parse_xml(args: &Map<String, Value>, key: &str) -> Result<(Document, String), ToolError> {
    let xml = require_string(args, key)?.to_string();
    let policy = parser_policy(args)?;
    let document = Document::parse_with(xml.as_bytes(), &policy)
        .map_err(|error| ToolError::from_doc_error(&error, Some(xml.as_bytes())))?;
    Ok((document, xml))
}

fn range_json(range: &Range<usize>) -> Value {
    json!({"start": range.start, "end": range.end})
}

fn optional_range_json(range: Option<Range<usize>>) -> Value {
    range.as_ref().map(range_json).unwrap_or(Value::Null)
}

fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

// ---------------------------------------------------------------------------
// capabilities

fn tool_capabilities(args: &Map<String, Value>) -> Result<Value, ToolError> {
    check_keys(args, &[])?;
    let mut validators = Map::new();
    validators.insert("xsd".to_string(), json!(xsd::supported()));
    validators.insert("relaxng".to_string(), json!(relaxng::supported()));
    validators.insert("schematron".to_string(), json!(schematron::supported()));
    validators.insert("dtd".to_string(), json!(false));
    let mut features = Map::new();
    features.insert("signature".to_string(), json!(cfg!(feature = "crypto")));
    features.insert("xades".to_string(), json!(cfg!(feature = "crypto")));
    features.insert("merge".to_string(), json!(false));
    features.insert("spans".to_string(), json!(true));
    features.insert("schema_oracle".to_string(), json!(["xsd"]));
    features.insert(
        "c14n".to_string(),
        json!(["c14n-1.0", "exclusive-c14n-1.0"]),
    );
    let mut result = Map::new();
    result.insert("ok".to_string(), json!(true));
    result.insert(
        "server".to_string(),
        json!({"name": "moxml", "version": env!("CARGO_PKG_VERSION")}),
    );
    result.insert(
        "tool_schema_version".to_string(),
        json!(TOOL_SCHEMA_VERSION),
    );
    result.insert(
        "protocol_versions".to_string(),
        json!(crate::mcp::protocol::SUPPORTED_PROTOCOL_VERSIONS),
    );
    result.insert("tools".to_string(), json!(TOOL_NAMES));
    result.insert("validators".to_string(), Value::Object(validators));
    result.insert("features".to_string(), Value::Object(features));
    Ok(Value::Object(result))
}

// ---------------------------------------------------------------------------
// parse / format / parse_with_spans

fn tool_parse(args: &Map<String, Value>) -> Result<Value, ToolError> {
    check_keys(
        args,
        &[
            "xml",
            "allow_doctype",
            "max_depth",
            "max_entity_expansion",
            "include_xml",
        ],
    )?;
    let include_xml = optional_bool(args, "include_xml", true)?;
    let (document, _xml) = parse_xml(args, "xml")?;
    let root = document.root();
    let root_name = document
        .name(root)
        .map_err(|error| ToolError::from_doc_error(&error, None))?;
    let mut element_count = 0usize;
    let mut attribute_count = 0usize;
    let mut stack = vec![root];
    while let Some(id) = stack.pop() {
        element_count += 1;
        attribute_count += document.attributes(id).map(|a| a.len()).unwrap_or(0);
        let children = document
            .child_elements(id)
            .map_err(|error| ToolError::from_doc_error(&error, None))?;
        for child in children.into_iter().rev() {
            stack.push(child);
        }
    }
    let mut result = Map::new();
    result.insert("ok".to_string(), json!(true));
    result.insert(
        "root".to_string(),
        json!({
            "name": root_name.qualified(),
            "local_name": root_name.local,
            "namespace": root_name.namespace.as_deref(),
        }),
    );
    result.insert("element_count".to_string(), json!(element_count));
    result.insert("attribute_count".to_string(), json!(attribute_count));
    result.insert(
        "doctype_present".to_string(),
        json!(document.doctype().is_some()),
    );
    if include_xml {
        let xml = document
            .to_xml()
            .map_err(|error| ToolError::from_doc_error(&error, None))?;
        result.insert("xml".to_string(), json!(xml));
    }
    Ok(Value::Object(result))
}

fn tool_format(args: &Map<String, Value>) -> Result<Value, ToolError> {
    check_keys(
        args,
        &[
            "xml",
            "indent",
            "attribute_wrap",
            "sort_attributes",
            "preserve_whitespace",
            "allow_doctype",
        ],
    )?;
    let indent = optional_usize(args, "indent")?.unwrap_or(2);
    if indent > formatter::MAX_INDENT {
        return Err(ToolError::invalid_arguments(format!(
            "'indent' must be between 0 and {}",
            formatter::MAX_INDENT
        )));
    }
    let options = formatter::Options {
        indent,
        attribute_wrap: optional_bool(args, "attribute_wrap", false)?,
        sort_attributes: optional_bool(args, "sort_attributes", false)?,
        preserve_whitespace: optional_bool(args, "preserve_whitespace", false)?,
    };
    let (document, _) = parse_xml(args, "xml")?;
    let formatted = formatter::format_document(&document, &options)
        .map_err(|error| ToolError::from_doc_error(&error, None))?;
    let mut result = Map::new();
    result.insert("ok".to_string(), json!(true));
    result.insert("formatted".to_string(), json!(formatted));
    result.insert("bytes".to_string(), json!(formatted.len()));
    Ok(Value::Object(result))
}

fn tool_parse_with_spans(args: &Map<String, Value>) -> Result<Value, ToolError> {
    check_keys(
        args,
        &["xml", "allow_doctype", "max_depth", "max_entity_expansion"],
    )?;
    let (document, xml) = parse_xml(args, "xml")?;
    let mut elements: Vec<Value> = Vec::new();
    collect_spans(&document, xml.as_bytes(), document.root(), &mut elements)?;
    let attribute_count: usize = elements
        .iter()
        .map(|element| {
            element
                .get("attributes")
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0)
        })
        .sum();
    let mut result = Map::new();
    result.insert("ok".to_string(), json!(true));
    result.insert("element_count".to_string(), json!(elements.len()));
    result.insert("attribute_count".to_string(), json!(attribute_count));
    result.insert("elements".to_string(), Value::Array(elements));
    Ok(Value::Object(result))
}

fn collect_spans(
    document: &Document,
    source: &[u8],
    id: NodeId,
    elements: &mut Vec<Value>,
) -> Result<(), ToolError> {
    let index = elements.len();
    let path = document
        .node_path(id)
        .map_err(|error| ToolError::from_doc_error(&error, Some(source)))?;
    let name = document
        .name(id)
        .map_err(|error| ToolError::from_doc_error(&error, Some(source)))?;
    let span = document.node_span(id);
    let start_tag = document.start_tag_span(id);
    let end_tag = document.end_tag_span(id);
    let (line, column) = span
        .as_ref()
        .map(|range| line_column(source, range.start))
        .unzip();
    let attributes = document
        .attributes(id)
        .map_err(|error| ToolError::from_doc_error(&error, Some(source)))?;
    let attribute_spans = document
        .attribute_spans(id)
        .map_err(|error| ToolError::from_doc_error(&error, Some(source)))?;
    let attribute_json: Vec<Value> = attributes
        .iter()
        .enumerate()
        .map(|(attr_index, attribute)| {
            let value_span = attribute_spans.get(attr_index).cloned().flatten();
            let (attr_line, attr_column) = value_span
                .as_ref()
                .map(|range| line_column(source, range.start))
                .unzip();
            let mut map = Map::new();
            map.insert("name".to_string(), json!(attribute.name.qualified()));
            map.insert("local_name".to_string(), json!(attribute.name.local));
            map.insert(
                "namespace".to_string(),
                json!(attribute.name.namespace.as_deref()),
            );
            map.insert("value".to_string(), json!(attribute.value));
            map.insert("value_span".to_string(), optional_range_json(value_span));
            map.insert("line".to_string(), json!(attr_line));
            map.insert("column".to_string(), json!(attr_column));
            Value::Object(map)
        })
        .collect();
    let mut map = Map::new();
    map.insert("index".to_string(), json!(index));
    map.insert("path".to_string(), json!(path));
    map.insert("name".to_string(), json!(name.qualified()));
    map.insert("local_name".to_string(), json!(name.local));
    map.insert("namespace".to_string(), json!(name.namespace.as_deref()));
    map.insert("span".to_string(), optional_range_json(span));
    map.insert("start_tag".to_string(), optional_range_json(start_tag));
    map.insert("end_tag".to_string(), optional_range_json(end_tag));
    map.insert("line".to_string(), json!(line));
    map.insert("column".to_string(), json!(column));
    map.insert("attributes".to_string(), Value::Array(attribute_json));
    elements.push(Value::Object(map));

    let children = document
        .child_elements(id)
        .map_err(|error| ToolError::from_doc_error(&error, Some(source)))?;
    for child in children {
        collect_spans(document, source, child, elements)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// xpath

fn tool_xpath(args: &Map<String, Value>) -> Result<Value, ToolError> {
    check_keys(args, &["xml", "expression", "namespaces", "allow_doctype"])?;
    let expression = require_string(args, "expression")?.to_string();
    let bindings = optional_string_map(args, "namespaces")?;
    let namespaces: HashMap<String, String> = bindings.into_iter().collect();
    let (document, _) = parse_xml(args, "xml")?;
    let value = xpath::evaluate(&document, &expression, &namespaces)
        .map_err(|error| ToolError::from_doc_error(&error, None))?;
    let result = xpath_json(&document, &value);
    let mut output = Map::new();
    output.insert("ok".to_string(), json!(true));
    output.insert("expression".to_string(), json!(expression));
    output.insert("result".to_string(), result);
    Ok(Value::Object(output))
}

fn xpath_json(document: &Document, value: &XPathValue) -> Value {
    match value {
        XPathValue::NodeSet(nodes) => Value::Array(
            nodes
                .iter()
                .map(|node| xpath_node_json(document, node))
                .collect(),
        ),
        XPathValue::Boolean(flag) => Value::Bool(*flag),
        XPathValue::Number(number) => xpath_number_json(*number),
        XPathValue::String(text) => Value::String(text.clone()),
    }
}

fn xpath_number_json(number: f64) -> Value {
    if number.is_nan() {
        return Value::String("NaN".to_string());
    }
    if number.is_infinite() {
        return Value::String(
            if number.is_sign_positive() {
                "Infinity"
            } else {
                "-Infinity"
            }
            .to_string(),
        );
    }
    const MAX_EXACT_INTEGER: f64 = 9_007_199_254_740_992.0;
    if number.fract() == 0.0 && number.abs() < MAX_EXACT_INTEGER {
        return Value::from(number as i64);
    }
    serde_json::Number::from_f64(number)
        .map(Value::Number)
        .unwrap_or(Value::Null)
}

fn xpath_node_json(document: &Document, node: &XPathNode) -> Value {
    let mut map = Map::new();
    map.insert("kind".to_string(), json!(xpath_node_kind(document, node)));
    map.insert("name".to_string(), json!(xpath_node_name(document, node)));
    map.insert("path".to_string(), json!(xpath_node_path(document, node)));
    map.insert(
        "value".to_string(),
        json!(node.value.clone().unwrap_or_default()),
    );
    let xml = match node.kind {
        XPathNodeKind::Attribute | XPathNodeKind::Namespace => None,
        _ => node.node.and_then(|id| document.to_xml_node(id).ok()),
    };
    map.insert("xml".to_string(), json!(xml));
    Value::Object(map)
}

fn xpath_node_kind(document: &Document, node: &XPathNode) -> &'static str {
    match node.kind {
        XPathNodeKind::Element => "element",
        XPathNodeKind::Attribute => "attribute",
        XPathNodeKind::Text => "text",
        XPathNodeKind::Namespace => "namespace",
        XPathNodeKind::Other => match node.node.and_then(|id| document.node_kind(id).ok()) {
            Some(crate::document::NodeKind::Comment) => "comment",
            Some(crate::document::NodeKind::ProcessingInstruction) => "processing-instruction",
            Some(crate::document::NodeKind::CData) => "cdata",
            Some(crate::document::NodeKind::Text) => "text",
            Some(crate::document::NodeKind::EntityReference) => "entity-reference",
            _ => "other",
        },
    }
}

fn xpath_node_name(document: &Document, node: &XPathNode) -> Option<String> {
    if let Some(name) = &node.name {
        return Some(name.clone());
    }
    match node.kind {
        XPathNodeKind::Element => node
            .node
            .and_then(|id| document.name(id).ok().map(|name| name.qualified())),
        _ => None,
    }
}

fn xpath_node_path(document: &Document, node: &XPathNode) -> Option<String> {
    match node.kind {
        XPathNodeKind::Attribute => {
            let owner = node.owner?;
            let owner_path = document_node_path(document, owner)?;
            let name = node.name.as_deref().unwrap_or("");
            Some(format!("{owner_path}/@{name}"))
        }
        XPathNodeKind::Namespace => {
            let owner = node.owner?;
            let owner_path = document_node_path(document, owner)?;
            let prefix = node.name.as_deref().unwrap_or("");
            Some(format!("{owner_path}/namespace::{prefix}"))
        }
        _ => document_node_path(document, node.node?),
    }
}

fn document_node_path(document: &Document, id: NodeId) -> Option<String> {
    let kind = document.node_kind(id).ok()?;
    match kind {
        crate::document::NodeKind::Element => document.node_path(id).ok(),
        crate::document::NodeKind::Text => {
            Some(format!("{}/text()", parent_element_path(document, id)?))
        }
        crate::document::NodeKind::CData => {
            Some(format!("{}/cdata()", parent_element_path(document, id)?))
        }
        crate::document::NodeKind::Comment => {
            Some(format!("{}/comment()", parent_element_path(document, id)?))
        }
        crate::document::NodeKind::ProcessingInstruction => Some(format!(
            "{}/processing-instruction()",
            parent_element_path(document, id)?
        )),
        crate::document::NodeKind::EntityReference => Some(format!(
            "{}/entity-reference()",
            parent_element_path(document, id)?
        )),
    }
}

fn parent_element_path(document: &Document, id: NodeId) -> Option<String> {
    let parent = document.parent(id).ok()??;
    document_node_path(document, parent)
}

// ---------------------------------------------------------------------------
// c14n

fn tool_c14n(args: &Map<String, Value>) -> Result<Value, ToolError> {
    check_keys(
        args,
        &[
            "xml",
            "with_comments",
            "exclusive",
            "inclusive_namespaces",
            "allow_doctype",
        ],
    )?;
    let with_comments = optional_bool(args, "with_comments", false)?;
    let exclusive = optional_bool(args, "exclusive", false)?;
    let inclusive_namespaces = optional_string_vec(args, "inclusive_namespaces")?;
    if !exclusive && !inclusive_namespaces.is_empty() {
        return Err(ToolError::invalid_arguments(
            "'inclusive_namespaces' requires exclusive=true",
        ));
    }
    let (document, _) = parse_xml(args, "xml")?;
    let canonical = if exclusive {
        c14n::canonicalize_exclusive(
            &document,
            &ExclusiveOptions {
                with_comments,
                inclusive_namespaces,
            },
        )
        .map_err(|error| ToolError::from_doc_error(&error, None))?
    } else {
        c14n::canonicalize(&document, &CanonicalizeOptions { with_comments })
            .map_err(|error| ToolError::from_doc_error(&error, None))?
    };
    let digest = sha256_hex(canonical.as_bytes());
    let mut result = Map::new();
    result.insert("ok".to_string(), json!(true));
    result.insert(
        "algorithm".to_string(),
        json!(if exclusive {
            "exclusive-c14n-1.0"
        } else {
            "c14n-1.0"
        }),
    );
    result.insert("with_comments".to_string(), json!(with_comments));
    result.insert("canonical".to_string(), json!(canonical));
    result.insert("digest".to_string(), json!(digest));
    Ok(Value::Object(result))
}

// ---------------------------------------------------------------------------
// xslt

fn tool_xslt(args: &Map<String, Value>) -> Result<Value, ToolError> {
    check_keys(args, &["xml", "stylesheet", "params", "allow_doctype"])?;
    let stylesheet = require_string(args, "stylesheet")?.to_string();
    let params = optional_string_map(args, "params")?;
    let (document, _) = parse_xml(args, "xml")?;
    let sheet = xslt::Stylesheet::compile(&stylesheet)
        .map_err(|error| ToolError::from_doc_error(&error, None).with_validator("xslt"))?;
    let output = if params.is_empty() {
        sheet.apply_to_string(&document)
    } else {
        let params: HashMap<String, String> = params.into_iter().collect();
        sheet.apply_to_string_with_params(&document, &params)
    }
    .map_err(|error| ToolError::from_doc_error(&error, None).with_validator("xslt"))?;
    let mut result = Map::new();
    result.insert("ok".to_string(), json!(true));
    result.insert("output".to_string(), json!(output));
    Ok(Value::Object(result))
}

// ---------------------------------------------------------------------------
// diff

struct ElementSnapshot {
    path: String,
    qualified_name: String,
    expanded_name: String,
    namespaces: BTreeMap<String, String>,
    attributes: BTreeMap<String, String>,
    text: String,
}

struct Change {
    op: &'static str,
    kind: &'static str,
    path: String,
    name: Option<String>,
    before: Option<String>,
    after: Option<String>,
}

impl Change {
    fn to_json(&self) -> Value {
        json!({
            "op": self.op,
            "kind": self.kind,
            "path": self.path,
            "name": self.name,
            "before": self.before,
            "after": self.after,
        })
    }
}

fn tool_diff(args: &Map<String, Value>) -> Result<Value, ToolError> {
    check_keys(args, &["left", "right", "allow_doctype"])?;
    let (left_doc, _) = parse_xml(args, "left")?;
    let (right_doc, _) = parse_xml(args, "right")?;
    let left = snapshot_document(&left_doc)?;
    let right = snapshot_document(&right_doc)?;
    let changes = diff_snapshots(&left, &right);
    let changes_json: Vec<Value> = changes.iter().map(Change::to_json).collect();
    let mut result = Map::new();
    result.insert("ok".to_string(), json!(true));
    result.insert("equal".to_string(), json!(changes.is_empty()));
    result.insert("changes".to_string(), Value::Array(changes_json));
    Ok(Value::Object(result))
}

fn snapshot_document(document: &Document) -> Result<Vec<ElementSnapshot>, ToolError> {
    let mut snapshots = Vec::new();
    let mut stack = vec![document.root()];
    while let Some(id) = stack.pop() {
        let path = document
            .node_path(id)
            .map_err(|error| ToolError::from_doc_error(&error, None))?;
        let qualified_name = document
            .name(id)
            .map_err(|error| ToolError::from_doc_error(&error, None))?
            .qualified();
        let expanded_name = document
            .expanded_name(id)
            .map_err(|error| ToolError::from_doc_error(&error, None))?;
        let mut namespaces = BTreeMap::new();
        for declaration in document
            .namespace_declarations(id)
            .map_err(|error| ToolError::from_doc_error(&error, None))?
        {
            namespaces.insert(declaration.prefix.unwrap_or_default(), declaration.uri);
        }
        let mut attributes = BTreeMap::new();
        for attribute in document
            .attributes(id)
            .map_err(|error| ToolError::from_doc_error(&error, None))?
        {
            attributes.insert(attribute.name.qualified(), attribute.value.clone());
        }
        let text = document
            .text(id)
            .map_err(|error| ToolError::from_doc_error(&error, None))?;
        snapshots.push(ElementSnapshot {
            path,
            qualified_name,
            expanded_name,
            namespaces,
            attributes,
            text,
        });
        let children = document
            .child_elements(id)
            .map_err(|error| ToolError::from_doc_error(&error, None))?;
        for child in children.into_iter().rev() {
            stack.push(child);
        }
    }
    Ok(snapshots)
}

fn diff_snapshots(left: &[ElementSnapshot], right: &[ElementSnapshot]) -> Vec<Change> {
    let right_by_path: HashMap<&str, &ElementSnapshot> =
        right.iter().map(|s| (s.path.as_str(), s)).collect();
    let left_by_path: HashMap<&str, &ElementSnapshot> =
        left.iter().map(|s| (s.path.as_str(), s)).collect();
    let mut changes = Vec::new();
    for before in left {
        match right_by_path.get(before.path.as_str()) {
            None => changes.push(Change {
                op: "removed",
                kind: "element",
                path: before.path.clone(),
                name: Some(before.qualified_name.clone()),
                before: None,
                after: None,
            }),
            Some(after) => diff_element(before, after, &mut changes),
        }
    }
    for after in right {
        if !left_by_path.contains_key(after.path.as_str()) {
            changes.push(Change {
                op: "added",
                kind: "element",
                path: after.path.clone(),
                name: Some(after.qualified_name.clone()),
                before: None,
                after: None,
            });
        }
    }
    changes
}

fn diff_element(before: &ElementSnapshot, after: &ElementSnapshot, changes: &mut Vec<Change>) {
    if before.expanded_name != after.expanded_name {
        changes.push(Change {
            op: "changed",
            kind: "name",
            path: before.path.clone(),
            name: None,
            before: Some(before.expanded_name.clone()),
            after: Some(after.expanded_name.clone()),
        });
    }
    let mut prefixes: BTreeSet<&str> = BTreeSet::new();
    prefixes.extend(before.namespaces.keys().map(String::as_str));
    prefixes.extend(after.namespaces.keys().map(String::as_str));
    for prefix in prefixes {
        let name = if prefix.is_empty() {
            None
        } else {
            Some(prefix.to_string())
        };
        match (before.namespaces.get(prefix), after.namespaces.get(prefix)) {
            (Some(left), Some(right)) if left != right => changes.push(Change {
                op: "changed",
                kind: "namespace",
                path: before.path.clone(),
                name,
                before: Some(left.clone()),
                after: Some(right.clone()),
            }),
            (Some(left), None) => changes.push(Change {
                op: "removed",
                kind: "namespace",
                path: before.path.clone(),
                name,
                before: Some(left.clone()),
                after: None,
            }),
            (None, Some(right)) => changes.push(Change {
                op: "added",
                kind: "namespace",
                path: before.path.clone(),
                name,
                before: None,
                after: Some(right.clone()),
            }),
            _ => {}
        }
    }
    let mut attribute_names: BTreeSet<&str> = BTreeSet::new();
    attribute_names.extend(before.attributes.keys().map(String::as_str));
    attribute_names.extend(after.attributes.keys().map(String::as_str));
    for name in attribute_names {
        match (before.attributes.get(name), after.attributes.get(name)) {
            (Some(left), Some(right)) if left != right => changes.push(Change {
                op: "changed",
                kind: "attribute",
                path: before.path.clone(),
                name: Some(name.to_string()),
                before: Some(left.clone()),
                after: Some(right.clone()),
            }),
            (Some(left), None) => changes.push(Change {
                op: "removed",
                kind: "attribute",
                path: before.path.clone(),
                name: Some(name.to_string()),
                before: Some(left.clone()),
                after: None,
            }),
            (None, Some(right)) => changes.push(Change {
                op: "added",
                kind: "attribute",
                path: before.path.clone(),
                name: Some(name.to_string()),
                before: None,
                after: Some(right.clone()),
            }),
            _ => {}
        }
    }
    if before.text != after.text {
        changes.push(Change {
            op: "changed",
            kind: "text",
            path: before.path.clone(),
            name: None,
            before: Some(before.text.clone()),
            after: Some(after.text.clone()),
        });
    }
}

// ---------------------------------------------------------------------------
// validate

enum SchemaSource {
    Inline(String),
    File(String),
}

fn load_schema_source(
    args: &Map<String, Value>,
    inline_key: &str,
    path_key: &str,
    validator: &str,
) -> Result<Option<SchemaSource>, ToolError> {
    let inline = optional_string(args, inline_key)?;
    let path = optional_string(args, path_key)?;
    match (inline, path) {
        (Some(_), Some(_)) => Err(ToolError::invalid_arguments(format!(
            "pass either '{inline_key}' or '{path_key}', not both"
        ))),
        (Some(text), None) => Ok(Some(SchemaSource::Inline(text.to_string()))),
        (None, Some(path)) => Ok(Some(SchemaSource::File(path.to_string()))),
        (None, None) => Ok(None),
    }
    .map_err(|error| error.with_validator(validator))
}

fn tool_validate(args: &Map<String, Value>) -> Result<Value, ToolError> {
    check_keys(
        args,
        &[
            "xml",
            "xsd",
            "xsd_path",
            "schema_version",
            "relaxng",
            "relaxng_path",
            "schematron",
            "schematron_path",
            "phase",
            "dtd",
            "dtd_path",
            "artifact_uri",
            "allow_doctype",
        ],
    )?;
    if args.contains_key("dtd") || args.contains_key("dtd_path") {
        return Err(ToolError::unsupported_validator(
            "dtd",
            "DTD validation is not supported by moxml-rs; validate with XSD, RELAX NG or \
             Schematron instead",
        ));
    }
    let xsd_source = load_schema_source(args, "xsd", "xsd_path", "xsd")?;
    let relaxng_source = load_schema_source(args, "relaxng", "relaxng_path", "relaxng")?;
    let schematron_source =
        load_schema_source(args, "schematron", "schematron_path", "schematron")?;
    if xsd_source.is_none() && relaxng_source.is_none() && schematron_source.is_none() {
        return Err(ToolError::invalid_arguments(
            "validate requires at least one schema: xsd/xsd_path, relaxng/relaxng_path or \
             schematron/schematron_path",
        ));
    }
    let phase = optional_string(args, "phase")?;
    if phase.is_some() && schematron_source.is_none() {
        return Err(ToolError::invalid_arguments(
            "'phase' requires a Schematron schema",
        ));
    }
    let schema_version = match optional_string(args, "schema_version")? {
        Some(value) => Some(
            SchemaVersion::parse(value)
                .map_err(|error| ToolError::invalid_arguments(error.to_string()))?,
        ),
        None => None,
    };
    if schema_version.is_some() && xsd_source.is_none() {
        return Err(ToolError::invalid_arguments(
            "'schema_version' requires an XSD schema",
        ));
    }
    let artifact_uri = optional_string(args, "artifact_uri")?.unwrap_or("input.xml");

    let xsd_schema = match &xsd_source {
        None => None,
        Some(SchemaSource::Inline(source)) => Some(
            xsd::Schema::compile_with_version(source.as_str(), schema_version.unwrap_or_default())
                .map_err(|error| {
                    ToolError::new(
                        "xsd_compile_error",
                        format!("cannot compile XSD schema: {error}"),
                    )
                    .with_validator("xsd")
                })?,
        ),
        Some(SchemaSource::File(path)) => Some(
            xsd::Schema::compile_file_with_version(
                path.as_str(),
                schema_version.unwrap_or_default(),
            )
            .map_err(|error| {
                ToolError::new(
                    "xsd_compile_error",
                    format!("cannot compile XSD schema '{path}': {error}"),
                )
                .with_validator("xsd")
            })?,
        ),
    };
    let relaxng_schema = match &relaxng_source {
        None => None,
        Some(SchemaSource::Inline(source)) => {
            Some(relaxng::Schema::compile(source.as_str()).map_err(|error| {
                ToolError::new(
                    "relaxng_compile_error",
                    format!("cannot compile RELAX NG schema: {error}"),
                )
                .with_validator("relaxng")
            })?)
        }
        Some(SchemaSource::File(path)) => Some(
            relaxng::Schema::compile_file(path.as_str()).map_err(|error| {
                ToolError::new(
                    "relaxng_compile_error",
                    format!("cannot compile RELAX NG schema '{path}': {error}"),
                )
                .with_validator("relaxng")
            })?,
        ),
    };
    let schematron_schema = match &schematron_source {
        None => None,
        Some(SchemaSource::Inline(source)) => Some(
            schematron::SchematronSchema::parse_str(source.as_str()).map_err(|error| {
                ToolError::new(
                    "schematron_compile_error",
                    format!("cannot compile Schematron schema: {error}"),
                )
                .with_validator("schematron")
            })?,
        ),
        Some(SchemaSource::File(path)) => Some(
            schematron::SchematronSchema::parse_file(path.as_str()).map_err(|error| {
                ToolError::new(
                    "schematron_compile_error",
                    format!("cannot compile Schematron schema '{path}': {error}"),
                )
                .with_validator("schematron")
            })?,
        ),
    };

    let (document, xml) = parse_xml(args, "xml")?;
    let source = xml.as_bytes();
    let mut findings: Vec<Value> = Vec::new();
    let mut validators: Vec<&'static str> = Vec::new();

    if let Some(schema) = &xsd_schema {
        validators.push("xsd");
        for error in schema.validate(&document) {
            let offset = error.span.as_ref().map(|span| span.start);
            let (computed_line, computed_column) =
                offset.map(|offset| line_column(source, offset)).unzip();
            let mut map = Map::new();
            map.insert("validator".to_string(), json!("xsd"));
            map.insert("code".to_string(), json!("xsd_validation_error"));
            map.insert("severity".to_string(), json!("error"));
            map.insert("failing".to_string(), json!(true));
            map.insert("message".to_string(), json!(error.message));
            map.insert("path".to_string(), json!(error.path));
            map.insert("line".to_string(), json!(error.line.or(computed_line)));
            map.insert(
                "column".to_string(),
                json!(error.column.or(computed_column)),
            );
            map.insert("offset".to_string(), json!(offset));
            if let Some(span) = &error.span {
                map.insert("span".to_string(), range_json(span));
            }
            findings.push(Value::Object(map));
        }
    }
    if let Some(schema) = &relaxng_schema {
        validators.push("relaxng");
        let errors = schema.validate_errors(&document).map_err(|error| {
            ToolError::from_doc_error(&error, Some(source)).with_validator("relaxng")
        })?;
        for error in errors {
            let located = error.line > 0;
            let line = if located {
                Some(error.line as usize)
            } else {
                None
            };
            let column = if located {
                Some(error.column.max(0) as usize)
            } else {
                None
            };
            let mut map = Map::new();
            map.insert("validator".to_string(), json!("relaxng"));
            map.insert("code".to_string(), json!("relaxng_validation_error"));
            map.insert("severity".to_string(), json!("error"));
            map.insert("failing".to_string(), json!(true));
            map.insert("message".to_string(), json!(error.message));
            map.insert("path".to_string(), json!(null));
            map.insert("line".to_string(), json!(line));
            map.insert("column".to_string(), json!(column));
            map.insert("offset".to_string(), json!(null));
            findings.push(Value::Object(map));
        }
    }
    if let Some(schema) = &schematron_schema {
        validators.push("schematron");
        let options = ValidateOptions {
            phase: phase.map(str::to_string),
        };
        let errors = schema
            .validate_with_options(&document, &options)
            .map_err(|error| {
                ToolError::from_doc_error(&error, Some(source)).with_validator("schematron")
            })?;
        for finding in errors {
            let is_assert = finding.is_assert();
            let offset = finding.location.span.as_ref().map(|span| span.start);
            let (computed_line, computed_column) =
                offset.map(|offset| line_column(source, offset)).unzip();
            let mut map = Map::new();
            map.insert("validator".to_string(), json!("schematron"));
            map.insert(
                "code".to_string(),
                json!(if is_assert {
                    "schematron_assert_failed"
                } else {
                    "schematron_report"
                }),
            );
            map.insert(
                "severity".to_string(),
                json!(if is_assert { "error" } else { "warning" }),
            );
            map.insert("failing".to_string(), json!(is_assert));
            map.insert("message".to_string(), json!(finding.message));
            map.insert("path".to_string(), json!(finding.location.path));
            map.insert(
                "line".to_string(),
                json!(finding.location.line.or(computed_line)),
            );
            map.insert(
                "column".to_string(),
                json!(finding.location.column.or(computed_column)),
            );
            map.insert("offset".to_string(), json!(offset));
            if let Some(span) = &finding.location.span {
                map.insert("span".to_string(), range_json(span));
            }
            if let Some(pattern) = finding.pattern_id {
                map.insert("pattern".to_string(), json!(pattern));
            }
            if let Some(rule) = finding.rule_id {
                map.insert("rule".to_string(), json!(rule));
            }
            if let Some(assertion) = finding.assertion_id {
                map.insert("assertion".to_string(), json!(assertion));
            }
            map.insert("test".to_string(), json!(finding.test));
            if let Some(role) = finding.role {
                map.insert("role".to_string(), json!(role));
            }
            if let Some(flag) = finding.flag {
                map.insert("flag".to_string(), json!(flag));
            }
            findings.push(Value::Object(map));
        }
    }

    sarif::sort_findings(&mut findings);
    let failing = findings
        .iter()
        .filter(|finding| finding.get("failing").and_then(Value::as_bool) == Some(true))
        .count();
    let valid = failing == 0;
    let reports = findings
        .iter()
        .filter(|finding| {
            finding.get("validator").and_then(Value::as_str) == Some("schematron")
                && finding.get("failing").and_then(Value::as_bool) == Some(false)
        })
        .count();
    let errors = findings
        .iter()
        .filter(|finding| finding.get("severity").and_then(Value::as_str) == Some("error"))
        .count();
    let warnings = findings
        .iter()
        .filter(|finding| finding.get("severity").and_then(Value::as_str) == Some("warning"))
        .count();
    let sarif_log = sarif::build_sarif(&findings, artifact_uri);

    let mut result = Map::new();
    result.insert("ok".to_string(), json!(true));
    result.insert("valid".to_string(), json!(valid));
    result.insert("validators".to_string(), json!(validators));
    result.insert(
        "summary".to_string(),
        json!({
            "valid": valid,
            "errors": errors,
            "warnings": warnings,
            "reports": reports,
            "total": findings.len(),
        }),
    );
    result.insert("findings".to_string(), Value::Array(findings));
    result.insert("sarif".to_string(), sarif_log);
    Ok(Value::Object(result))
}

// ---------------------------------------------------------------------------
// schema_oracle

fn tool_schema_oracle(args: &Map<String, Value>) -> Result<Value, ToolError> {
    check_keys(
        args,
        &["schema", "schema_path", "path", "element", "schema_type"],
    )?;
    let schema_type = optional_string(args, "schema_type")?.unwrap_or("xsd");
    if schema_type != "xsd" {
        return Err(ToolError::unsupported_validator(
            schema_type,
            format!(
                "schema_oracle supports XSD today; '{schema_type}' introspection is not \
                 implemented in moxml-rs"
            ),
        ));
    }
    let source = load_schema_source(args, "schema", "schema_path", "xsd")?
        .ok_or_else(|| ToolError::invalid_arguments("missing 'schema' or 'schema_path'"))?;
    let schema = match &source {
        SchemaSource::Inline(text) => xsd::Schema::compile(text.as_str()).map_err(|error| {
            ToolError::new(
                "xsd_compile_error",
                format!("cannot compile XSD schema: {error}"),
            )
            .with_validator("xsd")
        })?,
        SchemaSource::File(path) => xsd::Schema::compile_file(path.as_str()).map_err(|error| {
            ToolError::new(
                "xsd_compile_error",
                format!("cannot compile XSD schema '{path}': {error}"),
            )
            .with_validator("xsd")
        })?,
    };
    let path = optional_string(args, "path")?;
    let element = optional_string(args, "element")?;
    schema_oracle::evaluate(&schema, path, element)
}

// ---------------------------------------------------------------------------
// sign_xml / verify_signature

#[cfg(feature = "crypto")]
fn tool_sign_xml(args: &Map<String, Value>) -> Result<Value, ToolError> {
    check_keys(
        args,
        &[
            "xml",
            "key_pem",
            "signature_id",
            "reference_uri",
            "canonicalization_method",
            "signature_method",
            "digest_method",
            "transforms",
            "allow_doctype",
        ],
    )?;
    let key_pem = require_string(args, "key_pem")?;
    let key = Key::from_pem(key_pem).map_err(|error| ToolError::from_signature_error(&error))?;
    let mut options = SignOptions::default();
    if let Some(signature_id) = optional_string(args, "signature_id")? {
        options = options.signature_id(signature_id);
    }
    if let Some(reference_uri) = optional_string(args, "reference_uri")? {
        options = options.reference_uri(reference_uri);
    }
    if let Some(canonicalization_method) = optional_string(args, "canonicalization_method")? {
        options = options.canonicalization_method(canonicalization_method);
    }
    if let Some(signature_method) = optional_string(args, "signature_method")? {
        options = options.signature_method(signature_method);
    }
    if let Some(digest_method) = optional_string(args, "digest_method")? {
        options = options.digest_method(digest_method);
    }
    if args.contains_key("transforms") {
        options = options.transforms(optional_string_vec(args, "transforms")?);
    }
    let (mut document, _) = parse_xml(args, "xml")?;
    let signature = signature::sign_and_attach(&mut document, &key, &options)
        .map_err(|error| ToolError::from_signature_error(&error))?;
    let signed_xml = document
        .to_xml()
        .map_err(|error| ToolError::from_doc_error(&error, None))?;
    let mut summary = Map::new();
    summary.insert("id".to_string(), json!(signature.id));
    if let Some(signed_info) = &signature.signed_info {
        summary.insert(
            "canonicalization_method".to_string(),
            json!(signed_info
                .canonicalization_method
                .as_ref()
                .map(|method| method.algorithm.clone())),
        );
        summary.insert(
            "signature_method".to_string(),
            json!(signed_info
                .signature_method
                .as_ref()
                .map(|method| method.algorithm.clone())),
        );
        let references: Vec<Value> = signed_info
            .references
            .iter()
            .map(|reference| {
                json!({
                    "id": reference.id,
                    "uri": reference.uri,
                    "digest_method": reference
                        .digest_method
                        .as_ref()
                        .map(|method| method.algorithm.clone()),
                    "digest_value": reference.digest_value,
                })
            })
            .collect();
        summary.insert("references".to_string(), Value::Array(references));
    }
    let mut result = Map::new();
    result.insert("ok".to_string(), json!(true));
    result.insert("xml".to_string(), json!(signed_xml));
    result.insert("signature".to_string(), Value::Object(summary));
    Ok(Value::Object(result))
}

#[cfg(feature = "crypto")]
fn tool_verify_signature(args: &Map<String, Value>) -> Result<Value, ToolError> {
    check_keys(args, &["xml", "key_pem", "allow_doctype"])?;
    let key = match optional_string(args, "key_pem")? {
        Some(pem) => {
            Some(Key::from_pem(pem).map_err(|error| ToolError::from_signature_error(&error))?)
        }
        None => None,
    };
    let (document, _) = parse_xml(args, "xml")?;
    let verification = signature::verify(&document, key.as_ref())
        .map_err(|error| ToolError::from_signature_error(&error))?;
    let signature_count = verification.signature_count();
    let signatures: Vec<Value> = verification.results.iter().map(verification_json).collect();
    let mut error = Value::Null;
    if signature_count == 0 {
        error = json!({
            "code": "no_signature",
            "message": "no ds:Signature element found",
        });
    }
    let valid = signature_count > 0 && verification.is_valid();
    let failing = if valid || !error.is_null() {
        None
    } else {
        verification
            .results
            .iter()
            .find(|single| !single.is_valid())
    };
    if let Some(single) = failing {
        let message = match single.code {
            VerificationCode::KeyUnavailable => {
                "verification key unavailable: pass key_pem or embed KeyInfo in the signature"
                    .to_string()
            }
            VerificationCode::MalformedSignature => {
                "signature verification failed: incomplete signature data".to_string()
            }
            VerificationCode::InvalidSignature => {
                "signature verification failed: signature value does not verify".to_string()
            }
            VerificationCode::DigestMismatch => {
                "signature verification failed: reference digest mismatch".to_string()
            }
            VerificationCode::MissingReference => {
                "signature verification failed: no reference to verify".to_string()
            }
            VerificationCode::ReferenceNotFound => {
                "signature verification failed: reference does not resolve".to_string()
            }
            VerificationCode::AmbiguousId => {
                "signature verification failed: reference Id is ambiguous".to_string()
            }
            VerificationCode::UnsupportedTransform => {
                "signature verification failed: unsupported transform".to_string()
            }
            VerificationCode::UnsupportedAlgorithm => {
                "signature verification failed: unsupported algorithm".to_string()
            }
            VerificationCode::PartialCoverage => {
                "signature verification failed: signature does not cover the document root"
                    .to_string()
            }
            VerificationCode::Valid | VerificationCode::Other => single
                .error
                .as_ref()
                .map(|error| error.to_string())
                .unwrap_or_else(|| "signature verification failed".to_string()),
        };
        error = json!({"code": single.code.as_str(), "message": message});
    }
    let mut result = Map::new();
    result.insert("ok".to_string(), json!(true));
    result.insert("valid".to_string(), json!(valid));
    result.insert("signature_count".to_string(), json!(signature_count));
    result.insert("error".to_string(), error);
    result.insert("signatures".to_string(), Value::Array(signatures));
    Ok(Value::Object(result))
}

#[cfg(feature = "crypto")]
fn verification_json(single: &signature::SingleVerificationResult) -> Value {
    let references: Vec<Value> = single
        .references
        .iter()
        .map(|reference| {
            json!({
                "uri": reference.uri,
                "digest_method": reference.digest_method,
                "expected": reference.expected,
                "computed": reference.computed,
                "valid": reference.is_valid(),
            })
        })
        .collect();
    let mut map = Map::new();
    map.insert("signature_id".to_string(), json!(single.signature_id));
    map.insert("valid".to_string(), json!(single.is_valid()));
    map.insert("signature_valid".to_string(), json!(single.signature_valid));
    map.insert("code".to_string(), json!(single.code.as_str()));
    map.insert(
        "coverage".to_string(),
        json!({
            "covers_root": single.coverage.covers_root,
            "unsigned_elements": single.coverage.unsigned_elements,
        }),
    );
    map.insert(
        "error".to_string(),
        json!(single.error.as_ref().map(|error| error.to_string())),
    );
    map.insert("references".to_string(), Value::Array(references));
    Value::Object(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_names_are_sorted_and_unique() {
        let mut sorted = TOOL_NAMES.to_vec();
        sorted.sort_unstable();
        assert_eq!(TOOL_NAMES, sorted.as_slice());
        let unique: BTreeSet<&&str> = TOOL_NAMES.iter().collect();
        assert_eq!(unique.len(), TOOL_NAMES.len());
        assert_eq!(list().len(), TOOL_NAMES.len());
    }

    #[test]
    fn unknown_argument_is_rejected_with_stable_code() {
        let error = call("parse", &json!({"xml": "<a/>", "bogus": 1})).unwrap_err();
        assert_eq!(error.code, "invalid_arguments");
        assert!(error.message.contains("bogus"));
    }

    #[test]
    fn xxe_is_refused_by_default_and_even_with_doctype_opt_in() {
        let xml =
            r#"<!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>"#;
        let default = call("parse", &json!({"xml": xml})).unwrap_err();
        assert_eq!(default.code, "doctype_forbidden");
        let opted = call("parse", &json!({"xml": xml, "allow_doctype": true})).unwrap_err();
        assert_eq!(opted.code, "external_entity");
    }
}
