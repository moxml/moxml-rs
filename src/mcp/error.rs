//! Stable, structured tool errors for the MCP surface.
//!
//! Every failure carries a machine-readable `code`; parse failures also
//! carry byte offset plus 1-based line/column when the source is known.
//! The JSON shape is part of the tool contract:
//! `{"ok": false, "error": {"code": "...", "message": "..."}}`.

use serde_json::{json, Value};

use crate::document::Error as DocError;
#[cfg(feature = "crypto")]
use crate::signature::SignatureError;

/// A tool-level error surfaced as an MCP `isError: true` result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolError {
    pub code: &'static str,
    pub message: String,
    pub line: Option<u32>,
    pub column: Option<u32>,
    pub offset: Option<u32>,
    pub path: Option<Box<str>>,
    pub validator: Option<Box<str>>,
}

impl ToolError {
    pub fn new(code: &'static str, message: impl Into<String>) -> ToolError {
        ToolError {
            code,
            message: message.into(),
            line: None,
            column: None,
            offset: None,
            path: None,
            validator: None,
        }
    }

    pub fn invalid_arguments(message: impl Into<String>) -> ToolError {
        ToolError::new("invalid_arguments", message)
    }

    pub fn unsupported_validator(validator: &str, message: impl Into<String>) -> ToolError {
        ToolError {
            validator: Some(Box::<str>::from(validator)),
            ..ToolError::new("unsupported_validator", message)
        }
    }

    pub fn with_validator(mut self, validator: &str) -> ToolError {
        self.validator = Some(Box::<str>::from(validator));
        self
    }

    pub fn with_path(mut self, path: impl Into<String>) -> ToolError {
        self.path = Some(path.into().into_boxed_str());
        self
    }

    pub fn with_offset(mut self, source: &[u8], offset: usize) -> ToolError {
        let (line, column) = crate::document::line_column(source, offset);
        self.offset = Some(offset as u32);
        self.line = Some(line as u32);
        self.column = Some(column as u32);
        self
    }

    /// The structured error object without the outer `ok` marker.
    pub fn error_json(&self) -> Value {
        let mut error = serde_json::Map::new();
        error.insert("code".to_string(), json!(self.code));
        error.insert("message".to_string(), json!(self.message));
        if let Some(line) = self.line {
            error.insert("line".to_string(), json!(line));
        }
        if let Some(column) = self.column {
            error.insert("column".to_string(), json!(column));
        }
        if let Some(offset) = self.offset {
            error.insert("offset".to_string(), json!(offset));
        }
        if let Some(path) = &self.path {
            error.insert("path".to_string(), json!(path.as_ref()));
        }
        if let Some(validator) = &self.validator {
            error.insert("validator".to_string(), json!(validator.as_ref()));
        }
        Value::Object(error)
    }

    /// The full structured tool result for an error.
    pub fn to_json(&self) -> Value {
        let mut value = serde_json::Map::new();
        value.insert("ok".to_string(), json!(false));
        value.insert("error".to_string(), self.error_json());
        Value::Object(value)
    }

    /// Maps a document/parser error onto the stable tool error taxonomy.
    pub fn from_doc_error(error: &DocError, source: Option<&[u8]>) -> ToolError {
        let (code, message) = match error {
            DocError::Malformed { .. } => ("malformed_xml", error.to_string()),
            DocError::Encoding => ("invalid_encoding", error.to_string()),
            DocError::DoctypeForbidden => ("doctype_forbidden", error.to_string()),
            DocError::ExternalEntity => ("external_entity", error.to_string()),
            DocError::EntityLimit => ("entity_limit", error.to_string()),
            DocError::UndefinedEntity(_) => ("undefined_entity", error.to_string()),
            DocError::DepthLimit => ("depth_limit", error.to_string()),
            DocError::UnboundPrefix(_) => ("unbound_prefix", error.to_string()),
            DocError::DuplicateAttribute(_) => ("duplicate_attribute", error.to_string()),
            DocError::InvalidName(_) => ("invalid_name", error.to_string()),
            DocError::InvalidContent(_) => ("invalid_content", error.to_string()),
            DocError::InvalidNode => ("invalid_node", error.to_string()),
            DocError::XPath(_) => ("xpath_error", error.to_string()),
            DocError::Css(_) => ("css_error", error.to_string()),
            DocError::Xslt(_) => ("xslt_error", error.to_string()),
            DocError::RelaxNg(_) => ("relaxng_error", error.to_string()),
            DocError::Schematron(_) => ("schematron_error", error.to_string()),
            DocError::Engine(_) => ("engine_error", error.to_string()),
            DocError::Catalog(_) => ("catalog_error", error.to_string()),
            DocError::XInclude(_) => ("xinclude_error", error.to_string()),
        };
        let mut tool_error = ToolError::new(code, message);
        if let (Some(at), Some(source)) = (error.offset(), source) {
            tool_error = tool_error.with_offset(source, at);
        }
        tool_error
    }

    /// Maps an XML Signature error onto the stable tool error taxonomy.
    #[cfg(feature = "crypto")]
    pub fn from_signature_error(error: &SignatureError) -> ToolError {
        let code = match error {
            SignatureError::UnknownAlgorithm { .. } => "unknown_algorithm",
            SignatureError::Signing(_) => "signing_error",
            SignatureError::Verification(_) => "signature_verification_error",
            SignatureError::Transform(_) => "signature_transform_error",
            SignatureError::Canonicalization(_) => "canonicalization_error",
            SignatureError::Malformed(_) => "malformed_signature",
            SignatureError::Key(_) => "key_error",
            SignatureError::Unsupported(_) | SignatureError::UnsupportedTransform(_) => {
                "unsupported_signature_feature"
            }
            SignatureError::ReferenceNotFound(_) => "reference_not_found",
            SignatureError::AmbiguousId(_) => "ambiguous_id",
            SignatureError::Document(_) => "document_error",
        };
        ToolError::new(code, error.to_string())
    }
}

impl std::fmt::Display for ToolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ToolError {}
