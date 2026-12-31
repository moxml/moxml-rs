//! MCP JSON-RPC 2.0 plumbing and protocol-version negotiation.
//!
//! The stdio transport uses newline-delimited JSON: one JSON-RPC
//! message per line, UTF-8, no embedded newlines.

use serde_json::{json, Map, Value};

pub const JSONRPC_VERSION: &str = "2.0";

pub const PARSE_ERROR: i64 = -32700;
pub const INVALID_REQUEST: i64 = -32600;
pub const METHOD_NOT_FOUND: i64 = -32601;
pub const INVALID_PARAMS: i64 = -32602;
pub const SERVER_NOT_INITIALIZED: i64 = -32002;

/// MCP protocol revisions this server can speak, newest first. The
/// server echoes the client's requested revision when it is in this
/// list and otherwise answers its own newest supported revision.
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] =
    &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// Selects the protocol revision to return from `initialize`.
pub fn negotiate_protocol_version(requested: Option<&str>) -> &'static str {
    if let Some(requested) = requested {
        if let Some(supported) = SUPPORTED_PROTOCOL_VERSIONS
            .iter()
            .find(|version| **version == requested)
        {
            return supported;
        }
    }
    SUPPORTED_PROTOCOL_VERSIONS[0]
}

/// A JSON-RPC success response.
pub fn success(id: Value, result: Value) -> Value {
    let mut message = Map::new();
    message.insert("jsonrpc".to_string(), json!(JSONRPC_VERSION));
    message.insert("id".to_string(), id);
    message.insert("result".to_string(), result);
    Value::Object(message)
}

/// A JSON-RPC error response.
pub fn failure(id: Value, code: i64, message: impl Into<String>, data: Option<Value>) -> Value {
    let mut error = Map::new();
    error.insert("code".to_string(), json!(code));
    error.insert("message".to_string(), json!(message.into()));
    if let Some(data) = data {
        error.insert("data".to_string(), data);
    }
    let mut response = Map::new();
    response.insert("jsonrpc".to_string(), json!(JSONRPC_VERSION));
    response.insert("id".to_string(), id);
    response.insert("error".to_string(), Value::Object(error));
    Value::Object(response)
}
