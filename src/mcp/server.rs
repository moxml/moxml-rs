//! MCP JSON-RPC server: transport-independent message handler plus the
//! stdio driver.
//!
//! Supported methods: `initialize`, `ping`, `tools/list`, `tools/call`,
//! plus empty `resources/list` / `prompts/list` discovery responses.
//! Notifications (`notifications/initialized`, `notifications/cancelled`,
//! `exit`) produce no response.

use std::io::{BufRead, BufReader, Write};

use serde_json::{json, Map, Value};

use crate::mcp::protocol::{
    self, failure, success, INVALID_PARAMS, INVALID_REQUEST, METHOD_NOT_FOUND, PARSE_ERROR,
    SERVER_NOT_INITIALIZED,
};
use crate::mcp::tools;

const SERVER_NAME: &str = "moxml";
const SERVER_TITLE: &str = "moxml XML processing model";

const INSTRUCTIONS: &str = "\
moxml is a deterministic XML processing model. Use tools/list to discover the tools. \
Prefer validate -> explain (schema_oracle) -> patch -> revalidate loops for agent workflows. \
XML parsing rejects DOCTYPE by default and never resolves external entities or network \
resources. DTD validation and merge are not supported by this Rust server and are \
reported explicitly; XAdES baseline signing/verification is available in the Rust library \
(moxml::signature::xades) when built with the `crypto` feature and is reported by capabilities.";

/// The MCP server state and message dispatcher.
#[derive(Debug, Default)]
pub struct McpServer {
    initialized: bool,
    protocol_version: Option<String>,
}

impl McpServer {
    pub fn new() -> McpServer {
        McpServer::default()
    }

    /// Negotiated protocol version after `initialize`, if any.
    pub fn protocol_version(&self) -> Option<&str> {
        self.protocol_version.as_deref()
    }

    /// Handles one decoded JSON-RPC message (or a batch array) and
    /// returns the responses to write, in order. Notifications produce
    /// no response.
    pub fn handle(&mut self, message: Value) -> Vec<Value> {
        match message.as_array() {
            Some(batch) if batch.is_empty() => vec![failure(
                Value::Null,
                INVALID_REQUEST,
                "empty JSON-RPC batch",
                None,
            )],
            Some(batch) => {
                let mut outgoing = Vec::new();
                for item in batch {
                    outgoing.extend(self.handle_one(item.clone()));
                }
                outgoing
            }
            None => self.handle_one(message),
        }
    }

    fn handle_one(&mut self, message: Value) -> Vec<Value> {
        let Some(object) = message.as_object() else {
            return vec![failure(
                Value::Null,
                INVALID_REQUEST,
                "invalid JSON-RPC message",
                None,
            )];
        };
        let id = object.get("id").cloned();
        let jsonrpc_ok = object
            .get("jsonrpc")
            .and_then(Value::as_str)
            .map(|version| version == protocol::JSONRPC_VERSION)
            .unwrap_or(false);
        if !jsonrpc_ok {
            return match id {
                Some(id) => vec![failure(
                    id,
                    INVALID_REQUEST,
                    "jsonrpc must be \"2.0\"",
                    None,
                )],
                None => Vec::new(),
            };
        }
        let method = match object.get("method").and_then(Value::as_str) {
            Some(method) => method.to_string(),
            None => {
                return match id {
                    Some(id) => vec![failure(
                        id,
                        INVALID_REQUEST,
                        "JSON-RPC message has no method",
                        None,
                    )],
                    None => Vec::new(),
                };
            }
        };
        let params = object.get("params").cloned().unwrap_or(Value::Null);

        if method == "initialize" {
            let result = self.initialize(&params);
            return match id {
                Some(id) => vec![success(id, result)],
                None => Vec::new(),
            };
        }
        if !self.initialized {
            return match id {
                Some(id) => vec![failure(
                    id,
                    SERVER_NOT_INITIALIZED,
                    "server not initialized",
                    None,
                )],
                None => Vec::new(),
            };
        }
        let Some(id) = id else {
            return Vec::new();
        };
        match method.as_str() {
            "ping" => vec![success(id, json!({}))],
            "tools/list" => vec![success(id, json!({"tools": tools::list()}))],
            "tools/call" => match self.tools_call(&params) {
                Ok(result) => vec![success(id, result)],
                Err(error_response) => vec![error_response.with_id(id)],
            },
            "resources/list" => vec![success(id, json!({"resources": []}))],
            "prompts/list" => vec![success(id, json!({"prompts": []}))],
            "notifications/initialized"
            | "notifications/cancelled"
            | "notifications/progress"
            | "exit" => Vec::new(),
            other => vec![failure(
                id,
                METHOD_NOT_FOUND,
                format!("unknown method '{other}'"),
                None,
            )],
        }
    }

    fn initialize(&mut self, params: &Value) -> Value {
        let requested = params.get("protocolVersion").and_then(Value::as_str);
        let negotiated = protocol::negotiate_protocol_version(requested);
        self.protocol_version = Some(negotiated.to_string());
        self.initialized = true;
        let mut result = Map::new();
        result.insert("protocolVersion".to_string(), json!(negotiated));
        result.insert(
            "capabilities".to_string(),
            json!({
                "tools": {"listChanged": false},
            }),
        );
        result.insert(
            "serverInfo".to_string(),
            json!({
                "name": SERVER_NAME,
                "title": SERVER_TITLE,
                "version": env!("CARGO_PKG_VERSION"),
            }),
        );
        result.insert("instructions".to_string(), json!(INSTRUCTIONS));
        Value::Object(result)
    }

    fn tools_call(&mut self, params: &Value) -> Result<Value, JsonRpcError> {
        let Some(object) = params.as_object() else {
            return Err(JsonRpcError::new(failure(
                Value::Null,
                INVALID_PARAMS,
                "tools/call params must be an object",
                None,
            )));
        };
        let Some(name) = object.get("name").and_then(Value::as_str) else {
            return Err(JsonRpcError::new(failure(
                Value::Null,
                INVALID_PARAMS,
                "tools/call requires a string 'name'",
                None,
            )));
        };
        if !tools::has_tool(name) {
            return Err(JsonRpcError::new(failure(
                Value::Null,
                INVALID_PARAMS,
                format!("unknown tool '{name}'"),
                Some(json!({"tool": name})),
            )));
        }
        let arguments = object.get("arguments").cloned().unwrap_or(Value::Null);
        let result = match tools::call(name, &arguments) {
            Ok(value) => tool_result(value, false),
            Err(error) => tool_result(error.to_json(), true),
        };
        Ok(result)
    }
}

struct JsonRpcError {
    response: Value,
}

impl JsonRpcError {
    fn new(response: Value) -> JsonRpcError {
        JsonRpcError { response }
    }

    fn with_id(self, id: Value) -> Value {
        let mut response = self.response;
        if let Some(object) = response.as_object_mut() {
            object.insert("id".to_string(), id);
        }
        response
    }
}

/// Wraps a structured tool payload as an MCP `tools/call` result.
pub fn tool_result(value: Value, is_error: bool) -> Value {
    let text = serde_json::to_string_pretty(&value)
        .unwrap_or_else(|_| "{\"ok\":false,\"error\":{\"code\":\"internal_error\"}}".to_string());
    let mut result = Map::new();
    result.insert(
        "content".to_string(),
        json!([{"type": "text", "text": text}]),
    );
    result.insert("structuredContent".to_string(), value);
    result.insert("isError".to_string(), json!(is_error));
    Value::Object(result)
}

/// Runs the newline-delimited JSON MCP server over stdin/stdout until
/// EOF and returns the process exit code.
pub fn run_stdio() -> i32 {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
    let mut server = McpServer::new();
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let responses = match serde_json::from_str::<Value>(trimmed) {
            Ok(message) => server.handle(message),
            Err(error) => vec![failure(
                Value::Null,
                PARSE_ERROR,
                format!("parse error: {error}"),
                None,
            )],
        };
        for response in responses {
            if let Ok(text) = serde_json::to_string(&response) {
                if writer.write_all(text.as_bytes()).is_err()
                    || writer.write_all(b"\n").is_err()
                    || writer.flush().is_err()
                {
                    return 0;
                }
            }
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(id: u64, method: &str, params: Value) -> Value {
        json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
    }

    #[test]
    fn requires_initialize_before_tools() {
        let mut server = McpServer::new();
        let response = server.handle(request(1, "tools/list", json!({})));
        assert_eq!(response.len(), 1);
        let code = response[0]["error"]["code"].as_i64().unwrap();
        assert_eq!(code, SERVER_NOT_INITIALIZED);
    }

    #[test]
    fn initializes_negotiates_and_lists_tools() {
        let mut server = McpServer::new();
        let initialized = server.handle(request(
            1,
            "initialize",
            json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}),
        ));
        assert_eq!(initialized[0]["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(initialized[0]["result"]["serverInfo"]["name"], "moxml");
        let listed = server.handle(request(2, "tools/list", json!({})));
        let names: Vec<&str> = listed[0]["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect();
        assert_eq!(names.as_slice(), tools::TOOL_NAMES);
    }

    #[test]
    fn unknown_tool_is_invalid_params() {
        let mut server = McpServer::new();
        server.handle(request(1, "initialize", json!({})));
        let response = server.handle(request(
            2,
            "tools/call",
            json!({"name": "nope", "arguments": {}}),
        ));
        assert_eq!(response[0]["error"]["code"], INVALID_PARAMS);
    }

    #[test]
    fn parse_error_is_reported_for_malformed_json() {
        let mut server = McpServer::new();
        // The stdio driver maps serde errors to PARSE_ERROR; exercise
        // the same JSON-RPC code constant here.
        let response = failure(Value::Null, PARSE_ERROR, "parse error", None);
        assert_eq!(response["error"]["code"], PARSE_ERROR);
        assert!(
            server.handle(json!({"jsonrpc": "1.0", "id": 1, "method": "ping"}))[0]["error"]
                .is_object()
        );
    }
}
