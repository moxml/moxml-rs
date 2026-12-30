//! The schema-aware XML Language Server.
//!
//! [`Server`] is a pure message handler: feed it decoded JSON-RPC
//! messages with [`Server::handle`] and it returns the messages to
//! send back. [`crate::lsp::run_stdio`] drives it over stdin/stdout.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::document::{Document, Error as DocError, NodeId, ParserPolicy};
use crate::formatter;
use crate::lsp::catalog::{file_uri_to_path, Catalog};
use crate::lsp::config::Settings;
use crate::lsp::protocol;
use crate::lsp::scan::{self, CursorContext, Token};
use crate::lsp::schema::{
    discover_schema_refs, discover_schema_refs_from_locations, schema_locations, CompiledSchema,
    SchemaRef, SchemaRegistry,
};
use crate::lsp::text;
use crate::relaxng;
use crate::schematron;
use crate::xsd;

const KIND_ELEMENT: u32 = 7;
const KIND_ATTRIBUTE: u32 = 10;
const KIND_ENUM: u32 = 20;
const SYMBOL_ELEMENT: u32 = 19;

const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

struct DocumentState {
    version: Option<i64>,
    text: String,
    path: Option<PathBuf>,
}

/// The language server state and message dispatcher.
pub struct Server {
    initialized: bool,
    shutdown_requested: bool,
    exit_code: Option<i32>,
    documents: BTreeMap<String, DocumentState>,
    settings: Settings,
    workspace_roots: Vec<PathBuf>,
    catalogs: Vec<Catalog>,
    registry: SchemaRegistry,
}

impl Default for Server {
    fn default() -> Self {
        Server::new()
    }
}

impl Server {
    pub fn new() -> Server {
        Server {
            initialized: false,
            shutdown_requested: false,
            exit_code: None,
            documents: BTreeMap::new(),
            settings: Settings::default(),
            workspace_roots: Vec::new(),
            catalogs: Vec::new(),
            registry: SchemaRegistry::new(),
        }
    }

    /// The process exit code requested by an `exit` notification, once
    /// received.
    pub fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }

    /// Whether a `shutdown` request has been received.
    pub fn is_shutdown_requested(&self) -> bool {
        self.shutdown_requested
    }

    /// Handles one decoded JSON-RPC message and returns the messages to
    /// write to the client, in order.
    pub fn handle(&mut self, message: Value) -> Vec<Value> {
        let mut outgoing: Vec<Value> = Vec::new();
        let Some(object) = message.as_object() else {
            outgoing.push(protocol::failure(
                Value::Null,
                protocol::INVALID_REQUEST,
                "invalid JSON-RPC message",
            ));
            return outgoing;
        };
        let Some(method) = object
            .get("method")
            .and_then(Value::as_str)
            .map(str::to_string)
        else {
            if let Some(id) = object.get("id") {
                outgoing.push(protocol::failure(
                    id.clone(),
                    protocol::INVALID_REQUEST,
                    "JSON-RPC message has no method",
                ));
            }
            return outgoing;
        };
        let id = object.get("id").cloned();
        let params = object.get("params").cloned().unwrap_or(Value::Null);

        if method == "exit" {
            self.exit_code = Some(if self.shutdown_requested { 0 } else { 1 });
            return outgoing;
        }
        if !self.initialized && method != "initialize" {
            if let Some(id) = id {
                outgoing.push(protocol::failure(
                    id,
                    protocol::SERVER_NOT_INITIALIZED,
                    "server not initialized",
                ));
            }
            return outgoing;
        }
        if self.shutdown_requested {
            if let Some(id) = id {
                outgoing.push(protocol::failure(
                    id,
                    protocol::INVALID_REQUEST,
                    "server is shutting down",
                ));
            }
            return outgoing;
        }

        match method.as_str() {
            "initialize" => {
                let result = self.initialize(&params);
                reply(&mut outgoing, id, Ok(result));
            }
            "initialized" => {}
            "shutdown" => {
                self.shutdown_requested = true;
                reply(&mut outgoing, id, Ok(Value::Null));
            }
            "textDocument/didOpen" => outgoing.extend(self.did_open(&params)),
            "textDocument/didChange" => outgoing.extend(self.did_change(&params)),
            "textDocument/didClose" => outgoing.extend(self.did_close(&params)),
            "textDocument/didSave" => outgoing.extend(self.did_save(&params)),
            "workspace/didChangeConfiguration" => {
                outgoing.extend(self.did_change_configuration(&params));
            }
            "textDocument/completion" => {
                let result = self.completion(&params);
                reply(&mut outgoing, id, Ok(result));
            }
            "textDocument/hover" => {
                let result = self.hover(&params);
                reply(&mut outgoing, id, Ok(result));
            }
            "textDocument/documentSymbol" => {
                let result = self.document_symbol(&params);
                reply(&mut outgoing, id, Ok(result));
            }
            "textDocument/foldingRange" => {
                let result = self.folding_range(&params);
                reply(&mut outgoing, id, Ok(result));
            }
            "textDocument/formatting" => {
                let result = self.formatting(&params);
                reply(&mut outgoing, id, Ok(result));
            }
            "textDocument/codeAction" => {
                let result = self.code_action(&params);
                reply(&mut outgoing, id, Ok(result));
            }
            "$/cancelRequest" | "textDocument/willSave" => {}
            other => {
                if let Some(id) = id {
                    outgoing.push(protocol::failure(
                        id,
                        protocol::METHOD_NOT_FOUND,
                        format!("method not found: {other}"),
                    ));
                }
            }
        }
        outgoing
    }

    fn initialize(&mut self, params: &Value) -> Value {
        self.initialized = true;
        let mut roots: Vec<PathBuf> = Vec::new();
        if let Some(folders) = params.get("workspaceFolders").and_then(Value::as_array) {
            for folder in folders {
                if let Some(uri) = folder.get("uri").and_then(Value::as_str) {
                    if let Some(path) = file_uri_to_path(uri) {
                        roots.push(path);
                    }
                }
            }
        }
        if roots.is_empty() {
            if let Some(uri) = params.get("rootUri").and_then(Value::as_str) {
                if let Some(path) = file_uri_to_path(uri) {
                    roots.push(path);
                }
            } else if let Some(path) = params.get("rootPath").and_then(Value::as_str) {
                roots.push(PathBuf::from(path));
            }
        }
        self.workspace_roots = roots;
        if let Some(options) = params.get("initializationOptions") {
            self.apply_settings(options);
        }
        json!({
            "capabilities": {
                "textDocumentSync": {
                    "openClose": true,
                    "change": 1,
                    "save": { "includeText": false }
                },
                "completionProvider": {
                    "triggerCharacters": ["<", " ", "/", ":", "=", "\"", "-"],
                    "resolveProvider": false
                },
                "hoverProvider": true,
                "documentSymbolProvider": true,
                "foldingRangeProvider": true,
                "documentFormattingProvider": true,
                "codeActionProvider": { "codeActionKinds": ["quickfix"] }
            },
            "serverInfo": { "name": "moxml-lsp", "version": SERVER_VERSION }
        })
    }

    fn apply_settings(&mut self, value: &Value) {
        self.settings = Settings::from_value(value);
        self.catalogs.clear();
        let base = self.workspace_roots.first().cloned();
        for catalog_path in &self.settings.catalogs {
            let resolved = if catalog_path.is_absolute() {
                catalog_path.clone()
            } else if let Some(base) = &base {
                base.join(catalog_path)
            } else {
                catalog_path.clone()
            };
            match Catalog::load(&resolved) {
                Ok(catalog) => self.catalogs.push(catalog),
                Err(error) => eprintln!("moxml lsp: {error}"),
            }
        }
        self.registry.clear();
    }

    // ---- document lifecycle ------------------------------------------

    fn did_open(&mut self, params: &Value) -> Vec<Value> {
        let Some(document) = params.get("textDocument") else {
            return Vec::new();
        };
        let Some(uri) = document.get("uri").and_then(Value::as_str) else {
            return Vec::new();
        };
        let state = DocumentState {
            version: document.get("version").and_then(Value::as_i64),
            text: document
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            path: file_uri_to_path(uri),
        };
        self.documents.insert(uri.to_string(), state);
        self.publish_for(uri)
    }

    fn did_change(&mut self, params: &Value) -> Vec<Value> {
        let Some(uri) = params
            .pointer("/textDocument/uri")
            .and_then(Value::as_str)
            .map(str::to_string)
        else {
            return Vec::new();
        };
        let version = params
            .pointer("/textDocument/version")
            .and_then(Value::as_i64);
        let Some(state) = self.documents.get_mut(&uri) else {
            return Vec::new();
        };
        if let Some(changes) = params.get("contentChanges").and_then(Value::as_array) {
            for change in changes {
                let new_text = change
                    .get("text")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if let Some(range) = change.get("range") {
                    let start = range_offset(&state.text, range.get("start"));
                    let end = range_offset(&state.text, range.get("end"));
                    let start = start.min(state.text.len());
                    let end = end.min(state.text.len());
                    if start <= end
                        && state.text.is_char_boundary(start)
                        && state.text.is_char_boundary(end)
                    {
                        state.text.replace_range(start..end, new_text);
                    }
                } else {
                    state.text = new_text.to_string();
                }
            }
        }
        if let Some(version) = version {
            state.version = Some(version);
        }
        self.publish_for(&uri)
    }

    fn did_close(&mut self, params: &Value) -> Vec<Value> {
        let Some(uri) = params
            .pointer("/textDocument/uri")
            .and_then(Value::as_str)
            .map(str::to_string)
        else {
            return Vec::new();
        };
        self.documents.remove(&uri);
        vec![protocol::notification(
            "textDocument/publishDiagnostics",
            json!({ "uri": uri, "diagnostics": [] }),
        )]
    }

    fn did_save(&mut self, params: &Value) -> Vec<Value> {
        let Some(uri) = params
            .pointer("/textDocument/uri")
            .and_then(Value::as_str)
            .map(str::to_string)
        else {
            return Vec::new();
        };
        if let Some(new_text) = params.get("text").and_then(Value::as_str) {
            if let Some(state) = self.documents.get_mut(&uri) {
                state.text = new_text.to_string();
            }
        }
        self.publish_for(&uri)
    }

    fn did_change_configuration(&mut self, params: &Value) -> Vec<Value> {
        let settings = params.get("settings").cloned().unwrap_or(Value::Null);
        self.apply_settings(&settings);
        let uris: Vec<String> = self.documents.keys().cloned().collect();
        let mut outgoing = Vec::new();
        for uri in uris {
            outgoing.extend(self.publish_for(&uri));
        }
        outgoing
    }

    fn publish_for(&mut self, uri: &str) -> Vec<Value> {
        let Some(state) = self.documents.get(uri) else {
            return Vec::new();
        };
        let text_value = state.text.clone();
        let path = state.path.clone();
        let version = state.version;
        let diagnostics = self.diagnostics_for(&text_value, path.as_deref());
        let mut params = json!({ "uri": uri, "diagnostics": diagnostics });
        if let Some(version) = version {
            params["version"] = json!(version);
        }
        vec![protocol::notification(
            "textDocument/publishDiagnostics",
            params,
        )]
    }

    // ---- diagnostics -------------------------------------------------

    fn diagnostics_for(&mut self, text_value: &str, path: Option<&Path>) -> Vec<Value> {
        let policy = ParserPolicy {
            allow_doctype: true,
            ..ParserPolicy::default()
        };
        let doc = match Document::parse_with(text_value.as_bytes(), &policy) {
            Ok(doc) => doc,
            Err(error) => return parse_error_diagnostics(text_value, &error),
        };
        let mut diagnostics: Vec<Value> = Vec::new();
        // The crate has no DTD content-model validator; still surface the
        // root-name validity constraint when a DOCTYPE names another root.
        if let Some(doctype) = doc.doctype() {
            if let Ok(root) = doc.name(doc.root()) {
                if !doctype.name.is_empty() && doctype.name != root.qualified() {
                    diagnostics.push(json!({
                        "range": zero_range(),
                        "severity": 2,
                        "code": "dtd",
                        "source": "moxml",
                        "message": format!(
                            "DOCTYPE root name '{}' does not match the document element '{}'",
                            doctype.name,
                            root.qualified()
                        ),
                    }));
                }
            }
        }
        if !self.settings.validation {
            return diagnostics;
        }
        let workspace_root = self.workspace_roots.first().cloned();
        let refs = discover_schema_refs(
            Some(&doc),
            path,
            &self.settings,
            &self.catalogs,
            workspace_root.as_deref(),
        );
        if refs.is_empty() {
            return diagnostics;
        }
        let mut failures: Vec<String> = Vec::new();
        for reference in &refs {
            if let Err(error) = self.registry.get_or_compile(reference) {
                failures.push(error.clone());
            }
        }
        for error in failures {
            diagnostics.push(json!({
                "range": zero_range(),
                "severity": 2,
                "code": "schema",
                "source": "moxml",
                "message": error,
            }));
        }
        let settings = self.settings.clone();
        for reference in &refs {
            let Some(compiled) = self.registry.get(reference) else {
                continue;
            };
            match compiled {
                CompiledSchema::Xsd(schema) if settings.validate_xsd => {
                    for error in schema.validate(&doc) {
                        diagnostics.push(xsd_diagnostic(text_value, &error));
                    }
                }
                CompiledSchema::RelaxNg(schema) if settings.validate_relaxng => {
                    match schema.validate_errors(&doc) {
                        Ok(errors) => {
                            for error in errors {
                                diagnostics.push(relaxng_diagnostic(text_value, &error));
                            }
                        }
                        Err(error) => diagnostics
                            .push(schema_runtime_diagnostic(reference, &error.to_string())),
                    }
                }
                CompiledSchema::Schematron(schema) if settings.validate_schematron => {
                    let options = schematron::ValidateOptions {
                        phase: settings.schematron_phase.clone(),
                    };
                    match schema.validate_xml_with_options(text_value.as_bytes(), &options) {
                        Ok(findings) => {
                            for finding in findings {
                                diagnostics.push(schematron_diagnostic(text_value, &finding));
                            }
                        }
                        Err(error) => diagnostics
                            .push(schema_runtime_diagnostic(reference, &error.to_string())),
                    }
                }
                _ => {}
            }
        }
        diagnostics
    }

    // ---- schema access for editor features ---------------------------

    fn schema_refs_for_text(&self, text_value: &str, path: Option<&Path>) -> Vec<SchemaRef> {
        let policy = ParserPolicy {
            allow_doctype: true,
            ..ParserPolicy::default()
        };
        let workspace_root = self.workspace_roots.first().cloned();
        match Document::parse_with(text_value.as_bytes(), &policy) {
            Ok(doc) => {
                let (no_namespace, layered) = schema_locations(&doc);
                discover_schema_refs_from_locations(
                    &no_namespace,
                    &layered,
                    path,
                    &self.settings,
                    &self.catalogs,
                    workspace_root.as_deref(),
                )
            }
            Err(_) => {
                let (no_namespace, layered) = scan::schema_locations_from_text(text_value);
                discover_schema_refs_from_locations(
                    &no_namespace,
                    &layered,
                    path,
                    &self.settings,
                    &self.catalogs,
                    workspace_root.as_deref(),
                )
            }
        }
    }

    fn xsd_schemas_for(&mut self, text_value: &str, path: Option<&Path>) -> Vec<xsd::Schema> {
        let refs = self.schema_refs_for_text(text_value, path);
        let mut schemas = Vec::new();
        for reference in &refs {
            let entry = self.registry.get_or_compile(reference);
            if let Ok(CompiledSchema::Xsd(schema)) = entry {
                schemas.push(schema.clone());
            }
        }
        schemas
    }

    fn document_text(&self, params: &Value) -> Option<(String, String, Option<PathBuf>)> {
        let uri = params
            .pointer("/textDocument/uri")
            .and_then(Value::as_str)?
            .to_string();
        let state = self.documents.get(&uri)?;
        Some((uri, state.text.clone(), state.path.clone()))
    }

    // ---- completion --------------------------------------------------

    fn completion(&mut self, params: &Value) -> Value {
        let Some((_uri, text_value, path)) = self.document_text(params) else {
            return json!([]);
        };
        let Some(offset) = params_offset(&text_value, params.get("position")) else {
            return json!([]);
        };
        let context = scan::cursor_context(&text_value, offset);
        if matches!(context, CursorContext::Other) {
            return json!([]);
        }
        let schemas = self.xsd_schemas_for(&text_value, path.as_deref());
        let items = match context {
            CursorContext::ElementName { parent } => element_items(&schemas, parent.as_deref()),
            CursorContext::Content { parent } => element_items(&schemas, parent.as_deref()),
            CursorContext::AttributeName { element, existing } => {
                attribute_items(&schemas, &element, &existing)
            }
            CursorContext::AttributeValue { element, attribute } => {
                value_items(&schemas, &element, &attribute)
            }
            CursorContext::Other => Vec::new(),
        };
        json!(items)
    }

    // ---- hover -------------------------------------------------------

    fn hover(&mut self, params: &Value) -> Value {
        let Some((_uri, text_value, path)) = self.document_text(params) else {
            return Value::Null;
        };
        let Some(offset) = params_offset(&text_value, params.get("position")) else {
            return Value::Null;
        };
        let token = match scan::token_at(&text_value, offset) {
            Some(token) => token,
            None => match parsed_doc_element_token(&text_value, offset) {
                Some(token) => token,
                None => return Value::Null,
            },
        };
        let schemas = self.xsd_schemas_for(&text_value, path.as_deref());
        match token {
            Token::ElementName { start, end, name } => {
                let info = schemas
                    .iter()
                    .find_map(|schema| schema.element_info(local_name(&name)));
                match info {
                    Some(info) => {
                        let markdown = element_markdown(&name, &info);
                        json!({
                            "contents": { "kind": "markdown", "value": markdown },
                            "range": text::range_json(&text_value, start, end),
                        })
                    }
                    None => Value::Null,
                }
            }
            Token::AttributeName {
                start,
                end,
                element,
                name,
            }
            | Token::AttributeValue {
                start,
                end,
                element,
                attribute: name,
                ..
            } => match attribute_hover_markdown(&schemas, &element, &name) {
                Some(markdown) => json!({
                    "contents": { "kind": "markdown", "value": markdown },
                    "range": text::range_json(&text_value, start, end),
                }),
                None => Value::Null,
            },
        }
    }

    // ---- document symbols / folding ----------------------------------

    fn document_symbol(&self, params: &Value) -> Value {
        let Some((_uri, text_value, _path)) = self.document_text(params) else {
            return json!([]);
        };
        let policy = ParserPolicy {
            allow_doctype: true,
            ..ParserPolicy::default()
        };
        let Ok(doc) = Document::parse_with(text_value.as_bytes(), &policy) else {
            return json!([]);
        };
        match symbol_for(&doc, doc.root(), &text_value) {
            Some(symbol) => json!([symbol]),
            None => json!([]),
        }
    }

    fn folding_range(&self, params: &Value) -> Value {
        let Some((_uri, text_value, _path)) = self.document_text(params) else {
            return json!([]);
        };
        let policy = ParserPolicy {
            allow_doctype: true,
            ..ParserPolicy::default()
        };
        let Ok(doc) = Document::parse_with(text_value.as_bytes(), &policy) else {
            return json!([]);
        };
        let mut ranges: Vec<(u32, u32, Option<&'static str>)> = Vec::new();
        collect_element_folds(&doc, doc.root(), &text_value, &mut ranges);
        collect_comment_folds(&text_value, &mut ranges);
        ranges.sort_by_key(|(start, end, kind)| (*start, *end, *kind));
        let value: Vec<Value> = ranges
            .into_iter()
            .map(|(start, end, kind)| {
                let mut value = json!({ "startLine": start, "endLine": end });
                if let Some(kind) = kind {
                    value["kind"] = json!(kind);
                }
                value
            })
            .collect();
        json!(value)
    }

    // ---- formatting --------------------------------------------------

    fn formatting(&self, params: &Value) -> Value {
        let Some((_uri, text_value, _path)) = self.document_text(params) else {
            return json!([]);
        };
        let options = formatter::Options {
            indent: self.settings.format.indent,
            attribute_wrap: self.settings.format.attribute_wrap,
            sort_attributes: self.settings.format.sort_attributes,
            preserve_whitespace: self.settings.format.preserve_whitespace,
        };
        let Ok(formatted) = formatter::format_bytes(text_value.as_bytes(), &options) else {
            return json!([]);
        };
        if formatted == text_value {
            return json!([]);
        }
        json!([{
            "range": text::full_range_json(&text_value),
            "newText": formatted,
        }])
    }

    // ---- code actions ------------------------------------------------

    fn code_action(&self, params: &Value) -> Value {
        let Some((uri, text_value, _path)) = self.document_text(params) else {
            return json!([]);
        };
        let Some(diagnostics) = params
            .pointer("/context/diagnostics")
            .and_then(Value::as_array)
        else {
            return json!([]);
        };
        let mut actions = Vec::new();
        for diagnostic in diagnostics {
            let Some(fix) = diagnostic.pointer("/data/fix") else {
                continue;
            };
            let Some(kind) = fix.get("kind").and_then(Value::as_str) else {
                continue;
            };
            let Some((title, edit)) = code_action_edit(&text_value, diagnostic, fix, kind) else {
                continue;
            };
            let mut changes = Map::new();
            changes.insert(uri.clone(), json!([edit]));
            actions.push(json!({
                "title": title,
                "kind": "quickfix",
                "diagnostics": [diagnostic],
                "isPreferred": true,
                "edit": { "changes": Value::Object(changes) },
            }));
        }
        json!(actions)
    }
}

fn reply(outgoing: &mut Vec<Value>, id: Option<Value>, result: Result<Value, (i64, String)>) {
    let Some(id) = id else {
        return;
    };
    match result {
        Ok(value) => outgoing.push(protocol::success(id, value)),
        Err((code, message)) => outgoing.push(protocol::failure(id, code, message)),
    }
}

fn range_offset(text_value: &str, position: Option<&Value>) -> usize {
    let Some(position) = position else {
        return 0;
    };
    let line = position.get("line").and_then(Value::as_u64).unwrap_or(0) as u32;
    let character = position
        .get("character")
        .and_then(Value::as_u64)
        .unwrap_or(0) as u32;
    text::offset_at(text_value, line, character)
}

fn params_offset(text_value: &str, position: Option<&Value>) -> Option<usize> {
    position.map(|position| range_offset(text_value, Some(position)))
}

fn local_name(name: &str) -> &str {
    if let Some(rest) = name.strip_prefix('{') {
        if let Some((_ns, local)) = rest.split_once('}') {
            return local;
        }
    }
    name.rsplit_once(':')
        .map(|(_prefix, local)| local)
        .unwrap_or(name)
}

fn zero_range() -> Value {
    json!({
        "start": { "line": 0, "character": 0 },
        "end": { "line": 0, "character": 0 },
    })
}

fn next_char_offset(text_value: &str, start: usize) -> usize {
    if start >= text_value.len() {
        return text_value.len();
    }
    let ch = text_value[start..].chars().next().unwrap_or('\0');
    start + ch.len_utf8().max(1)
}

fn line_column_range(text_value: &str, line: usize, column: usize) -> Value {
    if line == 0 {
        return zero_range();
    }
    let line0 = (line - 1) as u32;
    let start = text::offset_at(text_value, line0, column.saturating_sub(1) as u32);
    let end = text::offset_at(text_value, line0, column.max(1) as u32).max(start);
    text::range_json(text_value, start, end)
}

fn parse_error_diagnostics(text_value: &str, error: &DocError) -> Vec<Value> {
    let range = if let Some(offset) = error.offset() {
        let start = offset.min(text_value.len());
        let end = next_char_offset(text_value, start);
        text::range_json(text_value, start, end)
    } else {
        zero_range()
    };
    let (severity, code) = if matches!(error, DocError::ExternalEntity) {
        (2, "external-dtd")
    } else {
        (1, "well-formedness")
    };
    let mut diagnostic = json!({
        "range": range,
        "severity": severity,
        "code": code,
        "source": "moxml",
        "message": error.to_string(),
    });
    if let Some(fix) = parse_error_fix(text_value, error) {
        diagnostic["data"] = json!({ "fix": fix });
    }
    vec![diagnostic]
}

fn parse_end_tag_mismatch(message: &str) -> Option<(String, String)> {
    let rest = message.strip_prefix("end tag '")?;
    let (found, rest) = rest.split_once("' does not match '")?;
    let (expected, _) = rest.split_once('\'')?;
    Some((found.to_string(), expected.to_string()))
}

fn parse_error_fix(text_value: &str, error: &DocError) -> Option<Value> {
    let DocError::Malformed { at, message } = error else {
        return None;
    };
    if let Some((found, expected)) = parse_end_tag_mismatch(message) {
        let at = (*at).min(text_value.len());
        let open = text_value[..at].rfind("</")?;
        let start = open + 2;
        let end = start + found.len();
        if text_value.get(start..end) == Some(found.as_str()) {
            return Some(json!({
                "kind": "rename-end-tag",
                "start": start,
                "end": end,
                "found": found,
                "expected": expected,
            }));
        }
        return None;
    }
    if message == "unclosed element" {
        let stack = scan::open_element_stack(text_value);
        if !stack.is_empty() {
            return Some(json!({ "kind": "insert-end-tags", "tags": stack }));
        }
    }
    None
}

fn required_attribute(message: &str) -> Option<String> {
    if let Some(rest) = message.strip_prefix("missing required attribute ") {
        let name = rest.split_whitespace().next()?;
        return Some(local_name(name).to_string());
    }
    if message.contains(": required but absent") {
        let index = message.find("attribute '")?;
        let rest = &message[index + "attribute '".len()..];
        let end = rest.find('\'')?;
        return Some(local_name(&rest[..end]).to_string());
    }
    None
}

fn xsd_diagnostic(text_value: &str, error: &xsd::ValidationError) -> Value {
    let range = if let Some(span) = &error.span {
        text::range_json(text_value, span.start, span.end)
    } else if let (Some(line), Some(column)) = (error.line, error.column) {
        line_column_range(text_value, line, column)
    } else {
        zero_range()
    };
    let mut diagnostic = json!({
        "range": range,
        "severity": 1,
        "code": "xsd",
        "source": "moxml",
        "message": error.message,
    });
    if let Some(attribute) = required_attribute(&error.message) {
        diagnostic["data"] = json!({
            "fix": { "kind": "add-required-attribute", "attribute": attribute }
        });
    }
    diagnostic
}

fn relaxng_diagnostic(text_value: &str, error: &relaxng::RelaxNgError) -> Value {
    let range = if error.line > 0 {
        line_column_range(
            text_value,
            error.line as usize,
            error.column.max(0) as usize,
        )
    } else {
        zero_range()
    };
    json!({
        "range": range,
        "severity": 1,
        "code": "relaxng",
        "source": "moxml",
        "message": error.message,
    })
}

fn schematron_diagnostic(text_value: &str, finding: &schematron::Finding) -> Value {
    let range = if let Some(span) = &finding.location.span {
        text::range_json(text_value, span.start, span.end)
    } else if let (Some(line), Some(column)) = (finding.location.line, finding.location.column) {
        line_column_range(text_value, line, column)
    } else {
        zero_range()
    };
    let is_assert = finding.is_assert();
    json!({
        "range": range,
        "severity": if is_assert { 1 } else { 3 },
        "code": if is_assert { "schematron-assert" } else { "schematron-report" },
        "source": "moxml",
        "message": finding.message,
        "data": {
            "path": finding.location.path,
            "pattern": finding.pattern_id,
            "rule": finding.rule_id,
            "assertion": finding.assertion_id,
        },
    })
}

fn schema_runtime_diagnostic(reference: &SchemaRef, message: &str) -> Value {
    json!({
        "range": zero_range(),
        "severity": 2,
        "code": "schema",
        "source": "moxml",
        "message": format!("{} ({})", message, reference.path.display()),
    })
}

// ---- completion item builders ----------------------------------------

fn push_unique_name(names: &mut Vec<String>, name: String) {
    if !names.contains(&name) {
        names.push(name);
    }
}

fn element_items(schemas: &[xsd::Schema], parent: Option<&str>) -> Vec<Value> {
    let mut names: Vec<String> = Vec::new();
    for schema in schemas {
        match parent {
            Some(parent) => {
                if let Some(info) = schema.element_info(local_name(parent)) {
                    for child in info.children {
                        push_unique_name(&mut names, child);
                    }
                }
            }
            None => {
                for root in schema.root_elements() {
                    push_unique_name(&mut names, root);
                }
            }
        }
    }
    names
        .into_iter()
        .map(|name| {
            let mut detail: Option<String> = None;
            let mut documentation: Option<String> = None;
            for schema in schemas {
                if let Some(info) = schema.element_info(&name) {
                    if detail.is_none() {
                        detail = info.type_name.clone();
                    }
                    if info.documentation.is_some() {
                        documentation = info.documentation;
                        break;
                    }
                }
            }
            let label = name.clone();
            let mut item = json!({
                "label": label,
                "kind": KIND_ELEMENT,
                "insertText": name,
            });
            if let Some(detail) = detail {
                item["detail"] = json!(detail);
            }
            if let Some(documentation) = documentation {
                item["documentation"] = json!({ "kind": "markdown", "value": documentation });
            }
            item
        })
        .collect()
}

fn attribute_items(schemas: &[xsd::Schema], element: &str, existing: &[String]) -> Vec<Value> {
    let element_local = local_name(element);
    let existing_locals: Vec<&str> = existing.iter().map(|name| local_name(name)).collect();
    let mut items = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for schema in schemas {
        let Some(info) = schema.element_info(element_local) else {
            continue;
        };
        for attribute in info.attributes {
            let name = attribute.name.clone();
            if existing_locals.contains(&name.as_str()) || seen.contains(&name) {
                continue;
            }
            seen.push(name.clone());
            let mut detail = if attribute.required {
                "required".to_string()
            } else {
                "optional".to_string()
            };
            if let Some(type_name) = &attribute.type_name {
                detail = format!("{detail} · {type_name}");
            }
            let label = name.clone();
            let mut item = json!({
                "label": label,
                "kind": KIND_ATTRIBUTE,
                "detail": detail,
                "insertText": name,
            });
            if let Some(documentation) = attribute.documentation {
                item["documentation"] = json!({ "kind": "markdown", "value": documentation });
            }
            items.push(item);
        }
    }
    if !existing.iter().any(|name| name == "xml:space")
        && !existing_locals.contains(&"space")
        && !seen.contains(&"xml:space".to_string())
    {
        items.push(json!({
            "label": "xml:space",
            "kind": KIND_ATTRIBUTE,
            "detail": "preserve | default",
            "insertText": "xml:space",
            "documentation": {
                "kind": "markdown",
                "value": "**attribute** `xml:space`\n\nWhitespace handling: `preserve` keeps whitespace verbatim, `default` lets tools reformat."
            }
        }));
    }
    items
}

fn value_items(schemas: &[xsd::Schema], element: &str, attribute: &str) -> Vec<Value> {
    let element_local = local_name(element);
    let attribute_local = local_name(attribute);
    let mut values: Vec<String> = Vec::new();
    if attribute == "xml:space" {
        values.push("preserve".to_string());
        values.push("default".to_string());
    }
    for schema in schemas {
        let Some(info) = schema.element_info(element_local) else {
            continue;
        };
        let Some(attr) = info
            .attributes
            .iter()
            .find(|attr| attr.name == attribute_local)
        else {
            continue;
        };
        for value in &attr.enumerations {
            push_unique_name(&mut values, value.clone());
        }
        if attr.enumerations.is_empty() {
            if let Some(type_name) = attr.type_name.as_deref() {
                if matches!(type_name, "xs:boolean" | "boolean") {
                    push_unique_name(&mut values, "true".to_string());
                    push_unique_name(&mut values, "false".to_string());
                }
            }
        }
    }
    values
        .into_iter()
        .map(|value| {
            let label = value.clone();
            json!({
                "label": label,
                "kind": KIND_ENUM,
                "insertText": value,
            })
        })
        .collect()
}

// ---- hover builders ---------------------------------------------------

fn element_markdown(name: &str, info: &xsd::ElementInfo) -> String {
    let mut sections = vec![format!("**element** `{name}`")];
    let mut facts: Vec<String> = Vec::new();
    if let Some(type_name) = &info.type_name {
        facts.push(format!("Type: `{type_name}`"));
    }
    let required: Vec<String> = info
        .attributes
        .iter()
        .filter(|attribute| attribute.required)
        .map(|attribute| format!("`{}`", attribute.name))
        .collect();
    if !required.is_empty() {
        facts.push(format!("Required attributes: {}", required.join(", ")));
    }
    if !info.enumerations.is_empty() {
        let values: Vec<String> = info
            .enumerations
            .iter()
            .map(|value| format!("`{value}`"))
            .collect();
        facts.push(format!("Allowed values: {}", values.join(", ")));
    }
    if !facts.is_empty() {
        sections.push(facts.join("  \n"));
    }
    if let Some(documentation) = &info.documentation {
        sections.push(documentation.clone());
    }
    sections.join("\n\n")
}

fn attribute_markdown(name: &str, info: &xsd::AttributeInfo) -> String {
    let mut sections = vec![format!("**attribute** `{name}`")];
    let mut facts: Vec<String> = Vec::new();
    if let Some(type_name) = &info.type_name {
        facts.push(format!("Type: `{type_name}`"));
    }
    facts.push(if info.required {
        "Required".to_string()
    } else {
        "Optional".to_string()
    });
    if !info.enumerations.is_empty() {
        let values: Vec<String> = info
            .enumerations
            .iter()
            .map(|value| format!("`{value}`"))
            .collect();
        facts.push(format!("Allowed values: {}", values.join(", ")));
    }
    sections.push(facts.join(" · "));
    if let Some(documentation) = &info.documentation {
        sections.push(documentation.clone());
    }
    sections.join("\n\n")
}

fn builtin_attribute_doc(name: &str) -> Option<&'static str> {
    match name {
        "xml:space" => Some(
            "**attribute** `xml:space`\n\nWhitespace handling: `preserve` keeps whitespace verbatim, `default` lets tools reformat.",
        ),
        "xsi:schemaLocation" => Some(
            "**attribute** `xsi:schemaLocation`\n\nPairs of namespace URI and schema location used to discover XSD schemas.",
        ),
        "xsi:noNamespaceSchemaLocation" => Some(
            "**attribute** `xsi:noNamespaceSchemaLocation`\n\nLocation of the XSD schema for a document without a namespace.",
        ),
        _ => None,
    }
}

fn attribute_hover_markdown(
    schemas: &[xsd::Schema],
    element: &str,
    attribute: &str,
) -> Option<String> {
    let element_local = local_name(element);
    let attribute_local = local_name(attribute);
    for schema in schemas {
        let Some(info) = schema.element_info(element_local) else {
            continue;
        };
        if let Some(attr) = info
            .attributes
            .iter()
            .find(|attr| attr.name == attribute_local)
        {
            return Some(attribute_markdown(attribute, attr));
        }
    }
    builtin_attribute_doc(attribute).map(str::to_string)
}

// ---- hover token from a parsed document -------------------------------

fn skip_name_end(text_value: &str, start: usize) -> usize {
    let mut end = start;
    while end < text_value.len() {
        let Some(ch) = text_value[end..].chars().next() else {
            break;
        };
        if crate::document::is_name_char(ch) {
            end += ch.len_utf8();
        } else {
            break;
        }
    }
    end
}

fn parsed_doc_element_token(text_value: &str, offset: usize) -> Option<Token> {
    let policy = ParserPolicy {
        allow_doctype: true,
        ..ParserPolicy::default()
    };
    let doc = Document::parse_with(text_value.as_bytes(), &policy).ok()?;
    fn walk(doc: &Document, id: NodeId, text_value: &str, offset: usize) -> Option<Token> {
        if let Some(span) = doc.node_source_span(id) {
            if span.start_tag.start < offset && offset < span.start_tag.end {
                let name_start = span.start_tag.start + 1;
                let name_end = skip_name_end(text_value, name_start);
                let name = text_value
                    .get(name_start..name_end)
                    .unwrap_or_default()
                    .to_string();
                return Some(Token::ElementName {
                    start: name_start,
                    end: name_end,
                    name,
                });
            }
            if let Some(end_tag) = &span.end_tag {
                if end_tag.start < offset && offset < end_tag.end {
                    let name_start = end_tag.start + 2;
                    let name_end = skip_name_end(text_value, name_start);
                    let name = text_value
                        .get(name_start..name_end)
                        .unwrap_or_default()
                        .to_string();
                    return Some(Token::ElementName {
                        start: name_start,
                        end: name_end,
                        name,
                    });
                }
            }
        }
        for child in doc.child_elements(id).ok()? {
            if let Some(token) = walk(doc, child, text_value, offset) {
                return Some(token);
            }
        }
        None
    }
    walk(&doc, doc.root(), text_value, offset)
}

// ---- document symbols / folding ---------------------------------------

fn symbol_for(doc: &Document, id: NodeId, text_value: &str) -> Option<Value> {
    let span = doc.node_source_span(id)?;
    let name = doc.name(id).ok()?.qualified();
    let range = text::range_json(text_value, span.full.start, span.full.end);
    let name_start = span.start_tag.start + 1;
    let name_end = (name_start + name.len()).min(text_value.len());
    let selection = text::range_json(text_value, name_start.min(name_end), name_end);
    let mut symbol = json!({
        "name": name,
        "kind": SYMBOL_ELEMENT,
        "range": range,
        "selectionRange": selection,
    });
    if let Ok(attributes) = doc.attributes(id) {
        if let Some(id_attribute) = attributes.iter().find(|attr| attr.name.local == "id") {
            symbol["detail"] = json!(format!("id={}", id_attribute.value));
        }
    }
    let mut children = Vec::new();
    if let Ok(child_ids) = doc.child_elements(id) {
        for child in child_ids {
            if let Some(child_symbol) = symbol_for(doc, child, text_value) {
                children.push(child_symbol);
            }
        }
    }
    if !children.is_empty() {
        symbol["children"] = json!(children);
    }
    Some(symbol)
}

fn collect_element_folds(
    doc: &Document,
    id: NodeId,
    text_value: &str,
    out: &mut Vec<(u32, u32, Option<&'static str>)>,
) {
    if let Some(span) = doc.node_source_span(id) {
        let start_line = text::line_at(text_value, span.start_tag.start);
        let last_line = text::line_at(text_value, span.full.end.saturating_sub(1));
        let fold_end = if span.end_tag.is_some() {
            last_line.saturating_sub(1)
        } else {
            last_line
        };
        if fold_end > start_line {
            out.push((start_line, fold_end, None));
        }
    }
    if let Ok(children) = doc.child_elements(id) {
        for child in children {
            collect_element_folds(doc, child, text_value, out);
        }
    }
}

fn collect_comment_folds(text_value: &str, out: &mut Vec<(u32, u32, Option<&'static str>)>) {
    let mut index = 0;
    while let Some(offset) = text_value[index..].find("<!--") {
        let start = index + offset;
        let Some(close) = text_value[start + 4..].find("-->") else {
            break;
        };
        let end = start + 4 + close + 3;
        let start_line = text::line_at(text_value, start);
        let end_line = text::line_at(text_value, end.saturating_sub(1));
        if end_line > start_line {
            out.push((start_line, end_line, Some("comment")));
        }
        index = end;
    }
}

// ---- code action edits -------------------------------------------------

fn code_action_edit(
    text_value: &str,
    diagnostic: &Value,
    fix: &Value,
    kind: &str,
) -> Option<(String, Value)> {
    match kind {
        "rename-end-tag" => {
            let start = fix.get("start").and_then(Value::as_u64)? as usize;
            let end = fix.get("end").and_then(Value::as_u64)? as usize;
            let found = fix.get("found").and_then(Value::as_str)?;
            let expected = fix.get("expected").and_then(Value::as_str)?;
            if end > text_value.len()
                || start > end
                || !text_value.is_char_boundary(start)
                || !text_value.is_char_boundary(end)
                || text_value.get(start..end) != Some(found)
            {
                return None;
            }
            let title = format!("Rename end tag to '{expected}'");
            let edit = json!({
                "range": text::range_json(text_value, start, end),
                "newText": expected,
            });
            Some((title, edit))
        }
        "add-required-attribute" => {
            let attribute = fix.get("attribute").and_then(Value::as_str)?;
            let offset = range_offset(text_value, diagnostic.pointer("/range/start"));
            let insertion = find_start_tag_insertion(text_value, offset)?;
            let title = format!("Add required attribute '{attribute}'");
            let edit = json!({
                "range": text::range_json(text_value, insertion, insertion),
                "newText": format!(" {attribute}=\"\""),
            });
            Some((title, edit))
        }
        "insert-end-tags" => {
            let tags: Vec<String> = fix
                .get("tags")
                .and_then(Value::as_array)?
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect();
            if tags.is_empty() {
                return None;
            }
            let closing: String = tags.iter().rev().map(|tag| format!("</{tag}>")).collect();
            let title = if tags.len() == 1 {
                format!("Insert missing end tag </{}>", tags[0])
            } else {
                format!("Insert {} missing end tags", tags.len())
            };
            let end = text_value.len();
            let edit = json!({
                "range": text::range_json(text_value, end, end),
                "newText": closing,
            });
            Some((title, edit))
        }
        _ => None,
    }
}

fn find_start_tag_insertion(text_value: &str, offset: usize) -> Option<usize> {
    let bytes = text_value.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let offset = offset.min(bytes.len());
    let is_start_lt = |index: usize| {
        bytes.get(index) == Some(&b'<') && !matches!(bytes.get(index + 1), Some(b'/' | b'!' | b'?'))
    };
    let mut lt = if offset < bytes.len() && is_start_lt(offset) {
        Some(offset)
    } else {
        None
    };
    if lt.is_none() {
        let mut index = offset.saturating_sub(1);
        loop {
            if index < bytes.len() && is_start_lt(index) {
                lt = Some(index);
                break;
            }
            if index == 0 {
                break;
            }
            index -= 1;
        }
    }
    let lt = lt?;
    let mut index = lt + 1;
    let mut quote: Option<u8> = None;
    while index < bytes.len() {
        let byte = bytes[index];
        match quote {
            Some(q) => {
                if byte == q {
                    quote = None;
                }
            }
            None => match byte {
                b'"' | b'\'' => quote = Some(byte),
                b'>' => {
                    let mut position = index;
                    if position > lt && bytes[position - 1] == b'/' {
                        position -= 1;
                    }
                    return Some(position);
                }
                _ => {}
            },
        }
        index += 1;
    }
    None
}
