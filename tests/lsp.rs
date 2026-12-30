//! Language server tests over a small fixture workspace
//! (`tests/fixtures/lsp`): lifecycle, diagnostics, completion, hover,
//! document symbols, folding, formatting and code actions.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use moxml::lsp::{read_message, write_message, Frame, Server};
use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_moxml");

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/lsp")
}

fn root_uri() -> String {
    format!("file://{}", workspace().display())
}

fn fixture_path(name: &str) -> PathBuf {
    workspace().join(name)
}

fn uri(name: &str) -> String {
    format!("file://{}", fixture_path(name).display())
}

fn read_fixture(name: &str) -> String {
    std::fs::read_to_string(fixture_path(name)).unwrap()
}

fn test_settings() -> Value {
    json!({
        "moxml": {
            "catalogs": ["catalog.xml"],
            "schemas": [
                { "pattern": "**/invalid-*.xml", "xsd": "note.xsd" },
                { "pattern": "**/schematron-*.xml", "schematron": "rules.sch" },
                { "pattern": "**/relaxng-*.xml", "relaxng": "relaxng.rng" }
            ]
        }
    })
}

fn started_server() -> Server {
    let mut server = Server::new();
    let responses = server.handle(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "rootUri": root_uri(),
            "capabilities": {},
            "initializationOptions": test_settings()
        }
    }));
    assert_eq!(responses.len(), 1);
    let capabilities = &responses[0]["result"]["capabilities"];
    assert_eq!(capabilities["textDocumentSync"]["openClose"], true);
    assert_eq!(capabilities["textDocumentSync"]["change"], 1);
    assert!(capabilities["completionProvider"].is_object());
    assert_eq!(capabilities["hoverProvider"], true);
    assert_eq!(capabilities["documentSymbolProvider"], true);
    assert_eq!(capabilities["foldingRangeProvider"], true);
    assert_eq!(capabilities["documentFormattingProvider"], true);
    assert_eq!(
        capabilities["codeActionProvider"]["codeActionKinds"],
        json!(["quickfix"])
    );
    assert_eq!(responses[0]["result"]["serverInfo"]["name"], "moxml-lsp");

    let initialized = server.handle(json!({
        "jsonrpc": "2.0",
        "method": "initialized",
        "params": {}
    }));
    assert!(initialized.is_empty());
    server
}

fn request(server: &mut Server, id: i64, method: &str, params: Value) -> Value {
    let responses = server.handle(json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    }));
    assert_eq!(
        responses.len(),
        1,
        "expected one response for {method}: {responses:?}"
    );
    assert_eq!(responses[0]["id"], json!(id));
    responses[0].clone()
}

fn open_text(server: &mut Server, document_uri: &str, text: &str) -> Vec<Value> {
    server.handle(json!({
        "jsonrpc": "2.0",
        "method": "textDocument/didOpen",
        "params": {
            "textDocument": {
                "uri": document_uri,
                "languageId": "xml",
                "version": 1,
                "text": text,
            }
        }
    }))
}

fn open_fixture(server: &mut Server, name: &str) -> Vec<Value> {
    open_text(server, &uri(name), &read_fixture(name))
}

fn publish_diagnostics(messages: &[Value]) -> Vec<Value> {
    let mut out = Vec::new();
    for message in messages {
        if message["method"] == "textDocument/publishDiagnostics" {
            if let Some(diagnostics) = message["params"]["diagnostics"].as_array() {
                out.extend(diagnostics.iter().cloned());
            }
        }
    }
    out
}

fn find_diagnostic<'a>(diagnostics: &'a [Value], code: &str) -> Option<&'a Value> {
    diagnostics
        .iter()
        .find(|diagnostic| diagnostic["code"] == code)
}

fn cursor_document(template: &str) -> (String, Value) {
    let index = template.find('|').expect("template has a cursor marker");
    let text = format!("{}{}", &template[..index], &template[index + 1..]);
    let prefix = &text[..index];
    let line = prefix.matches('\n').count() as u64;
    let line_start = prefix.rfind('\n').map(|position| position + 1).unwrap_or(0);
    let character: u64 = prefix[line_start..]
        .chars()
        .map(|ch| ch.len_utf16() as u64)
        .sum();
    (text, json!({ "line": line, "character": character }))
}

fn completion_labels(response: &Value) -> Vec<String> {
    response["result"]
        .as_array()
        .expect("completion result is an array")
        .iter()
        .filter_map(|item| item["label"].as_str().map(str::to_string))
        .collect()
}

const NOTE_WITH_SCHEMA: &str = r#"<note xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:noNamespaceSchemaLocation="note.xsd" id="n1" priority="high"><to>Alice</to><from>Bob</from><body>Hello</body></note>"#;

#[test]
fn initialize_shutdown_and_exit_lifecycle() {
    // Requests before initialize are refused with ServerNotInitialized.
    let mut fresh = Server::new();
    let response = fresh.handle(json!({
        "jsonrpc": "2.0", "id": 1, "method": "textDocument/hover", "params": {}
    }));
    assert_eq!(response[0]["error"]["code"], -32002);

    let mut server = started_server();
    // A request after initialize gets MethodNotFound for unknown methods.
    let response = request(&mut server, 2, "moxml/unknown", json!({}));
    assert_eq!(response["error"]["code"], -32601);

    let shutdown = request(&mut server, 3, "shutdown", Value::Null);
    assert_eq!(shutdown["result"], Value::Null);
    assert!(server.is_shutdown_requested());

    // Requests after shutdown are invalid; exit without proper shutdown
    // is reflected by the exit notification handling.
    let response = server.handle(json!({
        "jsonrpc": "2.0", "id": 4, "method": "textDocument/hover", "params": {}
    }));
    assert_eq!(response[0]["error"]["code"], -32600);

    assert!(server.exit_code().is_none());
    let exit = server.handle(json!({"jsonrpc": "2.0", "method": "exit"}));
    assert!(exit.is_empty());
    assert_eq!(server.exit_code(), Some(0));

    // `exit` without `shutdown` exits with code 1.
    let mut abrupt = started_server();
    abrupt.handle(json!({"jsonrpc": "2.0", "method": "exit"}));
    assert_eq!(abrupt.exit_code(), Some(1));
}

#[test]
fn publishes_well_formedness_and_schema_diagnostics() {
    let mut server = started_server();

    // Valid document: no diagnostics.
    let diagnostics = publish_diagnostics(&open_fixture(&mut server, "note.xml"));
    assert!(diagnostics.is_empty(), "{diagnostics:?}");

    // Schema violation discovered through the settings association.
    let diagnostics = publish_diagnostics(&open_fixture(&mut server, "invalid-note.xml"));
    let xsd = find_diagnostic(&diagnostics, "xsd").expect("xsd diagnostic");
    assert_eq!(xsd["severity"], 1);
    assert_eq!(xsd["source"], "moxml");
    assert!(
        xsd["message"]
            .as_str()
            .unwrap()
            .contains("required but absent"),
        "{xsd:?}"
    );
    assert_eq!(xsd["data"]["fix"]["kind"], "add-required-attribute");
    assert_eq!(xsd["data"]["fix"]["attribute"], "id");
    assert_eq!(xsd["range"]["start"]["line"], 0);

    // Malformed document: well-formedness diagnostic with a rename fix.
    let diagnostics = publish_diagnostics(&open_fixture(&mut server, "malformed.xml"));
    let malformed = find_diagnostic(&diagnostics, "well-formedness").expect("malformed diagnostic");
    assert_eq!(malformed["severity"], 1);
    assert_eq!(malformed["data"]["fix"]["kind"], "rename-end-tag");
    assert_eq!(malformed["data"]["fix"]["expected"], "to");
    assert_eq!(malformed["data"]["fix"]["found"], "note");

    // Unclosed element: quick fix carries the open element stack.
    let diagnostics = publish_diagnostics(&open_fixture(&mut server, "unclosed.xml"));
    let unclosed = find_diagnostic(&diagnostics, "well-formedness").expect("unclosed diagnostic");
    assert_eq!(unclosed["data"]["fix"]["kind"], "insert-end-tags");
    assert_eq!(unclosed["data"]["fix"]["tags"], json!(["note"]));

    // Schematron assertions and reports.
    let diagnostics = publish_diagnostics(&open_fixture(&mut server, "schematron-invalid.xml"));
    let assertion = find_diagnostic(&diagnostics, "schematron-assert").expect("assert diagnostic");
    assert_eq!(assertion["severity"], 1);
    assert!(assertion["message"]
        .as_str()
        .unwrap()
        .contains("a note must have a sender"));
    let report = find_diagnostic(&diagnostics, "schematron-report").expect("report diagnostic");
    assert_eq!(report["severity"], 3);
    assert_eq!(report["message"], "urgent note");

    // RELAX NG validation.
    let diagnostics = publish_diagnostics(&open_fixture(&mut server, "relaxng-invalid.xml"));
    let relaxng = find_diagnostic(&diagnostics, "relaxng").expect("relaxng diagnostic");
    assert_eq!(relaxng["severity"], 1);
    assert!(!relaxng["message"].as_str().unwrap().is_empty());
}

#[test]
fn schema_discovery_through_catalog_configuration() {
    let mut server = started_server();
    let diagnostics = publish_diagnostics(&open_fixture(&mut server, "catalog-note.xml"));
    assert!(diagnostics.is_empty(), "{diagnostics:?}");

    let diagnostics = publish_diagnostics(&open_fixture(&mut server, "catalog-invalid.xml"));
    let xsd = find_diagnostic(&diagnostics, "xsd").expect("xsd diagnostic via catalog");
    assert!(xsd["message"]
        .as_str()
        .unwrap()
        .contains("required but absent"));
}

#[test]
fn did_change_and_did_close_update_diagnostics() {
    let mut server = started_server();
    let document_uri = uri("note.xml");
    let diagnostics = publish_diagnostics(&open_text(&mut server, &document_uri, NOTE_WITH_SCHEMA));
    assert!(diagnostics.is_empty(), "{diagnostics:?}");

    // Full-text change introducing a schema violation.
    let broken = NOTE_WITH_SCHEMA.replace("<to>Alice</to>", "<wrong/>");
    let notifications = server.handle(json!({
        "jsonrpc": "2.0",
        "method": "textDocument/didChange",
        "params": {
            "textDocument": { "uri": document_uri, "version": 2 },
            "contentChanges": [{ "text": broken }]
        }
    }));
    let diagnostics = publish_diagnostics(&notifications);
    assert!(
        find_diagnostic(&diagnostics, "xsd").is_some(),
        "{diagnostics:?}"
    );
    assert_eq!(notifications[0]["params"]["version"], 2);

    // Incremental change fixing the text back (replace `<wrong/>` with
    // `<to>Alice</to>`).
    let start = broken.find("<wrong/>").unwrap();
    let (line, character) = line_column_for_offset(&broken, start);
    let (end_line, end_character) = line_column_for_offset(&broken, start + "<wrong/>".len());
    let notifications = server.handle(json!({
        "jsonrpc": "2.0",
        "method": "textDocument/didChange",
        "params": {
            "textDocument": { "uri": document_uri, "version": 3 },
            "contentChanges": [{
                "range": {
                    "start": { "line": line, "character": character },
                    "end": { "line": end_line, "character": end_character }
                },
                "text": "<to>Alice</to>"
            }]
        }
    }));
    let diagnostics = publish_diagnostics(&notifications);
    assert!(diagnostics.is_empty(), "{diagnostics:?}");

    // didClose clears diagnostics.
    let notifications = server.handle(json!({
        "jsonrpc": "2.0",
        "method": "textDocument/didClose",
        "params": { "textDocument": { "uri": document_uri } }
    }));
    assert_eq!(notifications.len(), 1);
    assert_eq!(
        notifications[0]["method"],
        "textDocument/publishDiagnostics"
    );
    assert_eq!(notifications[0]["params"]["diagnostics"], json!([]));
}

fn line_column_for_offset(text: &str, offset: usize) -> (u64, u64) {
    let prefix = &text[..offset];
    let line = prefix.matches('\n').count() as u64;
    let line_start = prefix.rfind('\n').map(|position| position + 1).unwrap_or(0);
    let character: u64 = prefix[line_start..]
        .chars()
        .map(|ch| ch.len_utf16() as u64)
        .sum();
    (line, character)
}

#[test]
fn completion_suggests_elements_attributes_and_enumerations() {
    let mut server = started_server();
    let document_uri = uri("note.xml");
    let schema_attr = r#"xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:noNamespaceSchemaLocation="note.xsd""#;

    // Child element completion while typing after `<`.
    let (text, position) = cursor_document(&format!(r#"<note {schema_attr} id="n1"><|"#));
    let _ = open_text(&mut server, &document_uri, &text);
    let response = request(
        &mut server,
        10,
        "textDocument/completion",
        json!({ "textDocument": { "uri": document_uri }, "position": position }),
    );
    let labels = completion_labels(&response);
    assert_eq!(labels, vec!["to", "from", "body"]);

    // Child element completion from element content.
    let (text, position) = cursor_document(&format!(r#"<note {schema_attr} id="n1">|</note>"#));
    let _ = open_text(&mut server, &document_uri, &text);
    let response = request(
        &mut server,
        11,
        "textDocument/completion",
        json!({ "textDocument": { "uri": document_uri }, "position": position }),
    );
    let labels = completion_labels(&response);
    assert_eq!(labels, vec!["to", "from", "body"]);
    let items = response["result"].as_array().unwrap();
    let to_item = items.iter().find(|item| item["label"] == "to").unwrap();
    assert_eq!(to_item["kind"], 7);
    assert_eq!(to_item["detail"], "xs:string");
    assert!(to_item["documentation"]["value"]
        .as_str()
        .unwrap()
        .contains("Recipient of the note."));

    // Root element completion at document level.
    let (text, position) = cursor_document(&format!(r#"<note {schema_attr} id="n1"/>|"#));
    let _ = open_text(&mut server, &document_uri, &text);
    let response = request(
        &mut server,
        12,
        "textDocument/completion",
        json!({ "textDocument": { "uri": document_uri }, "position": position }),
    );
    let labels = completion_labels(&response);
    assert!(labels.contains(&"note".to_string()), "{labels:?}");

    // Attribute completion on the root element.
    let (text, position) = cursor_document(&format!(
        r#"<note {schema_attr} |><to>Alice</to><from>Bob</from><body>Hello</body></note>"#
    ));
    let _ = open_text(&mut server, &document_uri, &text);
    let response = request(
        &mut server,
        13,
        "textDocument/completion",
        json!({ "textDocument": { "uri": document_uri }, "position": position }),
    );
    let labels = completion_labels(&response);
    assert!(labels.contains(&"id".to_string()), "{labels:?}");
    assert!(labels.contains(&"priority".to_string()), "{labels:?}");
    assert!(labels.contains(&"xml:space".to_string()), "{labels:?}");
    let items = response["result"].as_array().unwrap();
    let id_item = items.iter().find(|item| item["label"] == "id").unwrap();
    assert_eq!(id_item["kind"], 10);
    assert!(id_item["detail"].as_str().unwrap().starts_with("required"));
    let priority_item = items
        .iter()
        .find(|item| item["label"] == "priority")
        .unwrap();
    assert!(priority_item["detail"]
        .as_str()
        .unwrap()
        .starts_with("optional"));
    assert!(priority_item["documentation"]["value"]
        .as_str()
        .unwrap()
        .contains("Delivery priority."));

    // Attribute completion skips attributes already present.
    let (text, position) = cursor_document(&format!(r#"<note {schema_attr} id="n1" |/>"#));
    let _ = open_text(&mut server, &document_uri, &text);
    let response = request(
        &mut server,
        14,
        "textDocument/completion",
        json!({ "textDocument": { "uri": document_uri }, "position": position }),
    );
    let labels = completion_labels(&response);
    assert!(!labels.contains(&"id".to_string()), "{labels:?}");
    assert!(labels.contains(&"priority".to_string()), "{labels:?}");

    // Enumeration completion for an attribute value (cursor between quotes).
    let (text, position) = cursor_document(&format!(
        r#"<note {schema_attr} id="n1" priority="|"></note>"#
    ));
    let _ = open_text(&mut server, &document_uri, &text);
    let response = request(
        &mut server,
        15,
        "textDocument/completion",
        json!({ "textDocument": { "uri": document_uri }, "position": position }),
    );
    let labels = completion_labels(&response);
    assert_eq!(labels, vec!["low", "medium", "high"]);
    assert_eq!(response["result"][0]["kind"], 20);

    // xml:space values.
    let (text, position) = cursor_document(&format!(
        r#"<note {schema_attr} id="n1" xml:space="|"></note>"#
    ));
    let _ = open_text(&mut server, &document_uri, &text);
    let response = request(
        &mut server,
        16,
        "textDocument/completion",
        json!({ "textDocument": { "uri": document_uri }, "position": position }),
    );
    assert_eq!(completion_labels(&response), vec!["preserve", "default"]);

    // No schema: no element/attribute suggestions.
    let (text, position) = cursor_document("<root><|");
    let _ = open_text(&mut server, &uri("plain.xml"), &text);
    let response = request(
        &mut server,
        17,
        "textDocument/completion",
        json!({ "textDocument": { "uri": uri("plain.xml") }, "position": position }),
    );
    assert_eq!(completion_labels(&response), Vec::<String>::new());
}

#[test]
fn hover_describes_schema_components() {
    let mut server = started_server();
    let document_uri = uri("note.xml");
    let _ = open_text(&mut server, &document_uri, NOTE_WITH_SCHEMA);

    // Hover on an element name in a start tag.
    let element_offset = NOTE_WITH_SCHEMA.find("<to>").unwrap() + 1;
    let (line, character) = line_column_for_offset(NOTE_WITH_SCHEMA, element_offset);
    let response = request(
        &mut server,
        20,
        "textDocument/hover",
        json!({
            "textDocument": { "uri": document_uri },
            "position": { "line": line, "character": character }
        }),
    );
    let markdown = response["result"]["contents"]["value"].as_str().unwrap();
    assert!(markdown.contains("**element** `to`"), "{markdown}");
    assert!(markdown.contains("Type: `xs:string`"), "{markdown}");
    assert!(markdown.contains("Recipient of the note."), "{markdown}");
    assert_eq!(response["result"]["range"]["start"]["line"], 0);

    // Hover on an element name in an end tag.
    let end_offset = NOTE_WITH_SCHEMA.find("</to>").unwrap() + 3;
    let (line, character) = line_column_for_offset(NOTE_WITH_SCHEMA, end_offset);
    let response = request(
        &mut server,
        21,
        "textDocument/hover",
        json!({
            "textDocument": { "uri": document_uri },
            "position": { "line": line, "character": character }
        }),
    );
    assert!(response["result"]["contents"]["value"]
        .as_str()
        .unwrap()
        .contains("Recipient of the note."));

    // Hover on the root element definition.
    let root_offset = NOTE_WITH_SCHEMA.find("<note").unwrap() + 2;
    let (line, character) = line_column_for_offset(NOTE_WITH_SCHEMA, root_offset);
    let response = request(
        &mut server,
        22,
        "textDocument/hover",
        json!({
            "textDocument": { "uri": document_uri },
            "position": { "line": line, "character": character }
        }),
    );
    let markdown = response["result"]["contents"]["value"].as_str().unwrap();
    assert!(markdown.contains("**element** `note`"), "{markdown}");
    assert!(markdown.contains("A note document."), "{markdown}");
    assert!(markdown.contains("Required attributes: `id`"), "{markdown}");

    // Hover on an attribute name.
    let priority_offset = NOTE_WITH_SCHEMA.find("priority=").unwrap() + 2;
    let (line, character) = line_column_for_offset(NOTE_WITH_SCHEMA, priority_offset);
    let response = request(
        &mut server,
        23,
        "textDocument/hover",
        json!({
            "textDocument": { "uri": document_uri },
            "position": { "line": line, "character": character }
        }),
    );
    let markdown = response["result"]["contents"]["value"].as_str().unwrap();
    assert!(markdown.contains("**attribute** `priority`"), "{markdown}");
    assert!(markdown.contains("Optional"), "{markdown}");
    assert!(markdown.contains("`low`, `medium`, `high`"), "{markdown}");
    assert!(markdown.contains("Delivery priority."), "{markdown}");

    // Hover on an attribute value.
    let value_offset = NOTE_WITH_SCHEMA.find("\"high\"").unwrap() + 2;
    let (line, character) = line_column_for_offset(NOTE_WITH_SCHEMA, value_offset);
    let response = request(
        &mut server,
        24,
        "textDocument/hover",
        json!({
            "textDocument": { "uri": document_uri },
            "position": { "line": line, "character": character }
        }),
    );
    assert!(response["result"]["contents"]["value"]
        .as_str()
        .unwrap()
        .contains("**attribute** `priority`"));

    // Hover on plain text content has no result.
    let content_offset = NOTE_WITH_SCHEMA.find("Alice").unwrap() + 1;
    let (line, character) = line_column_for_offset(NOTE_WITH_SCHEMA, content_offset);
    let response = request(
        &mut server,
        25,
        "textDocument/hover",
        json!({
            "textDocument": { "uri": document_uri },
            "position": { "line": line, "character": character }
        }),
    );
    assert!(response["result"].is_null());
}

#[test]
fn document_symbols_and_folding_ranges() {
    let mut server = started_server();
    let _ = open_fixture(&mut server, "symbols.xml");

    let response = request(
        &mut server,
        30,
        "textDocument/documentSymbol",
        json!({ "textDocument": { "uri": uri("symbols.xml") } }),
    );
    let symbols = response["result"].as_array().unwrap();
    assert_eq!(symbols.len(), 1);
    let root = &symbols[0];
    assert_eq!(root["name"], "root");
    assert_eq!(root["detail"], "id=r1");
    assert_eq!(root["kind"], 19);
    assert_eq!(root["range"]["start"]["line"], 3);
    assert_eq!(root["range"]["end"]["line"], 9);
    assert_eq!(root["selectionRange"]["start"]["line"], 3);
    assert_eq!(root["selectionRange"]["start"]["character"], 1);
    assert_eq!(root["selectionRange"]["end"]["character"], 5);

    let children = root["children"].as_array().unwrap();
    assert_eq!(children.len(), 1);
    let group = &children[0];
    assert_eq!(group["name"], "group");
    let items = group["children"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["name"], "item");
    assert_eq!(items[0]["detail"], "id=i1");
    assert_eq!(items[0]["range"]["start"]["line"], 5);
    assert_eq!(items[1]["detail"], "id=i2");

    let response = request(
        &mut server,
        31,
        "textDocument/foldingRange",
        json!({ "textDocument": { "uri": uri("symbols.xml") } }),
    );
    let ranges = response["result"].as_array().unwrap();
    assert_eq!(
        ranges,
        &vec![
            json!({ "startLine": 1, "endLine": 2, "kind": "comment" }),
            json!({ "startLine": 3, "endLine": 8 }),
            json!({ "startLine": 4, "endLine": 6 }),
        ]
    );
}

#[test]
fn formatting_returns_edits_and_honors_configuration() {
    let mut server = started_server();
    let document_uri = uri("plain.xml");
    let _ = open_text(
        &mut server,
        &document_uri,
        "<root><a id=\"1\"/><b>text</b></root>",
    );

    let response = request(
        &mut server,
        40,
        "textDocument/formatting",
        json!({
            "textDocument": { "uri": document_uri },
            "options": { "tabSize": 2, "insertSpaces": true }
        }),
    );
    let edits = response["result"].as_array().unwrap();
    assert_eq!(edits.len(), 1);
    assert_eq!(
        edits[0]["newText"],
        "<root>\n  <a id=\"1\"/>\n  <b>text</b>\n</root>\n"
    );
    assert_eq!(
        edits[0]["range"]["start"],
        json!({"line": 0, "character": 0})
    );

    // Applying the edit leaves nothing to format.
    let formatted = edits[0]["newText"].as_str().unwrap().to_string();
    let _ = open_text(&mut server, &document_uri, &formatted);
    let response = request(
        &mut server,
        41,
        "textDocument/formatting",
        json!({ "textDocument": { "uri": document_uri } }),
    );
    assert_eq!(response["result"], json!([]));

    // Format options come from configuration.
    let notifications = server.handle(json!({
        "jsonrpc": "2.0",
        "method": "workspace/didChangeConfiguration",
        "params": {
            "settings": {
                "moxml": {
                    "format": { "indent": 4, "attributeWrap": true },
                    "schemas": []
                }
            }
        }
    }));
    assert_eq!(notifications.len(), 1);
    let response = request(
        &mut server,
        42,
        "textDocument/formatting",
        json!({
            "textDocument": { "uri": document_uri },
            "options": { "tabSize": 2, "insertSpaces": true }
        }),
    );
    assert_eq!(
        response["result"][0]["newText"],
        "<root>\n    <a\n        id=\"1\"/>\n    <b>text</b>\n</root>\n"
    );

    // A malformed document cannot be formatted.
    let _ = open_text(&mut server, &document_uri, "<root><a>");
    let response = request(
        &mut server,
        43,
        "textDocument/formatting",
        json!({ "textDocument": { "uri": document_uri } }),
    );
    assert_eq!(response["result"], json!([]));
}

#[test]
fn code_actions_fix_well_formedness_and_schema_diagnostics() {
    let mut server = started_server();

    // Rename a mismatched end tag.
    let diagnostics = publish_diagnostics(&open_fixture(&mut server, "malformed.xml"));
    let diagnostic = find_diagnostic(&diagnostics, "well-formedness").unwrap();
    let response = request(
        &mut server,
        50,
        "textDocument/codeAction",
        json!({
            "textDocument": { "uri": uri("malformed.xml") },
            "range": diagnostic["range"],
            "context": { "diagnostics": [diagnostic] }
        }),
    );
    let actions = response["result"].as_array().unwrap();
    assert_eq!(actions.len(), 1);
    assert_eq!(actions[0]["title"], "Rename end tag to 'to'");
    assert_eq!(actions[0]["kind"], "quickfix");
    let edits = actions[0]["edit"]["changes"][uri("malformed.xml")]
        .as_array()
        .unwrap();
    assert_eq!(edits.len(), 1);
    assert_eq!(edits[0]["newText"], "to");
    assert_eq!(edits[0]["range"]["start"]["line"], 1);
    assert_eq!(edits[0]["range"]["start"]["character"], 13);
    assert_eq!(edits[0]["range"]["end"]["character"], 17);

    // Add a missing required XSD attribute.
    let diagnostics = publish_diagnostics(&open_fixture(&mut server, "invalid-note.xml"));
    let diagnostic = find_diagnostic(&diagnostics, "xsd").unwrap();
    let response = request(
        &mut server,
        51,
        "textDocument/codeAction",
        json!({
            "textDocument": { "uri": uri("invalid-note.xml") },
            "range": diagnostic["range"],
            "context": { "diagnostics": [diagnostic] }
        }),
    );
    let actions = response["result"].as_array().unwrap();
    assert_eq!(actions.len(), 1);
    assert_eq!(actions[0]["title"], "Add required attribute 'id'");
    let edits = actions[0]["edit"]["changes"][uri("invalid-note.xml")]
        .as_array()
        .unwrap();
    assert_eq!(edits[0]["newText"], " id=\"\"");
    // Applying the edit produces a valid attribute on the root element.
    let broken = read_fixture("invalid-note.xml");
    let start = edits[0]["range"]["start"]["character"].as_u64().unwrap() as usize;
    let mut fixed = broken.clone();
    fixed.insert_str(start, edits[0]["newText"].as_str().unwrap());
    let document = moxml::document::Document::parse(fixed.as_bytes()).unwrap();
    assert_eq!(
        document.attribute_value(document.root(), "id").unwrap(),
        Some(String::new())
    );

    // Close an unclosed element.
    let diagnostics = publish_diagnostics(&open_fixture(&mut server, "unclosed.xml"));
    let diagnostic = find_diagnostic(&diagnostics, "well-formedness").unwrap();
    let response = request(
        &mut server,
        52,
        "textDocument/codeAction",
        json!({
            "textDocument": { "uri": uri("unclosed.xml") },
            "range": diagnostic["range"],
            "context": { "diagnostics": [diagnostic] }
        }),
    );
    let actions = response["result"].as_array().unwrap();
    assert_eq!(actions[0]["title"], "Insert missing end tag </note>");
    let edits = actions[0]["edit"]["changes"][uri("unclosed.xml")]
        .as_array()
        .unwrap();
    assert_eq!(edits[0]["newText"], "</note>");

    // Diagnostics without fixes produce no actions.
    let response = request(
        &mut server,
        53,
        "textDocument/codeAction",
        json!({
            "textDocument": { "uri": uri("unclosed.xml") },
            "range": diagnostics[0]["range"],
            "context": { "diagnostics": [json!({"code": "other", "message": "x", "range": diagnostics[0]["range"]})] }
        }),
    );
    assert_eq!(response["result"], json!([]));
}

#[test]
fn did_change_configuration_revalidates_open_documents() {
    let mut server = Server::new();
    let _ = server.handle(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "rootUri": root_uri(), "capabilities": {} }
    }));

    // Without a catalog the urn: schema location cannot be resolved.
    let diagnostics = publish_diagnostics(&open_fixture(&mut server, "catalog-invalid.xml"));
    assert!(diagnostics.is_empty(), "{diagnostics:?}");

    // Adding the catalog resolves the schema and finds the missing id.
    let notifications = server.handle(json!({
        "jsonrpc": "2.0",
        "method": "workspace/didChangeConfiguration",
        "params": { "settings": test_settings() }
    }));
    let diagnostics = publish_diagnostics(&notifications);
    let xsd = find_diagnostic(&diagnostics, "xsd").expect("xsd diagnostic after configuration");
    assert!(xsd["message"]
        .as_str()
        .unwrap()
        .contains("required but absent"));

    // Disabling validation keeps only well-formedness diagnostics.
    let notifications = server.handle(json!({
        "jsonrpc": "2.0",
        "method": "workspace/didChangeConfiguration",
        "params": { "settings": { "moxml": { "validation": false } } }
    }));
    let diagnostics = publish_diagnostics(&notifications);
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
}

#[test]
fn tolerates_tolerance_free_requests_for_unknown_documents() {
    let mut server = started_server();
    for (id, method, params) in [
        (
            60,
            "textDocument/hover",
            json!({"textDocument": {"uri": "file:///nope.xml"}, "position": {"line": 0, "character": 0}}),
        ),
        (
            61,
            "textDocument/completion",
            json!({"textDocument": {"uri": "file:///nope.xml"}, "position": {"line": 0, "character": 0}}),
        ),
        (
            62,
            "textDocument/documentSymbol",
            json!({"textDocument": {"uri": "file:///nope.xml"}}),
        ),
        (
            63,
            "textDocument/foldingRange",
            json!({"textDocument": {"uri": "file:///nope.xml"}}),
        ),
        (
            64,
            "textDocument/formatting",
            json!({"textDocument": {"uri": "file:///nope.xml"}}),
        ),
        (
            65,
            "textDocument/codeAction",
            json!({"textDocument": {"uri": "file:///nope.xml"}, "range": {}, "context": {"diagnostics": []}}),
        ),
    ] {
        let response = request(&mut server, id, method, params);
        assert!(response["error"].is_null(), "{response}");
    }
}

#[test]
fn stdio_binary_round_trip() {
    let mut child = Command::new(BIN)
        .args(["lsp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut reader = std::io::BufReader::new(child.stdout.take().unwrap());
    fn send(stdin: &mut std::process::ChildStdin, message: &Value) {
        write_message(stdin, message).unwrap();
    }
    fn receive(reader: &mut std::io::BufReader<std::process::ChildStdout>) -> Value {
        match read_message(reader).unwrap() {
            Some(Frame::Message(value)) => value,
            other => panic!("unexpected frame: {other:?}"),
        }
    }

    send(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "rootUri": root_uri(),
                "capabilities": {},
                "initializationOptions": test_settings()
            }
        }),
    );
    let initialize = receive(&mut reader);
    assert_eq!(initialize["id"], 1);
    assert_eq!(initialize["result"]["capabilities"]["hoverProvider"], true);
    send(
        &mut stdin,
        &json!({"jsonrpc": "2.0", "method": "initialized", "params": {}}),
    );

    // didOpen of an invalid document yields publishDiagnostics.
    send(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": { "textDocument": {
                "uri": uri("invalid-note.xml"),
                "languageId": "xml",
                "version": 1,
                "text": read_fixture("invalid-note.xml")
            }}
        }),
    );
    let diagnostics = receive(&mut reader);
    assert_eq!(diagnostics["method"], "textDocument/publishDiagnostics");
    assert_eq!(diagnostics["params"]["uri"], uri("invalid-note.xml"));
    let list = diagnostics["params"]["diagnostics"].as_array().unwrap();
    assert!(list.iter().any(|diagnostic| diagnostic["code"] == "xsd"));

    // Completion over the fixture workspace.
    send(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": { "textDocument": {
                "uri": uri("note.xml"),
                "languageId": "xml",
                "version": 1,
                "text": NOTE_WITH_SCHEMA
            }}
        }),
    );
    let diagnostics = receive(&mut reader);
    assert_eq!(diagnostics["params"]["diagnostics"], json!([]));
    send(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "textDocument/completion",
            "params": {
                "textDocument": { "uri": uri("note.xml") },
                "position": { "line": 0, "character": NOTE_WITH_SCHEMA.find("<body>").unwrap() }
            }
        }),
    );
    let completion = receive(&mut reader);
    assert_eq!(completion["id"], 2);
    let labels: Vec<&str> = completion["result"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["label"].as_str())
        .collect();
    assert!(labels.contains(&"to"), "{labels:?}");

    // Malformed JSON frame gets a ParseError response.
    let body = b"nope";
    stdin
        .write_all(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes())
        .unwrap();
    stdin.write_all(body).unwrap();
    stdin.flush().unwrap();
    let error = receive(&mut reader);
    assert_eq!(error["error"]["code"], -32700);
    assert!(error["id"].is_null());

    // Unknown method gets MethodNotFound.
    send(
        &mut stdin,
        &json!({"jsonrpc": "2.0", "id": 3, "method": "moxml/unknown"}),
    );
    let unknown = receive(&mut reader);
    assert_eq!(unknown["error"]["code"], -32601);

    send(
        &mut stdin,
        &json!({"jsonrpc": "2.0", "id": 4, "method": "shutdown"}),
    );
    let shutdown = receive(&mut reader);
    assert_eq!(shutdown["result"], Value::Null);
    send(&mut stdin, &json!({"jsonrpc": "2.0", "method": "exit"}));
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(0));
}
