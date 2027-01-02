//! End-to-end tests for the `moxml mcp` JSON-RPC 2.0 stdio server.
//!
//! Each test drives the real binary through the stdio transport with a
//! synchronous JSON-RPC client, asserting the MCP handshake, tool
//! schemas, deterministic structured outputs, SARIF projection and
//! safe-default/XXE refusal.

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_moxml");

struct Client {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl Client {
    fn spawn() -> Client {
        let mut child = Command::new(BIN)
            .arg("mcp")
            .arg("--stdio")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn moxml mcp");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Client {
            child,
            stdin,
            stdout,
            next_id: 1,
        }
    }

    fn send(&mut self, message: &Value) {
        let line = serde_json::to_string(message).unwrap();
        writeln!(self.stdin, "{line}").unwrap();
        self.stdin.flush().unwrap();
    }

    fn send_raw(&mut self, line: &str) {
        writeln!(self.stdin, "{line}").unwrap();
        self.stdin.flush().unwrap();
    }

    fn recv(&mut self) -> Value {
        let mut line = String::new();
        let read = self.stdout.read_line(&mut line).unwrap();
        assert!(read > 0, "server closed stdout before responding");
        serde_json::from_str(&line).unwrap_or_else(|error| {
            panic!("server response is not JSON: {error}: {line}");
        })
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }));
        let response = self.recv();
        assert_eq!(
            response.get("id").and_then(Value::as_u64),
            Some(id),
            "response id mismatch: {response}"
        );
        assert_eq!(response["jsonrpc"], "2.0");
        response
    }

    fn initialize(&mut self, protocol_version: &str) -> Value {
        let response = self.request(
            "initialize",
            json!({
                "protocolVersion": protocol_version,
                "capabilities": {},
                "clientInfo": {"name": "mcp-test", "version": "1.0"},
            }),
        );
        self.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        response
    }

    fn call_tool_response(&mut self, name: &str, arguments: Value) -> Value {
        let response = self.request("tools/call", json!({"name": name, "arguments": arguments}));
        assert!(
            response.get("error").is_none(),
            "protocol error from {name}: {response}"
        );
        response["result"].clone()
    }

    fn call_tool(&mut self, name: &str, arguments: Value) -> Value {
        let result = self.call_tool_response(name, arguments);
        let text = result["content"][0]["text"].as_str().unwrap_or("");
        let parsed: Value = serde_json::from_str(text)
            .unwrap_or_else(|error| panic!("tool content is not JSON: {error}: {text}"));
        assert_eq!(
            parsed, result["structuredContent"],
            "structuredContent must match text content"
        );
        let is_error = result["isError"].as_bool().unwrap();
        assert_eq!(
            parsed["ok"].as_bool(),
            Some(!is_error),
            "ok must mirror isError: {parsed}"
        );
        parsed
    }

    fn close(mut self) {
        drop(self.stdin);
        let status = self.child.wait().expect("wait for moxml mcp");
        assert!(status.success(), "moxml mcp exited with {status}");
    }
}

fn initialized_client() -> Client {
    let mut client = Client::spawn();
    let response = client.initialize("2025-06-18");
    assert_eq!(response["result"]["protocolVersion"], "2025-06-18");
    client
}

#[test]
fn handshake_tools_list_and_protocol_errors() {
    let mut client = Client::spawn();
    // Before initialize the server refuses requests.
    let uninitialized = client.request("tools/list", json!({}));
    assert_eq!(uninitialized["error"]["code"], -32002);

    let initialized = client.initialize("2025-06-18");
    let result = &initialized["result"];
    assert_eq!(result["protocolVersion"], "2025-06-18");
    assert_eq!(result["capabilities"]["tools"]["listChanged"], false);
    assert_eq!(result["serverInfo"]["name"], "moxml");
    assert_eq!(result["serverInfo"]["version"], env!("CARGO_PKG_VERSION"));
    assert!(result["instructions"]
        .as_str()
        .unwrap()
        .contains("schema_oracle"));

    // Notifications produce no reply: the next line is the ping response.
    let ping = client.request("ping", json!({}));
    assert_eq!(ping["result"], json!({}));

    let listed = client.request("tools/list", json!({}));
    let tools = listed["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    let mut expected = vec![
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
    if cfg!(feature = "crypto") {
        expected.push("sign_xml");
        expected.push("verify_signature");
        expected.sort_unstable();
    }
    assert_eq!(names, expected);
    for tool in tools {
        assert!(tool["title"].is_string());
        assert!(!tool["description"].as_str().unwrap().is_empty());
        assert_eq!(tool["inputSchema"]["type"], "object");
        assert_eq!(
            tool["_meta"]["moxml.toolSchemaVersion"],
            moxml::mcp::TOOL_SCHEMA_VERSION
        );
        assert_eq!(tool["annotations"]["readOnlyHint"], true);
    }
    assert_eq!(
        tools
            .iter()
            .find(|tool| tool["name"] == "validate")
            .unwrap()["inputSchema"]["required"],
        json!(["xml"])
    );

    let unknown_method = client.request("no/such/method", json!({}));
    assert_eq!(unknown_method["error"]["code"], -32601);

    let unknown_tool = client.request(
        "tools/call",
        json!({"name": "does_not_exist", "arguments": {}}),
    );
    assert_eq!(unknown_tool["error"]["code"], -32602);

    let bad_jsonrpc = client.request("ping", json!({}));
    assert!(bad_jsonrpc["result"].is_object());

    client.send_raw("{not json");
    let parse_error = client.recv();
    assert_eq!(parse_error["error"]["code"], -32700);
    assert_eq!(parse_error["id"], Value::Null);

    // The server stays alive after a parse error.
    let pong = client.request("ping", json!({}));
    assert_eq!(pong["result"], json!({}));

    // Unsupported requested protocol versions negotiate to the newest.
    let mut other = Client::spawn();
    let response = other.initialize("1999-01-01");
    assert_eq!(
        response["result"]["protocolVersion"],
        moxml::mcp::SUPPORTED_PROTOCOL_VERSIONS[0]
    );
    other.close();
    client.close();
}

#[test]
fn parse_format_and_spans_are_deterministic() {
    let mut client = initialized_client();
    let xml = "<root a=\"1\"><child>text</child></root>";

    let parsed = client.call_tool("parse", json!({"xml": xml}));
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["root"]["name"], "root");
    assert_eq!(parsed["root"]["namespace"], Value::Null);
    assert_eq!(parsed["element_count"], 2);
    assert_eq!(parsed["attribute_count"], 1);
    assert_eq!(parsed["doctype_present"], false);
    assert_eq!(parsed["xml"], xml);
    let parsed_again = client.call_tool("parse", json!({"xml": xml}));
    assert_eq!(parsed, parsed_again);

    let no_xml = client.call_tool("parse", json!({"xml": xml, "include_xml": false}));
    assert!(no_xml.get("xml").is_none());

    let formatted = client.call_tool("format", json!({"xml": xml, "indent": 2}));
    assert_eq!(
        formatted["formatted"],
        "<root a=\"1\">\n  <child>text</child>\n</root>\n"
    );
    let formatted_again = client.call_tool(
        "format",
        json!({"xml": formatted["formatted"], "indent": 2}),
    );
    assert_eq!(formatted, formatted_again);

    let spans = client.call_tool("parse_with_spans", json!({"xml": xml}));
    assert_eq!(spans["element_count"], 2);
    assert_eq!(spans["attribute_count"], 1);
    let elements = spans["elements"].as_array().unwrap();
    assert_eq!(elements.len(), 2);
    let root = &elements[0];
    assert_eq!(root["index"], 0);
    assert_eq!(root["path"], "/root[1]");
    assert_eq!(root["name"], "root");
    assert_eq!(root["span"], json!({"start": 0, "end": xml.len()}));
    assert_eq!(root["start_tag"], json!({"start": 0, "end": 12}));
    assert_eq!(root["end_tag"], json!({"start": 31, "end": 38}));
    assert_eq!(root["line"], 1);
    assert_eq!(root["column"], 1);
    let attribute = &root["attributes"][0];
    assert_eq!(attribute["name"], "a");
    assert_eq!(attribute["value"], "1");
    assert_eq!(attribute["value_span"], json!({"start": 9, "end": 10}));
    let child = &elements[1];
    assert_eq!(child["path"], "/root[1]/child[1]");
    assert_eq!(child["span"], json!({"start": 12, "end": 31}));
    assert_eq!(child["attributes"], json!([]));

    let malformed = client.call_tool("parse", json!({"xml": "<root><a></root>"}));
    assert_eq!(malformed["ok"], false);
    assert_eq!(malformed["error"]["code"], "malformed_xml");
    assert!(malformed["error"]["line"].is_number());
    assert!(malformed["error"]["offset"].is_number());

    let xxe = r#"<!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>"#;
    let refused = client.call_tool("parse", json!({"xml": xxe}));
    assert_eq!(refused["error"]["code"], "doctype_forbidden");
    let opted = client.call_tool("parse", json!({"xml": xxe, "allow_doctype": true}));
    assert_eq!(opted["error"]["code"], "external_entity");
    assert_eq!(opted["ok"], false);

    let internal_entity = "<!DOCTYPE root [<!ENTITY e \"hi\">]><root>&e;</root>";
    let allowed_default = client.call_tool("parse", json!({"xml": internal_entity}));
    assert_eq!(allowed_default["error"]["code"], "doctype_forbidden");
    let allowed_opt = client.call_tool(
        "parse",
        json!({"xml": internal_entity, "allow_doctype": true}),
    );
    assert_eq!(allowed_opt["ok"], true);
    assert_eq!(allowed_opt["doctype_present"], true);
    assert_eq!(
        allowed_opt["xml"],
        "<!DOCTYPE root [<!ENTITY e \"hi\">]>\n<root>hi</root>"
    );

    let unknown_argument = client.call_tool_response("parse", json!({"xml": "<a/>", "extra": 1}));
    assert_eq!(unknown_argument["isError"], true);
    let parsed_error: Value =
        serde_json::from_str(unknown_argument["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(parsed_error["error"]["code"], "invalid_arguments");

    client.close();
}

const NOTE_XSD: &str = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:element name="note" type="noteType">
    <xs:annotation>
      <xs:documentation>A note document.</xs:documentation>
    </xs:annotation>
  </xs:element>
  <xs:element name="memo" type="xs:string"/>
  <xs:complexType name="noteType">
    <xs:sequence>
      <xs:element name="to" type="xs:string">
        <xs:annotation>
          <xs:documentation>Recipient of the note.</xs:documentation>
        </xs:annotation>
      </xs:element>
      <xs:element name="item" minOccurs="0" maxOccurs="unbounded">
        <xs:complexType>
          <xs:choice>
            <xs:element ref="memo"/>
            <xs:element name="link" type="xs:anyURI"/>
          </xs:choice>
          <xs:attribute name="lang" use="required">
            <xs:simpleType>
              <xs:restriction base="xs:string">
                <xs:enumeration value="en"/>
                <xs:enumeration value="ja"/>
              </xs:restriction>
            </xs:simpleType>
          </xs:attribute>
        </xs:complexType>
      </xs:element>
    </xs:sequence>
    <xs:attribute name="id" type="xs:ID" use="required">
      <xs:annotation>
        <xs:documentation>Unique identifier.</xs:documentation>
      </xs:annotation>
    </xs:attribute>
    <xs:attribute name="priority" type="priorityType"/>
  </xs:complexType>
  <xs:simpleType name="priorityType">
    <xs:restriction base="xs:string">
      <xs:enumeration value="low"/>
      <xs:enumeration value="medium"/>
      <xs:enumeration value="high"/>
    </xs:restriction>
  </xs:simpleType>
</xs:schema>"#;

#[test]
fn validation_json_sarif_and_schema_oracle() {
    let mut client = initialized_client();
    let valid_doc = r#"<note id="n1" priority="high"><to>Ada</to><item lang="en"><memo>Buy milk</memo></item></note>"#;
    let invalid_doc = r#"<note><item><link>https://example.test</link></item></note>"#;

    let valid = client.call_tool("validate", json!({"xml": valid_doc, "xsd": NOTE_XSD}));
    assert_eq!(valid["ok"], true);
    assert_eq!(valid["valid"], true);
    assert_eq!(valid["validators"], json!(["xsd"]));
    assert_eq!(valid["findings"], json!([]));
    assert_eq!(valid["sarif"]["version"], "2.1.0");
    assert_eq!(valid["sarif"]["runs"][0]["results"], json!([]));

    let invalid = client.call_tool(
        "validate",
        json!({"xml": invalid_doc, "xsd": NOTE_XSD, "artifact_uri": "note.xml"}),
    );
    assert_eq!(invalid["ok"], true);
    assert_eq!(invalid["valid"], false);
    let findings = invalid["findings"].as_array().unwrap();
    assert!(!findings.is_empty());
    for finding in findings {
        assert_eq!(finding["validator"], "xsd");
        assert_eq!(finding["code"], "xsd_validation_error");
        assert_eq!(finding["severity"], "error");
        assert_eq!(finding["failing"], true);
    }
    let sarif_log = &invalid["sarif"];
    assert_eq!(sarif_log["version"], "2.1.0");
    assert_eq!(sarif_log["runs"][0]["tool"]["driver"]["name"], "moxml");
    assert_eq!(
        sarif_log["runs"][0]["artifacts"][0]["location"]["uri"],
        "note.xml"
    );
    let sarif_results = sarif_log["runs"][0]["results"].as_array().unwrap();
    assert_eq!(sarif_results.len(), findings.len());
    assert_eq!(sarif_results[0]["ruleId"], "xsd_validation_error");
    assert_eq!(sarif_results[0]["level"], "error");

    let invalid_again = client.call_tool(
        "validate",
        json!({"xml": invalid_doc, "xsd": NOTE_XSD, "artifact_uri": "note.xml"}),
    );
    assert_eq!(
        invalid, invalid_again,
        "validation output must be deterministic"
    );

    let compile_error = client.call_tool(
        "validate",
        json!({"xml": valid_doc, "xsd": "<xs:schema xmlns:xs=\"http://www.w3.org/2001/XMLSchema\">"}),
    );
    assert_eq!(compile_error["error"]["code"], "xsd_compile_error");
    assert_eq!(compile_error["error"]["validator"], "xsd");

    let bad_version = client.call_tool(
        "validate",
        json!({"xml": valid_doc, "xsd": NOTE_XSD, "schema_version": "9.9"}),
    );
    assert_eq!(bad_version["error"]["code"], "invalid_arguments");

    // RELAX NG
    let rng = r#"<element name="root" xmlns="http://relaxng.org/ns/structure/1.0">
      <element name="item"><text/></element>
    </element>"#;
    let rng_ok = client.call_tool(
        "validate",
        json!({"xml": "<root><item>x</item></root>", "relaxng": rng}),
    );
    assert_eq!(rng_ok["valid"], true);
    let rng_bad = client.call_tool(
        "validate",
        json!({"xml": "<root><other/></root>", "relaxng": rng}),
    );
    assert_eq!(rng_bad["valid"], false);
    assert_eq!(rng_bad["findings"][0]["validator"], "relaxng");
    assert_eq!(rng_bad["findings"][0]["code"], "relaxng_validation_error");

    // Schematron
    let sch = r#"<schema xmlns="http://purl.oclc.org/dsdl/schematron">
      <pattern id="p"><rule context="root">
        <assert id="a1" test="@id">root needs id</assert>
        <report id="r1" test="not(@id)">missing id report</report>
      </rule></pattern>
    </schema>"#;
    let sch_bad = client.call_tool("validate", json!({"xml": "<root/>", "schematron": sch}));
    assert_eq!(sch_bad["valid"], false);
    let findings = sch_bad["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 2);
    let assert_finding = findings
        .iter()
        .find(|finding| finding["code"] == "schematron_assert_failed")
        .unwrap();
    assert_eq!(assert_finding["failing"], true);
    assert_eq!(assert_finding["severity"], "error");
    assert_eq!(assert_finding["path"], "/root[1]");
    let report_finding = findings
        .iter()
        .find(|finding| finding["code"] == "schematron_report")
        .unwrap();
    assert_eq!(report_finding["failing"], false);
    assert_eq!(report_finding["severity"], "warning");
    assert_eq!(report_finding["pattern"], "p");
    assert_eq!(report_finding["assertion"], "r1");
    assert_eq!(report_finding["test"], "not(@id)");
    assert_eq!(sch_bad["summary"]["reports"], 1);

    let sch_ok = client.call_tool(
        "validate",
        json!({"xml": "<root id=\"x\"/>", "schematron": sch}),
    );
    assert_eq!(sch_ok["valid"], true);
    assert_eq!(sch_ok["findings"], json!([]));
    assert_eq!(sch_ok["summary"]["reports"], 0);

    // DTD is explicitly unsupported.
    let dtd = client.call_tool_response(
        "validate",
        json!({"xml": "<root/>", "dtd": "<!ELEMENT root EMPTY>"}),
    );
    assert_eq!(dtd["isError"], true);
    let dtd_error: Value =
        serde_json::from_str(dtd["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(dtd_error["error"]["code"], "unsupported_validator");
    assert_eq!(dtd_error["error"]["validator"], "dtd");

    // Schema oracle: root listing.
    let roots = client.call_tool("schema_oracle", json!({"schema": NOTE_XSD}));
    assert_eq!(roots["ok"], true);
    assert_eq!(roots["schema_type"], "xsd");
    let root_names: Vec<&str> = roots["roots"]
        .as_array()
        .unwrap()
        .iter()
        .map(|root| root["name"].as_str().unwrap())
        .collect();
    assert_eq!(root_names, vec!["memo", "note"]);

    // Schema oracle: note element.
    let note = client.call_tool(
        "schema_oracle",
        json!({"schema": NOTE_XSD, "path": "/note"}),
    );
    assert_eq!(note["ok"], true);
    assert_eq!(note["element"]["name"], "note");
    assert_eq!(note["element"]["type"], "noteType");
    assert_eq!(note["content"]["allowed_children"], json!(["to", "item"]));
    assert_eq!(note["content"]["required_sequence"], json!(["to"]));
    assert_eq!(note["allowed_children"], json!(["to", "item"]));
    assert_eq!(note["required_sequence"], json!(["to"]));
    assert!(note["content"]["summary"]
        .as_str()
        .unwrap()
        .contains("sequence(to, item*)"));
    let attrs = note["attributes"].as_array().unwrap();
    let id_attr = attrs.iter().find(|a| a["name"] == "id").unwrap();
    assert_eq!(id_attr["required"], true);
    assert_eq!(id_attr["type"], "xs:ID");
    assert_eq!(id_attr["documentation"], "Unique identifier.");
    let priority = attrs.iter().find(|a| a["name"] == "priority").unwrap();
    assert_eq!(priority["enumerations"], json!(["low", "medium", "high"]));
    assert!(note["hints"]
        .as_array()
        .unwrap()
        .iter()
        .any(|hint| hint.as_str().unwrap().contains("Required attributes: id")));

    // Schema oracle: nested item (choice + qualified attribute enum).
    let item = client.call_tool(
        "schema_oracle",
        json!({"schema": NOTE_XSD, "path": "/note/item[2]"}),
    );
    assert_eq!(item["element"]["name"], "item");
    assert_eq!(item["content"]["allowed_children"], json!(["memo", "link"]));
    assert!(item["content"]["summary"]
        .as_str()
        .unwrap()
        .contains("choice(memo | link)"));
    assert_eq!(item["attributes"][0]["name"], "lang");
    assert_eq!(item["attributes"][0]["required"], true);
    assert_eq!(item["attributes"][0]["enumerations"], json!(["en", "ja"]));
    assert!(item["hints"]
        .as_array()
        .unwrap()
        .iter()
        .any(|hint| hint.as_str().unwrap().contains("Choose one of: memo, link")));

    let item_by_name = client.call_tool(
        "schema_oracle",
        json!({"schema": NOTE_XSD, "element": "item"}),
    );
    assert_eq!(item_by_name["ok"], true);
    assert_eq!(item_by_name["element"]["name"], "item");
    assert_eq!(
        item_by_name["content"]["allowed_children"],
        json!(["memo", "link"])
    );

    let missing = client.call_tool(
        "schema_oracle",
        json!({"schema": NOTE_XSD, "path": "/note/nope"}),
    );
    assert_eq!(missing["error"]["code"], "schema_oracle_path_not_found");
    assert!(missing["error"]["message"]
        .as_str()
        .unwrap()
        .contains("allowed children at /note: to, item"));

    let unsupported = client.call_tool(
        "schema_oracle",
        json!({"schema": NOTE_XSD, "schema_type": "relaxng"}),
    );
    assert_eq!(unsupported["error"]["code"], "unsupported_validator");
    assert_eq!(unsupported["error"]["validator"], "relaxng");

    client.close();
}

#[test]
fn xpath_xslt_c14n_and_diff() {
    let mut client = initialized_client();
    let xml =
        r#"<root xmlns:p="urn:x"><p:item id="1">one</p:item><p:item id="2">two</p:item></root>"#;

    let nodes = client.call_tool(
        "xpath",
        json!({"xml": xml, "expression": "//p:item/@id", "namespaces": {"p": "urn:x"}}),
    );
    assert_eq!(nodes["ok"], true);
    let result = nodes["result"].as_array().unwrap();
    assert_eq!(result.len(), 2);
    assert_eq!(result[0]["kind"], "attribute");
    assert_eq!(result[0]["name"], "id");
    assert_eq!(result[0]["value"], "1");
    assert_eq!(result[0]["path"], "/root[1]/item[1]/@id");
    assert_eq!(result[0]["xml"], Value::Null);

    let scalar = client.call_tool(
        "xpath",
        json!({"xml": xml, "expression": "count(//p:item)", "namespaces": {"p": "urn:x"}}),
    );
    assert_eq!(scalar["result"], 2);

    let boolean = client.call_tool(
        "xpath",
        json!({"xml": xml, "expression": "boolean(//p:item)", "namespaces": {"p": "urn:x"}}),
    );
    assert_eq!(boolean["result"], true);

    let xpath_error = client.call_tool(
        "xpath",
        json!({"xml": xml, "expression": "//*[", "namespaces": {}}),
    );
    assert_eq!(xpath_error["error"]["code"], "xpath_error");

    let stylesheet = r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
      <xsl:param name="who">world</xsl:param>
      <xsl:template match="/"><out><xsl:value-of select="$who"/></out></xsl:template>
    </xsl:stylesheet>"#;
    let transformed = client.call_tool(
        "xslt",
        json!({"xml": "<root/>", "stylesheet": stylesheet, "params": {"who": "Ada"}}),
    );
    assert_eq!(transformed["ok"], true);
    assert_eq!(
        transformed["output"],
        "<?xml version=\"1.0\"?>\n<out>Ada</out>"
    );
    let bad_xslt = client.call_tool(
        "xslt",
        json!({"xml": "<root/>", "stylesheet": "<xsl:stylesheet xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\">"}),
    );
    assert_eq!(bad_xslt["error"]["code"], "xslt_error");

    let canonical = client.call_tool("c14n", json!({"xml": "<r b=\"2\" a=\"1\"><x/></r>"}));
    assert_eq!(canonical["ok"], true);
    assert_eq!(canonical["algorithm"], "c14n-1.0");
    assert_eq!(canonical["canonical"], "<r a=\"1\" b=\"2\"><x></x></r>");
    assert_eq!(
        canonical["digest"],
        sha256_hex(canonical["canonical"].as_str().unwrap().as_bytes())
    );
    let exclusive = client.call_tool(
        "c14n",
        json!({"xml": "<r xmlns=\"urn:a\" xmlns:unused=\"urn:b\"><x/></r>", "exclusive": true}),
    );
    assert_eq!(exclusive["algorithm"], "exclusive-c14n-1.0");
    assert!(!exclusive["canonical"].as_str().unwrap().contains("unused"));

    let equal = client.call_tool(
        "diff",
        json!({"left": "<root a=\"1\"><x>same</x></root>", "right": "<root a=\"1\"><x>same</x></root>"}),
    );
    assert_eq!(equal["equal"], true);
    assert_eq!(equal["changes"], json!([]));
    let changed = client.call_tool(
        "diff",
        json!({"left": "<root a=\"1\"><x>same</x></root>", "right": "<root a=\"2\"><x>changed</x></root>"}),
    );
    assert_eq!(changed["equal"], false);
    let changes = changed["changes"].as_array().unwrap();
    assert_eq!(changes.len(), 2);
    assert_eq!(changes[0]["kind"], "attribute");
    assert_eq!(changes[0]["op"], "changed");
    assert_eq!(changes[0]["path"], "/root[1]");
    assert_eq!(changes[0]["before"], "1");
    assert_eq!(changes[0]["after"], "2");
    assert_eq!(changes[1]["kind"], "text");
    assert_eq!(changes[1]["path"], "/root[1]/x[1]");

    client.close();
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

// Test-only RSA key (never used outside the test suite).
#[cfg(feature = "crypto")]
const RSA_PRIVATE_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIICdgIBADANBgkqhkiG9w0BAQEFAASCAmAwggJcAgEAAoGBAL1EXimw62YbQdQq
sB1rluzxKmCw33RVXqVn65A5HtEvlMPHTbkvaADFQPI3+xB+dyF+QSzo9dRquXG/
fEPQ0K6v2X1tSjGyYfJWvrNeDAG3MXJkQycxF+yVWScDfMavCkOS0mFcNnE5MeK2
McHTbBp0kv0bwKqovUpVpE5N5ootAgMBAAECgYB4SpyiWMy0P7yuEVePy1LIU1sA
y0mqUZvu+saQCo3YnCor6F8wxL2QR85IZGYQjKBAzFK2LXYYxKAKeI6NN4l5c2uP
u0Fzwy8YUEdmlxYzYAW1P4PMGMSce/UzFmDakDSkNmCPo2zwPD8PYxYrHAb2V8P6
IKlhFxhJDuLR1Yj9IQJBAPi4XqcBdx7m2OnFCAwBzPx7wVbjJWvIOA9h1PF7DMSW
Gu5C5mvUB3NbmR2Kc6URZ4mACw9HE1kf4WacDOReVqUCQQDCzoXhmIp2D42jbkQe
pe5OkfBGYpvr8Nu5qYSUtVG/JDotYmx3GGxiO6AQTpFpQEmFm4K41jzVJBMGDlRa
IZbpAkA5s2wiCnD8Nkn0UcWAI5rOqFc+NQwlaRm4V9Xy/70CjmBJDjQup83isUlg
VRJnJRaEC7SFItQWRRMhnupOwKQRAkAj4XQpXDZMjorRClNDrd5Z3Gl8HVeIuqFN
7ho8ZbU71olcqJ8/xGDaKw9NUZtY3n1sPXtzXgpwW6ehWuxQeZVZAkEAmPyh3gbo
+FbBrPfVDa4yngy8Qns+abqlCiWU25MXlAHPguosjVO+cJdlfEkT5KK/1azDAtIn
FRxNewsT3tG5oA==
-----END PRIVATE KEY-----
";

#[cfg(feature = "crypto")]
#[test]
fn xml_signature_sign_and_verify() {
    let mut client = initialized_client();
    let signed = client.call_tool(
        "sign_xml",
        json!({"xml": "<doc><greeting>Hello</greeting></doc>", "key_pem": RSA_PRIVATE_PEM}),
    );
    assert_eq!(signed["ok"], true);
    let signed_xml = signed["xml"].as_str().unwrap();
    assert!(signed_xml.contains("Signature"));
    assert_eq!(
        signed["signature"]["signature_method"],
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
    );
    assert_eq!(signed["signature"]["references"][0]["uri"], "");

    let verified = client.call_tool(
        "verify_signature",
        json!({"xml": signed_xml, "key_pem": RSA_PRIVATE_PEM}),
    );
    assert_eq!(verified["ok"], true);
    assert_eq!(verified["valid"], true);
    assert_eq!(verified["signature_count"], 1);
    assert_eq!(verified["signatures"][0]["code"], "valid");
    assert_eq!(verified["signatures"][0]["coverage"]["covers_root"], true);
    assert_eq!(verified["signatures"][0]["references"][0]["valid"], true);

    let tampered = signed_xml.replace("Hello", "Goodbye");
    let tampered_result = client.call_tool(
        "verify_signature",
        json!({"xml": tampered, "key_pem": RSA_PRIVATE_PEM}),
    );
    assert_eq!(tampered_result["valid"], false);
    assert_eq!(tampered_result["signatures"][0]["code"], "digest_mismatch");
    assert_eq!(tampered_result["error"]["code"], "digest_mismatch");

    let no_key = client.call_tool("verify_signature", json!({"xml": signed_xml}));
    assert_eq!(no_key["valid"], false);
    assert_eq!(no_key["signatures"][0]["code"], "key_unavailable");

    let unsigned = client.call_tool(
        "verify_signature",
        json!({"xml": "<root/>", "key_pem": RSA_PRIVATE_PEM}),
    );
    assert_eq!(unsigned["valid"], false);
    assert_eq!(unsigned["error"]["code"], "no_signature");

    let bad_key = client.call_tool(
        "sign_xml",
        json!({"xml": "<root/>", "key_pem": "not a pem"}),
    );
    assert_eq!(bad_key["error"]["code"], "key_error");

    client.close();
}

#[test]
fn capabilities_report_supported_and_unsupported_surfaces() {
    let mut client = initialized_client();
    let caps = client.call_tool("capabilities", json!({}));
    assert_eq!(caps["ok"], true);
    assert_eq!(caps["server"]["name"], "moxml");
    assert_eq!(caps["tool_schema_version"], moxml::mcp::TOOL_SCHEMA_VERSION);
    assert_eq!(caps["tools"], json!(moxml::mcp::TOOL_NAMES));
    assert_eq!(caps["validators"]["xsd"], true);
    assert_eq!(caps["validators"]["relaxng"], true);
    assert_eq!(caps["validators"]["schematron"], true);
    assert_eq!(caps["validators"]["dtd"], false);
    assert_eq!(caps["features"]["signature"], cfg!(feature = "crypto"));
    assert_eq!(caps["features"]["xades"], cfg!(feature = "crypto"));
    assert_eq!(caps["features"]["merge"], false);
    assert_eq!(caps["features"]["schema_oracle"], json!(["xsd"]));
    assert_eq!(
        caps["features"]["c14n"],
        json!(["c14n-1.0", "exclusive-c14n-1.0"])
    );
    client.close();
}
