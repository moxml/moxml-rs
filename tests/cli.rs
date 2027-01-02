//! Integration tests for the `moxml` command-line binary.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_moxml");
static NEXT_FILE: AtomicUsize = AtomicUsize::new(0);

fn temp_path(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("moxml-cli");
    fs::create_dir_all(&dir).unwrap();
    let index = NEXT_FILE.fetch_add(1, Ordering::SeqCst);
    dir.join(format!("{}-{}-{}", std::process::id(), index, name))
}

fn write_file(name: &str, contents: &str) -> PathBuf {
    let path = temp_path(name);
    fs::write(&path, contents).unwrap();
    path
}

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().unwrap()
}

fn run_stdin(args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(BIN)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(stdin) = child.stdin.as_mut() {
        if let Err(err) = stdin.write_all(input) {
            // The child may reject its arguments and exit before reading
            // stdin (e.g. `fmt file -`); a BrokenPipe here is expected.
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::BrokenPipe,
                "writing test stdin: {err}"
            );
        }
    }
    child.wait_with_output().unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

fn path_str(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn json_stdout(output: &Output) -> Value {
    serde_json::from_str(&stdout(output)).unwrap()
}

#[test]
fn help_and_version() {
    let help = run(&["--help"]);
    assert_eq!(help.status.code(), Some(0));
    let text = stdout(&help);
    assert!(text.contains("moxml — command-line tool for the moxml XML processing model"));
    for command in [
        "xpath", "validate", "c14n", "digest", "diff", "format", "fmt", "lsp", "mcp", "verify",
    ] {
        assert!(text.contains(command), "help missing {command}: {text}");
    }
    assert_eq!(stdout(&run(&["-h"])), text);

    let version = run(&["--version"]);
    assert_eq!(version.status.code(), Some(0));
    assert_eq!(
        stdout(&version),
        format!("moxml {}\n", env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(stdout(&run(&["-V"])), stdout(&version));

    let command_help = run(&["help", "xpath"]);
    assert_eq!(command_help.status.code(), Some(0));
    assert!(stdout(&command_help).contains("Evaluate an XPath 1.0 expression"));
    for command in [
        "xpath", "validate", "c14n", "digest", "diff", "format", "fmt", "lsp", "mcp", "verify",
    ] {
        let output = run(&[command, "--help"]);
        assert_eq!(output.status.code(), Some(0), "{command} --help");
        assert!(stdout(&output).contains("Usage:"), "{command} --help");
    }

    let unknown_command = run(&["frobnicate"]);
    assert_eq!(unknown_command.status.code(), Some(2));
    assert!(stderr(&unknown_command).contains("unknown command 'frobnicate'"));

    let unknown_help = run(&["help", "frobnicate"]);
    assert_eq!(unknown_help.status.code(), Some(2));

    let missing_command = run(&[]);
    assert_eq!(missing_command.status.code(), Some(2));
    assert!(stderr(&missing_command).contains("missing command"));

    let unknown_option = run(&["c14n", "--bogus", "file.xml"]);
    assert_eq!(unknown_option.status.code(), Some(2));
    assert!(stderr(&unknown_option).contains("unknown option '--bogus'"));

    let bad_positionals = run(&["xpath", "//item"]);
    assert_eq!(bad_positionals.status.code(), Some(2));
    assert!(stderr(&bad_positionals).contains("expected 2 positional argument(s)"));

    let missing_value = run(&["xpath", "//item", "file.xml", "--ns"]);
    assert_eq!(missing_value.status.code(), Some(2));
    assert!(stderr(&missing_value).contains("option '--ns' requires a value"));

    let duplicate_value = run(&["validate", "file.xml", "--xsd", "a.xsd", "--xsd", "b.xsd"]);
    assert_eq!(duplicate_value.status.code(), Some(2));
    assert!(stderr(&duplicate_value).contains("option '--xsd' may be given only once"));
}

#[test]
fn xpath_nodesets_human_and_json() {
    let doc = write_file(
        "xpath.xml",
        r#"<root><item id="a">one</item><item id="b">two</item></root>"#,
    );

    let attributes = run(&["xpath", "//item/@id", path_str(&doc)]);
    assert_eq!(attributes.status.code(), Some(0));
    assert_eq!(stdout(&attributes), "a\nb\n");

    let elements = run(&["xpath", "//item", path_str(&doc)]);
    assert_eq!(elements.status.code(), Some(0));
    assert_eq!(
        stdout(&elements),
        "<item id=\"a\">one</item>\n<item id=\"b\">two</item>\n"
    );

    let elements_json = run(&["xpath", "//item", path_str(&doc), "--json"]);
    assert_eq!(elements_json.status.code(), Some(0));
    let value = json_stdout(&elements_json);
    let nodes = value.as_array().unwrap();
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0]["kind"], "element");
    assert_eq!(nodes[0]["name"], "item");
    assert_eq!(nodes[0]["path"], "/root[1]/item[1]");
    assert_eq!(nodes[0]["value"], "one");
    assert_eq!(nodes[0]["xml"], "<item id=\"a\">one</item>");
    assert_eq!(nodes[1]["path"], "/root[1]/item[2]");
    assert_eq!(nodes[1]["value"], "two");

    let attributes_json = run(&["xpath", "//item/@id", path_str(&doc), "--json"]);
    let value = json_stdout(&attributes_json);
    let nodes = value.as_array().unwrap();
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0]["kind"], "attribute");
    assert_eq!(nodes[0]["name"], "id");
    assert_eq!(nodes[0]["path"], "/root[1]/item[1]/@id");
    assert_eq!(nodes[0]["value"], "a");
    assert!(nodes[0]["xml"].is_null());

    let text_nodes = run(&["xpath", "//item/text()", path_str(&doc)]);
    assert_eq!(text_nodes.status.code(), Some(0));
    assert_eq!(stdout(&text_nodes), "one\ntwo\n");
}

#[test]
fn xpath_scalars_namespaces_and_stdin() {
    let doc = write_file(
        "xpath_scalars.xml",
        r#"<root><item id="a">one</item><item id="b">two</item></root>"#,
    );

    let count = run(&["xpath", "count(//item)", path_str(&doc)]);
    assert_eq!(count.status.code(), Some(0));
    assert_eq!(stdout(&count), "2\n");
    assert_eq!(
        json_stdout(&run(&["xpath", "count(//item)", path_str(&doc), "--json"])),
        serde_json::json!(2)
    );

    let string = run(&["xpath", "string(//item[1])", path_str(&doc), "--json"]);
    assert_eq!(json_stdout(&string), serde_json::json!("one"));

    let boolean = run(&["xpath", "count(//item) = 2", path_str(&doc)]);
    assert_eq!(stdout(&boolean), "true\n");
    assert_eq!(
        json_stdout(&run(&[
            "xpath",
            "count(//item) = 2",
            path_str(&doc),
            "--json"
        ])),
        serde_json::json!(true)
    );

    let from_stdin = run_stdin(
        &["xpath", "count(//item)", "-"],
        br#"<root><item/><item/></root>"#,
    );
    assert_eq!(from_stdin.status.code(), Some(0));
    assert_eq!(stdout(&from_stdin), "2\n");

    let namespaced = write_file(
        "xpath_ns.xml",
        r#"<root xmlns:p="urn:example"><p:para>hi</p:para></root>"#,
    );
    let result = run(&[
        "xpath",
        "//p:para",
        path_str(&namespaced),
        "--ns",
        "p=urn:example",
    ]);
    assert_eq!(result.status.code(), Some(0));
    assert_eq!(
        stdout(&result),
        "<p:para xmlns:p=\"urn:example\">hi</p:para>\n"
    );

    let bad_binding = run(&["xpath", "//x", path_str(&namespaced), "--ns", "noequals"]);
    assert_eq!(bad_binding.status.code(), Some(2));
    assert!(stderr(&bad_binding).contains("invalid --ns binding"));

    let conflicting = run(&[
        "xpath",
        "//x",
        path_str(&namespaced),
        "--ns",
        "p=urn:a",
        "--ns",
        "p=urn:b",
    ]);
    assert_eq!(conflicting.status.code(), Some(2));
    assert!(stderr(&conflicting).contains("namespace prefix 'p'"));
}

#[test]
fn xpath_runtime_errors() {
    let doc = write_file("xpath_err.xml", "<root><item/></root>");

    let bad_expression = run(&["xpath", "//[", path_str(&doc)]);
    assert_eq!(bad_expression.status.code(), Some(1));
    assert!(stderr(&bad_expression).contains("error:"));

    let broken = write_file("broken.xml", "<root>");
    let bad_document = run(&["xpath", "//item", path_str(&broken)]);
    assert_eq!(bad_document.status.code(), Some(1));
    assert!(stderr(&bad_document).contains("cannot parse"));

    let missing = run(&["xpath", "//item", "/nonexistent/moxml/cli.xml"]);
    assert_eq!(missing.status.code(), Some(1));
    assert!(stderr(&missing).contains("cannot read"));
}

const XSD: &str = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:element name="root">
    <xs:complexType>
      <xs:sequence>
        <xs:element name="item" maxOccurs="unbounded">
          <xs:complexType mixed="true">
            <xs:attribute name="id" type="xs:string" use="required"/>
          </xs:complexType>
        </xs:element>
      </xs:sequence>
      <xs:attribute name="version" type="xs:string"/>
    </xs:complexType>
  </xs:element>
</xs:schema>"#;

const RELAXNG: &str = r#"<element name="root" xmlns="http://relaxng.org/ns/structure/1.0">
  <oneOrMore>
    <element name="item">
      <attribute name="id"/>
      <text/>
    </element>
  </oneOrMore>
</element>"#;

const SCHEMATRON: &str = r#"<sch:schema xmlns:sch="http://purl.oclc.org/dsdl/schematron">
  <sch:phase id="ids-only">
    <sch:active pattern="ids"/>
  </sch:phase>
  <sch:pattern id="ids">
    <sch:rule context="item" id="item-rule">
      <sch:let name="id" value="@id"/>
      <sch:assert id="id-unique" test="count(//*[@id = $id]) = 1">duplicate id <sch:value-of select="$id"/></sch:assert>
      <sch:report id="id-b" test="@id = 'b'">saw b</sch:report>
    </sch:rule>
  </sch:pattern>
  <sch:pattern id="extra">
    <sch:rule context="root">
      <sch:assert id="root-version" test="@version = '1'">root needs version 1</sch:assert>
    </sch:rule>
  </sch:pattern>
</sch:schema>"#;

#[test]
fn validate_xsd() {
    let schema = write_file("schema.xsd", XSD);
    let good = write_file("xsd_good.xml", r#"<root><item id="a">one</item></root>"#);
    let bad = write_file("xsd_bad.xml", r#"<root><item/></root>"#);

    let valid = run(&["validate", path_str(&good), "--xsd", path_str(&schema)]);
    assert_eq!(valid.status.code(), Some(0));
    assert_eq!(stdout(&valid), "valid\n");

    let invalid = run(&["validate", path_str(&bad), "--xsd", path_str(&schema)]);
    assert_eq!(invalid.status.code(), Some(1));
    let text = stdout(&invalid);
    assert!(text.contains("xsd:"), "{text}");
    assert!(text.contains("id"), "{text}");

    let invalid_json = run(&[
        "validate",
        path_str(&bad),
        "--xsd",
        path_str(&schema),
        "--json",
    ]);
    assert_eq!(invalid_json.status.code(), Some(1));
    let value = json_stdout(&invalid_json);
    assert_eq!(value["file"], path_str(&bad));
    assert_eq!(value["valid"], false);
    let findings = value["findings"].as_array().unwrap();
    assert!(!findings.is_empty());
    assert_eq!(findings[0]["validator"], "xsd");
    assert!(findings[0]["message"].as_str().unwrap().contains("id"));
    assert!(findings[0]["path"].is_string());
    assert!(findings[0]["line"].is_number());
}

#[test]
fn validate_relaxng() {
    let schema = write_file("schema.rng", RELAXNG);
    let good = write_file("rng_good.xml", r#"<root><item id="a">one</item></root>"#);
    let bad = write_file("rng_bad.xml", r#"<root><item/></root>"#);

    let valid = run(&["validate", path_str(&good), "--relaxng", path_str(&schema)]);
    assert_eq!(valid.status.code(), Some(0));
    assert_eq!(stdout(&valid), "valid\n");

    let invalid = run(&["validate", path_str(&bad), "--relaxng", path_str(&schema)]);
    assert_eq!(invalid.status.code(), Some(1));
    let text = stdout(&invalid);
    assert!(text.contains("relaxng:"), "{text}");
    assert!(text.contains("item"), "{text}");

    let invalid_json = run(&[
        "validate",
        path_str(&bad),
        "--relaxng",
        path_str(&schema),
        "--json",
    ]);
    let value = json_stdout(&invalid_json);
    assert_eq!(value["valid"], false);
    let findings = value["findings"].as_array().unwrap();
    assert_eq!(findings[0]["validator"], "relaxng");
}

#[test]
fn validate_schematron_assertions_reports_and_phases() {
    let schema = write_file("schema.sch", SCHEMATRON);
    let bad = write_file(
        "sch_bad.xml",
        r#"<root><item id="a">one</item><item id="a">two</item></root>"#,
    );
    let good = write_file(
        "sch_good.xml",
        r#"<root version="1"><item id="a">one</item><item id="b">two</item></root>"#,
    );

    // Default phase: both patterns active; two failed asserts plus one
    // failed assertion from the second pattern.
    let invalid = run(&[
        "validate",
        path_str(&bad),
        "--schematron",
        path_str(&schema),
    ]);
    assert_eq!(invalid.status.code(), Some(1));
    let text = stdout(&invalid);
    assert_eq!(text.matches("duplicate id a").count(), 2, "{text}");
    assert!(text.contains("root needs version 1"), "{text}");
    assert!(text.contains("[kind: failed-assert]"), "{text}");
    assert!(text.contains("[pattern: ids]"), "{text}");
    assert!(text.contains("[rule: item-rule]"), "{text}");
    assert!(text.contains("[assertion: id-unique]"), "{text}");

    let invalid_json = run(&[
        "validate",
        path_str(&bad),
        "--schematron",
        path_str(&schema),
        "--json",
    ]);
    let value = json_stdout(&invalid_json);
    assert_eq!(value["valid"], false);
    let findings = value["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 3);
    let first = findings
        .iter()
        .find(|finding| finding["message"] == "duplicate id a")
        .expect("duplicate id finding");
    assert_eq!(first["validator"], "schematron");
    assert_eq!(first["kind"], "failed-assert");
    assert_eq!(first["severity"], "error");
    assert_eq!(first["pattern"], "ids");
    assert_eq!(first["rule"], "item-rule");
    assert_eq!(first["assertion"], "id-unique");
    assert_eq!(first["id"], "id-unique");
    assert_eq!(first["test"], "count(//*[@id = $id]) = 1");
    assert_eq!(first["path"], "/root[1]/item[1]");
    assert!(first["line"].is_number());
    assert!(first["column"].is_number());

    // Explicit phase: only the ids pattern runs.
    let phased = run(&[
        "validate",
        path_str(&bad),
        "--schematron",
        path_str(&schema),
        "--phase",
        "ids-only",
    ]);
    assert_eq!(phased.status.code(), Some(1));
    let text = stdout(&phased);
    assert_eq!(text.matches("duplicate id a").count(), 2, "{text}");
    assert!(!text.contains("root needs version 1"), "{text}");

    // Valid document: the fired report is printed but does not fail the
    // document.
    let valid = run(&[
        "validate",
        path_str(&good),
        "--schematron",
        path_str(&schema),
    ]);
    assert_eq!(valid.status.code(), Some(0));
    let text = stdout(&valid);
    assert!(text.contains("saw b"), "{text}");
    assert!(text.contains("[kind: successful-report]"), "{text}");
    assert!(text.contains("[assertion: id-b]"), "{text}");

    let valid_json = run(&[
        "validate",
        path_str(&good),
        "--schematron",
        path_str(&schema),
        "--json",
    ]);
    assert_eq!(valid_json.status.code(), Some(0));
    let value = json_stdout(&valid_json);
    assert_eq!(value["valid"], true);
    let findings = value["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["kind"], "successful-report");
    assert_eq!(findings[0]["message"], "saw b");
    assert_eq!(findings[0]["path"], "/root[1]/item[2]");

    // #ALL is accepted and activates every pattern.
    let all = run(&[
        "validate",
        path_str(&good),
        "--schematron",
        path_str(&schema),
        "--phase",
        "#ALL",
    ]);
    assert_eq!(all.status.code(), Some(0));

    // Unknown phase is a runtime error.
    let unknown_phase = run(&[
        "validate",
        path_str(&good),
        "--schematron",
        path_str(&schema),
        "--phase",
        "nope",
    ]);
    assert_eq!(unknown_phase.status.code(), Some(1));
    assert!(stderr(&unknown_phase).contains("phase"));

    // Schematron validation reads standard input too.
    let from_stdin = run_stdin(
        &["validate", "-", "--schematron", path_str(&schema)],
        br#"<root version="1"><item id="a"/></root>"#,
    );
    assert_eq!(from_stdin.status.code(), Some(0));
    assert_eq!(stdout(&from_stdin), "valid\n");
}

#[test]
fn validate_usage_and_combined_validators() {
    let xsd = write_file("combined.xsd", XSD);
    let relaxng = write_file("combined.rng", RELAXNG);
    let schematron = write_file("combined.sch", SCHEMATRON);
    let good = write_file(
        "combined_good.xml",
        r#"<root version="1"><item id="a">one</item></root>"#,
    );
    let bad = write_file("combined_bad.xml", r#"<root><item/></root>"#);

    let no_schema = run(&["validate", path_str(&good)]);
    assert_eq!(no_schema.status.code(), Some(2));
    assert!(stderr(&no_schema).contains("requires --xsd"));

    let phase_without_schematron = run(&[
        "validate",
        path_str(&good),
        "--xsd",
        path_str(&xsd),
        "--phase",
        "ids-only",
    ]);
    assert_eq!(phase_without_schematron.status.code(), Some(2));
    assert!(stderr(&phase_without_schematron).contains("--phase requires --schematron"));

    let combined = run(&[
        "validate",
        path_str(&bad),
        "--xsd",
        path_str(&xsd),
        "--relaxng",
        path_str(&relaxng),
        "--schematron",
        path_str(&schematron),
        "--json",
    ]);
    assert_eq!(combined.status.code(), Some(1));
    let value = json_stdout(&combined);
    assert_eq!(value["valid"], false);
    let validators: Vec<&str> = value["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| finding["validator"].as_str().unwrap())
        .collect();
    for expected in ["xsd", "relaxng", "schematron"] {
        assert!(validators.contains(&expected), "{validators:?}");
    }

    let valid_xsd_and_schematron = run(&[
        "validate",
        path_str(&good),
        "--xsd",
        path_str(&xsd),
        "--schematron",
        path_str(&schematron),
        "--phase",
        "ids-only",
    ]);
    assert_eq!(valid_xsd_and_schematron.status.code(), Some(0));
    assert_eq!(stdout(&valid_xsd_and_schematron), "valid\n");

    let broken = write_file("validate_broken.xml", "<root>");
    let bad_document = run(&["validate", path_str(&broken), "--xsd", path_str(&xsd)]);
    assert_eq!(bad_document.status.code(), Some(1));
    let text = stdout(&bad_document);
    assert!(text.contains("parse:"), "{text}");

    let bad_document_json = run(&[
        "validate",
        path_str(&broken),
        "--xsd",
        path_str(&xsd),
        "--json",
    ]);
    assert_eq!(bad_document_json.status.code(), Some(1));
    let value = json_stdout(&bad_document_json);
    assert_eq!(value["valid"], false);
    assert_eq!(value["findings"][0]["validator"], "parse");
    assert_eq!(value["findings"][0]["kind"], "parse-error");
}

#[test]
fn validate_sarif_output() {
    let xsd = write_file("sarif.xsd", XSD);
    let bad = write_file("sarif_bad.xml", r#"<root><item/></root>"#);
    let output = run(&[
        "validate",
        path_str(&bad),
        "--xsd",
        path_str(&xsd),
        "--sarif",
    ]);
    assert_eq!(output.status.code(), Some(1));
    let value = json_stdout(&output);
    assert_eq!(value["version"], "2.1.0");
    assert_eq!(
        value["$schema"],
        "https://json.schemastore.org/sarif-2.1.0.json"
    );
    let run = &value["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"], "moxml-validate");
    let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
    assert!(rules.iter().any(|rule| rule["id"] == "xsd"));
    let results = run["results"].as_array().unwrap();
    assert!(!results.is_empty());
    assert_eq!(results[0]["ruleId"], "xsd");
    assert_eq!(results[0]["level"], "error");
    assert_eq!(
        results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        path_str(&bad)
    );
}

#[test]
fn c14n_and_digest() {
    let doc = write_file(
        "c14n.xml",
        r#"<?xml version="1.0"?><root b="2" a="1"><!-- c --><child>text &amp; more</child></root>"#,
    );

    let canonical = run(&["c14n", path_str(&doc)]);
    assert_eq!(canonical.status.code(), Some(0));
    assert_eq!(
        stdout(&canonical),
        "<root a=\"1\" b=\"2\"><child>text &amp; more</child></root>\n"
    );

    let with_comments = run(&["c14n", path_str(&doc), "--with-comments"]);
    assert_eq!(with_comments.status.code(), Some(0));
    assert_eq!(
        stdout(&with_comments),
        "<root a=\"1\" b=\"2\"><!-- c --><child>text &amp; more</child></root>\n"
    );

    let digest = run(&["digest", path_str(&doc)]);
    assert_eq!(digest.status.code(), Some(0));
    assert_eq!(
        stdout(&digest),
        "0834a1f5ce09d1268b85b3a772dca58c26ae30a42d9d1ace56a581242846f33f\n"
    );

    let digest_comments = run(&["digest", path_str(&doc), "--with-comments"]);
    assert_eq!(
        stdout(&digest_comments),
        "5cccfacf59f520ac66e584f937d78c9618dead8b9a5e4426328d3830754800b0\n"
    );

    let exclusive_doc = write_file(
        "c14n_exclusive.xml",
        r#"<r xmlns:a="urn:a" xmlns:b="urn:b"><a:x><b:y/></a:x></r>"#,
    );
    let inclusive = run(&["c14n", path_str(&exclusive_doc)]);
    assert_eq!(
        stdout(&inclusive),
        "<r xmlns:a=\"urn:a\" xmlns:b=\"urn:b\"><a:x><b:y></b:y></a:x></r>\n"
    );
    let exclusive = run(&["c14n", path_str(&exclusive_doc), "--exclusive"]);
    assert_eq!(
        stdout(&exclusive),
        "<r><a:x xmlns:a=\"urn:a\"><b:y xmlns:b=\"urn:b\"></b:y></a:x></r>\n"
    );
    assert_eq!(
        stdout(&run(&["digest", path_str(&exclusive_doc), "--exclusive"])),
        "d7155acc81ceb4fc683fabe05cdf60e3bf37502ea05e84f7ee9a3f442d5b7372\n"
    );

    let from_stdin = run_stdin(&["c14n", "-"], b"<b a=\"2\" z=\"1\"/>");
    assert_eq!(from_stdin.status.code(), Some(0));
    assert_eq!(stdout(&from_stdin), "<b a=\"2\" z=\"1\"></b>\n");

    let broken = write_file("c14n_broken.xml", "<root>");
    let invalid = run(&["c14n", path_str(&broken)]);
    assert_eq!(invalid.status.code(), Some(1));
    assert!(stderr(&invalid).contains("cannot parse"));
}

#[test]
fn diff_structural_changes() {
    let left = write_file(
        "diff_left.xml",
        r#"<root><item id="a">one</item><item id="b">two</item><gone/><same/></root>"#,
    );
    let right = write_file(
        "diff_right.xml",
        r#"<root><item id="a">one</item><item id="c" x="1">three</item><added/><same/></root>"#,
    );

    let equal = run(&["diff", path_str(&left), path_str(&left)]);
    assert_eq!(equal.status.code(), Some(0));
    assert_eq!(stdout(&equal), "");
    let equal_json = run(&["diff", path_str(&left), path_str(&left), "--json"]);
    assert_eq!(
        json_stdout(&equal_json),
        serde_json::json!({"equal": true, "changes": []})
    );

    let changed = run(&["diff", path_str(&left), path_str(&right)]);
    assert_eq!(changed.status.code(), Some(0));
    assert_eq!(
        stdout(&changed),
        concat!(
            "~ attribute /root[1]/item[2] id: \"b\" -> \"c\"\n",
            "+ attribute /root[1]/item[2] x: \"1\"\n",
            "~ text /root[1]/item[2]: \"two\" -> \"three\"\n",
            "- element /root[1]/gone[1] <gone>\n",
            "+ element /root[1]/added[1] <added>\n",
        )
    );

    let changed_json = run(&["diff", path_str(&left), path_str(&right), "--json"]);
    assert_eq!(changed_json.status.code(), Some(0));
    let value = json_stdout(&changed_json);
    assert_eq!(value["equal"], false);
    let changes = value["changes"].as_array().unwrap();
    assert_eq!(changes.len(), 5);
    assert_eq!(
        changes[0],
        serde_json::json!({
            "op": "changed",
            "kind": "attribute",
            "path": "/root[1]/item[2]",
            "name": "id",
            "before": "b",
            "after": "c",
        })
    );
    assert_eq!(changes[1]["op"], "added");
    assert_eq!(changes[1]["kind"], "attribute");
    assert_eq!(changes[1]["name"], "x");
    assert!(changes[1]["before"].is_null());
    assert_eq!(changes[1]["after"], "1");
    assert_eq!(changes[2]["kind"], "text");
    assert_eq!(changes[3]["op"], "removed");
    assert_eq!(changes[3]["kind"], "element");
    assert_eq!(changes[3]["name"], "gone");
    assert_eq!(changes[4]["op"], "added");
    assert_eq!(changes[4]["kind"], "element");
    assert_eq!(changes[4]["name"], "added");

    let from_stdin = run_stdin(&["diff", path_str(&left), "-"], br#"<root/>"#);
    assert_eq!(from_stdin.status.code(), Some(0));
    let text = stdout(&from_stdin);
    assert!(text.contains("- element /root[1]/item[1] <item>"), "{text}");
    assert!(text.contains("- element /root[1]/same[1] <same>"), "{text}");

    let both_stdin = run_stdin(&["diff", "-", "-"], b"<root/>");
    assert_eq!(both_stdin.status.code(), Some(2));
    assert!(stderr(&both_stdin).contains("only one of the two documents"));

    let renamed = write_file("diff_rename_left.xml", r#"<a:x xmlns:a="urn:one"/>"#);
    let renamed_right = write_file("diff_rename_right.xml", r#"<a:x xmlns:a="urn:two"/>"#);
    let rename_json = run(&[
        "diff",
        path_str(&renamed),
        path_str(&renamed_right),
        "--json",
    ]);
    let value = json_stdout(&rename_json);
    let kinds: Vec<&str> = value["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|change| change["kind"].as_str().unwrap())
        .collect();
    assert!(kinds.contains(&"name"), "{kinds:?}");
    assert!(kinds.contains(&"namespace"), "{kinds:?}");

    let broken = write_file("diff_broken.xml", "<root>");
    let invalid = run(&["diff", path_str(&left), path_str(&broken)]);
    assert_eq!(invalid.status.code(), Some(1));
    assert!(stderr(&invalid).contains("cannot parse"));
}

#[test]
fn format_indentation() {
    let doc = write_file(
        "format.xml",
        r#"<root><item id="a">one</item><empty/></root>"#,
    );

    let default = run(&["format", path_str(&doc)]);
    assert_eq!(default.status.code(), Some(0));
    assert_eq!(
        stdout(&default),
        "<root>\n  <item id=\"a\">one</item>\n  <empty></empty>\n</root>\n"
    );

    let four = run(&["format", path_str(&doc), "--indent", "4"]);
    assert_eq!(four.status.code(), Some(0));
    assert_eq!(
        stdout(&four),
        "<root>\n    <item id=\"a\">one</item>\n    <empty></empty>\n</root>\n"
    );

    let zero = run(&["format", path_str(&doc), "--indent", "0"]);
    assert_eq!(zero.status.code(), Some(0));
    assert_eq!(
        stdout(&zero),
        "<root><item id=\"a\">one</item><empty></empty></root>\n"
    );

    let from_stdin = run_stdin(&["format", "-", "--indent", "2"], b"<a><b/></a>");
    assert_eq!(from_stdin.status.code(), Some(0));
    assert_eq!(stdout(&from_stdin), "<a>\n  <b></b>\n</a>\n");

    let invalid_value = run(&["format", path_str(&doc), "--indent", "wide"]);
    assert_eq!(invalid_value.status.code(), Some(2));
    assert!(stderr(&invalid_value).contains("invalid --indent value"));

    let too_large = run(&["format", path_str(&doc), "--indent", "65"]);
    assert_eq!(too_large.status.code(), Some(2));
    assert!(stderr(&too_large).contains("--indent must be between 0 and 64"));

    let broken = write_file("format_broken.xml", "<root>");
    let invalid = run(&["format", path_str(&broken)]);
    assert_eq!(invalid.status.code(), Some(1));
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
fn signed_document(with_key_info: bool) -> String {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    use moxml::document::Document;
    use moxml::signature::{sign_and_attach, Key, KeyInfo, KeyValue, RsaKeyValue, SignOptions};

    let key = Key::from_pem(RSA_PRIVATE_PEM).unwrap();
    let mut options = SignOptions::default()
        .signature_method("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")
        .digest_method("http://www.w3.org/2001/04/xmlenc#sha256")
        .canonicalization_method("http://www.w3.org/2001/10/xml-exc-c14n#")
        .transforms(vec![
            "http://www.w3.org/2000/09/xmldsig#enveloped-signature".into(),
        ]);
    if with_key_info {
        let pem_body: String = RSA_PRIVATE_PEM
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        let der = B64.decode(pem_body).unwrap();
        use rsa::pkcs8::DecodePrivateKey;
        use rsa::traits::PublicKeyParts;
        let private = rsa::PrivateKey::from_pkcs8_der(&der).unwrap();
        let public = private.to_public_key();
        let modulus = public.n().to_be_bytes_trimmed_vartime();
        let exponent = public.e().to_be_bytes_trimmed_vartime();
        options = options.key_info(KeyInfo {
            key_value: Some(KeyValue {
                rsa_key_value: Some(RsaKeyValue {
                    modulus: Some(B64.encode(modulus)),
                    exponent: Some(B64.encode(exponent)),
                }),
                ..Default::default()
            }),
            ..Default::default()
        });
    }
    let mut doc = Document::parse(b"<doc><greeting>Hello</greeting></doc>").unwrap();
    sign_and_attach(&mut doc, &key, &options).unwrap();
    doc.to_xml().unwrap()
}

#[cfg(feature = "crypto")]
#[test]
fn verify_signature_with_and_without_key() {
    let key = write_file("rsa_key.pem", RSA_PRIVATE_PEM);
    let signed = write_file("signed.xml", &signed_document(true));
    let signed_no_key_info = write_file("signed_no_keyinfo.xml", &signed_document(false));

    let with_key = run(&["verify", path_str(&signed), "--key", path_str(&key)]);
    assert_eq!(with_key.status.code(), Some(0), "{}", stderr(&with_key));
    let text = stdout(&with_key);
    assert!(text.contains("valid: yes"), "{text}");
    assert!(text.contains("signatures: 1"), "{text}");
    assert!(text.contains("signature 1: valid"), "{text}");
    assert!(text.contains("reference \"\": valid"), "{text}");

    let with_key_json = run(&[
        "verify",
        path_str(&signed),
        "--key",
        path_str(&key),
        "--json",
    ]);
    assert_eq!(with_key_json.status.code(), Some(0));
    let value = json_stdout(&with_key_json);
    assert_eq!(value["valid"], true);
    assert_eq!(value["signature_count"], 1);
    assert!(value["error"].is_null());
    let signature = &value["signatures"][0];
    assert_eq!(signature["valid"], true);
    assert_eq!(signature["signature_valid"], true);
    assert!(signature["error"].is_null());
    let reference = &signature["references"][0];
    assert_eq!(reference["valid"], true);
    assert_eq!(
        reference["digest_method"],
        "http://www.w3.org/2001/04/xmlenc#sha256"
    );
    assert_eq!(reference["expected"], reference["computed"]);

    // Key embedded in KeyInfo: verification works without --key.
    let embedded = run(&["verify", path_str(&signed)]);
    assert_eq!(embedded.status.code(), Some(0), "{}", stderr(&embedded));
    assert!(stdout(&embedded).contains("valid: yes"));
    let embedded_json = run(&["verify", path_str(&signed), "--json"]);
    assert_eq!(json_stdout(&embedded_json)["valid"], true);

    // Without --key and without KeyInfo the document is unverifiable.
    let unverifiable = run(&["verify", path_str(&signed_no_key_info)]);
    assert_eq!(unverifiable.status.code(), Some(1));
    let text = stdout(&unverifiable);
    assert!(text.contains("valid: no"), "{text}");
    assert!(text.contains("error:"), "{text}");

    // Tampered payload: the signature value verifies but the reference
    // digest does not match.
    let original = signed_document(true);
    let tampered_xml =
        original.replace("<greeting>Hello</greeting>", "<greeting>Goodbye</greeting>");
    assert_ne!(original, tampered_xml);
    let tampered = write_file("tampered.xml", &tampered_xml);
    let tampered_result = run(&["verify", path_str(&tampered), "--key", path_str(&key)]);
    assert_eq!(tampered_result.status.code(), Some(1));
    let text = stdout(&tampered_result);
    assert!(text.contains("valid: no"), "{text}");
    assert!(text.contains("reference \"\": invalid"), "{text}");
    assert!(text.contains("expected:"), "{text}");
    assert!(text.contains("computed:"), "{text}");

    let tampered_json = run(&[
        "verify",
        path_str(&tampered),
        "--key",
        path_str(&key),
        "--json",
    ]);
    assert_eq!(tampered_json.status.code(), Some(1));
    let value = json_stdout(&tampered_json);
    assert_eq!(value["valid"], false);
    let signature = &value["signatures"][0];
    assert_eq!(signature["signature_valid"], true);
    assert_eq!(signature["valid"], false);
    assert_eq!(signature["references"][0]["valid"], false);

    // An unsigned document has no ds:Signature element.
    let unsigned = write_file("unsigned.xml", "<doc><greeting>Hello</greeting></doc>");
    let unsigned_result = run(&["verify", path_str(&unsigned)]);
    assert_eq!(unsigned_result.status.code(), Some(1));
    assert!(stdout(&unsigned_result).contains("no ds:Signature element found"));

    // Invalid key file and invalid XML are runtime errors.
    let bad_key = write_file("bad_key.pem", "not a key");
    let bad_key_result = run(&["verify", path_str(&signed), "--key", path_str(&bad_key)]);
    assert_eq!(bad_key_result.status.code(), Some(1));
    assert!(stderr(&bad_key_result).contains("invalid key"));
}

#[test]
fn fmt_stdin_and_options() {
    let default = run_stdin(&["fmt", "-"], b"<root><a id=\"1\"/><b>two</b></root>");
    assert_eq!(default.status.code(), Some(0));
    assert_eq!(
        stdout(&default),
        "<root>\n  <a id=\"1\"/>\n  <b>two</b>\n</root>\n"
    );

    let no_file = run_stdin(&["fmt"], b"<root><a/></root>");
    assert_eq!(no_file.status.code(), Some(0));
    assert_eq!(stdout(&no_file), "<root>\n  <a/>\n</root>\n");

    let four = run_stdin(&["fmt", "--indent", "4", "-"], b"<root><a/></root>");
    assert_eq!(four.status.code(), Some(0));
    assert_eq!(stdout(&four), "<root>\n    <a/>\n</root>\n");

    let wrap = run_stdin(
        &["fmt", "--attribute-wrap", "--sort-attributes", "-"],
        b"<root><a z=\"1\" a=\"2\"/></root>",
    );
    assert_eq!(wrap.status.code(), Some(0));
    assert_eq!(
        stdout(&wrap),
        "<root>\n  <a\n    a=\"2\"\n    z=\"1\"/>\n</root>\n"
    );

    let preserve = run_stdin(
        &["fmt", "--preserve-whitespace", "-"],
        b"<root> <a/> </root>\n",
    );
    assert_eq!(preserve.status.code(), Some(0));
    assert_eq!(stdout(&preserve), "<root> <a/> </root>\n");

    let check_ok = run_stdin(&["fmt", "--check", "-"], b"<root>\n  <a/>\n</root>\n");
    assert_eq!(check_ok.status.code(), Some(0));
    assert_eq!(stdout(&check_ok), "");

    let check_dirty = run_stdin(&["fmt", "--check", "-"], b"<root><a/></root>");
    assert_eq!(check_dirty.status.code(), Some(1));
    assert_eq!(stdout(&check_dirty), "");

    let invalid_indent = run_stdin(&["fmt", "--indent", "x", "-"], b"<root/>");
    assert_eq!(invalid_indent.status.code(), Some(2));
    assert!(stderr(&invalid_indent).contains("invalid --indent value"));

    let too_large = run_stdin(&["fmt", "--indent", "65", "-"], b"<root/>");
    assert_eq!(too_large.status.code(), Some(2));
    assert!(stderr(&too_large).contains("--indent must be between 0 and 64"));

    let broken = run_stdin(&["fmt", "-"], b"<root>");
    assert_eq!(broken.status.code(), Some(1));
    assert!(stderr(&broken).contains("cannot parse standard input"));

    let unknown = run_stdin(&["fmt", "--bogus", "-"], b"<root/>");
    assert_eq!(unknown.status.code(), Some(2));
    assert!(stderr(&unknown).contains("unknown option '--bogus'"));
}

#[test]
fn fmt_in_place_and_check_files() {
    let doc = write_file("fmt_in_place.xml", "<root><a/></root>");
    let in_place = run(&["fmt", path_str(&doc)]);
    assert_eq!(in_place.status.code(), Some(0));
    assert_eq!(stdout(&in_place), "");
    assert_eq!(
        fs::read_to_string(&doc).unwrap(),
        "<root>\n  <a/>\n</root>\n"
    );

    let check_clean = run(&["fmt", "--check", path_str(&doc)]);
    assert_eq!(check_clean.status.code(), Some(0));
    assert_eq!(stdout(&check_clean), "");

    let messy = write_file("fmt_messy.xml", "<root><a/></root>");
    let check_dirty = run(&["fmt", "--check", path_str(&messy)]);
    assert_eq!(check_dirty.status.code(), Some(1));
    assert_eq!(stdout(&check_dirty), format!("{}\n", path_str(&messy)));
    // --check never rewrites the file.
    assert_eq!(fs::read_to_string(&messy).unwrap(), "<root><a/></root>");

    // Multiple files: only the unformatted one is reported.
    let clean = write_file("fmt_clean.xml", "<root>\n  <a/>\n</root>\n");
    let multi = run(&["fmt", "--check", path_str(&clean), path_str(&messy)]);
    assert_eq!(multi.status.code(), Some(1));
    assert_eq!(stdout(&multi), format!("{}\n", path_str(&messy)));

    let formatted_multi = run(&["fmt", path_str(&clean), path_str(&messy)]);
    assert_eq!(formatted_multi.status.code(), Some(0));
    assert_eq!(
        fs::read_to_string(&messy).unwrap(),
        "<root>\n  <a/>\n</root>\n"
    );

    let mixed_stdin = run_stdin(&["fmt", path_str(&clean), "-"], b"<root/>");
    assert_eq!(mixed_stdin.status.code(), Some(2));
    assert!(stderr(&mixed_stdin).contains("cannot be combined"));

    let broken = write_file("fmt_broken.xml", "<root>");
    let invalid = run(&["fmt", path_str(&broken)]);
    assert_eq!(invalid.status.code(), Some(1));
    assert!(stderr(&invalid).contains("cannot parse"));

    let help = run(&["fmt", "--help"]);
    assert_eq!(help.status.code(), Some(0));
    assert!(stdout(&help).contains("Deterministically pretty-print"));
    assert_eq!(stdout(&run(&["help", "fmt"])), stdout(&help));
    assert!(stdout(&run(&["help", "lsp"])).contains("language server"));
}
