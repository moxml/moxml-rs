//! Integration tests for the public `moxml::validation` facade and its
//! JSON / SARIF 2.1.0 renderers (moxml-rs#130 parity with
//! `Moxml::Validation`).

use std::path::PathBuf;

use moxml::validation::{self, Finding, Request};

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

fn write_fixture(name: &str, contents: &str) -> PathBuf {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("moxml-validation");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    std::fs::write(&path, contents).unwrap();
    path
}

#[test]
fn xsd_validation_report_json_and_sarif() {
    let schema = write_fixture("schema.xsd", XSD);
    let request = Request {
        xsd: vec![schema],
        ..Request::default()
    };
    let report =
        validation::validate_bytes(br#"<root><item/></root>"#, "doc.xml", &request).unwrap();
    assert!(!report.valid);
    assert!(!report.findings.is_empty());
    let first = &report.findings[0];
    assert_eq!(first.validator, "xsd");
    assert_eq!(first.kind.as_deref(), Some("validation-error"));
    assert_eq!(first.severity, "error");
    assert!(first.is_failure());
    assert_eq!(first.rule_id(), "xsd");
    assert_eq!(first.rule_name(), "xsd");
    assert_eq!(first.rule_description(), "XSD schema validation");

    let json = report.to_json();
    assert_eq!(json["file"], "doc.xml");
    assert_eq!(json["valid"], false);
    assert_eq!(json["findings"][0]["validator"], "xsd");
    assert_eq!(json["findings"][0]["severity"], "error");
    assert_eq!(json["findings"][0]["kind"], "validation-error");
    assert!(report.to_json_string().ends_with("}\n"));
    assert!(report.to_text().contains("xsd:"));

    let sarif = report.to_sarif();
    assert_eq!(
        sarif["$schema"],
        "https://json.schemastore.org/sarif-2.1.0.json"
    );
    assert_eq!(sarif["version"], "2.1.0");
    let run = &sarif["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"], "moxml-validate");
    assert_eq!(
        run["tool"]["driver"]["informationUri"],
        "https://www.moxml.org"
    );
    assert_eq!(run["tool"]["driver"]["rules"][0]["id"], "xsd");
    assert_eq!(
        run["tool"]["driver"]["rules"][0]["defaultConfiguration"]["level"],
        "error"
    );
    let result = &run["results"][0];
    assert_eq!(result["ruleId"], "xsd");
    assert_eq!(result["level"], "error");
    assert_eq!(
        result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "doc.xml"
    );
    assert_eq!(result["properties"]["validator"], "xsd");
    if first.line.is_some() {
        assert!(result["locations"][0]["physicalLocation"]["region"]["startLine"].is_number());
    }
}

#[test]
fn parse_failure_is_a_parse_finding() {
    let report = validation::validate_bytes(b"<root>", "broken.xml", &Request::default()).unwrap();
    assert!(!report.valid);
    assert_eq!(report.findings.len(), 1);
    let finding = &report.findings[0];
    assert_eq!(finding.validator, "parse");
    assert_eq!(finding.kind.as_deref(), Some("parse-error"));
    assert_eq!(finding.severity, "error");
    assert!(finding.is_failure());
    assert_eq!(finding.line, Some(1));
    let sarif = report.to_sarif();
    assert_eq!(
        sarif["runs"][0]["tool"]["driver"]["rules"][0]["id"],
        "parse"
    );
    assert_eq!(sarif["runs"][0]["results"][0]["ruleId"], "parse");
    assert!(report.to_text().contains("parse:"));
}

#[test]
fn schematron_assert_and_report_findings_map_to_sarif_levels() {
    let schema = write_fixture("schema.sch", SCHEMATRON);
    let request = Request {
        schematron: vec![schema],
        ..Request::default()
    };

    let invalid = validation::validate_bytes(
        br#"<root><item id="a">one</item><item id="a">two</item></root>"#,
        "bad.xml",
        &request,
    )
    .unwrap();
    assert!(!invalid.valid);
    assert_eq!(invalid.findings.len(), 3);
    assert!(invalid
        .findings
        .iter()
        .all(|finding| finding.validator == "schematron"));
    assert!(invalid
        .findings
        .iter()
        .all(|finding| finding.kind.as_deref() == Some("failed-assert")));
    let duplicate = invalid
        .findings
        .iter()
        .find(|finding| finding.id.as_deref() == Some("id-unique"))
        .expect("id-unique finding");
    assert_eq!(duplicate.assertion.as_deref(), Some("id-unique"));
    assert_eq!(duplicate.pattern.as_deref(), Some("ids"));
    assert_eq!(duplicate.rule.as_deref(), Some("item-rule"));
    assert_eq!(duplicate.test.as_deref(), Some("count(//*[@id = $id]) = 1"));
    assert_eq!(duplicate.rule_id(), "schematron/id-unique");
    assert_eq!(duplicate.rule_name(), "id-unique");
    assert_eq!(duplicate.rule_description(), "Schematron assertion");

    let sarif = invalid.to_sarif();
    let rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    assert!(rules
        .iter()
        .any(|rule| rule["id"] == "schematron/id-unique"));
    assert!(sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .all(|result| result["level"] == "error"));

    // A report-only document stays valid, and the report is a note.
    let report_only = validation::validate_bytes(
        br#"<root version="1"><item id="b">one</item></root>"#,
        "report.xml",
        &request,
    )
    .unwrap();
    assert!(report_only.valid);
    assert_eq!(report_only.findings.len(), 1);
    let fired = &report_only.findings[0];
    assert_eq!(fired.kind.as_deref(), Some("successful-report"));
    assert_eq!(fired.severity, "note");
    assert!(!fired.is_failure());
    assert_eq!(
        report_only.to_sarif()["runs"][0]["results"][0]["level"],
        "note"
    );

    // Explicit phase activates only the ids pattern.
    let phased = Request {
        schematron: request.schematron.clone(),
        phase: Some("ids-only".to_string()),
        ..Request::default()
    };
    let phased_report = validation::validate_bytes(
        br#"<root><item id="a">one</item><item id="a">two</item></root>"#,
        "bad.xml",
        &phased,
    )
    .unwrap();
    assert_eq!(phased_report.findings.len(), 2);
    assert!(phased_report
        .findings
        .iter()
        .all(|finding| finding.id.as_deref() == Some("id-unique")));
}

#[test]
fn combined_validators_are_ordered_deterministically() {
    let xsd = write_fixture("combined.xsd", XSD);
    let relaxng = write_fixture("combined.rng", RELAXNG);
    let schematron = write_fixture("combined.sch", SCHEMATRON);
    let request = Request {
        xsd: vec![xsd],
        relaxng: vec![relaxng],
        schematron: vec![schematron],
        phase: None,
    };
    assert!(!request.is_empty());
    let report =
        validation::validate_bytes(br#"<root><item/></root>"#, "combined.xml", &request).unwrap();
    assert!(!report.valid);
    let ranks: Vec<usize> = report
        .findings
        .iter()
        .map(|finding| {
            validation::VALIDATOR_ORDER
                .iter()
                .position(|name| *name == finding.validator)
                .unwrap()
        })
        .collect();
    let mut sorted = ranks.clone();
    sorted.sort();
    assert_eq!(ranks, sorted, "findings must follow validator order");
    for expected in ["xsd", "relaxng", "schematron"] {
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.validator == expected),
            "missing {expected} finding"
        );
    }
}

#[test]
fn order_findings_is_stable_and_rule_ids_follow_validator_or_id() {
    let mut findings = vec![
        Finding {
            validator: "schematron".to_string(),
            severity: "error".to_string(),
            kind: Some("failed-assert".to_string()),
            message: "second".to_string(),
            path: Some("/root[1]/b".to_string()),
            line: Some(2),
            column: Some(1),
            ..Finding::default()
        },
        Finding {
            validator: "xsd".to_string(),
            severity: "error".to_string(),
            kind: Some("validation-error".to_string()),
            message: "first".to_string(),
            line: Some(9),
            ..Finding::default()
        },
        Finding {
            validator: "parse".to_string(),
            severity: "error".to_string(),
            kind: Some("parse-error".to_string()),
            message: "parse".to_string(),
            line: Some(1),
            ..Finding::default()
        },
    ];
    validation::order_findings(&mut findings);
    let validators: Vec<&str> = findings.iter().map(|f| f.validator.as_str()).collect();
    assert_eq!(validators, ["parse", "xsd", "schematron"]);
    assert_eq!(
        Finding {
            validator: "schematron".to_string(),
            id: Some("a1".to_string()),
            ..Finding::default()
        }
        .rule_id(),
        "schematron/a1"
    );
    assert_eq!(
        Finding {
            validator: "relaxng".to_string(),
            ..Finding::default()
        }
        .rule_id(),
        "relaxng"
    );
}

#[test]
fn compile_failure_is_a_validation_error() {
    let bad_schema = write_fixture(
        "bad.xsd",
        "<xs:schema xmlns:xs='http://www.w3.org/2001/XMLSchema'><xs:element name='a'/></xs:schema",
    );
    let schema = write_fixture("good_for_error.xsd", XSD);
    let missing = Request {
        xsd: vec![bad_schema],
        ..Request::default()
    };
    let error = validation::validate_bytes(b"<root/>", "doc.xml", &missing).unwrap_err();
    assert!(error.message.contains("cannot compile XSD schema"));
    let _ = schema;
}
