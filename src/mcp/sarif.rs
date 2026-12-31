//! Deterministic ordering and SARIF 2.1.0 projection for validation
//! findings.

use std::collections::BTreeSet;

use serde_json::{json, Map, Value};

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const SARIF_VERSION: &str = "2.1.0";

fn validator_rank(validator: &str) -> u8 {
    match validator {
        "xsd" => 0,
        "relaxng" => 1,
        "schematron" => 2,
        "dtd" => 3,
        _ => 4,
    }
}

fn field_str<'a>(finding: &'a Value, key: &str) -> Option<&'a str> {
    finding.get(key).and_then(Value::as_str)
}

fn field_usize(finding: &Value, key: &str) -> Option<usize> {
    finding
        .get(key)
        .and_then(Value::as_u64)
        .map(|value| value as usize)
}

fn sort_key(finding: &Value) -> (u8, usize, usize, String, String, String) {
    (
        validator_rank(field_str(finding, "validator").unwrap_or("")),
        field_usize(finding, "line").unwrap_or(usize::MAX),
        field_usize(finding, "column").unwrap_or(usize::MAX),
        field_str(finding, "path").unwrap_or("").to_string(),
        field_str(finding, "code").unwrap_or("").to_string(),
        field_str(finding, "message").unwrap_or("").to_string(),
    )
}

/// Sorts findings in a deterministic order independent of engine
/// traversal: validator family, source line, column, path, code, then
/// message.
pub fn sort_findings(findings: &mut [Value]) {
    findings.sort_by_key(sort_key);
}

/// Projects findings onto a SARIF 2.1.0 log with stable rule ids and
/// deterministic result order.
pub fn build_sarif(findings: &[Value], artifact_uri: &str) -> Value {
    let mut sorted: Vec<&Value> = findings.iter().collect();
    sorted.sort_by_key(|finding| sort_key(finding));

    let mut codes: BTreeSet<String> = BTreeSet::new();
    for finding in &sorted {
        if let Some(code) = field_str(finding, "code") {
            codes.insert(code.to_string());
        }
    }
    let rules: Vec<Value> = codes
        .iter()
        .map(|code| {
            json!({
                "id": code,
                "name": code,
            })
        })
        .collect();

    let results: Vec<Value> = sorted
        .iter()
        .map(|finding| {
            let code = field_str(finding, "code").unwrap_or("validation_error");
            let message = field_str(finding, "message").unwrap_or("");
            let level = field_str(finding, "severity").unwrap_or("error");
            let mut properties = Map::new();
            if let Some(path) = field_str(finding, "path") {
                properties.insert("path".to_string(), json!(path));
            }
            if let Some(offset) = field_usize(finding, "offset") {
                properties.insert("offset".to_string(), json!(offset));
            }
            if let Some(pattern) = field_str(finding, "pattern") {
                properties.insert("pattern".to_string(), json!(pattern));
            }
            if let Some(rule) = field_str(finding, "rule") {
                properties.insert("rule".to_string(), json!(rule));
            }
            if let Some(assertion) = field_str(finding, "assertion") {
                properties.insert("assertion".to_string(), json!(assertion));
            }
            if let Some(test) = field_str(finding, "test") {
                properties.insert("test".to_string(), json!(test));
            }

            let mut physical = Map::new();
            physical.insert("artifactLocation".to_string(), json!({"uri": artifact_uri}));
            if let Some(line) = field_usize(finding, "line") {
                let mut region = Map::new();
                region.insert("startLine".to_string(), json!(line));
                if let Some(column) = field_usize(finding, "column") {
                    region.insert("startColumn".to_string(), json!(column));
                }
                physical.insert("region".to_string(), Value::Object(region));
            }

            let mut result = Map::new();
            result.insert("ruleId".to_string(), json!(code));
            result.insert("level".to_string(), json!(level));
            result.insert("message".to_string(), json!({"text": message}));
            if !properties.is_empty() {
                result.insert("properties".to_string(), Value::Object(properties));
            }
            result.insert(
                "locations".to_string(),
                json!([{"physicalLocation": Value::Object(physical)}]),
            );
            Value::Object(result)
        })
        .collect();

    json!({
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": "moxml",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://www.moxml.org",
                    "rules": rules,
                }
            },
            "artifacts": [{"location": {"uri": artifact_uri}}],
            "results": results,
        }]
    })
}
