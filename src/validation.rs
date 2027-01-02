//! Multi-schema validation runner and diagnostic renderers (moxml-rs#130).
//!
//! One document may be validated against any combination of XSD, RELAX NG
//! and Schematron schemas; findings are normalized into [`Finding`], ordered
//! deterministically and rendered as JSON, SARIF 2.1.0 or human-readable
//! text. This is the Rust counterpart of `Moxml::Validation` (moxml-ruby):
//! the same validator order (`parse`, `xsd`, `relaxng`, `schematron`), the
//! same finding kinds and the same SARIF rule/result layout, so the CLI
//! `moxml validate` command and library callers produce identical reports.
//!
//! ```
//! use moxml::validation::{self, Request};
//!
//! let request = Request {
//!     xsd: vec!["schema.xsd".into()],
//!     ..Request::default()
//! };
//! let report = validation::validate_bytes(b"<root/>", "doc.xml", &request).unwrap();
//! println!("{}", report.to_text());
//! ```

use std::fmt;
use std::fmt::Write as _;
use std::path::PathBuf;

use serde_json::{json, Map, Value};

use crate::document::Document;
use crate::relaxng;
use crate::schematron;
use crate::xsd;

/// Validator order used for deterministic finding ordering.
pub const VALIDATOR_ORDER: [&str; 4] = ["parse", "xsd", "relaxng", "schematron"];

/// Finding kinds that make a result invalid.
pub const INVALID_KINDS: [&str; 3] = ["parse-error", "validation-error", "failed-assert"];

/// SARIF 2.1.0 schema URI emitted in every log.
pub const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";

/// SARIF format version emitted in every log.
pub const SARIF_VERSION: &str = "2.1.0";

/// A validation request: any combination of schema files for one document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Request {
    /// XSD schema files (1.0 or 1.1, selected from the schema source).
    pub xsd: Vec<PathBuf>,
    /// RELAX NG schema files (XML syntax).
    pub relaxng: Vec<PathBuf>,
    /// ISO/IEC 19757-3 Schematron schema files.
    pub schematron: Vec<PathBuf>,
    /// Schematron phase id (`#DEFAULT`, `#ALL` or a named phase).
    pub phase: Option<String>,
}

impl Request {
    /// Whether no schema was requested.
    pub fn is_empty(&self) -> bool {
        self.xsd.is_empty() && self.relaxng.is_empty() && self.schematron.is_empty()
    }
}

/// A validation failure raised while reading a document, compiling a schema
/// or running a validator (as opposed to a finding about the document).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError {
    /// Human-readable cause.
    pub message: String,
}

impl ValidationError {
    fn new(message: impl Into<String>) -> ValidationError {
        ValidationError {
            message: message.into(),
        }
    }
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ValidationError {}

/// A normalized validation finding.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Finding {
    /// Validator family: `parse`, `xsd`, `relaxng` or `schematron`.
    pub validator: String,
    /// Rendering severity: `error`, `warning` or `note`.
    pub severity: String,
    /// Finding kind: `parse-error`, `validation-error`, `failed-assert` or
    /// `successful-report`.
    pub kind: Option<String>,
    /// Finding message.
    pub message: String,
    /// Element/attribute path when the validator reports one.
    pub path: Option<String>,
    /// 1-based source line when known.
    pub line: Option<usize>,
    /// 1-based source column when known.
    pub column: Option<usize>,
    /// Schematron assertion/report id when declared.
    pub id: Option<String>,
    /// Schematron rule `role` when declared.
    pub role: Option<String>,
    /// Schematron rule `flag` when declared.
    pub flag: Option<String>,
    /// Schematron pattern id when declared.
    pub pattern: Option<String>,
    /// Schematron rule id when declared.
    pub rule: Option<String>,
    /// Schematron assertion id (same value as [`Finding::id`]; kept under
    /// the CLI's historical field name).
    pub assertion: Option<String>,
    /// Schematron test XPath.
    pub test: Option<String>,
}

impl Finding {
    /// Whether this finding makes the document invalid.
    pub fn is_failure(&self) -> bool {
        self.kind
            .as_deref()
            .map(|kind| INVALID_KINDS.contains(&kind))
            .unwrap_or(false)
    }

    fn validator_rank(&self) -> usize {
        VALIDATOR_ORDER
            .iter()
            .position(|name| *name == self.validator)
            .unwrap_or(VALIDATOR_ORDER.len())
    }

    /// JSON object matching the `moxml validate --json` finding shape.
    pub fn to_json(&self) -> Value {
        let mut map = Map::new();
        map.insert("validator".to_string(), json!(self.validator));
        map.insert("message".to_string(), json!(self.message));
        map.insert("path".to_string(), json!(self.path));
        map.insert("line".to_string(), json!(self.line));
        map.insert("column".to_string(), json!(self.column));
        if let Some(severity) = Some(&self.severity).filter(|s| !s.is_empty()) {
            map.insert("severity".to_string(), json!(severity));
        }
        for (key, value) in [
            ("id", &self.id),
            ("role", &self.role),
            ("flag", &self.flag),
            ("kind", &self.kind),
            ("pattern", &self.pattern),
            ("rule", &self.rule),
            ("assertion", &self.assertion),
            ("test", &self.test),
        ] {
            if let Some(value) = value {
                map.insert(key.to_string(), json!(value));
            }
        }
        Value::Object(map)
    }

    /// Human-readable single-line form used by `moxml validate`.
    pub fn human(&self) -> String {
        let mut line = format!("{}: {}", self.validator, self.message);
        for (label, value) in [
            ("kind", &self.kind),
            ("pattern", &self.pattern),
            ("rule", &self.rule),
            ("assertion", &self.assertion),
        ] {
            if let Some(value) = value {
                let _ = write!(line, " [{label}: {value}]");
            }
        }
        if let Some(path) = &self.path {
            let _ = write!(line, " [path: {path}]");
        }
        match (self.line, self.column) {
            (Some(line_number), Some(column)) => {
                let _ = write!(line, " [line {line_number}, column {column}]");
            }
            (Some(line_number), None) => {
                let _ = write!(line, " [line {line_number}]");
            }
            (None, Some(column)) => {
                let _ = write!(line, " [column {column}]");
            }
            (None, None) => {}
        }
        line
    }

    /// SARIF rule id: `validator` or `validator/id`.
    pub fn rule_id(&self) -> String {
        match self.id.as_deref().filter(|id| !id.is_empty()) {
            Some(id) => format!("{}/{id}", self.validator),
            None => self.validator.clone(),
        }
    }

    /// SARIF rule name: the declared id, or the validator family.
    pub fn rule_name(&self) -> String {
        match self.id.as_deref().filter(|id| !id.is_empty()) {
            Some(id) => id.to_string(),
            None => self.validator.clone(),
        }
    }

    /// SARIF rule short description.
    pub fn rule_description(&self) -> &'static str {
        match self.validator.as_str() {
            "schematron" => "Schematron assertion",
            "xsd" => "XSD schema validation",
            "relaxng" => "RELAX NG schema validation",
            "parse" => "XML well-formedness",
            _ => "validation finding",
        }
    }
}

/// The outcome of validating one document: `valid` is false when any
/// error-level finding is present (including parse failures and failed
/// Schematron asserts).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Report {
    /// Document label (the input path, or `standard input`).
    pub file: String,
    /// Whether the document is valid.
    pub valid: bool,
    /// Ordered findings.
    pub findings: Vec<Finding>,
}

impl Report {
    /// Deterministic JSON value matching `moxml validate --json`.
    pub fn to_json(&self) -> Value {
        json!({
            "file": self.file,
            "valid": self.valid,
            "findings": self.findings.iter().map(Finding::to_json).collect::<Vec<_>>(),
        })
    }

    /// Pretty JSON string (trailing newline appended).
    pub fn to_json_string(&self) -> String {
        let mut text =
            serde_json::to_string_pretty(&self.to_json()).unwrap_or_else(|_| "{}".to_string());
        text.push('\n');
        text
    }

    /// SARIF 2.1.0 log for this report (see [`sarif`]).
    pub fn to_sarif(&self) -> Value {
        sarif(self)
    }

    /// Human-readable lines (one per finding, or `valid`).
    pub fn to_text(&self) -> String {
        text(self)
    }
}

/// Sorts findings deterministically: validator family (`parse`, `xsd`,
/// `relaxng`, `schematron`), source line, column, path, id, message, then
/// original order.
pub fn order_findings(findings: &mut [Finding]) {
    // Stable sort keeps the source order for identical keys.
    findings.sort_by(|a, b| {
        (
            a.validator_rank(),
            a.line.unwrap_or(0),
            a.column,
            a.path.as_deref().unwrap_or(""),
            a.id.as_deref().unwrap_or(""),
            a.message.as_str(),
        )
            .cmp(&(
                b.validator_rank(),
                b.line.unwrap_or(0),
                b.column,
                b.path.as_deref().unwrap_or(""),
                b.id.as_deref().unwrap_or(""),
                b.message.as_str(),
            ))
    });
}

/// Renders a report as a SARIF 2.1.0 log (same layout as
/// `Moxml::Validation.sarif`).
pub fn sarif(report: &Report) -> Value {
    let mut rules: Vec<Value> = Vec::new();
    let mut seen_rules = std::collections::BTreeSet::new();
    let mut results: Vec<Value> = Vec::new();
    let mut ordered = report.findings.clone();
    order_findings(&mut ordered);
    for finding in &ordered {
        let rule_id = finding.rule_id();
        if seen_rules.insert(rule_id.clone()) {
            rules.push(json!({
                "id": rule_id,
                "name": finding.rule_name(),
                "shortDescription": {"text": finding.rule_description()},
                "defaultConfiguration": {"level": finding.severity},
            }));
        }
        let mut result = Map::new();
        result.insert("ruleId".to_string(), json!(rule_id));
        result.insert("level".to_string(), json!(finding.severity));
        result.insert("message".to_string(), json!({"text": finding.message}));
        let mut physical = Map::new();
        physical.insert("artifactLocation".to_string(), json!({"uri": report.file}));
        if let Some(line) = finding.line.filter(|line| *line >= 1) {
            let mut region = Map::new();
            region.insert("startLine".to_string(), json!(line));
            if let Some(column) = finding.column.filter(|column| *column >= 1) {
                region.insert("startColumn".to_string(), json!(column));
            }
            physical.insert("region".to_string(), Value::Object(region));
        }
        result.insert(
            "locations".to_string(),
            json!([{"physicalLocation": Value::Object(physical)}]),
        );
        let mut properties = Map::new();
        properties.insert("validator".to_string(), json!(finding.validator));
        for (key, value) in [
            ("path", &finding.path),
            ("id", &finding.id),
            ("role", &finding.role),
            ("flag", &finding.flag),
            ("kind", &finding.kind),
            ("pattern", &finding.pattern),
            ("rule", &finding.rule),
            ("test", &finding.test),
        ] {
            if let Some(value) = value {
                properties.insert(key.to_string(), json!(value));
            }
        }
        if !properties.is_empty() {
            result.insert("properties".to_string(), Value::Object(properties));
        }
        results.push(Value::Object(result));
    }

    json!({
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": "moxml-validate",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://www.moxml.org",
                    "rules": rules,
                }
            },
            "results": results,
        }]
    })
}

/// Pretty JSON string of a [`Report`].
pub fn json(report: &Report) -> String {
    report.to_json_string()
}

/// Human-readable text of a [`Report`]: one line per finding (or `valid`).
pub fn text(report: &Report) -> String {
    if report.findings.is_empty() {
        return "valid\n".to_string();
    }
    let mut out = String::new();
    for finding in &report.findings {
        out.push_str(&finding.human());
        out.push('\n');
    }
    out
}

fn schematron_severity(finding: &schematron::Finding) -> &'static str {
    if finding.is_report() {
        return "note";
    }
    match finding
        .flag
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "warning" | "warn" => "warning",
        "information" | "info" | "note" => "note",
        _ => "error",
    }
}

/// Validates `bytes` against every schema in `request`.
///
/// Parse failures become a `parse` finding with kind `parse-error` and the
/// report is invalid (matching `Moxml::Validation.validate`). Schema
/// compilation failures are returned as [`ValidationError`].
pub fn validate_bytes(
    bytes: &[u8],
    file: &str,
    request: &Request,
) -> Result<Report, ValidationError> {
    let xsd_schemas = compile_xsd(&request.xsd)?;
    let relaxng_schemas = compile_relaxng(&request.relaxng)?;
    let schematron_schemas = compile_schematron(&request.schematron)?;

    let doc = match Document::parse(bytes) {
        Ok(doc) => doc,
        Err(error) => {
            let mut finding = Finding {
                validator: "parse".to_string(),
                severity: "error".to_string(),
                kind: Some("parse-error".to_string()),
                message: error
                    .to_string()
                    .lines()
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string(),
                ..Finding::default()
            };
            if let crate::document::Error::Malformed { at, message } = &error {
                let (line, column) = line_column(bytes, *at);
                finding.line = Some(line);
                finding.column = Some(column);
                finding.message = message.clone();
            }
            return Ok(Report {
                file: file.to_string(),
                valid: false,
                findings: vec![finding],
            });
        }
    };

    let mut findings = Vec::new();
    for schema in &xsd_schemas {
        for error in schema.validate(&doc) {
            findings.push(Finding {
                validator: "xsd".to_string(),
                severity: "error".to_string(),
                kind: Some("validation-error".to_string()),
                message: error.message,
                path: error.path,
                line: error.line,
                column: error.column,
                ..Finding::default()
            });
        }
    }
    for schema in &relaxng_schemas {
        let errors = schema.validate_errors(&doc).map_err(|error| {
            ValidationError::new(format!("RELAX NG validation failed: {error}"))
        })?;
        for error in errors {
            let located = error.line > 0;
            findings.push(Finding {
                validator: "relaxng".to_string(),
                severity: "error".to_string(),
                kind: Some("validation-error".to_string()),
                message: error.message,
                line: if located {
                    Some(error.line as usize)
                } else {
                    None
                },
                column: if located {
                    Some(error.column.max(0) as usize)
                } else {
                    None
                },
                ..Finding::default()
            });
        }
    }
    for schema in &schematron_schemas {
        let options = schematron::ValidateOptions {
            phase: request.phase.clone(),
        };
        let errors = schema
            .validate_xml_with_options(bytes, &options)
            .map_err(|error| {
                ValidationError::new(format!("Schematron validation failed: {error}"))
            })?;
        for error in errors {
            let is_assert = !error.is_report();
            findings.push(Finding {
                validator: "schematron".to_string(),
                severity: schematron_severity(&error).to_string(),
                kind: Some(
                    if is_assert {
                        "failed-assert"
                    } else {
                        "successful-report"
                    }
                    .to_string(),
                ),
                message: error.message,
                path: Some(error.location.path),
                line: error.location.line,
                column: error.location.column,
                id: error.assertion_id.clone(),
                role: error.role,
                flag: error.flag,
                pattern: error.pattern_id,
                rule: error.rule_id,
                assertion: error.assertion_id,
                test: Some(error.test),
            });
        }
    }
    order_findings(&mut findings);
    let valid = findings.iter().all(|finding| !finding.is_failure());
    Ok(Report {
        file: file.to_string(),
        valid,
        findings,
    })
}

/// Reads `path` (or standard input when `path` is `-`) and validates it.
pub fn validate_file(path: &str, request: &Request) -> Result<Report, ValidationError> {
    let (bytes, label) = if path == "-" {
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut std::io::stdin(), &mut bytes).map_err(|error| {
            ValidationError::new(format!("cannot read standard input: {error}"))
        })?;
        (bytes, "standard input".to_string())
    } else {
        let bytes = std::fs::read(path)
            .map_err(|error| ValidationError::new(format!("cannot read '{path}': {error}")))?;
        (bytes, path.to_string())
    };
    validate_bytes(&bytes, &label, request)
}

/// Validates an already-parsed document (schema compilation only; the
/// pre-parse findings come from the document).
pub fn validate_document(
    doc: &Document,
    file: &str,
    request: &Request,
) -> Result<Report, ValidationError> {
    let xsd_schemas = compile_xsd(&request.xsd)?;
    let relaxng_schemas = compile_relaxng(&request.relaxng)?;
    let schematron_schemas = compile_schematron(&request.schematron)?;

    let mut findings = Vec::new();
    for schema in &xsd_schemas {
        for error in schema.validate(doc) {
            findings.push(Finding {
                validator: "xsd".to_string(),
                severity: "error".to_string(),
                kind: Some("validation-error".to_string()),
                message: error.message,
                path: error.path,
                line: error.line,
                column: error.column,
                ..Finding::default()
            });
        }
    }
    for schema in &relaxng_schemas {
        let errors = schema.validate_errors(doc).map_err(|error| {
            ValidationError::new(format!("RELAX NG validation failed: {error}"))
        })?;
        for error in errors {
            let located = error.line > 0;
            findings.push(Finding {
                validator: "relaxng".to_string(),
                severity: "error".to_string(),
                kind: Some("validation-error".to_string()),
                message: error.message,
                line: if located {
                    Some(error.line as usize)
                } else {
                    None
                },
                column: if located {
                    Some(error.column.max(0) as usize)
                } else {
                    None
                },
                ..Finding::default()
            });
        }
    }
    for schema in &schematron_schemas {
        let options = schematron::ValidateOptions {
            phase: request.phase.clone(),
        };
        let errors = schema
            .validate_with_options(doc, &options)
            .map_err(|error| {
                ValidationError::new(format!("Schematron validation failed: {error}"))
            })?;
        for error in errors {
            let is_assert = !error.is_report();
            findings.push(Finding {
                validator: "schematron".to_string(),
                severity: schematron_severity(&error).to_string(),
                kind: Some(
                    if is_assert {
                        "failed-assert"
                    } else {
                        "successful-report"
                    }
                    .to_string(),
                ),
                message: error.message,
                path: Some(error.location.path),
                line: error.location.line,
                column: error.location.column,
                id: error.assertion_id.clone(),
                role: error.role,
                flag: error.flag,
                pattern: error.pattern_id,
                rule: error.rule_id,
                assertion: error.assertion_id,
                test: Some(error.test),
            });
        }
    }
    order_findings(&mut findings);
    let valid = findings.iter().all(|finding| !finding.is_failure());
    Ok(Report {
        file: file.to_string(),
        valid,
        findings,
    })
}

fn compile_xsd(paths: &[PathBuf]) -> Result<Vec<xsd::Schema>, ValidationError> {
    paths
        .iter()
        .map(|path| {
            xsd::Schema::compile_file(path).map_err(|error| {
                ValidationError::new(format!(
                    "cannot compile XSD schema '{}': {error}",
                    path.display()
                ))
            })
        })
        .collect()
}

fn compile_relaxng(paths: &[PathBuf]) -> Result<Vec<relaxng::Schema>, ValidationError> {
    paths
        .iter()
        .map(|path| {
            let text = path.to_string_lossy();
            relaxng::Schema::compile_file(&text).map_err(|error| {
                ValidationError::new(format!(
                    "cannot compile RELAX NG schema '{}': {error}",
                    path.display()
                ))
            })
        })
        .collect()
}

fn compile_schematron(
    paths: &[PathBuf],
) -> Result<Vec<schematron::SchematronSchema>, ValidationError> {
    paths
        .iter()
        .map(|path| {
            schematron::SchematronSchema::parse_file(path).map_err(|error| {
                ValidationError::new(format!(
                    "cannot compile Schematron schema '{}': {error}",
                    path.display()
                ))
            })
        })
        .collect()
}

fn line_column(bytes: &[u8], offset: usize) -> (usize, usize) {
    let mut line = 1usize;
    let mut column = 1usize;
    for &byte in bytes.iter().take(offset.min(bytes.len())) {
        if byte == b'\n' {
            line += 1;
            column = 1;
        } else {
            column += 1;
        }
    }
    (line, column)
}
