//! The untrusted-document attack corpus (moxml/moxml-ruby#879): every
//! row of the language-neutral corpus (tests/attack-corpus.json in
//! moxml/moxml-testsuite, vendored at tests/data/attack-corpus.json)
//! is parsed under the row's policy options and must answer the
//! corpus's required decision.
//!
//! Reject rows carry a stable reason code; allow rows carry the
//! observable snapshot (root name, element count, root attribute
//! count, root text length) the document must present. Every row runs
//! through both policy entry points (`Document::parse_with` and
//! `Document::parse_with_config` built from the same policy) so the
//! two public parse faces cannot drift.

use moxml::document::{ContentRow, Document, Error, ParseConfig, ParserPolicy, Result};
use serde_json::Value;

const CORPUS: &str = include_str!("data/attack-corpus.json");

/// The namespace-declaration violations the reader reports as
/// `Error::Malformed` (the reserved `xml` prefix/namespace binding and
/// the other `xmlns` rules). The corpus's `namespace_violation` reason
/// maps to these messages (and to `Error::InvalidName` on the build
/// paths); the wasm and Python runners classify the same messages.
const NAMESPACE_VIOLATION_MESSAGES: [&str; 4] = [
    "the xml prefix and namespace are reserved",
    "a reserved namespace cannot be the default namespace",
    "invalid namespace declaration",
    "the xmlns namespace cannot be declared",
];

fn is_namespace_violation(message: &str) -> bool {
    NAMESPACE_VIOLATION_MESSAGES
        .iter()
        .any(|violation| message.contains(violation))
}

/// The corpus reason code for a parse error. Row codes are stable
/// processing-model names; the Rust mapping is the one the wasm and
/// Python bindings share (`DocumentFace.parse_with_options`,
/// moxml-py's `ParseError` subclasses).
///
/// * `namespace_violation` — the reserved `xml` prefix/namespace
///   binding (`xmlns:xml="urn:wrong"`), which the XML reader reports as
///   `Error::Malformed` with the "reserved" message (and as
///   `Error::InvalidName` on build paths).
/// * `invalid_encoding` — not UTF-8 input.
fn reason_code(err: &Error) -> &'static str {
    match err {
        Error::DoctypeForbidden => "doctype_forbidden",
        Error::ExternalEntity => "external_entity",
        Error::EntityLimit => "entity_limit",
        Error::DepthLimit => "depth_limit",
        Error::Encoding => "invalid_encoding",
        Error::UndefinedEntity(_) => "undefined_entity",
        Error::UnboundPrefix(_) => "unbound_prefix",
        Error::DuplicateAttribute(_) => "duplicate_attribute",
        Error::InvalidName(name) if is_namespace_violation(name) => "namespace_violation",
        Error::Malformed { message, .. } if is_namespace_violation(message) => {
            "namespace_violation"
        }
        _ => "other",
    }
}

fn hex_bytes(hex: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2), "odd-length input_hex");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn input_bytes(case: &Value) -> Vec<u8> {
    if let Some(hex) = case["input_hex"].as_str() {
        hex_bytes(hex)
    } else {
        case["input"].as_str().expect("input or input_hex").into()
    }
}

/// The row's policy: `ParserPolicy::default()` (the untrusted profile)
/// with the row's overrides applied.
fn policy_for(case: &Value) -> ParserPolicy {
    let mut policy = ParserPolicy::default();
    if let Some(policy_obj) = case["policy"].as_object() {
        if let Some(value) = policy_obj.get("allow_doctype").and_then(Value::as_bool) {
            policy.allow_doctype = value;
        }
        if let Some(value) = policy_obj
            .get("max_entity_expansion")
            .and_then(Value::as_u64)
        {
            policy.max_entity_expansion = value as usize;
        }
        if let Some(value) = policy_obj.get("max_depth").and_then(Value::as_u64) {
            policy.max_depth = value as usize;
        }
    }
    policy
}

/// Root text length as the snapshot observes it: the root element's
/// character data (Text + CData), not its descendants'.
fn root_text_length(doc: &Document) -> usize {
    doc.element_rows()
        .first()
        .map(|row| {
            row.content
                .iter()
                .map(|content| match content {
                    ContentRow::Text(text) | ContentRow::CData(text) => text.chars().count(),
                    _ => 0,
                })
                .sum()
        })
        .unwrap_or(0)
}

fn check_allow(case: &Value, doc: &Document) -> Vec<String> {
    let id = case["id"].as_str().unwrap_or("?");
    let mut failures = Vec::new();
    let rows = doc.element_rows();
    let root = rows.first();
    if let Some(expect) = case.get("expect").and_then(Value::as_object) {
        if let Some(want) = expect.get("root_name").and_then(Value::as_str) {
            let got = root.map(|r| r.name.qualified()).unwrap_or_default();
            if got != want {
                failures.push(format!("{id}: root_name got {got:?}, want {want:?}"));
            }
        }
        if let Some(want) = expect.get("element_count").and_then(Value::as_u64) {
            if rows.len() as u64 != want {
                failures.push(format!(
                    "{id}: element_count got {}, want {want}",
                    rows.len()
                ));
            }
        }
        if let Some(want) = expect.get("attribute_count").and_then(Value::as_u64) {
            let got = root.map(|r| r.attributes.len() as u64).unwrap_or(0);
            if got != want {
                failures.push(format!("{id}: attribute_count got {got}, want {want}"));
            }
        }
        if let Some(want) = expect.get("text_length").and_then(Value::as_u64) {
            let got = root_text_length(doc) as u64;
            if got != want {
                failures.push(format!("{id}: text_length got {got}, want {want}"));
            }
        }
    }
    failures
}

fn run_case(case: &Value, parse: impl Fn(&[u8], &ParserPolicy) -> Result<Document>) -> Vec<String> {
    let id = case["id"].as_str().unwrap_or("?");
    let bytes = input_bytes(case);
    let policy = policy_for(case);
    let decision = case["decision"].as_str().expect("decision");
    match (decision, parse(&bytes, &policy)) {
        ("reject", Ok(_)) => vec![format!(
            "{id}: allowed, but the corpus requires reject ({})",
            case["reason"].as_str().unwrap_or("?")
        )],
        ("reject", Err(err)) => {
            let want = case["reason"].as_str().expect("reject reason");
            let got = reason_code(&err);
            if got == want {
                Vec::new()
            } else {
                vec![format!("{id}: rejected with {got} ({err}), want {want}")]
            }
        }
        ("allow", Err(err)) => vec![format!(
            "{id}: rejected with {err}, but the corpus requires allow"
        )],
        ("allow", Ok(doc)) => check_allow(case, &doc),
        (other, _) => vec![format!("{id}: unknown decision {other:?}")],
    }
}

#[test]
fn corpus_carries_the_untrusted_profile() {
    let corpus: Value = serde_json::from_str(CORPUS).expect("corpus parses");
    assert_eq!(corpus["schema"], "moxml-attack-corpus/1");
    let profile = &corpus["profile"];
    assert_eq!(profile["name"], "untrusted");
    let defaults = ParserPolicy::default();
    assert_eq!(
        profile["allow_doctype"].as_bool(),
        Some(defaults.allow_doctype),
        "profile.allow_doctype must be ParserPolicy::default()"
    );
    assert_eq!(
        profile["max_entity_expansion"].as_u64(),
        Some(defaults.max_entity_expansion as u64),
        "profile.max_entity_expansion must be ParserPolicy::default()"
    );
    assert_eq!(
        profile["max_depth"].as_u64(),
        Some(defaults.max_depth as u64),
        "profile.max_depth must be ParserPolicy::default()"
    );
    let cases = corpus["cases"].as_array().expect("cases");
    assert!(
        cases.len() >= 26,
        "expected the full corpus, got {}",
        cases.len()
    );
}

#[test]
fn every_row_answers_the_required_decision() {
    let corpus: Value = serde_json::from_str(CORPUS).expect("corpus parses");
    let cases = corpus["cases"].as_array().expect("cases");
    let mut failures = Vec::new();
    for case in cases {
        failures.extend(run_case(case, |bytes, policy| {
            Document::parse_with(bytes, policy)
        }));
        // The full-config entry point honors the same policy.
        failures.extend(run_case(case, |bytes, policy| {
            let config = ParseConfig::from_policy(policy);
            Document::parse_with_config(bytes, &config)
        }));
    }
    assert!(
        failures.is_empty(),
        "attack corpus divergences ({}):\n{}",
        failures.len(),
        failures.join("\n")
    );
}
