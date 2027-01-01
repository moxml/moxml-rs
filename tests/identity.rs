//! The cross-runtime identity gate (moxml/moxml-ruby#878): every row
//! of the language-neutral identity corpus (tests/identity-corpus.json
//! in moxml/moxml-testsuite, vendored at tests/data/identity-corpus.json)
//! must answer through the model exactly as the committed model
//! answers expect. Families: roundtrip, xpath, c14n, error_taxonomy,
//! entity_namespace, html5, xsd, relaxng, xslt, streaming_c14n, yaml,
//! json, toml. Set IDENTITY_CORPUS to run against another copy of the
//! corpus, and IDENTITY_RESULTS to write the per-family verdict JSON
//! the testsuite certifier consumes.

use moxml::c14n::CanonicalizeOptions;
use moxml::document::{Document, Error, NodeId, NodeKind};
use moxml::pipeline::Pipeline;
use moxml::relaxng;
use moxml::xpath::XPathValue;
use moxml::xsd::Schema as XsdSchema;
use moxml::xslt::Stylesheet;
use moxml::{json, toml, yaml};
use serde_json::{json, Value};
use std::collections::BTreeMap;

const RUNTIME: &str = "rust";

fn corpus_path() -> std::path::PathBuf {
    match std::env::var("IDENTITY_CORPUS") {
        Ok(path) => std::path::PathBuf::from(path),
        Err(_) => std::path::PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/data/identity-corpus.json"
        )),
    }
}

/// The JSON-representable data model the yaml, json and toml rows are
/// committed in: a YAML/JSON value (yeptris's `Value`) as plain JSON.
fn yeptris_value_to_json(value: &yaml::Value) -> Result<Value, String> {
    match value {
        yaml::Value::Null => Ok(Value::Null),
        yaml::Value::Bool(b) => Ok(Value::Bool(*b)),
        yaml::Value::Number(number) => match number {
            yaml::Number::I64(i) => Ok(json!(i)),
            yaml::Number::U64(u) => Ok(json!(u)),
            yaml::Number::F64(f) => serde_json::Number::from_f64(*f)
                .map(Value::Number)
                .ok_or_else(|| format!("non-finite number {f}")),
        },
        yaml::Value::String(s) => Ok(Value::String(s.clone())),
        yaml::Value::Sequence(items) => items
            .iter()
            .map(yeptris_value_to_json)
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array),
        yaml::Value::Mapping(mapping) => {
            let mut out = serde_json::Map::new();
            for (key, item) in &mapping.0 {
                let yaml::Value::String(name) = key else {
                    return Err(format!("non-string mapping key {key:?}"));
                };
                out.insert(name.clone(), yeptris_value_to_json(item)?);
            }
            Ok(Value::Object(out))
        }
        yaml::Value::Tagged(tagged) => yeptris_value_to_json(&tagged.value),
    }
}

/// A TOML value (teptris's `Value`) as plain JSON: tables are objects,
/// floats keep their numeric value, datetimes their TOML spelling.
fn toml_value_to_json(value: &toml::Value) -> Result<Value, String> {
    match value {
        toml::Value::String(s) => Ok(Value::String(s.clone())),
        toml::Value::Integer(i) => Ok(json!(i)),
        toml::Value::Float(f) => serde_json::Number::from_f64(*f)
            .map(Value::Number)
            .ok_or_else(|| format!("non-finite number {f}")),
        toml::Value::RawNumber(lexeme) => {
            if let Ok(value) = lexeme.parse::<i64>() {
                Ok(json!(value))
            } else if let Ok(value) = lexeme.parse::<u64>() {
                Ok(json!(value))
            } else if let Ok(value) = lexeme.parse::<f64>() {
                serde_json::Number::from_f64(value)
                    .map(Value::Number)
                    .ok_or_else(|| format!("non-finite raw TOML number {lexeme}"))
            } else {
                Ok(Value::String(lexeme.clone()))
            }
        }
        toml::Value::Boolean(b) => Ok(Value::Bool(*b)),
        toml::Value::Datetime(datetime) => Ok(Value::String(datetime.to_string())),
        toml::Value::Array(items) => items
            .iter()
            .map(toml_value_to_json)
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array),
        toml::Value::Table(table) => {
            let mut out = serde_json::Map::new();
            for (key, item) in table.iter() {
                out.insert(key.to_string(), toml_value_to_json(item)?);
            }
            Ok(Value::Object(out))
        }
    }
}

fn kind_name(kind: NodeKind) -> &'static str {
    match kind {
        NodeKind::Element => "element",
        NodeKind::Text | NodeKind::CData => "text",
        NodeKind::Comment => "comment",
        NodeKind::ProcessingInstruction => "processing_instruction",
        NodeKind::EntityReference => "entity_reference",
    }
}

/// The corpus's canonical node path: root element `/qname`, descendant
/// elements `/parent/qname[n]` (1-based among same-qname siblings),
/// text/CDATA `text()[n]`, comments `comment()[n]`, PIs
/// `processing-instruction()[n]`.
fn node_path(doc: &Document, id: NodeId) -> Result<String, Error> {
    let mut segments: Vec<String> = Vec::new();
    let mut cur = id;
    loop {
        let kind = doc.node_kind(cur)?;
        let parent = doc.parent(cur)?;
        let parent_is_element = match parent {
            Some(p) => doc.node_kind(p)? == NodeKind::Element,
            None => false,
        };
        let seg = match kind {
            NodeKind::Element => {
                let qname = doc.name(cur)?.qualified();
                if parent_is_element {
                    let mut index = 1;
                    let mut prev = doc.previous_sibling(cur)?;
                    while let Some(sib) = prev {
                        if doc.node_kind(sib)? == NodeKind::Element
                            && doc.name(sib)?.qualified() == qname
                        {
                            index += 1;
                        }
                        prev = doc.previous_sibling(sib)?;
                    }
                    format!("{qname}[{index}]")
                } else {
                    qname
                }
            }
            NodeKind::Text
            | NodeKind::CData
            | NodeKind::Comment
            | NodeKind::ProcessingInstruction => {
                let test = match kind {
                    NodeKind::Text | NodeKind::CData => "text()",
                    NodeKind::Comment => "comment()",
                    _ => "processing-instruction()",
                };
                let mut index = 1;
                let mut prev = doc.previous_sibling(cur)?;
                while let Some(sib) = prev {
                    let sk = doc.node_kind(sib)?;
                    let same = match kind {
                        NodeKind::Text | NodeKind::CData => {
                            sk == NodeKind::Text || sk == NodeKind::CData
                        }
                        NodeKind::Comment => sk == NodeKind::Comment,
                        NodeKind::ProcessingInstruction => sk == NodeKind::ProcessingInstruction,
                        _ => false,
                    };
                    if same {
                        index += 1;
                    }
                    prev = doc.previous_sibling(sib)?;
                }
                format!("{test}[{index}]")
            }
            NodeKind::EntityReference => return Err(Error::InvalidNode),
        };
        segments.push(seg);
        match parent {
            Some(p) if doc.node_kind(p)? == NodeKind::Element => cur = p,
            _ => break,
        }
    }
    segments.reverse();
    Ok(format!("/{}", segments.join("/")))
}

fn map_error_message(message: &str) -> &'static str {
    let m = message.to_lowercase();
    if m.contains("empty input")
        || m.contains("input is empty")
        || m.contains("empty document")
        || m.contains("expected the document element")
    {
        return "empty_document";
    }
    if m.contains("mismatch") || m.contains("does not match") || m.contains("missing end tag") {
        return "mismatched_tag";
    }
    "malformed"
}

fn map_error(err: &Error) -> &'static str {
    match err {
        Error::Malformed { message, .. } => map_error_message(message),
        Error::Encoding => "invalid_encoding",
        Error::DoctypeForbidden => "doctype_forbidden",
        Error::ExternalEntity => "external_entity",
        Error::EntityLimit => "entity_limit",
        Error::UndefinedEntity(_) => "undefined_entity",
        Error::DepthLimit => "depth_limit",
        Error::UnboundPrefix(_) => "unbound_prefix",
        Error::DuplicateAttribute(_) => "duplicate_attribute",
        Error::InvalidName(_) => "invalid_name",
        Error::InvalidContent(_) => "invalid_content",
        _ => "malformed",
    }
}

fn element_observations(doc: &Document, id: NodeId) -> Result<(Vec<Value>, Vec<Value>), Error> {
    let mut elements = Vec::new();
    let mut attributes = Vec::new();
    let mut stack = vec![id];
    while let Some(el) = stack.pop() {
        let path = node_path(doc, el)?;
        let name = doc.name(el)?.qualified();
        let namespace = doc
            .namespace_uri(el)?
            .filter(|uri| !uri.is_empty())
            .map(Value::from)
            .unwrap_or(Value::Null);
        let text = doc.descendant_text(el)?;
        elements.push(json!({
            "path": path,
            "name": name,
            "namespace": namespace,
            "text": text,
        }));
        for attr in doc.attributes(el)? {
            let attr_ns = attr
                .name
                .namespace
                .as_deref()
                .filter(|uri| !uri.is_empty())
                .map(Value::from)
                .unwrap_or(Value::Null);
            attributes.push(json!({
                "owner": path,
                "name": attr.name.local.clone(),
                "namespace": attr_ns,
                "value": attr.value,
            }));
        }
        let children = doc.child_elements(el)?;
        for child in children.into_iter().rev() {
            stack.push(child);
        }
    }
    Ok((elements, attributes))
}

/// The yaml and json families (yeptris values): `value` rows parse to
/// the committed JSON value and round-trip through the serializer
/// (bytes are not pinned), `documents` rows answer the ordered YAML
/// stream, and `reject` rows must fail to parse.
fn run_yeptris_family(
    rows: &[Value],
    failures: &mut Vec<String>,
    parse: fn(&str) -> yaml::Result<yaml::Value>,
    serialize: fn(&yaml::Value) -> yaml::Result<String>,
) {
    for row in rows {
        let id = row["id"].as_str().unwrap_or("?");
        let input = row["input"].as_str().expect("input");
        if row["reject"].as_bool() == Some(true) {
            if let Ok(value) = parse(input) {
                failures.push(format!(
                    "{id}: parsed without error, want rejection ({value:?})"
                ));
            }
            continue;
        }
        if let Some(expected) = row.get("documents") {
            match yaml::parse_stream(input) {
                Ok(values) => {
                    let mut got_rows = Vec::with_capacity(values.len());
                    let mut ok = true;
                    for value in &values {
                        match yeptris_value_to_json(value) {
                            Ok(got) => got_rows.push(got),
                            Err(e) => {
                                failures.push(format!("{id}: {e}"));
                                ok = false;
                                break;
                            }
                        }
                    }
                    if ok {
                        let got = Value::Array(got_rows);
                        if &got != expected {
                            failures.push(format!("{id}: documents got {got}, want {expected}"));
                        }
                    }
                }
                Err(e) => failures.push(format!("{id}: parse_stream errored: {e}")),
            }
            continue;
        }
        let expected = &row["value"];
        let parsed = match parse(input) {
            Ok(value) => value,
            Err(e) => {
                failures.push(format!("{id}: parse errored: {e}"));
                continue;
            }
        };
        match yeptris_value_to_json(&parsed) {
            Ok(got) => {
                if &got != expected {
                    failures.push(format!("{id}: got {got}, want {expected}"));
                    continue;
                }
            }
            Err(e) => {
                failures.push(format!("{id}: {e}"));
                continue;
            }
        }
        match serialize(&parsed).and_then(|text| parse(&text)) {
            Ok(back) => match yeptris_value_to_json(&back) {
                Ok(got) => {
                    if &got != expected {
                        failures.push(format!("{id}: round-trip got {got}, want {expected}"));
                    }
                }
                Err(e) => failures.push(format!("{id}: round-trip {e}")),
            },
            Err(e) => failures.push(format!("{id}: round-trip errored: {e}")),
        }
    }
}

/// The toml family: `value` rows parse to the committed JSON value
/// (the root table) and round-trip through the serializer (bytes are
/// not pinned); `reject` rows must fail to parse.
fn run_toml_family(rows: &[Value], failures: &mut Vec<String>) {
    for row in rows {
        let id = row["id"].as_str().unwrap_or("?");
        let input = row["input"].as_str().expect("input");
        if row["reject"].as_bool() == Some(true) {
            if let Ok(value) = toml::parse(input) {
                failures.push(format!(
                    "{id}: parsed without error, want rejection ({value:?})"
                ));
            }
            continue;
        }
        let expected = &row["value"];
        let parsed = match toml::parse(input) {
            Ok(value) => value,
            Err(e) => {
                failures.push(format!("{id}: parse errored: {e}"));
                continue;
            }
        };
        match toml_value_to_json(&parsed) {
            Ok(got) => {
                if &got != expected {
                    failures.push(format!("{id}: got {got}, want {expected}"));
                    continue;
                }
            }
            Err(e) => {
                failures.push(format!("{id}: {e}"));
                continue;
            }
        }
        match toml::serialize(&parsed) {
            Ok(text) => match toml::parse(&text) {
                Ok(back) => match toml_value_to_json(&back) {
                    Ok(got) => {
                        if &got != expected {
                            failures.push(format!("{id}: round-trip got {got}, want {expected}"));
                        }
                    }
                    Err(e) => failures.push(format!("{id}: round-trip {e}")),
                },
                Err(e) => failures.push(format!("{id}: round-trip errored: {e}")),
            },
            Err(e) => failures.push(format!("{id}: serialize errored: {e}")),
        }
    }
}

fn run_family(family: &str, rows: &[Value], failures: &mut Vec<String>) {
    match family {
        "roundtrip" => {
            for row in rows {
                let id = row["id"].as_str().unwrap_or("?");
                let input = row["input"].as_str().expect("input");
                let want = row["output"].as_str().expect("output");
                match Document::parse(input.as_bytes()) {
                    Ok(doc) => match doc.to_xml() {
                        Ok(got) => {
                            if got != want {
                                failures.push(format!("{id}: got {got:?}, want {want:?}"));
                            }
                        }
                        Err(e) => failures.push(format!("{id}: serialize errored: {e}")),
                    },
                    Err(e) => failures.push(format!("{id}: parse errored: {e}")),
                }
            }
        }
        "xpath" => {
            for row in rows {
                let id = row["id"].as_str().unwrap_or("?");
                let xml = row["xml"].as_str().expect("xml");
                let expr = row["expression"].as_str().expect("expression");
                let expected = &row["result"];
                let doc = match Document::parse(xml.as_bytes()) {
                    Ok(doc) => doc,
                    Err(e) => {
                        failures.push(format!("{id}: parse errored: {e}"));
                        continue;
                    }
                };
                let value = match doc.xpath(expr) {
                    Ok(v) => v,
                    Err(e) => {
                        failures.push(format!("{id}: xpath errored: {e}"));
                        continue;
                    }
                };
                match expected["type"].as_str().expect("result type") {
                    "nodeset" => match value {
                        XPathValue::NodeSet(nodes) => {
                            let mut got_rows = Vec::new();
                            let mut ok = true;
                            for node in &nodes {
                                let Some(node_id) = node.node else {
                                    failures.push(format!(
                                        "{id}: nodeset contains a synthetic node ({:?})",
                                        node.kind
                                    ));
                                    ok = false;
                                    break;
                                };
                                let kind = match doc.node_kind(node_id) {
                                    Ok(k) => kind_name(k),
                                    Err(e) => {
                                        failures.push(format!("{id}: node kind errored: {e}"));
                                        ok = false;
                                        break;
                                    }
                                };
                                let path = match node_path(&doc, node_id) {
                                    Ok(p) => p,
                                    Err(e) => {
                                        failures.push(format!("{id}: node path errored: {e}"));
                                        ok = false;
                                        break;
                                    }
                                };
                                got_rows.push(json!({
                                    "path": path,
                                    "kind": kind,
                                    "value": node.value.clone().unwrap_or_default(),
                                }));
                            }
                            if ok {
                                let got = Value::Array(got_rows);
                                if got != expected["nodes"] {
                                    failures.push(format!(
                                        "{id}: got {}, want {}",
                                        got, expected["nodes"]
                                    ));
                                }
                            }
                        }
                        other => failures.push(format!("{id}: got {other:?}, want nodeset")),
                    },
                    "boolean" => {
                        let want = expected["value"].as_bool().expect("boolean");
                        match value {
                            XPathValue::Boolean(b) if b == want => {}
                            other => {
                                failures.push(format!("{id}: got {other:?}, want boolean {want}"))
                            }
                        }
                    }
                    "number" => {
                        let want = expected["value"].as_f64().expect("number");
                        match value {
                            XPathValue::Number(n) if n == want => {}
                            other => {
                                failures.push(format!("{id}: got {other:?}, want number {want}"))
                            }
                        }
                    }
                    "string" => {
                        let want = expected["value"].as_str().expect("string");
                        match value {
                            XPathValue::String(s) if s == want => {}
                            other => {
                                failures.push(format!("{id}: got {other:?}, want string {want:?}"))
                            }
                        }
                    }
                    other => failures.push(format!("{id}: unknown result type {other}")),
                }
            }
        }
        "c14n" => {
            for row in rows {
                let id = row["id"].as_str().unwrap_or("?");
                let input = row["input"].as_str().expect("input");
                let with_comments = row["with_comments"].as_bool().expect("with_comments");
                let want_canonical = row["canonical"].as_str().expect("canonical");
                let want_digest = row["digest"].as_str().expect("digest");
                let doc = match Document::parse(input.as_bytes()) {
                    Ok(doc) => doc,
                    Err(e) => {
                        failures.push(format!("{id}: parse errored: {e}"));
                        continue;
                    }
                };
                let opts = CanonicalizeOptions { with_comments };
                match doc.canonicalize_with(&opts) {
                    Ok(got) => {
                        if got != want_canonical {
                            failures.push(format!(
                                "{id}: canonical got {got:?}, want {want_canonical:?}"
                            ));
                        }
                    }
                    Err(e) => failures.push(format!("{id}: canonicalize errored: {e}")),
                }
                match doc.canonical_digest_with(&opts) {
                    Ok(got) => {
                        if got != want_digest {
                            failures
                                .push(format!("{id}: digest got {got:?}, want {want_digest:?}"));
                        }
                    }
                    Err(e) => failures.push(format!("{id}: digest errored: {e}")),
                }
            }
        }
        "error_taxonomy" => {
            for row in rows {
                let id = row["id"].as_str().unwrap_or("?");
                let input = row["input"].as_str().expect("input");
                let want = row["code"].as_str().expect("code");
                match Document::parse(input.as_bytes()) {
                    Ok(_) => failures.push(format!("{id}: parsed without error, want code {want}")),
                    Err(e) => {
                        let got = map_error(&e);
                        if got != want {
                            failures.push(format!("{id}: got code {got}, want {want} ({e})"));
                        }
                    }
                }
            }
        }
        "entity_namespace" => {
            for row in rows {
                let id = row["id"].as_str().unwrap_or("?");
                let xml = row["xml"].as_str().expect("xml");
                let doc = match Document::parse(xml.as_bytes()) {
                    Ok(doc) => doc,
                    Err(e) => {
                        failures.push(format!("{id}: parse errored: {e}"));
                        continue;
                    }
                };
                match element_observations(&doc, doc.root()) {
                    Ok((elements, attributes)) => {
                        let got_elements = Value::Array(elements);
                        let got_attributes = Value::Array(attributes);
                        if got_elements != row["elements"] {
                            failures.push(format!(
                                "{id}: elements got {}, want {}",
                                got_elements, row["elements"]
                            ));
                        }
                        if got_attributes != row["attributes"] {
                            failures.push(format!(
                                "{id}: attributes got {}, want {}",
                                got_attributes, row["attributes"]
                            ));
                        }
                    }
                    Err(e) => failures.push(format!("{id}: observation errored: {e}")),
                }
            }
        }
        "html5" => {
            for row in rows {
                let id = row["id"].as_str().unwrap_or("?");
                let input = row["input"].as_str().expect("input");
                let want = row["output"].as_str().expect("output");
                match Document::parse_html(input.as_bytes()) {
                    Ok(doc) => match doc.to_html() {
                        Ok(got) => {
                            if got != want {
                                failures.push(format!("{id}: got {got:?}, want {want:?}"));
                            }
                        }
                        Err(e) => failures.push(format!("{id}: to_html errored: {e}")),
                    },
                    Err(e) => failures.push(format!("{id}: parse_html errored: {e}")),
                }
            }
        }
        "xsd" => {
            for row in rows {
                let id = row["id"].as_str().unwrap_or("?");
                let schema = row["schema"].as_str().expect("schema");
                let xml = row["xml"].as_str().expect("xml");
                let want = row["valid"].as_bool().expect("valid");
                let compiled = match XsdSchema::compile(schema) {
                    Ok(compiled) => compiled,
                    Err(e) => {
                        failures.push(format!("{id}: schema compile errored: {e}"));
                        continue;
                    }
                };
                match Document::parse(xml.as_bytes()) {
                    Ok(doc) => {
                        let got = compiled.is_valid(&doc);
                        if got != want {
                            failures.push(format!("{id}: valid got {got}, want {want}"));
                        }
                    }
                    Err(e) => failures.push(format!("{id}: parse errored: {e}")),
                }
            }
        }
        "relaxng" => {
            for row in rows {
                let id = row["id"].as_str().unwrap_or("?");
                let schema = row["schema"].as_str().expect("schema");
                let xml = row["xml"].as_str().expect("xml");
                let want = row["valid"].as_bool().expect("valid");
                let compiled = match relaxng::Schema::compile(schema) {
                    Ok(compiled) => compiled,
                    Err(e) => {
                        failures.push(format!("{id}: schema compile errored: {e}"));
                        continue;
                    }
                };
                match Document::parse(xml.as_bytes()) {
                    Ok(doc) => match compiled.validate_errors(&doc) {
                        Ok(errors) => {
                            let got = errors.is_empty();
                            if got != want {
                                failures.push(format!("{id}: valid got {got}, want {want}"));
                            }
                        }
                        Err(e) => failures.push(format!("{id}: validate errored: {e}")),
                    },
                    Err(e) => failures.push(format!("{id}: parse errored: {e}")),
                }
            }
        }
        "xslt" => {
            for row in rows {
                let id = row["id"].as_str().unwrap_or("?");
                let stylesheet = row["stylesheet"].as_str().expect("stylesheet");
                let xml = row["xml"].as_str().expect("xml");
                let want = row["output"].as_str().expect("output");
                let sheet = match Stylesheet::compile(stylesheet) {
                    Ok(sheet) => sheet,
                    Err(e) => {
                        failures.push(format!("{id}: stylesheet compile errored: {e}"));
                        continue;
                    }
                };
                match Document::parse(xml.as_bytes()) {
                    Ok(doc) => match sheet.apply_to_string(&doc) {
                        Ok(got) => {
                            if got != want {
                                failures.push(format!("{id}: got {got:?}, want {want:?}"));
                            }
                        }
                        Err(e) => failures.push(format!("{id}: transform errored: {e}")),
                    },
                    Err(e) => failures.push(format!("{id}: parse errored: {e}")),
                }
            }
        }
        "streaming_c14n" => {
            for row in rows {
                let id = row["id"].as_str().unwrap_or("?");
                let input = row["input"].as_str().expect("input");
                let with_comments = row["with_comments"].as_bool().expect("with_comments");
                let want_canonical = row["canonical"].as_str().expect("canonical");
                let want_digest = row["digest"].as_str().expect("digest");
                let pipeline = Pipeline::new().with_comments(with_comments);
                let mut output: Vec<u8> = Vec::new();
                match pipeline.canonicalize(input.as_bytes(), &mut output) {
                    Ok(_) => match String::from_utf8(output) {
                        Ok(got) => {
                            if got != want_canonical {
                                failures.push(format!(
                                    "{id}: canonical got {got:?}, want {want_canonical:?}"
                                ));
                            }
                        }
                        Err(e) => failures.push(format!("{id}: canonical not UTF-8: {e}")),
                    },
                    Err(e) => failures.push(format!("{id}: canonicalize errored: {e}")),
                }
                match pipeline.digest(input.as_bytes()) {
                    Ok((got, _stats)) => {
                        if got != want_digest {
                            failures
                                .push(format!("{id}: digest got {got:?}, want {want_digest:?}"));
                        }
                    }
                    Err(e) => failures.push(format!("{id}: digest errored: {e}")),
                }
            }
        }
        "yaml" => run_yeptris_family(rows, failures, yaml::parse, yaml::serialize),
        "json" => run_yeptris_family(rows, failures, json::parse, json::serialize),
        "toml" => run_toml_family(rows, failures),
        other => failures.push(format!("unknown family {other}")),
    }
}

#[test]
fn identity_corpus_answers_every_family() {
    let raw = std::fs::read_to_string(corpus_path()).expect("identity corpus is readable");
    let corpus: Value = serde_json::from_str(&raw).expect("identity corpus is valid JSON");
    let families = corpus["cases"].as_object().expect("cases object");
    assert!(
        !families.is_empty(),
        "an empty identity corpus can never look like a pass"
    );

    let mut all_failures: Vec<String> = Vec::new();
    let mut results: BTreeMap<String, String> = BTreeMap::new();

    for (family, rows) in families {
        let rows = rows.as_array().expect("family rows array");
        let mut failures = Vec::new();
        run_family(family, rows, &mut failures);
        results.insert(
            family.clone(),
            if failures.is_empty() {
                "pass".into()
            } else {
                "fail".into()
            },
        );
        for failure in &failures {
            all_failures.push(format!("[{family}] {failure}"));
        }
    }

    if let Ok(path) = std::env::var("IDENTITY_RESULTS") {
        let mut out = serde_json::Map::new();
        out.insert(
            RUNTIME.to_string(),
            Value::Object(
                results
                    .into_iter()
                    .map(|(k, v)| (k, Value::String(v)))
                    .collect(),
            ),
        );
        std::fs::write(
            path,
            serde_json::to_string_pretty(&Value::Object(out)).unwrap(),
        )
        .expect("identity results write");
    }

    assert!(
        all_failures.is_empty(),
        "identity corpus divergences:\n{}",
        all_failures.join("\n")
    );
}
