//! Format faces (moxml-rs#107): strict JSON, JSON Lines, the YAML
//! document model and the TOML 1.1 document model.

#![cfg(not(target_arch = "wasm32"))]

use moxml::json::{
    self, BlankLines, DuplicateKeys, JsonErrorKind, JsonLinesError, JsonLinesOptions,
    NonFinitePolicy, ParseOptions, RawTokenKind,
};
use moxml::toml::{
    self, DatetimeKind, EmitOptions, LoadOptions, SpanKind, StringStyle, Value as TomlValue,
};
use moxml::yaml::{self, TagId, YamlNodeKind, YamlSchema, YamlStreamOptions};
use yeptris::Value;

fn json_i64(value: &Value) -> Option<i64> {
    match value {
        Value::Number(yeptris::Number::I64(x)) => Some(*x),
        Value::Number(yeptris::Number::U64(x)) => i64::try_from(*x).ok(),
        _ => None,
    }
}

fn json_get<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    match value {
        Value::Mapping(map) => map.get(&Value::String(key.to_string())),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// JSON: strict mode, spans, raw tokens, non-finite policy
// ---------------------------------------------------------------------------

#[test]
fn strict_json_rejects_duplicate_keys_with_both_spans() {
    let input = "{\"a\": 1, \"b\": 2, \"a\": 3}";
    let error = json::parse_strict(input).unwrap_err();
    assert_eq!(error.kind, JsonErrorKind::DuplicateKey);
    let detail = error.duplicate.as_ref().expect("duplicate detail");
    assert_eq!(detail.key, "a");
    assert_eq!(detail.path, "");
    // Both occurrences' string lexemes.
    assert_eq!(&input[detail.first.start..detail.first.end], "\"a\"");
    assert_eq!(&input[detail.second.start..detail.second.end], "\"a\"");
    assert!(detail.first.start < detail.second.start);
    assert_eq!(detail.first.line, 1);
    assert_eq!(detail.second.column, 18);
    assert_eq!(error.line, 1);
    assert_eq!(error.column, 18);

    // Nested object: the JSON Pointer path names the containing object.
    let nested = "{\n  \"x\": {\n    \"k\": 1,\n    \"k\": 2\n  }\n}";
    let error = json::parse_strict(nested).unwrap_err();
    let detail = error.duplicate.as_ref().unwrap();
    assert_eq!(detail.key, "k");
    assert_eq!(detail.path, "/x");
    assert_eq!(detail.first.line, 3);
    assert_eq!(detail.second.line, 4);
    assert_eq!(&nested[detail.second.start..detail.second.end], "\"k\"");
}

#[test]
fn strict_json_duplicate_policy_can_fold_last_wins() {
    let input = r#"{"a": 1, "b": 2, "a": 3}"#;
    let options = ParseOptions::new().with_duplicate_keys(DuplicateKeys::LastWins);
    let document = json::parse_document(input, &options).unwrap();
    let Value::Mapping(map) = &document.value else {
        panic!("expected a mapping");
    };
    assert_eq!(map.0.len(), 2);
    assert_eq!(
        map.get(&Value::String("a".into())),
        Some(&Value::Number(yeptris::Number::I64(3)))
    );
}

#[test]
fn strict_json_captures_raw_number_and_string_tokens_with_spans() {
    let input = "{\"n\": 1.50, \"s\": \"a\\u0062\", \"arr\": [42, -0]}";
    let options = ParseOptions::new().with_raw_tokens(true);
    let document = json::parse_document(input, &options).unwrap();
    let tokens = document.tokens();
    // Keys and values, in source order.
    let raw: Vec<(RawTokenKind, &str, &str, bool)> = tokens
        .iter()
        .map(|token| {
            (
                token.kind,
                token.raw.as_str(),
                token.path.as_str(),
                token.key,
            )
        })
        .collect();
    assert_eq!(
        raw,
        vec![
            (RawTokenKind::String, "\"n\"", "/n", true),
            (RawTokenKind::Number, "1.50", "/n", false),
            (RawTokenKind::String, "\"s\"", "/s", true),
            (RawTokenKind::String, "\"a\\u0062\"", "/s", false),
            (RawTokenKind::String, "\"arr\"", "/arr", true),
            (RawTokenKind::Number, "42", "/arr/0", false),
            (RawTokenKind::Number, "-0", "/arr/1", false),
        ]
    );
    // Every span slices the exact lexeme out of the source.
    for token in tokens {
        assert_eq!(&input[token.span.start..token.span.end], token.raw);
        assert_eq!(token.span.line, 1);
        assert!(token.span.column >= 1);
    }
}

#[test]
fn strict_json_depth_limit_is_enforced() {
    let deep = "[[[]]]";
    let options = ParseOptions::new().with_max_depth(2);
    let error = json::parse_document(deep, &options).unwrap_err();
    assert_eq!(error.kind, JsonErrorKind::DepthLimit);
    assert!(error.message.contains("limit 2"));
    let options = ParseOptions::new().with_max_depth(3);
    assert!(json::parse_document(deep, &options).is_ok());
}

#[test]
fn non_finite_policy_rejects_by_default_and_allows_via_the_lenient_route() {
    for input in ["[NaN]", "[Infinity]", "[-Infinity]"] {
        let error = json::parse_strict(input).unwrap_err();
        assert!(
            matches!(error.kind, JsonErrorKind::Parse),
            "{input}: {error:?}"
        );
    }
    // The lenient route needs the duplicate policy stated explicitly.
    let options = ParseOptions::new().with_non_finite(NonFinitePolicy::Allow);
    let error = json::parse_document("[NaN, Infinity]", &options).unwrap_err();
    assert_eq!(error.kind, JsonErrorKind::Unsupported);

    let options = ParseOptions::new()
        .with_non_finite(NonFinitePolicy::Allow)
        .with_duplicate_keys(DuplicateKeys::LastWins);
    let document = json::parse_document("[NaN, Infinity, -Infinity]", &options).unwrap();
    let Value::Sequence(items) = &document.value else {
        panic!("expected a sequence");
    };
    assert_eq!(items.len(), 3);
    let floats: Vec<f64> = items
        .iter()
        .map(|item| match item {
            Value::Number(yeptris::Number::F64(x)) => *x,
            other => panic!("expected float, got {other:?}"),
        })
        .collect();
    assert!(floats[0].is_nan());
    assert!(floats[1].is_infinite() && floats[1] > 0.0);
    assert!(floats[2].is_infinite() && floats[2] < 0.0);

    // Raw-token capture is a strict-route feature.
    let options = options.with_raw_tokens(true);
    let error = json::parse_document("[NaN]", &options).unwrap_err();
    assert_eq!(error.kind, JsonErrorKind::Unsupported);
}

#[test]
fn json_serializer_primitives_enforce_the_non_finite_policy() {
    let nan = Value::Sequence(vec![Value::Number(yeptris::Number::F64(f64::NAN))]);
    let error = json::serialize_strict(&nan).unwrap_err();
    assert_eq!(error.kind, JsonErrorKind::NonFinite);
    assert_eq!(error.path.as_deref(), Some("/0"));

    let engine_spelling =
        json::serialize_checked(&nan, &json::SerializeOptions::new(), NonFinitePolicy::Allow)
            .unwrap();
    assert!(engine_spelling.contains("nan"), "got {engine_spelling:?}");

    let finite = json::parse_strict(r#"{"a":[1,2.5]}"#).unwrap().into_value();
    assert_eq!(
        json::serialize_strict(&finite).unwrap(),
        "{\"a\":[1,2.5]}\n"
    );

    // The engine's JSON number printer (json-graph shape).
    assert_eq!(json::format_number(1.0).unwrap(), "1.0");
    assert_eq!(json::format_number(0.1).unwrap(), "0.1");
    assert_eq!(json::format_number(-0.0).unwrap(), "-0.0");
    assert_eq!(json::format_number(1e15).unwrap(), "1e+15");
    assert_eq!(
        json::format_number(f64::NAN).unwrap_err().kind,
        JsonErrorKind::NonFinite
    );

    // The engine's JSON string escaper.
    assert_eq!(json::escape_string("a\"b\n").unwrap(), "a\\\"b\\n");
    assert_eq!(json::escape_string("é😀").unwrap(), "é😀");
    assert_eq!(json::escape_string("\u{1}").unwrap(), "\\u0001");
}

// ---------------------------------------------------------------------------
// JSON Lines
// ---------------------------------------------------------------------------

#[test]
fn json_lines_parses_documents_with_line_numbers_and_spans() {
    let input = "{\"a\":1}\n\n{\"b\":2}\r\n[3]\n";
    let documents = json::parse_lines(input).unwrap();
    assert_eq!(documents.len(), 3);
    let lines: Vec<usize> = documents.iter().map(|doc| doc.line).collect();
    assert_eq!(lines, vec![1, 3, 4]);

    assert_eq!(
        json_get(&documents[0].value, "a").and_then(json_i64),
        Some(1)
    );
    assert_eq!(
        json_get(&documents[1].value, "b").and_then(json_i64),
        Some(2)
    );
    assert!(matches!(&documents[2].value, Value::Sequence(_)));

    let first = &documents[0].span;
    assert_eq!(&input[first.start..first.end], "{\"a\":1}");
    assert_eq!(first.line, 1);
    assert_eq!(first.column, 1);
    let second = &documents[1].span;
    assert_eq!(&input[second.start..second.end], "{\"b\":2}");
    assert_eq!(second.line, 3);
}

#[test]
fn json_lines_policies_and_limits() {
    let input = "{\"a\":1}\n\n{\"b\":2}\n";

    let reject_blank = JsonLinesOptions {
        blank_lines: BlankLines::Reject,
        ..JsonLinesOptions::default()
    };
    let error = json::parse_lines_with(input, &reject_blank).unwrap_err();
    assert!(matches!(error, JsonLinesError::BlankLine { line: 2, .. }));

    let limited = JsonLinesOptions {
        max_documents: Some(1),
        ..JsonLinesOptions::default()
    };
    let error = json::parse_lines_with(input, &limited).unwrap_err();
    assert!(matches!(error, JsonLinesError::DocumentLimit { limit: 1 }));

    let short_lines = JsonLinesOptions {
        max_line_bytes: Some(3),
        ..JsonLinesOptions::default()
    };
    let error = json::parse_lines_with(input, &short_lines).unwrap_err();
    assert!(matches!(
        error,
        JsonLinesError::LineTooLong { line: 1, limit: 3 }
    ));

    // A parse failure names the absolute stream line.
    let bad = "{\"a\":1}\n{\"b\":}\n";
    let error = json::parse_lines(bad).unwrap_err();
    match error {
        JsonLinesError::Json { line, error } => {
            assert_eq!(line, 2);
            assert_eq!(error.line, 2);
            assert_eq!(error.kind, JsonErrorKind::Parse);
        }
        other => panic!("expected a JSON line error, got {other:?}"),
    }

    // Strict policy applies per line: duplicate keys reject in the line.
    let duplicates = "{\"a\":1}\n{\"k\":1,\"k\":2}\n";
    let error = json::parse_lines(duplicates).unwrap_err();
    match error {
        JsonLinesError::Json { line, error } => {
            assert_eq!(line, 2);
            assert_eq!(error.kind, JsonErrorKind::DuplicateKey);
            assert_eq!(error.duplicate.unwrap().key, "k");
        }
        other => panic!("expected a JSON line error, got {other:?}"),
    }
}

#[test]
fn json_lines_reader_is_lazy_and_keeps_absolute_token_spans() {
    let input = "{\"a\":1}\n{\"b\":22}\n";
    let options = JsonLinesOptions {
        parse: ParseOptions::new().with_raw_tokens(true),
        ..JsonLinesOptions::default()
    };
    let reader = json::lines(input, options);
    let documents: Vec<_> = reader.collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(documents.len(), 2);
    let number = documents[1]
        .tokens
        .iter()
        .find(|token| token.kind == RawTokenKind::Number)
        .unwrap();
    assert_eq!(number.raw, "22");
    assert_eq!(&input[number.span.start..number.span.end], "22");
}

// ---------------------------------------------------------------------------
// YAML document model
// ---------------------------------------------------------------------------

#[test]
fn yaml_document_model_preserves_tags_anchors_aliases_and_markers() {
    let input =
        "%YAML 1.2\n---\nbase: &b\n  x: 1\nderived: *b\ntagged: !!str 123\ncustom: !foo bar\n...\n";
    let documents = yaml::parse_documents(input).unwrap();
    assert_eq!(documents.len(), 1);
    let document = &documents[0];
    assert_eq!(document.index, 0);
    assert!(document.explicit_start);
    assert!(document.explicit_end);
    let root = document.root.as_ref().expect("root");
    let YamlNodeKind::Mapping(pairs) = &root.kind else {
        panic!("expected a mapping");
    };
    let names: Vec<&str> = pairs
        .iter()
        .map(|(key, _)| key.scalar().expect("scalar key"))
        .collect();
    assert_eq!(names, vec!["base", "derived", "tagged", "custom"]);

    let base = &pairs[0].1;
    assert_eq!(base.anchor.as_deref(), Some("b"));
    assert!(matches!(base.kind, YamlNodeKind::Mapping(_)));

    let derived = &pairs[1].1;
    assert_eq!(derived.alias(), Some("b"));
    assert!(matches!(&derived.kind, YamlNodeKind::Alias(name) if name.as_str() == "b"));
    let tagged = &pairs[2].1;
    assert_eq!(tagged.scalar(), Some("123"));
    assert_eq!(tagged.tag_id, Some(TagId::Str));
    assert!(tagged.tag.as_deref().unwrap_or("").contains("str"));

    let custom = &pairs[3].1;
    assert_eq!(custom.scalar(), Some("bar"));
    assert!(custom.tag.is_some());

    // Spans are 1-based and ordered.
    for (key, value) in pairs {
        assert!(key.span.start_line >= 2);
        assert!(value.span.start_line >= key.span.start_line);
    }
    assert!(root.span.start_line >= 2);
}

#[test]
fn yaml_merge_keys_are_preserved_and_tagged_by_schema() {
    let input = "base: &b {a: 1}\nderived:\n  <<: *b\n  b: 2\n";
    let documents = yaml::parse_documents(input).unwrap();
    let root = documents[0].root.as_ref().unwrap();
    let YamlNodeKind::Mapping(pairs) = &root.kind else {
        panic!("expected a mapping");
    };
    let derived = &pairs[1].1;
    assert_eq!(derived.merge_value().and_then(|v| v.alias()), Some("b"));
    let YamlNodeKind::Mapping(derived_pairs) = &derived.kind else {
        panic!("expected a mapping");
    };
    let merge_key = &derived_pairs[0].0;
    assert!(merge_key.is_merge_key());
    assert_eq!(merge_key.scalar(), Some("<<"));

    // Under the libyaml/Psych (1.1-compatible) schema the merge key
    // carries the resolved merge tag.
    let compat = yaml::parse_documents_with(
        input,
        &YamlStreamOptions::new().with_schema(YamlSchema::Compat11),
    )
    .unwrap();
    let root = compat[0].root.as_ref().unwrap();
    let YamlNodeKind::Mapping(pairs) = &root.kind else {
        panic!("expected a mapping");
    };
    let YamlNodeKind::Mapping(derived_pairs) = &pairs[1].1.kind else {
        panic!("expected a mapping");
    };
    assert_eq!(derived_pairs[0].0.tag_id, Some(TagId::Merge));
}

#[test]
fn yaml_multi_document_model_limits_and_stream() {
    let input = "---\na: 1\n---\nb: 2\n---\nc: 3\n";
    let documents = yaml::parse_documents(input).unwrap();
    assert_eq!(documents.len(), 3);
    let indices: Vec<usize> = documents.iter().map(|doc| doc.index).collect();
    assert_eq!(indices, vec![0, 1, 2]);
    assert!(documents.iter().all(|doc| doc.explicit_start));

    let options = YamlStreamOptions::new().with_max_documents(2);
    let error = yaml::parse_documents_with(input, &options).unwrap_err();
    assert_eq!(error.kind, yaml::YamlModelErrorKind::DocumentLimit);
    assert_eq!(error.line, 5);

    let depth = YamlStreamOptions::new().with_max_depth(1);
    let error = yaml::parse_documents_with("a: {b: 1}\n", &depth).unwrap_err();
    assert_eq!(error.kind, yaml::YamlModelErrorKind::DepthLimit);

    // The lazy stream yields one value per document, with the limit.
    let stream: Vec<_> = yaml::document_stream(input.as_bytes(), Some(2)).collect();
    assert_eq!(stream.len(), 3);
    assert!(stream[0].is_ok());
    assert!(stream[1].is_ok());
    assert!(matches!(
        stream[2],
        Err(yaml::StreamError::DocumentLimit { limit: 2 })
    ));
}

#[test]
fn yaml_write_documents_round_trips_explicit_markers() {
    let values = vec![
        yaml::parse("a: 1\n").unwrap(),
        yaml::parse("b:\n- 2\n- 3\n").unwrap(),
    ];
    let text = yaml::write_documents(&values, &yaml::EmitOptions::new()).unwrap();
    assert!(text.starts_with("---\n"), "got {text:?}");
    assert_eq!(text.matches("---").count(), 2, "got {text:?}");
    let parsed = yaml::parse_stream(&text).unwrap();
    assert_eq!(parsed, values);
}

// ---------------------------------------------------------------------------
// TOML 1.1 document model
// ---------------------------------------------------------------------------

#[test]
fn toml_document_model_tables_arrays_datetimes_and_key_order() {
    let input = r#"title = "demo"
[server]
host = "localhost"
port = 8080
[server.tls]
enabled = true
[[items]]
name = "a"
count = 1
[[items]]
name = "b"
count = 2
when = 1979-05-27T07:32:00Z
local_date = 1979-05-27
local_time = 07:32:00
"#;
    let document = toml::document(input).unwrap();
    let value = document.to_value().unwrap();
    let table = value.as_table().expect("root table");
    let keys: Vec<&str> = table.iter().map(|(key, _)| key).collect();
    assert_eq!(keys, vec!["title", "server", "items"]);

    let server = table.get("server").unwrap().as_table().unwrap();
    assert_eq!(
        server.get("host").and_then(|v| v.as_str()),
        Some("localhost")
    );
    assert!(server
        .get("tls")
        .unwrap()
        .as_table()
        .unwrap()
        .get("enabled")
        .is_some());

    let items = table.get("items").unwrap().as_array().unwrap();
    assert_eq!(items.len(), 2);
    let first = items[0].as_table().unwrap();
    assert_eq!(first.get("name").and_then(|v| v.as_str()), Some("a"));
    let second = items[1].as_table().unwrap();
    let when = match second.get("when").unwrap() {
        TomlValue::Datetime(dt) => dt,
        other => panic!("expected datetime, got {other:?}"),
    };
    assert_eq!(when.kind, DatetimeKind::Offset);
    let date = match second.get("local_date").unwrap() {
        TomlValue::Datetime(dt) => dt,
        other => panic!("expected datetime, got {other:?}"),
    };
    assert_eq!(date.kind, DatetimeKind::Date);
    let time = match second.get("local_time").unwrap() {
        TomlValue::Datetime(dt) => dt,
        other => panic!("expected datetime, got {other:?}"),
    };
    assert_eq!(time.kind, DatetimeKind::Time);
}

#[test]
fn toml_sourcemap_spans_and_comments_are_byte_exact() {
    let input = "# header comment\ntitle = \"demo\" # trailing\n\n[server]\nport = 8080\n";
    let document = toml::document(input).unwrap();
    let spans = toml::sourcemap(&document).expect("sourcemap");
    let kinds: Vec<SpanKind> = spans.iter().map(|span| span.kind).collect();
    assert_eq!(
        kinds,
        vec![
            SpanKind::Comment,
            SpanKind::KeyValue,
            SpanKind::Comment,
            SpanKind::Table,
            SpanKind::KeyValue,
        ]
    );
    for span in &spans {
        let text = &input[span.start..span.end];
        assert!(!text.is_empty());
        assert!(span.line >= 1 && span.column >= 1);
    }
    let header = spans
        .iter()
        .find(|span| span.kind == SpanKind::Comment)
        .unwrap();
    assert_eq!(&input[header.start..header.end], "# header comment");
    assert_eq!(header.key, None);

    let title = spans
        .iter()
        .find(|span| span.key.as_deref() == Some("title"))
        .unwrap();
    assert_eq!(&input[title.key_start..title.key_end], "title");
    assert_eq!(&input[title.value_start..title.value_end], "\"demo\"");
    assert_eq!(&input[title.start..title.end], "title = \"demo\"");
    // The trailing comment is its own span.
    let trailing = spans.last().unwrap();
    assert_eq!(trailing.key.as_deref(), Some("port"));
    let trailing_comment = spans
        .iter()
        .find(|span| span.kind == SpanKind::Comment && span.line == 2)
        .unwrap();
    assert_eq!(
        &input[trailing_comment.start..trailing_comment.end],
        "# trailing"
    );

    // Statement span lookup by path.
    let (start, end) = toml::span(&document, "server.port").expect("port span");
    assert_eq!(&input[start..end], "8080");
    assert_eq!(toml::span(&document, "missing.path"), None);
}

#[test]
fn toml_1_1_syntax_and_strict_1_0_load_option() {
    // TOML 1.1 legalized escapes (\e, \xNN), optional seconds in times
    // and comments/newlines in inline tables.
    let input =
        "esc = \"a\\e\\x41\"\ntime = 07:32\ntable = {\n  a = 1, # inline comment\n  b = 2,\n}\n";
    let value = toml::parse(input).expect("TOML 1.1 default accepts the 1.1 constructs");
    assert_eq!(value.get("esc").and_then(|v| v.as_str()), Some("a\u{1b}A"));
    assert_eq!(value.get("time").and_then(|v| v.as_str()), None); // datetime

    let strict = LoadOptions::strict_toml_1_0(true);
    let error = toml::parse_with("time = 07:32\n", &strict).unwrap_err();
    assert!(matches!(error, toml::Error::Parse(_)), "got {error:?}");
    assert!(toml::parse_with("time = 07:32:00\n", &strict).is_ok());

    let document = toml::parse_document_with("time = 07:32:00\n", &strict).unwrap();
    assert!(document.get("time").unwrap().is_some());
}

#[test]
fn toml_diagnostics_and_preserving_edit_round_trip() {
    // Duplicate keys are confirmed errors in source order.
    let bad = "a = 1\na = 2\n";
    let diagnostics = toml::diagnostics(bad.as_bytes());
    assert!(!diagnostics.is_empty());
    assert_eq!(diagnostics[0].line, 2);
    // Diagnostics are point spans (start == end) at the offending position.
    assert_eq!(diagnostics[0].span.0, diagnostics[0].span.1);
    assert!(diagnostics[0].span.0 >= 6);
    let strict = LoadOptions::strict_toml_1_0(true);
    assert!(!toml::diagnostics_with(bad.as_bytes(), &strict).is_empty());

    // Format-preserving edit: comments, blank lines, spacing and CRLF
    // survive; only the changed value differs.
    let input = "# keep me\na = 1 # trailing\n\n[server]\r\nport = 8080\r\n";
    let mut document = toml::document(input).unwrap();
    document.set_value("a", "2").unwrap();
    document
        .table_set("server", "host", "\"localhost\"")
        .unwrap();
    let emitted = toml::serialize_preserving(&document).unwrap();
    assert!(emitted.contains("# keep me"));
    assert!(emitted.contains("a = 2 # trailing"));
    assert!(emitted.contains("[server]\r\n"));
    assert!(emitted.contains("port = 8080\r\n"));
    // The inserted value is emitted in the engine's canonical literal style.
    assert!(
        emitted.contains("host = 'localhost'"),
        "emitted: {emitted:?}"
    );

    // The emitted document parses to the edited DOM.
    let reparsed = toml::parse(&emitted).unwrap();
    assert_eq!(reparsed.get("a").and_then(|v| v.as_integer()), Some(2));
    assert_eq!(
        reparsed
            .get("server")
            .and_then(|v| v.get("port"))
            .and_then(|v| v.as_integer()),
        Some(8080)
    );
}

#[test]
fn toml_emit_options_are_deterministic_hooks() {
    let value = toml::parse("name = \"Ada\"\n[server]\nport = 8080\n").unwrap();
    let literal = toml::serialize_with(&value, &EmitOptions::default()).unwrap();
    assert!(literal.contains("name = 'Ada'"), "got {literal:?}");
    let basic = toml::serialize_with(
        &value,
        &EmitOptions {
            string_style: StringStyle::Basic,
            ..EmitOptions::default()
        },
    )
    .unwrap();
    assert!(basic.contains("name = \"Ada\""), "got {basic:?}");
    assert!(basic.contains("port = 8080"));

    // Document emitters: TOML and JSON projections.
    let document = toml::document("name = \"Ada\"\n").unwrap();
    assert!(toml::document_to_string(&document, &EmitOptions::default())
        .unwrap()
        .contains("name = 'Ada'"));
    assert!(toml::document_to_json(&document)
        .unwrap()
        .contains("\"name\""));
    assert!(toml::document_to_json_natural(&document)
        .unwrap()
        .contains("\"name\""));
}
