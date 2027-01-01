//! Unified five-format document model (moxml-rs#890).

#![cfg(not(target_arch = "wasm32"))]

use std::collections::HashMap;

use moxml::document::Document;
use moxml::unified::{
    Change, ChangeKind, Error, Format, QueryResult, UnifiedDocument, UnifiedValue,
};
use moxml::xpath::XPathValue;

fn no_ns() -> HashMap<String, String> {
    HashMap::new()
}

fn s(value: &str) -> UnifiedValue {
    UnifiedValue::String(value.to_string())
}

fn obj(entries: Vec<(&str, UnifiedValue)>) -> UnifiedValue {
    UnifiedValue::Object(
        entries
            .into_iter()
            .map(|(key, value)| (key.to_string(), value))
            .collect(),
    )
}

fn arr(items: Vec<UnifiedValue>) -> UnifiedValue {
    UnifiedValue::Array(items)
}

fn find_change<'a>(changes: &'a [Change], path: &str, kind: ChangeKind) -> &'a Change {
    changes
        .iter()
        .find(|change| change.path == path && change.kind == kind)
        .unwrap_or_else(|| panic!("no {kind:?} change at {path}: {changes:?}"))
}

#[test]
fn parse_and_serialize_each_format() {
    let xml = UnifiedDocument::parse(Format::Xml, r#"<root id="1"><item>a</item></root>"#).unwrap();
    assert_eq!(xml.format(), Format::Xml);
    assert!(xml.as_xml().is_some());
    assert!(xml.as_html().is_none());
    assert!(xml.as_document().is_some());
    assert!(xml.as_json().is_none());
    assert!(xml.as_yaml().is_none());
    assert!(xml.as_toml().is_none());
    assert_eq!(
        xml.serialize().unwrap(),
        r#"<root id="1"><item>a</item></root>"#
    );
    assert_eq!(xml.serialize().unwrap(), xml.to_xml().unwrap());

    let html_source = "<!DOCTYPE html><html><body><p>Hi</p></body></html>";
    let html = UnifiedDocument::parse(Format::Html, html_source).unwrap();
    assert_eq!(html.format(), Format::Html);
    assert!(html.as_html().is_some());
    assert!(html.as_xml().is_none());
    let html_out = html.serialize().unwrap();
    assert!(html_out.contains("<p>Hi</p>"), "{html_out}");
    assert_eq!(html_out, html.to_html().unwrap());
    // The same arena serializes as XML with paired void/empty elements.
    let xml_view = html.to_xml().unwrap();
    assert!(xml_view.contains("<p>Hi</p>"), "{xml_view}");

    let json = UnifiedDocument::parse(Format::Json, r#"{"a":1,"b":[true,null]}"#).unwrap();
    assert_eq!(json.format(), Format::Json);
    assert!(json.as_json().is_some());
    assert!(json.as_yaml().is_none());
    let json_out = json.serialize().unwrap();
    let reparsed_json = UnifiedDocument::parse(Format::Json, &json_out).unwrap();
    assert_eq!(reparsed_json.to_value().unwrap(), json.to_value().unwrap());
    assert_eq!(
        json.to_value().unwrap(),
        obj(vec![
            ("a", UnifiedValue::Integer(1)),
            ("b", arr(vec![UnifiedValue::Bool(true), UnifiedValue::Null])),
        ])
    );

    let yaml = UnifiedDocument::parse(Format::Yaml, "a: 1\nb:\n  - x\n  - y\n").unwrap();
    assert_eq!(yaml.format(), Format::Yaml);
    assert!(yaml.as_yaml().is_some());
    let yaml_out = yaml.serialize().unwrap();
    assert!(yaml_out.contains("a: 1"), "{yaml_out}");
    let reparsed_yaml = UnifiedDocument::parse(Format::Yaml, &yaml_out).unwrap();
    assert_eq!(reparsed_yaml.to_value().unwrap(), yaml.to_value().unwrap());

    let toml =
        UnifiedDocument::parse(Format::Toml, "name = \"Ada\"\n[server]\nport = 8080\n").unwrap();
    assert_eq!(toml.format(), Format::Toml);
    assert!(toml.as_toml().is_some());
    let toml_out = toml.serialize().unwrap();
    assert!(toml_out.contains("port = 8080"), "{toml_out}");
    let reparsed_toml = UnifiedDocument::parse(Format::Toml, &toml_out).unwrap();
    assert_eq!(reparsed_toml.to_value().unwrap(), toml.to_value().unwrap());

    // Bytes parsing and constructors from the underlying representations.
    let from_bytes =
        UnifiedDocument::parse_bytes(Format::Xml, b"<root><item>a</item></root>").unwrap();
    assert_eq!(from_bytes.format(), Format::Xml);
    let doc = Document::parse(b"<root>x</root>").unwrap();
    let wrapped = UnifiedDocument::from_xml(doc);
    assert_eq!(wrapped.serialize().unwrap(), "<root>x</root>");
    assert!(wrapped.into_xml().is_some());
    let html_doc = Document::parse_html(b"<html><body><p>x</p></body></html>").unwrap();
    let wrapped_html = UnifiedDocument::from_html(html_doc);
    assert_eq!(wrapped_html.format(), Format::Html);
    assert!(wrapped_html.into_html().is_some());
    let value = moxml::json::parse(r#"{"k":1}"#).unwrap();
    let wrapped_json = UnifiedDocument::from_json(value.clone());
    assert_eq!(wrapped_json.format(), Format::Json);
    assert_eq!(wrapped_json.as_json(), Some(&value));
    assert_eq!(wrapped_json.into_json(), Some(value.clone()));
    let wrapped_yaml = UnifiedDocument::from_yaml(value);
    assert_eq!(wrapped_yaml.format(), Format::Yaml);
    let toml_value = moxml::toml::parse("k = 1\n").unwrap();
    let wrapped_toml = UnifiedDocument::from_toml(toml_value.clone());
    assert_eq!(wrapped_toml.format(), Format::Toml);
    assert_eq!(wrapped_toml.as_toml(), Some(&toml_value));
    assert_eq!(wrapped_toml.into_toml(), Some(toml_value));
}

#[test]
fn format_detection_and_parse_auto() {
    assert_eq!(Format::parse("YML"), Some(Format::Yaml));
    assert_eq!(Format::parse("html"), Some(Format::Html));
    assert_eq!(Format::parse("bogus"), None);
    assert_eq!(Format::Xml.as_str(), "xml");
    assert_eq!(Format::Toml.to_string(), "toml");
    assert!(Format::Xml.is_markup());
    assert!(!Format::Json.is_markup());

    assert_eq!(
        Format::detect("<?xml version=\"1.0\"?><root/>"),
        Format::Xml
    );
    assert_eq!(Format::detect("<root/>"), Format::Xml);
    assert_eq!(
        Format::detect("<!DOCTYPE html><html><body></body></html>"),
        Format::Html
    );
    assert_eq!(Format::detect("<html><body></body></html>"), Format::Html);
    assert_eq!(Format::detect(r#"{"a":1}"#), Format::Json);
    assert_eq!(Format::detect("[1, 2]"), Format::Json);
    assert_eq!(Format::detect("a: 1\nb: 2\n"), Format::Yaml);
    assert_eq!(Format::detect("---\na: 1\n"), Format::Yaml);
    assert_eq!(Format::detect("- one\n- two\n"), Format::Yaml);
    assert_eq!(Format::detect("a = 1\n"), Format::Toml);
    assert_eq!(Format::detect("[server]\nport = 8080\n"), Format::Toml);
    assert_eq!(Format::detect("[[products]]\nname = 'x'\n"), Format::Toml);
    assert_eq!(Format::detect("[a, b]"), Format::Yaml);
    assert_eq!(Format::detect("{a: 1}"), Format::Yaml);
    assert_eq!(Format::detect("url = \"http://x\"\n"), Format::Toml);
    assert_eq!(Format::detect("url: http://x?a=b\n"), Format::Yaml);

    let cases = [
        ("<root><a>1</a></root>", Format::Xml),
        ("<html><body><p>x</p></body></html>", Format::Html),
        (r#"{"a":1}"#, Format::Json),
        ("a: 1\n", Format::Yaml),
        ("a = 1\n", Format::Toml),
    ];
    for (input, expected) in cases {
        let doc = UnifiedDocument::parse_auto(input).unwrap();
        assert_eq!(doc.format(), expected, "input: {input:?}");
    }
}

#[test]
fn json_to_xml_projection_rules() {
    let value = UnifiedValue::Object(vec![(
        "root".to_string(),
        obj(vec![
            ("@id", s("1")),
            ("#text", s("hi")),
            ("item", arr(vec![s("a"), s("b")])),
            ("empty", UnifiedValue::Null),
            ("empty_array", arr(vec![])),
        ]),
    )]);
    let doc = UnifiedDocument::from_value(Format::Xml, &value).unwrap();
    assert_eq!(
        doc.serialize().unwrap(),
        r#"<root id="1">hi<item>a</item><item>b</item><empty></empty></root>"#
    );
    let xml_doc = doc.as_xml().unwrap();
    assert_eq!(
        xml_doc.xpath_with("count(/root/item)", &no_ns()).unwrap(),
        XPathValue::Number(2.0)
    );
    assert_eq!(
        xml_doc.xpath_with("string(/root/@id)", &no_ns()).unwrap(),
        XPathValue::String("1".into())
    );

    // Single-key object is the root element; anything else wraps in <root>.
    let single = UnifiedDocument::parse(Format::Json, r#"{"note":"hello"}"#).unwrap();
    assert_eq!(single.to_xml().unwrap(), "<note>hello</note>");
    let multi = UnifiedDocument::parse(Format::Json, r#"{"a":1,"b":true}"#).unwrap();
    assert_eq!(multi.to_xml().unwrap(), "<root><a>1</a><b>true</b></root>");
    let array_root = UnifiedDocument::parse(Format::Json, "[1,2]").unwrap();
    assert_eq!(
        array_root.to_xml().unwrap(),
        "<root><item>1</item><item>2</item></root>"
    );
    let scalar_root = UnifiedDocument::parse(Format::Json, "\"hi\"").unwrap();
    assert_eq!(scalar_root.to_xml().unwrap(), "<root>hi</root>");
    let null_root = UnifiedDocument::parse(Format::Json, "null").unwrap();
    assert_eq!(null_root.to_xml().unwrap(), "<root></root>");

    // Scalar attributes are stringified; null becomes "".
    let attrs =
        UnifiedDocument::parse(Format::Json, r#"{"root":{"@n":42,"@b":true,"@z":null}}"#).unwrap();
    assert_eq!(
        attrs.project(Format::Xml).unwrap().canonicalize().unwrap(),
        r#"<root b="true" n="42" z=""></root>"#
    );

    // Namespace declarations: prefixes and default namespace round-trip.
    let prefixed = UnifiedDocument::parse(
        Format::Json,
        r#"{"p:root":{"@xmlns:p":"urn:x","@p:id":"1","p:item":"v"}}"#,
    )
    .unwrap();
    let prefixed_xml_doc = prefixed.project(Format::Xml).unwrap();
    let prefixed_xml = prefixed_xml_doc.as_xml().unwrap();
    assert_eq!(
        prefixed_xml_doc.serialize().unwrap(),
        r#"<p:root xmlns:p="urn:x" p:id="1"><p:item>v</p:item></p:root>"#
    );
    let mut ns = no_ns();
    ns.insert("p".to_string(), "urn:x".to_string());
    assert_eq!(
        prefixed_xml.xpath_with("string(//p:item)", &ns).unwrap(),
        XPathValue::String("v".into())
    );
    assert_eq!(
        prefixed_xml
            .xpath_with("string(//p:root/@p:id)", &ns)
            .unwrap(),
        XPathValue::String("1".into())
    );
    let default_ns =
        UnifiedDocument::parse(Format::Json, r#"{"root":{"@xmlns":"urn:d","item":"x"}}"#)
            .unwrap()
            .project(Format::Xml)
            .unwrap();
    assert_eq!(
        default_ns
            .as_xml()
            .unwrap()
            .xpath_with(
                "string(/*[local-name()='root']/*[local-name()='item'])",
                &no_ns()
            )
            .unwrap(),
        XPathValue::String("x".into())
    );
    let default_ns_original =
        UnifiedDocument::parse(Format::Xml, r#"<root xmlns="urn:d"><item>x</item></root>"#)
            .unwrap();
    assert_eq!(
        default_ns.canonical_digest().unwrap(),
        default_ns_original.canonical_digest().unwrap()
    );

    // Data projecting to HTML builds the same arena and uses the HTML method.
    let html = UnifiedDocument::parse(Format::Json, r#"{"html":{"body":{"p":"Hi"}}}"#)
        .unwrap()
        .project(Format::Html)
        .unwrap();
    assert_eq!(html.format(), Format::Html);
    assert!(html.serialize().unwrap().contains("<p>Hi</p>"));

    // Projection errors: invalid names, unbound prefixes, non-scalar text.
    for (input, needle) in [
        (r#"{"root":{"bad key":1}}"#, "invalid XML element name"),
        (
            r#"{"root":{"@bad attr":"1"}}"#,
            "invalid XML attribute name",
        ),
        (r#"{"p:root":"x"}"#, "unbound namespace prefix 'p'"),
        (r##"{"root":{"#text":{"a":1}}}"##, "scalar value"),
        (r#"{"root":{"@xmlns:p":""}}"#, "cannot bind an empty URI"),
    ] {
        let doc = UnifiedDocument::parse(Format::Json, input).unwrap();
        let error = doc.to_xml().unwrap_err();
        assert!(
            matches!(error, Error::NotRepresentable(_)),
            "input {input}: {error:?}"
        );
        assert!(error.to_string().contains(needle), "input {input}: {error}");
    }
}

#[test]
fn xml_to_json_projection_rules() {
    let xml = r#"<root id="1"><item>a</item><item>b</item><empty/><note>hi</note></root>"#;
    let doc = UnifiedDocument::parse(Format::Xml, xml).unwrap();
    let expected = obj(vec![(
        "root",
        obj(vec![
            ("@id", s("1")),
            ("item", arr(vec![s("a"), s("b")])),
            ("empty", UnifiedValue::Null),
            ("note", s("hi")),
        ]),
    )]);
    assert_eq!(doc.to_value().unwrap(), expected);

    // Pretty-printed whitespace between elements is not represented.
    let pretty =
        UnifiedDocument::parse(Format::Xml, "<root>\n  <a>1</a>\n  <b/>\n</root>").unwrap();
    assert_eq!(
        pretty.to_value().unwrap(),
        obj(vec![(
            "root",
            obj(vec![("a", s("1")), ("b", UnifiedValue::Null),])
        )])
    );

    // Leaf text preserves whitespace; mixed content text is direct text only.
    let leaf = UnifiedDocument::parse(Format::Xml, "<root> hi </root>").unwrap();
    assert_eq!(leaf.to_value().unwrap(), obj(vec![("root", s(" hi "))]));
    let mixed = UnifiedDocument::parse(Format::Xml, "<p>Hello <b>world</b>!</p>").unwrap();
    assert_eq!(
        mixed.to_value().unwrap(),
        obj(vec![(
            "p",
            obj(vec![("#text", s("Hello !")), ("b", s("world"))])
        )])
    );
    let leaf_attr = UnifiedDocument::parse(Format::Xml, r#"<a x="1">hi</a>"#).unwrap();
    assert_eq!(
        leaf_attr.to_value().unwrap(),
        obj(vec![("a", obj(vec![("@x", s("1")), ("#text", s("hi"))]))])
    );

    // Comments and processing instructions are ignored.
    let commented =
        UnifiedDocument::parse(Format::Xml, "<root><!-- c --><?pi data?><a/></root>").unwrap();
    let plain = UnifiedDocument::parse(Format::Xml, "<root><a/></root>").unwrap();
    assert_eq!(commented.to_value().unwrap(), plain.to_value().unwrap());

    // XML -> JSON -> XML preserves the C14N digest for this tree.
    let original = "<root id=\"1\"><a>1</a><b><c/></b></root>";
    let doc = UnifiedDocument::parse(Format::Xml, original).unwrap();
    let json = doc.project(Format::Json).unwrap();
    assert_eq!(json.format(), Format::Json);
    let back = json.project(Format::Xml).unwrap();
    assert_eq!(back.canonicalize().unwrap(), doc.canonicalize().unwrap());
    assert_eq!(
        back.canonical_digest().unwrap(),
        doc.canonical_digest().unwrap()
    );
    assert_eq!(
        json.to_json().unwrap().trim(),
        r#"{"root":{"@id":"1","a":"1","b":{"c":null}}}"#
    );

    // Namespaced XML round-trips through JSON with its prefix and declaration.
    let namespaced = UnifiedDocument::parse(
        Format::Xml,
        r#"<p:root xmlns:p="urn:x" p:id="1"><p:item>x</p:item></p:root>"#,
    )
    .unwrap();
    let value = namespaced.to_value().unwrap();
    assert_eq!(
        value,
        obj(vec![(
            "p:root",
            obj(vec![
                ("@xmlns:p", s("urn:x")),
                ("@p:id", s("1")),
                ("p:item", s("x")),
            ])
        )])
    );
    let back = namespaced
        .project(Format::Json)
        .unwrap()
        .project(Format::Xml)
        .unwrap();
    assert_eq!(
        back.canonical_digest().unwrap(),
        namespaced.canonical_digest().unwrap()
    );

    // HTML documents use the same element-tree mapping.
    let html = UnifiedDocument::parse(Format::Html, "<html><body><p>Hi</p></body></html>").unwrap();
    let json = html.project(Format::Json).unwrap();
    assert_eq!(json.jsonpath("$.html.body.p").unwrap(), vec![s("Hi")]);
    assert!(json.to_json().unwrap().contains("\"html\""));
}

#[test]
fn yaml_and_toml_projections_and_errors() {
    // TOML -> JSON and TOML -> YAML.
    let toml = UnifiedDocument::parse(
        Format::Toml,
        "name = 'Ada'\nport = 8080\nratio = 1.5\nflags = [true, false]\n[server]\nhost = 'localhost'\n",
    )
    .unwrap();
    let json_str = toml.to_json().unwrap();
    let json_doc = UnifiedDocument::parse(Format::Json, &json_str).unwrap();
    assert_eq!(json_doc.to_value().unwrap(), toml.to_value().unwrap());
    let yaml_str = toml.to_yaml().unwrap();
    assert!(yaml_str.contains("name: Ada"), "{yaml_str}");
    assert!(yaml_str.contains("port: 8080"), "{yaml_str}");
    let yaml_doc = UnifiedDocument::parse(Format::Yaml, &yaml_str).unwrap();
    assert_eq!(yaml_doc.to_value().unwrap(), toml.to_value().unwrap());

    // JSON -> YAML -> TOML -> JSON preserves the value tree.
    let json = UnifiedDocument::parse(
        Format::Json,
        r#"{"a":[1,2],"b":{"c":"x","d":true},"e":null}"#,
    )
    .unwrap();
    let yaml = UnifiedDocument::parse(Format::Yaml, &json.to_yaml().unwrap()).unwrap();
    assert_eq!(yaml.to_value().unwrap(), json.to_value().unwrap());
    let without_null =
        UnifiedDocument::parse(Format::Json, r#"{"a":[1,2],"b":{"c":"x","d":true}}"#).unwrap();
    let toml_str = without_null.to_toml().unwrap();
    assert!(toml_str.contains("a = [1, 2]"), "{toml_str}");
    let toml_doc = UnifiedDocument::parse(Format::Toml, &toml_str).unwrap();
    assert_eq!(
        toml_doc.to_value().unwrap(),
        without_null.to_value().unwrap()
    );

    // Null cannot be represented in TOML.
    let error = json.to_toml().unwrap_err();
    assert!(matches!(error, Error::NotRepresentable(_)));
    assert!(error.to_string().contains("TOML has no null"), "{error}");
    assert!(error.to_string().contains("/e"), "{error}");

    let nested_null = UnifiedDocument::parse(Format::Json, r#"{"a":[1,null]}"#).unwrap();
    let error = nested_null.to_toml().unwrap_err();
    assert!(error.to_string().contains("/a/1"), "{error}");

    // TOML requires a table root.
    let scalar = UnifiedDocument::parse(Format::Json, "\"x\"").unwrap();
    let error = scalar.to_toml().unwrap_err();
    assert!(
        error.to_string().contains("root must be an object"),
        "{error}"
    );
    let error = UnifiedDocument::from_value(Format::Toml, &UnifiedValue::Integer(1)).unwrap_err();
    assert!(matches!(error, Error::NotRepresentable(_)));

    // Unsigned integers beyond i64 cannot be represented in TOML.
    let big = obj(vec![("n", UnifiedValue::Unsigned(u64::MAX))]);
    let error = UnifiedDocument::from_value(Format::Toml, &big).unwrap_err();
    assert!(error.to_string().contains("64-bit signed range"), "{error}");

    // Non-finite floats have no JSON/canonical representation.
    let nan = UnifiedDocument::parse(Format::Yaml, "x: .nan\n").unwrap();
    assert!(matches!(nan.to_value().unwrap(), UnifiedValue::Object(_)));
    let error = nan.to_json().unwrap_err();
    assert!(matches!(error, Error::NotRepresentable(_)), "{error:?}");
    assert!(error.to_string().contains("non-finite"), "{error}");
    assert!(matches!(
        nan.canonicalize(),
        Err(Error::NotRepresentable(_))
    ));
    // YAML native serialization still works.
    assert!(nan.to_yaml().unwrap().contains(".nan"));
    let inf = UnifiedDocument::parse(Format::Toml, "x = inf\n").unwrap();
    assert!(matches!(inf.to_json(), Err(Error::NotRepresentable(_))));
    assert!(matches!(
        inf.canonicalize(),
        Err(Error::NotRepresentable(_))
    ));

    // TOML datetimes become their RFC 3339 string spelling in the value tree
    // and digest-identically with the equivalent JSON string.
    let toml_dt = UnifiedDocument::parse(Format::Toml, "d = 1979-05-27T07:32:00Z\n").unwrap();
    assert_eq!(
        toml_dt.to_value().unwrap(),
        obj(vec![("d", s("1979-05-27T07:32:00+00:00"))])
    );
    assert!(toml_dt.serialize().unwrap().contains("1979-05-27T07:32:00"));
    let json_dt =
        UnifiedDocument::parse(Format::Json, r#"{"d":"1979-05-27T07:32:00+00:00"}"#).unwrap();
    assert_eq!(
        toml_dt.canonical_digest().unwrap(),
        json_dt.canonical_digest().unwrap()
    );

    // YAML scalar keys are stringified; collection keys are rejected.
    let keyed = UnifiedDocument::parse(Format::Yaml, "1: a\ntrue: b\n").unwrap();
    assert_eq!(
        keyed.to_value().unwrap(),
        obj(vec![("1", s("a")), ("true", s("b"))])
    );
    let collection_key = UnifiedDocument::parse(Format::Yaml, "[a, b]: c\n").unwrap();
    let error = collection_key.to_value().unwrap_err();
    assert!(matches!(error, Error::UnsupportedValue(_)), "{error:?}");

    // YAML tags are unwrapped for projections/canonicalization.
    let tagged = UnifiedDocument::parse(Format::Yaml, "a: !custom value\n").unwrap();
    assert_eq!(tagged.to_value().unwrap(), obj(vec![("a", s("value"))]));
    let untagged = UnifiedDocument::parse(Format::Yaml, "a: value\n").unwrap();
    assert_eq!(
        tagged.canonical_digest().unwrap(),
        untagged.canonical_digest().unwrap()
    );

    // XML element-tree projection to TOML works for string/text trees and
    // fails honestly on empty elements (null).
    let xml_text = UnifiedDocument::parse(Format::Xml, "<root><a>x</a></root>").unwrap();
    let toml_string = xml_text.to_toml().unwrap();
    assert!(toml_string.contains("x"), "{toml_string}");
    let xml_empty = UnifiedDocument::parse(Format::Xml, "<root><a/></root>").unwrap();
    let error = xml_empty.to_toml().unwrap_err();
    assert!(error.to_string().contains("TOML has no null"), "{error}");

    // Duplicate object keys collapse last-value-wins.
    let duplicate = UnifiedDocument::parse(Format::Json, r#"{"a":1,"a":2}"#).unwrap();
    assert_eq!(
        duplicate.to_value().unwrap(),
        obj(vec![("a", UnifiedValue::Integer(2))])
    );
}

#[test]
fn queries_xpath_pointer_jsonpath_and_dispatch() {
    // XPath on XML and HTML, with namespace bindings.
    let xml =
        UnifiedDocument::parse(Format::Xml, "<root><item>a</item><item>b</item></root>").unwrap();
    assert_eq!(
        xml.xpath("count(//item)", &no_ns()).unwrap(),
        XPathValue::Number(2.0)
    );
    assert_eq!(
        xml.xpath("string(/root/item[2])", &no_ns()).unwrap(),
        XPathValue::String("b".into())
    );
    let namespaced = UnifiedDocument::parse(
        Format::Xml,
        r#"<p:root xmlns:p="urn:x"><p:item>x</p:item></p:root>"#,
    )
    .unwrap();
    let mut ns = no_ns();
    ns.insert("p".to_string(), "urn:x".to_string());
    assert_eq!(
        namespaced.xpath("string(//p:item)", &ns).unwrap(),
        XPathValue::String("x".into())
    );
    let html = UnifiedDocument::parse(Format::Html, "<html><body><p>x</p></body></html>").unwrap();
    assert_eq!(
        html.xpath("count(//p)", &no_ns()).unwrap(),
        XPathValue::Number(1.0)
    );
    let json =
        UnifiedDocument::parse(Format::Json, r#"{"a":{"b":[10,20]},"m~n":1,"a/b":2}"#).unwrap();
    let error = json.xpath("//a", &no_ns()).unwrap_err();
    assert!(matches!(error, Error::InvalidQuery(_)));
    assert!(error.to_string().contains("XML and HTML"));

    // JSON Pointer (RFC 6901).
    assert_eq!(json.pointer("").unwrap(), Some(json.to_value().unwrap()));
    assert_eq!(
        json.pointer("/a/b/0").unwrap(),
        Some(UnifiedValue::Integer(10))
    );
    assert_eq!(
        json.pointer("/a/b/1").unwrap(),
        Some(UnifiedValue::Integer(20))
    );
    assert_eq!(json.pointer("/a/b/2").unwrap(), None);
    assert_eq!(json.pointer("/a/missing").unwrap(), None);
    assert_eq!(
        json.pointer("/m~0n").unwrap(),
        Some(UnifiedValue::Integer(1))
    );
    assert_eq!(
        json.pointer("/a~1b").unwrap(),
        Some(UnifiedValue::Integer(2))
    );
    assert_eq!(json.pointer("/a/b/-").unwrap(), None);
    assert_eq!(json.pointer("/a/b/01").unwrap(), None);
    assert_eq!(json.pointer("/a/b/not-index").unwrap(), None);
    assert_eq!(json.pointer("/a/b/0/deeper").unwrap(), None);
    for invalid in ["a/b", "/a/~2", "/a/~"] {
        let error = json.pointer(invalid).unwrap_err();
        assert!(
            matches!(error, Error::InvalidQuery(_)),
            "{invalid}: {error:?}"
        );
    }

    // Pointer works across formats via the unified value tree.
    let toml = UnifiedDocument::parse(Format::Toml, "[server]\nport = 8080\n").unwrap();
    assert_eq!(
        toml.pointer("/server/port").unwrap(),
        Some(UnifiedValue::Integer(8080))
    );
    let yaml = UnifiedDocument::parse(Format::Yaml, "a:\n  b: x\n").unwrap();
    assert_eq!(yaml.pointer("/a/b").unwrap(), Some(s("x")));
    let xml_value = UnifiedDocument::parse(Format::Xml, "<root><a>x</a></root>").unwrap();
    assert_eq!(xml_value.pointer("/root/a").unwrap(), Some(s("x")));
    let html_value =
        UnifiedDocument::parse(Format::Html, "<html><body><p>x</p></body></html>").unwrap();
    assert_eq!(html_value.pointer("/html/body/p").unwrap(), Some(s("x")));

    // JSONPath subset.
    let store = UnifiedDocument::parse(
        Format::Json,
        r#"{"store":{"book":[{"title":"A","price":1},{"title":"B","price":2}],"bicycle":{"color":"red"}}}"#,
    )
    .unwrap();
    assert_eq!(
        store.jsonpath("$.store.book[0].title").unwrap(),
        vec![s("A")]
    );
    assert_eq!(
        store.jsonpath("$.store.book[*].title").unwrap(),
        vec![s("A"), s("B")]
    );
    assert_eq!(
        store.jsonpath("$.store.bicycle.color").unwrap(),
        vec![s("red")]
    );
    assert_eq!(
        store.jsonpath("$['store']['book'][1]['title']").unwrap(),
        vec![s("B")]
    );
    assert_eq!(store.jsonpath("$..title").unwrap(), vec![s("A"), s("B")]);
    assert_eq!(
        store.jsonpath("$.store.book[*].price").unwrap(),
        vec![UnifiedValue::Integer(1), UnifiedValue::Integer(2)]
    );
    assert_eq!(store.jsonpath("$.store.*").unwrap().len(), 2);
    assert_eq!(
        store.jsonpath("$").unwrap(),
        vec![store.to_value().unwrap()]
    );
    assert!(store.jsonpath("$.store.book[5]").unwrap().is_empty());
    assert!(store.jsonpath("$.missing").unwrap().is_empty());
    let wildcard = store.jsonpath("$..*").unwrap();
    assert_eq!(wildcard.len(), 10);
    assert!(wildcard.contains(&s("A")));
    assert!(wildcard.contains(&s("red")));

    let quoted = UnifiedDocument::parse(Format::Json, r#"{"a.b":{"c d":1},"a'b":2}"#).unwrap();
    assert_eq!(
        quoted.jsonpath("$['a.b']['c d']").unwrap(),
        vec![UnifiedValue::Integer(1)]
    );
    assert_eq!(
        quoted.jsonpath(r#"$['a\'b']"#).unwrap(),
        vec![UnifiedValue::Integer(2)]
    );

    for invalid in [
        "store.book",
        "$.",
        "$..",
        "$.store.book[?(@.price > 1)]",
        "$.store.book[-1]",
        "$.store.book[1:2]",
        "$.store.book[]",
        "$.store.book['unterminated]",
    ] {
        let error = store.jsonpath(invalid).unwrap_err();
        assert!(
            matches!(error, Error::InvalidQuery(_)),
            "{invalid}: {error:?}"
        );
    }

    // JSONPath also evaluates over the XML/HTML element-tree projection.
    let xml_path = xml.jsonpath("$.root.item[1]").unwrap();
    assert_eq!(xml_path, vec![s("b")]);
    assert_eq!(
        xml.jsonpath("$..item").unwrap(),
        vec![arr(vec![s("a"), s("b")])]
    );

    // Unified query dispatch.
    let result = xml.query("count(//item)").unwrap();
    assert_eq!(result, QueryResult::XPath(XPathValue::Number(2.0)));
    assert_eq!(result.xpath(), Some(&XPathValue::Number(2.0)));
    // `/root/item` is XPath on XML (document node context).
    let result = xml.query("/root/item").unwrap();
    assert!(matches!(result, QueryResult::XPath(XPathValue::NodeSet(_))));
    // `$` expressions are JSONPath for every format.
    let result = xml.query("$.root.item[0]").unwrap();
    assert_eq!(result, QueryResult::JsonPath(vec![s("a")]));
    assert_eq!(result.jsonpath(), Some(&[s("a")][..]));
    let result = store.query("$.store.bicycle.color").unwrap();
    assert_eq!(result, QueryResult::JsonPath(vec![s("red")]));
    // `/` expressions are JSON Pointer for data formats.
    let result = json.query("/a/b/0").unwrap();
    assert_eq!(
        result,
        QueryResult::Pointer(Some(UnifiedValue::Integer(10)))
    );
    assert_eq!(result.pointer(), Some(Some(&UnifiedValue::Integer(10))));
    let result = yaml.query("").unwrap();
    assert_eq!(result, QueryResult::Pointer(Some(yaml.to_value().unwrap())));
    let result = toml.query("/server/port").unwrap();
    assert_eq!(
        result,
        QueryResult::Pointer(Some(UnifiedValue::Integer(8080)))
    );
    let result = toml.query("$.server.port").unwrap();
    assert_eq!(
        result,
        QueryResult::JsonPath(vec![UnifiedValue::Integer(8080)])
    );
}

#[test]
fn canonicalization_and_digests() {
    // XML/HTML canonicalization is the document C14N and SHA-256 digest.
    let xml = "<a x=\"1\" y=\"2\"><!-- comment --><b>hi</b></a>";
    let doc = UnifiedDocument::parse(Format::Xml, xml).unwrap();
    let raw = Document::parse(xml.as_bytes()).unwrap();
    assert_eq!(doc.canonicalize().unwrap(), raw.canonicalize().unwrap());
    assert_eq!(
        doc.canonical_digest().unwrap(),
        raw.canonical_digest().unwrap()
    );
    assert_eq!(doc.canonical_digest().unwrap().len(), 64);
    assert!(doc
        .canonical_digest()
        .unwrap()
        .chars()
        .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase()));

    let equivalent =
        UnifiedDocument::parse(Format::Xml, "<a y=\"2\" x=\"1\"><b>hi</b></a>").unwrap();
    assert_eq!(
        doc.canonicalize().unwrap(),
        equivalent.canonicalize().unwrap()
    );
    assert_eq!(
        doc.canonical_digest().unwrap(),
        equivalent.canonical_digest().unwrap()
    );
    let different =
        UnifiedDocument::parse(Format::Xml, "<a y=\"2\" x=\"1\"><b>bye</b></a>").unwrap();
    assert_ne!(
        doc.canonical_digest().unwrap(),
        different.canonical_digest().unwrap()
    );

    // HTML arena canonicalization is C14N of the parsed tree.
    let html_one = UnifiedDocument::parse(
        Format::Html,
        "<html><body><p class=\"x\" id=\"y\">Hi<br></p></body></html>",
    )
    .unwrap();
    let html_two = UnifiedDocument::parse(
        Format::Html,
        "<html><body><p id=\"y\" class=\"x\">Hi<br></p></body></html>",
    )
    .unwrap();
    assert_eq!(
        html_one.canonical_digest().unwrap(),
        html_two.canonical_digest().unwrap()
    );
    assert!(html_one.canonicalize().unwrap().contains("<br></br>"));

    // Canonical JSON: sorted keys, minimal separators/escaping, number rules.
    let json = UnifiedDocument::parse(
        Format::Json,
        "{\"b\":2,\"a\":1,\"c\":[true,null,\"x\\n\\\"y\\\\z\"],\"d\":1.0,\"e\":-0.0}",
    )
    .unwrap();
    assert_eq!(
        json.canonicalize().unwrap(),
        "{\"a\":1,\"b\":2,\"c\":[true,null,\"x\\n\\\"y\\\\z\"],\"d\":1,\"e\":0}"
    );
    assert_eq!(json.canonical_digest().unwrap().len(), 64);

    // ECMAScript-style float formatting.
    let numbers = UnifiedDocument::from_value(
        Format::Json,
        &obj(vec![
            ("a", UnifiedValue::Float(1.0)),
            ("b", UnifiedValue::Float(1e21)),
            ("c", UnifiedValue::Float(1e-7)),
            ("d", UnifiedValue::Float(1e-6)),
            ("e", UnifiedValue::Float(1.5)),
            ("f", UnifiedValue::Float(-0.0)),
        ]),
    )
    .unwrap();
    assert_eq!(
        numbers.canonicalize().unwrap(),
        "{\"a\":1,\"b\":1e+21,\"c\":1e-7,\"d\":0.000001,\"e\":1.5,\"f\":0}"
    );

    // UTF-16 code unit key ordering (U+10000 sorts before U+E000).
    let utf16 = UnifiedDocument::from_value(
        Format::Json,
        &UnifiedValue::Object(vec![
            ("\u{E000}".to_string(), UnifiedValue::Integer(1)),
            ("\u{10000}".to_string(), UnifiedValue::Integer(2)),
        ]),
    )
    .unwrap();
    assert_eq!(
        utf16.canonicalize().unwrap(),
        "{\"\u{10000}\":2,\"\u{E000}\":1}"
    );

    // Strings: control characters escaped lowercase, non-ASCII raw.
    let strings = UnifiedDocument::from_value(
        Format::Json,
        &obj(vec![
            ("ctrl", s("\u{0001}")),
            ("eacute", s("\u{00E9}")),
            ("slash", s("a/b")),
        ]),
    )
    .unwrap();
    assert_eq!(
        strings.canonicalize().unwrap(),
        "{\"ctrl\":\"\\u0001\",\"eacute\":\"\u{00E9}\",\"slash\":\"a/b\"}"
    );

    // Large unsigned integer stays exact.
    let large = UnifiedDocument::parse(Format::Json, r#"{"u":18446744073709551615}"#).unwrap();
    assert_eq!(
        large.canonicalize().unwrap(),
        r#"{"u":18446744073709551615}"#
    );

    // JSON, YAML and TOML with the same value tree digest identically.
    let json_doc = UnifiedDocument::parse(
        Format::Json,
        "{\"name\":\"Ada\",\"port\":8080,\"ratio\":1.0,\"flags\":[true,false],\"nested\":{\"k\":\"v\",\"n\":3}}",
    )
    .unwrap();
    let yaml_doc = UnifiedDocument::parse(
        Format::Yaml,
        "name: Ada\nnested:\n  n: 3\n  k: v\nratio: 1.0\nport: 8080\nflags:\n- true\n- false\n",
    )
    .unwrap();
    let toml_doc = UnifiedDocument::parse(
        Format::Toml,
        "flags = [true, false]\nport = 8080\nratio = 1.0\nname = 'Ada'\n[nested]\nn = 3\nk = 'v'\n",
    )
    .unwrap();
    let expected_canonical =
        r#"{"flags":[true,false],"name":"Ada","nested":{"k":"v","n":3},"port":8080,"ratio":1}"#;
    assert_eq!(json_doc.canonicalize().unwrap(), expected_canonical);
    assert_eq!(yaml_doc.canonicalize().unwrap(), expected_canonical);
    assert_eq!(toml_doc.canonicalize().unwrap(), expected_canonical);
    assert_eq!(
        json_doc.canonical_digest().unwrap(),
        yaml_doc.canonical_digest().unwrap()
    );
    assert_eq!(
        json_doc.canonical_digest().unwrap(),
        toml_doc.canonical_digest().unwrap()
    );

    // 1 vs 1.0 canonicalizes the same across formats.
    let int_json = UnifiedDocument::parse(Format::Json, r#"{"a":1}"#).unwrap();
    let float_yaml = UnifiedDocument::parse(Format::Yaml, "a: 1.0\n").unwrap();
    assert_eq!(
        int_json.canonical_digest().unwrap(),
        float_yaml.canonical_digest().unwrap()
    );
}

#[test]
fn unified_value_diff() {
    let old =
        UnifiedDocument::parse(Format::Json, r#"{"a":1,"b":"x","c":[1,2],"gone":true}"#).unwrap();
    let new = UnifiedDocument::parse(
        Format::Json,
        r#"{"a":2,"b":"x","c":[1,2,3],"added":{"k":"v"}}"#,
    )
    .unwrap();
    let changes = old.diff(&new).unwrap();
    let changed = find_change(&changes, "/a", ChangeKind::Changed);
    assert_eq!(changed.old, Some(UnifiedValue::Integer(1)));
    assert_eq!(changed.new, Some(UnifiedValue::Integer(2)));
    let removed = find_change(&changes, "/gone", ChangeKind::Removed);
    assert_eq!(removed.old, Some(UnifiedValue::Bool(true)));
    assert_eq!(removed.new, None);
    let added_index = find_change(&changes, "/c/2", ChangeKind::Added);
    assert_eq!(added_index.new, Some(UnifiedValue::Integer(3)));
    let added_subtree = find_change(&changes, "/added", ChangeKind::Added);
    assert_eq!(added_subtree.new, Some(obj(vec![("k", s("v"))])));
    assert_eq!(changes.len(), 4);
    assert!(changes.iter().all(|change| change.path != "/b"));

    // Object key order is not a change; numeric 1 == 1.0.
    let reordered = UnifiedDocument::parse(Format::Json, r#"{"b":"x","a":1}"#).unwrap();
    let original = UnifiedDocument::parse(Format::Json, r#"{"a":1,"b":"x"}"#).unwrap();
    assert!(original.diff(&reordered).unwrap().is_empty());
    let float = UnifiedDocument::parse(Format::Json, r#"{"a":1.0,"b":"x"}"#).unwrap();
    assert!(original.diff(&float).unwrap().is_empty());

    // Type change is a Changed at the member path.
    let typed = UnifiedDocument::parse(Format::Json, r#"{"a":"1","b":"x"}"#).unwrap();
    let changes = original.diff(&typed).unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].path, "/a");
    assert_eq!(changes[0].kind, ChangeKind::Changed);
    assert_eq!(changes[0].old, Some(UnifiedValue::Integer(1)));
    assert_eq!(changes[0].new, Some(s("1")));

    // JSON, YAML and TOML with equal values diff empty; changed values diff
    // at JSON Pointer paths.
    let yaml = UnifiedDocument::parse(Format::Yaml, "b: x\na: 1\n").unwrap();
    assert!(original.diff(&yaml).unwrap().is_empty());
    let toml = UnifiedDocument::parse(Format::Toml, "a = 1\nb = 'x'\n").unwrap();
    assert!(original.diff(&toml).unwrap().is_empty());
    let toml_changed = UnifiedDocument::parse(Format::Toml, "a = 2\nb = 'x'\n").unwrap();
    let changes = original.diff(&toml_changed).unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].path, "/a");
    assert_eq!(changes[0].kind, ChangeKind::Changed);

    // Pointer escaping for keys containing `/` and `~`.
    let escaped_old = UnifiedDocument::parse(Format::Json, r#"{"a/b":1,"m~n":2}"#).unwrap();
    let escaped_new = UnifiedDocument::parse(Format::Json, r#"{"a/b":9,"m~n":2}"#).unwrap();
    let changes = escaped_old.diff(&escaped_new).unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].path, "/a~1b");
    assert_eq!(changes[0].kind, ChangeKind::Changed);
}

#[test]
fn xml_tree_diff() {
    let old = UnifiedDocument::parse(
        Format::Xml,
        r#"<root id="1" keep="x"><a>1</a><b>old</b></root>"#,
    )
    .unwrap();
    let new = UnifiedDocument::parse(
        Format::Xml,
        r#"<root id="2" added="y"><a>1</a><b>new</b></root>"#,
    )
    .unwrap();
    let changes = old.diff(&new).unwrap();
    let id = find_change(&changes, "/root[1]/@id", ChangeKind::Changed);
    assert_eq!(id.old, Some(s("1")));
    assert_eq!(id.new, Some(s("2")));
    let added = find_change(&changes, "/root[1]/@added", ChangeKind::Added);
    assert_eq!(added.new, Some(s("y")));
    let removed = find_change(&changes, "/root[1]/@keep", ChangeKind::Removed);
    assert_eq!(removed.old, Some(s("x")));
    let text = find_change(&changes, "/root[1]/b[1]/text()[1]", ChangeKind::Changed);
    assert_eq!(text.old, Some(s("old")));
    assert_eq!(text.new, Some(s("new")));
    assert_eq!(changes.len(), 4);

    // Attribute order alone is not a change.
    let attr_a = UnifiedDocument::parse(Format::Xml, r#"<r a="1" b="2"/>"#).unwrap();
    let attr_b = UnifiedDocument::parse(Format::Xml, r#"<r b="2" a="1"/>"#).unwrap();
    assert!(attr_a.diff(&attr_b).unwrap().is_empty());

    // Inter-element whitespace and comments are ignored.
    let pretty = UnifiedDocument::parse(Format::Xml, "<root>\n  <a>1</a>\n</root>").unwrap();
    let compact = UnifiedDocument::parse(Format::Xml, "<root><a>1</a></root>").unwrap();
    assert!(pretty.diff(&compact).unwrap().is_empty());
    let commented =
        UnifiedDocument::parse(Format::Xml, "<root><!-- note --><a>1</a></root>").unwrap();
    assert!(commented.diff(&compact).unwrap().is_empty());

    // Added and removed children, and repeated children.
    let left = UnifiedDocument::parse(Format::Xml, "<root><a/><b/></root>").unwrap();
    let right = UnifiedDocument::parse(Format::Xml, "<root><a/><c/></root>").unwrap();
    let changes = left.diff(&right).unwrap();
    let removed = find_change(&changes, "/root[1]/b[1]", ChangeKind::Removed);
    assert_eq!(removed.old, Some(UnifiedValue::Null));
    let added = find_change(&changes, "/root[1]/c[1]", ChangeKind::Added);
    assert_eq!(added.new, Some(UnifiedValue::Null));
    assert_eq!(changes.len(), 2);

    let one_item = UnifiedDocument::parse(Format::Xml, "<root><item>a</item></root>").unwrap();
    let two_items =
        UnifiedDocument::parse(Format::Xml, "<root><item>a</item><item>b</item></root>").unwrap();
    let changes = one_item.diff(&two_items).unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].path, "/root[1]/item[2]");
    assert_eq!(changes[0].kind, ChangeKind::Added);
    assert_eq!(changes[0].new, Some(s("b")));

    // Namespace declarations participate in the diff.
    let plain = UnifiedDocument::parse(Format::Xml, "<root/>").unwrap();
    let namespaced = UnifiedDocument::parse(Format::Xml, r#"<root xmlns:p="urn:x"/>"#).unwrap();
    let changes = plain.diff(&namespaced).unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].path, "/root[1]/@xmlns:p");
    assert_eq!(changes[0].kind, ChangeKind::Added);
    assert_eq!(changes[0].new, Some(s("urn:x")));

    // Different root element names report one change at "/".
    let root_a = UnifiedDocument::parse(Format::Xml, "<a/>").unwrap();
    let root_b = UnifiedDocument::parse(Format::Xml, "<b/>").unwrap();
    let changes = root_a.diff(&root_b).unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].path, "/");
    assert_eq!(changes[0].kind, ChangeKind::Changed);
    assert_eq!(changes[0].old, Some(obj(vec![("a", UnifiedValue::Null)])));
    assert_eq!(changes[0].new, Some(obj(vec![("b", UnifiedValue::Null)])));

    // HTML documents use the same arena element-tree diff.
    let html_a =
        UnifiedDocument::parse(Format::Html, "<html><body><p>x</p></body></html>").unwrap();
    let html_b =
        UnifiedDocument::parse(Format::Html, "<html><body><p>y</p></body></html>").unwrap();
    let changes = html_a.diff(&html_b).unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].path, "/html[1]/body[1]/p[1]/text()[1]");
    assert_eq!(changes[0].kind, ChangeKind::Changed);

    // Mixed XML vs data compares the unified value trees.
    let xml_doc = UnifiedDocument::parse(Format::Xml, "<root><a>1</a></root>").unwrap();
    let json_doc = UnifiedDocument::parse(Format::Json, r#"{"root":{"a":"1"}}"#).unwrap();
    assert!(xml_doc.diff(&json_doc).unwrap().is_empty());
    let json_changed = UnifiedDocument::parse(Format::Json, r#"{"root":{"a":"2"}}"#).unwrap();
    let changes = xml_doc.diff(&json_changed).unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].path, "/root/a");
    assert_eq!(changes[0].kind, ChangeKind::Changed);
    assert_eq!(changes[0].old, Some(s("1")));
    assert_eq!(changes[0].new, Some(s("2")));
}

#[test]
fn value_accessors_and_error_display() {
    let value = obj(vec![
        ("a", s("x")),
        ("arr", arr(vec![UnifiedValue::Integer(1)])),
        ("nil", UnifiedValue::Null),
    ]);
    assert_eq!(value.get("a").and_then(UnifiedValue::as_str), Some("x"));
    assert_eq!(value.get("missing"), None);
    assert_eq!(
        value
            .get("arr")
            .and_then(UnifiedValue::as_array)
            .map(|a| a.len()),
        Some(1)
    );
    assert!(value.get("nil").unwrap().is_null());
    assert_eq!(s("y").as_str(), Some("y"));
    assert_eq!(UnifiedValue::Null.as_str(), None);

    assert_eq!(Format::parse("bogus"), None);
    let error = Error::InvalidQuery("bad".into());
    assert_eq!(error.to_string(), "invalid query: bad");
    let error = Error::NotRepresentable("no".into());
    assert_eq!(error.to_string(), "not representable: no");
    let error: Error = Document::parse(b"<r").unwrap_err().into();
    assert!(matches!(error, Error::Document(_)));
    assert!(error.to_string().starts_with("document error:"));
}

#[test]
fn raw_toml_numbers_project_to_numeric_or_string_values() {
    use moxml::formats::toml::{Table, Value};

    let table = Table::from_entries(vec![
        (
            "big".to_string(),
            Value::RawNumber("900719925474099312345678901234567890".to_string()),
        ),
        (
            "dec".to_string(),
            Value::RawNumber("0.15e1".to_string()),
        ),
        (
            "hex".to_string(),
            Value::RawNumber("0xdead_beef".to_string()),
        ),
    ]);
    let doc = UnifiedDocument::from_toml(Value::Table(table));
    let projected = doc.to_value().expect("TOML value projects");
    assert_eq!(
        projected.get("big"),
        Some(&s("900719925474099312345678901234567890"))
    );
    assert_eq!(projected.get("dec"), Some(&UnifiedValue::Float(1.5)));
    assert_eq!(
        projected.get("hex"),
        Some(&UnifiedValue::Integer(0xdead_beef))
    );
}
