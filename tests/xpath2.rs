//! XPath 2.0/3.1 lane tests (sequences, FLWOR, comparisons, functions,
//! maps/arrays, namespaces and variables).

use std::collections::HashMap;

use moxml::document::Document;
use moxml::xpath::XPathVariable;
use moxml::xpath2::{
    evaluate, evaluate_from, evaluate_sequence, evaluate_with_variables, XPath2Item, XPath2Result,
    XPathVersion,
};

fn ns() -> HashMap<String, String> {
    HashMap::new()
}

#[test]
fn sequences_flwor_and_conditionals() {
    let doc = Document::parse(b"<r><a id=\"1\">1</a><a id=\"2\">2</a></r>").unwrap();
    let result = evaluate(&doc, "for $a in //a return string($a/@id)", &ns()).unwrap();
    assert_eq!(
        result,
        XPath2Result::Sequence(vec![
            XPath2Item::String("1".into()),
            XPath2Item::String("2".into())
        ])
    );
    let items = evaluate_sequence(
        &doc,
        "for $x at $i in //a return concat($i, ':', string($x))",
        &ns(),
    )
    .unwrap();
    assert_eq!(
        items,
        vec![
            XPath2Item::String("1:1".into()),
            XPath2Item::String("2:2".into())
        ]
    );
    // Single-value results keep their type.
    assert_eq!(
        evaluate(&doc, "count(//a)", &ns()).unwrap(),
        XPath2Result::Item(XPath2Item::Number(2.0))
    );
    assert_eq!(
        evaluate(&doc, "if (count(//a) = 2) then 'yes' else 'no'", &ns()).unwrap(),
        XPath2Result::Item(XPath2Item::String("yes".into()))
    );
    assert_eq!(
        evaluate(&doc, "some $x in //a satisfies $x = 2", &ns()).unwrap(),
        XPath2Result::Item(XPath2Item::Boolean(true))
    );
    assert_eq!(
        evaluate(&doc, "count((1, 2, 3))", &ns()).unwrap(),
        XPath2Result::Item(XPath2Item::Number(3.0))
    );
    assert_eq!(evaluate(&doc, "()", &ns()).unwrap(), XPath2Result::Empty);
    assert!(evaluate_sequence(&doc, "()", &ns()).unwrap().is_empty());
    // let / arithmetic / range expressions evaluate in the 3.1 lane.
    assert_eq!(
        evaluate(&doc, "let $x := 1 return $x + 1", &ns()).unwrap(),
        XPath2Result::Item(XPath2Item::Number(2.0))
    );
    let range = evaluate_sequence(&doc, "1 to 3", &ns()).unwrap();
    assert_eq!(
        range,
        vec![
            XPath2Item::String("1".into()),
            XPath2Item::String("2".into()),
            XPath2Item::String("3".into())
        ]
    );
}

#[test]
fn nodes_attributes_and_mixed_sequences() {
    let doc = Document::parse(b"<r><a id=\"1\">one</a><a id=\"2\">two</a></r>").unwrap();
    let items = evaluate_sequence(&doc, "//a", &ns()).unwrap();
    assert_eq!(items.len(), 2);
    let first = items[0].node_id().unwrap();
    let second = items[1].node_id().unwrap();
    assert_eq!(doc.text(first).unwrap(), "one");
    assert_eq!(doc.text(second).unwrap(), "two");
    assert_eq!(doc.local_name(first).unwrap(), "a");

    // Attribute nodes keep their synthetic shape with the owner element.
    let attrs = evaluate_sequence(&doc, "//a/@id", &ns()).unwrap();
    assert_eq!(attrs.len(), 2);
    let attr = attrs[0].node().unwrap();
    assert_eq!(attr.kind, moxml::xpath::XPathNodeKind::Attribute);
    assert!(attr.owner.is_some());
    assert_eq!(attr.value.as_deref(), Some("1"));

    // Mixed node/atomic sequences preserve each member kind.
    let mixed = evaluate_sequence(&doc, "(//a[1], 'x')", &ns()).unwrap();
    assert_eq!(mixed.len(), 2);
    assert!(mixed[0].node_id().is_some());
    assert_eq!(mixed[1], XPath2Item::String("x".into()));

    // Relative context node evaluation.
    let result = evaluate_from(&doc, first, "string(.)", &ns()).unwrap();
    assert_eq!(result, XPath2Result::Item(XPath2Item::String("one".into())));
}

#[test]
fn functions_and_comparisons() {
    let doc = Document::parse(b"<r><a>1</a><a>2</a></r>").unwrap();
    assert_eq!(
        evaluate(&doc, "sum(//a)", &ns()).unwrap(),
        XPath2Result::Item(XPath2Item::Number(3.0))
    );
    assert_eq!(
        evaluate(&doc, "string-join(//a, ',')", &ns()).unwrap(),
        XPath2Result::Item(XPath2Item::String("1,2".into()))
    );
    // The linked engine build on Windows omits the regex engine (#686
    // family); regex-backed XPath 2.0 functions report a typed error
    // there instead of a boolean.
    let matches = evaluate(&doc, "matches('abc', 'b')", &ns());
    #[cfg(not(windows))]
    assert_eq!(
        matches.unwrap(),
        XPath2Result::Item(XPath2Item::Boolean(true))
    );
    #[cfg(windows)]
    assert!(
        matches!(matches, Err(moxml::document::Error::XPath(ref m)) if m.contains("Regex functions unavailable")),
        "{matches:?}"
    );
    assert_eq!(
        evaluate(&doc, "upper-case('x')", &ns()).unwrap(),
        XPath2Result::Item(XPath2Item::String("X".into()))
    );
    assert_eq!(
        evaluate(&doc, "xs:integer('42') + 1", &ns()).unwrap(),
        XPath2Result::Item(XPath2Item::Number(43.0))
    );
    assert_eq!(
        evaluate(&doc, "deep-equal((1,2),(1,2))", &ns()).unwrap(),
        XPath2Result::Item(XPath2Item::Boolean(true))
    );
    assert_eq!(
        evaluate(&doc, "(1, 2) = 2", &ns()).unwrap(),
        XPath2Result::Item(XPath2Item::Boolean(true))
    );
}

#[test]
fn maps_and_arrays_decode_into_structured_items() {
    let doc = Document::parse(b"<r/>").unwrap();
    assert_eq!(
        evaluate(&doc, "map { 'a': 1, 'b': 'x' }", &ns()).unwrap(),
        XPath2Result::Item(XPath2Item::Map(vec![
            ("a".into(), XPath2Item::String("1".into())),
            ("b".into(), XPath2Item::String("x".into())),
        ]))
    );
    assert_eq!(
        evaluate(&doc, "array { 1, 2 }", &ns()).unwrap(),
        XPath2Result::Item(XPath2Item::Array(vec![
            XPath2Item::String("1".into()),
            XPath2Item::String("2".into()),
        ]))
    );
    assert_eq!(
        evaluate(&doc, "map { 'a': map { 'b': 'c' } }", &ns()).unwrap(),
        XPath2Result::Item(XPath2Item::Map(vec![(
            "a".into(),
            XPath2Item::Map(vec![("b".into(), XPath2Item::String("c".into()))])
        )]))
    );
    // Lookups resolve to their single value.
    assert_eq!(
        evaluate(&doc, "map { 'a': 1 }?a", &ns()).unwrap(),
        XPath2Result::Item(XPath2Item::String("1".into()))
    );
    assert_eq!(
        evaluate(&doc, "array { 1, 2 }?1", &ns()).unwrap(),
        XPath2Result::Item(XPath2Item::String("1".into()))
    );
}

#[test]
fn namespaces_variables_and_options() {
    let doc = Document::parse(b"<r xmlns:m=\"urn:m\"><m:a>v</m:a></r>").unwrap();
    let mut namespaces = HashMap::new();
    namespaces.insert("p".to_string(), "urn:m".to_string());
    let items = evaluate_sequence(&doc, "//p:a", &namespaces).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(doc.text(items[0].node_id().unwrap()).unwrap(), "v");

    let mut variables = HashMap::new();
    variables.insert("x".to_string(), XPathVariable::Number(2.0));
    let result = evaluate_with_variables(&doc, "$x * 3", &ns(), &variables).unwrap();
    assert_eq!(result, XPath2Result::Item(XPath2Item::Number(6.0)));

    let options = moxml::xpath2::XPath2Options::new()
        .with_variable("s", XPathVariable::String("hi".into()))
        .with_version(XPathVersion::V20);
    assert_eq!(options.version(), XPathVersion::V20);
    let result =
        moxml::xpath2::evaluate_with_options(&doc, "concat($s, '!')", &ns(), &options).unwrap();
    assert_eq!(result, XPath2Result::Item(XPath2Item::String("hi!".into())));
}

#[test]
fn capability_reports_the_xpath2_lane() {
    let report = moxml::capabilities::capabilities();
    assert!(report
        .iter()
        .any(|(key, served)| *key == "xpath2" && *served));
}
