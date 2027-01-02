//! XPath 2.0/3.1 lane tests (sequences, FLWOR, comparisons, functions,
//! maps/arrays, namespaces and variables).

use std::collections::HashMap;

use moxml::document::Document;
use moxml::xpath::XPathVariable;
use moxml::xpath2::{
    evaluate, evaluate_from, evaluate_sequence, evaluate_with_variables, XPath2Atom,
    XPath2AtomKind, XPath2FunctionKind, XPath2Item, XPath2Result, XPathVersion,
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
            ("a".into(), XPath2Item::Number(1.0)),
            ("b".into(), XPath2Item::String("x".into())),
        ]))
    );
    assert_eq!(
        evaluate(&doc, "array { 1, 2 }", &ns()).unwrap(),
        XPath2Result::Item(XPath2Item::Array(vec![
            XPath2Item::Number(1.0),
            XPath2Item::Number(2.0),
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
fn function_items_decode_with_metadata() {
    let doc = Document::parse(b"<r/>").unwrap();

    let named = evaluate(&doc, "upper-case#1", &ns()).unwrap();
    let function = named.item().and_then(XPath2Item::as_function).unwrap();
    assert_eq!(function.kind(), XPath2FunctionKind::Named);
    assert_eq!(function.name(), Some("upper-case"));
    assert_eq!(function.arity(), 1);
    assert!(function.is_named());
    assert!(function.params().is_empty());
    assert_eq!(function.to_string(), "upper-case#1");
    assert_eq!(
        evaluate(&doc, "fn:upper-case#1", &ns())
            .unwrap()
            .item()
            .and_then(XPath2Item::as_function)
            .unwrap()
            .name(),
        Some("fn:upper-case")
    );

    let inline = evaluate(&doc, "function($x) { $x * 2 }", &ns()).unwrap();
    let function = inline.item().and_then(XPath2Item::as_function).unwrap();
    assert_eq!(function.kind(), XPath2FunctionKind::Inline);
    assert_eq!(function.name(), None);
    assert_eq!(function.params(), ["x"]);
    assert_eq!(function.parameter_types(), [None]);
    assert_eq!(function.return_type(), None);
    assert_eq!(function.arity(), 1);
    assert!(function.is_inline());
    assert_eq!(function.to_string(), "function(x)");

    let typed = evaluate(
        &doc,
        "function($x as xs:integer, $y) as xs:integer { $x + $y }",
        &ns(),
    )
    .unwrap();
    let function = typed.item().and_then(XPath2Item::as_function).unwrap();
    assert_eq!(function.params(), ["x", "y"]);
    assert_eq!(
        function.parameter_types(),
        [Some("xs:integer".to_string()), None]
    );
    assert_eq!(function.return_type(), Some("xs:integer"));
    assert_eq!(function.arity(), 2);

    // Sequence members, map values and partial applications decode too.
    let sequence = evaluate_sequence(&doc, "(upper-case#1, lower-case#1)", &ns()).unwrap();
    assert_eq!(sequence.len(), 2);
    assert_eq!(
        sequence[0].as_function().unwrap().name(),
        Some("upper-case")
    );
    assert_eq!(
        sequence[1].as_function().unwrap().name(),
        Some("lower-case")
    );

    let mixed = evaluate_sequence(&doc, "(function($x) { $x }, upper-case#1)", &ns()).unwrap();
    assert_eq!(
        mixed[0].as_function().unwrap().kind(),
        XPath2FunctionKind::Inline
    );
    assert_eq!(
        mixed[1].as_function().unwrap().kind(),
        XPath2FunctionKind::Named
    );

    let mapped = evaluate(&doc, "map { 'f': upper-case#1 }", &ns()).unwrap();
    let entries = mapped.item().and_then(XPath2Item::as_map).unwrap();
    assert_eq!(
        entries[0].1.as_function().unwrap().name(),
        Some("upper-case")
    );
    let mapped_inline = evaluate(&doc, "map { 'f': function($x) { $x * 2 } }", &ns()).unwrap();
    let entries = mapped_inline.item().and_then(XPath2Item::as_map).unwrap();
    assert_eq!(
        entries[0].1.as_function().unwrap().kind(),
        XPath2FunctionKind::Inline
    );

    let partial = evaluate(&doc, "contains(?, 'x')", &ns()).unwrap();
    let function = partial.item().and_then(XPath2Item::as_function).unwrap();
    assert_eq!(function.kind(), XPath2FunctionKind::Partial);
    assert_eq!(function.params(), ["%1"]);
    assert_eq!(function.arity(), 1);

    let applied = evaluate(&doc, "partial-apply(upper-case#1, map { 1: 'ab' })", &ns()).unwrap();
    let function = applied.item().and_then(XPath2Item::as_function).unwrap();
    assert_eq!(function.kind(), XPath2FunctionKind::Partial);
    assert_eq!(function.name(), Some("upper-case"));
    assert_eq!(function.arity(), 0);
    assert_eq!(function.bound_positions(), [1]);
    assert_eq!(function.to_string(), "upper-case#0");

    // Function items remain callable, including via maps and variables.
    assert_eq!(
        evaluate(
            &doc,
            "let $f := function($x) { $x * 2 } return $f(21)",
            &ns()
        )
        .unwrap(),
        XPath2Result::Item(XPath2Item::Number(42.0))
    );
    assert_eq!(
        evaluate(&doc, "map { 'f': upper-case#1 }?f('ab')", &ns()).unwrap(),
        XPath2Result::Item(XPath2Item::String("AB".into()))
    );
    assert_eq!(
        evaluate(&doc, "let $p := contains(?, 'x') return $p('xray')", &ns()).unwrap(),
        XPath2Result::Item(XPath2Item::Boolean(true))
    );
}

#[test]
fn map_and_array_sequences_and_typed_atoms() {
    let doc = Document::parse(b"<r/>").unwrap();
    assert_eq!(
        evaluate(&doc, "map { 'a': (1, 2) }", &ns()).unwrap(),
        XPath2Result::Item(XPath2Item::Map(vec![(
            "a".into(),
            XPath2Item::Sequence(vec![XPath2Item::Number(1.0), XPath2Item::Number(2.0),])
        )]))
    );
    assert_eq!(
        evaluate(&doc, "map { 'a': () }", &ns()).unwrap(),
        XPath2Result::Item(XPath2Item::Map(vec![(
            "a".into(),
            XPath2Item::Sequence(vec![])
        )]))
    );
    // A sequence entry carrying a nested map and a further sequence.
    assert_eq!(
        evaluate(&doc, "map { 'a': (map { 'b': (1, 2) }, 3) }", &ns()).unwrap(),
        XPath2Result::Item(XPath2Item::Map(vec![(
            "a".into(),
            XPath2Item::Sequence(vec![
                XPath2Item::Map(vec![(
                    "b".into(),
                    XPath2Item::Sequence(vec![XPath2Item::Number(1.0), XPath2Item::Number(2.0),])
                )]),
                XPath2Item::Number(3.0),
            ])
        )]))
    );
    // Function items inside sequence-valued entries.
    let functions = evaluate(&doc, "map { 'a': (upper-case#1, 2) }", &ns()).unwrap();
    let entries = functions.item().and_then(XPath2Item::as_map).unwrap();
    let members = entries[0].1.as_sequence().unwrap();
    assert_eq!(members[0].as_function().unwrap().name(), Some("upper-case"));
    assert_eq!(members[1], XPath2Item::Number(2.0));

    // Square array members can be sequences too.
    assert_eq!(
        evaluate(&doc, "[ (1, 2), 3 ]", &ns()).unwrap(),
        XPath2Result::Item(XPath2Item::Array(vec![
            XPath2Item::Sequence(vec![XPath2Item::Number(1.0), XPath2Item::Number(2.0),]),
            XPath2Item::Number(3.0),
        ]))
    );
    assert_eq!(
        evaluate(&doc, "[ () ]", &ns()).unwrap(),
        XPath2Result::Item(XPath2Item::Array(vec![XPath2Item::Sequence(vec![])]))
    );

    // Numeric markers decode to numbers, including the INF/NaN spellings.
    let numbers = evaluate(
        &doc,
        "map { 'a': (1.5, xs:float(1.5), xs:double('INF'), xs:double('NaN')) }",
        &ns(),
    )
    .unwrap();
    let entries = numbers.item().and_then(XPath2Item::as_map).unwrap();
    let members = entries[0].1.as_sequence().unwrap();
    assert_eq!(members[0], XPath2Item::Number(1.5));
    assert_eq!(members[1], XPath2Item::Number(1.5));
    assert_eq!(members[2], XPath2Item::Number(f64::INFINITY));
    match members[3] {
        XPath2Item::Number(number) => assert!(number.is_nan()),
        ref other => panic!("expected NaN number, got {other:?}"),
    }

    // Typed atom markers that survive in a sequence frame decode to
    // typed atoms (untypedAtomic and plain leaves remain strings).
    let typed = evaluate(
        &doc,
        "map { 'a': (xs:date('2020-01-02'), xs:dateTime('2020-01-02T03:04:05Z'), \
         xs:time('03:04:05'), xs:yearMonthDuration('P1Y2M'), \
         xs:dayTimeDuration('P1DT2H'), xs:QName('x:y'), xs:hexBinary('0A'), \
         xs:base64Binary('QQ=='), xs:untypedAtomic('ua'), true()) }",
        &ns(),
    )
    .unwrap();
    let entries = typed.item().and_then(XPath2Item::as_map).unwrap();
    let members = entries[0].1.as_sequence().unwrap();
    let expected = [
        (XPath2AtomKind::Date, "2020-01-02", "xs:date"),
        (
            XPath2AtomKind::DateTime,
            "2020-01-02T03:04:05Z",
            "xs:dateTime",
        ),
        (XPath2AtomKind::Time, "03:04:05", "xs:time"),
        (XPath2AtomKind::Duration, "P1Y2M", "xs:duration"),
        (XPath2AtomKind::Duration, "P1DT2H", "xs:duration"),
        (XPath2AtomKind::QName, "x:y", "xs:QName"),
        (XPath2AtomKind::HexBinary, "0A", "xs:hexBinary"),
        (XPath2AtomKind::Base64Binary, "QQ==", "xs:base64Binary"),
    ];
    for (index, (kind, lexical, type_name)) in expected.iter().enumerate() {
        assert_eq!(
            members[index],
            XPath2Item::TypedAtom(XPath2Atom::new(*kind, *lexical)),
            "member {index}"
        );
        let atom = members[index].as_atom().unwrap();
        assert_eq!(atom.kind(), *kind);
        assert_eq!(atom.lexical(), *lexical);
        assert_eq!(atom.type_name(), *type_name);
        assert_eq!(members[index].as_str(), Some(*lexical));
    }
    assert_eq!(members[8], XPath2Item::String("ua".into()));
    assert_eq!(members[9], XPath2Item::Boolean(true));

    // Top-level sequence members still lose their engine marker at the
    // public result boundary (documented engine gap).
    assert_eq!(
        evaluate(&doc, "map { 'a': (1, 2) }?a", &ns()).unwrap(),
        XPath2Result::Sequence(vec![
            XPath2Item::String("1".into()),
            XPath2Item::String("2".into())
        ])
    );
}

#[test]
fn version_selection_enforces_language_levels() {
    let doc = Document::parse(b"<r><a n=\"1\">1</a><a n=\"2\">2</a></r>").unwrap();

    let v20 = moxml::xpath2::XPath2Options::new().with_version(XPathVersion::V20);
    let v30 = moxml::xpath2::XPath2Options::new().with_version(XPathVersion::V30);
    let v31 = moxml::xpath2::XPath2Options::new().with_version(XPathVersion::V31);

    // XPath 2.0 constructs run at 2.0; strings, comments and predicate
    // brackets are not mistaken for newer syntax.
    for expression in [
        "1 to 3",
        "for $x in 1 to 2 return $x",
        "let $x := 1 return $x",
        "count(//a[1])",
        "1 instance of xs:integer?",
        "concat('a => b ! c || map { } ? #', '')",
        "(: => ! || map { } ? # :) 1 + 1",
    ] {
        moxml::xpath2::evaluate_with_options(&doc, expression, &ns(), &v20)
            .unwrap_or_else(|error| panic!("{expression} at 2.0: {error}"));
    }

    // 3.0 constructs are rejected at 2.0.
    for (expression, needle) in [
        ("1 ! (. + 1)", "XPath 3.0"),
        ("'a' || 'b'", "XPath 3.0"),
        ("function($x) { $x }", "XPath 3.0"),
        ("let $f := function($x) { $x } return $f(1)", "XPath 3.0"),
        ("$f(1)", "XPath 3.0"),
        (
            "for $x in (1, 2) for $y in (3, 4) return $x + $y",
            "XPath 3.0",
        ),
        ("let $x := 1 for $y in (2) return $x + $y", "XPath 3.0"),
        ("upper-case#1", "XPath 3.0"),
    ] {
        let error = moxml::xpath2::evaluate_with_options(&doc, expression, &ns(), &v20)
            .expect_err(expression);
        assert!(
            matches!(error, moxml::document::Error::XPath(ref message) if message.contains(needle)),
            "{expression}: {error:?}"
        );
    }

    // 3.1 constructs are rejected below 3.1.
    for (expression, needle) in [
        ("map { 'a': 1 }", "XPath 3.1"),
        ("array { 1 }", "XPath 3.1"),
        ("[1, 2]", "XPath 3.1"),
        ("'a' => upper-case()", "XPath 3.1"),
        ("$x?y", "XPath 3.1"),
    ] {
        for options in [&v20, &v30] {
            let error = moxml::xpath2::evaluate_with_options(&doc, expression, &ns(), options)
                .expect_err(expression);
            assert!(
                matches!(error, moxml::document::Error::XPath(ref message) if message.contains(needle)),
                "{expression}: {error:?}"
            );
        }
    }

    // 3.0 constructs evaluate at 3.0.
    assert_eq!(
        moxml::xpath2::evaluate_with_options(&doc, "count((1, 2) ! (. + 1))", &ns(), &v30).unwrap(),
        XPath2Result::Item(XPath2Item::Number(2.0))
    );
    assert_eq!(
        moxml::xpath2::evaluate_with_options(&doc, "'a' || 'b'", &ns(), &v30).unwrap(),
        XPath2Result::Item(XPath2Item::String("ab".into()))
    );
    assert_eq!(
        moxml::xpath2::evaluate_with_options(
            &doc,
            "count(for $x in (1, 2) for $y in (3, 4) return $x + $y)",
            &ns(),
            &v30
        )
        .unwrap(),
        XPath2Result::Item(XPath2Item::Number(4.0))
    );
    assert!(
        moxml::xpath2::evaluate_with_options(&doc, "upper-case#1", &ns(), &v30)
            .unwrap()
            .item()
            .and_then(XPath2Item::as_function)
            .is_some()
    );

    // 3.1 constructs evaluate at 3.1.
    assert_eq!(
        moxml::xpath2::evaluate_with_options(&doc, "[1, 2]", &ns(), &v31).unwrap(),
        XPath2Result::Item(XPath2Item::Array(vec![
            XPath2Item::Number(1.0),
            XPath2Item::Number(2.0),
        ]))
    );
    assert_eq!(
        moxml::xpath2::evaluate_with_options(&doc, "'a' => upper-case()", &ns(), &v31).unwrap(),
        XPath2Result::Item(XPath2Item::String("A".into()))
    );
}

#[test]
fn capability_reports_the_xpath2_lane() {
    let report = moxml::capabilities::capabilities();
    assert!(report
        .iter()
        .any(|(key, served)| *key == "xpath2" && *served));
}

#[test]
fn ruby_reference_feature_rows_parity() {
    // Mirrors XPATH2_FEATURE_ROWS in moxml-ruby's
    // spec/consistency/xpath2_spec.rb. Expectations that differ from the
    // Ruby exports are the documented engine boundary: top-level
    // sequence members and single-value lookups surface as strings
    // because the public engine accessor strips the atomic marker.
    let doc = Document::parse(
        b"<r><a id=\"1\" n=\"10\">x1</a><a id=\"2\" n=\"20\">x2</a><b><a id=\"3\" n=\"30\">x3</a></b></r>",
    )
    .unwrap();
    let item = |item| XPath2Result::Item(item);
    let sequence = |items: Vec<XPath2Item>| XPath2Result::Sequence(items);
    let strings = |values: &[&str]| -> XPath2Result {
        sequence(
            values
                .iter()
                .map(|s| XPath2Item::String((*s).into()))
                .collect(),
        )
    };

    let rows: Vec<(&str, XPathVersion, &str, XPath2Result)> = vec![
        (
            "sequences",
            XPathVersion::V20,
            "('a', 'b')",
            strings(&["a", "b"]),
        ),
        (
            "empty sequence",
            XPathVersion::V20,
            "()",
            XPath2Result::Empty,
        ),
        (
            "range",
            XPathVersion::V20,
            "1 to 3",
            strings(&["1", "2", "3"]),
        ),
        (
            "for expression",
            XPathVersion::V20,
            "for $a in //a return $a/@id/string()",
            strings(&["1", "2", "3"]),
        ),
        (
            "let expression",
            XPathVersion::V20,
            "let $n := count(//a) return $n",
            item(XPath2Item::Number(3.0)),
        ),
        (
            "quantified expression",
            XPathVersion::V20,
            "every $a in //a satisfies exists($a/@id)",
            item(XPath2Item::Boolean(true)),
        ),
        (
            "conditional",
            XPathVersion::V20,
            "if (count(//a) = 3) then 'yes' else 'no'",
            item(XPath2Item::String("yes".into())),
        ),
        (
            "value comparison",
            XPathVersion::V20,
            "count(//a[@n eq '20'])",
            item(XPath2Item::Number(1.0)),
        ),
        (
            "general comparison",
            XPathVersion::V20,
            "count(//a[@n = 20])",
            item(XPath2Item::Number(1.0)),
        ),
        (
            "node comparison",
            XPathVersion::V20,
            "(//a)[1] << (//a)[2]",
            item(XPath2Item::Boolean(true)),
        ),
        (
            "arithmetic",
            XPathVersion::V20,
            "1 + 2 * 3",
            item(XPath2Item::Number(7.0)),
        ),
        (
            "idiv",
            XPathVersion::V20,
            "5 idiv 2",
            item(XPath2Item::Number(2.0)),
        ),
        (
            "constructor",
            XPathVersion::V20,
            "xs:integer('42') + 1",
            item(XPath2Item::Number(43.0)),
        ),
        (
            "instance of",
            XPathVersion::V20,
            "//a instance of element()+",
            item(XPath2Item::Boolean(true)),
        ),
        (
            "castable",
            XPathVersion::V20,
            "'x' castable as xs:integer",
            item(XPath2Item::Boolean(false)),
        ),
        (
            "date accessor",
            XPathVersion::V20,
            "year-from-date(xs:date('2020-03-15'))",
            item(XPath2Item::Number(2020.0)),
        ),
        (
            "duration accessor",
            XPathVersion::V20,
            "days-from-duration(xs:duration('P3D'))",
            item(XPath2Item::Number(3.0)),
        ),
        (
            "map lookup",
            XPathVersion::V31,
            "map:get(map { 'a': 1 }, 'a')",
            item(XPath2Item::String("1".into())),
        ),
        (
            "map size",
            XPathVersion::V31,
            "map:size(map { 'a': 1, 'b': 2 })",
            item(XPath2Item::Number(2.0)),
        ),
        (
            "array subscript",
            XPathVersion::V31,
            // The Ruby row is `[10, 20][2]`; the engine applies `[2]`
            // as an XPath filter over the single array item (empty),
            // while `array:get`/`?2`/`(2)` select the member.
            "array:get([10, 20], 2)",
            item(XPath2Item::String("20".into())),
        ),
        (
            "array size",
            XPathVersion::V31,
            "array:size([1, 2])",
            item(XPath2Item::Number(2.0)),
        ),
        (
            "parse-json",
            XPathVersion::V31,
            "parse-json('{\"a\": 1}')?a",
            item(XPath2Item::String("1".into())),
        ),
        (
            "inline function",
            XPathVersion::V31,
            "let $f := function($x) { $x * 2 } return $f(21)",
            item(XPath2Item::Number(42.0)),
        ),
        (
            "arrow operator",
            XPathVersion::V31,
            "'abc' => upper-case()",
            item(XPath2Item::String("ABC".into())),
        ),
        (
            "simple map",
            XPathVersion::V31,
            "(1, 2) ! (. * 2)",
            strings(&["2", "4"]),
        ),
    ];
    #[cfg(not(windows))]
    let rows = {
        let mut rows = rows;
        rows.push((
            "regex matches",
            XPathVersion::V20,
            "matches('ABC', 'abc', 'i')",
            item(XPath2Item::Boolean(true)),
        ));
        rows.push((
            "regex replace",
            XPathVersion::V20,
            "replace('a1b2', '[0-9]', 'X')",
            item(XPath2Item::String("aXbX".into())),
        ));
        rows.push((
            "regex tokenize",
            XPathVersion::V20,
            "tokenize('a,b', ',')",
            strings(&["a", "b"]),
        ));
        rows
    };

    for (feature, version, expression, expected) in rows {
        let options = moxml::xpath2::XPath2Options::new().with_version(version);
        let actual = moxml::xpath2::evaluate_with_options(&doc, expression, &ns(), &options)
            .unwrap_or_else(|error| panic!("{feature}: {expression}: {error}"));
        assert_eq!(actual, expected, "{feature}: {expression}");
    }
}
