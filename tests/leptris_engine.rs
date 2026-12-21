#![cfg(not(target_arch = "wasm32"))]

use moxml::document::{
    Document, Engine, Error, LeptrisEngine, ParserPolicy, ReferenceEngine, SerializeOptions,
};

fn engine_pair(
    xml: &str,
    policy: &ParserPolicy,
) -> (Result<Document, Error>, Result<Document, Error>) {
    (
        LeptrisEngine.parse(xml.as_bytes(), policy),
        ReferenceEngine.parse(xml.as_bytes(), policy),
    )
}

fn assert_same_parse(xml: &str) {
    let (lep, refd) = engine_pair(xml, &ParserPolicy::default());
    let lep = lep.unwrap_or_else(|e| panic!("leptris rejected {xml:?}: {e}"));
    let refd = refd.unwrap_or_else(|e| panic!("reference rejected {xml:?}: {e}"));
    assert_eq!(lep.element_rows(), refd.element_rows(), "rows for {xml:?}");
    let lo = LeptrisEngine
        .serialize(&lep, &SerializeOptions::default())
        .unwrap();
    let ro = ReferenceEngine
        .serialize(&refd, &SerializeOptions::default())
        .unwrap();
    assert_eq!(lo, ro, "serialization for {xml:?}");
}

#[test]
fn parse_and_serialize_match_the_reference_engine() {
    let cases = [
        "<r/>",
        "<r><a>1</a><b>2</b></r>",
        r#"<p:r xmlns:p="urn:p" xmlns="urn:d" p:x="1" y="2"><c/></p:r>"#,
        r#"<a xmlns="urn:a"><b xmlns=""/></a>"#,
        "<r>a &amp; b<![CDATA[<raw> & ]]>tail</r>",
        "<r><!--note--><?pi data?><a/></r>",
        "<r>  <a\n k='v'>text</a>\n</r>",
        r#"<r xml:lang="en" a="1"/>"#,
        r#"<r xmlns:a="urn:a" xmlns:b="urn:b"><a:x b:y="1">t</a:x></r>"#,
    ];
    for xml in cases {
        assert_same_parse(xml);
    }
}

#[test]
fn built_document_serializes_through_leptris() {
    use moxml::document::{ElementSpec, QName};
    let spec = ElementSpec::new(QName::local("r"))
        .declare(Some("p"), "urn:p")
        .attr(QName::local("a"), "1")
        .child(ElementSpec::new(QName::ns(Some("p"), "c", "urn:p")).text("hi <&>"))
        .child(ElementSpec::new(QName::local("d")).cdata("x]]>y"))
        .child(ElementSpec::new(QName::local("e")).comment("note"));
    let doc = Document::build(spec).unwrap();
    let lep = LeptrisEngine
        .serialize(&doc, &SerializeOptions::default())
        .unwrap();
    let refd = ReferenceEngine
        .serialize(&doc, &SerializeOptions::default())
        .unwrap();
    assert_eq!(lep, refd);
    Document::parse(lep.as_bytes()).unwrap();
}

#[test]
fn doctype_policy_matches() {
    let (lep, refd) = engine_pair("<!DOCTYPE a><a/>", &ParserPolicy::default());
    assert_eq!(lep.unwrap_err(), Error::DoctypeForbidden);
    assert_eq!(refd.unwrap_err(), Error::DoctypeForbidden);

    let allow = ParserPolicy {
        allow_doctype: true,
        ..ParserPolicy::default()
    };
    let (lep, refd) = engine_pair("<!DOCTYPE a><a/>", &allow);
    assert!(lep.is_ok());
    assert!(refd.is_ok());
}

#[test]
fn depth_policy_matches() {
    for depth in 1..=4usize {
        let policy = ParserPolicy {
            max_depth: depth,
            ..ParserPolicy::default()
        };
        for xml in ["<a/>", "<a><b/></a>", "<a><b><c/></b></a>"] {
            let (lep, refd) = engine_pair(xml, &policy);
            assert_eq!(
                lep.as_ref().is_ok(),
                refd.as_ref().is_ok(),
                "depth {depth} on {xml:?}: leptris {lep:?} reference {refd:?}"
            );
        }
    }
}

#[test]
fn serialize_options_match() {
    let xml = b"<r><a>1</a><b><c/></b></r>";
    let lep = LeptrisEngine.parse(xml, &ParserPolicy::default()).unwrap();
    let refd = ReferenceEngine
        .parse(xml, &ParserPolicy::default())
        .unwrap();
    for opts in [
        SerializeOptions::default(),
        SerializeOptions {
            xml_declaration: true,
            indent: None,
            expand_empty: true,
            ..SerializeOptions::default()
        },
        SerializeOptions {
            xml_declaration: false,
            indent: Some(2),
            expand_empty: true,
            ..SerializeOptions::default()
        },
        SerializeOptions {
            xml_declaration: true,
            indent: Some(2),
            expand_empty: true,
            ..SerializeOptions::default()
        },
    ] {
        assert_eq!(
            LeptrisEngine.serialize(&lep, &opts).unwrap(),
            ReferenceEngine.serialize(&refd, &opts).unwrap(),
            "opts {opts:?}"
        );
    }
}

#[test]
fn element_rows_conformance_dataset_through_leptris() {
    let raw = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/data-plane-rows.json"
    ))
    .expect("the vendored rows dataset is present");
    let dataset: serde_json::Value = serde_json::from_slice(&raw).expect("valid JSON");
    let cases = dataset["cases"].as_object().expect("cases object");
    for (id, case) in cases {
        let xml = case["xml"].as_str().expect("xml string");
        let lep = LeptrisEngine
            .parse(xml.as_bytes(), &ParserPolicy::default())
            .unwrap_or_else(|e| panic!("case {id} does not parse: {e}"));
        let refd = ReferenceEngine
            .parse(xml.as_bytes(), &ParserPolicy::default())
            .unwrap();
        assert_eq!(
            lep.element_rows(),
            refd.element_rows(),
            "rows diverge for case {id}"
        );
    }
}
