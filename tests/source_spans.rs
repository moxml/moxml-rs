//! Source byte ranges on parsed nodes (moxml-rs#51).

use moxml::document::*;

fn elements(doc: &Document) -> Vec<NodeId> {
    let mut out = Vec::new();
    let mut stack = vec![doc.root()];
    while let Some(id) = stack.pop() {
        out.push(id);
        for child in doc.children(id).unwrap().into_iter().rev() {
            if let Child::Element(cid) = child {
                stack.push(cid);
            }
        }
    }
    out
}

#[test]
fn element_spans_cover_the_source_bytes() {
    let xml = b"<a><b>x</b></a>";
    let doc = Document::parse(xml).unwrap();
    let root = doc.root();
    assert_eq!(doc.node_span(root), Some(0..15));

    let ids = elements(&doc);
    let b = ids[1];
    assert_eq!(doc.node_span(b), Some(3..11));

    let root_span = doc.node_source_span(root).unwrap();
    assert_eq!(root_span.full, 0..15);
    assert_eq!(root_span.start_tag, 0..3);
    assert_eq!(root_span.end_tag, Some(11..15));
    assert!(!root_span.self_closing);

    let b_span = doc.node_source_span(b).unwrap();
    assert_eq!(b_span.full, 3..11);
    assert_eq!(b_span.start_tag, 3..6);
    assert_eq!(b_span.end_tag, Some(7..11));
    assert!(!b_span.self_closing);

    assert_eq!(doc.start_tag_span(root), Some(0..3));
    assert_eq!(doc.end_tag_span(root), Some(11..15));

    let rows = doc.element_rows();
    assert_eq!(rows[0].span, Some(0..15));
    assert_eq!(rows[1].span, Some(3..11));
    assert_eq!(&xml[rows[1].span.clone().unwrap()], b"<b>x</b>");
}

#[test]
fn self_closing_spans_cover_the_empty_element_tag_only() {
    let xml = b"<r><c/> \n </r>";
    let doc = Document::parse(xml).unwrap();
    let c = elements(&doc)[1];
    assert_eq!(doc.node_span(c), Some(3..7));
    let span = doc.node_source_span(c).unwrap();
    assert_eq!(span.full, 3..7);
    assert_eq!(span.start_tag, 3..7);
    assert_eq!(span.end_tag, None);
    assert!(span.self_closing);
    assert_eq!(doc.end_tag_span(c), None);

    let spaced = Document::parse(b"<r><c /></r>").unwrap();
    let c = elements(&spaced)[1];
    assert_eq!(spaced.node_span(c), Some(3..8));
    assert!(spaced.node_source_span(c).unwrap().self_closing);
}

#[test]
fn spans_count_a_leading_utf8_bom_as_input_bytes() {
    let mut input = Vec::from(&b"\xEF\xBB\xBF"[..]);
    input.extend_from_slice(b"<a><b/></a>");
    let doc = Document::parse(&input).unwrap();
    assert_eq!(doc.node_span(doc.root()), Some(3..14));
    let b = elements(&doc)[1];
    assert_eq!(doc.node_span(b), Some(6..10));
    let rows = doc.element_rows();
    assert_eq!(rows[0].span, Some(3..14));
    assert_eq!(rows[1].span, Some(6..10));
}

#[test]
fn attribute_value_spans_point_at_the_raw_literal_content() {
    let xml = br#"<r a="x &amp; y" b='z'/>"#;
    let doc = Document::parse(xml).unwrap();
    let root = doc.root();
    assert_eq!(doc.attributes(root).unwrap().len(), 2);

    let spans = doc.attribute_spans(root).unwrap();
    assert_eq!(spans.len(), 2);
    let a = spans[0].clone().unwrap();
    let b = spans[1].clone().unwrap();
    assert_eq!(&xml[a.clone()], b"x &amp; y");
    assert_eq!(&xml[b.clone()], b"z");
    assert_eq!(doc.attribute_value_span(root, "a"), Some(a.clone()));
    assert_eq!(doc.attribute_value_span(root, "b"), Some(b.clone()));
    assert_eq!(doc.attribute_value_span(root, "missing"), None);

    let row_spans = doc.element_rows()[0].attribute_spans.clone();
    assert_eq!(row_spans, spans);
    let row = &doc.element_rows()[0];
    assert_eq!(&xml[row.attribute_spans[0].clone().unwrap()], b"x &amp; y");
}

#[test]
fn attribute_spans_match_namespaced_attributes_and_declarations() {
    let xml = br#"<r xmlns:p="urn:p" p:id="7" plain="v"/>"#;
    let doc = Document::parse(xml).unwrap();
    let root = doc.root();
    let attrs = doc.attributes(root).unwrap();
    assert_eq!(attrs.len(), 2);
    let spans = doc.attribute_spans(root).unwrap();
    assert_eq!(&xml[spans[0].clone().unwrap()], b"7");
    assert_eq!(&xml[spans[1].clone().unwrap()], b"v");
    assert_eq!(doc.attribute_value_span(root, "p:id"), spans[0]);
    assert_eq!(doc.attribute_value_span(root, "plain"), spans[1]);
    // Namespace declarations are not attributes.
    assert_eq!(doc.attribute_value_span(root, "xmlns:p"), None);
}

#[test]
fn handle_layer_attribute_edits_clear_stale_value_spans() {
    let mut doc = Document::parse(br#"<r a="1" b="2"/>"#).unwrap();
    let root = doc.root();
    let spans = doc.attribute_spans(root).unwrap();
    assert!(spans[0].is_some());

    doc.set_attribute(root, QName::local("a"), "new").unwrap();
    let spans = doc.attribute_spans(root).unwrap();
    assert_eq!(spans[0], None);
    assert!(spans[1].is_some());

    doc.set_attribute(root, QName::local("c"), "3").unwrap();
    let spans = doc.attribute_spans(root).unwrap();
    assert_eq!(spans.len(), 3);
    assert_eq!(spans[2], None);
}

#[test]
fn built_documents_carry_no_source_spans_and_compare_equal() {
    let parsed = Document::parse(b"<a b=\"1\"><c/></a>").unwrap();
    let built = Document::build(
        ElementSpec::new(QName::local("a"))
            .attr(QName::local("b"), "1")
            .child(ElementSpec::new(QName::local("c"))),
    )
    .unwrap();

    let root = built.root();
    assert_eq!(built.node_span(root), None);
    assert_eq!(built.node_source_span(root), None);
    assert_eq!(built.start_tag_span(root), None);
    assert_eq!(built.end_tag_span(root), None);
    assert_eq!(
        built.attribute_spans(root).unwrap(),
        vec![None; built.attributes(root).unwrap().len()]
    );
    assert!(built.element_rows().iter().all(|r| r.span.is_none()));

    // Source provenance is not part of the semantic row contract.
    assert_eq!(parsed.element_rows(), built.element_rows());
}
