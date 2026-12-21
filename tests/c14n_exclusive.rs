use moxml::c14n::{canonicalize_exclusive, canonicalize_exclusive_xml, ExclusiveOptions};
use moxml::document::Document;

#[test]
fn exclusive_basic_shapes() {
    let doc = Document::parse(b"<root>hello</root>").unwrap();
    assert_eq!(doc.canonicalize_exclusive().unwrap(), "<root>hello</root>");
    let doc =
        Document::parse(b"<root xmlns:foo=\"urn:foo\"><foo:child>x</foo:child></root>").unwrap();
    assert_eq!(
        doc.canonicalize_exclusive().unwrap(),
        "<root><foo:child xmlns:foo=\"urn:foo\">x</foo:child></root>"
    );
}

#[test]
fn exclusive_inclusive_namespaces_and_default_ns() {
    let doc = Document::parse(b"<root xmlns:foo=\"urn:foo\"/>").unwrap();
    let opts = ExclusiveOptions {
        with_comments: false,
        inclusive_namespaces: vec!["foo".into()],
    };
    assert_eq!(
        canonicalize_exclusive(&doc, &opts).unwrap(),
        "<root xmlns:foo=\"urn:foo\"></root>"
    );
    let doc = Document::parse(b"<root xmlns=\"urn:x\"><child/></root>").unwrap();
    assert_eq!(
        doc.canonicalize_exclusive().unwrap(),
        "<root xmlns=\"urn:x\"><child></child></root>"
    );
    let doc = Document::parse(b"<a xmlns=\"urn:x\"><b xmlns=\"\"/></a>").unwrap();
    assert_eq!(
        doc.canonicalize_exclusive().unwrap(),
        "<a xmlns=\"urn:x\"><b xmlns=\"\"></b></a>"
    );
}

#[test]
fn exclusive_comments_attributes_and_escaping() {
    let doc = Document::parse("<root a=\"1 &amp; 2\"><!--c-->a&lt;b</root>".as_bytes()).unwrap();
    assert_eq!(
        doc.canonicalize_exclusive().unwrap(),
        "<root a=\"1 &amp; 2\">a&lt;b</root>"
    );
    let with = ExclusiveOptions::with_comments();
    assert_eq!(
        canonicalize_exclusive(&doc, &with).unwrap(),
        "<root a=\"1 &amp; 2\"><!--c-->a&lt;b</root>"
    );
    assert_eq!(
        canonicalize_exclusive_xml(b"<root b=\"2\" a=\"1\"/>", &ExclusiveOptions::default())
            .unwrap(),
        "<root a=\"1\" b=\"2\"></root>"
    );
}
