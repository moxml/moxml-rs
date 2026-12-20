#![cfg(feature = "leptris-engine")]

use moxml::document::{
    Document, ElementSpec, HtmlParseMode, HtmlParseOptions, HtmlSerializeOptions, LeptrisEngine,
    QName,
};

#[test]
fn whatwg_parse_builds_the_harmonized_arena() {
    let doc = Document::parse_html(b"<ul><li>one<li>two</ul>").unwrap();
    let rows = doc.element_rows();
    let names: Vec<(usize, &str)> = rows
        .iter()
        .map(|r| (r.depth, r.name.local.as_str()))
        .collect();
    assert_eq!(
        names,
        vec![
            (0, "html"),
            (1, "head"),
            (1, "body"),
            (2, "ul"),
            (3, "li"),
            (3, "li"),
        ]
    );
    assert_eq!(rows[4].content.len(), 1);
    assert!(matches!(
        &rows[4].content[0],
        moxml::document::ContentRow::Text(t) if t == "one"
    ));
    assert!(matches!(
        &rows[5].content[0],
        moxml::document::ContentRow::Text(t) if t == "two"
    ));
}

#[test]
fn to_html_uses_the_html_method() {
    let doc = Document::parse_html(b"<ul><li>one<li>two</ul>").unwrap();
    assert_eq!(
        doc.to_html().unwrap(),
        "<html><head></head><body><ul><li>one</li>\n<li>two</li></ul></body></html>"
    );

    let void = Document::parse_html(b"<div a=1><img src=x></div>").unwrap();
    assert_eq!(
        void.to_html().unwrap(),
        "<html><head></head><body><div a=\"1\"><img src=\"x\"></div></body></html>"
    );

    let raw = Document::parse_html(
        b"<html><head><title>t</title></head><body><script>if (a < b) x()</script></body></html>",
    )
    .unwrap();
    assert_eq!(
        raw.to_html().unwrap(),
        "<html><head><title>t</title>\n<script>if (a < b) x()</script></head><body></body></html>"
    );
}

#[test]
fn html4_lane_matches_its_document_shape() {
    let html = b"<!DOCTYPE html><html><body><p>hi<br>x</p></body></html>";
    let doc = Document::parse_html4(html).unwrap();
    let rows = doc.element_rows();
    let names: Vec<&str> = rows.iter().map(|r| r.name.local.as_str()).collect();
    assert_eq!(names, vec!["html", "body", "p", "br"]);
    assert_eq!(
        doc.to_html().unwrap(),
        "<html><body><p>hi<br>x</p></body></html>"
    );

    let with = Document::parse_html_with(
        html,
        &HtmlParseOptions {
            mode: HtmlParseMode::Html4,
        },
    )
    .unwrap();
    assert_eq!(with.element_rows(), doc.element_rows());
    assert_eq!(
        LeptrisEngine
            .parse_html(
                html,
                &HtmlParseOptions {
                    mode: HtmlParseMode::Html4,
                }
            )
            .unwrap()
            .element_rows(),
        doc.element_rows()
    );
}

#[test]
fn to_html_works_on_built_and_xml_documents() {
    let spec = ElementSpec::new(QName::local("div"))
        .attr(QName::local("x"), "1")
        .child(ElementSpec::new(QName::local("br")))
        .child(ElementSpec::new(QName::local("script")).text("a < b && c"));
    let doc = Document::build(spec).unwrap();
    assert_eq!(
        doc.to_html().unwrap(),
        "<div x=\"1\"><br><script>a < b && c</script></div>"
    );
    assert_eq!(
        doc.to_html_with(&HtmlSerializeOptions { indent: Some(2) })
            .unwrap(),
        "<div x=\"1\">\n<br><script>a < b && c</script>\n</div>"
    );
}

#[test]
fn invalid_utf8_is_rejected() {
    assert_eq!(
        Document::parse_html(&[0xff, 0xfe]).unwrap_err(),
        moxml::document::Error::Encoding
    );
    assert_eq!(
        Document::parse_html4(&[0xff, 0xfe]).unwrap_err(),
        moxml::document::Error::Encoding
    );
}
