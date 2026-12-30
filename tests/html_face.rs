#![cfg(not(target_arch = "wasm32"))]

use moxml::document::{
    ContentRow, Document, ElementSpec, HtmlParseMode, HtmlParseOptions, HtmlSerializeOptions,
    LeptrisEngine, QName,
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
        b"<html><body><div id=\"a\"><script>if (a < b) x()</script></div></body></html>",
    )
    .unwrap();
    assert_eq!(
        raw.to_html().unwrap(),
        "<html><head></head><body><div id=\"a\"><script>if (a < b) x()</script></div></body></html>"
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
        doc.to_html_with(&HtmlSerializeOptions {
            indent: Some(2),
            ..HtmlSerializeOptions::default()
        })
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

#[test]
fn whatwg_html5_is_the_default_and_html4_lane_stays_available() {
    let src = b"<script>x</script><p>y</p>";
    let default = Document::parse_html(src).unwrap();
    let head = default
        .element_rows()
        .into_iter()
        .find(|r| r.name.local == "head")
        .unwrap();
    let body = default
        .element_rows()
        .into_iter()
        .find(|r| r.name.local == "body")
        .unwrap();
    let rows = default.element_rows();
    let head_has_script = rows
        .iter()
        .any(|r| r.name.local == "script" && r.parent == Some(head.ordinal));
    let body_has_script = rows
        .iter()
        .any(|r| r.name.local == "script" && r.parent == Some(body.ordinal));
    let body_has_p = rows
        .iter()
        .any(|r| r.name.local == "p" && r.parent == Some(body.ordinal));
    assert!(
        head_has_script,
        "WHATWG default lifts a leading script into head"
    );
    assert!(!body_has_script);
    assert!(body_has_p);

    let html4 = Document::parse_html4(src).unwrap();
    let rows4 = html4.element_rows();
    let body4 = rows4.iter().find(|r| r.name.local == "body").unwrap();
    assert!(
        rows4
            .iter()
            .any(|r| r.name.local == "script" && r.parent == Some(body4.ordinal)),
        "html4 lane keeps script in body"
    );
}

#[test]
fn html5_foreign_content_keeps_namespaces_and_camelcase() {
    let doc = Document::parse_html(
        b"<p>a</p><svg viewBox=\"0 0 1 1\"><circle r=\"1\"/></svg><math><mi>a</mi></math>",
    )
    .unwrap();
    let rows = doc.element_rows();
    let svg = rows.iter().find(|r| r.name.local == "svg").unwrap();
    assert_eq!(
        svg.name.namespace.as_deref(),
        Some("http://www.w3.org/2000/svg")
    );
    let circle = rows.iter().find(|r| r.name.local == "circle").unwrap();
    assert_eq!(
        circle.name.namespace.as_deref(),
        Some("http://www.w3.org/2000/svg")
    );
    assert!(circle
        .attributes
        .iter()
        .any(|a| a.name.local == "r" && a.value == "1"));
    let math = rows.iter().find(|r| r.name.local == "math").unwrap();
    assert_eq!(
        math.name.namespace.as_deref(),
        Some("http://www.w3.org/1998/Math/MathML")
    );
    let mi = rows.iter().find(|r| r.name.local == "mi").unwrap();
    assert!(mi
        .content
        .iter()
        .any(|c| matches!(c, ContentRow::Text(t) if t == "a")));

    let foreign =
        Document::parse_html(b"<svg><foreignObject><p>x</p></foreignObject></svg>").unwrap();
    assert!(foreign.to_xml().unwrap().contains("<foreignObject>"));
}

#[test]
fn xhtml_serialization_pairs_nonvoid_and_selfcloses_voids() {
    let doc = Document::parse_html4(
        b"<!DOCTYPE html><html><body><p>a<br>b</p><img src=\"x.png\"><hr><div></div><script>if (a < b) { x(); }</script></body></html>",
    )
    .unwrap();
    let out = doc.to_xhtml().unwrap();
    assert!(out.contains("<br/>"));
    assert!(out.contains("<img src=\"x.png\"/>"));
    assert!(out.contains("<hr/>"));
    assert!(out.contains("<p>a<br/>b</p>"));
    assert!(out.contains("<div></div>"));
    assert!(!out.contains("<p/>"));
    assert!(!out.contains("<div/>"));
    assert!(out.contains("&lt;"));
    assert!(!out.starts_with("<?xml"));

    let via_html = doc
        .to_html_with(&HtmlSerializeOptions {
            xhtml: true,
            ..HtmlSerializeOptions::default()
        })
        .unwrap();
    assert_eq!(via_html, out);
}

#[test]
fn concurrent_first_html_parse_is_thread_safe() {
    // Regression for the libleptris h_id_luts_init lazy-init race: when
    // the tag-id lookup tables are cold, threads that parse HTML
    // simultaneously must not observe partially filled tables (the tsan
    // lane runs this binary under ThreadSanitizer).
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
    let mut handles = Vec::new();
    for index in 0..8 {
        let barrier = std::sync::Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            let input = b"<!DOCTYPE html><html><body><select><option>a</option></select><template><dd>x</dd></template><table><tr><td>c</td></tr></table></body></html>";
            let doc = if index % 2 == 0 {
                Document::parse_html(input).expect("parse_html")
            } else {
                Document::parse_html4(input).expect("parse_html4")
            };
            (index % 2, doc.to_html().expect("to_html"))
        }));
    }
    let mut by_lane = [Vec::new(), Vec::new()];
    for handle in handles {
        let (lane, output) = handle.join().expect("parse thread");
        by_lane[lane].push(output);
    }
    for lane in &by_lane {
        assert_eq!(lane.len(), 4);
        for output in lane {
            assert_eq!(output, &lane[0]);
        }
    }
}
