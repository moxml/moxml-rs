#![cfg(not(target_arch = "wasm32"))]

use moxml::document::{
    Child, ContentRow, Document, ElementSpec, HtmlParseMode, HtmlParseOptions,
    HtmlSerializeOptions, LeptrisEngine, NodeKind, QName,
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
            scripting: false,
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
                    scripting: false,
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
fn fragment_context_filtering_handles_multibyte_text() {
    // Fuzz smoke crash (html target, main run 53130770341): a leading
    // multibyte character (U+0311, bytes CC 91) followed by text and an
    // unterminated '<' tripped a byte-index slice inside tokenize.
    let data = [204, 145, 86, 13, 0, 60];
    let _ = Document::parse_html_fragment(&data);
    for context in [
        "body", "head", "div", "table", "tbody", "tr", "select", "p", "html", "template",
    ] {
        let _ = Document::parse_html_fragment_with(&data, context);
    }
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

#[test]
fn doctype_is_preserved_for_html_parse() {
    let doc = Document::parse_html(b"<!DOCTYPE html><p>x").unwrap();
    let dt = doc.doctype().expect("doctype preserved");
    assert_eq!(dt.name, "html");
    assert_eq!(dt.external_id, None);
    assert_eq!(dt.system_id, None);

    let legacy = Document::parse_html(
        b"<!DOCTYPE html PUBLIC \"-//W3C//DTD HTML 4.01//EN\" \"http://www.w3.org/TR/html4/strict.dtd\"><p>x",
    )
    .unwrap();
    let dt = legacy.doctype().expect("legacy doctype preserved");
    assert_eq!(dt.name, "html");
    assert_eq!(dt.external_id.as_deref(), Some("-//W3C//DTD HTML 4.01//EN"));
    assert_eq!(
        dt.system_id.as_deref(),
        Some("http://www.w3.org/TR/html4/strict.dtd")
    );

    let system = Document::parse_html(b"<!DOCTYPE potato SYSTEM \"ddd\"><p>x").unwrap();
    let dt = system.doctype().expect("system doctype preserved");
    assert_eq!(dt.name, "potato");
    assert_eq!(dt.system_id.as_deref(), Some("ddd"));

    let html4 = Document::parse_html4(b"<!DOCTYPE html><p>x").unwrap();
    assert_eq!(html4.doctype().map(|d| d.name.as_str()), Some("html"));
    assert!(Document::parse_html(b"<p>x").unwrap().doctype().is_none());
}

#[test]
fn scripting_flag_parses_noscript_as_raw_text() {
    let input = b"<noscript><p>x</p></noscript><div>a</div>";
    let disabled = Document::parse_html_with(
        input,
        &HtmlParseOptions {
            scripting: false,
            ..HtmlParseOptions::default()
        },
    )
    .unwrap();
    assert!(disabled.element_rows().iter().any(|r| r.name.local == "p"));

    let enabled = Document::parse_html_with(
        input,
        &HtmlParseOptions {
            scripting: true,
            ..HtmlParseOptions::default()
        },
    )
    .unwrap();
    assert!(!enabled.element_rows().iter().any(|r| r.name.local == "p"));
    assert!(enabled
        .to_html()
        .unwrap()
        .contains("<noscript>&lt;p&gt;x&lt;/p&gt;</noscript>"));

    let fragment = Document::parse_html_fragment_with_options(
        b"<noscript><p>x</p></noscript>",
        "body",
        &HtmlParseOptions {
            scripting: true,
            ..HtmlParseOptions::default()
        },
    )
    .unwrap();
    assert_eq!(fragment.size(), 1);
    let doc = fragment.document();
    let noscript = fragment.children()[0];
    assert_eq!(doc.name(noscript).unwrap().local, "noscript");
    let children = doc.children(noscript).unwrap();
    assert!(matches!(&children[0], Child::Text(t) if t == "<p>x</p>"));
}

#[test]
fn fragment_contexts_cover_table_foreign_and_raw_text() {
    let names = |fragment: &moxml::document::HtmlFragment| -> Vec<String> {
        let doc = fragment.document();
        fragment
            .children()
            .iter()
            .map(|id| doc.name(*id).unwrap().local.clone())
            .collect()
    };

    let table = Document::parse_html_fragment_with(b"<tr><td>a</td></tr>", "table").unwrap();
    assert_eq!(names(&table), vec!["tbody"]);
    let row = Document::parse_html_fragment_with(b"<td>a</td><td>b</td>", "tr").unwrap();
    assert_eq!(names(&row), vec!["td", "td"]);
    let select = Document::parse_html_fragment_with(
        b"<option>a</option><option>b</option><option>c</option>",
        "select",
    )
    .unwrap();
    assert_eq!(names(&select), vec!["option", "option", "option"]);
    let template = Document::parse_html_fragment_with(b"<span>x</span>", "template").unwrap();
    assert_eq!(names(&template), vec!["span"]);

    let svg = Document::parse_html_fragment_with(b"<circle r=\"1\"/>", "svg path").unwrap();
    assert_eq!(names(&svg), vec!["circle"]);
    let circle = svg.document().name(svg.children()[0]).unwrap();
    assert_eq!(
        circle.namespace.as_deref(),
        Some("http://www.w3.org/2000/svg")
    );

    let math = Document::parse_html_fragment_with(b"<b>x</b>", "math mtext").unwrap();
    assert_eq!(names(&math), vec!["b"]);
    assert_eq!(
        math.document().name(math.children()[0]).unwrap().namespace,
        None
    );
    assert!(Document::parse_html_fragment_with(b"x", "svg nope nope").is_err());
}

#[test]
fn fragment_context_wpt_edge_cases() {
    let names = |fragment: &moxml::document::HtmlFragment| -> Vec<String> {
        let doc = fragment.document();
        fragment
            .children()
            .iter()
            .map(|id| doc.name(*id).unwrap().local.clone())
            .collect()
    };

    let svg_path = Document::parse_html_fragment_with(b"<g></path>X", "svg path").unwrap();
    assert_eq!(names(&svg_path), vec!["g"]);
    let g = svg_path.children()[0];
    assert!(matches!(
        svg_path.document().children(g).unwrap().as_slice(),
        [Child::Text(text)] if text == "X"
    ));

    let table = Document::parse_html_fragment_with(b"<table><tr>", "table").unwrap();
    assert_eq!(names(&table), vec!["tbody"]);
    let tbody = table.children()[0];
    let table_names: Vec<String> = table
        .document()
        .child_elements(tbody)
        .unwrap()
        .iter()
        .filter_map(|id| table.document().name(*id).map(|q| q.local.clone()).ok())
        .collect();
    assert_eq!(table_names, vec!["tr"]);

    let tbody = Document::parse_html_fragment_with(b"<a><tr>", "tbody").unwrap();
    assert_eq!(names(&tbody), vec!["a", "tr"]);

    let colgroup = Document::parse_html_fragment_with(b"<a><col>", "colgroup").unwrap();
    assert_eq!(names(&colgroup), vec!["col"]);

    let select = Document::parse_html_fragment_with(b"<input><option>", "select").unwrap();
    assert_eq!(names(&select), vec!["option"]);

    let script =
        Document::parse_html_fragment_with(b"<!-- inside </script> -->", "script").unwrap();
    assert_eq!(
        script.document().content(script.children()[0]).unwrap(),
        "<!-- inside </script> -->"
    );

    let breakout = Document::parse_html_fragment_with(b"<p></p><foo>", "svg svg").unwrap();
    assert_eq!(names(&breakout), vec!["p", "foo"]);

    let frame = Document::parse_html_fragment_with(b"</frameset><frame>", "frameset").unwrap();
    assert_eq!(names(&frame), vec!["frame"]);
}

#[test]
fn input_preparation_normalizes_cr_nul_and_coalesces_text() {
    let cr = Document::parse_html(b"<p>a\r\nb\rc</p>").unwrap();
    assert!(cr.to_html().unwrap().contains("<p>a\nb\nc</p>"));

    let nul = Document::parse_html(b"<p>a\0b</p>").unwrap();
    let rows = nul.element_rows();
    let p = rows.iter().find(|r| r.name.local == "p").unwrap();
    assert_eq!(p.content.len(), 1, "adjacent text is coalesced");
    assert!(matches!(&p.content[0], ContentRow::Text(t) if t == "ab"));

    let attr = Document::parse_html(b"<p title=\"a\0b\">x</p>").unwrap();
    let rows = attr.element_rows();
    let p = rows.iter().find(|r| r.name.local == "p").unwrap();
    assert_eq!(p.attributes[0].value, "a\u{FFFD}b");

    let foreign = Document::parse_html(b"<svg>a\0b</svg>").unwrap();
    assert!(foreign.to_html().unwrap().contains("a\u{FFFD}b"));

    let fragment = Document::parse_html_fragment(b"a\0b").unwrap();
    assert_eq!(fragment.size(), 1);
    assert_eq!(
        fragment
            .document()
            .node_kind(fragment.children()[0])
            .unwrap(),
        NodeKind::Text
    );
    let doc = fragment.document();
    let Child::Text(text) = &doc.children(doc.root()).unwrap()[0] else {
        panic!("expected text child");
    };
    assert_eq!(text, "ab");
}
