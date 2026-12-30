//! Formatter library tests: determinism, idempotency, whitespace rules,
//! CDATA/comment/PI placement and round-trip safety.

use moxml::document::Document;
use moxml::formatter::{format_document, format_str, Options};

fn format(input: &str) -> String {
    format_str(input, &Options::default()).unwrap()
}

fn format_with(input: &str, options: &Options) -> String {
    format_str(input, options).unwrap()
}

fn assert_idempotent(input: &str, options: &Options) {
    let once = format_with(input, options);
    let twice = format_with(&once, options);
    assert_eq!(once, twice, "formatter is not idempotent for {input:?}");
}

#[test]
fn formats_element_only_content_with_two_space_indent() {
    assert_eq!(
        format(r#"<root><item id="a">one</item><empty/></root>"#),
        "<root>\n  <item id=\"a\">one</item>\n  <empty/>\n</root>\n"
    );
    assert_eq!(
        format_with(
            "<root><a><b/></a></root>",
            &Options {
                indent: 4,
                ..Options::default()
            }
        ),
        "<root>\n    <a>\n        <b/>\n    </a>\n</root>\n"
    );
}

#[test]
fn normalises_existing_inter_element_whitespace() {
    let messy = "<root>\n\n   <a>1</a>\n\t<b/>   \n</root>";
    assert_eq!(format(messy), "<root>\n  <a>1</a>\n  <b/>\n</root>\n");
}

#[test]
fn preserves_mixed_content_verbatim() {
    let mixed = "<p>Hello <b>world</b> &amp; <i>friends</i>!</p>";
    assert_eq!(format(mixed), format!("{mixed}\n"));

    let multiline = "<p>first line\nsecond <b>bold</b> line</p>";
    assert_eq!(format(multiline), format!("{multiline}\n"));
}

#[test]
fn keeps_whitespace_only_text_content() {
    assert_eq!(format("<a>   </a>"), "<a>   </a>\n");
    assert_eq!(format("<a>\n</a>"), "<a>\n</a>\n");
}

#[test]
fn places_comments_and_pis_on_their_own_lines_in_element_only_content() {
    let input = "<root><!-- c --><a/><?pi data?><b>x</b></root>";
    assert_eq!(
        format(input),
        "<root>\n  <!-- c -->\n  <a/>\n  <?pi data?>\n  <b>x</b>\n</root>\n"
    );
    // Inside mixed content they stay inline in place.
    let mixed = "<p>before <!-- c --> after <?pi data?> end</p>";
    assert_eq!(format(mixed), format!("{mixed}\n"));
}

#[test]
fn preserves_cdata_sections() {
    assert_eq!(
        format("<root><![CDATA[  <raw> & stuff  ]]></root>"),
        "<root><![CDATA[  <raw> & stuff  ]]></root>\n"
    );
    // A CDATA section containing a split `]]>` round-trips identically.
    assert_eq!(
        format("<root><![CDATA[a]]]]><![CDATA[>b]]></root>"),
        "<root><![CDATA[a]]]]><![CDATA[>b]]></root>\n"
    );
    // CDATA alongside elements makes the content inline.
    assert_eq!(
        format("<root><a><![CDATA[x]]></a><!-- c --><b/></root>"),
        "<root>\n  <a><![CDATA[x]]></a>\n  <!-- c -->\n  <b/>\n</root>\n"
    );
}

#[test]
fn honors_xml_space_preserve_and_default() {
    let input = "<root><pre xml:space=\"preserve\">  a\n  <b/>  </pre><x/></root>";
    assert_eq!(
        format(input),
        "<root>\n  <pre xml:space=\"preserve\">  a\n  <b/>  </pre>\n  <x/>\n</root>\n"
    );

    // xml:space="preserve" is inherited by descendants.
    let inherited = "<root xml:space=\"preserve\"><a/><b/></root>";
    assert_eq!(format(inherited), format!("{inherited}\n"));

    // A descendant xml:space="default" re-enables formatting there.
    let reset = "<root xml:space=\"preserve\"><a xml:space=\"default\"><b/><c/></a></root>";
    assert_eq!(
        format(reset),
        "<root xml:space=\"preserve\"><a xml:space=\"default\">\n  <b/>\n  <c/>\n</a></root>\n"
    );
}

#[test]
fn preserve_whitespace_option_leaves_content_untouched() {
    let options = Options {
        preserve_whitespace: true,
        ..Options::default()
    };
    let input = "<root>  <a>x</a>\n\t<b/>  </root>\n";
    assert_eq!(format_with(input, &options), input);

    // Items in element-only content are not dropped either.
    let spaced = "<root>\n   <a/>\n   <b/>\n</root>";
    assert_eq!(format_with(spaced, &options), format!("{spaced}\n"));
}

#[test]
fn indent_zero_disables_indentation() {
    let options = Options {
        indent: 0,
        ..Options::default()
    };
    assert_eq!(
        format_with("<root><a><b/></a></root>", &options),
        "<root><a><b/></a></root>\n"
    );
    assert_eq!(
        format_with("<root>\n  <a/>\n</root>", &options),
        "<root>\n  <a/>\n</root>\n"
    );
}

#[test]
fn wraps_and_sorts_attributes() {
    let input = r#"<root><item b="2" a="1" id="x"><child k="v"/></item></root>"#;
    let wrapped = Options {
        attribute_wrap: true,
        sort_attributes: true,
        ..Options::default()
    };
    assert_eq!(
        format_with(input, &wrapped),
        concat!(
            "<root>\n",
            "  <item\n",
            "    a=\"1\"\n",
            "    b=\"2\"\n",
            "    id=\"x\">\n",
            "    <child\n",
            "      k=\"v\"/>\n",
            "  </item>\n",
            "</root>\n"
        )
    );
    // Namespace declarations stay first, in document order.
    let namespaced = r#"<a xmlns:z="urn:z" xmlns="urn:d" b="2" a="1"/>"#;
    assert_eq!(
        format_with(
            namespaced,
            &Options {
                sort_attributes: true,
                ..Options::default()
            }
        ),
        "<a xmlns:z=\"urn:z\" xmlns=\"urn:d\" a=\"1\" b=\"2\"/>\n"
    );
    assert_idempotent(input, &wrapped);
    assert_idempotent(namespaced, &wrapped);
}

#[test]
fn preserves_declaration_doctype_prolog_and_epilog() {
    let input = concat!(
        "<?xml version=\"1.0\"?><!DOCTYPE root>",
        "<!-- before --><?pi top?>",
        "<root><a/></root>",
        "<!-- after -->"
    );
    assert_eq!(
        format(input),
        concat!(
            "<?xml version=\"1.0\"?>\n",
            "<!DOCTYPE root>\n",
            "<!-- before -->\n",
            "<?pi top?>\n",
            "<root>\n",
            "  <a/>\n",
            "</root>\n",
            "<!-- after -->\n"
        )
    );
    let with_doctype = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<!DOCTYPE root [<!ENTITY e \"x\">]>\n<root><a>&amp;</a></root>";
    let formatted = format(with_doctype);
    assert!(formatted.starts_with(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<!DOCTYPE root [<!ENTITY e \"x\">]>\n<root>\n"
    ));
}

#[test]
fn escapes_attribute_values_for_round_trip() {
    let input = "<root a=\"x&#10;y&#9;z&#13;w &amp; &lt; &quot;\"/>";
    let formatted = format(input);
    assert!(formatted.contains("a=\"x&#10;y&#9;z&#13;w &amp; &lt; &quot;\""));
    let reparsed = Document::parse(formatted.as_bytes()).unwrap();
    let original = Document::parse(input.as_bytes()).unwrap();
    let root = reparsed.root();
    assert_eq!(
        reparsed.attributes(root).unwrap()[0].value,
        "x\ny\tz\rw & < \""
    );
    assert_eq!(
        original.attributes(original.root()).unwrap()[0].value,
        reparsed.attributes(root).unwrap()[0].value
    );
}

#[test]
fn is_idempotent_across_mixed_cases() {
    let cases = [
        "<root><item id=\"a\">one</item><empty/></root>",
        "<p>Hello <b>world</b>!</p>",
        "<root><!-- c --><a/><?pi x?></root>",
        "<root><![CDATA[raw <stuff>]]></root>",
        "<root><pre xml:space=\"preserve\">  keep\n me  </pre><a/></root>",
        "<?xml version=\"1.0\"?><!DOCTYPE r><r><a b=\"1\"><c/>text</a></r>",
        "<a>   </a>",
        "<root> <a/> <b/> </root>",
    ];
    for case in cases {
        assert_idempotent(case, &Options::default());
        assert_idempotent(
            case,
            &Options {
                indent: 4,
                attribute_wrap: true,
                sort_attributes: true,
                preserve_whitespace: false,
            },
        );
        assert_idempotent(
            case,
            &Options {
                preserve_whitespace: true,
                ..Options::default()
            },
        );
    }
}

/// Structural fingerprint: expanded element names, sorted attributes and
/// namespace declarations, comments/PIs/CDATA, and significant text.
/// Whitespace-only text inside element-only content (the formatting
/// whitespace) is ignored; everything else must match exactly.
fn semantic(xml: &str) -> String {
    use moxml::document::{Child, NodeId};
    fn walk(doc: &Document, id: NodeId, out: &mut String) {
        let name = doc.name(id).unwrap();
        out.push_str(&format!(
            "<{{{}}}{}",
            name.namespace.as_deref().unwrap_or(""),
            name.local
        ));
        let mut attributes: Vec<String> = doc
            .attributes(id)
            .unwrap()
            .iter()
            .map(|attribute| format!("{}={:?}", attribute.name.qualified(), attribute.value))
            .collect();
        attributes.sort();
        for attribute in attributes {
            out.push(' ');
            out.push_str(&attribute);
        }
        let mut namespaces: Vec<String> = doc
            .namespace_declarations(id)
            .unwrap()
            .iter()
            .map(|decl| format!("{:?}={}", decl.prefix, decl.uri))
            .collect();
        namespaces.sort();
        for decl in namespaces {
            out.push(' ');
            out.push_str(&decl);
        }
        out.push('>');
        let children = doc.children(id).unwrap();
        let has_element = children
            .iter()
            .any(|child| matches!(child, Child::Element(_)));
        let significant_text = children.iter().any(|child| match child {
            Child::Text(text) => text.chars().any(|ch| !ch.is_ascii_whitespace()),
            Child::CData(_) | Child::EntityReference(_) => true,
            _ => false,
        });
        for child in children {
            match child {
                Child::Element(child_id) => walk(doc, child_id, out),
                Child::Text(text) => {
                    if has_element && !significant_text {
                        continue;
                    }
                    out.push_str(&format!("T{text:?}"));
                }
                Child::CData(text) => out.push_str(&format!("C{text:?}")),
                Child::Comment(text) => out.push_str(&format!("M{text:?}")),
                Child::ProcessingInstruction { target, data } => {
                    out.push_str(&format!("P{target}={data}"))
                }
                Child::EntityReference(name) => out.push_str(&format!("E{name}")),
            }
        }
        out.push_str(&format!("</{}>", name.local));
    }
    let doc = Document::parse(xml.as_bytes()).unwrap();
    let mut out = String::new();
    walk(&doc, doc.root(), &mut out);
    out
}

#[test]
fn round_trips_semantically_for_whitespace_free_documents() {
    let cases = [
        r#"<root a="1" b="2"><item id="x">one</item><item id="y">two</item></root>"#,
        "<p>Hello <b>world</b> &amp; <i>friends</i>!</p>",
        "<root><a><b><c/></b></a></root>",
        "<root><!-- c --><a/><?pi data?></root>",
        "<root><![CDATA[raw <data> & more]]></root>",
        r#"<root xmlns:x="urn:x"><x:a x:k="v"/><b/></root>"#,
        "<root><pre xml:space=\"preserve\">  keep\n me  </pre><a/></root>",
    ];
    for case in cases {
        let formatted = format(case);
        assert_eq!(
            semantic(case),
            semantic(&formatted),
            "round trip changed {case:?} -> {formatted:?}"
        );
    }
}

#[test]
fn round_trip_preserves_mixed_content_exactly() {
    let mixed = "<p>Hi <b>there</b>  <i>!</i></p>";
    assert_eq!(semantic(&format(mixed)), semantic(mixed));
    let doc = Document::parse(format(mixed).as_bytes()).unwrap();
    assert_eq!(doc.text(doc.root()).unwrap(), "Hi   ");
    let italic = doc.child_elements(doc.root()).unwrap()[1];
    assert_eq!(doc.text(italic).unwrap(), "!");
}

#[test]
fn formatting_a_built_document_matches_formatting_its_source() {
    let source = "<root><a id=\"1\">text</a></root>";
    let doc = Document::parse(source.as_bytes()).unwrap();
    assert_eq!(
        format_document(&doc, &Options::default()).unwrap(),
        "<root>\n  <a id=\"1\">text</a>\n</root>\n"
    );
}

#[test]
fn rejects_malformed_input() {
    assert!(format_str("<root>", &Options::default()).is_err());
    assert!(format_str("not xml", &Options::default()).is_err());
}
