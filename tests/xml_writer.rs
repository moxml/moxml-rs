//! Streaming push XML writer and byte-sink serialization (moxml-rs#129).
//!
//! Parity tests compare `XmlWriter` (fed by an independent public-API walk
//! over a `Document`) and the byte-sink methods against
//! `Document::to_xml_with` across fixtures and option combinations.

use std::io::{self, Write};

use moxml::document::{
    Document, ElementLayout, ElementSpec, Error, LineEnding, NodeId, NodeKind, ParseConfig,
    ParserPolicy, QName, SerializeOptions, XmlAttr, XmlName, XmlWriteError, XmlWriter, XML_NS,
};

// ---- independent Document -> XmlWriter event walk ----------------------

enum Task {
    Enter(NodeId),
    Close,
}

fn push_document(doc: &Document, opts: &SerializeOptions) -> Result<Vec<u8>, XmlWriteError> {
    let mut writer = XmlWriter::buffer(opts.clone());
    if let Some(declaration) = doc.declaration() {
        writer.declaration(
            &declaration.version,
            declaration.encoding.as_deref(),
            declaration.standalone.as_deref(),
        )?;
    } else if opts.xml_declaration {
        writer.declaration("1.0", Some("UTF-8"), None)?;
    }
    if let Some(doctype) = doc.doctype() {
        writer.doctype_raw(&doctype.raw)?;
    }
    for &id in doc.prolog() {
        match doc.node_kind(id).unwrap() {
            NodeKind::Comment => writer.prolog_comment(&doc.content(id).unwrap())?,
            NodeKind::ProcessingInstruction => {
                writer.prolog_processing_instruction(
                    &doc.node_name(id).unwrap(),
                    &doc.content(id).unwrap(),
                )?;
            }
            other => panic!("unexpected prolog node {other:?}"),
        }
    }
    let mut tasks = vec![Task::Enter(doc.root())];
    while let Some(task) = tasks.pop() {
        match task {
            Task::Close => writer.end_element()?,
            Task::Enter(id) => match doc.node_kind(id).unwrap() {
                NodeKind::Element => {
                    let name = doc.name(id).unwrap();
                    let declared = doc.namespace_declarations(id).unwrap();
                    let namespaces: Vec<(Option<&str>, &str)> = declared
                        .iter()
                        .map(|decl| (decl.prefix.as_deref(), decl.uri.as_str()))
                        .collect();
                    let owned_attrs = doc.attributes(id).unwrap();
                    let attributes: Vec<XmlAttr<'_>> = owned_attrs
                        .iter()
                        .map(|attr| {
                            XmlAttr::new(
                                XmlName {
                                    prefix: attr.name.prefix.as_deref(),
                                    local: attr.name.local.as_str(),
                                    namespace: attr.name.namespace.as_deref(),
                                },
                                attr.value.as_str(),
                            )
                        })
                        .collect();
                    let mut children = Vec::new();
                    let mut mixed = false;
                    let mut child = doc.first_child(id).unwrap();
                    while let Some(child_id) = child {
                        if matches!(
                            doc.node_kind(child_id).unwrap(),
                            NodeKind::Text | NodeKind::CData
                        ) {
                            mixed = true;
                        }
                        children.push(child_id);
                        child = doc.next_sibling(child_id).unwrap();
                    }
                    let layout = if mixed {
                        ElementLayout::Mixed
                    } else {
                        ElementLayout::Auto
                    };
                    writer.start_element_with_layout(
                        XmlName {
                            prefix: name.prefix.as_deref(),
                            local: name.local.as_str(),
                            namespace: name.namespace.as_deref(),
                        },
                        &namespaces,
                        &attributes,
                        layout,
                    )?;
                    tasks.push(Task::Close);
                    for child_id in children.into_iter().rev() {
                        tasks.push(Task::Enter(child_id));
                    }
                }
                NodeKind::Text => writer.text(&doc.content(id).unwrap())?,
                NodeKind::CData => writer.cdata(&doc.content(id).unwrap())?,
                NodeKind::Comment => writer.comment(&doc.content(id).unwrap())?,
                NodeKind::ProcessingInstruction => writer.processing_instruction(
                    &doc.node_name(id).unwrap(),
                    &doc.content(id).unwrap(),
                )?,
                NodeKind::EntityReference => {
                    writer.entity_reference(&doc.node_name(id).unwrap())?
                }
            },
        }
    }
    for &id in doc.epilog() {
        match doc.node_kind(id).unwrap() {
            NodeKind::Comment => writer.epilog_comment(&doc.content(id).unwrap())?,
            NodeKind::ProcessingInstruction => {
                writer.epilog_processing_instruction(
                    &doc.node_name(id).unwrap(),
                    &doc.content(id).unwrap(),
                )?;
            }
            other => panic!("unexpected epilog node {other:?}"),
        }
    }
    writer.into_bytes()
}

fn option_matrix() -> Vec<SerializeOptions> {
    let mut options = Vec::new();
    for expand_empty in [true, false] {
        for (indent, indent_text) in [
            (None, None),
            (Some(0), None),
            (Some(2), None),
            (Some(2), Some("\t".to_string())),
        ] {
            for line_ending in [LineEnding::Lf, LineEnding::CrLf] {
                for xml_declaration in [false, true] {
                    for preserve_declaration in [false, true] {
                        for include in [true, false] {
                            options.push(SerializeOptions {
                                xml_declaration,
                                preserve_declaration,
                                indent,
                                indent_text: indent_text.clone(),
                                expand_empty,
                                line_ending,
                                include_prolog: include,
                                include_epilog: include,
                                include_doctype: include,
                            });
                        }
                    }
                }
            }
        }
    }
    options
}

fn parse_fixtures() -> Vec<(&'static str, Document)> {
    let allow_doctype = ParserPolicy {
        allow_doctype: true,
        ..ParserPolicy::default()
    };
    let mut fixtures = Vec::new();
    let ordinary = [
        "<r/>",
        "<r></r>",
        r#"<r a="1" b="x &amp; y &lt; &gt; &quot; &#10; &#9; &#13;">text &amp; &lt; &gt; &#13; line</r>"#,
        "<r><a/><b></b><c>t</c></r>",
        r#"<r><![CDATA[raw < &]]><!----><?pi?><![CDATA[x]]>y</r>"#,
        r#"<p:r xmlns:p="urn:p" xmlns="urn:d" p:a="1" b="2"><c xmlns=""/><p:d xmlns:p="urn:q"/></p:r>"#,
        r#"<r xml:lang="en"><a xmlns="urn:a"><b/></a></r>"#,
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<!--prolog--><?before data?><r><!--inner--><?pi ?><a/></r><!--epilog--><?after?>",
        "<r>one<b>two</b>three</r>",
        "<r><b>one</b>two<i>three</i></r>",
        "<r><a/><!--c--><?pi d?><b></b></r>",
        "<r>\n  <a/>\n  <!--c-->\n  <?pi d?>\n</r>",
        "<r>line1\r\nline2\rline3&#13;&#10;end</r>",
        "<r a=\"line1\nline2&#13;&#10;tab\there\"/>",
        "<?a?><r/><?b?><!--c-->",
        "<ns:r xmlns:ns=\"urn:ns\"><ns:item id=\"1\">one</ns:item><plain>two</plain></ns:r>",
    ];
    for xml in ordinary {
        fixtures.push((xml, Document::parse(xml.as_bytes()).unwrap()));
    }
    let dtd =
        "<?xml version=\"1.0\"?>\n<!DOCTYPE r [<!ENTITY e \"x\">]>\n<!--p--><r a=\"1\">a&e;b</r>";
    fixtures.push((
        dtd,
        Document::parse_with(dtd.as_bytes(), &allow_doctype).unwrap(),
    ));
    fixtures.push((
        "<?xml version='1.0' encoding='UTF-8'?><r/>",
        Document::parse(b"<?xml version='1.0' encoding='UTF-8'?><r/>").unwrap(),
    ));
    let config = ParseConfig {
        allow_doctype: true,
        entity_mode: moxml::document::EntityMode::Keep,
        ..ParseConfig::default()
    };
    for xml in [
        "<!DOCTYPE r [<!ENTITY e \"x\">]><r>a&e;b</r>",
        "<!DOCTYPE r [<!ENTITY e \"x\">]><r>&e;<a/></r>",
    ] {
        fixtures.push((
            xml,
            Document::parse_with_config(xml.as_bytes(), &config).unwrap(),
        ));
    }
    fixtures
}

fn built_fixtures() -> Vec<Document> {
    vec![
        Document::build(
            ElementSpec::new(QName::local("r"))
                .attr(QName::local("a"), "1")
                .attr(QName::local("q"), "a\"b<c>d&e\n\t\r")
                .child(ElementSpec::new(QName::local("empty")))
                .child(ElementSpec::new(QName::local("long")).text("hi <&> there"))
                .child(ElementSpec::new(QName::local("cd")).cdata("x]]>y<&"))
                .child(ElementSpec::new(QName::local("c")).comment("note")),
        )
        .unwrap(),
        Document::build(
            ElementSpec::new(QName::ns(Some("a"), "x", "urn:a"))
                .declare(Some("b"), "urn:b")
                .attr(QName::ns(Some("b"), "y", "urn:b"), "1")
                .child(ElementSpec::new(QName::ns(None, "p", "urn:d")))
                .child(ElementSpec::new(QName::local("local"))),
        )
        .unwrap(),
        Document::build(
            ElementSpec::new(QName::ns(None, "r", "urn:default"))
                .declare(None, "urn:default")
                .child(ElementSpec::new(QName::local("plain")).declare(None, "")),
        )
        .unwrap(),
        Document::build(
            ElementSpec::new(QName::local("mixed"))
                .text("a")
                .child(ElementSpec::new(QName::local("b")).text("b"))
                .cdata("c")
                .comment("com"),
        )
        .unwrap(),
    ]
}

fn mutated_fixture() -> Document {
    let mut doc = Document::parse(b"<r a=\"1\"><keep>old</keep></r>").unwrap();
    let root = doc.root();
    doc.declare_namespace(root, Some("p"), "urn:p").unwrap();
    doc.set_attribute(root, QName::local("a"), "a\nb\t\"c\"&<>")
        .unwrap();
    doc.declare_namespace(root, Some("q"), "urn:q").unwrap();
    doc.set_attribute(root, QName::ns(Some("q"), "x", "urn:q"), "1")
        .unwrap();
    let child = doc.append_element(root, QName::local("added")).unwrap();
    doc.append_text(child, "text <&>\r").unwrap();
    doc.append_cdata(child, "cd]]>ata").unwrap();
    doc.append_comment(root, "c--not-allowed").unwrap_err();
    doc.append_comment(root, "ok").unwrap();
    doc.append_processing_instruction(root, "pi", "data")
        .unwrap();
    doc.add_prolog_comment("pro").unwrap();
    doc.add_epilog_pi("tail", "d").unwrap();
    doc.set_declaration(moxml::document::Declaration {
        version: "1.0".into(),
        encoding: Some("UTF-8".into()),
        standalone: Some("yes".into()),
        raw: None,
    });
    doc.create_doctype("r", None, Some("urn:sys")).unwrap();
    doc
}

fn all_fixtures() -> Vec<(&'static str, Document)> {
    let mut fixtures = parse_fixtures();
    for (index, doc) in built_fixtures().into_iter().enumerate() {
        let name: &'static str = match index {
            0 => "built-basic",
            1 => "built-ns",
            2 => "built-default-undeclare",
            _ => "built-mixed",
        };
        fixtures.push((name, doc));
    }
    fixtures.push(("mutated", mutated_fixture()));
    fixtures
}

fn assert_parity(name: &str, doc: &Document, opts: &SerializeOptions) {
    let expected = doc.to_xml_with(opts).unwrap().into_bytes();
    let pushed = push_document(doc, opts)
        .unwrap_or_else(|err| panic!("push writer failed for {name} {opts:?}: {err}"));
    assert_eq!(
        pushed, expected,
        "push writer differs from Document::to_xml_with for {name} {opts:?}"
    );
    let bytes = doc
        .to_xml_bytes(opts)
        .unwrap_or_else(|err| panic!("to_xml_bytes failed for {name} {opts:?}: {err}"));
    assert_eq!(
        bytes, expected,
        "to_xml_bytes differs from Document::to_xml_with for {name} {opts:?}"
    );
    let mut sink = Vec::new();
    doc.write_xml_to(&mut sink, opts)
        .unwrap_or_else(|err| panic!("write_xml_to failed for {name} {opts:?}: {err}"));
    assert_eq!(
        sink, expected,
        "write_xml_to differs from Document::to_xml_with for {name} {opts:?}"
    );
}

#[test]
fn streaming_writer_matches_document_serializer_for_all_fixtures_and_options() {
    let fixtures = all_fixtures();
    let options = option_matrix();
    for (name, doc) in &fixtures {
        for opts in &options {
            assert_parity(name, doc, opts);
        }
    }
}

#[test]
fn streaming_writer_matches_document_serializer_for_mixed_layout_hint() {
    let doc = Document::parse(b"<r><b>one</b>two<i>three</i></r>").unwrap();
    // Auto would reject the late text after clean markup when indentation is
    // on; the explicit Mixed hint matches the document serializer.
    let opts = SerializeOptions {
        indent: Some(2),
        ..SerializeOptions::default()
    };
    assert_parity("mixed-markup-first", &doc, &opts);

    let mut writer = XmlWriter::buffer(opts.clone());
    writer
        .start_element_with_layout(XmlName::local("r"), &[], &[], ElementLayout::Mixed)
        .unwrap();
    writer.start_element(XmlName::local("b"), &[], &[]).unwrap();
    writer.text("one").unwrap();
    writer.end_element().unwrap();
    writer.text("two").unwrap();
    writer.start_element(XmlName::local("i"), &[], &[]).unwrap();
    writer.text("three").unwrap();
    writer.end_element().unwrap();
    writer.end_element().unwrap();
    assert_eq!(
        writer.into_string().unwrap(),
        "<r><b>one</b>two<i>three</i></r>"
    );
}

#[test]
fn empty_element_form_follows_expand_empty() {
    let long = SerializeOptions {
        expand_empty: true,
        ..SerializeOptions::default()
    };
    let short = SerializeOptions {
        expand_empty: false,
        ..SerializeOptions::default()
    };
    for (opts, expected) in [(long, "<r><a></a></r>"), (short, "<r><a/></r>")] {
        let mut writer = XmlWriter::buffer(opts);
        writer.start_element(XmlName::local("r"), &[], &[]).unwrap();
        writer.empty_element(XmlName::local("a"), &[], &[]).unwrap();
        writer.end_element().unwrap();
        assert_eq!(writer.into_string().unwrap(), expected);
    }
    for (opts, expected) in [
        (
            SerializeOptions {
                expand_empty: true,
                ..SerializeOptions::default()
            },
            "<r></r>",
        ),
        (
            SerializeOptions {
                expand_empty: false,
                ..SerializeOptions::default()
            },
            "<r/>",
        ),
    ] {
        let mut writer = XmlWriter::buffer(opts);
        writer.start_element(XmlName::local("r"), &[], &[]).unwrap();
        writer.end_element().unwrap();
        assert_eq!(writer.into_string().unwrap(), expected);
    }
}

#[test]
fn declaration_doctype_and_prolog_epilog_helpers_match_the_contract() {
    let opts = SerializeOptions::default();
    let mut writer = XmlWriter::buffer(opts.clone());
    writer
        .declaration("1.0", Some("UTF-8"), Some("yes"))
        .unwrap();
    writer.doctype("r", Some("pub-id"), Some("sys-id")).unwrap();
    writer.prolog_comment("before").unwrap();
    writer
        .prolog_processing_instruction("target", "data")
        .unwrap();
    writer.start_element(XmlName::local("r"), &[], &[]).unwrap();
    writer.end_element().unwrap();
    writer.epilog_comment("after").unwrap();
    writer.epilog_processing_instruction("tail", "d").unwrap();
    assert_eq!(
        writer.into_string().unwrap(),
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n",
            "<!DOCTYPE r PUBLIC \"pub-id\" \"sys-id\">\n",
            "<!--before-->\n",
            "<?target data?>\n",
            "<r></r>",
            "\n<!--after-->",
            "\n<?tail d?>"
        )
    );

    // Empty version falls back to 1.0; optional fields are omitted.
    let mut writer = XmlWriter::buffer(opts);
    writer.declaration("", None, None).unwrap();
    writer.doctype("r", None, None).unwrap();
    assert_eq!(
        writer.into_string().unwrap(),
        "<?xml version=\"1.0\"?>\n<!DOCTYPE r>\n"
    );

    // Both declaration gates off: declarations are omitted like the document
    // serializer. include_* off omits doctype/prolog/epilog.
    let silent = SerializeOptions {
        xml_declaration: false,
        preserve_declaration: false,
        include_doctype: false,
        include_prolog: false,
        include_epilog: false,
        ..SerializeOptions::default()
    };
    let mut writer = XmlWriter::buffer(silent);
    writer.declaration("1.0", Some("UTF-8"), None).unwrap();
    writer.doctype("r", None, None).unwrap();
    writer.prolog_comment("p").unwrap();
    writer.start_element(XmlName::local("r"), &[], &[]).unwrap();
    writer.end_element().unwrap();
    writer.epilog_comment("e").unwrap();
    assert_eq!(writer.into_string().unwrap(), "<r></r>");
}

#[test]
fn namespaces_are_declared_explicitly_then_on_demand_in_document_order() {
    let mut writer = XmlWriter::buffer(SerializeOptions::default());
    writer
        .start_element(
            XmlName::ns(Some("a"), "x", "urn:a"),
            &[(Some("b"), "urn:b"), (None, "urn:d")],
            &[
                XmlAttr::ns("c", "y", "urn:c", "1"),
                XmlAttr::local("plain", "2"),
            ],
        )
        .unwrap();
    writer.end_element().unwrap();
    assert_eq!(
        writer.into_string().unwrap(),
        r#"<a:x xmlns:b="urn:b" xmlns="urn:d" xmlns:a="urn:a" xmlns:c="urn:c" c:y="1" plain="2"></a:x>"#
    );

    // The xml prefix is implicit and never re-declared for its own URI.
    let mut writer = XmlWriter::buffer(SerializeOptions::default());
    writer
        .start_element(
            XmlName::ns(Some("xml"), "lang", XML_NS),
            &[],
            &[XmlAttr::ns("xml", "space", XML_NS, "preserve")],
        )
        .unwrap();
    writer.end_element().unwrap();
    assert_eq!(
        writer.into_string().unwrap(),
        r#"<xml:lang xml:space="preserve"></xml:lang>"#
    );

    // Declaring a prefix in scope suppresses a duplicate declaration, while a
    // different URI on a nested element is emitted and unwound on close.
    let mut writer = XmlWriter::buffer(SerializeOptions::default());
    writer
        .start_element(XmlName::ns(Some("p"), "r", "urn:p"), &[], &[])
        .unwrap();
    writer
        .start_element(XmlName::ns(Some("p"), "c", "urn:p"), &[], &[])
        .unwrap();
    writer.end_element().unwrap();
    writer
        .start_element(XmlName::ns(Some("p"), "d", "urn:q"), &[], &[])
        .unwrap();
    writer.end_element().unwrap();
    writer.end_element().unwrap();
    assert_eq!(
        writer.into_string().unwrap(),
        r#"<p:r xmlns:p="urn:p"><p:c></p:c><p:d xmlns:p="urn:q"></p:d></p:r>"#
    );
}

#[test]
fn raw_fragments_and_leaf_escaping_match_contract() {
    let mut writer = XmlWriter::buffer(SerializeOptions::default());
    writer.start_element(XmlName::local("r"), &[], &[]).unwrap();
    writer.raw("<raw attr='1'>&amp;</raw>").unwrap();
    writer.entity_reference("nbsp").unwrap();
    writer.end_element().unwrap();
    assert_eq!(
        writer.into_string().unwrap(),
        "<r><raw attr='1'>&amp;</raw>&nbsp;</r>"
    );

    let mut writer = XmlWriter::buffer(SerializeOptions::default());
    writer.start_element(XmlName::local("r"), &[], &[]).unwrap();
    writer.cdata("a]]>b]]>c").unwrap();
    writer.end_element().unwrap();
    assert_eq!(
        writer.into_string().unwrap(),
        "<r><![CDATA[a]]]]><![CDATA[>b]]]]><![CDATA[>c]]></r>"
    );

    // `processing_instruction` omits the space when data is empty.
    let mut writer = XmlWriter::buffer(SerializeOptions::default());
    writer.start_element(XmlName::local("r"), &[], &[]).unwrap();
    writer.processing_instruction("pi", "").unwrap();
    writer.processing_instruction("pi", "d").unwrap();
    writer.end_element().unwrap();
    assert_eq!(writer.into_string().unwrap(), "<r><?pi?><?pi d?></r>");
}

/// The exact conversion `write::apply_line_ending` performs at the end of
/// `Document::to_xml_with`.
fn apply_line_ending(input: &str, ending: LineEnding) -> String {
    match ending {
        LineEnding::Lf => input.to_string(),
        LineEnding::CrLf => {
            let mut converted = String::with_capacity(input.len() + input.matches('\n').count());
            let mut chars = input.chars().peekable();
            while let Some(c) = chars.next() {
                if c == '\r' && chars.peek() == Some(&'\n') {
                    continue;
                }
                if c == '\n' {
                    converted.push_str("\r\n");
                } else {
                    converted.push(c);
                }
            }
            converted
        }
    }
}

#[test]
fn crlf_conversion_is_stateful_across_chunks_and_matches_document_rule() {
    let input = "a\r\nb\rc\n\r\r\n\r";
    let expected = apply_line_ending(input, LineEnding::CrLf);
    for chunk in [1usize, 2, 3, 4, 5] {
        let mut writer = XmlWriter::buffer(SerializeOptions {
            line_ending: LineEnding::CrLf,
            ..SerializeOptions::default()
        });
        for piece in input.as_bytes().chunks(chunk) {
            writer.raw(std::str::from_utf8(piece).unwrap()).unwrap();
        }
        assert_eq!(
            writer.into_string().unwrap(),
            expected,
            "chunk size {chunk}"
        );
    }

    // Trailing CR is emitted by finish in CrLf mode.
    let mut writer = XmlWriter::buffer(SerializeOptions {
        line_ending: LineEnding::CrLf,
        ..SerializeOptions::default()
    });
    writer.raw("x\r").unwrap();
    assert_eq!(writer.into_string().unwrap(), "x\r");

    // Document serializer parity for a comment with mixed line endings.
    let doc = Document::build(
        ElementSpec::new(QName::local("r"))
            .comment("a\r\nb\rc")
            .text("t\nline"),
    )
    .unwrap();
    for ending in [LineEnding::Lf, LineEnding::CrLf] {
        let opts = SerializeOptions {
            line_ending: ending,
            ..SerializeOptions::default()
        };
        assert_parity("crlf-comment", &doc, &opts);
    }
}

#[test]
fn streaming_errors_are_typed_and_leave_scope_clean() {
    let mut writer = XmlWriter::buffer(SerializeOptions::default());

    assert!(matches!(
        writer.start_element(XmlName::local("1bad"), &[], &[]),
        Err(XmlWriteError::Xml(Error::InvalidName(name))) if name == "1bad"
    ));
    assert!(matches!(
        writer.start_element(
            XmlName {
                prefix: Some("p"),
                local: "a",
                namespace: None,
            },
            &[],
            &[],
        ),
        Err(XmlWriteError::Xml(Error::InvalidName(name))) if name == "p:a"
    ));
    assert!(matches!(
        writer.start_element(
            XmlName::ns(Some("p"), "a", "urn:b"),
            &[(Some("p"), "urn:a")],
            &[],
        ),
        Err(XmlWriteError::Xml(Error::InvalidContent(_)))
    ));
    assert!(matches!(
        writer.start_element(XmlName::local("a"), &[(Some("xml"), "urn:bad")], &[],),
        Err(XmlWriteError::Xml(Error::InvalidName(_)))
    ));
    assert!(matches!(
        writer.start_element(
            XmlName::local("a"),
            &[],
            &[XmlAttr {
                name: XmlName {
                    prefix: Some("p"),
                    local: "x",
                    namespace: None,
                },
                value: "1",
            }],
        ),
        Err(XmlWriteError::Xml(Error::InvalidName(_)))
    ));
    assert!(matches!(
        writer.start_element(XmlName::local("a"), &[], &[XmlAttr::local("1bad", "1")],),
        Err(XmlWriteError::Xml(Error::InvalidName(_)))
    ));
    assert!(matches!(
        writer.start_element(
            XmlName::local("a"),
            &[],
            &[XmlAttr::local("x", "bad\u{1}value")],
        ),
        Err(XmlWriteError::Xml(Error::InvalidContent(_)))
    ));

    // XML errors roll back the namespace scope and name stack cleanly.
    writer
        .start_element(XmlName::local("ok"), &[], &[])
        .unwrap();
    assert!(matches!(
        writer.text("bad\u{1}char"),
        Err(XmlWriteError::Xml(Error::InvalidContent(_)))
    ));
    assert!(matches!(
        writer.cdata("bad\u{1}char"),
        Err(XmlWriteError::Xml(Error::InvalidContent(_)))
    ));
    writer.end_element().unwrap();
    assert_eq!(writer.into_string().unwrap(), "<ok></ok>");

    // Leaf validation mirrors write_leaf.
    let mut writer = XmlWriter::buffer(SerializeOptions::default());
    assert!(matches!(
        writer.comment("a--b"),
        Err(XmlWriteError::Xml(Error::InvalidContent(_)))
    ));
    assert!(matches!(
        writer.comment("trailing-"),
        Err(XmlWriteError::Xml(Error::InvalidContent(_)))
    ));
    assert!(matches!(
        writer.processing_instruction("xml", "d"),
        Err(XmlWriteError::Xml(Error::InvalidContent(_)))
    ));
    assert!(matches!(
        writer.processing_instruction("pi", "a?>b"),
        Err(XmlWriteError::Xml(Error::InvalidContent(_)))
    ));
    assert!(matches!(
        writer.entity_reference("1bad"),
        Err(XmlWriteError::Xml(Error::InvalidName(_)))
    ));
    assert!(matches!(
        writer.raw("bad\u{1}raw"),
        Err(XmlWriteError::Xml(Error::InvalidContent(_)))
    ));
    assert!(matches!(
        writer.end_element(),
        Err(XmlWriteError::Xml(Error::InvalidContent(_)))
    ));

    let mut writer = XmlWriter::buffer(SerializeOptions::default());
    writer
        .start_element(XmlName::local("open"), &[], &[])
        .unwrap();
    assert!(matches!(
        writer.finish(),
        Err(XmlWriteError::Xml(Error::InvalidContent(message))) if message.contains("open")
    ));
}

#[test]
fn auto_indentation_rejects_late_mixed_content_while_explicit_layout_matches() {
    let opts = SerializeOptions {
        indent: Some(2),
        ..SerializeOptions::default()
    };
    let mut writer = XmlWriter::buffer(opts);
    writer.start_element(XmlName::local("r"), &[], &[]).unwrap();
    writer.start_element(XmlName::local("b"), &[], &[]).unwrap();
    writer.end_element().unwrap();
    assert!(matches!(
        writer.text("late"),
        Err(XmlWriteError::Xml(Error::InvalidContent(_)))
    ));

    // With indent disabled Auto never needs to classify, so text is fine.
    let mut writer = XmlWriter::buffer(SerializeOptions::default());
    writer.start_element(XmlName::local("r"), &[], &[]).unwrap();
    writer.start_element(XmlName::local("b"), &[], &[]).unwrap();
    writer.end_element().unwrap();
    writer.text("late").unwrap();
    writer.end_element().unwrap();
    assert_eq!(writer.into_string().unwrap(), "<r><b></b>late</r>");

    // Text-first mixed content is classified inline by Auto.
    let mut writer = XmlWriter::buffer(SerializeOptions {
        indent: Some(2),
        ..SerializeOptions::default()
    });
    writer.start_element(XmlName::local("r"), &[], &[]).unwrap();
    writer.text("first").unwrap();
    writer.start_element(XmlName::local("b"), &[], &[]).unwrap();
    writer.end_element().unwrap();
    writer.text("last").unwrap();
    writer.end_element().unwrap();
    assert_eq!(writer.into_string().unwrap(), "<r>first<b></b>last</r>");
}

#[test]
fn document_byte_sink_reports_document_errors_with_the_same_variant() {
    let doc = Document::build(ElementSpec::new(QName::local("a")).text("bad\u{1}char")).unwrap();
    let expected = doc.to_xml_with(&SerializeOptions::default()).unwrap_err();
    match doc.to_xml_bytes(&SerializeOptions::default()).unwrap_err() {
        XmlWriteError::Xml(error) => assert_eq!(error, expected),
        other => panic!("expected XML error, got {other:?}"),
    }
    let mut sink = Vec::new();
    match doc
        .write_xml_to(&mut sink, &SerializeOptions::default())
        .unwrap_err()
    {
        XmlWriteError::Xml(error) => assert_eq!(error, expected),
        other => panic!("expected XML error, got {other:?}"),
    }
}

// ---- custom sinks -------------------------------------------------------

struct RecordingSink {
    bytes: Vec<u8>,
    flushes: usize,
    writes: usize,
}

impl Write for RecordingSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writes += 1;
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flushes += 1;
        Ok(())
    }
}

struct FailingSink {
    remaining: usize,
}

impl Write for FailingSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            return Err(io::Error::other("sink full"));
        }
        let take = buf.len().min(self.remaining);
        self.remaining -= take;
        if take == 0 {
            return Err(io::Error::other("sink full"));
        }
        Ok(take)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn sinks_receive_flushed_bytes_and_io_errors_are_wrapped() {
    let mut writer = XmlWriter::new(
        RecordingSink {
            bytes: Vec::new(),
            flushes: 0,
            writes: 0,
        },
        SerializeOptions::default(),
    );
    writer.start_element(XmlName::local("r"), &[], &[]).unwrap();
    writer.text("hello").unwrap();
    writer.end_element().unwrap();
    writer.flush().unwrap();
    let sink = writer.finish().unwrap();
    assert_eq!(sink.bytes, b"<r>hello</r>");
    assert!(sink.flushes >= 2, "flush on flush() and finish()");
    assert!(sink.writes >= 1);

    // A small sink that fails when the internal buffer flushes.
    let big = "x".repeat(16 * 1024);
    let mut writer = XmlWriter::new(FailingSink { remaining: 64 }, SerializeOptions::default());
    writer.start_element(XmlName::local("r"), &[], &[]).unwrap();
    let error = writer.text(&big).unwrap_err();
    assert!(
        matches!(error, XmlWriteError::Io(_)),
        "expected IO error, got {error:?}"
    );

    // A sink failing at finish() flush time also reports Io.
    let mut writer = XmlWriter::new(FailingSink { remaining: 0 }, SerializeOptions::default());
    writer.start_element(XmlName::local("r"), &[], &[]).unwrap();
    writer.end_element().unwrap();
    assert!(matches!(writer.finish(), Err(XmlWriteError::Io(_))));
}

#[test]
fn deep_documents_stream_iteratively_without_recursion() {
    let mut doc = Document::with_root(QName::local("a")).unwrap();
    let mut current = doc.root();
    for _ in 0..20_000 {
        current = doc.append_element(current, QName::local("a")).unwrap();
    }
    let opts = SerializeOptions::default();
    let bytes = doc.to_xml_bytes(&opts).unwrap();
    assert_eq!(bytes.len(), 7 * 20_001);
    assert_eq!(bytes, doc.to_xml_with(&opts).unwrap().into_bytes());

    // The push writer is likewise iterative (explicit stack) and can emit
    // 20,000 nested levels without call-stack growth.
    let mut writer = XmlWriter::buffer(SerializeOptions {
        expand_empty: false,
        ..SerializeOptions::default()
    });
    for _ in 0..20_000 {
        writer.start_element(XmlName::local("a"), &[], &[]).unwrap();
    }
    for _ in 0..20_000 {
        writer.end_element().unwrap();
    }
    let expected = format!(
        "{}{}{}",
        "<a>".repeat(19_999),
        "<a/>",
        "</a>".repeat(19_999)
    );
    assert_eq!(writer.into_string().unwrap(), expected);
}
