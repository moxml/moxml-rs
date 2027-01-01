//! Streaming push XML writer and byte-sink serialization (moxml-rs#129).
//!
//! The public event surface mirrors `leptris::XmlWriter` (leptris-rs#215).
//! Parity tests compare an independent public-API `Document` push walk and
//! the byte-sink methods against `Document::to_xml_with` across fixtures and
//! option combinations.

use std::io::{self, Write};

use moxml::document::{
    Document, ElementSpec, Error, LineEnding, NodeId, NodeKind, ParseConfig, ParserPolicy, QName,
    SerializeOptions, XmlWriteError, XmlWriter, XmlWriterOptions, XML_NS,
};

// ---- independent Document -> XmlWriter event walk ----------------------

fn writer_options_for_doc(doc: &Document, opts: &SerializeOptions) -> XmlWriterOptions {
    let declaration = doc.declaration();
    let encoding = match declaration {
        Some(declaration) => declaration.encoding.clone(),
        None if opts.xml_declaration => Some("UTF-8".to_string()),
        None => None,
    };
    let xml_version = declaration.and_then(|declaration| {
        if declaration.version.is_empty() {
            None
        } else {
            Some(declaration.version.clone())
        }
    });
    let standalone = declaration.and_then(|declaration| match declaration.standalone.as_deref() {
        Some("yes") => Some(true),
        Some("no") => Some(false),
        _ => None,
    });
    XmlWriterOptions {
        options: opts.clone(),
        encoding,
        xml_version,
        standalone,
        indent_unit: None,
        line_ending: None,
        bom: false,
    }
}

fn qualified(prefix: Option<&str>, local: &str) -> String {
    match prefix {
        Some(prefix) => format!("{prefix}:{local}"),
        None => local.to_string(),
    }
}

fn push_document(doc: &Document, opts: &SerializeOptions) -> Result<Vec<u8>, XmlWriteError> {
    let writer_options = writer_options_for_doc(doc, opts);
    let mut writer = XmlWriter::with_buffer(&writer_options)?;
    let emit_declaration = match doc.declaration() {
        Some(_) => opts.xml_declaration || opts.preserve_declaration,
        None => opts.xml_declaration,
    };
    if emit_declaration {
        writer.declaration()?;
    }
    if let Some(doctype) = doc.doctype() {
        writer.doctype_raw(&doctype.raw)?;
    }
    for &id in doc.prolog() {
        match doc.node_kind(id).unwrap() {
            NodeKind::Comment => writer.prolog_comment(&doc.content(id).unwrap())?,
            NodeKind::ProcessingInstruction => writer.prolog_processing_instruction(
                &doc.node_name(id).unwrap(),
                &doc.content(id).unwrap(),
            )?,
            other => panic!("unexpected prolog node {other:?}"),
        }
    }

    enum Task {
        Enter(NodeId),
        Close(usize),
    }
    let mut scope: Vec<(Option<String>, String)> = vec![(Some("xml".into()), XML_NS.into())];
    fn need(
        scope: &mut Vec<(Option<String>, String)>,
        decls: &mut Vec<(Option<String>, String)>,
        prefix: Option<&str>,
        uri: Option<&str>,
    ) {
        let want = uri.unwrap_or("");
        let have = scope
            .iter()
            .rev()
            .find(|(p, _)| p.as_deref() == prefix)
            .map(|(_, u)| u.as_str())
            .unwrap_or("");
        if have != want && !(prefix == Some("xml") && want == XML_NS) {
            let owned = (prefix.map(str::to_string), want.to_string());
            scope.push(owned.clone());
            decls.push(owned);
        }
    }
    let mut tasks = vec![Task::Enter(doc.root())];
    while let Some(task) = tasks.pop() {
        match task {
            Task::Close(mark) => {
                writer.end_element()?;
                scope.truncate(mark);
            }
            Task::Enter(id) => match doc.node_kind(id).unwrap() {
                NodeKind::Element => {
                    let mark = scope.len();
                    let name = doc.name(id).unwrap();
                    let declared = doc.namespace_declarations(id).unwrap();
                    let mut decls: Vec<(Option<String>, String)> = declared
                        .iter()
                        .map(|decl| (decl.prefix.clone(), decl.uri.clone()))
                        .collect();
                    for (prefix, uri) in &decls {
                        scope.push((prefix.clone(), uri.clone()));
                    }
                    if let Some(prefix) = name.prefix.as_deref() {
                        need(
                            &mut scope,
                            &mut decls,
                            Some(prefix),
                            name.namespace.as_deref(),
                        );
                    } else {
                        need(&mut scope, &mut decls, None, name.namespace.as_deref());
                    }
                    let attrs = doc.attributes(id).unwrap();
                    for attr in attrs {
                        if let (Some(prefix), Some(_)) =
                            (attr.name.prefix.as_deref(), attr.name.namespace.as_deref())
                        {
                            need(
                                &mut scope,
                                &mut decls,
                                Some(prefix),
                                attr.name.namespace.as_deref(),
                            );
                        }
                    }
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
                    if mixed {
                        writer.start_element_mixed(name.prefix.as_deref(), &name.local)?;
                    } else {
                        writer.start_element(name.prefix.as_deref(), &name.local)?;
                    }
                    for (prefix, uri) in &decls {
                        writer.ns_decl(prefix.as_deref(), uri)?;
                    }
                    for attr in attrs {
                        writer.attribute(
                            &qualified(attr.name.prefix.as_deref(), &attr.name.local),
                            &attr.value,
                        )?;
                    }
                    tasks.push(Task::Close(mark));
                    for child_id in children.into_iter().rev() {
                        tasks.push(Task::Enter(child_id));
                    }
                }
                NodeKind::Text => {
                    let content = doc.content(id).unwrap();
                    if content.is_empty() {
                        writer.text("")?;
                        // Empty Text node with expand_empty=false keeps the
                        // long form in the Reference contract; fixture docs
                        // don't include empty text nodes, so nothing else.
                    } else {
                        writer.text(&content)?;
                    }
                }
                NodeKind::CData => writer.cdata(&doc.content(id).unwrap())?,
                NodeKind::Comment => writer.comment(&doc.content(id).unwrap())?,
                NodeKind::ProcessingInstruction => {
                    let data = doc.content(id).unwrap();
                    writer.pi(
                        &doc.node_name(id).unwrap(),
                        (!data.is_empty()).then_some(data.as_str()),
                    )?;
                }
                NodeKind::EntityReference => {
                    writer.entity_reference(&doc.node_name(id).unwrap())?
                }
            },
        }
    }
    for &id in doc.epilog() {
        match doc.node_kind(id).unwrap() {
            NodeKind::Comment => writer.epilog_comment(&doc.content(id).unwrap())?,
            NodeKind::ProcessingInstruction => writer.epilog_processing_instruction(
                &doc.node_name(id).unwrap(),
                &doc.content(id).unwrap(),
            )?,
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
    let opts = SerializeOptions {
        indent: Some(2),
        ..SerializeOptions::default()
    };
    assert_parity("mixed-markup-first", &doc, &opts);

    let writer_options = XmlWriterOptions::new(opts);
    let mut writer = XmlWriter::with_buffer(&writer_options).unwrap();
    writer.start_element_mixed(None, "r").unwrap();
    writer.start_element(None, "b").unwrap();
    writer.text("one").unwrap();
    writer.end_element().unwrap();
    writer.text("two").unwrap();
    writer.start_element(None, "i").unwrap();
    writer.text("three").unwrap();
    writer.end_element().unwrap();
    writer.end_element().unwrap();
    assert_eq!(
        writer.into_string().unwrap(),
        "<r><b>one</b>two<i>three</i></r>"
    );
}

#[test]
fn engine_shaped_event_api_emits_namespaces_before_attributes() {
    let mut options = XmlWriterOptions::default();
    options.options.expand_empty = false;
    let mut writer = XmlWriter::with_buffer(&options).unwrap();
    writer.start_element(Some("p"), "root").unwrap();
    writer.attribute("id", "1").unwrap();
    writer.ns_decl(Some("p"), "urn:p").unwrap();
    writer.namespace_decl(None, "urn:d").unwrap();
    writer.end_element().unwrap();
    assert_eq!(
        writer.into_string().unwrap(),
        r#"<p:root xmlns:p="urn:p" xmlns="urn:d" id="1"/>"#
    );
}

#[test]
fn empty_element_form_follows_expand_empty() {
    let long = XmlWriterOptions::new(SerializeOptions {
        expand_empty: true,
        ..SerializeOptions::default()
    });
    let short = XmlWriterOptions::new(SerializeOptions {
        expand_empty: false,
        ..SerializeOptions::default()
    });
    for (opts, expected) in [(&long, "<r><a></a></r>"), (&short, "<r><a/></r>")] {
        let mut writer = XmlWriter::with_buffer(opts).unwrap();
        writer.start_element(None, "r").unwrap();
        writer.empty_element(None, "a").unwrap();
        writer.end_element().unwrap();
        assert_eq!(writer.into_string().unwrap(), expected);
    }
    let long_empty = XmlWriterOptions::new(SerializeOptions {
        expand_empty: true,
        ..SerializeOptions::default()
    });
    let short_empty = XmlWriterOptions::new(SerializeOptions {
        expand_empty: false,
        ..SerializeOptions::default()
    });
    for (opts, expected) in [(&long_empty, "<r></r>"), (&short_empty, "<r/>")] {
        let mut writer = XmlWriter::with_buffer(opts).unwrap();
        writer.start_element(None, "r").unwrap();
        writer.end_element().unwrap();
        assert_eq!(writer.into_string().unwrap(), expected);
    }
}

#[test]
fn declaration_doctype_and_prolog_epilog_helpers_match_the_contract() {
    let mut opts = XmlWriterOptions::default();
    opts.options.expand_empty = false;
    let mut writer = XmlWriter::with_buffer(&opts).unwrap();
    writer.start_document().unwrap();
    writer
        .doctype("r", Some("pub-id"), Some("sys-id"), None)
        .unwrap();
    writer.prolog_comment("before").unwrap();
    writer
        .prolog_processing_instruction("target", "data")
        .unwrap();
    writer.start_element(None, "r").unwrap();
    writer.end_element().unwrap();
    writer.epilog_comment("after").unwrap();
    writer.epilog_processing_instruction("tail", "d").unwrap();
    assert_eq!(
        writer.into_string().unwrap(),
        concat!(
            "<!DOCTYPE r PUBLIC \"pub-id\" \"sys-id\">\n",
            "<!--before-->\n",
            "<?target data?>\n",
            "<r/>",
            "\n<!--after-->",
            "\n<?tail d?>"
        )
    );

    // Explicit declaration() with version/encoding/standalone options.
    let decl_opts = XmlWriterOptions {
        options: SerializeOptions {
            expand_empty: false,
            ..SerializeOptions::default()
        },
        encoding: None,
        xml_version: Some("1.1".to_string()),
        standalone: Some(false),
        ..XmlWriterOptions::default()
    };
    let mut writer = XmlWriter::with_buffer(&decl_opts).unwrap();
    writer.declaration().unwrap();
    writer.empty_element(None, "r").unwrap();
    assert_eq!(
        writer.into_string().unwrap(),
        "<?xml version=\"1.1\" standalone=\"no\"?>\n<r/>"
    );

    // start_document with xml_declaration emits BOM + declaration + newline
    // (moxml contract; newline even in compact mode).
    let started = XmlWriterOptions {
        options: SerializeOptions {
            xml_declaration: true,
            expand_empty: false,
            ..SerializeOptions::default()
        },
        bom: true,
        ..XmlWriterOptions::default()
    };
    let mut writer = XmlWriter::with_buffer(&started).unwrap();
    writer.start_document().unwrap();
    writer.empty_element(None, "r").unwrap();
    let bytes = writer.into_bytes().unwrap();
    assert_eq!(&bytes[..3], &[0xEF, 0xBB, 0xBF]);
    assert_eq!(
        std::str::from_utf8(&bytes[3..]).unwrap(),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<r/>"
    );

    // Gates off: declaration/doctype/prolog/epilog omitted.
    let silent = XmlWriterOptions::new(SerializeOptions {
        xml_declaration: false,
        preserve_declaration: false,
        include_doctype: false,
        include_prolog: false,
        include_epilog: false,
        expand_empty: false,
        ..SerializeOptions::default()
    });
    let mut writer = XmlWriter::with_buffer(&silent).unwrap();
    writer.start_document().unwrap();
    writer.doctype("r", None, None, None).unwrap();
    writer.prolog_comment("p").unwrap();
    writer.start_element(None, "r").unwrap();
    writer.end_element().unwrap();
    writer.epilog_comment("e").unwrap();
    assert_eq!(writer.into_string().unwrap(), "<r/>");
}

#[test]
fn doctype_forms_and_internal_subset() {
    let short = XmlWriterOptions::new(SerializeOptions {
        expand_empty: false,
        ..SerializeOptions::default()
    });
    let mut writer = XmlWriter::with_buffer(&short).unwrap();
    writer.doctype("root", None, Some("r.dtd"), None).unwrap();
    writer.empty_element(None, "root").unwrap();
    assert_eq!(
        writer.into_string().unwrap(),
        "<!DOCTYPE root SYSTEM \"r.dtd\">\n<root/>"
    );

    let mut writer = XmlWriter::with_buffer(&short).unwrap();
    writer
        .doctype(
            "root",
            Some("-//X//DTD R 1.0//EN"),
            Some("http://x/r.dtd"),
            Some("<!ELEMENT root EMPTY><!ENTITY y \"z\">"),
        )
        .unwrap();
    writer.empty_element(None, "root").unwrap();
    assert_eq!(
        writer.into_string().unwrap(),
        "<!DOCTYPE root PUBLIC \"-//X//DTD R 1.0//EN\" \"http://x/r.dtd\" [<!ELEMENT root EMPTY><!ENTITY y \"z\">]>\n<root/>"
    );
}

#[test]
fn line_ending_and_indent_unit_options() {
    let opts = XmlWriterOptions {
        options: SerializeOptions {
            indent: Some(2),
            expand_empty: false,
            ..SerializeOptions::default()
        },
        line_ending: Some("\r\n".to_string()),
        ..XmlWriterOptions::default()
    };
    let mut writer = XmlWriter::with_buffer(&opts).unwrap();
    writer.start_element(None, "r").unwrap();
    writer.start_element(None, "a").unwrap();
    writer.text("v").unwrap();
    writer.end_element().unwrap();
    writer.empty_element(None, "b").unwrap();
    writer.end_element().unwrap();
    assert_eq!(
        writer.into_string().unwrap(),
        "<r>\r\n  <a>v</a>\r\n  <b/>\r\n</r>"
    );

    // Engine indent_unit: one copy per depth level replacing indent spaces.
    let opts = XmlWriterOptions {
        options: SerializeOptions {
            indent: Some(2),
            expand_empty: false,
            ..SerializeOptions::default()
        },
        indent_unit: Some("\t".to_string()),
        ..XmlWriterOptions::default()
    };
    let mut writer = XmlWriter::with_buffer(&opts).unwrap();
    writer.start_element(None, "r").unwrap();
    writer.empty_element(None, "a").unwrap();
    writer.start_element(None, "b").unwrap();
    writer.empty_element(None, "c").unwrap();
    writer.end_element().unwrap();
    writer.end_element().unwrap();
    assert_eq!(
        writer.into_string().unwrap(),
        "<r>\n\t<a/>\n\t<b>\n\t\t<c/>\n\t</b>\n</r>"
    );
}

#[test]
fn raw_and_leaf_shapes_match_engine_contract() {
    let mut options = XmlWriterOptions::default();
    options.options.expand_empty = false;
    let mut writer = XmlWriter::with_buffer(&options).unwrap();
    writer.start_element(None, "a").unwrap();
    writer.text("").unwrap();
    writer.end_element().unwrap();
    assert_eq!(writer.into_string().unwrap(), "<a/>");

    let mut writer = XmlWriter::with_buffer(&options).unwrap();
    writer.start_element(None, "a").unwrap();
    writer.text("a&b<c>d'e\"f\rg").unwrap();
    writer.raw("<raw>").unwrap();
    writer.end_element().unwrap();
    assert_eq!(
        writer.into_string().unwrap(),
        "<a>a&amp;b&lt;c&gt;d'e\"f&#13;g<raw></a>"
    );

    let mut writer = XmlWriter::with_buffer(&options).unwrap();
    writer.start_element(None, "r").unwrap();
    writer.cdata("x]]>y").unwrap();
    writer.comment("c").unwrap();
    writer.pi("pi", Some("data")).unwrap();
    writer.pi("bare", None).unwrap();
    writer.processing_instruction("empty", "").unwrap();
    writer.end_element().unwrap();
    assert_eq!(
        writer.into_string().unwrap(),
        "<r><![CDATA[x]]]]><![CDATA[>y]]><!--c--><?pi data?><?bare?><?empty?></r>"
    );

    // text_bytes escapes bytes directly; raw accepts arbitrary bytes.
    let mut writer = XmlWriter::with_buffer(&options).unwrap();
    writer.start_element(None, "a").unwrap();
    writer.text_bytes(b"x&<y>").unwrap();
    writer.raw(b"\x00raw").unwrap();
    writer.end_element().unwrap();
    assert_eq!(
        writer.into_bytes().unwrap(),
        b"<a>x&amp;&lt;y&gt;\x00raw</a>"
    );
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
        let opts = XmlWriterOptions {
            options: SerializeOptions {
                line_ending: LineEnding::CrLf,
                ..SerializeOptions::default()
            },
            ..XmlWriterOptions::default()
        };
        let mut writer = XmlWriter::with_buffer(&opts).unwrap();
        for piece in input.as_bytes().chunks(chunk) {
            writer.raw(std::str::from_utf8(piece).unwrap()).unwrap();
        }
        assert_eq!(
            writer.into_string().unwrap(),
            expected,
            "chunk size {chunk}"
        );
    }

    let opts = XmlWriterOptions {
        options: SerializeOptions {
            line_ending: LineEnding::CrLf,
            ..SerializeOptions::default()
        },
        ..XmlWriterOptions::default()
    };
    let mut writer = XmlWriter::with_buffer(&opts).unwrap();
    writer.raw("x\r").unwrap();
    assert_eq!(writer.into_string().unwrap(), "x\r");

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
    let mut writer = XmlWriter::with_buffer(&XmlWriterOptions::default()).unwrap();
    assert!(matches!(
        writer.start_element(None, "1bad"),
        Err(XmlWriteError::Xml(Error::InvalidName(name))) if name == "1bad"
    ));
    assert!(matches!(
        writer.start_element(Some("p"), ""),
        Err(XmlWriteError::Xml(Error::InvalidName(_)))
    ));
    assert!(matches!(
        writer.start_element(Some("xmlns"), "a"),
        Err(XmlWriteError::Xml(Error::InvalidName(_)))
    ));
    assert!(matches!(
        writer.start_element_flags(None, "a", 2),
        Err(XmlWriteError::Xml(Error::InvalidContent(_)))
    ));
    assert!(matches!(
        writer.ns_decl(Some("xml"), "urn:bad"),
        Err(XmlWriteError::Xml(Error::InvalidContent(_)))
    ));
    assert!(matches!(
        writer.attribute("1bad", "1"),
        Err(XmlWriteError::Xml(Error::InvalidContent(_)))
    ));

    writer.start_element(None, "ok").unwrap();
    assert!(matches!(
        writer.attribute("1bad", "1"),
        Err(XmlWriteError::Xml(Error::InvalidName(_)))
    ));
    assert!(matches!(
        writer.attribute("x", "bad\u{1}value"),
        Err(XmlWriteError::Xml(Error::InvalidContent(_)))
    ));
    assert!(matches!(
        writer.ns_decl(Some("xml"), "urn:bad"),
        Err(XmlWriteError::Xml(Error::InvalidName(_)))
    ));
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

    let mut writer = XmlWriter::with_buffer(&XmlWriterOptions::default()).unwrap();
    assert!(matches!(
        writer.comment("a--b"),
        Err(XmlWriteError::Xml(Error::InvalidContent(_)))
    ));
    assert!(matches!(
        writer.comment("trailing-"),
        Err(XmlWriteError::Xml(Error::InvalidContent(_)))
    ));
    assert!(matches!(
        writer.pi("xml", Some("d")),
        Err(XmlWriteError::Xml(Error::InvalidContent(_)))
    ));
    assert!(matches!(
        writer.pi("pi", Some("a?>b")),
        Err(XmlWriteError::Xml(Error::InvalidContent(_)))
    ));
    assert!(matches!(
        writer.entity_reference("1bad"),
        Err(XmlWriteError::Xml(Error::InvalidName(_)))
    ));
    assert!(matches!(
        writer.end_element(),
        Err(XmlWriteError::Xml(Error::InvalidContent(_)))
    ));

    // Misuse aligned with the engine writer.
    let mut writer = XmlWriter::with_buffer(&XmlWriterOptions::default()).unwrap();
    assert!(writer.attribute("a", "1").is_err());
    assert!(writer.ns_decl(Some("p"), "urn:p").is_err());
    writer.start_element(None, "a").unwrap();
    writer.text("x").unwrap();
    assert!(writer.attribute("late", "1").is_err());
    assert!(writer.ns_decl(Some("p"), "urn:p").is_err());
    assert!(writer.declaration().is_err());
    assert!(writer.doctype("a", None, None, None).is_err());
    writer.end_element().unwrap();

    let mut writer = XmlWriter::with_buffer(&XmlWriterOptions::default()).unwrap();
    writer.start_document().unwrap();
    assert!(writer.start_document().is_err());

    // Options validation.
    assert!(matches!(
        XmlWriter::with_buffer(&XmlWriterOptions {
            xml_version: Some(String::new()),
            ..XmlWriterOptions::default()
        }),
        Err(XmlWriteError::Xml(Error::InvalidContent(_)))
    ));
    assert!(matches!(
        XmlWriter::with_buffer(&XmlWriterOptions {
            line_ending: Some("\r".into()),
            ..XmlWriterOptions::default()
        }),
        Err(XmlWriteError::Xml(Error::InvalidContent(_)))
    ));

    let mut writer = XmlWriter::with_buffer(&XmlWriterOptions::default()).unwrap();
    writer.start_element(None, "open").unwrap();
    assert!(matches!(
        writer.finish(),
        Err(XmlWriteError::Xml(Error::InvalidContent(message))) if message.contains("unclosed")
    ));
}

#[test]
fn auto_indentation_late_text_switches_inline_like_engine() {
    let opts = XmlWriterOptions::new(SerializeOptions {
        indent: Some(2),
        ..SerializeOptions::default()
    });
    let mut writer = XmlWriter::with_buffer(&opts).unwrap();
    writer.start_element(None, "r").unwrap();
    writer.start_element(None, "b").unwrap();
    writer.end_element().unwrap();
    // Engine behavior: already-emitted padding stays; the element switches
    // to inline from the late text onward and the close is not indented.
    writer.text("late").unwrap();
    writer.end_element().unwrap();
    assert_eq!(writer.into_string().unwrap(), "<r>\n  <b></b>late</r>");

    // Explicit mixed layout keeps the whole subtree inline.
    let mut writer = XmlWriter::with_buffer(&opts).unwrap();
    writer.start_element_mixed(None, "r").unwrap();
    writer.start_element(None, "b").unwrap();
    writer.end_element().unwrap();
    writer.text("late").unwrap();
    writer.end_element().unwrap();
    assert_eq!(writer.into_string().unwrap(), "<r><b></b>late</r>");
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
        &XmlWriterOptions::default(),
    )
    .unwrap();
    writer.start_element(None, "r").unwrap();
    writer.text("hello").unwrap();
    writer.end_element().unwrap();
    writer.flush().unwrap();
    let sink = writer.finish().unwrap();
    assert_eq!(sink.bytes, b"<r>hello</r>");
    assert!(sink.flushes >= 1, "finish flushes the destination");
    assert!(sink.writes >= 1);

    let big = "x".repeat(200_000);
    let mut writer =
        XmlWriter::new(FailingSink { remaining: 64 }, &XmlWriterOptions::default()).unwrap();
    writer.start_element(None, "r").unwrap();
    let error = writer.text(&big).unwrap_err();
    assert!(
        matches!(error, XmlWriteError::Io(_)),
        "expected IO error, got {error:?}"
    );

    let mut writer =
        XmlWriter::new(FailingSink { remaining: 0 }, &XmlWriterOptions::default()).unwrap();
    writer.start_element(None, "r").unwrap();
    writer.end_element().unwrap();
    assert!(matches!(writer.finish(), Err(XmlWriteError::Io(_))));
}

#[test]
fn backend_reports_reference_or_engine_contract() {
    let compact = XmlWriter::with_buffer(&XmlWriterOptions::default()).unwrap();
    assert!(matches!(compact.backend(), "reference" | "leptris"));
    let pretty = XmlWriter::with_buffer(&XmlWriterOptions::new(SerializeOptions {
        indent: Some(2),
        ..SerializeOptions::default()
    }))
    .unwrap();
    // Pretty layout stays on the Reference fallback either way.
    assert_eq!(pretty.backend(), "reference");
    // options() exposes the writer option block.
    assert_eq!(compact.options(), &XmlWriterOptions::default());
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

    let writer_options = XmlWriterOptions::new(SerializeOptions {
        expand_empty: false,
        ..SerializeOptions::default()
    });
    let mut writer = XmlWriter::with_buffer(&writer_options).unwrap();
    for _ in 0..20_000 {
        writer.start_element(None, "a").unwrap();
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

#[test]
fn empty_text_node_document_keeps_reference_shape() {
    let doc = Document::build(ElementSpec::new(QName::local("r")).text("")).unwrap();
    let opts = SerializeOptions {
        expand_empty: false,
        ..SerializeOptions::default()
    };
    assert_eq!(doc.to_xml_with(&opts).unwrap(), "<r></r>");
    assert_eq!(doc.to_xml_bytes(&opts).unwrap(), b"<r></r>");
    let mut sink = Vec::new();
    doc.write_xml_to(&mut sink, &opts).unwrap();
    assert_eq!(sink, b"<r></r>");
}
