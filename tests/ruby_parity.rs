#![cfg(feature = "crypto")]

use std::collections::HashMap;

use moxml::builder::Builder;
use moxml::document::{Document, EntityMode, LineEnding, ParseConfig, SerializeOptions};
use moxml::xpath::{evaluate, evaluate_from};

/// rand 0.8's `ThreadRng` bridged onto rand_core 0.10's `TryCryptoRng`
/// for rsa 0.10 key generation in the signature tests.
struct ThreadRng10(rand::rngs::ThreadRng);

impl rsa::rand_core::TryRng for ThreadRng10 {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(rand::RngCore::next_u32(&mut self.0))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(rand::RngCore::next_u64(&mut self.0))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        rand::RngCore::fill_bytes(&mut self.0, dst);
        Ok(())
    }
}

impl rsa::rand_core::TryCryptoRng for ThreadRng10 {}

#[test]
fn xpath_evaluates_and_maps_arena_nodes() {
    let doc = Document::parse(b"<root><a id=\"1\">one</a><a id=\"2\">two</a><b/></root>").unwrap();
    let value = evaluate(&doc, "//a", &HashMap::new()).unwrap();
    let nodes = value.node_ids();
    assert_eq!(nodes.len(), 2);
    assert_eq!(doc.node_name(nodes[0]).unwrap(), "a");
    assert_eq!(doc.text(nodes[0]).unwrap(), "one");
    let value = evaluate(&doc, "count(//a)", &HashMap::new()).unwrap();
    assert_eq!(value.to_number(), 2.0);
    let value = evaluate(&doc, "//a[@id='2']/text()", &HashMap::new()).unwrap();
    assert_eq!(value.to_string_value(), "two");
    let first = evaluate(&doc, "//a[1]", &HashMap::new())
        .unwrap()
        .node_ids()[0];
    let rel = evaluate_from(&doc, first, "string(.)", &HashMap::new()).unwrap();
    assert_eq!(rel.to_string_value(), "one");
}

#[test]
fn xpath_namespaces() {
    let doc = Document::parse(b"<r xmlns:x=\"urn:x\"><x:a>v</x:a></r>").unwrap();
    let mut ns = HashMap::new();
    ns.insert("p".to_string(), "urn:x".to_string());
    let value = evaluate(&doc, "//p:a", &ns).unwrap();
    assert_eq!(value.node_ids().len(), 1);
}

#[test]
fn entity_modes_and_declaration_doctype() {
    let src = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE r [<!ENTITY e \"X\">]>\n<r>a&e;b&amp;c</r>";
    let config = ParseConfig {
        allow_doctype: true,
        entity_mode: EntityMode::Expand,
        ..ParseConfig::default()
    };
    let doc = Document::parse_with_config(src, &config).unwrap();
    assert_eq!(doc.text(doc.root()).unwrap(), "aXb&c");
    assert_eq!(doc.declaration().unwrap().version, "1.0");
    assert_eq!(
        doc.declaration().unwrap().encoding.as_deref(),
        Some("UTF-8")
    );
    assert_eq!(doc.doctype().unwrap().name, "r");

    let config = ParseConfig {
        allow_doctype: true,
        entity_mode: EntityMode::Keep,
        ..ParseConfig::default()
    };
    let doc = Document::parse_with_config(src, &config).unwrap();
    let kinds: Vec<_> = doc.children(doc.root()).unwrap().into_iter().collect();
    assert!(kinds
        .iter()
        .any(|c| matches!(c, moxml::document::Child::EntityReference(n) if n == "e")));
    assert_eq!(doc.to_xml().unwrap(), "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE r [<!ENTITY e \"X\">]>\n<r>a&e;b&amp;c</r>");
}

#[test]
fn builder_and_fragment() {
    let mut b = Builder::new();
    b.declaration("1.0", Some("UTF-8"), None).unwrap();
    b.element("root", &[("v", "1")], |b| {
        b.namespace(Some("x"), "urn:x")?;
        b.element("x:item", &[], |b| {
            b.text("hi")?;
            b.comment("c")
        })?;
        b.entity_reference("nbsp")
    })
    .unwrap();
    let doc = b.into_document().unwrap();
    assert_eq!(
        doc.to_xml_with(&SerializeOptions { xml_declaration: true, ..Default::default() }).unwrap(),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<root xmlns:x=\"urn:x\" v=\"1\"><x:item>hi<!--c--></x:item>&nbsp;</root>"
    );

    let frag = Document::parse_fragment(b"<a/>text<b>z</b>").unwrap();
    assert_eq!(frag.len(), 3);
    assert_eq!(frag.to_xml().unwrap(), "<a></a>text<b>z</b>");
    let mut b = Builder::fragment();
    b.element("p", &[], |b| b.text("a")).unwrap();
    b.element("p", &[], |b| b.text("b")).unwrap();
    let frag = b.into_fragment().unwrap();
    assert_eq!(frag.to_xml().unwrap(), "<p>a</p><p>b</p>");
}

#[test]
fn serialization_line_endings_and_subtree() {
    let doc = Document::parse(b"<a><b>t</b></a>").unwrap();
    let out = doc
        .to_xml_with(&SerializeOptions {
            indent: Some(1),
            indent_text: Some("\t".into()),
            line_ending: LineEnding::CrLf,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(out, "<a>\r\n\t<b>t</b>\r\n</a>");
    let b = doc.first_child(doc.root()).unwrap().unwrap();
    assert_eq!(doc.to_xml_node(b).unwrap(), "<b>t</b>");
}

#[test]
fn css_selectors_translate_and_evaluate() {
    let doc = Document::parse(
        b"<root><div id=\"a\" class=\"one two\"><p>x</p><p>y</p></div><div class=\"two\"><span/></div></root>",
    )
    .unwrap();
    assert_eq!(moxml::css::to_xpath("div > p", true).unwrap(), "//div/p");
    assert_eq!(
        moxml::css::to_xpath("p + p", true).unwrap(),
        "//p/following-sibling::*[position() = 1 and name() = 'p']"
    );
    assert_eq!(doc.css("div p").unwrap().len(), 2);
    assert_eq!(doc.css("#a").unwrap().len(), 1);
    assert_eq!(doc.css(".two").unwrap().len(), 2);
    assert_eq!(doc.css("div[class~=two]:first-child").unwrap().len(), 1);
    assert_eq!(doc.css("p:nth-child(2)").unwrap().len(), 1);
    assert_eq!(doc.css("div:not(#a)").unwrap().len(), 1);
    let div = doc.at_css("#a").unwrap().unwrap();
    let ps = doc.css_from(div, "p").unwrap();
    assert_eq!(ps.len(), 2);
}

#[test]
fn c14n_subset_and_equivalence() {
    use moxml::c14n_extra::{
        canonicalize_subset as subset_canon, canonicalize_subset_nodes, equivalent, SubsetItem,
        SubsetOptions,
    };

    let doc = Document::parse(b"<a xml:lang=\"en\"><b id=\"1\"><c>t</c></b><d/></a>").unwrap();
    let opts = SubsetOptions::default();
    assert_eq!(
        subset_canon(&doc, "//b", &opts).unwrap(),
        "<b id=\"1\" xml:lang=\"en\"></b>"
    );
    assert_eq!(
        subset_canon(&doc, "//b | //c", &opts).unwrap(),
        "<b id=\"1\" xml:lang=\"en\"><c>t</c></b>"
    );
    assert_eq!(subset_canon(&doc, "//c/text()", &opts).unwrap(), "t");
    assert_eq!(subset_canon(&doc, "//missing", &opts).unwrap(), "");
    assert_eq!(subset_canon(&doc, "//@id", &opts).unwrap(), "");
    let doc2 = Document::parse(b"<a><b>t</b><d/></a>").unwrap();
    assert_eq!(subset_canon(&doc2, "//b", &opts).unwrap(), "<b>t</b>");
    let doc3 = Document::parse(b"<a><b><c>t</c></b></a>").unwrap();
    assert_eq!(subset_canon(&doc3, "//b", &opts).unwrap(), "<b></b>");

    let sig = Document::parse(
        b"<env><payload id=\"p1\">data &amp; more</payload><Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo><m xmlns=\"urn:m\">x</m></SignedInfo><Object>o</Object></Signature><tail/></env>",
    ).unwrap();
    let out = subset_canon(
        &sig,
        "//*[not(ancestor-or-self::*[local-name()=\"Signature\"])]",
        &opts,
    )
    .unwrap();
    assert!(out.starts_with("<env>"));
    assert!(out.contains("<tail></tail>"));
    assert!(!out.contains("Signature"));

    // comments
    let c = Document::parse(b"<a><!-- keep --><b><!-- in --><c/></b></a>").unwrap();
    let opts_c = SubsetOptions {
        with_comments: true,
        ..Default::default()
    };
    assert_eq!(
        subset_canon(&c, "//b | //comment()", &opts_c).unwrap(),
        "<!-- keep -->\n<b><!-- in --></b>"
    );
    assert_eq!(subset_canon(&c, "//b", &opts_c).unwrap(), "<b></b>");

    // equivalence
    let x = Document::parse(b"<root a=\"1\" b=\"2\"/>").unwrap();
    let y = Document::parse(b"<root b=\"2\" a=\"1\"/>").unwrap();
    assert!(equivalent(&x, &y).unwrap());

    // explicit subset
    let model_doc = Document::parse(b"<a xmlns=\"urn:a\" xmlns:p=\"urn:p\"><p:b/></a>").unwrap();
    let b = model_doc
        .at_xpath("//*[local-name()='b']", &HashMap::new())
        .unwrap()
        .unwrap();
    let out = canonicalize_subset_nodes(&model_doc, &[SubsetItem::Node(b)], &opts).unwrap();
    assert_eq!(out, "<p:b></p:b>");
}

#[test]
fn sax_reader_materializer_plan() {
    use moxml::reader::{Reader, TYPE_ELEMENT, TYPE_END_ELEMENT, TYPE_TEXT};
    use moxml::sax::{parse_events, SaxEvent};

    let xml = br#"<catalog xmlns="urn:c" xmlns:p="urn:p"><book id="b1" p:lang="en"><title>T</title><!--n--><?pi x?><![CDATA[raw]]></book></catalog>"#;
    let events = parse_events(xml).unwrap();
    assert!(matches!(events.first(), Some(SaxEvent::StartDocument)));
    assert!(matches!(events.last(), Some(SaxEvent::EndDocument)));
    let start = events
        .iter()
        .find_map(|e| match e {
            SaxEvent::StartElement {
                name,
                attributes,
                namespaces,
            } if name == "book" => Some((attributes, namespaces)),
            _ => None,
        })
        .unwrap();
    assert_eq!(start.0.len(), 2);
    let catalog_start = events
        .iter()
        .find_map(|e| match e {
            SaxEvent::StartElement {
                name, namespaces, ..
            } if name == "catalog" => Some(namespaces),
            _ => None,
        })
        .unwrap();
    assert_eq!(catalog_start.len(), 2);

    let mut reader = Reader::new(xml).unwrap();
    let mut seen = Vec::new();
    while reader.read() {
        if let Some(t) = reader.node_type() {
            seen.push((t, reader.name().map(|s| s.to_string()), reader.node_depth()));
        }
        if reader.element() && reader.name() == Some("book") {
            assert_eq!(reader.attribute("id").as_deref(), Some("b1"));
            assert_eq!(reader.attribute("lang").as_deref(), Some("en"));
            assert!(reader.outer_xml().unwrap().contains("T"));
        }
        if reader.element() && reader.name() == Some("title") {
            assert!(!reader.empty_element());
        }
    }
    assert!(seen
        .iter()
        .any(|(t, n, _)| *t == TYPE_ELEMENT && n.as_deref() == Some("catalog")));
    assert!(seen.iter().any(|(t, _, _)| *t == TYPE_TEXT));
    assert!(seen.iter().any(|(t, _, _)| *t == TYPE_END_ELEMENT));

    let doc = Document::parse(xml).unwrap();
    let records = doc.materialize().unwrap();
    let book = records
        .iter()
        .find(|r| r.qname.as_deref() == Some("book"))
        .unwrap();
    assert_eq!(book.namespace_uri.as_deref(), Some("urn:c"));
    assert_eq!(book.kind.as_str(), "element");
    assert!(book
        .attributes
        .iter()
        .any(|a| a.name == "lang" && a.value == "en" && a.prefix.as_deref() == Some("p")));
    assert_eq!(records.last().unwrap().kind.as_str(), "element");

    use moxml::plan::{Plan, StructPlan};
    #[derive(Debug, PartialEq)]
    enum PV {
        Catalog(Vec<PV>),
        Record(String, Vec<PV>),
        Field(String, Option<String>),
    }
    let plan: Plan<PV> = Plan::new()
        .on("catalog", |_, _, kids| PV::Catalog(kids))
        .on("record", |attrs, _, kids| {
            PV::Record(attrs["id"].clone(), kids)
        })
        .on("field", |attrs, text, _| {
            PV::Field(attrs["name"].clone(), text.map(str::to_string))
        });
    let out = plan
        .parse(b"<catalog><record id=\"r0\"><field name=\"f0\">v</field></record></catalog>")
        .unwrap();
    assert_eq!(
        out,
        vec![PV::Catalog(vec![PV::Record(
            "r0".into(),
            vec![PV::Field("f0".into(), Some("v".into()))]
        )])]
    );

    let sp: StructPlan<PV> = StructPlan::new()
        .element("catalog", |_, _, kids| PV::Catalog(kids))
        .element("record", |attrs, _, kids| {
            PV::Record(attrs["id"].clone(), kids)
        })
        .element("field", |attrs, text, _| {
            PV::Field(attrs["name"].clone(), text.map(str::to_string))
        });
    let rows = sp
        .parse(b"<catalog><record id=\"r1\"><field name=\"f1\">x</field></record></catalog>")
        .unwrap();
    assert_eq!(
        rows,
        vec![PV::Catalog(vec![PV::Record(
            "r1".into(),
            vec![PV::Field("f1".into(), Some("x".into()))]
        )])]
    );
}

#[test]
fn relaxng_and_xslt() {
    use moxml::relaxng::Schema;
    use moxml::xslt::Stylesheet;

    let schema = Schema::compile(
        r#"
<element name="note" xmlns="http://relaxng.org/ns/structure/1.0">
  <element name="to"><text/></element>
  <element name="body"><text/></element>
</element>"#,
    )
    .unwrap();
    let good = Document::parse(b"<note><to>Tove</to><body>Hi</body></note>").unwrap();
    assert!(schema.valid(&good).unwrap());
    assert!(schema.validate_errors(&good).unwrap().is_empty());
    let bad = Document::parse(b"<note><to>Tove</to></note>").unwrap();
    assert!(!schema.valid(&bad).unwrap());
    assert!(!schema.validate_errors(&bad).unwrap().is_empty());

    let sheet = Stylesheet::compile(
        r#"
<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="1.0">
  <xsl:template match="/">
    <out><xsl:value-of select="count(//i)"/></out>
  </xsl:template>
</xsl:stylesheet>"#,
    )
    .unwrap();
    let doc = Document::parse(b"<r><i/><i/><i/></r>").unwrap();
    assert!(sheet
        .apply_to_string(&doc)
        .unwrap()
        .contains("<out>3</out>"));
    let result = sheet.apply_to(&doc).unwrap();
    assert_eq!(result.text(result.root()).unwrap(), "3");
}

#[test]
fn xml_signature_hmac_roundtrip() {
    use moxml::signature::{serialize_signature, sign_and_attach, verify, Key, SignOptions};
    let mut doc = Document::parse(b"<doc><greeting>Hello, World!</greeting></doc>").unwrap();
    let key = Key::hmac("shared-secret");
    let opts = SignOptions::default()
        .signature_method("http://www.w3.org/2001/04/xmldsig-more#hmac-sha256")
        .canonicalization_method("http://www.w3.org/2001/10/xml-exc-c14n#")
        .digest_method("http://www.w3.org/2001/04/xmlenc#sha256")
        .transforms(vec![
            "http://www.w3.org/2000/09/xmldsig#enveloped-signature".into(),
        ]);
    let sig = sign_and_attach(&mut doc, &key, &opts).unwrap();
    assert!(sig.signature_value.as_ref().unwrap().value.is_some());
    let xml = doc.to_xml().unwrap();
    assert!(xml.contains("ds:Signature") || xml.contains("Signature"));
    let result = verify(&doc, Some(&key)).unwrap();
    assert!(result.is_valid(), "verify failed: {result:?}");
    assert_eq!(result.signature_count(), 1);
    let wrong = Key::hmac("wrong-secret");
    let bad = verify(&doc, Some(&wrong)).unwrap();
    assert!(!bad.is_valid());

    // tamper payload
    let greeting = doc
        .at_xpath("//greeting", &HashMap::new())
        .unwrap()
        .unwrap();
    doc.set_content(greeting, "Goodbye").unwrap();
    let tampered = verify(&doc, Some(&key)).unwrap();
    assert!(!tampered.is_valid());
    assert!(tampered.results[0].signature_valid());
    assert!(!tampered.results[0].references[0].is_valid());

    // serialization path: standalone signature doc import
    let mut doc2 = Document::parse(b"<doc><greeting>Hello, World!</greeting></doc>").unwrap();
    let sig2 = moxml::signature::sign(&doc2, &key, &opts).unwrap();
    let sig_doc = serialize_signature(&sig2).unwrap();
    let root = doc2.root();
    let imported = doc2.import_node(&sig_doc, sig_doc.root()).unwrap();
    doc2.append_child(root, imported).unwrap();
    assert!(verify(&doc2, Some(&key)).unwrap().is_valid());
}

#[test]
fn xml_signature_rsa_roundtrip() {
    use moxml::signature::{sign_and_attach, verify, Key, SignOptions};
    let mut rng = ThreadRng10(rand::thread_rng());
    let private = rsa::PrivateKey::new(&mut rng, 1024).unwrap();
    use rsa::pkcs8::EncodePrivateKey;
    let der = private.to_pkcs8_der().unwrap();
    let key = Key::rsa_private_der(der.as_bytes()).unwrap();
    let mut doc = Document::parse(b"<doc><greeting>Hello, RSA!</greeting></doc>").unwrap();
    let opts = SignOptions::default()
        .signature_method("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")
        .digest_method("http://www.w3.org/2001/04/xmlenc#sha256")
        .canonicalization_method("http://www.w3.org/2001/10/xml-exc-c14n#")
        .transforms(vec![
            "http://www.w3.org/2000/09/xmldsig#enveloped-signature".into(),
        ]);
    sign_and_attach(&mut doc, &key, &opts).unwrap();
    let result = verify(&doc, Some(&key)).unwrap();
    assert!(result.is_valid(), "RSA verify failed: {result:?}");
}

#[test]
fn html_fragment_parsing_and_serialization() {
    let frag = Document::parse_html_fragment(b"<p>Hello</p><br><span>x</span>").unwrap();
    assert!(frag.size() >= 2);
    let html = frag.to_html().unwrap();
    assert!(html.contains("<p>Hello</p>"), "{html}");
    assert!(html.contains("<br>"), "{html}");
    assert!(html.contains("<span>x</span>"), "{html}");
}

#[test]
fn xpath_helpers_iterparse_xml_utils_emitter() {
    use moxml::reader::{iterparse, iterparse_collect, IterparseMode};
    use moxml::xml_emitter;
    use moxml::xml_utils;
    assert!(moxml::xpath::namespace_axis_expression("//namespace::*"));
    assert!(moxml::xpath::xpath20_function_expression(
        "ends-with('a','a')"
    ));
    assert!(!moxml::xpath::xpath20_function_expression("count(//a)"));
    let xml = b"<a><b><c/></b><d/></a>";
    let top = iterparse_collect(xml, IterparseMode::TopLevel).unwrap();
    assert_eq!(
        top.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
        vec!["b", "d"]
    );
    let full = iterparse_collect(xml, IterparseMode::FullDocument).unwrap();
    assert_eq!(
        full.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
        vec!["c", "b", "d", "a"]
    );
    let mut seen = Vec::new();
    iterparse(xml, IterparseMode::FullDocument, |_, id| seen.push(id)).unwrap();
    assert_eq!(seen.len(), 4);

    assert_eq!(xml_emitter::escape_text("a & <b>"), "a &amp; &lt;b&gt;");
    assert_eq!(
        xml_emitter::escape_attribute("a \"&<\""),
        "a &quot;&amp;&lt;&quot;"
    );
    assert_eq!(xml_emitter::cdata("a]]>b"), "<![CDATA[a]]]]><![CDATA[>b]]>");
    assert_eq!(
        xml_emitter::declaration_xml("1.0", Some("UTF-8"), None),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
    );
    assert!(xml_utils::validate_element_name("a:b").is_ok());
    assert!(xml_utils::validate_element_name("1bad").is_err());
    assert!(xml_utils::validate_comment_content("a--b").is_err());
    assert!(xml_utils::validate_declaration_standalone(Some("maybe")).is_err());
    assert!(xml_utils::validate_uri("urn:x", false).is_ok());
}

#[test]
fn xsd_file_and_set_and_xslt_params() {
    use moxml::xsd::Schema;
    use moxml::xslt::Stylesheet;
    let dir = std::env::temp_dir().join(format!("moxml-rs-xsd-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let schema_path = dir.join("note.xsd");
    std::fs::write(&schema_path, r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
      <xs:element name="note" type="t_note"/>
      <xs:complexType name="t_note"><xs:sequence><xs:element name="to" type="xs:string"/></xs:sequence></xs:complexType>
    </xs:schema>"#).unwrap();
    let schema = Schema::compile_file(&schema_path).unwrap();
    let good = Document::parse(b"<note><to>Tove</to></note>").unwrap();
    let bad = Document::parse(b"<note><bad/></note>").unwrap();
    assert!(schema.is_valid(&good), "{:?}", schema.validate(&good));
    assert!(!schema.is_valid(&bad));

    let schema2 = Schema::compile_set(&[&schema_path]).unwrap();
    assert!(schema2.is_valid(&good));
    assert!(!schema2.is_valid(&bad));

    let sheet = Stylesheet::compile(
        r#"
<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="1.0">
  <xsl:param name="x" select="'default'"/>
  <xsl:template match="/"><out><xsl:value-of select="$x"/></out></xsl:template>
</xsl:stylesheet>"#,
    )
    .unwrap();
    let doc = Document::parse(b"<r/>").unwrap();
    let mut params = HashMap::new();
    params.insert("x".to_string(), "hi".to_string());
    let out = sheet.apply_to_string_with_params(&doc, &params).unwrap();
    assert!(out.contains("<out>hi</out>"), "{out}");
    let _ = std::fs::remove_file(&schema_path);
    let _ = std::fs::remove_dir(&dir);
}

#[test]
fn xml_signature_ecdsa_roundtrip() {
    use moxml::signature::{sign_and_attach, verify, EcdsaCurve, Key, SignOptions};
    for (curve, bytes) in [
        (
            EcdsaCurve::P256,
            vec![0u8; 31].into_iter().chain([2u8]).collect::<Vec<_>>(),
        ),
        (
            EcdsaCurve::P384,
            vec![0u8; 47].into_iter().chain([2u8]).collect::<Vec<_>>(),
        ),
        (
            EcdsaCurve::P521,
            vec![0u8; 65].into_iter().chain([2u8]).collect::<Vec<_>>(),
        ),
    ] {
        let key = Key::ecdsa_private_bytes(curve, &bytes).unwrap();
        let method = match curve {
            EcdsaCurve::P256 | EcdsaCurve::P384 | EcdsaCurve::P521 => {
                "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
            }
        };
        let mut doc = Document::parse(b"<doc><greeting>Hello</greeting></doc>").unwrap();
        let opts = SignOptions::default()
            .signature_method(method)
            .digest_method("http://www.w3.org/2001/04/xmlenc#sha256");
        let sig =
            sign_and_attach(&mut doc, &key, &opts).unwrap_or_else(|e| panic!("{curve:?}: {e}"));
        assert!(sig.signature_value.as_ref().unwrap().value.is_some());
        let result = verify(&doc, Some(&key)).unwrap();
        assert!(result.is_valid(), "{curve:?} failed: {result:?}");
    }
}

#[test]
fn xml_signature_dsa_and_keyvalue_extraction() {
    use moxml::signature::{
        sign_and_attach, verify, Key, KeyInfo, KeyValue, RsaKeyValue, SignOptions,
    };
    #[allow(deprecated)]
    let components = dsa::Components::generate(&mut rand::thread_rng(), dsa::KeySize::DSA_1024_160);
    let x = dsa::BigUint::from(12345u32);
    let verifying = dsa::VerifyingKey::from_components(components.clone(), {
        let g = components.g();
        g.modpow(&x, components.p())
    })
    .unwrap();
    let p = components.p().to_bytes_be();
    let q = components.q().to_bytes_be();
    let g = components.g().to_bytes_be();
    let y = verifying.y().to_bytes_be();
    let xb = x.to_bytes_be();
    let key = Key::dsa_private_components(&p, &q, &g, &y, &xb).unwrap();
    let mut doc = Document::parse(b"<doc><greeting>Hello</greeting></doc>").unwrap();
    let opts = SignOptions::default()
        .signature_method("http://www.w3.org/2000/09/xmldsig#dsa-sha1")
        .digest_method("http://www.w3.org/2001/04/xmlenc#sha256");
    sign_and_attach(&mut doc, &key, &opts).unwrap_or_else(|e| panic!("DSA sign failed: {e}"));
    let result = verify(&doc, Some(&key)).unwrap();
    assert!(result.is_valid(), "DSA verify failed: {result:?}");

    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    use rsa::traits::PublicKeyParts;
    let private = rsa::PrivateKey::new(&mut ThreadRng10(rand::thread_rng()), 1024).unwrap();
    use rsa::pkcs8::EncodePrivateKey;
    let der = private.to_pkcs8_der().unwrap();
    let key = Key::rsa_private_der(der.as_bytes()).unwrap();
    let public = rsa::PublicKey::from(&private);
    let n = public.n().to_be_bytes_trimmed_vartime();
    let e = public.e().to_be_bytes_trimmed_vartime();
    let key_info = KeyInfo {
        key_name: None,
        id: None,
        key_value: Some(KeyValue {
            rsa_key_value: Some(RsaKeyValue {
                modulus: Some(B64.encode(n)),
                exponent: Some(B64.encode(e)),
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    let mut doc = Document::parse(b"<doc><greeting>Hello</greeting></doc>").unwrap();
    let opts = SignOptions::default()
        .signature_method("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")
        .digest_method("http://www.w3.org/2001/04/xmlenc#sha256")
        .key_info(key_info);
    sign_and_attach(&mut doc, &key, &opts).unwrap();
    let result = verify(&doc, None).unwrap();
    assert!(result.is_valid(), "KeyValue verify failed: {result:?}");
}
