use moxml::document::{Document, ParseConfig};

fn conformance_config() -> ParseConfig {
    ParseConfig {
        allow_doctype: true,
        allow_external_references: true,
        ..ParseConfig::default()
    }
}

fn parse_conformance(xml: &str) -> moxml::document::Result<Document> {
    Document::parse_with_config(xml.as_bytes(), &conformance_config())
}

#[test]
fn xml_declaration_version_rules() {
    assert!(Document::parse(b"<?xml version=\"1.0\"?><r/>").is_ok());
    assert!(Document::parse(b"<?xml version=\"1.1\"?><r/>").is_ok());
    assert!(Document::parse(b"<?xml version=\"42.88\"?><r/>").is_ok());
    assert!(Document::parse(b"<?xml version=\"_#1.0\"?><r/>").is_err());
    assert!(Document::parse(b"<?xml version=\"1.0 \"?><r/>").is_err());
    assert!(Document::parse(b"<?xml version=\"1.0?\"?><r/>").is_err());
    assert!(Document::parse(b"<?xmlversion='1.0'?><r/>").is_err());
}

#[test]
fn xml_11_whitespace_and_prefix_undeclaration() {
    let nel = "<?xml version=\"1.1\"\u{85}encoding=\"utf-8\"?><r/>";
    assert!(Document::parse(nel.as_bytes()).is_ok());
    let lsep = "<?xml version=\"1.1\"\u{2028}encoding=\"utf-8\"?><r/>";
    assert!(Document::parse(lsep.as_bytes()).is_ok());
    let attr_sep = "<?xml version=\"1.1\"?><r a=\"1\"\u{2028}b=\"2\"/>";
    assert!(Document::parse(attr_sep.as_bytes()).is_ok());
    let undeclare =
        "<?xml version=\"1.1\"?><r xmlns:a=\"urn:a\"><a:c xmlns:a=\"\"><a:d/></a:c></r>";
    assert!(Document::parse(undeclare.as_bytes()).is_err());
    let undeclare_valid = "<?xml version=\"1.1\"?><r xmlns:a=\"urn:a\"><c xmlns:a=\"\"><d xmlns:a=\"urn:other\" a:x=\"1\"/></c></r>";
    assert!(Document::parse(undeclare_valid.as_bytes()).is_ok());
}

#[test]
fn processing_instruction_target_requires_whitespace_before_data() {
    assert!(Document::parse(b"<?target??><r/>").is_err());
    assert!(Document::parse(b"<?target data?><r/>").is_ok());
    assert!(Document::parse(b"<!DOCTYPE r [<?bad+?>]><r/>").is_err());
    let nel = "<?xml version=\"1.1\"?><r/>";
    let _ = nel;
}

#[test]
fn entity_replacement_decoding_and_markup() {
    let valid_markup =
        parse_conformance("<!DOCTYPE r [<!ENTITY e \"<b>hi</b>\">]><r>&e;</r>").unwrap();
    assert!(valid_markup.to_xml().unwrap().contains("<r><b>hi</b></r>"));

    let numeric_markup =
        parse_conformance("<!DOCTYPE r [<!ENTITY e \"<e/&#62;\">]><r>&e;</r>").unwrap();
    assert!(numeric_markup.to_xml().unwrap().contains("<r><e"));

    let cdata =
        parse_conformance("<!DOCTYPE r [<!ENTITY e \"<![CDATA[&foo;]]>\">]><r>&e;</r>").unwrap();
    assert!(cdata.to_xml().unwrap().contains("<r><![CDATA[&foo;]]></r>"));

    assert!(parse_conformance("<!DOCTYPE r [<!ENTITY e \"&#60;foo>\">]><r>&e;</r>",).is_err());
    assert!(parse_conformance("<!DOCTYPE r [<!ENTITY e \"&#60;!--\">]><r>&e;--></r>",).is_err());
    assert!(parse_conformance("<!DOCTYPE r [<!ENTITY e \"&#38;\">]><r>&e;</r>",).is_err());
    assert!(parse_conformance("<!DOCTYPE r [<!ENTITY e \"&#38;#9\">]><r>&e;7;</r>",).is_err());
}

#[test]
fn xml_11_restricted_char_from_entity_value_is_allowed() {
    let doc =
        parse_conformance("<?xml version=\"1.1\"?><!DOCTYPE r [<!ENTITY e \"&#x0c;\">]><r>&e;</r>")
            .unwrap();
    assert_eq!(doc.text(doc.root()).unwrap(), "\u{c}");
}

#[test]
fn attribute_defaults_validate_entity_references() {
    assert!(parse_conformance("<!DOCTYPE r [<!ATTLIST r a CDATA \"&missing;\">]><r/>",).is_err());
    assert!(parse_conformance(
        "<!DOCTYPE r [<!ATTLIST r a CDATA \"&later;\"><!ENTITY later \"x\">]><r/>",
    )
    .is_err());
    assert!(parse_conformance(
        "<!DOCTYPE r [<!ENTITY a \"&b;\"><!ENTITY b \"&a;\"><!ATTLIST r x CDATA \"&a;\">]><r/>",
    )
    .is_err());
    assert!(parse_conformance(
        "<!DOCTYPE r [<!ENTITY ext SYSTEM \"x\"><!ATTLIST r a CDATA \"&ext;\">]><r/>",
    )
    .is_err());
    assert!(parse_conformance(
        "<!DOCTYPE r [<!ENTITY img SYSTEM \"x\" NDATA n><!ATTLIST r a CDATA \"&img;\">]><r/>",
    )
    .is_err());
    assert!(
        parse_conformance("<!DOCTYPE r [<!ENTITY e \"x\"><!ATTLIST r a CDATA \"&e;\">]><r/>",)
            .is_ok()
    );
}

#[test]
fn external_and_unparsed_entity_reference_rules() {
    let cfg = conformance_config();
    assert!(Document::parse_with_config(
        b"<!DOCTYPE r [<!ENTITY ext SYSTEM \"x.ent\">]><r a=\"&ext;\"/>",
        &cfg
    )
    .is_err());
    assert!(Document::parse_with_config(
        b"<!DOCTYPE r [<!ENTITY ext SYSTEM \"x.ent\"><!ENTITY indirect \"&ext;\">]><r a=\"&indirect;\"/>",
        &cfg
    )
    .is_err());
    assert!(Document::parse_with_config(
        b"<!DOCTYPE r [<!ENTITY img SYSTEM \"x.jpg\" NDATA jpg>]><r>&img;</r>",
        &cfg
    )
    .is_err());
    // Reference to an entity declared in an unread external subset stays opaque.
    let doc =
        Document::parse_with_config(b"<!DOCTYPE r SYSTEM \"r.dtd\"><r a=\"&internal;\"/>", &cfg)
            .unwrap();
    assert_eq!(doc.doctype().unwrap().system_id.as_deref(), Some("r.dtd"));
}

#[test]
fn dtd_declaration_name_and_content_model_rules() {
    assert!(parse_conformance("<!DOCTYPE r [<!ENTITY a:b \"x\">]><r/>").is_err());
    assert!(parse_conformance("<!DOCTYPE r [<!NOTATION a:b SYSTEM \"n\">]><r/>").is_err());
    assert!(parse_conformance("<!DOCTYPE r [<!ELEMENT r ((#PCDATA))>]><r/>").is_err());
    assert!(
        parse_conformance("<!DOCTYPE r [<!ELEMENT r (#PCDATA|e)*><!ELEMENT e EMPTY>]><r/>").is_ok()
    );
}

#[test]
fn dtd_tokenized_attribute_normalization_applies() {
    let duplicate_ns = "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ELEMENT foo ANY><!ATTLIST foo xmlns:a CDATA #IMPLIED xmlns:b NMTOKEN #IMPLIED><!ELEMENT bar ANY><!ATTLIST bar a:attr CDATA #IMPLIED b:attr CDATA #IMPLIED>]><foo xmlns:a=\"urn:xyzzy\" xmlns:b=\" urn:xyzzy \"><bar a:attr=\"1\" b:attr=\"2\"/></foo>";
    assert!(parse_conformance(duplicate_ns).is_err());
}

#[test]
fn external_parameter_entity_makes_unknown_entity_opaque() {
    let doc = parse_conformance(
        "<!DOCTYPE foo [<!ENTITY % pe SYSTEM \"p.ent\">%pe;%intpe;]><foo>&ent;</foo>",
    )
    .unwrap();
    assert_eq!(doc.text(doc.root()).unwrap(), "");
}
