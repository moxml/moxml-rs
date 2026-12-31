use moxml::document::{Document, ParseConfig};

#[test]
fn external_subset_is_rejected_by_default_and_accepted_only_on_opt_in() {
    let src = b"<!DOCTYPE r SYSTEM \"r.dtd\"><r>&e;</r>";
    let safe = ParseConfig {
        allow_doctype: true,
        ..ParseConfig::default()
    };
    assert!(Document::parse_with_config(src, &safe).is_err());

    let non_validating = ParseConfig {
        allow_doctype: true,
        allow_external_references: true,
        ..ParseConfig::default()
    };
    let doc = Document::parse_with_config(src, &non_validating).unwrap();
    assert_eq!(doc.doctype().unwrap().system_id.as_deref(), Some("r.dtd"));
    // The undeclared reference may live in the external subset; it is
    // treated as an opaque external entity, never loaded.
    assert_eq!(doc.text(doc.root()).unwrap(), "");
}

#[test]
fn external_general_entity_declarations_are_opaque_and_attrs_stay_forbidden() {
    let src = b"<!DOCTYPE r [<!ENTITY ext SYSTEM \"x.ent\">]><r>a&ext;b</r>";
    let safe = ParseConfig {
        allow_doctype: true,
        ..ParseConfig::default()
    };
    assert!(Document::parse_with_config(src, &safe).is_err());

    let non_validating = ParseConfig {
        allow_doctype: true,
        allow_external_references: true,
        ..ParseConfig::default()
    };
    let doc = Document::parse_with_config(src, &non_validating).unwrap();
    assert_eq!(doc.text(doc.root()).unwrap(), "ab");

    let attr = b"<!DOCTYPE r [<!ENTITY ext SYSTEM \"x.ent\">]><r a=\"&ext;\"/>";
    assert!(Document::parse_with_config(attr, &non_validating).is_err());
}

#[test]
fn internal_subset_entities_still_expand_in_opt_in_mode() {
    let src = b"<!DOCTYPE r [<!ENTITY e \"X\">]><r>&e;</r>";
    let config = ParseConfig {
        allow_doctype: true,
        allow_external_references: true,
        ..ParseConfig::default()
    };
    let doc = Document::parse_with_config(src, &config).unwrap();
    assert_eq!(doc.text(doc.root()).unwrap(), "X");
}

#[test]
fn xml_11_character_reference_and_literal_rules() {
    let doc = Document::parse(b"<?xml version=\"1.1\"?><r>&#x1;&#x7F;</r>").unwrap();
    assert_eq!(doc.declaration().unwrap().version, "1.1");
    assert!(Document::parse(b"<?xml version=\"1.0\"?><r>&#x1;</r>").is_err());
    assert!(Document::parse(b"<?xml version=\"1.1\"?><r>\x7F</r>").is_err());
}

#[test]
fn xml_1_0_name_ranges_reject_non_name_unicode() {
    assert!(Document::parse("<r><\u{00D7}/></r>".as_bytes()).is_err());
    assert!(Document::parse("<r><a\u{00B7}b/></r>".as_bytes()).is_ok());
    assert!(Document::parse("<r><0node/></r>".as_bytes()).is_err());
}
