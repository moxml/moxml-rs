use moxml::document::{Document, ParseConfig};

fn parse_with_dtd(xml: &str) -> moxml::document::Result<Document> {
    let config = ParseConfig {
        allow_doctype: true,
        allow_external_references: true,
        ..ParseConfig::default()
    };
    Document::parse_with_config(xml.as_bytes(), &config)
}

fn ok(xml: &str) {
    parse_with_dtd(xml).unwrap_or_else(|e| panic!("expected accept: {e}\n{xml}"));
}

fn reject(xml: &str) {
    assert!(parse_with_dtd(xml).is_err(), "expected reject:\n{xml}");
}

#[test]
fn element_content_models() {
    ok(r#"<!DOCTYPE r [<!ELEMENT r EMPTY>]><r/>"#);
    ok(r#"<!DOCTYPE r [<!ELEMENT r ANY>]><r/>"#);
    ok(r#"<!DOCTYPE r [<!ELEMENT r (#PCDATA)>]><r>x</r>"#);
    ok(r#"<!DOCTYPE r [<!ELEMENT r (#PCDATA)*>]><r>x</r>"#);
    ok(r#"<!DOCTYPE r [<!ELEMENT r (#PCDATA|a|b)*>]><r>x</r>"#);
    ok(r#"<!DOCTYPE r [<!ELEMENT r (a,b?,(c|d)+)*>]><r/>"#);
    ok(r#"<!DOCTYPE r [<!ELEMENT r (a)>]><r/>"#);
    reject(r#"<!DOCTYPE r [<!ELEMENT r ((r) ?)>]><r/>"#);
    reject(r#"<!DOCTYPE r [<!ELEMENT r ((r) *)>]><r/>"#);
    reject(r#"<!DOCTYPE r [<!ELEMENT r (r +)>]><r/>"#);
    reject(r#"<!DOCTYPE r [<!ELEMENT r (foo, bar? foo)>]><r/>"#);
    reject(r#"<!DOCTYPE r [<!ELEMENT r (foo, bar? | foo)>]><r/>"#);
    reject(r#"<!DOCTYPE r [<!ELEMENT r (a|b,c)>]><r/>"#);
    reject(r#"<!DOCTYPE r [<!ELEMENT r (a,) >]><r/>"#);
    reject(r#"<!DOCTYPE r [<!ELEMENT r (a|)>]><r/>"#);
}

#[test]
fn attlist_types_and_defaults() {
    ok(r#"<!DOCTYPE r [<!ELEMENT r EMPTY><!ATTLIST r a CDATA #IMPLIED>]><r/>"#);
    ok(r#"<!DOCTYPE r [<!ELEMENT r EMPTY><!ATTLIST r a ID #REQUIRED>]><r/>"#);
    ok(r#"<!DOCTYPE r [<!ELEMENT r EMPTY><!ATTLIST r a IDREF #REQUIRED>]><r/>"#);
    ok(r#"<!DOCTYPE r [<!ELEMENT r EMPTY><!ATTLIST r a IDREFS #REQUIRED>]><r/>"#);
    ok(r#"<!DOCTYPE r [<!ELEMENT r EMPTY><!ATTLIST r a ENTITY #IMPLIED>]><r/>"#);
    ok(r#"<!DOCTYPE r [<!ELEMENT r EMPTY><!ATTLIST r a ENTITIES #IMPLIED>]><r/>"#);
    ok(r#"<!DOCTYPE r [<!ELEMENT r EMPTY><!ATTLIST r a NMTOKEN #IMPLIED>]><r/>"#);
    ok(r#"<!DOCTYPE r [<!ELEMENT r EMPTY><!ATTLIST r a NMTOKENS #IMPLIED>]><r/>"#);
    ok(r#"<!DOCTYPE r [<!ELEMENT r EMPTY><!ATTLIST r a NOTATION (n1|n2) #IMPLIED>]><r/>"#);
    ok(r#"<!DOCTYPE r [<!ELEMENT r EMPTY><!ATTLIST r a (one|two|3) "one">]><r/>"#);
    ok(r#"<!DOCTYPE r [<!ELEMENT r EMPTY><!ATTLIST r a CDATA #FIXED "v">]><r/>"#);
    reject(r#"<!DOCTYPE r [<!ELEMENT r EMPTY><!ATTLIST r a NUTOKEN "1">]><r/>"#);
    reject(r#"<!DOCTYPE r [<!ELEMENT r EMPTY><!ATTLIST r a NUTOKENS "1 2 3">]><r/>"#);
    reject(r#"<!DOCTYPE r [<!ELEMENT r EMPTY><!ATTLIST r a (a,b,c) "a">]><r/>"#);
    reject(r#"<!DOCTYPE r [<!ELEMENT r EMPTY><!ATTLIST r a NUMBER "1">]><r/>"#);
    reject(r#"<!DOCTYPE r [<!ELEMENT r EMPTY><!ATTLIST r a NUMBERS "1 2 3 4">]><r/>"#);
    reject(r#"<!DOCTYPE r [<!ELEMENT r EMPTY><!ATTLIST r a NAME "Elvis">]><r/>"#);
    reject(r#"<!DOCTYPE r [<!ELEMENT r EMPTY><!ATTLIST r a NAMES "The King">]><r/>"#);
    reject(r#"<!DOCTYPE r [<!ELEMENT r EMPTY><!ATTLIST r a CDATA #CURRENT>]><r/>"#);
    reject(r#"<!DOCTYPE r [<!ELEMENT r EMPTY><!ATTLIST r a CDATA #CONREF>]><r/>"#);
}

#[test]
fn parameter_entities_and_entities() {
    // XML 1.0 Appendix D example 2: nested internal parameter entities
    // (with numeric character references deferring the percent sign).
    ok(
        "<?xml version='1.0'?>\n<!DOCTYPE test [\n<!ELEMENT test (#PCDATA) >\n\
         <!ENTITY % xx '&#37;zz;'>\n\
         <!ENTITY % zz '&#60;!ENTITY tricky \"error-prone\" >' >\n%xx;\n]>\n\
         <test>This sample shows a &tricky; method.</test>",
    );
    ok(r#"<!DOCTYPE doc [<!ENTITY % e "<!ELEMENT doc (#PCDATA)>">%e;]><doc></doc>"#);
    reject(r#"<!DOCTYPE doc [<!ENTITY % e "<!ELEMENT doc (#PCDATA)>"> % e ;]><doc></doc>"#);
    reject(r#"<!DOCTYPE doc [<!ENTITY % e "<!ELEMENT doc (#PCDATA)>"> %e ;]><doc></doc>"#);
    reject(r#"<!DOCTYPE doc [<!ENTITY % e ""><!ENTITY foo "%e;">]><doc/>"#);
    reject(r#"<!DOCTYPE doc [<!ENTITY % e1 ""><!ENTITY % e2 "%e1;">]><doc/>"#);
    reject(r#"<!DOCTYPE doc [<!ENTITY % e ""><!ELEMENT doc (%e;)>]><doc/>"#);
    reject(r#"<!DOCTYPE doc [<!ENTITY % e "&">]><doc/>"#);
    reject(
        r#"<!DOCTYPE doc [<!ENTITY foo PUBLIC -//BadCorp//DTD-foo-1.0//EN "elvis.ent">]><doc/>"#,
    );
    reject(r#"<!DOCTYPE doc [<!ENTITY foo SYSTEM elvis.ent>]><doc/>"#);
    reject(r#"<!DOCTYPE doc [<!ENTITY % foo SYSTEM "foo.xml" NDATA bar>]><doc/>"#);
    ok(r#"<!DOCTYPE doc [<!ENTITY % e SYSTEM "e.dtd"><!ELEMENT doc (#PCDATA)>]><doc></doc>"#);
    ok(
        r#"<!DOCTYPE doc [<!ENTITY % e SYSTEM "foo.xml"><!NOTATION n SYSTEM "n"><!ELEMENT doc (#PCDATA)>%e;]><doc></doc>"#,
    );
    // External general entity declaration + opaque reference stays safe.
    ok(r#"<!DOCTYPE doc [<!ENTITY x SYSTEM "x.ent">]><doc>&x;</doc>"#);
}

#[test]
fn notation_and_subset_misc() {
    ok(r#"<!DOCTYPE r [<!NOTATION n SYSTEM "n"><!ELEMENT r EMPTY>]><r/>"#);
    ok(r#"<!DOCTYPE r [<!NOTATION n PUBLIC "pub id" "n"><!ELEMENT r EMPTY>]><r/>"#);
    reject(r#"<!DOCTYPE r [<!NOTATION n "n">]><r/>"#);
    reject(r#"<!DOCTYPE r [<!FOO bar>]><r/>"#);
    ok(r#"<!DOCTYPE r [<!-- comment --><?pi data?><!ELEMENT r EMPTY>]><r/>"#);
    reject(r#"<!DOCTYPE r [<!ELEMENT r EMPTY><!-- a--b -->]><r/>"#);
}
