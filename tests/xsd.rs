use moxml::document::Document;
use moxml::xsd::{compile_xsd, Schema};

const NOTE_SCHEMA: &str = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:element name="note" type="t_note"/>
  <xs:complexType name="t_note">
    <xs:sequence>
      <xs:element name="to" type="t_string"/>
    </xs:sequence>
  </xs:complexType>
  <xs:simpleType name="t_string">
    <xs:restriction base="xs:string"/>
  </xs:simpleType>
</xs:schema>"#;

#[test]
fn compiles_and_validates_named_types() {
    let schema = Schema::compile(NOTE_SCHEMA).unwrap();
    assert!(schema.is_valid(&Document::parse(b"<note><to>You</to></note>").unwrap()));
    assert!(!schema.is_valid(&Document::parse(b"<note><wrong/></note>").unwrap()));
    assert!(schema.valid(&Document::parse(b"<note><to>x</to></note>").unwrap()));
    assert!(schema
        .validate_xml("<note><to>x</to></note>")
        .unwrap()
        .is_empty());
    assert!(!schema
        .validate_xml("<note><wrong/></note>")
        .unwrap()
        .is_empty());
}

#[test]
fn checked_tree_building_and_text_content_validate() {
    use moxml::document::{ElementSpec, QName};
    let schema = compile_xsd(NOTE_SCHEMA).unwrap();
    let doc = Document::build(
        ElementSpec::new(QName::local("note"))
            .child(ElementSpec::new(QName::local("to")).text("A")),
    )
    .unwrap();
    assert!(schema.is_valid(&doc));
}

#[test]
fn lexical_and_content_failures_produce_errors() {
    let schema = compile_xsd(
        r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
             <xs:element name="n" type="xs:int"/>
           </xs:schema>"#,
    )
    .unwrap();
    let good = Document::parse(b"<n>42</n>").unwrap();
    assert!(schema.is_valid(&good));
    let bad = Document::parse(b"<n>not-an-int</n>").unwrap();
    let errors = schema.validate(&bad);
    assert!(!errors.is_empty());
    assert!(errors[0].to_string().contains("xs:int"));
}

#[test]
fn compile_rejects_non_schema_roots() {
    assert!(Schema::compile("<root/>").is_err());
    assert!(Schema::compile("<r").is_err());
}

#[test]
fn xsi_nil_requires_nillable_declaration_and_empty_content() {
    let schema = compile_xsd(
        r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
             <xs:element name="v" type="xs:int" nillable="true"/>
             <xs:element name="w" type="xs:int"/>
           </xs:schema>"#,
    )
    .unwrap();
    let nil = Document::parse(
        b"<v xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xsi:nil=\"true\"/>",
    )
    .unwrap();
    assert!(schema.is_valid(&nil));
    let not_nillable = Document::parse(
        b"<w xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xsi:nil=\"true\"/>",
    )
    .unwrap();
    assert!(!schema.is_valid(&not_nillable));
    let non_empty = Document::parse(
        b"<v xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xsi:nil=\"true\">1</v>",
    )
    .unwrap();
    assert!(!schema.is_valid(&non_empty));
}

#[test]
fn schema_exposes_version_declarations_and_simple_valid() {
    let schema = Schema::compile(NOTE_SCHEMA).unwrap();
    assert_eq!(schema.version(), "1.0");
    assert!(schema.declarations() >= 3);
    assert!(schema.simple_valid("t_string", "abc"));
    assert!(schema.simple_valid("xs:integer", "3"));
    assert!(!schema.simple_valid("xs:integer", "x"));
    assert!(moxml::xsd::builtin_valid("xs:boolean", "true").unwrap());
    assert!(moxml::xsd::supported());

    let schema_11 = Schema::compile(
        r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:vc="http://www.w3.org/2007/XMLSchema-versioning" vc:minVersion="1.1"><xs:element name="a" type="xs:string"/></xs:schema>"#,
    )
    .unwrap();
    assert_eq!(schema_11.version(), "1.1");
}
