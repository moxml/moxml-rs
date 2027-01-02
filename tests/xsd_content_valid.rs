//! XSD content-model checks (`Schema::content_valid`), mirroring
//! moxml-ruby's `XSD::Schema#content_valid?`: sequence/choice/all with
//! occurrence windows and `xs:any` wildcards, plus the engine's
//! unknown-element (`None`) contract. Exercised through both the
//! structural (string-compiled) and native engine (file-compiled)
//! paths.

use std::path::PathBuf;

use moxml::xsd::Schema;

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

const RICH_SCHEMA: &str = r###"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:element name="book">
    <xs:complexType>
      <xs:sequence>
        <xs:element name="title" type="xs:string"/>
        <xs:element name="author" type="xs:string" minOccurs="1" maxOccurs="unbounded"/>
      </xs:sequence>
    </xs:complexType>
  </xs:element>
  <xs:element name="person">
    <xs:complexType>
      <xs:sequence>
        <xs:element name="name" type="xs:string"/>
      </xs:sequence>
    </xs:complexType>
  </xs:element>
  <xs:element name="text-only" type="xs:string"/>
  <xs:element name="open">
    <xs:complexType>
      <xs:sequence>
        <xs:element name="req" type="xs:string"/>
        <xs:any namespace="##any" processContents="skip" minOccurs="0" maxOccurs="unbounded"/>
      </xs:sequence>
    </xs:complexType>
  </xs:element>
  <xs:element name="local-any">
    <xs:complexType>
      <xs:sequence>
        <xs:any namespace="##local" processContents="skip" minOccurs="0" maxOccurs="unbounded"/>
      </xs:sequence>
    </xs:complexType>
  </xs:element>
  <xs:element name="pick">
    <xs:complexType>
      <xs:choice>
        <xs:element name="a" type="xs:string"/>
        <xs:element name="b" type="xs:string"/>
      </xs:choice>
    </xs:complexType>
  </xs:element>
  <xs:element name="pair">
    <xs:complexType>
      <xs:all>
        <xs:element name="x" type="xs:string"/>
        <xs:element name="y" type="xs:string" minOccurs="0"/>
      </xs:all>
    </xs:complexType>
  </xs:element>
  <xs:element name="any-type"/>
</xs:schema>"###;

fn assert_rich_schema(schema: &Schema) {
    // Named global type with a simpleType child.
    assert_eq!(
        schema.content_valid("book", &[("title", None), ("author", None)]),
        Some(true)
    );
    assert_eq!(
        schema.content_valid(
            "book",
            &[("title", None), ("author", None), ("author", None)]
        ),
        Some(true)
    );
    assert_eq!(
        schema.content_valid("book", &[("author", None), ("title", None)]),
        Some(false)
    );
    assert_eq!(
        schema.content_valid("book", &[("title", None)]),
        Some(false)
    );
    assert_eq!(schema.content_valid("book", &[]), Some(false));
    assert_eq!(
        schema.content_valid("book", &[("title", None), ("wrong", None)]),
        Some(false)
    );

    // Inline anonymous complexType (the leptris-ruby #1592 shape).
    assert_eq!(
        schema.content_valid("person", &[("name", None)]),
        Some(true)
    );
    assert_eq!(schema.content_valid("person", &[]), Some(false));

    // Simple/built-in typed element is text-only: no element children.
    assert_eq!(schema.content_valid("text-only", &[]), Some(true));
    assert_eq!(
        schema.content_valid("text-only", &[("x", None)]),
        Some(false)
    );

    // xs:any wildcard with occurrence bounds.
    assert_eq!(schema.content_valid("open", &[("req", None)]), Some(true));
    assert_eq!(
        schema.content_valid("open", &[("req", None), ("other", Some("urn:z"))]),
        Some(true)
    );
    assert_eq!(
        schema.content_valid("open", &[("req", None), ("a", None), ("b", None)]),
        Some(true)
    );
    assert_eq!(
        schema.content_valid("open", &[("other", Some("urn:z"))]),
        Some(false)
    );

    // ##local wildcard: no-namespace children only (the no-namespace
    // child crosses the engine boundary as a NULL namespace entry).
    assert_eq!(
        schema.content_valid("local-any", &[("x", None)]),
        Some(true)
    );
    assert_eq!(schema.content_valid("local-any", &[]), Some(true));
    assert_eq!(
        schema.content_valid("local-any", &[("x", Some("urn:z"))]),
        Some(false)
    );
    assert_eq!(
        schema.content_valid("local-any", &[("x", Some(""))]),
        Some(true),
        "an empty namespace URI means no namespace"
    );

    // Choice: exactly one alternative.
    assert_eq!(schema.content_valid("pick", &[("a", None)]), Some(true));
    assert_eq!(schema.content_valid("pick", &[("b", None)]), Some(true));
    assert_eq!(
        schema.content_valid("pick", &[("a", None), ("b", None)]),
        Some(false)
    );
    assert_eq!(schema.content_valid("pick", &[]), Some(false));

    // xs:all: order-free with occurrence windows.
    assert_eq!(
        schema.content_valid("pair", &[("x", None), ("y", None)]),
        Some(true)
    );
    assert_eq!(
        schema.content_valid("pair", &[("y", None), ("x", None)]),
        Some(true)
    );
    assert_eq!(schema.content_valid("pair", &[("x", None)]), Some(true));
    assert_eq!(schema.content_valid("pair", &[("y", None)]), Some(false));
    assert_eq!(
        schema.content_valid("pair", &[("x", None), ("x", None)]),
        Some(false)
    );
    assert_eq!(schema.content_valid("pair", &[]), Some(false));

    // No type attribute: anyType accepts all content.
    assert_eq!(
        schema.content_valid("any-type", &[("anything", Some("urn:x"))]),
        Some(true)
    );
    assert_eq!(schema.content_valid("any-type", &[]), Some(true));

    // The engine's -1 contract: unknown top-level elements answer none.
    assert_eq!(schema.content_valid("nope", &[("title", None)]), None);
    assert_eq!(schema.content_valid("nope", &[]), None);
}

#[test]
fn structural_string_compiled_schema_checks_content_models() {
    let schema = Schema::compile(RICH_SCHEMA).unwrap();
    assert_rich_schema(&schema);

    let note = Schema::compile(NOTE_SCHEMA).unwrap();
    assert_eq!(note.content_valid("note", &[("to", None)]), Some(true));
    assert_eq!(note.content_valid("note", &[]), Some(false));
    assert_eq!(note.content_valid("nope", &[]), None);
}

#[test]
fn native_file_compiled_schema_checks_content_models() {
    let path = write_temp_schema("rich", RICH_SCHEMA);
    let schema = Schema::compile_file(&path).unwrap();
    assert_rich_schema(&schema);
    let _ = std::fs::remove_dir_all(path.parent().unwrap());

    let path = write_temp_schema("note", NOTE_SCHEMA);
    let schema = Schema::compile_file(&path).unwrap();
    assert_eq!(schema.content_valid("note", &[("to", None)]), Some(true));
    assert_eq!(schema.content_valid("note", &[]), Some(false));
    assert_eq!(schema.content_valid("nope", &[]), None);
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

const NS_SCHEMA: &str = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
    xmlns:t="urn:test" targetNamespace="urn:test" elementFormDefault="qualified">
  <xs:element name="root">
    <xs:complexType>
      <xs:sequence>
        <xs:element name="child" type="xs:string"/>
      </xs:sequence>
    </xs:complexType>
  </xs:element>
</xs:schema>"#;

#[test]
fn content_valid_checks_child_namespaces_on_both_paths() {
    let check = |schema: &Schema| {
        assert_eq!(
            schema.content_valid("root", &[("child", Some("urn:test"))]),
            Some(true)
        );
        assert_eq!(
            schema.content_valid("root", &[("child", Some("urn:other"))]),
            Some(false)
        );
        assert_eq!(
            schema.content_valid("root", &[("child", None)]),
            Some(true),
            "qualified particle leniently admits a no-namespace child"
        );
        assert_eq!(
            schema.content_valid("root", &[("missing", Some("urn:test"))]),
            Some(false)
        );
        assert_eq!(schema.content_valid("missing", &[]), None);
    };
    let structural = Schema::compile(NS_SCHEMA).unwrap();
    check(&structural);

    let path = write_temp_schema("ns", NS_SCHEMA);
    let native = Schema::compile_file(&path).unwrap();
    check(&native);
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

fn write_temp_schema(name: &str, source: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "moxml-rs-xsd-content-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("schema.xsd");
    std::fs::write(&path, source).unwrap();
    path
}
