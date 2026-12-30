//! XSD schema introspection (`Schema::root_elements`, `element_info`,
//! `enumerations`): the completion/hover surface used by `moxml lsp`.

use moxml::xsd::Schema;

const SCHEMA: &str = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:element name="note" type="noteType">
    <xs:annotation>
      <xs:documentation>A note document.</xs:documentation>
    </xs:annotation>
  </xs:element>
  <xs:element name="memo" type="xs:string"/>
  <xs:complexType name="noteType">
    <xs:sequence>
      <xs:element name="to" type="xs:string">
        <xs:annotation>
          <xs:documentation>Recipient of the note.</xs:documentation>
        </xs:annotation>
      </xs:element>
      <xs:element name="item" minOccurs="0" maxOccurs="unbounded">
        <xs:complexType>
          <xs:choice>
            <xs:element ref="memo"/>
            <xs:element name="link" type="xs:anyURI"/>
          </xs:choice>
        </xs:complexType>
      </xs:element>
    </xs:sequence>
    <xs:attribute name="id" type="xs:ID" use="required">
      <xs:annotation>
        <xs:documentation>Unique identifier.</xs:documentation>
      </xs:annotation>
    </xs:attribute>
    <xs:attribute name="priority" type="priorityType" default="medium">
      <xs:annotation>
        <xs:documentation>Delivery priority.</xs:documentation>
      </xs:annotation>
    </xs:attribute>
    <xs:attribute name="urgent" type="xs:boolean"/>
  </xs:complexType>
  <xs:simpleType name="priorityType">
    <xs:annotation>
      <xs:documentation>Priority level.</xs:documentation>
    </xs:annotation>
    <xs:restriction base="xs:string">
      <xs:enumeration value="low"/>
      <xs:enumeration value="medium"/>
      <xs:enumeration value="high"/>
    </xs:restriction>
  </xs:simpleType>
  <xs:simpleType name="levelType">
    <xs:restriction base="priorityType"/>
  </xs:simpleType>
</xs:schema>"#;

#[test]
fn lists_root_elements_in_sorted_order() {
    let schema = Schema::compile(SCHEMA).unwrap();
    assert_eq!(schema.root_elements(), vec!["memo", "note"]);
}

#[test]
fn describes_elements_children_attributes_and_documentation() {
    let schema = Schema::compile(SCHEMA).unwrap();
    let note = schema.element_info("note").unwrap();
    assert_eq!(note.name, "note");
    assert_eq!(note.type_name.as_deref(), Some("noteType"));
    assert_eq!(note.documentation.as_deref(), Some("A note document."));
    assert_eq!(note.children, vec!["to", "item"]);

    let attribute_names: Vec<&str> = note
        .attributes
        .iter()
        .map(|attribute| attribute.name.as_str())
        .collect();
    assert_eq!(attribute_names, vec!["id", "priority", "urgent"]);

    let id = note
        .attributes
        .iter()
        .find(|attribute| attribute.name == "id")
        .unwrap();
    assert!(id.required);
    assert_eq!(id.type_name.as_deref(), Some("xs:ID"));
    assert_eq!(id.documentation.as_deref(), Some("Unique identifier."));
    assert!(id.enumerations.is_empty());

    let priority = note
        .attributes
        .iter()
        .find(|attribute| attribute.name == "priority")
        .unwrap();
    assert!(!priority.required);
    assert_eq!(priority.type_name.as_deref(), Some("priorityType"));
    assert_eq!(priority.enumerations, vec!["low", "medium", "high"]);
    assert_eq!(
        priority.documentation.as_deref(),
        Some("Delivery priority.")
    );

    let urgent = note
        .attributes
        .iter()
        .find(|attribute| attribute.name == "urgent")
        .unwrap();
    assert_eq!(urgent.type_name.as_deref(), Some("xs:boolean"));

    let to = schema.element_info("to").unwrap();
    assert_eq!(to.type_name.as_deref(), Some("xs:string"));
    assert_eq!(to.documentation.as_deref(), Some("Recipient of the note."));
    assert!(to.children.is_empty());
    assert!(to.attributes.is_empty());
}

#[test]
fn resolves_inline_and_referenced_child_declarations() {
    let schema = Schema::compile(SCHEMA).unwrap();
    let item = schema.element_info("item").unwrap();
    assert_eq!(item.children, vec!["memo", "link"]);
    assert!(item.type_name.is_none());

    let link = schema.element_info("link").unwrap();
    assert_eq!(link.type_name.as_deref(), Some("xs:anyURI"));

    let memo = schema.element_info("memo").unwrap();
    assert_eq!(memo.type_name.as_deref(), Some("xs:string"));
    assert!(schema.element_info("missing").is_none());
}

#[test]
fn exposes_enumerations_including_restriction_chains() {
    let schema = Schema::compile(SCHEMA).unwrap();
    assert_eq!(
        schema.enumerations("priorityType"),
        vec!["low", "medium", "high"]
    );
    assert_eq!(
        schema.enumerations("levelType"),
        vec!["low", "medium", "high"]
    );
    assert!(schema.enumerations("xs:string").is_empty());
    assert!(schema.enumerations("unknownType").is_empty());
}

#[test]
fn exposes_enumeration_on_inline_simple_type_and_qualified_attributes() {
    let schema = Schema::compile(
        r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
                      targetNamespace="urn:example" xmlns:tns="urn:example"
                      elementFormDefault="qualified">
             <xs:element name="root">
               <xs:complexType>
                 <xs:attribute name="mode" use="required">
                   <xs:simpleType>
                     <xs:restriction base="xs:string">
                       <xs:enumeration value="fast"/>
                       <xs:enumeration value="slow"/>
                     </xs:restriction>
                   </xs:simpleType>
                 </xs:attribute>
               </xs:complexType>
             </xs:element>
             <xs:element name="head" type="xs:string"/>
             <xs:element name="sub" substitutionGroup="tns:head" type="xs:string"/>
             <xs:element name="holder">
               <xs:complexType>
                 <xs:sequence>
                   <xs:element ref="tns:head"/>
                 </xs:sequence>
               </xs:complexType>
             </xs:element>
           </xs:schema>"#,
    )
    .unwrap();
    let root = schema.element_info("root").unwrap();
    assert_eq!(root.namespace.as_deref(), Some("urn:example"));
    let mode = &root.attributes[0];
    assert_eq!(mode.name, "mode");
    assert!(mode.required);
    assert_eq!(mode.enumerations, vec!["fast", "slow"]);

    // A substitution-group member is offered alongside the referenced head.
    let holder = schema.element_info("holder").unwrap();
    assert_eq!(holder.children, vec!["head", "sub"]);
}

#[test]
fn introspection_matches_compile_file_output() {
    let dir = std::env::temp_dir().join(format!("moxml-xsd-info-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("note.xsd");
    std::fs::write(&path, SCHEMA).unwrap();
    let schema = Schema::compile_file(&path).unwrap();
    assert_eq!(schema.root_elements(), vec!["memo", "note"]);
    let note = schema.element_info("note").unwrap();
    assert_eq!(note.children, vec!["to", "item"]);
    let priority = note
        .attributes
        .iter()
        .find(|attribute| attribute.name == "priority")
        .unwrap();
    assert_eq!(priority.enumerations, vec!["low", "medium", "high"]);
    // Validation still works over the compiled schema.
    assert!(schema
        .validate_xml(r#"<note id="n1"><to>x</to></note>"#)
        .unwrap()
        .is_empty());
}
