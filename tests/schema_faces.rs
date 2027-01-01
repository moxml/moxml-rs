//! Schema faces and introspection (moxml-rs#110): JSON Schema 2020-12,
//! the TOML↔JSON Schema mapping, XSD/Schematron/DTD introspection, DTD
//! validation, the introspection JSON Schema document and the SHACL/ShEx
//! blocked facade.

#![cfg(not(target_arch = "wasm32"))]

use moxml::dtd::{self, Dtd, DtdError};
use moxml::introspection::{
    self, introspection_json_schema, SchemaDescription, INTROSPECTION_SCHEMA,
};
use moxml::jsonschema::{self, JsonSchemaErrorKind};
use moxml::shacl;
use moxml::toml_schema;

const NOTE_SCHEMA: &str = r##"{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://example.org/note.schema.json",
  "title": "Note",
  "type": "object",
  "required": ["title", "items"],
  "properties": {
    "title": {"type": "string", "minLength": 1, "default": "untitled"},
    "priority": {"enum": ["low", "high"], "default": "low"},
    "items": {"type": "array", "minItems": 1, "items": {"type": "integer", "minimum": 0}},
    "tags": {"type": "array", "prefixItems": [{"type": "string"}], "uniqueItems": true}
  },
  "$defs": {
    "note": {"type": "object", "properties": {"x": {"$ref": "#/$defs/point"}}},
    "point": {"type": "object", "properties": {"a": {"type": "number"}}}
  }
}"##;

#[test]
fn json_schema_face_compiles_once_and_validates_json_and_yaml() {
    assert!(jsonschema::supported());
    let schema = jsonschema::compile(NOTE_SCHEMA).unwrap();

    assert!(jsonschema::is_valid(
        &schema,
        r#"{"title":"x","items":[1,2]}"#
    ));
    assert!(
        jsonschema::validate_json(&schema, r#"{"title":"x","items":[1]}"#)
            .unwrap()
            .is_empty()
    );
    // YAML is the engine's core-12 front door: same data model.
    assert!(
        jsonschema::validate_yaml(&schema, "title: x\nitems:\n- 1\n")
            .unwrap()
            .is_empty()
    );

    // Violations carry keyword, instance path and schema path.
    let violations = jsonschema::validate_json(&schema, r#"{"title":"","items":["a"]}"#).unwrap();
    let keywords: Vec<&str> = violations.iter().map(|v| v.keyword).collect();
    assert!(keywords.contains(&"minLength"), "got {keywords:?}");
    assert!(keywords.contains(&"type"), "got {keywords:?}");
    let type_violation = violations.iter().find(|v| v.keyword == "type").unwrap();
    assert_eq!(type_violation.path, "/items/0");
    assert_eq!(type_violation.schema_path, "/type");

    // Missing required properties.
    let violations = jsonschema::validate_json(&schema, "{}").unwrap();
    assert!(
        violations
            .iter()
            .any(|v| v.keyword == "required" && v.path == "/title"),
        "got {violations:?}"
    );

    // A malformed schema fails to compile.
    assert!(jsonschema::compile("{").is_err());

    // A malformed instance is an error, never a violation.
    let error = jsonschema::validate_json(&schema, "{").unwrap_err();
    assert_eq!(error.kind, JsonSchemaErrorKind::Parse);

    // validate_value takes the yeptris value model.
    let value = yeptris::json::parse(r#"{"title":"x","items":[1]}"#).unwrap();
    assert!(jsonschema::validate_value(&schema, &value)
        .unwrap()
        .is_empty());
}

#[test]
fn toml_json_schema_mapping_infers_and_validates() {
    let toml_text = r#"name = "demo"
count = 3
ratio = 1.5
enabled = true
when = 1979-05-27T07:32:00Z
local = 1979-05-27T07:32:00
date = 1979-05-27
time = 07:32:00
[server]
host = "localhost"
port = 8080
[[items]]
name = "a"
count = 1
[[items]]
name = "b"
"#;
    let inferred = toml_schema::infer_schema_from_text(toml_text).unwrap();
    assert_eq!(inferred["type"], "object");
    let properties = inferred["properties"].as_object().unwrap();
    let keys: Vec<&str> = properties.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        vec![
            "name", "count", "ratio", "enabled", "when", "local", "date", "time", "server", "items"
        ]
    );
    assert_eq!(properties["name"]["type"], "string");
    assert_eq!(properties["count"]["type"], "integer");
    assert_eq!(properties["ratio"]["type"], "number");
    assert_eq!(properties["enabled"]["type"], "boolean");
    // Datetime mapping table.
    assert_eq!(properties["when"]["type"], "string");
    assert_eq!(properties["when"]["format"], "date-time");
    assert_eq!(properties["when"]["x-toml-datetime"], "offset");
    assert_eq!(properties["local"]["x-toml-datetime"], "local-date-time");
    assert_eq!(properties["date"]["format"], "date");
    assert_eq!(properties["time"]["format"], "time");
    // Tables → objects, arrays of tables → arrays of merged objects.
    assert_eq!(properties["server"]["type"], "object");
    assert_eq!(
        properties["server"]["properties"]["port"]["type"],
        "integer"
    );
    assert_eq!(properties["items"]["type"], "array");
    assert_eq!(properties["items"]["items"]["type"], "object");
    assert_eq!(
        properties["items"]["items"]["properties"]["name"]["type"],
        "string"
    );
    // `count` is present in only one element → not required; `name` is in both.
    let required = properties["items"]["items"]["required"].as_array().unwrap();
    assert_eq!(required, &vec![serde_json::json!("name")]);
    // Root required lists every present key.
    let root_required = inferred["required"].as_array().unwrap();
    assert!(root_required.contains(&serde_json::json!("server")));

    // Validation: TOML → JSON projection against a compiled schema.
    let schema = jsonschema::compile(
        r#"{
          "type": "object",
          "required": ["server"],
          "properties": {
            "server": {
              "type": "object",
              "properties": {"port": {"type": "integer", "maximum": 5000}},
              "required": ["port"]
            }
          }
        }"#,
    )
    .unwrap();
    let violations = toml_schema::validate_text(&schema, toml_text).unwrap();
    assert!(
        violations
            .iter()
            .any(|v| v.path == "/server/port" && v.keyword == "maximum"),
        "got {violations:?}"
    );
    let valid =
        toml_schema::validate_text(&schema, "name = \"ok\"\n[server]\nport = 443\n").unwrap();
    assert!(valid.is_empty(), "got {valid:?}");
    let invalid =
        toml_schema::validate_text(&schema, "[server]\nport = \"not a number\"\n").unwrap();
    assert!(invalid
        .iter()
        .any(|v| v.path == "/server/port" && v.keyword == "type"));

    let document = teptris::Document::parse(toml_text.as_bytes()).unwrap();
    let projected = toml_schema::toml_to_json_value(&document).unwrap();
    assert_eq!(projected["server"]["port"], 8080);
    assert!(projected["when"].is_string());
    assert_eq!(
        toml_schema::mapped_type(&projected_type_probe()),
        "string (x-toml-datetime)"
    );
}

fn projected_type_probe() -> teptris::Value {
    teptris::Document::parse(b"t = 1979-05-27\n")
        .unwrap()
        .to_value()
        .unwrap()
        .get("t")
        .unwrap()
        .clone()
}

const XSD_SCHEMA: &str = r###"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
           targetNamespace="urn:example" xmlns:tns="urn:example"
           elementFormDefault="qualified">
  <xs:element name="note" type="tns:noteType" nillable="true">
    <xs:annotation><xs:documentation>A note document.</xs:documentation></xs:annotation>
    <xs:key name="itemKey">
      <xs:selector xpath="tns:item"/>
      <xs:field xpath="@code"/>
    </xs:key>
  </xs:element>
  <xs:element name="specialNote" substitutionGroup="tns:note" type="tns:noteType"/>
  <xs:element name="memo" type="xs:string" default="hello"/>
  <xs:complexType name="noteType">
    <xs:sequence>
      <xs:element name="to" type="xs:string"/>
      <xs:element name="item" minOccurs="0" maxOccurs="unbounded">
        <xs:complexType>
          <xs:choice>
            <xs:element ref="tns:memo"/>
            <xs:element name="link" type="xs:anyURI"/>
          </xs:choice>
          <xs:attribute name="code" type="xs:string"/>
        </xs:complexType>
      </xs:element>
      <xs:any namespace="##other" processContents="lax" minOccurs="0" maxOccurs="unbounded"/>
    </xs:sequence>
    <xs:attribute name="id" type="xs:ID" use="required"/>
    <xs:attribute name="priority" type="tns:priorityType" default="medium"/>
    <xs:attribute name="fixedAttr" type="xs:string" fixed="F"/>
    <xs:anyAttribute namespace="##other" processContents="strict"/>
  </xs:complexType>
  <xs:simpleType name="priorityType">
    <xs:restriction base="xs:string">
      <xs:enumeration value="low"/>
      <xs:enumeration value="medium"/>
      <xs:enumeration value="high"/>
      <xs:maxLength value="10"/>
    </xs:restriction>
  </xs:simpleType>
</xs:schema>"###;

#[test]
fn xsd_introspection_describes_content_models_facets_keys_and_locations() {
    let description = introspection::introspect_xsd(XSD_SCHEMA).unwrap();
    assert_eq!(description.schema_version, INTROSPECTION_SCHEMA);
    assert_eq!(description.format, "xsd");
    assert_eq!(description.spec_version.as_deref(), Some("1.0"));
    assert_eq!(description.target_namespace.as_deref(), Some("urn:example"));

    // Global element declarations in source order.
    let names: Vec<&str> = description
        .elements
        .iter()
        .map(|e| e.name.as_str())
        .collect();
    assert_eq!(names, vec!["note", "specialNote", "memo"]);

    let note = &description.elements[0];
    assert!(note.global);
    assert!(note.nillable);
    assert!(!note.abstract_);
    assert_eq!(note.type_name.as_deref(), Some("noteType"));
    assert_eq!(note.documentation.as_deref(), Some("A note document."));
    assert!(note.source.is_some());
    assert!(note.source.unwrap().line >= 1);

    // Content model: sequence (to, item 0..unbounded, any lax 0..unbounded).
    let content = note.content.as_ref().expect("content model");
    assert_eq!(content.kind, "sequence");
    assert_eq!(content.children.len(), 3);
    let to = &content.children[0];
    assert_eq!(to.kind, "element");
    assert_eq!(to.name.as_deref(), Some("to"));
    assert_eq!(to.type_name.as_deref(), Some("string"));
    assert_eq!(to.occurrence.min, 1);
    assert_eq!(to.occurrence.max, Some(1));
    let item = &content.children[1];
    assert_eq!(item.name.as_deref(), Some("item"));
    assert_eq!(item.occurrence.min, 0);
    assert_eq!(item.occurrence.max, None);
    let wildcard = &content.children[2];
    assert_eq!(wildcard.kind, "any");
    assert_eq!(wildcard.process_contents.as_deref(), Some("lax"));
    assert_eq!(wildcard.namespace_constraint.as_deref(), Some("##other"));
    assert_eq!(wildcard.occurrence.max, None);

    // Attributes: required, defaults, fixed, resolved facets, wildcard.
    let id = note.attributes.iter().find(|a| a.name == "id").unwrap();
    assert!(id.required);
    assert_eq!(id.type_name.as_deref(), Some("ID"));
    let priority = note
        .attributes
        .iter()
        .find(|a| a.name == "priority")
        .unwrap();
    assert_eq!(priority.default.as_deref(), Some("medium"));
    assert_eq!(priority.type_name.as_deref(), Some("priorityType"));
    assert_eq!(priority.facets.enumerations, vec!["low", "medium", "high"]);
    assert_eq!(priority.facets.max_length, Some(10));
    let fixed = note
        .attributes
        .iter()
        .find(|a| a.name == "fixedAttr")
        .unwrap();
    assert_eq!(fixed.fixed.as_deref(), Some("F"));
    let any_attribute = note.any_attribute.as_ref().expect("anyAttribute");
    assert_eq!(any_attribute.process_contents, "strict");
    assert_eq!(
        any_attribute.namespace_constraint.as_deref(),
        Some("##other")
    );

    // Keys/uniqueness.
    assert_eq!(description.keys.len(), 1);
    let key = &description.keys[0];
    assert_eq!(key.kind, "key");
    assert_eq!(key.name, "itemKey");
    assert_eq!(key.selector, "tns:item");
    assert_eq!(key.fields, vec!["@code"]);

    // Substitution group and defaults on other globals.
    let special = description
        .elements
        .iter()
        .find(|e| e.name == "specialNote")
        .unwrap();
    assert_eq!(special.substitution_group.as_deref(), Some("note"));
    let memo = description
        .elements
        .iter()
        .find(|e| e.name == "memo")
        .unwrap();
    assert_eq!(memo.default.as_deref(), Some("hello"));
    assert!(memo.content.is_none());

    // Named types.
    let priority_type = description
        .types
        .iter()
        .find(|t| t.name == "priorityType")
        .unwrap();
    assert_eq!(priority_type.kind, "simple");
    assert_eq!(priority_type.base.as_deref(), Some("string"));
    assert_eq!(
        priority_type.facets.enumerations,
        vec!["low", "medium", "high"]
    );
    let note_type = description
        .types
        .iter()
        .find(|t| t.name == "noteType")
        .unwrap();
    assert_eq!(note_type.kind, "complex");
    assert!(note_type.content.is_some());
    assert!(note_type
        .attributes
        .iter()
        .any(|attribute| attribute.name == "id" && attribute.required));

    // Serialization round-trip.
    let json = description.to_json();
    let round = SchemaDescription::from_json(&json).unwrap();
    assert_eq!(round, description);
    assert_eq!(round.schema_version, INTROSPECTION_SCHEMA);
}

#[test]
fn json_schema_introspection_maps_the_core_vocabulary() {
    let description = introspection::introspect_json_schema(NOTE_SCHEMA).unwrap();
    assert_eq!(description.format, "json-schema");
    assert_eq!(description.spec_version.as_deref(), Some("2020-12"));
    let js = description.json_schema.as_ref().expect("json schema view");
    assert_eq!(js.spec_version, "2020-12");
    assert_eq!(
        js.id.as_deref(),
        Some("https://example.org/note.schema.json")
    );
    assert_eq!(js.title.as_deref(), Some("Note"));
    let root = &js.root;
    assert_eq!(root.types, vec!["object"]);
    assert_eq!(root.required, vec!["title", "items"]);
    let properties: Vec<(&str, bool)> = root
        .properties
        .iter()
        .map(|property| (property.name.as_str(), property.required))
        .collect();
    assert_eq!(
        properties,
        vec![
            ("title", true),
            ("priority", false),
            ("items", true),
            ("tags", false)
        ]
    );
    let title = &root.properties[0].schema;
    assert_eq!(title.types, vec!["string"]);
    assert_eq!(title.min_length, Some(1));
    assert_eq!(title.default, Some(serde_json::json!("untitled")));
    let priority = &root.properties[1].schema;
    assert_eq!(
        priority.enum_values,
        vec![serde_json::json!("low"), serde_json::json!("high")]
    );
    let items = &root.properties[2].schema;
    assert_eq!(items.min_items, Some(1));
    let item_schema = items.items.as_ref().expect("items");
    assert_eq!(item_schema.types, vec!["integer"]);
    assert_eq!(item_schema.minimum, Some(0.0));
    let tags = &root.properties[3].schema;
    assert_eq!(tags.unique_items, Some(true));
    assert_eq!(tags.prefix_items.len(), 1);
    assert_eq!(tags.prefix_items[0].types, vec!["string"]);

    let definitions: Vec<&str> = js.definitions.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(definitions, vec!["note", "point"]);
    let note = &js.definitions[0].schema;
    assert_eq!(
        note.properties[0].schema.ref_target.as_deref(),
        Some("#/$defs/point")
    );

    let round = SchemaDescription::from_json(&description.to_json()).unwrap();
    assert_eq!(round, description);
}

#[test]
fn toml_mapping_and_schematron_introspection_descriptions() {
    let toml_text = "name = \"demo\"\n[server]\nport = 8080\n[[items]]\nname = \"a\"\n";
    let description = introspection::introspect_toml(toml_text).unwrap();
    assert_eq!(description.format, "toml-mapping");
    assert_eq!(description.spec_version.as_deref(), Some("1.1"));
    let toml = description.toml.as_ref().unwrap();
    assert_eq!(toml.spec_version, "1.1");
    assert_eq!(toml.inferred_schema["type"], "object");
    assert_eq!(toml.inferred_schema["properties"]["items"]["type"], "array");

    let schematron_xml = r#"<sch:schema xmlns:sch="http://purl.oclc.org/dsdl/schematron" queryBinding="xslt" id="s1" defaultPhase="p1">
  <sch:title>Rules</sch:title>
  <sch:ns prefix="ex" uri="urn:example"/>
  <sch:phase id="p1"><sch:active pattern="main"/></sch:phase>
  <sch:pattern id="main">
    <sch:rule context="ex:note">
      <sch:assert test="@id">must have id</sch:assert>
    </sch:rule>
  </sch:pattern>
</sch:schema>"#;
    let description = introspection::introspect_schematron(schematron_xml).unwrap();
    assert_eq!(description.format, "schematron");
    let schematron = description.schematron.as_ref().unwrap();
    assert_eq!(schematron.title.as_deref(), Some("Rules"));
    assert_eq!(schematron.schema_id.as_deref(), Some("s1"));
    assert_eq!(schematron.default_phase.as_deref(), Some("p1"));
    // The xslt/xpath bindings normalize to the XPath 1.0 validator ("xpath1").
    assert_eq!(schematron.query_binding, "xpath1");
    assert_eq!(
        schematron.namespaces.get("ex").map(String::as_str),
        Some("urn:example")
    );
    assert_eq!(schematron.patterns.len(), 1);
    assert_eq!(schematron.patterns[0].id.as_deref(), Some("main"));
    assert_eq!(schematron.patterns[0].rule_count, 1);
    assert_eq!(schematron.phases.len(), 1);
    assert_eq!(schematron.phases[0].id, "p1");
    assert_eq!(schematron.phases[0].active_patterns, vec!["main"]);
}

#[test]
fn every_description_validates_against_the_introspection_json_schema() {
    let schema = jsonschema::compile(introspection_json_schema())
        .expect("the introspection JSON Schema document compiles");
    let descriptions = vec![
        introspection::introspect_xsd(XSD_SCHEMA).unwrap(),
        introspection::introspect_json_schema(NOTE_SCHEMA).unwrap(),
        introspection::introspect_toml("name = \"demo\"\n[server]\nport = 8080\n").unwrap(),
        introspection::introspect_schematron(
            r#"<sch:schema xmlns:sch="http://purl.oclc.org/dsdl/schematron"><sch:pattern id="p"><sch:rule context="a"><sch:assert test="true()">ok</sch:assert></sch:rule></sch:pattern></sch:schema>"#,
        )
        .unwrap(),
        dtd::introspect_dtd("<!ELEMENT book (title, author+)><!ATTLIST book id ID #REQUIRED>")
            .unwrap(),
    ];
    for description in descriptions {
        let json = description.to_json_pretty();
        let violations = jsonschema::validate_json(&schema, &json).unwrap();
        assert!(
            violations.is_empty(),
            "{} description violates the introspection schema: {violations:?}\n{json}",
            description.format
        );
    }
    // A wrong schema_version is rejected by the versioned schema.
    let mut bad = introspection::introspect_toml("a = 1\n").unwrap();
    bad.schema_version = "moxml.schema-introspection/999".into();
    let violations = jsonschema::validate_json(&schema, &bad.to_json()).unwrap();
    assert!(!violations.is_empty());
}

#[test]
fn xsd_introspection_rejects_malformed_schemas() {
    assert!(introspection::introspect_xsd("<xs:schema").is_err());
    assert!(introspection::introspect_xsd(r#"<schema xmlns="urn:not-xsd"/>"#).is_err());
}

#[test]
fn dtd_introspection_describes_content_models_and_attributes() {
    let dtd_text = r#"<!ELEMENT book (title, author+, isbn?)>
<!ELEMENT title (#PCDATA)>
<!ELEMENT author (#PCDATA)>
<!ELEMENT note (#PCDATA|em|strong)*>
<!ELEMENT any ANY>
<!ELEMENT empty EMPTY>
<!ATTLIST book id ID #REQUIRED lang CDATA "en" edition CDATA #FIXED "1" kind (paper|ebook) "paper">
<!ENTITY copyright "text">
<!NOTATION gif SYSTEM "image/gif">"#;
    let description = dtd::introspect_dtd(dtd_text).unwrap();
    assert_eq!(description.format, "dtd");
    assert_eq!(description.schema_version, INTROSPECTION_SCHEMA);
    let names: Vec<&str> = description
        .elements
        .iter()
        .map(|e| e.name.as_str())
        .collect();
    assert_eq!(
        names,
        vec!["book", "title", "author", "note", "any", "empty"]
    );

    let book = &description.elements[0];
    let content = book.content.as_ref().unwrap();
    assert_eq!(content.kind, "sequence");
    assert_eq!(content.children.len(), 3);
    assert_eq!(content.children[0].name.as_deref(), Some("title"));
    assert_eq!(content.children[0].occurrence.min, 1);
    assert_eq!(content.children[0].occurrence.max, Some(1));
    assert_eq!(content.children[1].name.as_deref(), Some("author"));
    assert_eq!(content.children[1].occurrence.min, 1);
    assert_eq!(content.children[1].occurrence.max, None);
    assert_eq!(content.children[2].name.as_deref(), Some("isbn"));
    assert_eq!(content.children[2].occurrence.min, 0);
    assert_eq!(content.children[2].occurrence.max, Some(1));

    // Attributes attached to the element declaration.
    let id = book.attributes.iter().find(|a| a.name == "id").unwrap();
    assert!(id.required);
    assert_eq!(id.type_name.as_deref(), Some("ID"));
    let lang = book.attributes.iter().find(|a| a.name == "lang").unwrap();
    assert!(!lang.required);
    assert_eq!(lang.default.as_deref(), Some("en"));
    let edition = book
        .attributes
        .iter()
        .find(|a| a.name == "edition")
        .unwrap();
    assert_eq!(edition.fixed.as_deref(), Some("1"));
    let kind = book.attributes.iter().find(|a| a.name == "kind").unwrap();
    assert_eq!(kind.default.as_deref(), Some("paper"));
    assert_eq!(kind.facets.enumerations, vec!["paper", "ebook"]);

    // Mixed content is a choice of #PCDATA and the named elements.
    let note = description
        .elements
        .iter()
        .find(|e| e.name == "note")
        .unwrap();
    let content = note.content.as_ref().unwrap();
    assert_eq!(content.kind, "choice");
    assert_eq!(content.occurrence.min, 0);
    assert_eq!(content.occurrence.max, None);
    assert_eq!(content.children[0].kind, "pcdata");
    assert_eq!(content.children[1].name.as_deref(), Some("em"));
    assert_eq!(content.children[2].name.as_deref(), Some("strong"));

    let any = description
        .elements
        .iter()
        .find(|e| e.name == "any")
        .unwrap();
    assert_eq!(any.content.as_ref().unwrap().kind, "any_content");
    let empty = description
        .elements
        .iter()
        .find(|e| e.name == "empty")
        .unwrap();
    assert!(empty.content.is_none());

    // Every element has a source location.
    assert!(description.elements.iter().all(|e| e.source.is_some()));

    let inventory = dtd::introspect_inventory(dtd_text).unwrap();
    assert_eq!(inventory.entities, vec!["copyright"]);
    assert_eq!(inventory.notations, vec!["gif"]);

    assert!(dtd::introspect_dtd("<!ELEMENT bad").is_err());
}

#[test]
fn dtd_validation_runs_through_the_engine() {
    let dtd = Dtd::parse(
        "<!ELEMENT book (title, author+)>\n\
         <!ELEMENT title (#PCDATA)>\n\
         <!ELEMENT author (#PCDATA)>\n\
         <!ATTLIST book id ID #REQUIRED>",
    )
    .expect("DTD compiles");

    // Valid document.
    assert!(dtd
        .validate_xml(r#"<book id="b1"><title>T</title><author>A</author></book>"#)
        .is_ok());

    // Missing required attribute.
    let error = dtd
        .validate_xml("<book><title>T</title><author>A</author></book>")
        .unwrap_err();
    match error {
        DtdError::Validation { message, .. } => {
            assert!(
                message.to_lowercase().contains("id") || message.to_lowercase().contains("requir"),
                "message: {message}"
            );
        }
        other => panic!("expected a validation error, got {other:?}"),
    }

    // Content model violation: missing author.
    let error = dtd
        .validate_xml(r#"<book id="b1"><title>T</title></book>"#)
        .unwrap_err();
    assert!(matches!(error, DtdError::Validation { .. }));

    // The DOCTYPE internal-subset convenience path.
    let document = r#"<!DOCTYPE book [
  <!ELEMENT book (title)>
  <!ELEMENT title (#PCDATA)>
  <!ATTLIST book id ID #REQUIRED>
]>
<book id="b2"><title>T</title></book>"#;
    assert!(dtd::validate_internal_subset(document).is_ok());
    let invalid = document.replace(r#"id="b2""#, "id2=\"b2\"");
    assert!(matches!(
        dtd::validate_internal_subset(&invalid).unwrap_err(),
        DtdError::Validation { .. }
    ));

    // Malformed DTD.
    assert!(matches!(
        Dtd::parse("<!ELEMENT"),
        Err(DtdError::Malformed { .. })
    ));
}

#[test]
fn shacl_shex_face_reports_its_tracked_blocker_and_ships_the_shape_model() {
    use moxml::shacl::{NodeKind, PropertyPath, PropertyShape, Severity, Shape, Shapes};

    assert!(!shacl::supported());
    let capability = shacl::capability();
    assert_eq!(capability.face, "shacl");
    assert_eq!(capability.engine, "reptirs");
    assert!(capability.blockers.contains(&"leptris/reptirs#3"));
    assert_eq!(shacl::shex_capability().face, "shex");

    // The shape model: targets, property path operators, cardinality,
    // datatype/class/nodeKind, in/pattern/flags, closed/ignoredProperties.
    let mut property = PropertyShape::new(PropertyPath::Sequence(vec![
        PropertyPath::predicate("https://example.org/knows"),
        PropertyPath::Inverse(Box::new(PropertyPath::predicate(
            "https://example.org/name",
        ))),
    ]));
    property.min_count = Some(1);
    property.max_count = Some(3);
    property.datatype = Some("http://www.w3.org/2001/XMLSchema#string".into());
    property.class = Some("https://example.org/Person".into());
    property.node_kind = Some(NodeKind::Iri);
    property.in_values = vec!["https://example.org/a".into()];
    property.pattern = Some("^[A-Z]".into());
    property.flags = Some("i".into());
    property.severity = Severity::Warning;
    property.message = Some("at most three names".into());

    let mut shape = Shape::new(
        "https://example.org/PersonShape",
        vec!["https://example.org/Person".into()],
    );
    shape.property_shapes.push(property);
    shape.closed = true;
    shape
        .ignored_properties
        .push("https://example.org/ignored".into());
    shape.description = Some("Person shape".into());

    let mut shapes = Shapes::new();
    shapes.insert(shape);
    assert_eq!(shapes.len(), 1);
    assert!(!shapes.is_empty());
    let found = shapes.by_id("https://example.org/PersonShape").unwrap();
    assert_eq!(found.property_shapes.len(), 1);
    assert_eq!(found.property_shapes[0].severity, Severity::Warning);
    assert_eq!(Severity::Violation.as_str(), "violation");
    assert!(matches!(
        &found.property_shapes[0].path,
        PropertyPath::Sequence(_)
    ));

    // Parser/validator entry points report the tracked blocker.
    let error = shacl::parse_shapes(b"[]").unwrap_err();
    match &error {
        shacl::ShaclError::EngineUnavailable(capability) => {
            assert_eq!(capability.face, "shacl");
            assert!(capability.blockers.contains(&"leptris/reptirs#3"));
        }
        other => panic!("expected EngineUnavailable, got {other:?}"),
    }
    assert!(error.to_string().contains("reptirs"));
    let error = shacl::validate(&shapes, b"").unwrap_err();
    assert!(matches!(error, shacl::ShaclError::EngineUnavailable(_)));
}
