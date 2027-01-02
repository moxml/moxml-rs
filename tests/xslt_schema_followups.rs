//! Schema-aware XSLT 3.0 follow-ups served by libleptris 1.10.40+:
//! the `xsl:validate` instruction, `schema-element()` /
//! `schema-attribute()` node tests, substitution groups, and typed
//! atomization/casts over imported schema annotations. These pin the
//! engine-backed subset that moxml-rs exposes through
//! `SchemaAwareStylesheet`.

use moxml::document::Document;
use moxml::xslt::{SchemaAwareStylesheet, Stylesheet};

const SCHEMA: &str = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:element name="r">
    <xs:complexType>
      <xs:sequence>
        <xs:element name="item" type="xs:integer" maxOccurs="unbounded"/>
      </xs:sequence>
      <xs:attribute name="code" type="xs:integer"/>
      <xs:attribute name="when" type="xs:date"/>
    </xs:complexType>
  </xs:element>
</xs:schema>"#;

const SCHEMA_SUBSTITUTION: &str = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:element name="base" type="xs:anyType" abstract="true"/>
  <xs:element name="derived" type="xs:integer" substitutionGroup="base"/>
  <xs:element name="root">
    <xs:complexType>
      <xs:sequence><xs:element ref="base" maxOccurs="unbounded"/></xs:sequence>
    </xs:complexType>
  </xs:element>
</xs:schema>"#;

const SCHEMA_GLOBAL_ATTR: &str = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:attribute name="gcode" type="xs:integer"/>
  <xs:element name="r">
    <xs:complexType>
      <xs:sequence><xs:element name="item" type="xs:integer" maxOccurs="unbounded"/></xs:sequence>
      <xs:attribute ref="gcode"/>
    </xs:complexType>
  </xs:element>
</xs:schema>"#;

fn stylesheet(body: &str) -> String {
    format!(
        r#"<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:xs="http://www.w3.org/2001/XMLSchema" exclude-result-prefixes="xs">{body}</xsl:stylesheet>"#
    )
}

#[test]
fn xsl_validate_emits_validated_copies_and_rejects_invalid_operands() {
    let sheet = SchemaAwareStylesheet::compile(
        SCHEMA,
        &stylesheet(
            r#"<xsl:template match="/"><out>
              <xsl:validate select="/r"/>
            </out></xsl:template>"#,
        ),
    )
    .unwrap();
    let valid = Document::parse(b"<r code=\"7\"><item>1</item><item>2</item></r>").unwrap();
    let output = sheet.apply_to_string(&valid).unwrap();
    assert!(
        output.contains("<r code=\"7\"><item>1</item><item>2</item></r>"),
        "{output}"
    );

    let invalid = Document::parse(b"<r code=\"7\"><item>nope</item></r>").unwrap();
    let err = sheet.apply_to_string(&invalid).unwrap_err();
    let text = err.to_string();
    assert!(text.contains("XTTE1510"), "{text}");

    // lax validation leaves an undeclared operand untyped instead of
    // failing.
    let lax_sheet = SchemaAwareStylesheet::compile(
        SCHEMA,
        &stylesheet(
            r#"<xsl:template match="/"><out>
              <xsl:validate select="/other" validation="lax"/>
            </out></xsl:template>"#,
        ),
    )
    .unwrap();
    let undeclared = Document::parse(b"<other/>").unwrap();
    let output = lax_sheet.apply_to_string(&undeclared).unwrap();
    assert!(output.contains("<other/>"), "{output}");

    // A globally declared attribute validates and re-emits on the
    // pending parent (local attribute declarations are not resolved by
    // the engine's xsl:validate operand lookup yet).
    let attr_sheet = SchemaAwareStylesheet::compile(
        SCHEMA_GLOBAL_ATTR,
        &stylesheet(
            r#"<xsl:template match="/"><out><xsl:validate select="/r/@gcode"/></out></xsl:template>"#,
        ),
    )
    .unwrap();
    let doc = Document::parse(b"<r gcode=\"9\"><item>1</item></r>").unwrap();
    let output = attr_sheet.apply_to_string(&doc).unwrap();
    assert!(output.contains("gcode=\"9\""), "{output}");
}

#[test]
fn schema_element_patterns_match_declared_and_substitution_group_elements() {
    let sheet = SchemaAwareStylesheet::compile(
        SCHEMA,
        &stylesheet(
            r#"<xsl:template match="/"><out><xsl:apply-templates select="/r"/></out></xsl:template>
            <xsl:template match="schema-element(r)"><matched><xsl:value-of select="count(item)"/></matched></xsl:template>"#,
        ),
    )
    .unwrap();
    let doc = Document::parse(b"<r code=\"7\"><item>1</item><item>2</item></r>").unwrap();
    let output = sheet.apply_to_string(&doc).unwrap();
    assert!(output.contains("<matched>2</matched>"), "{output}");

    // schema-element() resolves substitution groups in the imported
    // schema: <derived> matches schema-element(base).
    let sub_sheet = SchemaAwareStylesheet::compile(
        SCHEMA_SUBSTITUTION,
        &stylesheet(
            r#"<xsl:template match="/"><out><xsl:apply-templates select="/root/derived"/></out></xsl:template>
            <xsl:template match="schema-element(base)"><hit><xsl:value-of select="."/></hit></xsl:template>"#,
        ),
    )
    .unwrap();
    let sub_doc = Document::parse(b"<root><derived>5</derived></root>").unwrap();
    let output = sub_sheet.apply_to_string(&sub_doc).unwrap();
    assert!(output.contains("<hit>5</hit>"), "{output}");
}

#[test]
fn schema_attribute_node_test_matches_in_xpath_expressions() {
    let sheet = SchemaAwareStylesheet::compile(
        SCHEMA,
        &stylesheet(
            r#"<xsl:template match="/"><out>
              <pred><xsl:value-of select="count(/r/@*[self::schema-attribute(code)])"/></pred>
              <step><xsl:value-of select="count(/r/@schema-attribute(code))"/></step>
            </out></xsl:template>"#,
        ),
    )
    .unwrap();
    let doc = Document::parse(b"<r code=\"7\"><item>1</item></r>").unwrap();
    let output = sheet.apply_to_string(&doc).unwrap();
    assert!(output.contains("<pred>1</pred>"), "{output}");
    assert!(output.contains("<step>1</step>"), "{output}");
}

#[test]
fn typed_atomization_casts_and_instance_of_use_schema_annotations() {
    let sheet = SchemaAwareStylesheet::compile(
        SCHEMA,
        &stylesheet(
            r#"<xsl:template match="/"><out>
              <inst><xsl:value-of select="data(/r/item[1]) instance of xs:integer"/></inst>
              <add><xsl:value-of select="data(/r/item[1]) + 1"/></add>
              <cast><xsl:value-of select="data(/r/item[2]) cast as xs:integer"/></cast>
              <castable><xsl:value-of select="data(/r/@code) castable as xs:integer"/></castable>
              <when><xsl:value-of select="data(/r/@when) instance of xs:date"/></when>
            </out></xsl:template>"#,
        ),
    )
    .unwrap();
    let doc =
        Document::parse(b"<r code=\"7\" when=\"2020-01-02\"><item>41</item><item>42</item></r>")
            .unwrap();
    let output = sheet.apply_to_string(&doc).unwrap();
    assert!(output.contains("<inst>true</inst>"), "{output}");
    assert!(output.contains("<add>42</add>"), "{output}");
    assert!(output.contains("<cast>42</cast>"), "{output}");
    assert!(output.contains("<castable>true</castable>"), "{output}");
    assert!(output.contains("<when>true</when>"), "{output}");
}

#[test]
fn typed_mode_strict_rejects_invalid_source_at_transform_time() {
    let sheet = SchemaAwareStylesheet::compile(
        SCHEMA,
        &stylesheet(
            r#"<xsl:mode typed="strict"/>
            <xsl:template match="/"><out><xsl:value-of select="count(/r/item)"/></out></xsl:template>"#,
        ),
    )
    .unwrap();
    let valid = Document::parse(b"<r><item>1</item></r>").unwrap();
    assert!(sheet
        .apply_to_string(&valid)
        .unwrap()
        .contains("<out>1</out>"));
    let invalid = Document::parse(b"<r><item>bad</item></r>").unwrap();
    let err = sheet.apply_to_string(&invalid).unwrap_err();
    assert!(err.to_string().contains("XTTE0590"), "{err}");
}

#[test]
fn schema_aware_plain_stylesheet_without_options_cannot_use_validate() {
    // `xsl:validate` requires an imported schema (XTSE1660) — the
    // compile fails loudly rather than silently ignoring validation.
    let err = Stylesheet::compile(&stylesheet(
        r#"<xsl:template match="/"><xsl:validate select="/r"/></xsl:template>"#,
    ))
    .unwrap_err();
    assert!(
        err.to_string().contains("XTSE1660") || err.to_string().contains("import-schema"),
        "{err}"
    );
}
