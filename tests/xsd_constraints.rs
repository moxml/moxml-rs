//! XSD schema-component constraints, schema version selection and the
//! XSD 1.1 core constructs (#916): the Rust mirror of moxml/moxml-ruby's
//! schema compile gate.

use std::path::PathBuf;

use moxml::document::Document;
use moxml::xsd::{Schema, SchemaVersion};

const HEAD: &str = r###"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">"###;
const VC_HEAD: &str = r###"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:vc="http://www.w3.org/2007/XMLSchema-versioning" vc:minVersion="1.1">"###;

fn wrap(body: &str) -> String {
    format!("{HEAD}{body}</xs:schema>")
}

fn wrap11(body: &str) -> String {
    format!("{VC_HEAD}{body}</xs:schema>")
}

fn expect_invalid(body: &str, rule: &str) {
    let schema = wrap(body);
    match Schema::compile(&schema) {
        Ok(_) => panic!("schema unexpectedly accepted (expected {rule}): {schema}"),
        Err(error) => {
            let message = error.to_string();
            assert!(
                message.contains(rule),
                "expected rule {rule:?} in error, got: {message}"
            );
        }
    }
}

fn expect_valid(body: &str) {
    let schema = wrap(body);
    assert!(
        Schema::compile(&schema).is_ok(),
        "valid schema rejected: {schema}"
    );
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("moxml-rs-xsd-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn compile_rejects_component_constraint_violations() {
    // Names are NCNames.
    expect_invalid(
        r###"<xs:element name="1bad" type="xs:string"/>"###,
        "scc-name",
    );
    expect_invalid(
        r###"<xs:element name="ok"/><xs:element name="ok"/>"###,
        "scc-duplicate",
    );
    expect_invalid(
        r###"<xs:complexType name="t"/><xs:simpleType name="t"><xs:restriction base="xs:string"/></xs:simpleType>"###,
        "ct-props-correct",
    );

    // Occurrence constraints.
    expect_invalid(
        r###"<xs:complexType name="t"><xs:sequence minOccurs="2" maxOccurs="1"><xs:element name="a"/></xs:sequence></xs:complexType>"###,
        "scc-occurrence",
    );
    expect_invalid(
        r###"<xs:element name="e"><xs:complexType><xs:all>
             <xs:element name="a"/><xs:element name="a"/>
           </xs:all></xs:complexType></xs:element>"###,
        "scc-all",
    );

    // Facet values and applicability.
    expect_invalid(
        r###"<xs:simpleType name="s"><xs:restriction base="xs:integer">
             <xs:minInclusive value="abc"/>
           </xs:restriction></xs:simpleType>"###,
        "facet-value",
    );
    expect_invalid(
        r###"<xs:simpleType name="s"><xs:restriction base="xs:integer">
             <xs:maxLength value="3"/>
           </xs:restriction></xs:simpleType>"###,
        "facet-applicability",
    );
    expect_invalid(
        r###"<xs:simpleType name="s"><xs:restriction base="xs:string">
             <xs:pattern value="a{2,1}"/>
           </xs:restriction></xs:simpleType>"###,
        "pattern facet is not a valid XSD regular expression",
    );

    // Wildcards.
    expect_invalid(
        r###"<xs:element name="e"><xs:complexType><xs:sequence>
             <xs:any namespace="##any ##other"/>
           </xs:sequence></xs:complexType></xs:element>"###,
        "scc-wildcard",
    );

    // Type references resolve.
    expect_invalid(
        r###"<xs:element name="e" type="t_missing"/>"###,
        "scc-type-ref",
    );

    // Identity constraints: selector before field, restricted XPath.
    expect_invalid(
        r###"<xs:element name="e"><xs:complexType><xs:sequence>
             <xs:element name="a" maxOccurs="unbounded"/>
           </xs:sequence></xs:complexType>
           <xs:key name="k">
             <xs:field xpath="@id"/>
             <xs:selector xpath="a"/>
           </xs:key></xs:element>"###,
        "scc-ic",
    );
    expect_invalid(
        r###"<xs:element name="e"><xs:complexType><xs:sequence>
             <xs:element name="a" maxOccurs="unbounded"/>
           </xs:sequence></xs:complexType>
           <xs:key name="k">
             <xs:selector xpath="descendant::a"/>
             <xs:field xpath="@id"/>
           </xs:key></xs:element>"###,
        "c-selector-xpath",
    );

    // Annotation position / count and id uniqueness.
    expect_invalid(
        r###"<xs:complexType name="t"><xs:sequence/><xs:annotation/></xs:complexType>"###,
        "scc-annotation-position",
    );
    expect_invalid(
        r###"<xs:complexType name="t"><xs:annotation/><xs:annotation/></xs:complexType>"###,
        "scc-annotation-count",
    );
    expect_invalid(
        r###"<xs:element name="a" id="x"/><xs:element name="b" id="x"/>"###,
        "scc-id-unique",
    );
}

#[test]
fn compile_accepts_conforming_schemas_including_xpath_subset() {
    expect_valid(
        r###"
        <xs:element name="e" id="e">
          <xs:complexType>
            <xs:sequence>
              <xs:element name="a" maxOccurs="unbounded">
                <xs:complexType><xs:attribute name="id" type="xs:string"/></xs:complexType>
              </xs:element>
            </xs:sequence>
          </xs:complexType>
          <xs:key name="k">
            <xs:selector xpath="a | child::a"/>
            <xs:field xpath="@id"/>
          </xs:key>
        </xs:element>
        <xs:element name="f">
          <xs:complexType><xs:choice>
            <xs:element name="g" type="xs:positiveInteger"/>
            <xs:any namespace="##other" processContents="lax"/>
          </xs:choice></xs:complexType>
        </xs:element>
        <xs:simpleType name="code">
          <xs:restriction base="xs:string">
            <xs:pattern value="\p{IsBasicLatin}+"/>
          </xs:restriction>
        </xs:simpleType>
        "###,
    );
}

#[test]
fn schema_version_selection_drives_the_compile_gate() {
    assert_eq!(SchemaVersion::parse("auto").unwrap(), SchemaVersion::Auto);
    assert_eq!(SchemaVersion::parse("1.0").unwrap(), SchemaVersion::Xsd10);
    assert_eq!(SchemaVersion::parse("1.1").unwrap(), SchemaVersion::Xsd11);
    assert!(SchemaVersion::parse("2.0").is_err());
    assert_eq!(SchemaVersion::Auto.as_str(), "auto");
    assert_eq!(SchemaVersion::Xsd11.as_str(), "1.1");

    // XSD 1.1 relaxes simpleContent restriction bases to simple types;
    // XSD 1.0 rejects them.
    let simple_restriction = wrap(
        r###"<xs:complexType name="t"><xs:simpleContent>
             <xs:restriction base="xs:string"/>
           </xs:simpleContent></xs:complexType>"###,
    );
    let err = Schema::compile_with_version(&simple_restriction, SchemaVersion::Xsd10)
        .expect_err("XSD 1.0 rejects a simple-type simpleContent restriction base");
    assert!(err.to_string().contains("scc-simpleContent"), "{err}");
    let schema11 = Schema::compile_with_version(&simple_restriction, SchemaVersion::Xsd11)
        .expect("XSD 1.1 accepts a simple-type simpleContent restriction base");
    assert_eq!(schema11.version(), "1.1");
    assert!(Schema::compile_with_version(&simple_restriction, SchemaVersion::Auto).is_err());

    let marked = wrap11(
        r###"<xs:complexType name="t"><xs:simpleContent>
             <xs:restriction base="xs:string"/>
           </xs:simpleContent></xs:complexType>"###,
    );
    let auto = Schema::compile_with_version(&marked, SchemaVersion::Auto)
        .expect("auto-detect follows vc:minVersion=1.1");
    assert_eq!(auto.version(), "1.1");
    assert_eq!(auto.version(), SchemaVersion::Xsd11.as_str());

    // compile() follows the auto posture.
    let auto10 = Schema::compile(&wrap(r###"<xs:element name="a" type="xs:string"/>"###)).unwrap();
    assert_eq!(auto10.version(), "1.0");
}

#[test]
fn xsd11_core_constructs_compile() {
    let body = r###"
      <xs:defaultOpenContent mode="suffix">
        <xs:any namespace="##any" processContents="lax"/>
      </xs:defaultOpenContent>
      <xs:element name="doc">
        <xs:complexType>
          <xs:openContent mode="interleave">
            <xs:any namespace="##other" processContents="lax"/>
          </xs:openContent>
          <xs:sequence>
            <xs:element name="a" type="xs:dateTime"/>
            <xs:element name="alt" type="xs:anyType">
              <xs:alternative test="@kind = 'n'" type="xs:int"/>
              <xs:alternative type="xs:string"/>
            </xs:element>
          </xs:sequence>
          <xs:assert test="exists(a)"/>
        </xs:complexType>
      </xs:element>
      <xs:simpleType name="zoned">
        <xs:restriction base="xs:dateTime">
          <xs:explicitTimezone value="required"/>
          <xs:assertion test="$value castable as xs:dateTime"/>
        </xs:restriction>
      </xs:simpleType>
    "###;
    let schema = Schema::compile_with_version(&wrap11(body), SchemaVersion::Xsd11)
        .expect("XSD 1.1 core schema compiles");
    assert_eq!(schema.version(), "1.1");
    // An XSD 1.1 schema whose simpleContent restriction base is a
    // simple type also compiles under the explicit 1.1 selection.
    let relaxed = wrap(
        r###"<xs:complexType name="t"><xs:simpleContent>
             <xs:restriction base="xs:string"/>
           </xs:simpleContent></xs:complexType>"###,
    );
    assert!(Schema::compile_with_version(&relaxed, SchemaVersion::Xsd11).is_ok());
}

#[test]
fn xs_override_compiles_through_compile_file_with_version() {
    let dir = temp_dir("override");
    let base = dir.join("base.xsd");
    std::fs::write(
        &base,
        wrap(r###"<xs:element name="doc" type="xs:string"/>"###),
    )
    .unwrap();
    let main = dir.join("main.xsd");
    std::fs::write(
        &main,
        wrap(
            r###"<xs:override schemaLocation="base.xsd">
                 <xs:element name="doc" type="xs:int"/>
               </xs:override>"###,
        ),
    )
    .unwrap();
    let schema = Schema::compile_file_with_version(&main, SchemaVersion::Xsd11)
        .expect("xs:override compiles");
    assert_eq!(schema.version(), "1.1");
    assert!(schema.is_valid(&Document::parse(b"<doc>3</doc>").unwrap()));
    assert!(!schema.is_valid(&Document::parse(b"<doc>abc</doc>").unwrap()));
}

#[test]
fn engine_error_classes_are_reclassified_and_pattern_findings_dismissed() {
    let dir = temp_dir("pattern");
    let path = dir.join("pattern.xsd");
    std::fs::write(
        &path,
        r###"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:element name="note">
    <xs:complexType><xs:sequence>
      <xs:element name="e">
        <xs:simpleType><xs:restriction base="xs:string">
          <xs:pattern value="\p{Lu}*"/>
        </xs:restriction></xs:simpleType>
      </xs:element>
    </xs:sequence></xs:complexType>
  </xs:element>
</xs:schema>"###,
    )
    .unwrap();
    // The engine reports the pattern facet as an unsupported regular
    // expression; the facade refutes that error (the pattern is a
    // legal XSD regex) and compiles the schema.
    let schema = Schema::compile_file(&path).expect("pattern schema compiles");
    let good = Document::parse("<note><e>AB</e></note>".as_bytes()).unwrap();
    assert!(
        schema.is_valid(&good),
        "pattern-accepted value dismissed: {:?}",
        schema.validate(&good)
    );
    let bad = Document::parse("<note><e>ab</e></note>".as_bytes()).unwrap();
    assert!(
        !schema.is_valid(&bad),
        "pattern-rejected value must stay invalid"
    );

    // An invalid schema file is rejected by the compile gate.
    let invalid = dir.join("invalid.xsd");
    std::fs::write(
        &invalid,
        wrap(r###"<xs:element name="1bad" type="xs:string"/>"###),
    )
    .unwrap();
    let err = Schema::compile_file(&invalid).expect_err("invalid schema is rejected");
    assert!(err.to_string().contains("scc-name"), "{err}");
}

#[test]
fn include_target_namespace_mismatch_is_rejected() {
    let dir = temp_dir("include");
    let included = dir.join("included.xsd");
    std::fs::write(
        &included,
        r###"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:b">
             <xs:element name="b" type="xs:string"/>
           </xs:schema>"###,
    )
    .unwrap();
    let main = dir.join("main.xsd");
    std::fs::write(
        &main,
        r###"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:a">
             <xs:include schemaLocation="included.xsd"/>
           </xs:schema>"###,
    )
    .unwrap();
    let err = Schema::compile_file(&main).expect_err("include tns mismatch is rejected");
    assert!(err.to_string().contains("scc-include-tns"), "{err}");

    // compile_set_with_version compiles a conforming set.
    let set_schema = dir.join("set.xsd");
    std::fs::write(
        &set_schema,
        r###"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
             <xs:element name="ok" type="xs:string"/>
           </xs:schema>"###,
    )
    .unwrap();
    let schema = Schema::compile_set_with_version(&[set_schema], SchemaVersion::Xsd11)
        .expect("schema set compiles");
    assert_eq!(schema.version(), "1.1");
}

#[test]
fn mixed_content_extension_rule_matches_effective_content() {
    // NISO STS shape (#952): an attribute-only extension has no effective
    // content, so it inherits the mixed content type of its base (XSD 1.0
    // §3.4.2.3.3 cl. 3.2.1) and cos-ct-extends cl. 1.4.3.2.2.1 does not apply.
    expect_valid(
        r###"<xs:complexType name="mixedBase" mixed="true">
             <xs:sequence minOccurs="0" maxOccurs="unbounded">
               <xs:element name="em" type="xs:string"/>
             </xs:sequence>
           </xs:complexType>
           <xs:complexType name="derived"><xs:complexContent>
             <xs:extension base="mixedBase"><xs:attribute name="lang" type="xs:string"/></xs:extension>
           </xs:complexContent></xs:complexType>
           <xs:element name="p" type="derived"/>"###,
    );
    // A mixed extension of a mixed base stays valid.
    expect_valid(
        r###"<xs:complexType name="b" mixed="true"><xs:sequence>
             <xs:element name="a" type="xs:string"/></xs:sequence></xs:complexType>
           <xs:complexType name="d" mixed="true"><xs:complexContent>
             <xs:extension base="b"><xs:sequence><xs:element name="c" type="xs:string"/></xs:sequence></xs:extension>
           </xs:complexContent></xs:complexType>"###,
    );
    // An empty-content extension inherits the mixed base content type.
    expect_valid(
        r###"<xs:complexType name="b" mixed="true"><xs:sequence>
             <xs:element name="a" type="xs:string"/></xs:sequence></xs:complexType>
           <xs:complexType name="d"><xs:complexContent>
             <xs:extension base="b"><xs:sequence/></xs:extension>
           </xs:complexContent></xs:complexType>"###,
    );
    // A mixed extension of an empty base is allowed (cl. 1.4.3.2.1).
    expect_valid(
        r###"<xs:complexType name="b"><xs:attribute name="x" type="xs:string"/></xs:complexType>
           <xs:complexType name="d" mixed="true"><xs:complexContent>
             <xs:extension base="b"><xs:sequence><xs:element name="c" type="xs:string"/></xs:sequence></xs:extension>
           </xs:complexContent></xs:complexType>"###,
    );
    // An element-only extension of a mixed base is rejected.
    expect_invalid(
        r###"<xs:complexType name="b" mixed="true"><xs:sequence>
             <xs:element name="a" type="xs:string"/></xs:sequence></xs:complexType>
           <xs:complexType name="d"><xs:complexContent>
             <xs:extension base="b"><xs:sequence><xs:element name="c" type="xs:string"/></xs:sequence></xs:extension>
           </xs:complexContent></xs:complexType>"###,
        "derivation-ok",
    );
    // A mixed extension of an element-only base is rejected.
    expect_invalid(
        r###"<xs:complexType name="b"><xs:sequence>
             <xs:element name="a" type="xs:string"/></xs:sequence></xs:complexType>
           <xs:complexType name="d" mixed="true"><xs:complexContent>
             <xs:extension base="b"><xs:sequence><xs:element name="c" type="xs:string"/></xs:sequence></xs:extension>
           </xs:complexContent></xs:complexType>"###,
        "derivation-ok",
    );
    // A mixed extension with no particle of an element-only base is
    // rejected: the synthesized empty sequence is still mixed.
    expect_invalid(
        r###"<xs:complexType name="b"><xs:sequence>
             <xs:element name="a" type="xs:string"/></xs:sequence></xs:complexType>
           <xs:complexType name="d" mixed="true"><xs:complexContent>
             <xs:extension base="b"><xs:attribute name="x" type="xs:string"/></xs:extension>
           </xs:complexContent></xs:complexType>"###,
        "derivation-ok",
    );
}

#[test]
fn cross_document_attribute_only_extension_of_mixed_base_compiles() {
    // The NISO STS 1.2 MathML layer extends a mixed base from an
    // imported schema document with an attribute-only complexContent
    // extension (m:cn extending m:cn.content). The engine reports the
    // unprefixed mixed-content compile error; the facade's constraint
    // checker refutes it and compile_file succeeds.
    let dir = temp_dir("mixed-ext");
    let base = dir.join("base.xsd");
    std::fs::write(
        &base,
        r###"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
             targetNamespace="urn:base" xmlns:b="urn:base"
             elementFormDefault="qualified">
           <xs:complexType name="mixedBase" mixed="true">
             <xs:sequence minOccurs="0" maxOccurs="unbounded">
               <xs:element name="em" type="xs:string"/>
             </xs:sequence>
           </xs:complexType>
         </xs:schema>"###,
    )
    .unwrap();
    let main = dir.join("main.xsd");
    std::fs::write(
        &main,
        r###"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
             targetNamespace="urn:main" xmlns:t="urn:main" xmlns:b="urn:base"
             elementFormDefault="qualified">
           <xs:import namespace="urn:base" schemaLocation="base.xsd"/>
           <xs:complexType name="derived"><xs:complexContent>
             <xs:extension base="b:mixedBase"><xs:attribute name="lang" type="xs:string"/></xs:extension>
           </xs:complexContent></xs:complexType>
           <xs:element name="p" type="t:derived"/>
         </xs:schema>"###,
    )
    .unwrap();
    let schema = Schema::compile_file(&main).expect("cross-document STS-shape schema compiles");
    assert_eq!(schema.version(), "1.0");
}
