//! Runnable libxml2/libxslt -> moxml-rs migration example
//! (moxml-ruby#967).
//!
//! Run:
//!   cargo run --quiet --example migration_libxml2

use moxml::c14n::{canonicalize, CanonicalizeOptions};
use moxml::document::Document;
use moxml::relaxng::Schema as RelaxNgSchema;
use moxml::xsd::Schema as XsdSchema;
use moxml::xslt::Stylesheet;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let xml = br#"<catalog><item id="1"><name>Alpha</name></item></catalog>"#;
    let doc = Document::parse(xml)?;

    // Query: libxml2 xmlXPathEvalExpression equivalent
    assert!(doc.xpath("//item/@id").is_ok());
    assert!(doc.xpath("//name").is_ok());

    // Serialize: model-defined long-form serialization
    let serialized = doc.to_xml()?;
    assert!(serialized.contains("<name>Alpha</name>"));

    // Validate: libxml2 xmlSchemaValidateDoc equivalent
    let xsd = XsdSchema::compile(
        r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
             <xs:element name="catalog">
               <xs:complexType><xs:sequence>
                 <xs:element name="item">
                   <xs:complexType><xs:sequence>
                     <xs:element name="name" type="xs:string"/>
                   </xs:sequence>
                   <xs:attribute name="id" type="xs:integer" use="required"/>
                   </xs:complexType>
                 </xs:element>
               </xs:sequence></xs:complexType>
             </xs:element>
           </xs:schema>"#,
    )?;
    assert!(xsd.is_valid(&doc));
    let invalid = Document::parse(b"<catalog><item/></catalog>")?;
    assert!(!xsd.is_valid(&invalid));

    // Validate: libxml2 RELAX NG equivalent
    let rng = RelaxNgSchema::compile(
        r#"<element name="catalog" xmlns="http://relaxng.org/ns/structure/1.0">
             <oneOrMore>
               <element name="item">
                 <element name="name"><text/></element>
                 <attribute name="id"/>
               </element>
             </oneOrMore>
           </element>"#,
    )?;
    assert!(rng.valid(&doc)?);

    // Transform: libxslt xsltproc equivalent (library path; the CLI has
    // no xslt subcommand yet).
    let sheet = Stylesheet::compile(
        r#"<xsl:stylesheet version="1.0"
             xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
             <xsl:template match="/">
               <count><xsl:value-of select="count(//item)"/></count>
             </xsl:template>
           </xsl:stylesheet>"#,
    )?;
    let output = sheet.apply_to_string(&doc)?;
    assert!(output.contains("<count>1</count>"));

    // Canonicalize: xmllint --c14n equivalent
    let canonical = canonicalize(&doc, &CanonicalizeOptions::default())?;
    assert!(canonical.contains("<name>Alpha</name>"));

    // Safe default: DOCTYPE is refused unless explicitly enabled.
    assert!(Document::parse(b"<!DOCTYPE x><x/>").is_err());

    println!("ok");
    Ok(())
}
