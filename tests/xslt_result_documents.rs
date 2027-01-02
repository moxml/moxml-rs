//! `xsl:result-document` secondary-output collection
//! (`Stylesheet::apply_to_string_with_documents`), matching
//! moxml-ruby's `Stylesheet#apply_to_string(documents:)` contract:
//! `href => serialized` strings, AVT href/output attributes, named
//! `xsl:output` formats, text method, indentation and XML declarations.

use std::collections::HashMap;

use moxml::document::{Document, Error};
use moxml::extension::{ExtensionError, FunctionValue, TypedExtensionFunction};
use moxml::xslt::{Stylesheet, TransformOptions};

const KXSL: &str = r#"xmlns:xsl="http://www.w3.org/1999/XSL/Transform""#;

fn sheet(body: &str) -> String {
    format!(
        r#"<xsl:stylesheet {KXSL} xmlns:my="urn:test" exclude-result-prefixes="my" version="2.0">{body}</xsl:stylesheet>"#
    )
}

#[test]
fn collects_result_document_into_documents_map() {
    let style = Stylesheet::compile(&sheet(
        r#"<xsl:template match="/">
          <out/><xsl:result-document href="part.xml" omit-xml-declaration="yes"><p/></xsl:result-document>
        </xsl:template>"#,
    ))
    .unwrap();
    let doc = Document::parse(b"<r/>").unwrap();
    let mut documents = HashMap::new();
    let output = style
        .apply_to_string_with_documents(&doc, &mut documents)
        .unwrap();
    assert!(output.contains("<out/>"), "{output}");
    assert_eq!(documents.len(), 1, "{documents:?}");
    assert_eq!(documents.get("part.xml").map(String::as_str), Some("<p/>"));
}

#[test]
fn xml_declaration_follows_omit_xml_declaration() {
    let style = Stylesheet::compile(&sheet(
        r#"<xsl:template match="/">
          <out/>
          <xsl:result-document href="decl.xml"><x/></xsl:result-document>
          <xsl:result-document href="nodecl.xml" omit-xml-declaration="yes"><y/></xsl:result-document>
        </xsl:template>"#,
    ))
    .unwrap();
    let doc = Document::parse(b"<r/>").unwrap();
    let mut documents = HashMap::new();
    style
        .apply_to_string_with_documents(&doc, &mut documents)
        .unwrap();
    // The native engine serializer emits the declaration immediately
    // followed by the document (no separator newline).
    assert_eq!(
        documents.get("decl.xml").map(String::as_str),
        Some("<?xml version=\"1.0\" encoding=\"UTF-8\"?><x/>"),
        "{documents:?}"
    );
    assert_eq!(
        documents.get("nodecl.xml").map(String::as_str),
        Some("<y/>")
    );
}

#[test]
fn named_format_properties_and_indentation_are_applied() {
    let style = Stylesheet::compile(&sheet(
        r#"<xsl:output name="sub" method="xml" omit-xml-declaration="yes" indent="yes"/>
        <xsl:template match="/">
          <out>
            <xsl:result-document href="sub.xml" format="sub"><a><b/></a></xsl:result-document>
          </out>
        </xsl:template>"#,
    ))
    .unwrap();
    let doc = Document::parse(b"<r/>").unwrap();
    let mut documents = HashMap::new();
    let output = style
        .apply_to_string_with_documents(&doc, &mut documents)
        .unwrap();
    assert!(output.contains("<out/>"), "{output}");
    assert_eq!(
        documents.get("sub.xml").map(String::as_str),
        Some("<a>\n  <b/>\n</a>"),
        "{documents:?}"
    );
}

#[test]
fn text_method_and_avt_href_and_output_attributes() {
    let style = Stylesheet::compile(&sheet(
        r#"<xsl:template match="/">
          <out><xsl:for-each select="//i">
            <xsl:result-document href="{@n}.txt" method="text"><xsl:value-of select="."/></xsl:result-document>
          </xsl:for-each></out>
        </xsl:template>"#,
    ))
    .unwrap();
    let doc = Document::parse(b"<r><i n=\"a\">1</i><i n=\"b\">2</i></r>").unwrap();
    let mut documents = HashMap::new();
    style
        .apply_to_string_with_documents(&doc, &mut documents)
        .unwrap();
    assert_eq!(documents.get("a.txt").map(String::as_str), Some("1"));
    assert_eq!(documents.get("b.txt").map(String::as_str), Some("2"));
    assert_eq!(documents.len(), 2, "{documents:?}");

    // AVT in an output property: omit-xml-declaration="{$omit}".
    let avt = Stylesheet::compile(&sheet(
        r#"<xsl:template match="/">
          <out><xsl:result-document href="n.xml" omit-xml-declaration="{$omit}"><x/></xsl:result-document></out>
        </xsl:template>"#,
    ))
    .unwrap();
    let params = HashMap::from([("omit".to_string(), "yes".to_string())]);
    let mut documents = HashMap::new();
    avt.apply_to_string_with_options_and_documents(
        &doc,
        &TransformOptions::new().with_params(&params),
        &mut documents,
    )
    .unwrap();
    assert_eq!(documents.get("n.xml").map(String::as_str), Some("<x/>"));
}

#[test]
fn duplicate_href_keeps_the_last_serialized_result() {
    let style = Stylesheet::compile(&sheet(
        r#"<xsl:template match="/">
          <out>
            <xsl:result-document href="same.xml" omit-xml-declaration="yes"><first/></xsl:result-document>
            <xsl:result-document href="same.xml" omit-xml-declaration="yes"><second/></xsl:result-document>
          </out>
        </xsl:template>"#,
    ))
    .unwrap();
    let doc = Document::parse(b"<r/>").unwrap();
    let mut documents = HashMap::new();
    style
        .apply_to_string_with_documents(&doc, &mut documents)
        .unwrap();
    assert_eq!(
        documents.get("same.xml").map(String::as_str),
        Some("<second/>")
    );
}

#[test]
fn extension_functions_run_inside_captured_result_documents() {
    let style = Stylesheet::compile(&sheet(
        r#"<xsl:template match="/">
          <out><xsl:result-document href="fn.xml" omit-xml-declaration="yes">
            <v><xsl:value-of select="my:shout('hi')"/></v>
          </xsl:result-document></out>
        </xsl:template>"#,
    ))
    .unwrap();
    let doc = Document::parse(b"<r/>").unwrap();
    let shout = TypedExtensionFunction::new("urn:test", "shout", |call| {
        Ok(FunctionValue::string(
            call.arg_string(0).unwrap_or_default().to_uppercase(),
        ))
    });
    let options = TransformOptions::new().with_typed_function(shout);
    let mut documents = HashMap::new();
    style
        .apply_to_string_with_options_and_documents(&doc, &options, &mut documents)
        .unwrap();
    assert_eq!(
        documents.get("fn.xml").map(String::as_str),
        Some("<v>HI</v>")
    );
}

#[test]
fn collection_does_not_write_the_href_to_disk() {
    let path = std::env::temp_dir().join(format!(
        "moxml-result-document-{}-should-not-exist.xml",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let href = path.to_string_lossy().replace('&', "&amp;");
    let style = Stylesheet::compile(&sheet(&format!(
        r#"<xsl:template match="/">
          <out><xsl:result-document href="{href}" omit-xml-declaration="yes"><x/></xsl:result-document></out>
        </xsl:template>"#
    )))
    .unwrap();
    let doc = Document::parse(b"<r/>").unwrap();
    let mut documents = HashMap::new();
    style
        .apply_to_string_with_documents(&doc, &mut documents)
        .unwrap();
    assert_eq!(documents.get(&href).map(String::as_str), Some("<x/>"));
    assert!(!path.exists(), "capture must not write {}", path.display());
}

#[test]
fn stylesheets_without_result_documents_leave_the_map_untouched() {
    let style =
        Stylesheet::compile(&sheet(r#"<xsl:template match="/"><out/></xsl:template>"#)).unwrap();
    let doc = Document::parse(b"<r/>").unwrap();
    let mut documents = HashMap::from([("existing".to_string(), "keep".to_string())]);
    let output = style
        .apply_to_string_with_documents(&doc, &mut documents)
        .unwrap();
    assert!(output.contains("<out/>"), "{output}");
    assert_eq!(documents.len(), 1);
    assert_eq!(documents.get("existing").map(String::as_str), Some("keep"));
}

#[test]
fn errors_in_result_document_bodies_fail_the_transform() {
    let style = Stylesheet::compile(&sheet(
        r#"<xsl:template match="/">
          <out><xsl:result-document href="bad.xml" omit-xml-declaration="yes">
            <v><xsl:value-of select="my:boom()"/></v>
          </xsl:result-document></out>
        </xsl:template>"#,
    ))
    .unwrap();
    let doc = Document::parse(b"<r/>").unwrap();
    let boom = TypedExtensionFunction::new("urn:test", "boom", |_| {
        Err(ExtensionError::new("secondary failure"))
    });
    let options = TransformOptions::new().with_typed_function(boom);
    let mut documents = HashMap::new();
    let err = style
        .apply_to_string_with_options_and_documents(&doc, &options, &mut documents)
        .unwrap_err();
    assert!(matches!(err, Error::Xslt(_)), "{err}");
    let text = err.to_string();
    assert!(
        text.contains("secondary failure") || text.contains("result-document"),
        "{text}"
    );
}

#[test]
fn capture_handle_does_not_change_source_or_schema_compiles() {
    // A schema-aware stylesheet with a result-document still compiles
    // and validates through the capture path.
    let schema = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:element name="r" type="xs:integer"/></xs:schema>"#;
    let stylesheet = r#"<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
      <xsl:template match="/"><out>ok<xsl:result-document href="extra.xml" omit-xml-declaration="yes"><e/></xsl:result-document></out></xsl:template>
    </xsl:stylesheet>"#;
    let sheet = moxml::xslt::SchemaAwareStylesheet::compile(schema, stylesheet).unwrap();
    let doc = Document::parse(b"<r>7</r>").unwrap();
    sheet.validate_source(&doc).unwrap();
    let mut documents = HashMap::new();
    let output = sheet
        .apply_to_string_with_documents(&doc, &mut documents)
        .unwrap();
    assert!(output.contains("<out>ok"), "{output}");
    assert_eq!(documents.get("extra.xml").map(String::as_str), Some("<e/>"));
}

#[test]
fn result_documents_in_inlined_include_modules_are_captured() {
    let dir = std::env::temp_dir().join(format!("moxml-xslt-rd-include-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let included = dir.join("inc.xsl");
    let main = dir.join("main.xsl");
    std::fs::write(
    &included,
    r#"<xsl:stylesheet version="2.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
      <xsl:template match="/"><out/><xsl:result-document href="included.xml" omit-xml-declaration="yes"><from-include/></xsl:result-document></xsl:template>
    </xsl:stylesheet>"#,
)
.unwrap();
    std::fs::write(
        &main,
        r#"<xsl:stylesheet version="2.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
      <xsl:include href="inc.xsl"/>
    </xsl:stylesheet>"#,
    )
    .unwrap();
    let style = Stylesheet::compile_file(&main.to_string_lossy()).unwrap();
    let doc = Document::parse(b"<r/>").unwrap();
    let mut documents = HashMap::new();
    let output = style
        .apply_to_string_with_documents(&doc, &mut documents)
        .unwrap();
    assert!(output.contains("<out"), "{output}");
    assert_eq!(
        documents.get("included.xml").map(String::as_str),
        Some("<from-include/>"),
        "{documents:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn result_documents_in_engine_resolved_modules_are_captured() {
    // `Stylesheet::compile` passes no base URI/catalog, so moxml's
    // composition does not inline the module: the engine resolves the
    // absolute include itself and the native output-sink capture still
    // collects result-documents in that module.
    let dir = std::env::temp_dir().join(format!("moxml-xslt-rd-engine-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let included = dir.join("engine-inc.xsl");
    std::fs::write(
        &included,
        r#"<xsl:stylesheet version="2.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
          <xsl:template match="/"><out/><xsl:result-document href="engine-module.xml" omit-xml-declaration="yes"><from-engine-module/></xsl:result-document></xsl:template>
        </xsl:stylesheet>"#,
    )
    .unwrap();
    let href = included.to_string_lossy();
    let main = format!(
        r#"<xsl:stylesheet version="2.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
          <xsl:include href="{href}"/>
        </xsl:stylesheet>"#
    );
    let style = Stylesheet::compile(&main).unwrap();
    let doc = Document::parse(b"<r/>").unwrap();
    let mut documents = HashMap::new();
    let output = style
        .apply_to_string_with_documents(&doc, &mut documents)
        .unwrap();
    assert!(output.contains("<out"), "{output}");
    assert_eq!(
        documents.get("engine-module.xml").map(String::as_str),
        Some("<from-engine-module/>"),
        "{documents:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn native_output_properties_cdata_sections_are_applied() {
    // The native output-sink capture applies the engine serializer's
    // cdata-section-elements property directly.
    let style = Stylesheet::compile(&sheet(
        r#"<xsl:template match="/">
          <out><xsl:result-document href="cd.xml" omit-xml-declaration="yes" cdata-section-elements="code"><code>a&lt;b</code></xsl:result-document></out>
        </xsl:template>"#,
    ))
    .unwrap();
    let doc = Document::parse(b"<r/>").unwrap();
    let mut documents = HashMap::new();
    style
        .apply_to_string_with_documents(&doc, &mut documents)
        .unwrap();
    assert_eq!(
        documents.get("cd.xml").map(String::as_str),
        Some("<code><![CDATA[a<b]]></code>"),
        "{documents:?}"
    );
}
