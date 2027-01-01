//! Schema-aware XSLT 3.0 and XSLT 3.0 streaming-mode parity tests.

use std::sync::{Arc, Mutex};

use moxml::document::Document;
use moxml::xslt::{
    self, CompileOptions, SchemaAwareStylesheet, StreamOptions, Stylesheet, ValidationMode,
};

type Seen = Arc<Mutex<Vec<(String, Option<String>)>>>;

const KXSL: &str = r#"xmlns:xsl="http://www.w3.org/1999/XSL/Transform""#;

fn schema_aware_stylesheet() -> String {
    format!(
        r#"<xsl:stylesheet {KXSL} xmlns:xs="http://www.w3.org/2001/XMLSchema" exclude-result-prefixes="xs" version="3.0">
          <xsl:import-schema><xs:schema><xs:element name="r" type="xs:integer"/></xs:schema></xsl:import-schema>
          <xsl:template match="/"><out><xsl:value-of select="count(/r)"/></out></xsl:template>
        </xsl:stylesheet>"#
    )
}

#[test]
fn schema_aware_inline_import_and_validate_source() {
    let xsl = schema_aware_stylesheet();
    let style = Stylesheet::compile_with_options(&xsl, &CompileOptions::new())
        .expect("schema-aware compile");
    assert!(style.is_schema_aware());

    let valid = Document::parse(b"<r>7</r>").unwrap();
    style.validate_source(&valid).expect("valid source");
    style
        .validate_source_with_mode(&valid, ValidationMode::Lax)
        .expect("valid source (lax)");

    let invalid = Document::parse(b"<r>not-an-integer</r>").unwrap();
    let err = style.validate_source(&invalid).unwrap_err();
    assert!(matches!(err, moxml::document::Error::Xslt(_)), "{err}");

    let out = style.apply_to_string(&valid).expect("apply");
    assert!(out.contains("<out>1</out>"), "out: {out}");
}

#[test]
fn schema_aware_compile_from_schema_and_stylesheet() {
    let schema = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:element name="r" type="xs:integer"/></xs:schema>"#;
    let stylesheet = format!(
        r#"<xsl:stylesheet {KXSL} version="3.0"><xsl:template match="/"><out><xsl:value-of select="count(/r)"/></out></xsl:template></xsl:stylesheet>"#
    );
    let sheet = SchemaAwareStylesheet::compile(schema, &stylesheet).unwrap();
    assert!(sheet.is_schema_aware());
    let valid = Document::parse(b"<r>7</r>").unwrap();
    sheet.validate_source(&valid).unwrap();
    let invalid = Document::parse(b"<r>bad</r>").unwrap();
    assert!(sheet.validate_source(&invalid).is_err());
    assert!(sheet
        .apply_to_string(&valid)
        .unwrap()
        .contains("<out>1</out>"));
    // `apply` alias returns a Document.
    let result = sheet.apply(&valid).unwrap();
    assert_eq!(result.local_name(result.root()).unwrap(), "out");
}

#[test]
fn schema_resolver_receives_location_and_base_uri() {
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    let xsd = b"<xs:schema xmlns:xs=\"http://www.w3.org/2001/XMLSchema\" targetNamespace=\"urn:t\" xmlns:t=\"urn:t\" elementFormDefault=\"qualified\"><xs:element name=\"doc\" type=\"xs:string\"/></xs:schema>".to_vec();
    let resolver = move |location: &str, base_uri: Option<&str>| -> Option<Vec<u8>> {
        seen2
            .lock()
            .unwrap()
            .push((location.to_string(), base_uri.map(str::to_string)));
        Some(xsd.clone())
    };
    let opts = CompileOptions::new()
        .base_uri("file:///bundled/styles/main.xsl")
        .schema_resolver(&resolver);
    let xsl = format!(
        r#"<xsl:stylesheet {KXSL} version="3.0">
          <xsl:import-schema namespace="urn:t" schema-location="s/core.xsd"/>
          <xsl:template match="/"><out/></xsl:template>
        </xsl:stylesheet>"#
    );
    let style = Stylesheet::compile_with_options(&xsl, &opts).expect("compile");
    assert!(style.is_schema_aware());
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1, "resolver calls: {seen:?}");
        assert_eq!(seen[0].0, "s/core.xsd");
        assert_eq!(
            seen[0].1.as_deref(),
            Some("file:///bundled/styles/main.xsl")
        );
    }
    let failing = |_location: &str, _base_uri: Option<&str>| -> Option<Vec<u8>> { None };
    let opts = CompileOptions::new().schema_resolver(&failing);
    assert!(Stylesheet::compile_with_options(&xsl, &opts).is_err());

    // The XSD 1.1 dialect flag is accepted.
    let xsd2 = b"<xs:schema xmlns:xs=\"http://www.w3.org/2001/XMLSchema\" targetNamespace=\"urn:t\" xmlns:t=\"urn:t\" elementFormDefault=\"qualified\"><xs:element name=\"doc\" type=\"xs:string\"/></xs:schema>".to_vec();
    let resolver2 =
        move |_location: &str, _base: Option<&str>| -> Option<Vec<u8>> { Some(xsd2.clone()) };
    let opts = CompileOptions::new()
        .xsd11(true)
        .schema_resolver(&resolver2);
    assert!(Stylesheet::compile_with_options(&xsl, &opts).is_ok());
}

#[test]
fn schema_aware_compile_with_schema_location_uses_provided_schema() {
    let schema = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:t" xmlns:t="urn:t" elementFormDefault="qualified"><xs:element name="doc" type="xs:string"/></xs:schema>"#;
    let stylesheet = format!(
        r#"<xsl:stylesheet {KXSL} version="3.0">
          <xsl:import-schema namespace="urn:t" schema-location="s/core.xsd"/>
          <xsl:template match="/"><out/></xsl:template>
        </xsl:stylesheet>"#
    );
    let sheet = SchemaAwareStylesheet::compile(schema, &stylesheet).unwrap();
    assert!(sheet.is_schema_aware());
    let doc = Document::parse(b"<t:doc xmlns:t=\"urn:t\">x</t:doc>").unwrap();
    sheet.validate_source(&doc).unwrap();
}

#[test]
fn validate_source_without_imported_schema_is_rejected() {
    let plain = Stylesheet::compile(&format!(
        r#"<xsl:stylesheet {KXSL} version="1.0"><xsl:template match="/"><out/></xsl:template></xsl:stylesheet>"#
    ))
    .unwrap();
    assert!(!plain.is_schema_aware());
    let doc = Document::parse(b"<r/>").unwrap();
    let err = plain.validate_source(&doc).unwrap_err();
    assert!(matches!(err, moxml::document::Error::Xslt(_)), "{err}");
    assert!(plain.into_schema_aware().is_err());
}

#[test]
fn streaming_transform_writes_to_sink_in_chunks() {
    let xsl = format!(
        r#"<xsl:stylesheet {KXSL} version="3.0">
          <xsl:mode streamable="yes"/>
          <xsl:template match="/"><out><xsl:apply-templates select="root/item"/></out></xsl:template>
          <xsl:template match="item"><x><xsl:value-of select="@id"/></x></xsl:template>
        </xsl:stylesheet>"#
    );
    let sheet = Stylesheet::compile(&xsl).expect("compile streamable sheet");
    sheet.check_streamable().expect("streamable");
    let xml = "<root><item id=\"1\"/><item id=\"2\"/><item id=\"3\"/></root>";
    let mut out = Vec::new();
    sheet
        .apply_stream(
            xml,
            &mut out,
            &StreamOptions::new()
                .with_require_streamable(true)
                .with_output_chunk(8),
        )
        .expect("stream apply");
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("<x>1</x>"), "{text}");
    assert!(text.contains("<x>2</x>"), "{text}");
    assert!(text.contains("<x>3</x>"), "{text}");

    // The document-based wrapper produces the same output.
    let doc = Document::parse(xml.as_bytes()).unwrap();
    let mut doc_out = Vec::new();
    sheet
        .apply_to_writer(&doc, &mut doc_out, &StreamOptions::new())
        .unwrap();
    assert_eq!(String::from_utf8(doc_out).unwrap(), text);

    // A stylesheet without a streamable mode fails require_streamable.
    let non_streaming = format!(
        r#"<xsl:stylesheet {KXSL} version="1.0"><xsl:template match="/"><out/></xsl:template></xsl:stylesheet>"#
    );
    let plain = Stylesheet::compile(&non_streaming).unwrap();
    let mut sink = Vec::new();
    let err = plain
        .apply_stream(
            "<root/>",
            &mut sink,
            &StreamOptions::new().with_require_streamable(true),
        )
        .unwrap_err();
    assert!(matches!(err, moxml::document::Error::Xslt(_)), "{err}");
}

#[test]
fn streaming_sink_write_error_surfaces_as_xslt_error() {
    struct FailingWriter;
    impl std::io::Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("disk full"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let xsl = format!(
        r#"<xsl:stylesheet {KXSL} version="3.0">
          <xsl:mode streamable="yes"/>
          <xsl:template match="/"><out><xsl:apply-templates select="root/item"/></out></xsl:template>
          <xsl:template match="item"><x><xsl:value-of select="@id"/></x></xsl:template>
        </xsl:stylesheet>"#
    );
    let sheet = Stylesheet::compile(&xsl).unwrap();
    let mut writer = FailingWriter;
    let err = sheet
        .apply_stream(
            "<root><item id=\"1\"/></root>",
            &mut writer,
            &StreamOptions::new(),
        )
        .unwrap_err();
    let text = err.to_string();
    assert!(text.contains("disk full"), "{text}");
}

#[test]
fn capabilities_report_schema_aware_and_streaming() {
    let caps = xslt::capabilities();
    assert!(caps.schema_aware);
    assert!(caps.streaming_mode);
    assert!(xslt::schema_aware_supported());
}
