//! Stylesheet base URI (`CompileOptions::base_uri` / `compile_file`) for
//! relative `xsl:include` / `xsl:import` and `document()` resolution with
//! typed extension functions (libleptris 1.10.44 / #2762), and the
//! remaining catalog limitation of `document()`.

use std::fs;
use std::path::{Path, PathBuf};

use moxml::catalog::{Resolver, URIUtils};
use moxml::document::Document;
use moxml::extension::{
    FunctionArgKind, FunctionValue, TypedExtensionFunction, TypedExtensionFunctions,
};
use moxml::xslt::{CompileOptions, Stylesheet};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "moxml-xslt-baseuri-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        TempDir { path }
    }

    fn write(&self, name: &str, content: &str) -> PathBuf {
        let path = self.path.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, content).unwrap();
        path
    }

    fn path(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn upper_functions() -> TypedExtensionFunctions {
    TypedExtensionFunctions::new().with(TypedExtensionFunction::new(
        "urn:arrolio:ext",
        "upper",
        |call| {
            Ok(FunctionValue::string(
                call.arg_string(0).unwrap_or_default().to_uppercase(),
            ))
        },
    ))
}

fn stylesheets_root() -> String {
    r#"<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:my="urn:arrolio:ext" exclude-result-prefixes="my">
        <xsl:include href="../modules/inc.xsl"/>
        <xsl:import href="../modules/lib.xsl"/>
        <xsl:template match="/"><out>
          <inc><xsl:apply-templates select="/root/item" mode="inc"/></inc>
          <imp><xsl:apply-templates select="/root/item" mode="imp"/></imp>
        </out></xsl:template>
      </xsl:stylesheet>"#
        .to_string()
}

#[test]
fn base_uri_resolves_relative_includes_and_imports_for_typed_functions() {
    let dir = TempDir::new("include-import");
    dir.write(
        "modules/inc.xsl",
        r#"<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:my="urn:arrolio:ext">
          <xsl:template match="item" mode="inc">inc:<xsl:value-of select="my:upper(.)"/></xsl:template>
        </xsl:stylesheet>"#,
    );
    dir.write(
        "modules/lib.xsl",
        r#"<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:my="urn:arrolio:ext">
          <xsl:template match="item" mode="imp">imp:<xsl:value-of select="my:upper(.)"/></xsl:template>
        </xsl:stylesheet>"#,
    );
    let main = dir.write("styles/main.xsl", &stylesheets_root());
    let doc = Document::parse(b"<root><item>alpha</item></root>").unwrap();
    let functions = upper_functions();

    let main_path = main.to_string_lossy().into_owned();
    let main_uri = URIUtils::path_to_file_uri(&main_path);
    let source = fs::read_to_string(&main).unwrap();

    // Explicit base URI as a filesystem path, as a file:// URI, and the
    // compile_file convenience (the file path is the default base URI).
    let cases: Vec<(&str, Stylesheet)> = vec![
        (
            "path base_uri",
            Stylesheet::compile_with_options(&source, &CompileOptions::new().base_uri(&main_path))
                .unwrap(),
        ),
        (
            "file URI base_uri",
            Stylesheet::compile_with_options(&source, &CompileOptions::new().base_uri(&main_uri))
                .unwrap(),
        ),
        (
            "compile_file base",
            Stylesheet::compile_file(&main_path).unwrap(),
        ),
    ];
    for (label, sheet) in cases {
        let output = sheet
            .apply_to_string_with_typed_functions(&doc, &functions)
            .unwrap();
        assert!(output.contains("<inc>inc:ALPHA</inc>"), "{label}: {output}");
        assert!(output.contains("<imp>imp:ALPHA</imp>"), "{label}: {output}");
    }
}

#[test]
fn absolute_document_and_self_document_work_with_typed_functions() {
    let dir = TempDir::new("document-abs");
    let values = dir.write(
        "data/values.xml",
        r#"<values><value id="a">10</value><value id="b">20</value></values>"#,
    );
    let main = dir.path("styles/main.xsl");
    let main_src = format!(
        r#"<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:my="urn:arrolio:ext" exclude-result-prefixes="my">
          <xsl:template match="/"><out>
            <abs><xsl:value-of select="document('{values}')/values/value[@id='b']"/></abs>
            <typed><xsl:value-of select="my:describe(document('{values}')/values/value)"/></typed>
            <self><xsl:value-of select="count(document('')/*)"/></self>
          </out></xsl:template>
        </xsl:stylesheet>"#,
        values = values.display()
    );
    let main_path = main.to_string_lossy().into_owned();
    let sheet =
        Stylesheet::compile_with_options(&main_src, &CompileOptions::new().base_uri(&main_path))
            .unwrap();

    let describe = TypedExtensionFunction::new("urn:arrolio:ext", "describe", |call| {
        assert_eq!(call.arg_kind(0), FunctionArgKind::NodeSet);
        let nodes = call.arg_nodes(0);
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].name().as_deref(), Some("value"));
        assert_eq!(nodes[0].text().as_deref(), Some("10"));
        assert_eq!(nodes[1].text().as_deref(), Some("20"));
        Ok(FunctionValue::string(format!(
            "{}:{}",
            nodes[0].text().unwrap_or_default(),
            nodes[1].text().unwrap_or_default()
        )))
    });
    let functions = TypedExtensionFunctions::new().with(describe);
    let doc = Document::parse(b"<root/>").unwrap();
    let output = sheet
        .apply_to_string_with_typed_functions(&doc, &functions)
        .unwrap();
    assert!(output.contains("<abs>20</abs>"), "{output}");
    assert!(output.contains("<typed>10:20</typed>"), "{output}");
    assert!(output.contains("<self>1</self>"), "{output}");
}

#[test]
fn relative_document_resolves_against_base_uri_and_decodes_file_uri() {
    let dir = TempDir::new("document-limits");
    let values = dir.write(
        "styles/values.xml",
        r#"<values><value id="a">10</value><value id="b">20</value></values>"#,
    );
    let catalog = dir.write(
        "catalog.xml",
        &format!(
            r#"<?xml version="1.0"?>
<catalog xmlns="urn:oasis:names:tc:entity:xmlns:xml:catalog">
  <uri name="urn:moxml:test:doc" uri="{}"/>
</catalog>"#,
            URIUtils::path_to_file_uri(&values.to_string_lossy())
        ),
    );
    let resolver = Resolver::with_catalogs([catalog.to_string_lossy().into_owned()]);
    let values_uri = URIUtils::path_to_file_uri(&values.to_string_lossy());
    let main_src = format!(
        r#"<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
          <xsl:template match="/"><out>
            <abs><xsl:value-of select="count(document('{values}')/values/value)"/></abs>
            <relative><xsl:value-of select="count(document('values.xml')/values/value)"/></relative>
            <parent-relative><xsl:value-of select="count(document('../styles/values.xml')/values/value)"/></parent-relative>
            <catalog><xsl:value-of select="count(document('urn:moxml:test:doc')/values/value)"/></catalog>
            <file-uri><xsl:value-of select="count(document('{uri}')/values/value)"/></file-uri>
            <self><xsl:value-of select="count(document('')/*)"/></self>
          </out></xsl:template>
        </xsl:stylesheet>"#,
        values = values.display(),
        uri = values_uri
    );
    let main_path = dir.path("styles/main.xsl");
    let main_path_str = main_path.to_string_lossy().into_owned();
    let main_uri = URIUtils::path_to_file_uri(&main_path_str);
    // libleptris 1.10.44 (#2762) strips `file://` textually in
    // xslt_resolve_uri: on Windows `file:///C:/...` becomes `/C:/...`,
    // which the engine's file loader cannot open. Relative hrefs against
    // a filesystem-path base URI, absolute paths and `document('')` work
    // on every platform; file:// base and href resolution is pinned as
    // supported on non-Windows (engine Windows limitation, docs/xslt.md).
    let file_uri_base_resolves = !cfg!(windows);
    for (label, base_uri) in [
        ("path", main_path_str.as_str()),
        ("file URI", main_uri.as_str()),
    ] {
        let options = CompileOptions::new().base_uri(base_uri).catalog(&resolver);
        let sheet = Stylesheet::compile_with_options(&main_src, &options).unwrap();
        let doc = Document::parse(b"<root/>").unwrap();
        let output = sheet.apply_to_string(&doc).unwrap();
        let relative = if label == "file URI" && !file_uri_base_resolves {
            0
        } else {
            2
        };
        let file_uri = if cfg!(windows) { 0 } else { 2 };
        assert!(output.contains("<abs>2</abs>"), "{label}: {output}");
        // Catalog URI resolution is still not routed through the catalog
        // resolver, so the urn: lookup stays empty.
        assert!(
            output.contains(&format!("<relative>{relative}</relative>")),
            "{label}: {output}"
        );
        assert!(
            output.contains(&format!("<parent-relative>{relative}</parent-relative>")),
            "{label}: {output}"
        );
        assert!(output.contains("<catalog>0</catalog>"), "{label}: {output}");
        assert!(
            output.contains(&format!("<file-uri>{file_uri}</file-uri>")),
            "{label}: {output}"
        );
        assert!(output.contains("<self>1</self>"), "{label}: {output}");
    }
    // The temp values file never exists relative to the process CWD.
    assert!(!Path::new("values.xml").exists());
}

#[test]
fn document_base_uri_is_visible_to_xslt_and_xpath() {
    let style = Stylesheet::compile(
        r#"<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
          <xsl:template match="/"><out>
            <base><xsl:value-of select="base-uri(/)"/></base>
            <uri><xsl:value-of select="document-uri(/)"/></uri>
          </out></xsl:template>
        </xsl:stylesheet>"#,
    )
    .unwrap();
    let mut doc = Document::parse(b"<root/>").unwrap();
    doc.set_base_uri(Some("https://example.org/dir/doc.xml"));
    let output = style.apply_to_string(&doc).unwrap();
    assert!(
        output.contains("<base>https://example.org/dir/doc.xml</base>"),
        "{output}"
    );
    assert!(
        output.contains("<uri>https://example.org/dir/doc.xml</uri>"),
        "{output}"
    );
    let value = doc.xpath("string(base-uri(/))").unwrap().to_string_value();
    assert_eq!(value, "https://example.org/dir/doc.xml");
}
