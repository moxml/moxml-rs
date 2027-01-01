//! OASIS XML Catalogs 1.1 resolver, NamespaceFixup and XInclude 1.0
//! parity tests (mirroring moxml-ruby's catalog/resolver_spec.rb,
//! x_include_spec.rb and catalog integration specs).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use moxml::catalog::uri::{Prefer, URIUtils};
use moxml::catalog::{CatalogDocument, CatalogErrorReason, Resolver};
use moxml::document::{Document, NodeKind};
use moxml::namespace_fixup;
use moxml::xinclude::{self, XIncludeErrorReason, XIncludeOptions};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> TempDir {
        let unique = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("moxml-rs-{label}-{}-{unique}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        TempDir { path }
    }

    fn write(&self, name: &str, content: &str) -> PathBuf {
        self.write_bytes(name, content.as_bytes())
    }

    fn write_bytes(&self, name: &str, content: &[u8]) -> PathBuf {
        let path = self.path.join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&path, content).unwrap();
        path
    }

    fn path(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn catalog_xml(dir: &TempDir, body: &str) -> String {
    catalog_xml_with(dir, body, "")
}

fn catalog_xml_with(_dir: &TempDir, body: &str, attributes: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?>\n<catalog xmlns=\"urn:oasis:names:tc:entity:xmlns:xml:catalog\"{attributes}>\n{body}\n</catalog>\n"
    )
}

fn file_uri(path: &Path) -> String {
    URIUtils::path_to_file_uri(&path.to_string_lossy())
}

// ---- Catalog: system identifiers -------------------------------------

#[test]
fn catalog_system_exact_rewrite_suffix_and_normalization() {
    let dir = TempDir::new("catalog-system");
    let catalog = dir.write(
        "catalog.xml",
        &catalog_xml(
            &dir,
            r#"
      <system systemId="http://example.com/a.dtd" uri="a.dtd"/>
      <system systemId="http://example.com/b.dtd" uri="b.dtd"/>
      <system systemId="http://example.com/a.dtd" uri="duplicate.dtd"/>
      <rewriteSystem systemIdStartString="http://example.com/dtds/"
                     rewritePrefix="file:///share/dtds/"/>
      <rewriteSystem systemIdStartString="http://example.com/dtds/docbook/"
                     rewritePrefix="file:///share/docbook/"/>
      <systemSuffix systemIdSuffix="suffix.dtd" uri="suffix-short.dtd"/>
      <systemSuffix systemIdSuffix="4.3/suffix.dtd" uri="suffix-long.dtd"/>
      <system systemId="urn:spaced:/a b.dtd" uri="spaced.dtd"/>
    "#,
        ),
    );
    let resolver = Resolver::with_catalogs([catalog.to_string_lossy().to_string()]);
    assert_eq!(
        resolver.resolve_system("http://example.com/a.dtd"),
        Some(file_uri(&dir.path("a.dtd")))
    );
    assert_eq!(
        resolver.resolve_system("http://example.com/b.dtd"),
        Some(file_uri(&dir.path("b.dtd")))
    );
    assert_eq!(
        resolver.resolve_system("http://example.com/missing.dtd"),
        None
    );
    assert_eq!(
        resolver.resolve_system("http://example.com/dtds/x.dtd"),
        Some("file:///share/dtds/x.dtd".to_string())
    );
    assert_eq!(
        resolver.resolve_system("http://example.com/dtds/docbook/x.dtd"),
        Some("file:///share/docbook/x.dtd".to_string())
    );
    // Longest suffix wins.
    assert_eq!(
        resolver.resolve_system("file:/local/suffix.dtd"),
        Some(file_uri(&dir.path("suffix-short.dtd")))
    );
    assert_eq!(
        resolver.resolve_system("file:/local/backup/4.3/suffix.dtd"),
        Some(file_uri(&dir.path("suffix-long.dtd")))
    );
    // Disallowed characters in system identifiers are percent-escaped on
    // both sides.
    assert_eq!(
        resolver.resolve_system("urn:spaced:/a%20b.dtd"),
        Some(file_uri(&dir.path("spaced.dtd")))
    );
}

#[test]
fn catalog_delegates_prefer_longest_and_stop_on_failure() {
    let dir = TempDir::new("catalog-delegate");
    dir.write(
        "delegated.xml",
        &catalog_xml(
            &dir,
            r#"<system systemId="urn:delegated:x" uri="delegated.dtd"/>"#,
        ),
    );
    dir.write(
        "delegated-short.xml",
        &catalog_xml(&dir, r#"<system systemId="urn:short:x" uri="short.dtd"/>"#),
    );
    let delegating = dir.write(
        "delegating.xml",
        &catalog_xml(
            &dir,
            r#"
      <delegateSystem systemIdStartString="urn:" catalog="delegated.xml"/>
      <delegateSystem systemIdStartString="urn:delegated:" catalog="delegated.xml"/>
      <nextCatalog catalog="delegated-short.xml"/>
    "#,
        ),
    );
    let resolver = Resolver::with_catalogs([delegating.to_string_lossy().to_string()]);
    assert_eq!(
        resolver.resolve_system("urn:delegated:x"),
        Some(file_uri(&dir.path("delegated.dtd")))
    );
    // Delegation that finds no match does not fall through to nextCatalog.
    assert_eq!(resolver.resolve_system("urn:short:x"), None);

    // Longest start string orders delegate catalogs first.
    dir.write(
        "del-short.xml",
        &catalog_xml(
            &dir,
            r#"<system systemId="urn:delegated:order" uri="short.dtd"/>"#,
        ),
    );
    dir.write(
        "del-long.xml",
        &catalog_xml(
            &dir,
            r#"<system systemId="urn:delegated:order" uri="long.dtd"/>"#,
        ),
    );
    let ordering = dir.write(
        "del-order.xml",
        &catalog_xml(
            &dir,
            r#"
      <delegateSystem systemIdStartString="urn:" catalog="del-short.xml"/>
      <delegateSystem systemIdStartString="urn:delegated:" catalog="del-long.xml"/>
    "#,
        ),
    );
    let resolver = Resolver::with_catalogs([ordering.to_string_lossy().to_string()]);
    assert_eq!(
        resolver.resolve_system("urn:delegated:order"),
        Some(file_uri(&dir.path("long.dtd")))
    );
}

#[test]
fn catalog_next_catalog_order_and_cycle_recovery() {
    let dir = TempDir::new("catalog-next");
    dir.write(
        "first-next.xml",
        &catalog_xml(
            &dir,
            r#"<system systemId="urn:multi:x" uri="first-next.dtd"/>"#,
        ),
    );
    dir.write(
        "second-next.xml",
        &catalog_xml(
            &dir,
            r#"<system systemId="urn:multi:x" uri="second-next.dtd"/>"#,
        ),
    );
    let main = dir.write(
        "multi-next.xml",
        &catalog_xml(
            &dir,
            r#"
      <nextCatalog catalog="first-next.xml"/>
      <nextCatalog catalog="second-next.xml"/>
    "#,
        ),
    );
    let resolver = Resolver::with_catalogs([main.to_string_lossy().to_string()]);
    assert_eq!(
        resolver.resolve_system("urn:multi:x"),
        Some(file_uri(&dir.path("first-next.dtd")))
    );

    // nextCatalog entries are inserted after the current catalog: the
    // current catalog's own entries still win.
    dir.write(
        "next.xml",
        &catalog_xml(
            &dir,
            r#"
      <system systemId="urn:next:x" uri="next.dtd"/>
      <system systemId="http://example.com/a.dtd" uri="next-a.dtd"/>
    "#,
        ),
    );
    let first = dir.write(
        "first.xml",
        &catalog_xml(
            &dir,
            r#"
      <nextCatalog catalog="next.xml"/>
      <system systemId="http://example.com/a.dtd" uri="first-a.dtd"/>
    "#,
        ),
    );
    let resolver = Resolver::with_catalogs([first.to_string_lossy().to_string()]);
    assert_eq!(
        resolver.resolve_system("http://example.com/a.dtd"),
        Some(file_uri(&dir.path("first-a.dtd")))
    );
    assert_eq!(
        resolver.resolve_system("urn:next:x"),
        Some(file_uri(&dir.path("next.dtd")))
    );

    // Missing, broken, wrong-namespace and self-cycling catalogs are
    // ignored per §8; nextCatalog cycles terminate.
    dir.write("broken.xml", "<catalog><not-closed>");
    dir.write(
        "wrong-ns.xml",
        r#"<catalog xmlns="urn:not-the-catalog-ns"><system systemId="urn:x" uri="x.dtd"/></catalog>"#,
    );
    let cycle = dir.write(
        "cycle.xml",
        &catalog_xml(
            &dir,
            r#"
      <nextCatalog catalog="cycle.xml"/>
      <system systemId="urn:cycle:x" uri="cycle.dtd"/>
    "#,
        ),
    );
    let resolver = Resolver::with_catalogs([
        dir.path("missing.xml").to_string_lossy().to_string(),
        dir.path("broken.xml").to_string_lossy().to_string(),
        dir.path("wrong-ns.xml").to_string_lossy().to_string(),
        cycle.to_string_lossy().to_string(),
    ]);
    assert_eq!(
        resolver.resolve_system("urn:cycle:x"),
        Some(file_uri(&dir.path("cycle.dtd")))
    );
    assert_eq!(resolver.resolve_system("urn:x"), None);
}

#[test]
fn catalog_public_identifiers_and_prefer() {
    let dir = TempDir::new("catalog-public");
    let catalog = dir.write(
        "catalog.xml",
        &catalog_xml(
            &dir,
            r#"
      <public publicId="-//OASIS//DTD DocBook XML V4.1.2//EN"
              uri="docbookx.dtd"/>
      <public publicId="-//Example, Inc.//DTD Report//EN" uri="report.dtd"/>
      <system systemId="http://example.com/system.dtd" uri="system.dtd"/>
      <group prefer="system">
        <public publicId="urn:publicid:-:TEST:DTD+DocBook+XML+V4.1.2:EN"
                uri="urn-mapped.dtd"/>
      </group>
      <public publicId="-//Both//EN" uri="both-public.dtd"/>
      <system systemId="urn:both" uri="both-system.dtd"/>
    "#,
        ),
    );
    let resolver = Resolver::with_catalogs([catalog.to_string_lossy().to_string()]);
    assert_eq!(
        resolver.resolve_public("-//OASIS//DTD   DocBook XML V4.1.2//EN"),
        Some(file_uri(&dir.path("docbookx.dtd")))
    );
    assert_eq!(
        resolver.resolve_public(" -//Example, Inc.//DTD Report//EN "),
        Some(file_uri(&dir.path("report.dtd")))
    );
    // urn:publicid: on the public entry matches the plain public id.
    assert_eq!(
        resolver.resolve_public("-//TEST//DTD DocBook XML V4.1.2//EN"),
        Some(file_uri(&dir.path("urn-mapped.dtd")))
    );
    // A matching system entry wins over a matching public entry.
    assert_eq!(
        resolver.resolve_external(Some("-//Both//EN"), Some("urn:both")),
        Some(file_uri(&dir.path("both-system.dtd")))
    );
    assert_eq!(resolver.prefer(), Prefer::Public);

    // prefer=public considers a public entry when no system entry
    // matches; prefer=system ignores it while a system id is present.
    let public_only = dir.write(
        "public-only.xml",
        &catalog_xml(&dir, r#"<public publicId="-//Both//EN" uri="public.dtd"/>"#),
    );
    let public_first = Resolver::with_catalogs([public_only.to_string_lossy().to_string()]);
    assert_eq!(
        public_first.resolve_external(Some("-//Both//EN"), Some("http://example.com/doc.dtd")),
        Some(file_uri(&dir.path("public.dtd")))
    );
    let system_first = Resolver::with_catalogs([public_only.to_string_lossy().to_string()])
        .with_prefer(Prefer::System);
    assert_eq!(
        system_first.resolve_external(Some("-//Both//EN"), Some("http://example.com/doc.dtd")),
        None
    );
    assert_eq!(
        system_first.resolve_public("-//Both//EN"),
        Some(file_uri(&dir.path("public.dtd")))
    );

    // Catalog and group prefer attributes override the resolver default.
    let system_pref = dir.write(
        "system-pref.xml",
        &catalog_xml_with(
            &dir,
            r#"<public publicId="-//Both//EN" uri="public.dtd"/>"#,
            " prefer=\"system\"",
        ),
    );
    let resolver = Resolver::with_catalogs([system_pref.to_string_lossy().to_string()]);
    assert_eq!(
        resolver.resolve_external(Some("-//Both//EN"), Some("http://example.com/doc.dtd")),
        None
    );
    let grouped = dir.write(
        "group-pref.xml",
        &catalog_xml_with(
            &dir,
            r#"
      <group prefer="public">
        <public publicId="-//Both//EN" uri="public.dtd"/>
      </group>
      <public publicId="-//Other//EN" uri="other.dtd"/>
    "#,
            " prefer=\"system\"",
        ),
    );
    let resolver = Resolver::with_catalogs([grouped.to_string_lossy().to_string()]);
    assert_eq!(
        resolver.resolve_external(Some("-//Both//EN"), Some("http://example.com/doc.dtd")),
        Some(file_uri(&dir.path("public.dtd")))
    );
    assert_eq!(
        resolver.resolve_external(Some("-//Other//EN"), Some("http://example.com/doc.dtd")),
        None
    );
}

#[test]
fn catalog_uri_resolution_rewrite_suffix_and_relative_base() {
    let dir = TempDir::new("catalog-uri");
    let catalog = dir.write(
        "catalog.xml",
        &catalog_xml(
            &dir,
            r#"
      <uri name="http://example.com/schema.xsd" uri="schema.xsd"/>
      <uri name="http://example.com/styles/base.xsl" uri="base.xsl"/>
      <rewriteURI uriStartString="http://example.com/mirror/"
                  rewritePrefix="file:///share/mirror/"/>
      <rewriteURI uriStartString="http://example.com/mirror/sub/"
                  rewritePrefix="file:///share/mirror-sub/"/>
      <uriSuffix uriSuffix="/tail.xsl" uri="tail-short.xsl"/>
      <uriSuffix uriSuffix="/v2/tail.xsl" uri="tail-long.xsl"/>
    "#,
        ),
    );
    let resolver = Resolver::with_catalogs([catalog.to_string_lossy().to_string()]);
    assert_eq!(
        resolver.resolve_uri("http://example.com/schema.xsd", None),
        Some(file_uri(&dir.path("schema.xsd")))
    );
    assert_eq!(
        resolver.resolve_uri("http://example.com/mirror/x.xsl", None),
        Some("file:///share/mirror/x.xsl".to_string())
    );
    assert_eq!(
        resolver.resolve_uri("http://example.com/mirror/sub/x.xsl", None),
        Some("file:///share/mirror-sub/x.xsl".to_string())
    );
    assert_eq!(
        resolver.resolve_uri("http://example.com/a/tail.xsl", None),
        Some(file_uri(&dir.path("tail-short.xsl")))
    );
    assert_eq!(
        resolver.resolve_uri("http://example.com/a/v2/tail.xsl", None),
        Some(file_uri(&dir.path("tail-long.xsl")))
    );
    // A relative reference is retried in its absolute form when a base
    // URI is supplied.
    assert_eq!(
        resolver.resolve_uri("schema.xsd", Some("http://example.com/doc.xml")),
        Some(file_uri(&dir.path("schema.xsd")))
    );
    assert_eq!(
        resolver.resolve_uri("http://example.com/missing.xsd", None),
        None
    );
}

#[test]
fn catalog_xml_base_group_inheritance_and_preloaded_document() {
    let dir = TempDir::new("catalog-base");
    dir.write("sub/real.dtd", "<!ELEMENT x ANY>");
    let catalog = dir.write(
        "catalog.xml",
        &catalog_xml(
            &dir,
            r#"
      <group xml:base="sub/">
        <system systemId="urn:base" uri="real.dtd"/>
      </group>
    "#,
        ),
    );
    let resolver = Resolver::with_catalogs([catalog.to_string_lossy().to_string()]);
    assert_eq!(
        resolver.resolve_system("urn:base"),
        Some(file_uri(&dir.path("sub/real.dtd")))
    );

    let source = catalog_xml(
        &dir,
        r#"<system systemId="urn:preloaded" uri="preloaded.dtd"/>"#,
    );
    let document = CatalogDocument::parse(&source, Some(&file_uri(&dir.path("cat.xml")))).unwrap();
    assert_eq!(document.entries().len(), 1);
    let resolver = Resolver::with_catalogs(Vec::<String>::new()).with_document(document);
    assert_eq!(
        resolver.resolve_system("urn:preloaded"),
        Some(file_uri(&dir.path("preloaded.dtd")))
    );
}

#[test]
fn catalog_read_posture_reasons() {
    let dir = TempDir::new("catalog-posture");
    let target = dir.write("doc.dtd", "<!ELEMENT r ANY>");
    let resolver = Resolver::with_catalogs(Vec::<String>::new());
    assert_eq!(
        resolver.read(&file_uri(&target)).unwrap(),
        "<!ELEMENT r ANY>"
    );
    assert_eq!(
        resolver.read_local(&file_uri(&target)).unwrap(),
        "<!ELEMENT r ANY>"
    );

    let no_local = Resolver::with_catalogs(Vec::<String>::new()).with_allow_local_files(false);
    let err = no_local.read(&file_uri(&target)).unwrap_err();
    assert_eq!(err.reason(), CatalogErrorReason::LocalFileDisabled);

    let err = resolver.read("http://example.com/doc.dtd").unwrap_err();
    assert_eq!(err.reason(), CatalogErrorReason::NetworkDisabled);
    let network_open = Resolver::with_catalogs(Vec::<String>::new()).with_no_network(false);
    let err = network_open.read("http://example.com/doc.dtd").unwrap_err();
    assert_eq!(err.reason(), CatalogErrorReason::UnsupportedScheme);

    let err = resolver.read("ftp://example.com/doc.dtd").unwrap_err();
    assert_eq!(err.reason(), CatalogErrorReason::UnsupportedScheme);

    let disabled = Resolver::with_catalogs(Vec::<String>::new())
        .with_policy(Some(&moxml::document::ParserPolicy::default()));
    assert!(disabled.disabled());
    assert_eq!(
        disabled.read(&file_uri(&target)).unwrap_err().reason(),
        CatalogErrorReason::PolicyDisabled
    );
    assert_eq!(disabled.resolve_system("urn:any"), None);
}

#[test]
fn catalog_invalid_documents_are_rejected() {
    let err = CatalogDocument::parse("<catalog><broken>", None).unwrap_err();
    assert_eq!(err.reason(), CatalogErrorReason::Malformed);
    let err = CatalogDocument::parse(
        r#"<catalog xmlns="urn:not-catalog"><uri name="x" uri="y"/></catalog>"#,
        None,
    )
    .unwrap_err();
    assert_eq!(err.reason(), CatalogErrorReason::Malformed);
}

// ---- NamespaceFixup --------------------------------------------------

#[test]
fn namespace_fixup_markup_and_copy_paths() {
    let src = Document::parse(
        b"<r xmlns:p=\"urn:src\" xmlns=\"urn:def\"><wrap><p:b at=\"1\">hi</p:b></wrap></r>",
    )
    .unwrap();
    let wrap = src.child_elements(src.root()).unwrap()[0];
    let b = src.child_elements(wrap).unwrap()[0];
    let out = namespace_fixup::markup(&src, b).unwrap();
    assert!(out.contains("xmlns:p=\"urn:src\""), "{out}");
    assert!(out.contains("xmlns=\"urn:def\""), "{out}");

    let host = Document::parse(b"<r xmlns:p=\"urn:host\" xmlns=\"urn:host\"/>").unwrap();
    let mut host = host;
    let root = host.root();
    let copied = namespace_fixup::copy(&src, b, &mut host, Some(root), false).unwrap();
    host.append_child(root, copied).unwrap();
    let serialized = host.to_xml().unwrap();
    assert!(serialized.contains("xmlns:p=\"urn:src\""), "{serialized}");
    assert!(serialized.contains("xmlns=\"urn:def\""), "{serialized}");
    assert_eq!(
        host.namespace_uri(copied).unwrap().as_deref(),
        Some("urn:src")
    );
}

// ---- XInclude --------------------------------------------------------

fn parse_with_xinclude(dir: &TempDir, xml: &str, options: XIncludeOptions) -> Document {
    let path = dir.path("main.xml");
    let mut document = Document::parse_with_config(
        xml.as_bytes(),
        &moxml::document::ParseConfig {
            base_uri: Some(path.to_string_lossy().to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    xinclude::process_with_options(&mut document, &options).unwrap();
    document
}

fn xinclude_doc(xml: &str, options: XIncludeOptions) -> Document {
    let mut document = Document::parse(xml.as_bytes()).unwrap();
    xinclude::process_with_options(&mut document, &options).unwrap();
    document
}

#[test]
fn xinclude_xml_nested_and_text_modes() {
    let dir = TempDir::new("xinclude-modes");
    dir.write("inc.xml", "<inc><b>included</b></inc>");
    dir.write(
        "nested.xml",
        "<outer><xi:include xmlns:xi=\"http://www.w3.org/2001/XInclude\" href=\"inc.xml\"/></outer>",
    );
    dir.write("snippet.xml", "<raw>text</raw>");
    dir.write_bytes("latin1.txt", b"caf\xE9");

    let doc = parse_with_xinclude(
        &dir,
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><a/><xi:include href=\"inc.xml\"/><c/></r>",
        XIncludeOptions::new(),
    );
    let names: Vec<String> = doc
        .child_elements(doc.root())
        .unwrap()
        .into_iter()
        .map(|id| doc.local_name(id).unwrap())
        .collect();
    assert_eq!(names, vec!["a", "inc", "c"]);
    let b = doc.at_xpath("//inc/b", &HashMap::new()).unwrap().unwrap();
    assert_eq!(doc.text(b).unwrap(), "included");

    let doc = parse_with_xinclude(
        &dir,
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"nested.xml\"/></r>",
        XIncludeOptions::new(),
    );
    let outer = doc
        .at_xpath("//outer/inc/b", &HashMap::new())
        .unwrap()
        .unwrap();
    assert_eq!(doc.text(outer).unwrap(), "included");

    let doc = parse_with_xinclude(
        &dir,
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"snippet.xml\" parse=\"text\"/></r>",
        XIncludeOptions::new(),
    );
    assert!(doc.child_elements(doc.root()).unwrap().is_empty());
    assert_eq!(doc.text(doc.root()).unwrap(), "<raw>text</raw>");

    let doc = parse_with_xinclude(
        &dir,
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"latin1.txt\" parse=\"text\" encoding=\"ISO-8859-1\"/></r>",
        XIncludeOptions::new(),
    );
    assert_eq!(doc.text(doc.root()).unwrap(), "café");

    // Inline content without href for parse="text" serializes the source.
    let doc = xinclude_doc(
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include parse=\"text\"/></r>",
        XIncludeOptions::new(),
    );
    assert!(doc.text(doc.root()).unwrap().contains("<r"));

    // accept / accept-language are ignored.
    let doc = parse_with_xinclude(
        &dir,
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"inc.xml\" accept=\"application/xml\" accept-language=\"en\"/></r>",
        XIncludeOptions::new(),
    );
    assert!(doc.at_xpath("//inc/b", &HashMap::new()).unwrap().is_some());
}

#[test]
fn xinclude_rejects_invalid_parse_and_xpointer_attributes() {
    let dir = TempDir::new("xinclude-invalid");
    dir.write("inc.xml", "<inc/>");
    let path = dir.path("main.xml");
    for xml in [
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"inc.xml\" parse=\"json\"/></r>",
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"inc.xml\" parse=\"text\" xpointer=\"element(/1)\"/></r>",
    ] {
        let mut document = Document::parse_with_config(
            xml.as_bytes(),
            &moxml::document::ParseConfig {
                base_uri: Some(path.to_string_lossy().to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        let err =
            xinclude::process_with_options(&mut document, &XIncludeOptions::new()).unwrap_err();
        assert_eq!(err.reason(), XIncludeErrorReason::MalformedInclude);
    }
}

#[test]
fn xinclude_fallback_and_resource_errors() {
    let dir = TempDir::new("xinclude-fallback");
    dir.write("inc.xml", "<inc><b>included</b></inc>");

    // Missing resource -> fallback content.
    let doc = parse_with_xinclude(
        &dir,
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"missing.xml\"><xi:fallback><fb>used</fb></xi:fallback></xi:include></r>",
        XIncludeOptions::new(),
    );
    let names: Vec<String> = doc
        .child_elements(doc.root())
        .unwrap()
        .into_iter()
        .map(|id| doc.local_name(id).unwrap())
        .collect();
    assert_eq!(names, vec!["fb"]);
    let fb = doc.child_elements(doc.root()).unwrap()[0];
    assert_eq!(doc.text(fb).unwrap(), "used");

    // xi:include inside fallback content is processed.
    let doc = parse_with_xinclude(
        &dir,
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"missing.xml\"><xi:fallback><xi:include href=\"inc.xml\"/></xi:fallback></xi:include></r>",
        XIncludeOptions::new(),
    );
    let b = doc.at_xpath("//inc/b", &HashMap::new()).unwrap().unwrap();
    assert_eq!(doc.text(b).unwrap(), "included");

    // Failing XPointer -> fallback.
    let doc = parse_with_xinclude(
        &dir,
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"inc.xml\" xpointer=\"element(/1/9)\"><xi:fallback><fb/></xi:fallback></xi:include></r>",
        XIncludeOptions::new(),
    );
    assert_eq!(
        doc.local_name(doc.child_elements(doc.root()).unwrap()[0])
            .unwrap(),
        "fb"
    );

    // No fallback -> resource error.
    let path = dir.path("main.xml");
    let mut document = Document::parse_with_config(
        b"<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"missing.xml\"/></r>",
        &moxml::document::ParseConfig {
            base_uri: Some(path.to_string_lossy().to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    let err = xinclude::process_with_options(&mut document, &XIncludeOptions::new()).unwrap_err();
    assert_eq!(err.reason(), XIncludeErrorReason::ResourceError);
    assert_eq!(err.href(), Some("missing.xml"));

    // More than one fallback and stray fallbacks are malformed.
    for xml in [
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"inc.xml\"><xi:fallback/><xi:fallback/></xi:include></r>",
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:fallback/></r>",
    ] {
        let mut document = Document::parse_with_config(
            xml.as_bytes(),
            &moxml::document::ParseConfig {
                base_uri: Some(path.to_string_lossy().to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        let err =
            xinclude::process_with_options(&mut document, &XIncludeOptions::new()).unwrap_err();
        assert_eq!(err.reason(), XIncludeErrorReason::MalformedInclude);
    }
}

#[test]
fn xinclude_loop_detection() {
    let dir = TempDir::new("xinclude-loop");
    dir.write(
        "a.xml",
        "<a xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"b.xml\"/></a>",
    );
    dir.write(
        "b.xml",
        "<b xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"a.xml\"/></b>",
    );
    let mut document = Document::parse_with_config(
        &std::fs::read(dir.path("a.xml")).unwrap(),
        &moxml::document::ParseConfig {
            base_uri: Some(dir.path("a.xml").to_string_lossy().to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    let err = xinclude::process_with_options(&mut document, &XIncludeOptions::new()).unwrap_err();
    assert_eq!(err.reason(), XIncludeErrorReason::InclusionLoop);

    // Same-document inclusion loop.
    let path = dir.path("same.xml");
    let mut document = Document::parse_with_config(
        b"<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"\" xpointer=\"element(/1)\"/></r>",
        &moxml::document::ParseConfig {
            base_uri: Some(path.to_string_lossy().to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    let err = xinclude::process_with_options(&mut document, &XIncludeOptions::new()).unwrap_err();
    assert_eq!(err.reason(), XIncludeErrorReason::InclusionLoop);

    // Same resource with different xpointers when not nested is allowed.
    dir.write("twice.xml", "<t><one>1</one><two>2</two></t>");
    let doc = parse_with_xinclude(
        &dir,
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"twice.xml\" xpointer=\"element(/1/1)\"/><xi:include href=\"twice.xml\" xpointer=\"element(/1/2)\"/></r>",
        XIncludeOptions::new(),
    );
    let names: Vec<String> = doc
        .child_elements(doc.root())
        .unwrap()
        .into_iter()
        .map(|id| doc.local_name(id).unwrap())
        .collect();
    assert_eq!(names, vec!["one", "two"]);
}

#[test]
fn xinclude_xml_base_fixup() {
    let dir = TempDir::new("xinclude-base");
    dir.write("inc.xml", "<inc><b>included</b></inc>");
    dir.write("sub/inc.xml", "<inc><b>hi</b></inc>");
    dir.write(
        "sub/baseinc.xml",
        "<inc xml:base=\"other/\"><b>hi</b></inc>",
    );
    dir.write("sub/real.xml", "<real/>");

    let doc = parse_with_xinclude(
        &dir,
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"sub/inc.xml\"/></r>",
        XIncludeOptions::new(),
    );
    let inc = doc.at_xpath("//inc", &HashMap::new()).unwrap().unwrap();
    assert_eq!(
        doc.attribute(inc, "xml:base").unwrap().unwrap().value,
        "sub/inc.xml"
    );

    let doc = parse_with_xinclude(
        &dir,
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"sub/baseinc.xml\"/></r>",
        XIncludeOptions::new(),
    );
    let inc = doc.at_xpath("//inc", &HashMap::new()).unwrap().unwrap();
    assert_eq!(
        doc.attribute(inc, "xml:base").unwrap().unwrap().value,
        "sub/other/"
    );

    let doc = parse_with_xinclude(
        &dir,
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\" xml:base=\"sub/\"><xi:include href=\"real.xml\"/></r>",
        XIncludeOptions::new(),
    );
    let real = doc.at_xpath("//real", &HashMap::new()).unwrap().unwrap();
    assert_eq!(
        doc.attribute(real, "xml:base").unwrap().unwrap().value,
        "real.xml"
    );

    // xpointer-selected element keeps its base URI.
    let doc = parse_with_xinclude(
        &dir,
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"inc.xml\" xpointer=\"element(/1/1)\"/></r>",
        XIncludeOptions::new(),
    );
    let b = doc.at_xpath("//b", &HashMap::new()).unwrap().unwrap();
    assert_eq!(
        doc.attribute(b, "xml:base").unwrap().unwrap().value,
        "inc.xml"
    );
}

#[test]
fn xinclude_namespace_fixup_cases() {
    let dir = TempDir::new("xinclude-ns");
    dir.write(
        "pinc.xml",
        "<p:inc xmlns:p=\"urn:src\"><p:b>hi</p:b></p:inc>",
    );
    dir.write("dflt.xml", "<inc xmlns=\"urn:src\"><b>hi</b></inc>");
    dir.write(
        "deep.xml",
        "<inc xmlns:p=\"urn:src\" xmlns=\"urn:dflt\"><wrap><p:b>hi</p:b></wrap></inc>",
    );

    // Included prefix shadowing the host prefix.
    let doc = parse_with_xinclude(
        &dir,
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\" xmlns:p=\"urn:host\"><xi:include href=\"pinc.xml\"/></r>",
        XIncludeOptions::new(),
    );
    let inc = doc.child_elements(doc.root()).unwrap()[0];
    assert_eq!(doc.local_name(inc).unwrap(), "inc");
    assert_eq!(doc.namespace_uri(inc).unwrap().as_deref(), Some("urn:src"));
    let b = doc
        .at_xpath("//*[local-name()='b']", &HashMap::new())
        .unwrap()
        .unwrap();
    assert_eq!(doc.namespace_uri(b).unwrap().as_deref(), Some("urn:src"));

    // Default namespaces are preserved and undeclared against a host default.
    let doc = parse_with_xinclude(
        &dir,
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\" xmlns=\"urn:host\"><xi:include href=\"dflt.xml\"/></r>",
        XIncludeOptions::new(),
    );
    let inc = doc.child_elements(doc.root()).unwrap()[0];
    assert_eq!(doc.namespace_uri(inc).unwrap().as_deref(), Some("urn:src"));
    let child = doc.child_elements(inc).unwrap()[0];
    assert_eq!(
        doc.namespace_uri(child).unwrap().as_deref(),
        Some("urn:src")
    );
    let xml = doc.to_xml().unwrap();
    assert!(xml.contains("xmlns=\"urn:src\""), "{xml}");

    // No-namespace included element gains xmlns="" under a host default.
    dir.write("plain.xml", "<plain><b>hi</b></plain>");
    let doc = parse_with_xinclude(
        &dir,
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\" xmlns=\"urn:host\"><xi:include href=\"plain.xml\"/></r>",
        XIncludeOptions::new(),
    );
    let plain = doc.child_elements(doc.root()).unwrap()[0];
    assert_eq!(doc.namespace_uri(plain).unwrap(), None);

    // In-scope declarations inherited from an ancestor travel with a
    // selected descendant.
    let doc = parse_with_xinclude(
        &dir,
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"deep.xml\" xpointer=\"element(/1/1/1)\"/></r>",
        XIncludeOptions::new(),
    );
    let b = doc.child_elements(doc.root()).unwrap()[0];
    assert_eq!(doc.namespace_uri(b).unwrap().as_deref(), Some("urn:src"));
    assert_eq!(doc.prefix(b).unwrap().as_deref(), Some("p"));
}

#[test]
fn xinclude_xpointer_schemes() {
    let dir = TempDir::new("xinclude-xpointer");
    dir.write("sel.xml", "<doc><a>1</a><b><c>2</c></b></doc>");
    dir.write("ns.xml", "<doc xmlns:m=\"urn:m\"><m:item>ns</m:item></doc>");
    dir.write("ids.xml", "<doc><item xml:id=\"target\">found</item></doc>");

    let doc = parse_with_xinclude(
        &dir,
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"sel.xml\" xpointer=\"element(/1/2)\"/></r>",
        XIncludeOptions::new(),
    );
    let names: Vec<String> = doc
        .child_elements(doc.root())
        .unwrap()
        .into_iter()
        .map(|id| doc.local_name(id).unwrap())
        .collect();
    assert_eq!(names, vec!["b"]);
    let b = doc.child_elements(doc.root()).unwrap()[0];
    assert_eq!(doc.descendant_text(b).unwrap(), "2");

    let doc = parse_with_xinclude(
        &dir,
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"sel.xml\" xpointer=\"element(/1)\"/></r>",
        XIncludeOptions::new(),
    );
    assert_eq!(
        doc.local_name(doc.child_elements(doc.root()).unwrap()[0])
            .unwrap(),
        "doc"
    );

    let doc = parse_with_xinclude(
        &dir,
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"sel.xml\" xpointer=\"xpointer(/doc/b/c)\"/></r>",
        XIncludeOptions::new(),
    );
    let c = doc.child_elements(doc.root()).unwrap()[0];
    assert_eq!(doc.local_name(c).unwrap(), "c");
    assert_eq!(doc.text(c).unwrap(), "2");

    let doc = parse_with_xinclude(
        &dir,
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"ns.xml\" xpointer=\"xmlns(m=urn:m)xpointer(/doc/m:item)\"/></r>",
        XIncludeOptions::new(),
    );
    let item = doc.child_elements(doc.root()).unwrap()[0];
    assert_eq!(doc.local_name(item).unwrap(), "item");
    assert_eq!(doc.namespace_uri(item).unwrap().as_deref(), Some("urn:m"));
    assert_eq!(doc.text(item).unwrap(), "ns");

    let doc = parse_with_xinclude(
        &dir,
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"sel.xml\" xpointer=\"xpath(/doc/a)\"/></r>",
        XIncludeOptions::new(),
    );
    assert_eq!(
        doc.local_name(doc.child_elements(doc.root()).unwrap()[0])
            .unwrap(),
        "a"
    );

    let doc = parse_with_xinclude(
        &dir,
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"sel.xml\" xpointer=\"xpointer(/)\"/></r>",
        XIncludeOptions::new(),
    );
    assert_eq!(
        doc.local_name(doc.child_elements(doc.root()).unwrap()[0])
            .unwrap(),
        "doc"
    );

    let doc = parse_with_xinclude(
        &dir,
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"ids.xml\" xpointer=\"element(target)\"/></r>",
        XIncludeOptions::new(),
    );
    let item = doc.child_elements(doc.root()).unwrap()[0];
    assert_eq!(doc.text(item).unwrap(), "found");

    let doc = parse_with_xinclude(
        &dir,
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"ids.xml\" xpointer=\"xpointer(id('target'))\"/></r>",
        XIncludeOptions::new(),
    );
    let item = doc.child_elements(doc.root()).unwrap()[0];
    assert_eq!(doc.text(item).unwrap(), "found");

    // Omitted href uses the pre-mutation source snapshot.
    let doc = xinclude_doc(
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><src><v>same</v></src><xi:include xpointer=\"element(/1/1/1)\"/></r>",
        XIncludeOptions::new(),
    );
    let names: Vec<String> = doc
        .child_elements(doc.root())
        .unwrap()
        .into_iter()
        .map(|id| doc.local_name(id).unwrap())
        .collect();
    assert_eq!(names, vec!["src", "v"]);
    let v = doc.at_xpath("//v", &HashMap::new()).unwrap().unwrap();
    assert_eq!(doc.text(v).unwrap(), "same");

    // Unknown pointer scheme is a resource error (no fallback).
    let path = dir.path("main.xml");
    let mut document = Document::parse_with_config(
        b"<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"sel.xml\" xpointer=\"bogus(/1)\"/></r>",
        &moxml::document::ParseConfig {
            base_uri: Some(path.to_string_lossy().to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    let err = xinclude::process_with_options(&mut document, &XIncludeOptions::new()).unwrap_err();
    assert_eq!(err.reason(), XIncludeErrorReason::ResourceError);
}

#[test]
fn xinclude_root_include_and_catalog_integration() {
    let dir = TempDir::new("xinclude-catalog");
    dir.write("inc.xml", "<inc><b>included</b></inc>");
    let doc = parse_with_xinclude(
        &dir,
        "<xi:include xmlns:xi=\"http://www.w3.org/2001/XInclude\" href=\"inc.xml\"/>",
        XIncludeOptions::new(),
    );
    assert_eq!(doc.local_name(doc.root()).unwrap(), "inc");
    let b = doc.at_xpath("//inc/b", &HashMap::new()).unwrap().unwrap();
    assert_eq!(doc.text(b).unwrap(), "included");

    let catalog_path = dir.write(
        "catalog.xml",
        &catalog_xml(
            &dir,
            r#"<uri name="http://example.invalid/inc.xml" uri="inc.xml"/>"#,
        ),
    );
    let resolver = Resolver::with_catalogs([catalog_path.to_string_lossy().to_string()]);
    let doc = parse_with_xinclude(
        &dir,
        "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"http://example.invalid/inc.xml\"/></r>",
        XIncludeOptions::new().with_resolver(resolver),
    );
    let inc = doc.at_xpath("//inc", &HashMap::new()).unwrap().unwrap();
    let b = doc.at_xpath("//inc/b", &HashMap::new()).unwrap().unwrap();
    assert_eq!(doc.text(b).unwrap(), "included");
    assert_eq!(
        doc.attribute(inc, "xml:base").unwrap().unwrap().value,
        "inc.xml"
    );

    // Unmapped remote href fails as a resource error.
    let catalog_path = dir.write(
        "catalog2.xml",
        &catalog_xml(
            &dir,
            r#"<uri name="http://other.invalid/x.xml" uri="x.xml"/>"#,
        ),
    );
    let resolver = Resolver::with_catalogs([catalog_path.to_string_lossy().to_string()]);
    let path = dir.path("main.xml");
    let mut document = Document::parse_with_config(
        b"<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"http://unmapped.invalid/x.xml\"/></r>",
        &moxml::document::ParseConfig {
            base_uri: Some(path.to_string_lossy().to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    let err = xinclude::process_with_options(
        &mut document,
        &XIncludeOptions::new().with_resolver(resolver),
    )
    .unwrap_err();
    assert_eq!(err.reason(), XIncludeErrorReason::ResourceError);
}

#[test]
fn xinclude_is_inert_without_explicit_call() {
    let document = Document::parse(
        b"<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"missing.xml\"/></r>",
    )
    .unwrap();
    // No processing: the xi:include element remains untouched.
    assert_eq!(
        document.node_kind(document.root()).unwrap(),
        NodeKind::Element
    );
    let child = document.child_elements(document.root()).unwrap()[0];
    assert_eq!(document.local_name(child).unwrap(), "include");
}
