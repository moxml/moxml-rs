//! Catalog resolution integration parity tests (mirroring moxml-ruby's
//! catalog_integration_spec.rb): external DTD/entities, XSD
//! include/import/redefine/override, XSLT include/import, the host
//! resource loader and XInclude activation through `ParseConfig`.

#![cfg(not(target_arch = "wasm32"))]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use moxml::catalog::{CatalogError, CatalogErrorReason, Resolver, URIUtils};
use moxml::document::{Document, Error, ParseConfig};
use moxml::xsd::{CompileOptions as XsdOptions, Schema, SchemaVersion};
use moxml::xslt::{CompileOptions as XsltOptions, Stylesheet};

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

fn file_uri(path: &Path) -> String {
    URIUtils::path_to_file_uri(&path.to_string_lossy())
}

fn catalog_xml(body: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?>\n<catalog xmlns=\"urn:oasis:names:tc:entity:xmlns:xml:catalog\">\n{body}\n</catalog>\n"
    )
}

fn resolver_for_catalog(dir: &TempDir, body: &str) -> Resolver {
    let catalog = dir.write("catalog.xml", &catalog_xml(body));
    Resolver::with_catalogs([catalog.to_string_lossy().into_owned()])
}

fn catalog_error(error: &Error) -> &CatalogError {
    match error {
        Error::Catalog(error) => error,
        other => panic!("expected catalog error, got {other:?}"),
    }
}

// ---- External DTD subset and external entities -----------------------

#[test]
fn external_dtd_subset_and_entity_resolution_through_catalog() {
    let dir = TempDir::new("cat-dtd");
    let dtd = dir.write(
        "dtd/main.dtd",
        "<!ENTITY greeting \"hello\">\n<!ENTITY ext SYSTEM \"urn:test:entity\">\n",
    );
    let entity = dir.write("dtd/note.ent", "<em>external-&greeting;</em>");
    let resolver = resolver_for_catalog(
        &dir,
        &format!(
            r#"<system systemId="urn:test:dtd" uri="{}"/>
               <system systemId="urn:test:entity" uri="{}"/>"#,
            file_uri(&dtd),
            file_uri(&entity)
        ),
    );
    let config = ParseConfig {
        allow_doctype: true,
        catalog: Some(resolver),
        ..ParseConfig::default()
    };
    let xml = "<!DOCTYPE r SYSTEM \"urn:test:dtd\"><r>&ext;</r>";
    let doc = Document::parse_with_config(xml.as_bytes(), &config).unwrap();

    // External subset declarations folded into the DOCTYPE; the
    // external identifier is gone.
    let serialized = doc.to_xml().unwrap();
    assert!(
        serialized.contains("<!ENTITY greeting \"hello\">"),
        "{serialized}"
    );
    assert!(!serialized.contains("urn:test:dtd"), "{serialized}");
    assert_eq!(
        doc.entities().get("greeting").map(String::as_str),
        Some("hello")
    );

    // External general entity reference spliced into the document.
    let root = doc.root();
    let children = doc.child_elements(root).unwrap();
    assert_eq!(children.len(), 1);
    assert_eq!(doc.local_name(children[0]).unwrap(), "em");
    assert_eq!(doc.text(children[0]).unwrap(), "external-hello");
}

#[test]
fn parameter_entities_in_external_subset_modules() {
    let dir = TempDir::new("cat-param");
    let modular = dir.write(
        "dtd/modular.dtd",
        "<!ENTITY % m SYSTEM \"urn:test:module\">\n%m;\n%inner;\n",
    );
    let module = dir.write(
        "dtd/part.mod",
        "<!ENTITY % inner \"<!ENTITY part 'from-module'>\">",
    );
    let resolver = resolver_for_catalog(
        &dir,
        &format!(
            r#"<system systemId="urn:test:modular" uri="{}"/>
               <system systemId="urn:test:module" uri="{}"/>"#,
            file_uri(&modular),
            file_uri(&module)
        ),
    );
    let config = ParseConfig {
        allow_doctype: true,
        catalog: Some(resolver),
        ..ParseConfig::default()
    };
    let xml = "<!DOCTYPE r SYSTEM \"urn:test:modular\"><r>&part;</r>";
    let doc = Document::parse_with_config(xml.as_bytes(), &config).unwrap();
    assert_eq!(
        doc.entities().get("part").map(String::as_str),
        Some("from-module")
    );
    assert_eq!(doc.text(doc.root()).unwrap(), "from-module");
}

#[test]
fn relative_external_subset_without_catalog_resolves_against_base_uri() {
    let dir = TempDir::new("cat-relative-dtd");
    dir.write("local.dtd", "<!ENTITY local \"resolved\">");
    let doc_path = dir.path("doc.xml");
    let config = ParseConfig {
        allow_doctype: true,
        base_uri: Some(doc_path.to_string_lossy().into_owned()),
        ..ParseConfig::default()
    }
    .with_resolve_external(true);
    let xml = "<!DOCTYPE r SYSTEM \"local.dtd\"><r>&local;</r>";
    let doc = Document::parse_with_config(xml.as_bytes(), &config).unwrap();
    assert_eq!(
        doc.entities().get("local").map(String::as_str),
        Some("resolved")
    );
    assert_eq!(doc.text(doc.root()).unwrap(), "resolved");
    let serialized = doc.to_xml().unwrap();
    assert!(
        serialized.contains("<!ENTITY local \"resolved\">"),
        "{serialized}"
    );
}

#[test]
fn unresolved_external_subset_is_a_catalog_error_and_recursion_is_bounded() {
    let dir = TempDir::new("cat-errors");
    let empty = Resolver::with_catalogs(Vec::<String>::new());
    let config = ParseConfig {
        allow_doctype: true,
        catalog: Some(empty.clone()),
        ..ParseConfig::default()
    };
    let xml = "<!DOCTYPE r SYSTEM \"urn:missing:dtd\"><r/>";
    let error = Document::parse_with_config(xml.as_bytes(), &config).unwrap_err();
    assert_eq!(
        catalog_error(&error).reason(),
        CatalogErrorReason::UnresolvedDtd
    );

    let loop_dtd = dir.write("dtd/loop.dtd", "<!ENTITY loop SYSTEM \"urn:test:loop\">");
    let loop_ent = dir.write("dtd/loop.ent", "&loop;");
    let resolver = resolver_for_catalog(
        &dir,
        &format!(
            r#"<system systemId="urn:test:loop-dtd" uri="{}"/>
               <system systemId="urn:test:loop" uri="{}"/>"#,
            file_uri(&loop_dtd),
            file_uri(&loop_ent)
        ),
    );
    let loop_config = ParseConfig {
        allow_doctype: true,
        catalog: Some(resolver),
        ..ParseConfig::default()
    };
    let xml = "<!DOCTYPE r SYSTEM \"urn:test:loop-dtd\"><r>&loop;</r>";
    let error = Document::parse_with_config(xml.as_bytes(), &loop_config).unwrap_err();
    assert_eq!(
        catalog_error(&error).reason(),
        CatalogErrorReason::ResourceError
    );
    assert!(error.to_string().contains("recursive"), "{error}");
}

#[test]
fn untrusted_profile_keeps_catalogs_and_external_resolution_inert() {
    let dir = TempDir::new("cat-untrusted");
    let dtd = dir.write("evil.dtd", "<!ENTITY evil \"loaded\">");
    let resolver = resolver_for_catalog(
        &dir,
        &format!(
            r#"<system systemId="urn:test:dtd" uri="{}"/>"#,
            file_uri(&dtd)
        ),
    );
    let config = ParseConfig {
        allow_doctype: true,
        catalog: Some(resolver),
        untrusted_profile: true,
        ..ParseConfig::default()
    };
    let xml = "<!DOCTYPE r SYSTEM \"urn:test:dtd\"><r>&evil;</r>";
    let error = Document::parse_with_config(xml.as_bytes(), &config).unwrap_err();
    assert!(matches!(error, Error::ExternalEntity), "{error:?}");

    // The policy-derived config carries the same guard.
    let policy = moxml::document::ParserPolicy {
        allow_doctype: true,
        ..moxml::document::ParserPolicy::default()
    };
    let derived = ParseConfig::from_policy(&policy).with_catalog(resolver_for_catalog(&dir, ""));
    assert!(derived.untrusted_profile);
    assert!(!derived.resolve_external_requested());
    let error = Document::parse_with_config(xml.as_bytes(), &derived).unwrap_err();
    assert!(matches!(error, Error::ExternalEntity), "{error:?}");

    // A resolver built with `with_policy` keeps external resolution
    // inert even when the config does not carry the profile flag.
    let disabled = Resolver::with_catalogs(Vec::<String>::new())
        .with_policy(Some(&moxml::document::ParserPolicy::default()));
    let policy_config = ParseConfig {
        allow_doctype: true,
        catalog: Some(disabled),
        ..ParseConfig::default()
    };
    let error = Document::parse_with_config(xml.as_bytes(), &policy_config).unwrap_err();
    assert!(matches!(error, Error::ExternalEntity), "{error:?}");
}

// ---- Host resource loader -------------------------------------------

#[test]
fn host_resource_loader_serves_remote_dtd_and_entities() {
    let loaded = Arc::new(AtomicUsize::new(0));
    let counter = loaded.clone();
    let resolver = Resolver::with_catalogs(Vec::<String>::new())
        .with_no_network(false)
        .with_resource_loader(move |location| {
            counter.fetch_add(1, Ordering::SeqCst);
            match location {
                "http://host.invalid/dtd/remote.dtd" => Ok(
                    b"<!ENTITY remote SYSTEM \"part.ent\">\n<!ENTITY inline \"inlined\">".to_vec(),
                ),
                "http://host.invalid/dtd/part.ent" => Ok(b"from-remote".to_vec()),
                other => Err(CatalogError::new(
                    CatalogErrorReason::ResourceError,
                    format!("unexpected location {other}"),
                )),
            }
        });

    assert!(resolver.has_resource_loader());
    assert_eq!(
        resolver.read("http://host.invalid/dtd/part.ent").unwrap(),
        "from-remote"
    );

    let config = ParseConfig {
        allow_doctype: true,
        catalog: Some(resolver),
        ..ParseConfig::default()
    };
    let xml = "<!DOCTYPE r SYSTEM \"http://host.invalid/dtd/remote.dtd\"><r>&remote;-&inline;</r>";
    let doc = Document::parse_with_config(xml.as_bytes(), &config).unwrap();
    assert_eq!(doc.text(doc.root()).unwrap(), "from-remote-inlined");
    assert!(loaded.load(Ordering::SeqCst) >= 2);
}

#[test]
fn host_resource_loader_honours_no_network_and_remote_local_isolation() {
    let loaded = Arc::new(AtomicUsize::new(0));
    let counter = loaded.clone();
    let resolver = Resolver::with_catalogs(Vec::<String>::new())
        .with_no_network(true)
        .with_resource_loader(move |_location| {
            counter.fetch_add(1, Ordering::SeqCst);
            Ok(b"should-not-be-called".to_vec())
        });
    let error = resolver.read("http://host.invalid/doc.dtd").unwrap_err();
    assert_eq!(error.reason(), CatalogErrorReason::NetworkDisabled);
    assert_eq!(loaded.load(Ordering::SeqCst), 0);

    // Without a loader and with no_network open the host is told to
    // supply the resource.
    let open = Resolver::with_catalogs(Vec::<String>::new()).with_no_network(false);
    let error = open.read("http://host.invalid/doc.dtd").unwrap_err();
    assert_eq!(error.reason(), CatalogErrorReason::UnsupportedScheme);

    // A loader panic is contained as a resource error.
    let panicking = Resolver::with_catalogs(Vec::<String>::new())
        .with_no_network(false)
        .with_resource_loader(|_location| panic!("loader boom"));
    let error = panicking.read("http://host.invalid/doc.dtd").unwrap_err();
    assert_eq!(error.reason(), CatalogErrorReason::ResourceError);
    assert!(error.message().contains("panicked"), "{error}");

    // Remote content may not route a later read to a local file.
    let dir = TempDir::new("cat-remote-local");
    let secret = dir.write("secret.txt", "top-secret");
    let resolver = Resolver::with_catalogs(Vec::<String>::new())
        .with_no_network(false)
        .with_allow_local_files(true)
        .with_resource_loader({
            let secret_uri = file_uri(&secret);
            move |location| match location {
                "http://host.invalid/evil.dtd" => {
                    Ok(format!("<!ENTITY secret SYSTEM \"{secret_uri}\">").into_bytes())
                }
                other => Err(CatalogError::new(
                    CatalogErrorReason::ResourceError,
                    format!("unexpected location {other}"),
                )),
            }
        });
    let config = ParseConfig {
        allow_doctype: true,
        catalog: Some(resolver),
        ..ParseConfig::default()
    };
    let xml = "<!DOCTYPE r SYSTEM \"http://host.invalid/evil.dtd\"><r>&secret;</r>";
    let error = Document::parse_with_config(xml.as_bytes(), &config).unwrap_err();
    assert_eq!(
        catalog_error(&error).reason(),
        CatalogErrorReason::LocalFileDisabled
    );
    assert!(!error.to_string().contains("top-secret"), "{error}");
}

// ---- XInclude activation through ParseConfig ------------------------

#[test]
fn parse_config_xinclude_activates_processing_with_catalog() {
    let dir = TempDir::new("cat-parse-xinclude");
    let inc = dir.write("inc.xml", "<inc><b>included</b></inc>");
    let resolver = resolver_for_catalog(
        &dir,
        &format!(
            r#"<uri name="http://example.invalid/inc.xml" uri="{}"/>"#,
            file_uri(&inc)
        ),
    );
    let main_path = dir.path("main.xml");
    let config = ParseConfig {
        base_uri: Some(main_path.to_string_lossy().into_owned()),
        catalog: Some(resolver),
        ..ParseConfig::default()
    }
    .with_xinclude(true);
    let xml = "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><a/><xi:include href=\"http://example.invalid/inc.xml\"/><c/></r>";
    let doc = Document::parse_with_config(xml.as_bytes(), &config).unwrap();
    let names: Vec<String> = doc
        .child_elements(doc.root())
        .unwrap()
        .into_iter()
        .map(|id| doc.local_name(id).unwrap())
        .collect();
    assert_eq!(names, vec!["a", "inc", "c"]);
    let b = doc.at_xpath("//inc/b", &HashMap::new()).unwrap().unwrap();
    assert_eq!(doc.text(b).unwrap(), "included");
}

#[test]
fn parse_config_xinclude_stays_inert_under_untrusted_profile() {
    let dir = TempDir::new("cat-parse-xinclude-untrusted");
    dir.write("inc.xml", "<included/>");
    let main_path = dir.path("main.xml");
    let config = ParseConfig {
        base_uri: Some(main_path.to_string_lossy().into_owned()),
        untrusted_profile: true,
        ..ParseConfig::default()
    }
    .with_xinclude(true);
    let xml = "<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"inc.xml\"/></r>";
    let doc = Document::parse_with_config(xml.as_bytes(), &config).unwrap();
    let children = doc.child_elements(doc.root()).unwrap();
    assert_eq!(children.len(), 1);
    assert_eq!(doc.local_name(children[0]).unwrap(), "include");
}

// ---- XSD include/import/redefine/override ---------------------------

#[test]
fn xsd_include_resolves_through_catalog() {
    let dir = TempDir::new("cat-xsd-include");
    let inc = dir.write(
        "schemas/inc.xsd",
        r#"<?xml version="1.0"?>
<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:simpleType name="codeType">
    <xs:restriction base="xs:string"><xs:length value="2"/></xs:restriction>
  </xs:simpleType>
</xs:schema>"#,
    );
    let main = dir.write(
        "schemas/main.xsd",
        r#"<?xml version="1.0"?>
<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:include schemaLocation="http://example.invalid/inc.xsd"/>
  <xs:element name="item" type="codeType"/>
</xs:schema>"#,
    );
    let resolver = resolver_for_catalog(
        &dir,
        &format!(
            r#"<uri name="http://example.invalid/inc.xsd" uri="{}"/>"#,
            file_uri(&inc)
        ),
    );
    let options = XsdOptions::new().catalog(resolver);
    let schema = Schema::compile_file_with_options(&main, &options).unwrap();
    assert!(schema.is_valid(&Document::parse(b"<item>ab</item>").unwrap()));
    assert!(!schema.is_valid(&Document::parse(b"<item>abc</item>").unwrap()));
}

#[test]
fn xsd_catalog_mapped_root_and_relative_include() {
    let dir = TempDir::new("cat-xsd-root");
    dir.write(
        "schemas/aux.xsd",
        r#"<?xml version="1.0"?>
<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:simpleType name="auxType">
    <xs:restriction base="xs:string"><xs:length value="3"/></xs:restriction>
  </xs:simpleType>
</xs:schema>"#,
    );
    let root = dir.write(
        "schemas/root.xsd",
        r#"<?xml version="1.0"?>
<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:include schemaLocation="aux.xsd"/>
  <xs:element name="item" type="auxType"/>
</xs:schema>"#,
    );
    let resolver = resolver_for_catalog(
        &dir,
        &format!(
            r#"<uri name="http://example.invalid/root.xsd" uri="{}"/>"#,
            file_uri(&root)
        ),
    );
    let options = XsdOptions::new().catalog(resolver);
    let schema =
        Schema::compile_file_with_options("http://example.invalid/root.xsd", &options).unwrap();
    assert!(schema.is_valid(&Document::parse(b"<item>abc</item>").unwrap()));
    assert!(!schema.is_valid(&Document::parse(b"<item>ab</item>").unwrap()));
    assert_eq!(schema.schema_path(), Some(root.as_path()));
}

#[test]
fn xsd_import_and_override_resolve_through_catalog() {
    let dir = TempDir::new("cat-xsd-import-override");
    let base = dir.write(
        "schemas/base.xsd",
        r#"<?xml version="1.0"?>
<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
           targetNamespace="urn:base" xmlns:b="urn:base"
           elementFormDefault="qualified">
  <xs:simpleType name="codeType">
    <xs:restriction base="xs:string"><xs:length value="2"/></xs:restriction>
  </xs:simpleType>
</xs:schema>"#,
    );
    let importing = dir.write(
        "schemas/importing.xsd",
        r#"<?xml version="1.0"?>
<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
           targetNamespace="urn:main" xmlns:t="urn:main" xmlns:b="urn:base"
           elementFormDefault="qualified">
  <xs:import namespace="urn:base" schemaLocation="http://example.invalid/base.xsd"/>
  <xs:element name="item" type="b:codeType"/>
</xs:schema>"#,
    );
    let override_base = dir.write(
        "schemas/over-base.xsd",
        r#"<?xml version="1.0"?>
<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:element name="doc" type="xs:string"/>
</xs:schema>"#,
    );
    let overriding = dir.write(
        "schemas/overriding.xsd",
        r#"<?xml version="1.0"?>
<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:override schemaLocation="http://example.invalid/over-base.xsd">
    <xs:element name="doc" type="xs:int"/>
  </xs:override>
</xs:schema>"#,
    );
    let resolver = resolver_for_catalog(
        &dir,
        &format!(
            r#"<uri name="http://example.invalid/base.xsd" uri="{}"/>
               <uri name="http://example.invalid/over-base.xsd" uri="{}"/>"#,
            file_uri(&base),
            file_uri(&override_base)
        ),
    );
    let options = XsdOptions::new().catalog(resolver);

    let imported = Schema::compile_file_with_options(&importing, &options).unwrap();
    assert!(
        imported.is_valid(&Document::parse(b"<t:item xmlns:t=\"urn:main\">ab</t:item>").unwrap())
    );
    assert!(
        !imported.is_valid(&Document::parse(b"<t:item xmlns:t=\"urn:main\">abc</t:item>").unwrap())
    );

    let overridden = Schema::compile_file_with_options(
        &overriding,
        &XsdOptions::new()
            .schema_version(SchemaVersion::Xsd11)
            .catalog(resolver_for_catalog(
                &dir,
                &format!(
                    r#"<uri name="http://example.invalid/over-base.xsd" uri="{}"/>"#,
                    file_uri(&override_base)
                ),
            )),
    )
    .unwrap();
    assert_eq!(overridden.version(), "1.1");
    assert!(overridden.is_valid(&Document::parse(b"<doc>3</doc>").unwrap()));
    assert!(!overridden.is_valid(&Document::parse(b"<doc>abc</doc>").unwrap()));
}

#[test]
fn xsd_redefine_resolves_through_catalog() {
    let dir = TempDir::new("cat-xsd-redefine");
    let base = dir.write(
        "schemas/redef.xsd",
        r#"<?xml version="1.0"?>
<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:simpleType name="codeType">
    <xs:restriction base="xs:string"><xs:maxLength value="5"/></xs:restriction>
  </xs:simpleType>
</xs:schema>"#,
    );
    let main = dir.write(
        "schemas/redefining.xsd",
        r#"<?xml version="1.0"?>
<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:redefine schemaLocation="http://example.invalid/redef.xsd">
    <xs:simpleType name="codeType">
      <xs:restriction base="codeType"><xs:length value="2"/></xs:restriction>
    </xs:simpleType>
  </xs:redefine>
  <xs:element name="item" type="codeType"/>
</xs:schema>"#,
    );
    let resolver = resolver_for_catalog(
        &dir,
        &format!(
            r#"<uri name="http://example.invalid/redef.xsd" uri="{}"/>"#,
            file_uri(&base)
        ),
    );
    let schema =
        Schema::compile_file_with_options(&main, &XsdOptions::new().catalog(resolver)).unwrap();
    assert!(schema.is_valid(&Document::parse(b"<item>ab</item>").unwrap()));
    assert!(!schema.is_valid(&Document::parse(b"<item>abc</item>").unwrap()));
}

#[test]
fn xsd_set_and_unresolved_include_through_catalog() {
    let dir = TempDir::new("cat-xsd-set");
    let inc = dir.write(
        "schemas/inc.xsd",
        r#"<?xml version="1.0"?>
<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:simpleType name="codeType">
    <xs:restriction base="xs:string"><xs:length value="2"/></xs:restriction>
  </xs:simpleType>
</xs:schema>"#,
    );
    let main = dir.write(
        "schemas/main.xsd",
        r#"<?xml version="1.0"?>
<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:include schemaLocation="http://example.invalid/inc.xsd"/>
  <xs:element name="item" type="codeType"/>
</xs:schema>"#,
    );
    let extra = dir.write(
        "schemas/extra.xsd",
        r#"<?xml version="1.0"?>
<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:element name="other" type="xs:string"/>
</xs:schema>"#,
    );
    let resolver = resolver_for_catalog(
        &dir,
        &format!(
            r#"<uri name="http://example.invalid/inc.xsd" uri="{}"/>"#,
            file_uri(&inc)
        ),
    );
    let schema = Schema::compile_set_with_options(
        &[main.as_path(), extra.as_path()],
        &XsdOptions::new().catalog(resolver),
    )
    .unwrap();
    assert!(schema.is_valid(&Document::parse(b"<item>ab</item>").unwrap()));
    assert!(!schema.is_valid(&Document::parse(b"<item>abc</item>").unwrap()));

    let broken = dir.write(
        "schemas/broken.xsd",
        r#"<?xml version="1.0"?>
<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:include schemaLocation="http://example.invalid/missing.xsd"/>
</xs:schema>"#,
    );
    let empty = Resolver::with_catalogs(Vec::<String>::new());
    let error =
        Schema::compile_file_with_options(&broken, &XsdOptions::new().catalog(empty)).unwrap_err();
    assert!(
        matches!(error, Error::Catalog(_)),
        "expected catalog error, got {error:?}"
    );
}

// ---- XSLT include/import -------------------------------------------

#[test]
fn xslt_include_resolves_through_catalog_and_keeps_prefixes() {
    let dir = TempDir::new("cat-xslt-include");
    let tmpl = dir.write(
        "templates/tmpl.xsl",
        r#"<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
                        xmlns:m="urn:m" version="1.0">
  <xsl:template match="/"><out><xsl:apply-templates select="doc/*"/></out></xsl:template>
  <xsl:template match="m:x"><hit><xsl:value-of select="."/></hit></xsl:template>
</xsl:stylesheet>"#,
    );
    let main = dir.write(
        "styles/main.xsl",
        r#"<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="1.0">
  <xsl:include href="http://example.invalid/tmpl.xsl"/>
</xsl:stylesheet>"#,
    );
    let resolver = resolver_for_catalog(
        &dir,
        &format!(
            r#"<uri name="http://example.invalid/tmpl.xsl" uri="{}"/>"#,
            file_uri(&tmpl)
        ),
    );
    let options = XsltOptions::new().catalog(&resolver);
    let sheet = Stylesheet::compile_file_with_options(&main.to_string_lossy(), &options).unwrap();
    let doc = Document::parse(b"<doc><m:x xmlns:m=\"urn:m\">hi</m:x></doc>").unwrap();
    let output = sheet.apply_to_string(&doc).unwrap();
    assert!(output.contains("<hit>hi</hit>"), "{output}");
}

#[test]
fn xslt_import_resolves_through_catalog_and_local_template_wins() {
    let dir = TempDir::new("cat-xslt-import");
    let imported = dir.write(
        "templates/imported.xsl",
        r#"<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="1.0">
  <xsl:template match="/"><out><xsl:apply-templates select="doc/*"/></out></xsl:template>
  <xsl:template match="x"><hit>imported</hit></xsl:template>
</xsl:stylesheet>"#,
    );
    let importing = dir.write(
        "styles/importing.xsl",
        r#"<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="1.0">
  <xsl:import href="http://example.invalid/imported.xsl"/>
  <xsl:template match="x"><hit>local</hit></xsl:template>
</xsl:stylesheet>"#,
    );
    let resolver = resolver_for_catalog(
        &dir,
        &format!(
            r#"<uri name="http://example.invalid/imported.xsl" uri="{}"/>"#,
            file_uri(&imported)
        ),
    );
    let options = XsltOptions::new().catalog(&resolver);
    let sheet =
        Stylesheet::compile_file_with_options(&importing.to_string_lossy(), &options).unwrap();
    let doc = Document::parse(b"<doc><x>hi</x></doc>").unwrap();
    let output = sheet.apply_to_string(&doc).unwrap();
    assert!(output.contains("<hit>local</hit>"), "{output}");
}

#[test]
fn xslt_relative_include_resolves_against_stylesheet_base_uri() {
    let dir = TempDir::new("cat-xslt-relative");
    dir.write(
        "templates/tmpl.xsl",
        r#"<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="1.0">
  <xsl:template match="/"><out/></xsl:template>
</xsl:stylesheet>"#,
    );
    let main = dir.write(
        "styles/main.xsl",
        r#"<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="1.0">
  <xsl:include href="../templates/tmpl.xsl"/>
</xsl:stylesheet>"#,
    );
    let sheet = Stylesheet::compile_file(&main.to_string_lossy()).unwrap();
    let doc = Document::parse(b"<doc/>").unwrap();
    let output = sheet.apply_to_string(&doc).unwrap();
    assert!(output.contains("<out"), "{output}");
}

#[test]
fn xslt_include_loops_and_unresolved_modules_error() {
    let dir = TempDir::new("cat-xslt-errors");
    let a = dir.write(
        "styles/a.xsl",
        r#"<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="1.0">
  <xsl:include href="b.xsl"/>
</xsl:stylesheet>"#,
    );
    dir.write(
        "styles/b.xsl",
        r#"<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="1.0">
  <xsl:include href="a.xsl"/>
</xsl:stylesheet>"#,
    );
    let error = Stylesheet::compile_file(&a.to_string_lossy()).unwrap_err();
    assert!(matches!(error, Error::Xslt(_)), "{error:?}");
    assert!(error.to_string().contains("loop"), "{error}");

    let broken = dir.write(
        "styles/broken.xsl",
        r#"<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="1.0">
  <xsl:include href="http://example.invalid/missing.xsl"/>
</xsl:stylesheet>"#,
    );
    let empty = Resolver::with_catalogs(Vec::<String>::new());
    let options = XsltOptions::new().catalog(&empty);
    let error =
        Stylesheet::compile_file_with_options(&broken.to_string_lossy(), &options).unwrap_err();
    assert!(matches!(error, Error::Xslt(_)), "{error:?}");
    assert!(error.to_string().contains("cannot resolve"), "{error}");
}

#[test]
fn xslt_include_uses_host_resource_loader_for_remote_module() {
    let dir = TempDir::new("cat-xslt-loader");
    let main = dir.write(
        "styles/main.xsl",
        r#"<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="1.0">
  <xsl:include href="http://host.invalid/tmpl.xsl"/>
</xsl:stylesheet>"#,
    );
    let resolver = Resolver::with_catalogs(Vec::<String>::new())
        .with_no_network(false)
        .with_resource_loader(|location| match location {
            "http://host.invalid/tmpl.xsl" => Ok(
                br#"<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="1.0">
  <xsl:template match="/"><loaded/></xsl:template>
</xsl:stylesheet>"#
                    .to_vec(),
            ),
            other => Err(CatalogError::new(
                CatalogErrorReason::ResourceError,
                format!("unexpected location {other}"),
            )),
        });
    let options = XsltOptions::new().catalog(&resolver);
    let sheet = Stylesheet::compile_file_with_options(&main.to_string_lossy(), &options).unwrap();
    let doc = Document::parse(b"<doc/>").unwrap();
    let output = sheet.apply_to_string(&doc).unwrap();
    assert!(output.contains("<loaded"), "{output}");
}
