//! Package face (moxml-rs#109): the container model, OPC relationships
//! and content types, OOXML/ODF/EPUB structure services, zip-slip and
//! bomb-limit safe defaults, and the tracked package-engine blocker.

use moxml::package::{
    ContentTypes, OoxmlFlavor, Package, PackageError, PackageKind, PackageLimits, PartId, PartName,
    RawPart,
};

fn raw(name: &str, bytes: &str) -> RawPart {
    RawPart::new(name, bytes.as_bytes().to_vec())
}

const CONTENT_TYPES: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="xml" ContentType="application/xml"/>
  <Default Extension="png" ContentType="image/png"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
</Types>"#;

const ROOT_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/metadata/core-properties" Target="https://example.org/core.xml" TargetMode="External"/>
</Relationships>"#;

const DOC_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/numbering" Target="../word/numbering.xml"/>
  <Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="/word/comments.xml"/>
</Relationships>"#;

const DOC_XML: &str = r#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p/></w:body></w:document>"#;

fn docx_parts() -> Vec<RawPart> {
    vec![
        raw("[Content_Types].xml", CONTENT_TYPES),
        raw("_rels/.rels", ROOT_RELS),
        raw("word/document.xml", DOC_XML),
        raw("word/_rels/document.xml.rels", DOC_RELS),
        raw("word/styles.xml", "<w:styles xmlns:w=\"urn:w\"/>"),
        raw("word/numbering.xml", "<w:numbering xmlns:w=\"urn:w\"/>"),
        raw("word/comments.xml", "<w:comments xmlns:w=\"urn:w\"/>"),
        raw("word/media/image1.png", "not really a png"),
    ]
}

#[test]
fn ooxml_package_resolves_parts_roles_and_relationships() {
    let package = Package::from_parts(docx_parts(), &PackageLimits::new()).unwrap();
    assert_eq!(package.kind(), PackageKind::Ooxml(OoxmlFlavor::Word));
    assert_eq!(package.kind().as_str(), "ooxml");
    assert_eq!(package.len(), 8);

    // Stable ids are assigned in normalized-name order.
    let names: Vec<&str> = package
        .parts()
        .iter()
        .map(|part| part.name.as_str())
        .collect();
    let mut sorted = names.clone();
    sorted.sort();
    assert_eq!(names, sorted);
    for (index, part) in package.parts().iter().enumerate() {
        assert_eq!(part.id, PartId(index));
    }
    let document = package.require_part("word/document.xml").unwrap();
    assert_eq!(
        document.media_type,
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"
    );
    assert_eq!(
        package.media_type("/word/document.xml"),
        Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml")
    );
    assert_eq!(
        package.media_type("word/media/image1.png"),
        Some("image/png")
    );
    assert_eq!(
        package.media_type("word/comments.xml"),
        Some("application/xml")
    );
    assert!(package.part_by_name("/word/styles.xml").is_some());
    assert!(matches!(
        package.require_part("missing.xml").unwrap_err(),
        PackageError::PartNotFound { .. }
    ));

    // The part XML view delegates to the moxml XML face.
    let xml = document.xml().unwrap();
    let rows = xml.element_rows();
    assert!(rows.iter().any(|row| row.name.local == "document"));

    // Content types.
    let content_types: &ContentTypes = package.content_types();
    assert_eq!(
        content_types.defaults.get("png").map(String::as_str),
        Some("image/png")
    );
    assert_eq!(
        content_types.media_type_for("/word/styles.xml"),
        Some("application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml")
    );

    // Relationships: root and per-part, relative and absolute targets.
    assert_eq!(package.relationships().len(), 5);
    let main = package
        .relationships_from("")
        .find(|relationship| relationship.rel_type.ends_with("/officeDocument"))
        .unwrap();
    assert_eq!(
        main.resolved.as_ref().unwrap().as_str(),
        "word/document.xml"
    );
    assert_eq!(
        package.related_part(main).unwrap().name.as_str(),
        "word/document.xml"
    );

    let rel_names: Vec<&str> = package
        .relationships_from("word/document.xml")
        .filter_map(|relationship| relationship.resolved.as_ref().map(PartName::as_str))
        .collect();
    assert_eq!(
        rel_names,
        vec!["word/styles.xml", "word/numbering.xml", "word/comments.xml"]
    );

    // External relationship: recorded but never resolved or fetched.
    let external: Vec<_> = package.external_relationships().collect();
    assert_eq!(external.len(), 1);
    assert!(external[0].is_external());
    assert_eq!(external[0].target, "https://example.org/core.xml");
    assert_eq!(external[0].resolved, None);
    assert!(package.related_part(external[0]).is_none());

    // OOXML roles.
    let ooxml = package.ooxml().unwrap();
    assert_eq!(ooxml.flavor, Some(OoxmlFlavor::Word));
    assert_eq!(ooxml.main_part, Some(document.id));
    assert_eq!(ooxml.tracked_changes_raw, Some(document.id));
    assert_eq!(
        package.part(ooxml.styles.unwrap()).unwrap().name.as_str(),
        "word/styles.xml"
    );
    assert_eq!(
        package
            .part(ooxml.numbering.unwrap())
            .unwrap()
            .name
            .as_str(),
        "word/numbering.xml"
    );
    assert_eq!(
        package.part(ooxml.comments.unwrap()).unwrap().name.as_str(),
        "word/comments.xml"
    );
}

#[test]
fn xlsx_flavor_is_detected_from_the_main_part() {
    let parts = vec![
        raw("[Content_Types].xml", CONTENT_TYPES),
        raw(
            "_rels/.rels",
            r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>"#,
        ),
        raw("xl/workbook.xml", "<workbook xmlns=\"urn:x\"/>"),
    ];
    let package = Package::from_parts(parts, &PackageLimits::new()).unwrap();
    assert_eq!(package.kind(), PackageKind::Ooxml(OoxmlFlavor::Excel));
    assert_eq!(package.ooxml().unwrap().flavor, Some(OoxmlFlavor::Excel));
}

#[test]
fn odf_package_exposes_mimetype_manifest_and_parts() {
    let manifest = r#"<?xml version="1.0" encoding="UTF-8"?>
<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" manifest:version="1.3">
  <manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.oasis.opendocument.text"/>
  <manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/>
  <manifest:file-entry manifest:full-path="styles.xml" manifest:media-type="text/xml" manifest:version="1.3"/>
</manifest:manifest>"#;
    let parts = vec![
        raw("mimetype", "application/vnd.oasis.opendocument.text"),
        raw("META-INF/manifest.xml", manifest),
        raw(
            "content.xml",
            "<office:document-content xmlns:office=\"urn:o\"/>",
        ),
        raw(
            "styles.xml",
            "<office:document-styles xmlns:office=\"urn:o\"/>",
        ),
        raw("meta.xml", "<office:document-meta xmlns:office=\"urn:o\"/>"),
    ];
    let package = Package::from_parts(parts, &PackageLimits::new()).unwrap();
    assert_eq!(package.kind(), PackageKind::Odf);
    assert_eq!(package.kind().as_str(), "odf");
    let odf = package.odf().unwrap();
    assert_eq!(odf.mimetype, "application/vnd.oasis.opendocument.text");
    assert_eq!(odf.manifest.len(), 3);
    assert_eq!(odf.manifest[1].full_path, "content.xml");
    assert_eq!(odf.manifest[1].media_type, "text/xml");
    assert_eq!(odf.manifest[2].version.as_deref(), Some("1.3"));
    assert_eq!(
        package.part(odf.content.unwrap()).unwrap().name.as_str(),
        "content.xml"
    );
    assert_eq!(
        package.part(odf.styles.unwrap()).unwrap().name.as_str(),
        "styles.xml"
    );
    assert_eq!(
        package.part(odf.meta.unwrap()).unwrap().name.as_str(),
        "meta.xml"
    );
}

const EPUB_CONTAINER: &str = r#"<?xml version="1.0"?>
<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container">
  <rootfiles>
    <rootfile full-path="OEBPS/content.opf" media-type="application/oebps-package+xml"/>
  </rootfiles>
</container>"#;

const EPUB_OPF: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="pub-id">
  <metadata xmlns:dc="http://purl.org/dc/elements/1.1/">
    <dc:title>Sample Book</dc:title>
    <dc:identifier id="pub-id">urn:uuid:1234</dc:identifier>
    <dc:language>en</dc:language>
  </metadata>
  <manifest>
    <item id="nav" href="nav.xhtml" media-type="application/xhtml+xml" properties="nav"/>
    <item id="chap1" href="chap1.xhtml" media-type="application/xhtml+xml"/>
  </manifest>
  <spine>
    <itemref idref="chap1"/>
  </spine>
</package>"#;

fn epub_parts() -> Vec<RawPart> {
    vec![
        raw("mimetype", "application/epub+zip"),
        raw("META-INF/container.xml", EPUB_CONTAINER),
        raw("OEBPS/content.opf", EPUB_OPF),
        raw(
            "OEBPS/chap1.xhtml",
            "<html xmlns=\"http://www.w3.org/1999/xhtml\"/>",
        ),
    ]
}

#[test]
fn epub_package_exposes_opf_metadata_manifest_and_spine() {
    let package = Package::from_parts(epub_parts(), &PackageLimits::new()).unwrap();
    assert_eq!(package.kind(), PackageKind::Epub);
    assert_eq!(package.kind().as_str(), "epub");
    let epub = package.epub().unwrap();
    assert_eq!(epub.mimetype, "application/epub+zip");
    assert_eq!(epub.version, "3.0");
    assert_eq!(epub.titles, vec!["Sample Book"]);
    assert_eq!(epub.identifiers, vec!["urn:uuid:1234"]);
    assert_eq!(epub.languages, vec!["en"]);
    assert_eq!(epub.manifest.len(), 2);
    assert_eq!(epub.manifest[0].id, "nav");
    assert_eq!(epub.manifest[0].properties, vec!["nav"]);
    assert_eq!(epub.manifest[1].href, "chap1.xhtml");
    assert_eq!(epub.spine, vec!["chap1"]);
    assert_eq!(
        package.part(epub.opf.unwrap()).unwrap().name.as_str(),
        "OEBPS/content.opf"
    );

    // The EPUB mimetype must be the first entry.
    let mut reordered = epub_parts();
    let mimetype = reordered.remove(0);
    reordered.push(mimetype);
    let error = Package::from_parts(reordered, &PackageLimits::new()).unwrap_err();
    assert!(matches!(error, PackageError::EpubMimetypeRule { .. }));
}

#[test]
fn zip_slip_and_malformed_part_names_are_refused() {
    for bad in [
        "../evil.txt",
        "a/../../evil.txt",
        "/absolute.txt",
        "dir\\file.txt",
        "C:evil.txt",
        "a//b.txt",
        "a/./b.txt",
        "dir/",
        "",
        "nul\0byte",
    ] {
        let error = PartName::parse(bad).unwrap_err();
        assert!(
            matches!(error, PackageError::InvalidPartName { .. }),
            "{bad:?} -> {error:?}"
        );
    }
    assert_eq!(
        PartName::parse("word/document.xml").unwrap().as_str(),
        "word/document.xml"
    );

    // A part with a zip-slip name fails the whole package build.
    let parts = vec![raw("ok.txt", "x"), raw("../escape.txt", "boom")];
    let error = Package::from_parts(parts, &PackageLimits::new()).unwrap_err();
    assert!(matches!(error, PackageError::InvalidPartName { .. }));

    // Relationship targets escaping the package root are refused too.
    let parts = vec![raw(
        "_rels/.rels",
        r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="urn:rel" Target="../../../escape.xml"/></Relationships>"#,
    )];
    let error = Package::from_parts(parts, &PackageLimits::new()).unwrap_err();
    assert!(matches!(error, PackageError::InvalidPartName { .. }));

    // Duplicate names are refused.
    let parts = vec![raw("a.txt", "1"), raw("a.txt", "2")];
    let error = Package::from_parts(parts, &PackageLimits::new()).unwrap_err();
    assert!(matches!(error, PackageError::DuplicatePart { .. }));
}

#[test]
fn package_limits_are_enforced() {
    let parts = vec![raw("a.txt", "0123456789"), raw("b.txt", "0123456789")];

    let limits = PackageLimits::new().with_max_entries(1);
    let error = Package::from_parts(parts.clone(), &limits).unwrap_err();
    assert!(matches!(
        error,
        PackageError::LimitExceeded {
            limit: "max_entries",
            ..
        }
    ));

    let limits = PackageLimits::new().with_max_part_bytes(4);
    let error = Package::from_parts(parts.clone(), &limits).unwrap_err();
    assert!(matches!(
        error,
        PackageError::LimitExceeded {
            limit: "max_part_bytes",
            ..
        }
    ));

    let limits = PackageLimits::new().with_max_total_bytes(15);
    let error = Package::from_parts(parts.clone(), &limits).unwrap_err();
    assert!(matches!(
        error,
        PackageError::LimitExceeded {
            limit: "max_total_bytes",
            ..
        }
    ));

    // Compression ratio: 1000 uncompressed bytes from 2 stored bytes.
    let bomb = RawPart {
        name: "bomb.bin".into(),
        bytes: vec![0u8; 1000],
        media_type: None,
        compressed_size: Some(2),
        uncompressed_size: Some(1000),
    };
    let limits = PackageLimits::new().with_max_compression_ratio(10.0);
    let error = Package::from_parts(vec![bomb], &limits).unwrap_err();
    assert!(matches!(
        error,
        PackageError::LimitExceeded {
            limit: "max_compression_ratio",
            ..
        }
    ));
}

#[test]
fn malformed_xml_parts_carry_part_name_and_position() {
    let parts = vec![raw("[Content_Types].xml", "<Types><Default></Types>")];
    let error = Package::from_parts(parts, &PackageLimits::new()).unwrap_err();
    match error {
        PackageError::MalformedXml { part, message, .. } => {
            assert_eq!(part, "[Content_Types].xml");
            assert!(!message.is_empty());
        }
        other => panic!("expected MalformedXml, got {other:?}"),
    }

    let parts = vec![
        raw(
            "META-INF/container.xml",
            "<container><rootfiles></rootfiles></container>",
        ),
        raw("mimetype", "application/epub+zip"),
    ];
    // `mimetype` is not first: the first-entry rule fires first.
    let error = Package::from_parts(parts, &PackageLimits::new()).unwrap_err();
    assert!(matches!(error, PackageError::EpubMimetypeRule { .. }));

    let parts = vec![
        raw("mimetype", "application/epub+zip"),
        raw(
            "META-INF/container.xml",
            "<container><rootfiles></rootfiles></container>",
        ),
    ];
    let error = Package::from_parts(parts, &PackageLimits::new()).unwrap_err();
    assert!(matches!(error, PackageError::MalformedPackage { .. }));
}

#[test]
fn package_engine_is_tracked_as_unavailable() {
    assert!(!moxml::package::supported());
    let availability = moxml::package::engine();
    assert!(!availability.supported);
    assert_eq!(availability.blocker, "leptris/leptris#2689");

    let error = Package::open(b"PK\x03\x04").unwrap_err();
    match &error {
        PackageError::EngineUnavailable { blocker } => {
            assert_eq!(*blocker, "leptris/leptris#2689");
        }
        other => panic!("expected EngineUnavailable, got {other:?}"),
    }
    assert!(error.to_string().contains("leptris/leptris#2689"));
}
