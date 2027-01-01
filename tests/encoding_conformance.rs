use moxml::document::Document;

fn utf16le(text: &str, bom: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if bom {
        out.extend_from_slice(&[0xFF, 0xFE]);
    }
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

fn utf16be(text: &str, bom: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if bom {
        out.extend_from_slice(&[0xFE, 0xFF]);
    }
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_be_bytes());
    }
    out
}

#[test]
fn utf16_bom_and_sniffed_documents_parse() {
    let xml = "<?xml version=\"1.0\" encoding=\"UTF-16\"?><r>h\u{e9}llo</r>";
    let doc = Document::parse(&utf16le(xml, true)).unwrap();
    assert_eq!(doc.text(doc.root()).unwrap(), "h\u{e9}llo");
    let doc = Document::parse(&utf16be(xml, true)).unwrap();
    assert_eq!(doc.text(doc.root()).unwrap(), "h\u{e9}llo");
    let doc = Document::parse(&utf16le(xml, false)).unwrap();
    assert_eq!(doc.text(doc.root()).unwrap(), "h\u{e9}llo");
    let doc = Document::parse(&utf16be(xml, false)).unwrap();
    assert_eq!(doc.text(doc.root()).unwrap(), "h\u{e9}llo");
}

#[test]
fn iso_8859_1_and_windows_1252_decode() {
    let latin1 = b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><r>caf\xE9</r>";
    let doc = Document::parse(latin1).unwrap();
    assert_eq!(doc.text(doc.root()).unwrap(), "caf\u{e9}");
    let cp1252 = b"<?xml version=\"1.0\" encoding=\"windows-1252\"?><r>cost \x801</r>";
    let doc = Document::parse(cp1252).unwrap();
    assert_eq!(doc.text(doc.root()).unwrap(), "cost \u{20AC}1");
    assert!(Document::parse(b"<r>\x80</r>").is_err());
}

#[test]
fn japanese_encodings_decode() {
    let shift_jis = b"\x3c\x3f\x78\x6d\x6c\x20\x76\x65\x72\x73\x69\x6f\x6e\x3d\x22\x31\x2e\x30\x22\x20\x65\x6e\x63\x6f\x64\x69\x6e\x67\x3d\x22\x53\x68\x69\x66\x74\x5f\x4a\x49\x53\x22\x3f\x3e\x3c\x72\x3e\x93\xfa\x96\x7b\x8c\xea\x3c\x2f\x72\x3e";
    let doc = Document::parse(shift_jis).unwrap();
    assert_eq!(doc.text(doc.root()).unwrap(), "\u{65e5}\u{672c}\u{8a9e}");

    let euc_jp = b"\x3c\x3f\x78\x6d\x6c\x20\x76\x65\x72\x73\x69\x6f\x6e\x3d\x22\x31\x2e\x30\x22\x20\x65\x6e\x63\x6f\x64\x69\x6e\x67\x3d\x22\x45\x55\x43\x2d\x4a\x50\x22\x3f\x3e\x3c\x72\x3e\xc6\xfc\xcb\xdc\xb8\xec\x3c\x2f\x72\x3e";
    let doc = Document::parse(euc_jp).unwrap();
    assert_eq!(doc.text(doc.root()).unwrap(), "\u{65e5}\u{672c}\u{8a9e}");

    let iso_2022_jp = b"\x3c\x3f\x78\x6d\x6c\x20\x76\x65\x72\x73\x69\x6f\x6e\x3d\x22\x31\x2e\x30\x22\x20\x65\x6e\x63\x6f\x64\x69\x6e\x67\x3d\x22\x49\x53\x4f\x2d\x32\x30\x32\x32\x2d\x4a\x50\x22\x3f\x3e\x3c\x72\x3e\x1b\x24\x42\x46\x7c\x4b\x5c\x38\x6c\x1b\x28\x42\x3c\x2f\x72\x3e";
    let doc = Document::parse(iso_2022_jp).unwrap();
    assert_eq!(doc.text(doc.root()).unwrap(), "\u{65e5}\u{672c}\u{8a9e}");
}

#[test]
fn invalid_xml_declaration_encoding_names_reject() {
    for xml in [
        "<?xml version=\"1.0\" encoding=\"a/b\"?><r/>",
        "<?xml version=\"1.0\" encoding=\" utf-8\"?><r/>",
        "<?xml version=\"1.0\" encoding=\"utf:8\"?><r/>",
        "<?xml version=\"1.0\" encoding=\"@import(sys-encoding)\"?><r/>",
        "<?xml version=\"1.0\" encoding=\"XYZ+999\"?><r/>",
        "<?xml version=\"1.0\" encoding=\"just&#41;word\"?><r/>",
    ] {
        assert!(
            Document::parse(xml.as_bytes()).is_err(),
            "should reject {xml}"
        );
    }
    assert!(Document::parse(b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><r/>").is_ok());
    assert!(Document::parse(b"<?xml version=\"1.0\" standalone=\"yes\"?><r/>").is_ok());
    assert!(Document::parse(b"<?xml version=\"1.0\" standalone=\"maybe\"?><r/>").is_err());
    assert!(Document::parse(b"<?xml encoding=\"UTF-8\" version=\"1.0\"?><r/>").is_err());
}
