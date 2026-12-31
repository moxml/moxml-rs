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
