//! Source positions on parse errors, parse diagnostics and validation
//! findings (line/column are 1-based; spans are byte ranges into the
//! input passed to the parser).

use moxml::document::{line_column, Document, Error, ParseConfig};
use moxml::xsd::Schema;

#[test]
fn line_column_counts_lines_and_character_columns() {
    let source = b"<a>\n  <b/>\n</a>";
    assert_eq!(line_column(source, 0), (1, 1));
    assert_eq!(line_column(source, 3), (1, 4)); // at the newline
    assert_eq!(line_column(source, 4), (2, 1));
    assert_eq!(line_column(source, 6), (2, 3)); // the '<' of <b/>
    assert_eq!(line_column(source, 11), (3, 1));
    assert_eq!(line_column(source, 999), (3, 5)); // clamps to the end

    // Columns count Unicode scalar values, not bytes.
    let utf8 = "<a>é</b>".as_bytes();
    let closing = utf8.windows(4).position(|w| w == b"</b>").unwrap();
    assert_eq!(line_column(utf8, closing), (1, 5));
    assert_eq!(line_column("éx".as_bytes(), 2), (1, 2));
}

#[test]
fn malformed_error_carries_offset_and_line_column() {
    let source = b"<a>\n  <b>\n</a>";
    let err = Document::parse(source).unwrap_err();
    assert!(matches!(err, Error::Malformed { .. }));
    let at = err.offset().unwrap();
    // The parser reports the end-tag mismatch just after the name
    // (`</a>` -> at the `>`).
    assert_eq!(at, 13);
    assert_eq!(err.line_column(source), Some((3, 4)));
    assert!(err.to_string().starts_with("malformed XML at byte 13:"));

    // The original Display/position contract still holds for the
    // multi-byte case.
    let utf8 = "<a>é</b>".as_bytes();
    let err = Document::parse(utf8).unwrap_err();
    assert_eq!(err.offset(), Some(8));
    assert_eq!(err.line_column(utf8), Some((1, 8)));
}

#[test]
fn non_positional_errors_have_no_offset_or_line_column() {
    let source = b"<!DOCTYPE r><r/>";
    let err = Document::parse(source).unwrap_err();
    assert!(matches!(err, Error::DoctypeForbidden));
    assert_eq!(err.offset(), None);
    assert_eq!(err.line_column(source), None);
}

#[test]
fn recover_mode_diagnostics_carry_line_column() {
    let source = b"<a>\n  <b>\n</a>";
    let config = ParseConfig {
        strict: false,
        ..ParseConfig::default()
    };
    let doc = Document::parse_with_config(source, &config).unwrap();
    let diagnostics = doc.parse_diagnostics();
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].kind, "error");
    assert_eq!(diagnostics[0].at, 13);
    assert_eq!(diagnostics[0].line, Some(3));
    assert_eq!(diagnostics[0].column, Some(4));
    assert!(diagnostics[0].message.contains("malformed XML"));

    // A policy rejection is not positional: offset 0, no line/column.
    let doctype = b"<!DOCTYPE r><r/>";
    let doc = Document::parse_with_config(doctype, &config).unwrap();
    let diagnostics = doc.parse_diagnostics();
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].at, 0);
    assert_eq!(diagnostics[0].line, None);
    assert_eq!(diagnostics[0].column, None);
}

const NOTE_SCHEMA: &str = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:element name="note" type="t_note"/>
  <xs:complexType name="t_note">
    <xs:sequence>
      <xs:element name="to" type="xs:string"/>
    </xs:sequence>
  </xs:complexType>
</xs:schema>"#;

#[test]
fn xsd_structural_findings_carry_span_and_positions() {
    let schema = Schema::compile(NOTE_SCHEMA).unwrap();
    let xml = "<note>\n  <wrong/>\n</note>";
    let doc = Document::parse(xml.as_bytes()).unwrap();

    let errors = schema.validate(&doc);
    assert_eq!(errors.len(), 2);
    let error = errors
        .iter()
        .find(|e| e.message.contains("unexpected element wrong"))
        .unwrap();
    let span = error.span.clone().expect("structural finding has a span");
    assert_eq!(&xml.as_bytes()[span.clone()], b"<wrong/>");
    // A parsed Document does not carry the source bytes, so positions
    // stay unset until validate_xml supplies them.
    assert_eq!(error.line, None);
    assert_eq!(error.column, None);

    let errors = schema.validate_xml(xml).unwrap();
    assert_eq!(errors.len(), 2);
    let error = errors
        .iter()
        .find(|e| e.message.contains("unexpected element wrong"))
        .unwrap();
    assert_eq!(error.span.as_ref(), Some(&span));
    assert_eq!(error.line, Some(2));
    assert_eq!(error.column, Some(3));

    // Lexical failures on an element take the element's span.
    let int_schema = Schema::compile(
        r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
             <xs:element name="n" type="xs:int"/>
           </xs:schema>"#,
    )
    .unwrap();
    let bad = "<n>\n  not-an-int\n</n>";
    let errors = int_schema.validate_xml(bad).unwrap();
    assert_eq!(errors.len(), 1);
    let span = errors[0].span.clone().unwrap();
    assert_eq!(&bad.as_bytes()[span], bad.as_bytes());
    assert_eq!((errors[0].line, errors[0].column), (Some(1), Some(1)));
}

#[test]
fn built_document_findings_have_no_span() {
    use moxml::document::{ElementSpec, QName};
    let schema = Schema::compile(NOTE_SCHEMA).unwrap();
    let doc = Document::build(
        ElementSpec::new(QName::local("note")).child(ElementSpec::new(QName::local("wrong"))),
    )
    .unwrap();
    let errors = schema.validate(&doc);
    assert!(!errors.is_empty());
    assert!(errors.iter().all(|error| error.span.is_none()));
}
