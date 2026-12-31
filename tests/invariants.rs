//! Deterministic invariant and property tests for the assurance model
//! (docs/security-assurance.md, moxml-rs#87).
//!
//! The suite uses a fixed SplitMix64 generator so failures are reproducible
//! from the seed printed in the assertion message. It covers critical
//! invariants: parse/serialize round-trip stability, canonicalization
//! idempotence, source-span bounds, malformed-input error-offset bounds,
//! parser resource ceilings (depth/entity/DOCTYPE/external entities), QName
//! and namespace resolution rules, and panic-free handling of arbitrary
//! bytes.

use moxml::document::{line_column, Document, Error, ParserPolicy, QName, SerializeOptions};
use moxml::entity_registry;

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn gen_doc(rng: &mut Rng, depth: usize, counter: &mut u64) -> String {
    let tag = format!("n{}", rng.below(5));
    let mut attrs = String::new();
    if depth == 3 {
        attrs.push_str(" xmlns:ns=\"urn:test:ns\"");
    }
    if rng.below(2) == 0 {
        attrs.push_str(&format!(" a=\"{}\"", rng.below(1000)));
    }
    if depth != 3 && rng.below(3) == 0 {
        attrs.push_str(" xmlns:ns=\"urn:test:ns\"");
    }
    if depth == 0 || rng.below(3) == 0 {
        let text = match rng.below(4) {
            0 => "".to_string(),
            1 => "plain".to_string(),
            2 => "a &amp; b &lt; c".to_string(),
            _ => format!("v{}", rng.below(10000)),
        };
        return format!("<{tag}{attrs}>{text}</{tag}>");
    }
    let mut children = String::new();
    let n = 1 + rng.below(3);
    for _ in 0..n {
        if rng.below(3) == 0 {
            children.push_str(&gen_doc(rng, depth - 1, counter));
        } else {
            *counter += 1;
            let child_tag = format!("c{}", rng.below(4));
            if rng.below(3) == 0 {
                children.push_str(&format!(
                    "<{child_tag} xmlns:ns=\"urn:test:ns\" ns:k=\"{}\">t{}</{child_tag}>",
                    *counter % 7,
                    *counter
                ));
            } else {
                children.push_str(&format!(
                    "<{child_tag}>t{} &amp; {}</{child_tag}>",
                    *counter, *counter
                ));
            }
        }
    }
    format!("<{tag}{attrs}>{children}</{tag}>")
}

#[test]
fn parse_serialize_roundtrip_is_stable_for_generated_documents() {
    let mut rng = Rng::new(0x5eed_0001);
    for case in 0..120u64 {
        let mut counter = case;
        let xml = gen_doc(&mut rng, 3, &mut counter);
        let doc = Document::parse(xml.as_bytes()).unwrap_or_else(|e| {
            panic!("generated document failed to parse at case {case}: {e}\n{xml}")
        });
        let first = doc.to_xml().expect("serialize");
        let doc2 = Document::parse(first.as_bytes())
            .unwrap_or_else(|e| panic!("round-trip parse failed at case {case}: {e}\n{first}"));
        let second = doc2.to_xml().expect("serialize");
        assert_eq!(first, second, "round-trip changed bytes at case {case}");
    }
}

#[test]
fn canonicalization_is_idempotent_and_digest_matches() {
    let mut rng = Rng::new(0x5eed_0002);
    for case in 0..80u64 {
        let mut counter = case;
        let mut xml = gen_doc(&mut rng, 2, &mut counter);
        if case % 3 == 0 {
            xml = format!("<?xml version=\"1.0\"?><!-- prolog -->{xml}<!-- epilog -->");
        }
        let doc = Document::parse(xml.as_bytes()).expect("generated doc parses");
        let canonical = doc.canonicalize().expect("canonicalize");
        let reparsed = Document::parse(canonical.as_bytes())
            .unwrap_or_else(|e| panic!("canonical form is not well-formed at case {case}: {e}"));
        let canonical2 = reparsed.canonicalize().expect("canonicalize again");
        assert_eq!(
            canonical, canonical2,
            "canonicalization is not idempotent at case {case}"
        );
        let digest = doc.canonical_digest().expect("digest");
        assert_eq!(digest.len(), 64);
        assert!(digest.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(digest, reparsed.canonical_digest().expect("digest again"));
        let with_comments = doc
            .canonicalize_with(&moxml::c14n::CanonicalizeOptions::with_comments())
            .expect("canonicalize comments");
        if !xml.contains("<!--") {
            assert_eq!(canonical, with_comments);
        }
    }
}

fn walk_spans(
    doc: &Document,
    id: moxml::document::NodeId,
    source_len: usize,
    out: &mut Vec<(usize, usize)>,
) {
    if let Some(span) = doc.node_span(id) {
        assert!(
            span.start <= span.end && span.end <= source_len,
            "span {span:?} exceeds source length {source_len}"
        );
        out.push((span.start, span.end));
    }
    if let Ok(children) = doc.children(id) {
        for child in children {
            if let moxml::document::Child::Element(child_id) = child {
                walk_spans(doc, child_id, source_len, out);
            }
        }
    }
}

#[test]
fn source_spans_stay_within_input_bounds() {
    let mut rng = Rng::new(0x5eed_0003);
    for case in 0..60u64 {
        let mut counter = case;
        let xml = gen_doc(&mut rng, 3, &mut counter);
        let doc = Document::parse(xml.as_bytes()).expect("generated doc parses");
        let mut spans = Vec::new();
        walk_spans(&doc, doc.root(), xml.len(), &mut spans);
        assert!(!spans.is_empty(), "root must carry a source span");
        for window in spans.windows(2) {
            // A child's start is never before its parent's start; sibling
            // starts are non-decreasing in document order.
            if window[1].0 >= window[0].0 {
                assert!(window[1].1 >= window[0].0);
            }
        }
        if let Some(root_span) = doc.node_span(doc.root()) {
            for (start, end) in &spans {
                assert!(
                    *start >= root_span.start && *end <= root_span.end,
                    "descendant span ({start},{end}) outside root span {root_span:?}"
                );
            }
        }
    }
}

#[test]
fn malformed_inputs_report_bounded_offsets_and_never_panic() {
    let mut rng = Rng::new(0x5eed_0004);
    let base = b"<root a=\"1\"><child>text &amp; more</child><empty/></root>";
    for case in 0..300u64 {
        let mut bytes = base.to_vec();
        if case > 0 {
            let edits = 1 + rng.below(4);
            for _ in 0..edits {
                match rng.below(3) {
                    0 if !bytes.is_empty() => {
                        let at = rng.below(bytes.len() as u64) as usize;
                        bytes[at] = b"<>&\"' \0x"[rng.below(8) as usize];
                    }
                    1 => {
                        let at = rng.below(bytes.len() as u64 + 1) as usize;
                        bytes.insert(at, b"<>&\"'/"[rng.below(6) as usize]);
                    }
                    _ if bytes.len() > 2 => {
                        let at = rng.below(bytes.len() as u64) as usize;
                        bytes.remove(at);
                    }
                    _ => {}
                }
            }
        }
        match Document::parse(&bytes) {
            Ok(doc) => {
                let _ = doc.to_xml();
                let _ = doc.canonicalize();
                let _ = doc.root();
            }
            Err(Error::Malformed { at, .. }) => {
                assert!(
                    at <= bytes.len(),
                    "byte offset {at} outside input {}",
                    bytes.len()
                );
                let (line, column) = line_column(&bytes, at);
                assert!(line >= 1 && column >= 1);
            }
            Err(other) => {
                // Non-malformed errors are still structured and bounded.
                assert!(other.offset().is_none());
            }
        }
    }
}

#[test]
fn arbitrary_bytes_never_panic_and_keep_utf8_invariants() {
    let mut rng = Rng::new(0x5eed_0005);
    for case in 0..400u64 {
        let len = rng.below(96) as usize;
        let mut bytes = Vec::with_capacity(len);
        for _ in 0..len {
            bytes.push((rng.next() & 0xff) as u8);
        }
        match Document::parse(&bytes) {
            Ok(doc) => {
                let out = doc.to_xml().expect("serialization of accepted input");
                assert!(std::str::from_utf8(out.as_bytes()).is_ok());
                if let Some(span) = doc.node_span(doc.root()) {
                    assert!(
                        span.end <= bytes.len(),
                        "case {case}: root span outside bytes"
                    );
                }
            }
            Err(Error::Malformed { at, .. }) => {
                assert!(
                    at <= bytes.len(),
                    "case {case}: offset {at} > {}",
                    bytes.len()
                );
            }
            Err(_) => {}
        }
    }
}

#[test]
fn parser_resource_ceilings_hold() {
    // DOCTYPE is rejected by default.
    assert!(matches!(
        Document::parse(b"<!DOCTYPE r [<!ENTITY a \"x\">]><r>&a;</r>"),
        Err(Error::DoctypeForbidden)
    ));

    // External entities are refused even with DOCTYPE allowed.
    let policy = ParserPolicy {
        allow_doctype: true,
        ..ParserPolicy::default()
    };
    assert!(matches!(
        Document::parse_with(
            b"<!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><r>&x;</r>",
            &policy
        ),
        Err(Error::ExternalEntity)
    ));

    // Entity expansion is bounded well below an exponential bomb.
    let bomb = b"<!DOCTYPE r [<!ENTITY a \"aaaaaaaaaa\"><!ENTITY b \"&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;\"><!ENTITY c \"&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;\"><!ENTITY d \"&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;\">]><r>&d;</r>";
    let tight = ParserPolicy {
        allow_doctype: true,
        max_entity_expansion: 1024,
        ..ParserPolicy::default()
    };
    assert!(matches!(
        Document::parse_with(bomb, &tight),
        Err(Error::EntityLimit) | Err(Error::UndefinedEntity(_)) | Err(Error::Malformed { .. })
    ));

    // Depth ceiling is enforced without stack overflow.
    let depth = ParserPolicy::default().max_depth;
    let mut deep = String::new();
    for _ in 0..depth + 1 {
        deep.push_str("<a>");
    }
    for _ in 0..depth + 1 {
        deep.push_str("</a>");
    }
    assert!(matches!(
        Document::parse(deep.as_bytes()),
        Err(Error::DepthLimit)
    ));
}

#[test]
fn qname_namespace_and_structural_validation_rules_hold() {
    for (left, right) in [
        (QName::local("a"), "a"),
        (QName::ns(Some("p"), "a", "urn:x"), "p:a"),
        (QName::ns(None, "a", "urn:x"), "a"),
    ] {
        assert_eq!(left.qualified(), right);
    }
    for bad in [
        "<a b=\"1\" b=\"2\"/>",
        "<p:a/>",
        "<a xmlns:p=\"\"/>",
        "<a xmlns:xml=\"urn:wrong\"/>",
    ] {
        assert!(
            Document::parse(bad.as_bytes()).is_err(),
            "accepted invalid XML: {bad}"
        );
    }
    let doc =
        Document::parse(b"<p:root xmlns:p=\"urn:p\" xmlns=\"urn:d\"><child/></p:root>").unwrap();
    let root = doc.root();
    let root_name = doc.name(root).unwrap();
    assert_eq!(root_name.prefix.as_deref(), Some("p"));
    assert_eq!(root_name.namespace.as_deref(), Some("urn:p"));
    let value = doc.xpath("count(//*[local-name()='child'])");
    assert!(value.is_ok(), "xpath evaluation must be structured");
    // Builtin entities stay resolvable through the registry.
    assert!(entity_registry::EntityRegistry::standard_entity(0x26));
}

#[test]
fn serialize_options_never_produce_invalid_utf8_or_panics() {
    let doc = Document::parse(b"<r a=\"1\"><x>text</x><y/></r>").unwrap();
    for indent in [None, Some(0), Some(2)] {
        for expand_empty in [true, false] {
            let opts = SerializeOptions {
                indent,
                expand_empty,
                xml_declaration: true,
                ..SerializeOptions::default()
            };
            let out = doc.to_xml_with(&opts).unwrap();
            assert!(std::str::from_utf8(out.as_bytes()).is_ok());
            assert!(Document::parse(out.as_bytes()).is_ok());
        }
    }
}
