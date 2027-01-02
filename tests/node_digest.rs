//! Content-defined subtree digest (`Document::node_digest`), mirroring
//! moxml-ruby's `Node#digest(drop_ws_text:)` semantics.

use moxml::document::{
    DigestFlags, Document, ElementSpec, Engine, LeptrisEngine, NodeKind, ParserPolicy, QName,
    ReferenceEngine,
};

#[test]
fn identical_subtrees_hash_equal_across_parses() {
    let xml = br#"<r xmlns:p="urn:p"><a x="1" p:y="2">t</a><b><c/></b></r>"#;
    let d1 = Document::parse(xml).unwrap();
    let d2 = Document::parse(xml).unwrap();
    let first = d1.node_digest(d1.root(), false).unwrap();
    assert_eq!(first, d2.node_digest(d2.root(), false).unwrap());
}

#[test]
fn digests_documents_parsed_through_the_native_engine() {
    let xml = br#"<r xmlns:p="urn:p"> <a x="1" p:y="2">t</a> </r>"#;
    let policy = ParserPolicy::default();
    let native = LeptrisEngine.parse(xml, &policy).unwrap();
    let reference = ReferenceEngine.parse(xml, &policy).unwrap();
    assert_eq!(
        native.node_digest(native.root(), false).unwrap(),
        reference.node_digest(reference.root(), false).unwrap()
    );
    assert_eq!(
        native.node_digest(native.root(), true).unwrap(),
        reference.node_digest(reference.root(), true).unwrap()
    );
    assert_ne!(
        native.node_digest(native.root(), false).unwrap(),
        native.node_digest(native.root(), true).unwrap()
    );
}

#[test]
fn content_difference_changes_digest() {
    let d1 = Document::parse(br#"<r><a x="1"/></r>"#).unwrap();
    let d2 = Document::parse(br#"<r><a x="2"/></r>"#).unwrap();
    assert_ne!(
        d1.node_digest(d1.root(), false).unwrap(),
        d2.node_digest(d2.root(), false).unwrap()
    );
}

#[test]
fn drop_ws_text_skips_whitespace_only_text() {
    let spaced = Document::parse(b"<r>\n  <a/>\n</r>").unwrap();
    let tight = Document::parse(b"<r><a/></r>").unwrap();
    assert_ne!(
        spaced.node_digest(spaced.root(), false).unwrap(),
        tight.node_digest(tight.root(), false).unwrap()
    );
    assert_eq!(
        spaced.node_digest(spaced.root(), true).unwrap(),
        tight.node_digest(tight.root(), true).unwrap()
    );
    // Text with real content still participates with the flag set.
    let text = Document::parse(b"<r>x<a/></r>").unwrap();
    assert_ne!(
        text.node_digest(text.root(), true).unwrap(),
        tight.node_digest(tight.root(), true).unwrap()
    );
}

#[test]
fn hashes_the_prefix_as_well_as_the_resolved_namespace() {
    let same = Document::parse(br#"<r xmlns:p="urn:p"><p:a/></r>"#).unwrap();
    let mirror = Document::parse(br#"<r xmlns:p="urn:p"><p:a/></r>"#).unwrap();
    let renamed = Document::parse(br#"<r xmlns:q="urn:p"><q:a/></r>"#).unwrap();
    let other_uri = Document::parse(br#"<r xmlns:p="urn:z"><p:a/></r>"#).unwrap();
    let base = same.node_digest(same.root(), false).unwrap();
    assert_eq!(base, mirror.node_digest(mirror.root(), false).unwrap());
    assert_ne!(base, renamed.node_digest(renamed.root(), false).unwrap());
    assert_ne!(
        base,
        other_uri.node_digest(other_uri.root(), false).unwrap()
    );

    // On the element node itself (no declarations on <a>), the prefix
    // participates alongside the resolved namespace URI.
    let a = same.child_ids(same.root()).unwrap()[0];
    let renamed_a = renamed.child_ids(renamed.root()).unwrap()[0];
    let other_a = other_uri.child_ids(other_uri.root()).unwrap()[0];
    let a_digest = same.node_digest(a, false).unwrap();
    assert_eq!(
        a_digest,
        mirror
            .node_digest(mirror.child_ids(mirror.root()).unwrap()[0], false)
            .unwrap()
    );
    assert_ne!(a_digest, renamed.node_digest(renamed_a, false).unwrap());
    assert_ne!(a_digest, other_uri.node_digest(other_a, false).unwrap());
}

#[test]
fn attribute_order_flag_selects_document_order_hashing() {
    let a = Document::parse(br#"<r x="1" y="2"/>"#).unwrap();
    let b = Document::parse(br#"<r y="2" x="1"/>"#).unwrap();
    // Default: attributes are sorted by (namespace URI, local name).
    assert_eq!(
        a.node_digest(a.root(), false).unwrap(),
        b.node_digest(b.root(), false).unwrap()
    );
    assert_ne!(
        a.node_digest_with_flags(a.root(), DigestFlags::ATTR_ORDER)
            .unwrap(),
        b.node_digest_with_flags(b.root(), DigestFlags::ATTR_ORDER)
            .unwrap()
    );
    let combined = DigestFlags::DROP_WS_TEXT | DigestFlags::ATTR_ORDER;
    assert_eq!(combined.bits(), 3);
    assert_eq!(combined, DigestFlags::from_bits_truncate(0b1011));
    assert!(combined.contains(DigestFlags::DROP_WS_TEXT));
    assert!(combined.contains(DigestFlags::ATTR_ORDER));
    assert!(!DigestFlags::NONE.contains(DigestFlags::DROP_WS_TEXT));
    assert_eq!(
        a.node_digest_with_flags(a.root(), combined).unwrap(),
        a.node_digest_with_flags(
            a.root(),
            DigestFlags::DROP_WS_TEXT.union(DigestFlags::ATTR_ORDER)
        )
        .unwrap()
    );
}

#[test]
fn hashes_leaf_kinds_and_ignores_unmapped_nodes() {
    let doc = Document::parse(br#"<r a="1"><!-- c --><p/><?p instr?></r>"#).unwrap();
    let children = doc.child_ids(doc.root()).unwrap();
    let comment = children
        .iter()
        .copied()
        .find(|id| doc.node_kind(*id).unwrap() == NodeKind::Comment)
        .unwrap();
    let pi = children
        .iter()
        .copied()
        .find(|id| doc.node_kind(*id).unwrap() == NodeKind::ProcessingInstruction)
        .unwrap();
    let comment_digest = doc.node_digest(comment, false).unwrap();
    let pi_digest = doc.node_digest(pi, false).unwrap();
    assert_ne!(comment_digest, 0);
    assert_ne!(pi_digest, 0);
    assert_ne!(comment_digest, pi_digest);

    // Text and CDATA nodes hash their content (and keep their kinds
    // distinct).
    let text_doc = Document::parse(b"<r>hello</r>").unwrap();
    let other_text_doc = Document::parse(b"<r>world</r>").unwrap();
    let text_id = text_doc.child_ids(text_doc.root()).unwrap()[0];
    let other_text_id = other_text_doc.child_ids(other_text_doc.root()).unwrap()[0];
    assert_eq!(
        text_doc.node_digest(text_id, false).unwrap(),
        text_doc.node_digest(text_id, false).unwrap()
    );
    assert_ne!(
        text_doc.node_digest(text_id, false).unwrap(),
        other_text_doc.node_digest(other_text_id, false).unwrap()
    );
    let cdata_doc = Document::parse(b"<r><![CDATA[hello]]></r>").unwrap();
    let cdata_id = cdata_doc.child_ids(cdata_doc.root()).unwrap()[0];
    assert_eq!(cdata_doc.node_kind(cdata_id).unwrap(), NodeKind::CData);
    assert_ne!(
        text_doc.node_digest(text_id, false).unwrap(),
        cdata_doc.node_digest(cdata_id, false).unwrap()
    );

    // Detached arena nodes have no engine counterpart.
    let mut doc = Document::parse(b"<r/>").unwrap();
    let orphan = doc.create_element(QName::local("orphan")).unwrap();
    assert!(doc.node_digest(orphan, false).is_err());
}

#[test]
fn hashes_built_documents_and_document_level_comments() {
    let built = Document::build(
        ElementSpec::new(QName::local("r"))
            .attr(QName::local("x"), "1")
            .child(ElementSpec::new(QName::local("a")).text("t")),
    )
    .unwrap();
    let parsed = Document::parse(br#"<r x="1"><a>t</a></r>"#).unwrap();
    assert_eq!(
        built.node_digest(built.root(), false).unwrap(),
        parsed.node_digest(parsed.root(), false).unwrap()
    );

    let mut with_prolog = Document::parse(b"<r/>").unwrap();
    let comment = with_prolog.add_prolog_comment("prolog").unwrap();
    let epilog = with_prolog.add_epilog_pi("p", "data").unwrap();
    assert_ne!(with_prolog.node_digest(comment, false).unwrap(), 0);
    assert_ne!(with_prolog.node_digest(epilog, false).unwrap(), 0);
    // The root digest is unaffected by document-level siblings.
    let bare = Document::parse(b"<r/>").unwrap();
    assert_eq!(
        with_prolog.node_digest(with_prolog.root(), false).unwrap(),
        bare.node_digest(bare.root(), false).unwrap()
    );
}
