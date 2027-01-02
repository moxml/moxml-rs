#![cfg(feature = "crypto")]

//! XML Signature hardening (moxml/moxml-ruby#879): the transform
//! allowlist, reference coverage / wrapping-attack checks, reference Id
//! uniqueness and the explicit verification result codes.

use std::collections::HashMap;

use moxml::document::{Document, QName};
use moxml::signature::{
    sign, sign_and_attach, verify, Key, SignOptions, SignatureError, VerificationCode,
};

const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

fn hmac_opts(reference_uri: &str) -> SignOptions {
    SignOptions::default()
        .signature_method("http://www.w3.org/2001/04/xmldsig-more#hmac-sha256")
        .canonicalization_method("http://www.w3.org/2001/10/xml-exc-c14n#")
        .digest_method("http://www.w3.org/2001/04/xmlenc#sha256")
        .reference_uri(reference_uri)
        .transforms(vec![ENVELOPED.into()])
}

fn signed(xml: &str, reference_uri: &str) -> (Document, Key) {
    let key = Key::hmac("shared-secret");
    let mut doc = Document::parse(xml.as_bytes()).unwrap();
    sign_and_attach(&mut doc, &key, &hmac_opts(reference_uri)).unwrap();
    (doc, key)
}

#[test]
fn valid_signature_reports_valid_code_and_root_coverage() {
    let (doc, key) = signed("<doc><greeting>Hello</greeting></doc>", "");
    let result = verify(&doc, Some(&key)).unwrap();
    assert!(result.is_valid());
    let single = &result.results[0];
    assert_eq!(single.code, VerificationCode::Valid);
    assert_eq!(single.code.as_str(), "valid");
    assert!(single.coverage.covers_root);
    assert_eq!(single.coverage.unsigned_elements, 0);
    assert!(single.signature_and_references_valid());
    assert!(single.covers_root());
    assert!(single.error.is_none());
}

#[test]
fn tampered_payload_reports_digest_mismatch() {
    let (mut doc, key) = signed("<doc><greeting>Hello</greeting></doc>", "");
    let greeting = doc
        .at_xpath("//greeting", &HashMap::new())
        .unwrap()
        .unwrap();
    doc.set_content(greeting, "Goodbye").unwrap();
    let result = verify(&doc, Some(&key)).unwrap();
    assert!(!result.is_valid());
    let single = &result.results[0];
    assert!(single.signature_valid());
    assert_eq!(single.code, VerificationCode::DigestMismatch);
    assert!(!single.signature_and_references_valid());
    assert_eq!(single.failing_references().len(), 1);
}

#[test]
fn wrong_key_reports_invalid_signature() {
    let (doc, _key) = signed("<doc><greeting>Hello</greeting></doc>", "");
    let wrong = Key::hmac("wrong-secret");
    let result = verify(&doc, Some(&wrong)).unwrap();
    let single = &result.results[0];
    assert!(!single.signature_valid());
    assert_eq!(single.code, VerificationCode::InvalidSignature);
    assert!(single.error.is_none());
    assert!(!result.is_valid());
}

#[test]
fn missing_key_reports_key_unavailable() {
    let (doc, _key) = signed("<doc><greeting>Hello</greeting></doc>", "");
    let result = verify(&doc, None).unwrap();
    let single = &result.results[0];
    assert!(!single.signature_valid());
    assert_eq!(single.code, VerificationCode::KeyUnavailable);
    assert!(!result.is_valid());
}

#[test]
fn unsigned_document_is_not_valid() {
    let doc = Document::parse(b"<doc/>").unwrap();
    let result = verify(&doc, None).unwrap();
    assert_eq!(result.signature_count(), 0);
    assert!(
        !result.is_valid(),
        "no signature means no valid verification"
    );
}

#[test]
fn subtree_signature_reports_partial_coverage_and_unsigned_siblings() {
    let (doc, key) = signed(
        r#"<doc><signed Id="target"><v>1</v></signed><other>2</other></doc>"#,
        "#target",
    );
    let result = verify(&doc, Some(&key)).unwrap();
    let single = &result.results[0];
    assert!(single.signature_valid());
    assert_eq!(single.code, VerificationCode::PartialCoverage);
    // The signature value and its reference verify, but the document
    // keeps unsigned elements outside the signed subtree.
    assert!(single.signature_and_references_valid());
    assert!(!single.is_valid());
    assert!(!single.coverage.covers_root);
    assert_eq!(
        single.coverage.unsigned_elements, 2,
        "the document root and <other> are unsigned"
    );
    assert!(!result.is_valid());
}

#[test]
fn wrapping_by_adding_unsigned_siblings_is_detected() {
    let (mut doc, key) = signed(
        r#"<doc><signed Id="target"><v>1</v></signed></doc>"#,
        "#target",
    );
    // The attacker adds unsigned content beside the signed subtree.
    let root = doc.root();
    let evil = doc.append_element(root, QName::local("evil")).unwrap();
    doc.set_content(evil, "injected").unwrap();
    let result = verify(&doc, Some(&key)).unwrap();
    let single = &result.results[0];
    assert!(
        single.signature_valid(),
        "the subtree signature still verifies"
    );
    assert!(single.references.iter().all(|r| r.is_valid()));
    assert_eq!(single.code, VerificationCode::PartialCoverage);
    assert!(!single.is_valid());
    assert_eq!(
        single.coverage.unsigned_elements, 2,
        "the document root and <evil> are unsigned"
    );
}

#[test]
fn duplicate_id_resolution_is_refused_as_ambiguous() {
    // Signing a document whose reference Id is duplicated is refused.
    let key = Key::hmac("shared-secret");
    let doc =
        Document::parse(br#"<doc><signed Id="target"><v>1</v></signed><dup Id="target"/></doc>"#)
            .unwrap();
    let err = sign(&doc, &key, &hmac_opts("#target")).unwrap_err();
    assert!(matches!(err, SignatureError::AmbiguousId(_)), "{err}");

    // A duplicate Id injected after signing fails verification too.
    let (mut doc, key) = signed(
        r#"<doc><signed Id="target"><v>1</v></signed></doc>"#,
        "#target",
    );
    let root = doc.root();
    let dup = doc.append_element(root, QName::local("dup")).unwrap();
    doc.set_attribute_str(dup, "Id", "target").unwrap();
    let result = verify(&doc, Some(&key)).unwrap();
    let single = &result.results[0];
    assert!(
        single.signature_valid(),
        "the SignatureValue still verifies"
    );
    assert_eq!(single.code, VerificationCode::AmbiguousId);
    assert!(matches!(single.error, Some(SignatureError::AmbiguousId(_))));
    assert!(!single.is_valid());
}

#[test]
fn unresolved_reference_reports_reference_not_found() {
    let (mut doc, key) = signed(
        r#"<doc><signed Id="target"><v>1</v></signed></doc>"#,
        "#target",
    );
    let target = doc
        .at_xpath("//*[@Id='target']", &HashMap::new())
        .unwrap()
        .unwrap();
    doc.set_attribute_str(target, "Id", "moved").unwrap();
    let result = verify(&doc, Some(&key)).unwrap();
    let single = &result.results[0];
    assert!(single.signature_valid());
    assert_eq!(single.code, VerificationCode::ReferenceNotFound);
    assert!(matches!(
        single.error,
        Some(SignatureError::ReferenceNotFound(_))
    ));
    assert!(!single.is_valid());
}

#[test]
fn transform_allowlist_refuses_xpath_xslt_and_extension_transforms() {
    let key = Key::hmac("shared-secret");
    let doc = Document::parse(b"<doc><a>1</a></doc>").unwrap();
    for uri in [
        "http://www.w3.org/TR/1999/REC-xpath-19991116",
        "http://www.w3.org/TR/1999/REC-xslt-19991116",
        "http://www.w3.org/2001/XInclude",
        "urn:example:extension-transform",
    ] {
        let opts = hmac_opts("").transforms(vec![ENVELOPED.into(), uri.into()]);
        let err = sign(&doc, &key, &opts).unwrap_err();
        assert!(
            matches!(&err, SignatureError::UnsupportedTransform(u) if u == uri),
            "{uri}: {err}"
        );
    }
}

#[test]
fn c14n_transform_is_on_the_allowlist() {
    let key = Key::hmac("shared-secret");
    let mut doc = Document::parse(b"<doc><a>1</a></doc>").unwrap();
    let opts = hmac_opts("").transforms(vec![
        ENVELOPED.into(),
        "http://www.w3.org/TR/2001/REC-xml-c14n-20010315".into(),
    ]);
    sign_and_attach(&mut doc, &key, &opts).unwrap();
    let result = verify(&doc, Some(&key)).unwrap();
    assert!(result.is_valid(), "{result:?}");
    assert_eq!(result.results[0].code, VerificationCode::Valid);
}
