#![cfg(feature = "crypto")]

//! XAdES `RenewedDigestsV2` archive digest renewal tests (mirroring
//! moxml-ruby's `spec/moxml/signature/xades_renewal_spec.rb`).

mod xades_support;

use std::collections::HashMap;

use moxml::document::Document;
use moxml::signature::xades::{
    build_renewed_digests_v2, renew_digests, verify, verify_renewed_digests, DetachedResolver,
    FnResolver, RenewOptions, RenewVerifyOptions, SignOptions, VerifyOptions, XADES141_NS,
};
use moxml::signature::DSIG_NS;
use rsa::sha2::{Digest, Sha256};
use xades_support::{b64, fixtures};

const DETACHED_URI: &str = "urn:moxml:detached:invoice-1";
const DETACHED_BYTES: &[u8] = b"<Invoice>detached payload</Invoice>";
const SHA3_256: &str = "http://www.w3.org/2007/05/xmldsig-more#sha3-256";

fn map_resolver() -> HashMap<String, Vec<u8>> {
    let mut map = HashMap::new();
    map.insert(DETACHED_URI.to_string(), DETACHED_BYTES.to_vec());
    map
}

fn signed_manifest_document() -> Document {
    let fx = fixtures();
    let digest = b64(&Sha256::digest(DETACHED_BYTES));
    let xml = format!(
        "<doc><data>Hello</data>\
         <ds:Manifest xmlns:ds=\"{DSIG_NS}\" Id=\"manifest\">\
         <ds:Reference URI=\"{DETACHED_URI}\">\
         <ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>\
         <ds:DigestValue>{digest}</ds:DigestValue>\
         </ds:Reference></ds:Manifest></doc>"
    );
    let mut doc = Document::parse(xml.as_bytes()).unwrap();
    let key = fx.leaf_key.signing_key();
    let options = SignOptions::default()
        .certificate(fx.leaf_cert.x509())
        .signing_time("2026-12-30T12:00:00Z");
    moxml::signature::xades::sign(&mut doc, &key, &options).unwrap();
    doc
}

fn resolver() -> impl Fn(&str) -> Option<Vec<u8>> {
    |uri: &str| {
        if uri == DETACHED_URI {
            Some(DETACHED_BYTES.to_vec())
        } else {
            None
        }
    }
}

#[test]
fn adds_renewed_digests_v2_without_invalidating_signature_and_verifies() {
    let mut doc = signed_manifest_document();
    assert!(verify(&doc, None, &VerifyOptions::default())
        .unwrap()
        .valid());

    let resolver = resolver();
    let model = renew_digests(
        &mut doc,
        &RenewOptions::default().digest_method(SHA3_256),
        Some(&FnResolver::new(&resolver)),
    )
    .unwrap();
    assert_eq!(model.values.len(), 1);
    assert_eq!(model.digest_method, SHA3_256);
    assert!(verify(&doc, None, &VerifyOptions::default())
        .unwrap()
        .valid());

    let verification = verify_renewed_digests(
        &doc,
        &RenewVerifyOptions::default(),
        Some(&FnResolver::new(&resolver)),
    );
    assert!(verification.valid(), "{:?}", verification.errors);
    assert_eq!(verification.entries.len(), 1);
    let entry = &verification.entries[0];
    assert_eq!(entry.uri.as_deref(), Some(DETACHED_URI));
    assert!(entry.reference_matched);
    assert!(entry.digest_matched);
}

#[test]
fn accepts_hash_map_resolver_by_trait_object() {
    let mut doc = signed_manifest_document();
    let map = map_resolver();
    let map_ref: &dyn DetachedResolver = &map;
    renew_digests(
        &mut doc,
        &RenewOptions::default().digest_method(SHA3_256),
        Some(map_ref),
    )
    .unwrap();
    let verification = verify_renewed_digests(&doc, &RenewVerifyOptions::default(), Some(map_ref));
    assert!(verification.valid(), "{:?}", verification.errors);
    assert_eq!(verification.entries.len(), 1);
}

#[test]
fn survives_compact_xml_serialization_round_trip_and_uses_xades_141_namespace() {
    let mut doc = signed_manifest_document();
    let resolver = resolver();
    renew_digests(
        &mut doc,
        &RenewOptions::default().digest_method(SHA3_256),
        Some(&FnResolver::new(&resolver)),
    )
    .unwrap();
    let xml = doc.to_xml().unwrap();
    assert!(xml.contains(XADES141_NS));
    assert!(xml.contains("RenewedDigestsV2"));
    assert!(xml.contains("NewSDODigestValue"));
    assert!(xml.contains("OriginalRefDigest"));
    assert!(!xml.contains("NewSDDigestValue"));

    let reparsed = Document::parse(xml.as_bytes()).unwrap();
    let verification = verify_renewed_digests(
        &reparsed,
        &RenewVerifyOptions::default(),
        Some(&FnResolver::new(&resolver)),
    );
    assert!(verification.valid(), "{:?}", verification.errors);
}

#[test]
fn detects_changed_detached_bytes_and_changed_canonical_reference_bytes() {
    let mut doc = signed_manifest_document();
    let resolver = resolver();
    renew_digests(
        &mut doc,
        &RenewOptions::default().digest_method(SHA3_256),
        Some(&FnResolver::new(&resolver)),
    )
    .unwrap();

    let tampered = verify_renewed_digests(
        &doc,
        &RenewVerifyOptions::default(),
        Some(&FnResolver::new(|_uri: &str| {
            Some(b"<Invoice>tampered</Invoice>".to_vec())
        })),
    );
    assert!(!tampered.valid());
    assert!(tampered
        .errors
        .join(" ")
        .contains("NewSDODigestValue mismatch"));

    let mut namespaces = HashMap::new();
    namespaces.insert("ds".to_string(), DSIG_NS.to_string());
    let reference = doc
        .at_xpath("//ds:Manifest/ds:Reference", &namespaces)
        .unwrap()
        .unwrap();
    doc.set_attribute_str(reference, "URI", "urn:moxml:detached:changed")
        .unwrap();
    let changed = verify_renewed_digests(
        &doc,
        &RenewVerifyOptions::default(),
        Some(&FnResolver::new(&resolver)),
    );
    assert!(!changed.valid());
}

#[test]
fn rejects_a_detached_reference_without_a_resolver() {
    let mut doc = signed_manifest_document();
    let error = renew_digests(
        &mut doc,
        &RenewOptions::default().digest_method("http://www.w3.org/2001/04/xmlenc#sha512"),
        None,
    )
    .unwrap_err();
    assert!(error.to_string().contains("resolver"), "{error}");
}

#[test]
fn verify_without_renewals_is_valid_and_empty() {
    let doc = signed_manifest_document();
    let verification = verify_renewed_digests(&doc, &RenewVerifyOptions::default(), None);
    assert!(verification.valid());
    assert!(verification.entries.is_empty());
    assert!(verification.errors.is_empty());
}

#[test]
fn build_renewed_digests_v2_does_not_mutate_the_document() {
    let doc = signed_manifest_document();
    let before = doc.to_xml().unwrap();
    let resolver = resolver();
    let model = build_renewed_digests_v2(
        &doc,
        &RenewOptions::default()
            .digest_method(SHA3_256)
            .id("renewed-1"),
        Some(&FnResolver::new(&resolver)),
    )
    .unwrap();
    assert_eq!(model.id.as_deref(), Some("renewed-1"));
    assert_eq!(model.values.len(), 1);
    assert_eq!(doc.to_xml().unwrap(), before);
    let verification = verify_renewed_digests(&doc, &RenewVerifyOptions::default(), None);
    assert!(verification.valid());
    assert!(verification.entries.is_empty());
}

#[test]
fn selects_signature_by_id_and_reports_missing_signature() {
    let mut doc = signed_manifest_document();
    let resolver = resolver();
    let before = doc.to_xml().unwrap();
    // The generated signature id is on the attached ds:Signature element.
    let namespaces = {
        let mut namespaces = HashMap::new();
        namespaces.insert("ds".to_string(), DSIG_NS.to_string());
        namespaces
    };
    let signature = doc
        .at_xpath("//ds:Signature", &namespaces)
        .unwrap()
        .unwrap();
    let signature_id = doc
        .attribute(signature, "Id")
        .unwrap()
        .unwrap()
        .value
        .clone();
    renew_digests(
        &mut doc,
        &RenewOptions::default()
            .digest_method(SHA3_256)
            .signature_id(signature_id.clone()),
        Some(&FnResolver::new(&resolver)),
    )
    .unwrap();
    assert!(doc.to_xml().unwrap().contains("RenewedDigestsV2"));
    assert_ne!(doc.to_xml().unwrap(), before);
    let verification = verify_renewed_digests(
        &doc,
        &RenewVerifyOptions::default().signature_id(signature_id),
        Some(&FnResolver::new(&resolver)),
    );
    assert!(verification.valid(), "{:?}", verification.errors);

    let missing = verify_renewed_digests(
        &doc,
        &RenewVerifyOptions::default().signature_id("missing"),
        Some(&FnResolver::new(&resolver)),
    );
    assert!(!missing.valid());
    assert!(missing.errors.join(" ").contains("no ds:Signature"));
}
