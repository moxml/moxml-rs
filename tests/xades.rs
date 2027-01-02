#![cfg(feature = "crypto")]

//! XAdES baseline profile tests (mirroring moxml-ruby's
//! `spec/moxml/signature/xades_spec.rb`,
//! `spec/moxml/signature/xades/model_round_trip_spec.rb` and
//! `spec/moxml/signature/xades/timestamp_token_spec.rb`).

mod xades_support;

use std::collections::HashMap;

use moxml::document::{Document, QName};
use moxml::signature::xades::{
    sign, verify, ArchiveTimeStamp, Cert, CertDigest, CertificateValues, Parser, Profile,
    QualifyingProperties, RefsOnlyTimeStamp, RenewedDigestsV2, RevocationValues, Serializer,
    SigAndRefsTimeStamp, SignOptions, SignatureTimeStamp, SignedProperties,
    SignedSignatureProperties, SigningCertificateV2, TimestampToken, UnsignedProperties,
    UnsignedSignatureProperties, VerificationResult, VerifyOptions, X509Certificate, XadesError,
    XADES141_NS, XADES_NS,
};
use moxml::signature::KeyInfo;
use rsa::sha2::{Digest, Sha256};
use xades_support::{
    b64, fixtures, make_cert, tsa_provider, Digest as TokenDigest, TestKey, TokenSpec,
};

const C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";

fn new_doc() -> Document {
    Document::parse(fixtures().document_xml.as_bytes()).unwrap()
}

fn options_for(profile: Profile) -> SignOptions {
    let fx = fixtures();
    let options = SignOptions::default()
        .profile(profile)
        .certificate(fx.leaf_cert.x509())
        .signing_time("2026-12-30T12:00:00Z");
    match profile {
        Profile::BB => options,
        Profile::BT => options.timestamp_provider(tsa_provider(0)),
        Profile::BLT => options
            .timestamp_provider(tsa_provider(0))
            .chain(vec![fx.root_cert.x509()])
            .crls(vec![fx.crl.clone()]),
        Profile::BLTA => options
            .timestamp_provider(tsa_provider(0))
            .archive_timestamp_provider(tsa_provider(100))
            .chain(vec![fx.root_cert.x509()])
            .crls(vec![fx.crl.clone()]),
    }
}

fn sign_profile(profile: Profile) -> (Document, moxml::signature::xades::SigningResult) {
    let mut doc = new_doc();
    let fx = fixtures();
    let key = fx.leaf_key.signing_key();
    let result = sign(&mut doc, &key, &options_for(profile)).unwrap();
    (doc, result)
}

fn verify_default(doc: &Document) -> VerificationResult {
    verify(doc, None, &VerifyOptions::default()).unwrap()
}

fn ns(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(prefix, uri)| (prefix.to_string(), uri.to_string()))
        .collect()
}

fn set_text(doc: &mut Document, xpath: &str, namespaces: &HashMap<String, String>, text: &str) {
    let element = doc.at_xpath(xpath, namespaces).unwrap().unwrap();
    doc.set_content(element, text).unwrap();
}

fn replace_encapsulated_timestamp(doc: &mut Document, local_name: &str, token: &[u8]) {
    let namespaces = ns(&[("xades", XADES_NS)]);
    let container = doc
        .at_xpath(&format!("//xades:{local_name}"), &namespaces)
        .unwrap()
        .unwrap();
    let encapsulated = doc
        .child_elements(container)
        .unwrap()
        .into_iter()
        .find(|child| {
            doc.local_name(*child).ok().as_deref() == Some("EncapsulatedTimeStamp")
                && doc.namespace_uri(*child).ok().flatten().as_deref() == Some(XADES_NS)
        })
        .unwrap();
    doc.set_content(encapsulated, &b64(token)).unwrap();
}

#[test]
fn profile_normalization_accepts_symbols_strings_and_aliases() {
    assert_eq!(Profile::normalize("xades_b_lt").unwrap(), Profile::BLT);
    assert_eq!(Profile::normalize("xades-b-t").unwrap(), Profile::BT);
    assert_eq!(Profile::normalize("B-LTA").unwrap(), Profile::BLTA);
    assert_eq!(Profile::normalize("bb").unwrap(), Profile::BB);
    assert_eq!(Profile::normalize("basic").unwrap(), Profile::BB);
    assert_eq!(Profile::BLT.label(), "XAdES-B-LT");
    assert_eq!(Profile::B_B, Profile::BB);
    let error = Profile::normalize("xades-x").unwrap_err();
    assert!(matches!(error, XadesError::UnknownProfile(_)));
    assert!(error.to_string().contains("unknown XAdES baseline profile"));
}

// ---- B-B ---------------------------------------------------------------

#[test]
fn b_b_emits_xades_signed_properties_structures() {
    let (doc, result) = sign_profile(Profile::BB);
    let xml = doc.to_xml().unwrap();
    assert_eq!(result.profile, Profile::BB);
    assert_eq!(result.profile_label(), "XAdES-B-B");
    assert_eq!(result.signing_time, "2026-12-30T12:00:00Z");
    for needle in [
        "QualifyingProperties",
        "SignedProperties",
        "SignedSignatureProperties",
        "SigningTime",
        "SigningCertificateV2",
        "CertDigest",
        "IssuerSerialV2",
        "http://uri.etsi.org/01903#SignedProperties",
    ] {
        assert!(xml.contains(needle), "missing {needle} in {xml}");
    }
    assert!(!xml.contains("UnsignedProperties"));
    let signed_info = result.signature.signed_info.as_ref().unwrap();
    let signed_properties_reference = signed_info
        .references
        .iter()
        .find(|reference| {
            reference.type_.as_deref() == Some("http://uri.etsi.org/01903#SignedProperties")
        })
        .expect("SignedProperties reference");
    assert!(signed_properties_reference
        .uri
        .as_deref()
        .unwrap()
        .starts_with("#SignedProperties-"));
    assert!(signed_properties_reference
        .transforms
        .as_ref()
        .unwrap()
        .transforms
        .iter()
        .any(|transform| transform.algorithm == C14N));
}

#[test]
fn b_b_verifies_and_reports_profile() {
    let (doc, _) = sign_profile(Profile::BB);
    let result = verify_default(&doc);
    assert!(result.valid());
    assert_eq!(result.detected_profile, Some(Profile::BB));
    assert_eq!(result.profile_label(), Some("XAdES-B-B"));
    assert!(result.signature_valid());
    assert!(result.references_valid());
    assert!(result.signed_properties_valid());
    assert!(result.signing_certificate_valid());
    assert!(!result.signature_timestamp_valid());
    assert!(!result.validation_data_valid());
    assert!(!result.archive_timestamp_valid());
    assert!(result.errors.is_empty(), "{:?}", result.errors);
    assert!(result.profile_satisfied(Profile::BB));
    assert!(!result.profile_satisfied(Profile::BT));
}

#[test]
fn b_b_profile_option_accepts_b_b_and_rejects_b_t() {
    let (doc, _) = sign_profile(Profile::BB);
    let ok = verify(&doc, None, &VerifyOptions::default().profile(Profile::BB)).unwrap();
    assert!(ok.valid());
    assert_eq!(ok.requested_profile_label(), Some("XAdES-B-B"));
    let reject = verify(&doc, None, &VerifyOptions::default().profile(Profile::BT)).unwrap();
    assert!(!reject.valid());
    assert_eq!(reject.detected_profile, Some(Profile::BB));
    assert!(reject.errors.join(" ").contains("XAdES-B-T not satisfied"));
}

#[test]
fn b_b_detects_payload_tampering() {
    let (mut doc, _) = sign_profile(Profile::BB);
    set_text(&mut doc, "//greeting", &HashMap::new(), "Tampered");
    let result = verify_default(&doc);
    assert!(!result.valid());
    assert_eq!(result.detected_profile, None);
    assert!(result.signature_valid());
    assert!(!result.references_valid());
}

#[test]
fn b_b_detects_signed_properties_tampering() {
    let (mut doc, _) = sign_profile(Profile::BB);
    set_text(
        &mut doc,
        "//xades:SigningTime",
        &ns(&[("xades", XADES_NS)]),
        "2000-01-01T00:00:00Z",
    );
    let result = verify_default(&doc);
    assert!(!result.valid());
    assert!(!result.references_valid());
}

#[test]
fn b_b_detects_signature_value_tampering() {
    let (mut doc, _) = sign_profile(Profile::BB);
    set_text(
        &mut doc,
        "//ds:SignatureValue",
        &ns(&[("ds", moxml::signature::DSIG_NS)]),
        &b64(&[b'x'; 256]),
    );
    let result = verify_default(&doc);
    assert!(!result.valid());
    assert!(!result.signature_valid());
    assert_eq!(result.detected_profile, None);
}

#[test]
fn b_b_detects_qualifying_properties_target_mismatch() {
    let (mut doc, _) = sign_profile(Profile::BB);
    let qp = doc
        .at_xpath("//xades:QualifyingProperties", &ns(&[("xades", XADES_NS)]))
        .unwrap()
        .unwrap();
    doc.set_attribute(qp, QName::local("Target"), "#some-other-signature")
        .unwrap();
    let result = verify_default(&doc);
    assert!(!result.valid());
    assert!(!result.signed_properties_valid());
    assert!(result
        .errors
        .iter()
        .any(|error| error.contains("QualifyingProperties Target")));
}

#[test]
fn b_b_rejects_verification_with_a_different_key() {
    let (doc, _) = sign_profile(Profile::BB);
    let other = TestKey::rsa();
    let key = other.public_key();
    let result = verify(&doc, Some(&key), &VerifyOptions::default()).unwrap();
    assert!(!result.valid());
    assert!(!result.signature_valid());
}

#[test]
fn b_b_validates_signing_certificate_against_supplied_certificates() {
    let fx = fixtures();
    let mut doc = new_doc();
    let key = fx.leaf_key.signing_key();
    let options = SignOptions::default()
        .profile(Profile::BB)
        .certificate(fx.leaf_cert.x509())
        .key_info(KeyInfo::default())
        .signing_time("2026-12-30T12:00:00Z");
    sign(&mut doc, &key, &options).unwrap();

    let without = verify(&doc, Some(&key), &VerifyOptions::default()).unwrap();
    assert!(!without.signing_certificate_valid());
    assert!(!without.valid());

    let supplied = verify(
        &doc,
        Some(&key),
        &VerifyOptions::default().certificates(vec![fx.leaf_cert.x509()]),
    )
    .unwrap();
    assert!(supplied.signing_certificate_valid());
    assert_eq!(supplied.detected_profile, Some(Profile::BB));
    assert!(supplied.valid());
}

#[test]
fn b_b_requires_certificate_at_signing_time() {
    let fx = fixtures();
    let mut doc = new_doc();
    let key = fx.leaf_key.signing_key();
    let error = sign(&mut doc, &key, &SignOptions::default().profile(Profile::BB)).unwrap_err();
    assert_eq!(error, XadesError::MissingCertificate);
    assert!(error.to_string().contains("certificate"));
}

// ---- B-T ---------------------------------------------------------------

#[test]
fn b_t_emits_signature_timestamp_in_unsigned_signature_properties() {
    let (doc, _) = sign_profile(Profile::BT);
    let xml = doc.to_xml().unwrap();
    assert!(xml.contains("UnsignedProperties"));
    assert!(xml.contains("SignatureTimeStamp"));
    assert!(xml.contains("EncapsulatedTimeStamp"));
}

#[test]
fn b_t_verifies_with_caller_supplied_tsa_certificates() {
    let fx = fixtures();
    let (doc, _) = sign_profile(Profile::BT);
    let result = verify(
        &doc,
        None,
        &VerifyOptions::default().tsa_certificates(vec![fx.tsa_cert.x509()]),
    )
    .unwrap();
    assert!(result.valid());
    assert_eq!(result.detected_profile, Some(Profile::BT));
    assert_eq!(result.profile_label(), Some("XAdES-B-T"));
    assert!(result.signature_timestamp_valid());
    assert_eq!(result.timestamp_results.len(), 1);
    let stamp = &result.timestamp_results[0];
    assert_eq!(stamp.kind, "SignatureTimeStamp");
    assert!(stamp.imprint_valid());
    assert_eq!(stamp.signature_valid(), Some(true));
}

#[test]
fn b_t_verifies_message_imprint_without_tsa_certificates() {
    let (doc, _) = sign_profile(Profile::BT);
    let result = verify(&doc, None, &VerifyOptions::default().profile(Profile::BT)).unwrap();
    assert!(result.valid());
    let stamp = &result.timestamp_results[0];
    assert!(stamp.imprint_valid());
    assert!(!stamp.signature_checked());
    assert_eq!(stamp.signature_valid(), None);
}

#[test]
fn b_t_rejects_timestamp_token_signed_by_untrusted_tsa() {
    let (doc, _) = sign_profile(Profile::BT);
    let other_key = TestKey::rsa();
    let other_cert = make_cert(&other_key, "Other TSA", 7, None, false, true);
    let result = verify(
        &doc,
        None,
        &VerifyOptions::default()
            .profile(Profile::BT)
            .tsa_certificates(vec![other_cert.x509()]),
    )
    .unwrap();
    assert!(!result.valid());
    assert!(!result.signature_timestamp_valid());
    assert_eq!(result.timestamp_results[0].signature_valid(), Some(false));
}

#[test]
fn b_t_rejects_timestamp_issued_over_different_data() {
    let fx = fixtures();
    let (mut doc, _) = sign_profile(Profile::BT);
    let token = xades_support::token_for(
        b"some other data",
        &fx.tsa_key,
        &fx.tsa_cert,
        &TokenSpec {
            serial: 2,
            ..TokenSpec::default()
        },
    );
    replace_encapsulated_timestamp(&mut doc, "SignatureTimeStamp", &token);
    let result = verify(&doc, None, &VerifyOptions::default().profile(Profile::BT)).unwrap();
    assert!(!result.valid());
    assert!(!result.timestamp_results[0].imprint_valid());
    assert!(!result.signature_timestamp_valid());
    assert_eq!(result.detected_profile, Some(Profile::BB));
}

#[test]
fn b_t_requires_timestamp_provider() {
    let fx = fixtures();
    let mut doc = new_doc();
    let key = fx.leaf_key.signing_key();
    let error = sign(
        &mut doc,
        &key,
        &SignOptions::default()
            .profile(Profile::BT)
            .certificate(fx.leaf_cert.x509()),
    )
    .unwrap_err();
    assert_eq!(error, XadesError::MissingTimestampProvider(Profile::BT));
    assert!(error.to_string().contains("timestamp_provider"));
}

// ---- B-LT --------------------------------------------------------------

#[test]
fn b_lt_emits_certificate_values_and_revocation_values() {
    let (doc, _) = sign_profile(Profile::BLT);
    let xml = doc.to_xml().unwrap();
    for needle in [
        "CertificateValues",
        "EncapsulatedX509Certificate",
        "RevocationValues",
        "CRLValues",
        "EncapsulatedCRLValue",
    ] {
        assert!(xml.contains(needle), "missing {needle}");
    }
}

#[test]
fn b_lt_verifies_and_reports_profile() {
    let fx = fixtures();
    let (doc, _) = sign_profile(Profile::BLT);
    let result = verify(
        &doc,
        None,
        &VerifyOptions::default()
            .profile(Profile::BLT)
            .tsa_certificates(vec![fx.tsa_cert.x509()]),
    )
    .unwrap();
    assert!(result.valid());
    assert_eq!(result.detected_profile, Some(Profile::BLT));
    assert_eq!(result.profile_label(), Some("XAdES-B-LT"));
    assert!(result.validation_data_valid());
    assert!(result.signature_timestamp_valid());
    assert!(!result.archive_timestamp_valid());
}

#[test]
fn b_lt_reports_b_lt_documents_as_insufficient_for_b_lta() {
    let (doc, _) = sign_profile(Profile::BLT);
    let result = verify(&doc, None, &VerifyOptions::default().profile(Profile::BLTA)).unwrap();
    assert!(!result.valid());
    assert_eq!(result.detected_profile, Some(Profile::BLT));
    assert!(result
        .errors
        .join(" ")
        .contains("XAdES-B-LTA not satisfied"));
}

#[test]
fn b_lt_preserves_certificate_values_chain() {
    let fx = fixtures();
    let (doc, _) = sign_profile(Profile::BLT);
    let result = verify_default(&doc);
    let certificates = result
        .qualifying_properties
        .as_ref()
        .unwrap()
        .unsigned_properties
        .as_ref()
        .unwrap()
        .unsigned_signature_properties
        .as_ref()
        .unwrap()
        .certificate_values
        .as_ref()
        .unwrap()
        .certificates
        .clone();
    assert!(certificates.contains(&fx.leaf_cert.der));
    assert!(certificates.contains(&fx.root_cert.der));
}

#[test]
fn b_lt_detects_malformed_validation_data() {
    let (mut doc, _) = sign_profile(Profile::BLT);
    set_text(
        &mut doc,
        "//xades:EncapsulatedX509Certificate",
        &ns(&[("xades", XADES_NS)]),
        &b64(b"not a certificate"),
    );
    let result = verify(&doc, None, &VerifyOptions::default().profile(Profile::BLT)).unwrap();
    assert!(!result.valid());
    assert!(!result.validation_data_valid());
    assert_eq!(result.detected_profile, Some(Profile::BT));
}

#[test]
fn b_lt_requires_revocation_data_at_signing_time() {
    let fx = fixtures();
    let mut doc = new_doc();
    let key = fx.leaf_key.signing_key();
    let options = SignOptions::default()
        .profile(Profile::BLT)
        .certificate(fx.leaf_cert.x509())
        .timestamp_provider(tsa_provider(0));
    let error = sign(&mut doc, &key, &options).unwrap_err();
    assert_eq!(error, XadesError::MissingValidationData(Profile::BLT));
    assert!(error.to_string().contains("crls: or ocsp_responses:"));
}

#[test]
fn b_lt_requires_timestamp_provider() {
    let fx = fixtures();
    let mut doc = new_doc();
    let key = fx.leaf_key.signing_key();
    let options = SignOptions::default()
        .profile(Profile::BLT)
        .certificate(fx.leaf_cert.x509())
        .crls(vec![fx.crl.clone()]);
    let error = sign(&mut doc, &key, &options).unwrap_err();
    assert_eq!(error, XadesError::MissingTimestampProvider(Profile::BLT));
    assert!(error.to_string().contains("timestamp_provider"));
}

#[test]
fn b_lt_accepts_explicit_validation_certificates() {
    let fx = fixtures();
    let mut doc = new_doc();
    let key = fx.leaf_key.signing_key();
    let options = SignOptions::default()
        .profile(Profile::BLT)
        .certificate(fx.leaf_cert.x509())
        .signing_time("2026-12-30T12:00:00Z")
        .timestamp_provider(tsa_provider(0))
        .crls(vec![fx.crl.clone()])
        .validation_certificates(vec![fx.leaf_cert.x509()]);
    sign(&mut doc, &key, &options).unwrap();
    let result = verify(
        &doc,
        None,
        &VerifyOptions::default()
            .profile(Profile::BLT)
            .tsa_certificates(vec![fx.tsa_cert.x509()]),
    )
    .unwrap();
    assert!(result.valid());
    let certificates = result
        .qualifying_properties
        .as_ref()
        .unwrap()
        .unsigned_properties
        .as_ref()
        .unwrap()
        .unsigned_signature_properties
        .as_ref()
        .unwrap()
        .certificate_values
        .as_ref()
        .unwrap()
        .certificates
        .clone();
    assert_eq!(certificates, vec![fx.leaf_cert.der.clone()]);
}

#[test]
fn b_lt_accepts_ocsp_responses_as_revocation_data() {
    let fx = fixtures();
    let mut doc = new_doc();
    let key = fx.leaf_key.signing_key();
    let options = SignOptions::default()
        .profile(Profile::BLT)
        .certificate(fx.leaf_cert.x509())
        .signing_time("2026-12-30T12:00:00Z")
        .timestamp_provider(tsa_provider(0))
        .ocsp_responses(vec![fx.ocsp.clone()]);
    sign(&mut doc, &key, &options).unwrap();
    let result = verify(
        &doc,
        None,
        &VerifyOptions::default()
            .profile(Profile::BLT)
            .tsa_certificates(vec![fx.tsa_cert.x509()]),
    )
    .unwrap();
    assert!(result.valid());
    assert_eq!(result.detected_profile, Some(Profile::BLT));
}

// ---- B-LTA -------------------------------------------------------------

#[test]
fn b_lta_emits_archive_timestamp() {
    let (doc, _) = sign_profile(Profile::BLTA);
    let xml = doc.to_xml().unwrap();
    assert!(xml.contains("ArchiveTimeStamp"));
    assert!(xml.contains("EncapsulatedTimeStamp"));
}

#[test]
fn b_lta_verifies_and_reports_profile() {
    let fx = fixtures();
    let (doc, _) = sign_profile(Profile::BLTA);
    let result = verify(
        &doc,
        None,
        &VerifyOptions::default()
            .profile(Profile::BLTA)
            .tsa_certificates(vec![fx.tsa_cert.x509()]),
    )
    .unwrap();
    assert!(result.valid());
    assert_eq!(result.detected_profile, Some(Profile::BLTA));
    assert_eq!(result.profile_label(), Some("XAdES-B-LTA"));
    assert!(result.archive_timestamp_valid());
    assert_eq!(result.archive_timestamp_results.len(), 1);
    let archive = &result.archive_timestamp_results[0];
    assert_eq!(archive.kind, "ArchiveTimeStamp");
    assert!(archive.imprint_valid());
    assert_eq!(archive.signature_valid(), Some(true));
}

#[test]
fn b_lta_archive_input_covers_signature_value_and_signature_timestamp() {
    use std::sync::{Arc, Mutex};
    let fx = fixtures();
    let received: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&received);
    let archive_key = fx.tsa_key.clone();
    let archive_cert = fx.tsa_cert.clone();
    let provider = move |data: &[u8]| {
        captured.lock().unwrap().push(data.to_vec());
        Ok(xades_support::token_for(
            data,
            &archive_key,
            &archive_cert,
            &TokenSpec {
                serial: 101,
                ..TokenSpec::default()
            },
        ))
    };
    let mut doc = new_doc();
    let key = fx.leaf_key.signing_key();
    let options = SignOptions::default()
        .profile(Profile::BLTA)
        .certificate(fx.leaf_cert.x509())
        .signing_time("2026-12-30T12:00:00Z")
        .timestamp_provider(tsa_provider(0))
        .archive_timestamp_provider(provider)
        .chain(vec![fx.root_cert.x509()])
        .crls(vec![fx.crl.clone()]);
    let result = sign(&mut doc, &key, &options).unwrap();
    assert_eq!(result.profile, Profile::BLTA);
    let captured = received.lock().unwrap();
    assert_eq!(captured.len(), 1);
    let text = String::from_utf8_lossy(&captured[0]);
    assert!(text.contains("SignatureValue"), "{text}");
    assert!(text.contains("SignatureTimeStamp"), "{text}");
}

#[test]
fn b_lta_rejects_tampered_archive_timestamp() {
    let fx = fixtures();
    let (mut doc, _) = sign_profile(Profile::BLTA);
    let token = xades_support::token_for(
        b"wrong archive input",
        &fx.tsa_key,
        &fx.tsa_cert,
        &TokenSpec {
            serial: 200,
            ..TokenSpec::default()
        },
    );
    replace_encapsulated_timestamp(&mut doc, "ArchiveTimeStamp", &token);
    let result = verify(
        &doc,
        None,
        &VerifyOptions::default()
            .profile(Profile::BLTA)
            .tsa_certificates(vec![fx.tsa_cert.x509()]),
    )
    .unwrap();
    assert!(!result.valid());
    assert!(!result.archive_timestamp_valid());
    assert_eq!(result.detected_profile, Some(Profile::BLT));
}

#[test]
fn b_lta_requires_archive_timestamp_provider() {
    let fx = fixtures();
    let mut doc = new_doc();
    let key = fx.leaf_key.signing_key();
    let options = SignOptions::default()
        .profile(Profile::BLTA)
        .certificate(fx.leaf_cert.x509())
        .timestamp_provider(tsa_provider(0))
        .crls(vec![fx.crl.clone()]);
    let error = sign(&mut doc, &key, &options).unwrap_err();
    assert_eq!(error, XadesError::MissingArchiveTimestampProvider);
    assert!(error.to_string().contains("archive_timestamp_provider"));
}

// ---- signature algorithm variety --------------------------------------

#[test]
fn signs_and_verifies_with_ecdsa_p256() {
    let key_material = TestKey::p256();
    let cert = make_cert(&key_material, "EC Signer", 3, None, false, false);
    let mut doc = new_doc();
    let key = key_material.signing_key();
    let options = SignOptions::default()
        .profile(Profile::BB)
        .certificate(cert.x509())
        .signing_time("2026-12-30T12:00:00Z");
    sign(&mut doc, &key, &options).unwrap();
    let xml = doc.to_xml().unwrap();
    assert!(xml.contains("ecdsa-sha256"));
    let result = verify(&doc, None, &VerifyOptions::default().profile(Profile::BB)).unwrap();
    assert!(result.valid(), "{:?}", result.errors);
}

#[test]
fn signs_and_verifies_with_rsa_pss() {
    let fx = fixtures();
    let mut doc = new_doc();
    let key = fx.leaf_key.signing_key();
    let options = SignOptions::default()
        .profile(Profile::BB)
        .certificate(fx.leaf_cert.x509())
        .signing_time("2026-12-30T12:00:00Z")
        .signature_method("http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1");
    sign(&mut doc, &key, &options).unwrap();
    let result = verify(&doc, None, &VerifyOptions::default().profile(Profile::BB)).unwrap();
    assert!(result.valid(), "{:?}", result.errors);
}

// ---- verification edge cases ------------------------------------------

#[test]
fn returns_invalid_result_when_no_signature_is_present() {
    let doc = Document::parse(b"<doc/>").unwrap();
    let result = verify_default(&doc);
    assert!(!result.valid());
    assert_eq!(result.detected_profile, None);
    assert!(result.errors.join(" ").contains("no ds:Signature"));
}

#[test]
fn selects_requested_signature_by_id() {
    let (doc, signed) = sign_profile(Profile::BB);
    let id = signed.signature_id().unwrap().to_string();
    let found = verify(&doc, None, &VerifyOptions::default().signature_id(id)).unwrap();
    assert!(found.valid());
    let missing = verify(
        &doc,
        None,
        &VerifyOptions::default().signature_id("does-not-exist"),
    )
    .unwrap();
    assert!(!missing.valid());
    assert!(missing.errors.join(" ").contains("does-not-exist"));
}

#[test]
fn reports_summary_map() {
    let fx = fixtures();
    let (doc, _) = sign_profile(Profile::BT);
    let summary = verify(
        &doc,
        None,
        &VerifyOptions::default().tsa_certificates(vec![fx.tsa_cert.x509()]),
    )
    .unwrap()
    .summary();
    assert_eq!(summary["valid"], true);
    assert_eq!(summary["detected_profile"], "XAdES-B-T");
    assert_eq!(summary["signature_timestamp_valid"], true);
    assert_eq!(summary["errors"].as_array().unwrap().len(), 0);
}

#[test]
fn detects_signed_properties_id_mismatch() {
    let (mut doc, _) = sign_profile(Profile::BB);
    let sp = doc
        .at_xpath("//xades:SignedProperties", &ns(&[("xades", XADES_NS)]))
        .unwrap()
        .unwrap();
    doc.set_attribute(sp, QName::local("Id"), "SignedProperties-other")
        .unwrap();
    let result = verify_default(&doc);
    assert!(!result.valid());
    assert!(!result.signed_properties_valid());
}

// ---- model serialization round trip -----------------------------------

#[test]
fn round_trips_qualifying_properties_with_all_baseline_structures() {
    let mut doc = Document::parse(b"<root/>").unwrap();
    let model = build_full_model();
    let serializer = Serializer::new();
    let element = serializer
        .build_qualifying_properties(&model, &mut doc)
        .unwrap();
    let root = doc.root();
    doc.append_child(root, element).unwrap();
    let xml = doc.to_xml().unwrap();
    for needle in [
        "SigningCertificateV2",
        "SignatureTimeStamp",
        "SigAndRefsTimeStamp",
        "RefsOnlyTimeStamp",
        "CertificateValues",
        "RevocationValues",
        "xades141:ArchiveTimeStamp",
    ] {
        assert!(xml.contains(needle), "missing {needle} in {xml}");
    }
    let parsed_doc = Document::parse(xml.as_bytes()).unwrap();
    let parsed_root = parsed_doc.root();
    let qualifying_root = parsed_doc
        .child_elements(parsed_root)
        .unwrap()
        .into_iter()
        .find(|child| parsed_doc.local_name(*child).ok().as_deref() == Some("QualifyingProperties"))
        .unwrap();
    let parsed = Parser::new()
        .parse_qualifying_properties(&parsed_doc, qualifying_root)
        .unwrap();
    assert_eq!(parsed, model);
}

fn build_full_model() -> QualifyingProperties {
    let cert_digest = CertDigest::new(SHA256, "ZGlnZXN0");
    let cert = Cert::new(cert_digest).with_issuer_serial_v2("c2VyaWFs");
    let usp = UnsignedSignatureProperties {
        id: Some("usp-1".into()),
        signature_time_stamps: vec![SignatureTimeStamp {
            id: Some("sts-1".into()),
            canonicalization_method: Some(C14N.into()),
            encapsulated_time_stamp: Some(b"sts-1-token".to_vec()),
            namespace: None,
        }],
        sig_and_refs_time_stamps: vec![SigAndRefsTimeStamp {
            id: Some("sarts-1".into()),
            canonicalization_method: Some(C14N.into()),
            encapsulated_time_stamp: Some(b"sarts-1-token".to_vec()),
            namespace: None,
        }],
        refs_only_time_stamps: vec![RefsOnlyTimeStamp {
            id: Some("rots-1".into()),
            canonicalization_method: Some(C14N.into()),
            encapsulated_time_stamp: Some(b"rots-1-token".to_vec()),
            namespace: None,
        }],
        certificate_values: Some(CertificateValues::new(
            Some("cv-1".into()),
            vec![b"cert-der".to_vec()],
        )),
        revocation_values: Some(RevocationValues::new(
            Some("rv-1".into()),
            vec![b"crl-der".to_vec()],
            vec![b"ocsp-der".to_vec()],
        )),
        archive_time_stamps: vec![ArchiveTimeStamp {
            id: Some("ats-1".into()),
            canonicalization_method: Some(C14N.into()),
            encapsulated_time_stamp: Some(b"ats-1-token".to_vec()),
            namespace: Some(XADES141_NS.into()),
        }],
        renewed_digests_v2: vec![RenewedDigestsV2::new(
            Some("rd-1".into()),
            C14N,
            SHA256,
            vec![],
        )],
    };
    QualifyingProperties {
        target: Some("#sig-1".into()),
        id: Some("qp-1".into()),
        signed_properties: Some(SignedProperties {
            id: Some("sp-1".into()),
            signed_signature_properties: Some(SignedSignatureProperties {
                id: None,
                signing_time: Some("2026-12-30T12:00:00Z".into()),
                signing_certificate_v2: Some(SigningCertificateV2::new(vec![cert])),
            }),
        }),
        unsigned_properties: Some(UnsignedProperties {
            id: Some("up-1".into()),
            unsigned_signature_properties: Some(usp),
        }),
    }
}

#[test]
fn parses_xades_141_archive_timestamp_namespace() {
    let mut doc = Document::parse(b"<root/>").unwrap();
    let model = build_full_model();
    let element = Serializer::new()
        .build_qualifying_properties(&model, &mut doc)
        .unwrap();
    let root = doc.root();
    doc.append_child(root, element).unwrap();
    let parsed_doc = Document::parse(doc.to_xml().unwrap().as_bytes()).unwrap();
    let parsed_root = parsed_doc.root();
    let qualifying_root = parsed_doc
        .child_elements(parsed_root)
        .unwrap()
        .into_iter()
        .find(|child| parsed_doc.local_name(*child).ok().as_deref() == Some("QualifyingProperties"))
        .unwrap();
    let parsed = Parser::new()
        .parse_qualifying_properties(&parsed_doc, qualifying_root)
        .unwrap();
    let archive = &parsed
        .unsigned_properties
        .unwrap()
        .unsigned_signature_properties
        .unwrap()
        .archive_time_stamps[0];
    assert_eq!(archive.id.as_deref(), Some("ats-1"));
    assert_eq!(archive.namespace.as_deref(), Some(XADES141_NS));
    assert_eq!(archive.canonicalization_method.as_deref(), Some(C14N));
    assert_eq!(
        archive.encapsulated_time_stamp.as_deref(),
        Some(b"ats-1-token".as_slice())
    );
}

// ---- X.509 certificate handling ---------------------------------------

#[test]
fn parses_certificate_der_and_pem_with_serial_and_spki() {
    let fx = fixtures();
    let der = fx.leaf_cert.x509();
    let pem = X509Certificate::from_pem(&fx.leaf_cert.pem()).unwrap();
    assert_eq!(der.der(), pem.der());
    let mut expected = fx.leaf_cert.serial.to_be_bytes().to_vec();
    while expected.len() > 1 && expected[0] == 0 {
        expected.remove(0);
    }
    assert_eq!(der.serial_number(), expected.as_slice());
    assert!(!der.subject_public_key_info().is_empty());
    assert!(der.public_key().is_ok());
    assert_eq!(
        X509Certificate::from_bytes(&fx.leaf_cert.der)
            .unwrap()
            .der(),
        fx.leaf_cert.der.as_slice()
    );
    assert_eq!(
        X509Certificate::from_bytes(fx.leaf_cert.pem().as_bytes())
            .unwrap()
            .der(),
        fx.leaf_cert.der.as_slice()
    );
    assert!(X509Certificate::from_der(b"not a certificate").is_err());
}

// ---- cross-runtime fixtures (generated by moxml-ruby XAdES) ------------

fn xades_fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("xades")
            .join(name),
    )
    .unwrap()
}

#[test]
fn verifies_moxml_ruby_b_b_b_lt_b_lta_fixtures() {
    let tsa_cert =
        X509Certificate::from_pem(std::str::from_utf8(&xades_fixture("ruby-tsa.pem")).unwrap())
            .unwrap();
    for (file, profile) in [
        ("ruby-b-b.xml", Profile::BB),
        ("ruby-b-lt.xml", Profile::BLT),
        ("ruby-b-lta.xml", Profile::BLTA),
    ] {
        let xml = xades_fixture(file);
        let doc = Document::parse(&xml).unwrap();
        let result = verify(
            &doc,
            None,
            &VerifyOptions::default()
                .profile(profile)
                .tsa_certificates(vec![tsa_cert.clone()]),
        )
        .unwrap();
        assert!(result.valid(), "{file}: {:?}", result.errors);
        assert_eq!(result.detected_profile, Some(profile), "{file}");
        if profile.at_least(Profile::BT) {
            assert_eq!(
                result.timestamp_results.first().unwrap().signature_valid(),
                Some(true),
                "{file}"
            );
        }
        if profile == Profile::BLTA {
            assert_eq!(
                result
                    .archive_timestamp_results
                    .first()
                    .unwrap()
                    .signature_valid(),
                Some(true),
                "{file}"
            );
        }
    }
}

// ---- RFC 3161 timestamp token -----------------------------------------

#[test]
fn parses_tst_info_fields_from_a_real_cms_token() {
    let fx = fixtures();
    let data = b"data being timestamped";
    let der = xades_support::token_for(
        data,
        &fx.tsa_key,
        &fx.tsa_cert,
        &TokenSpec {
            policy: "1.2.3.4.5".into(),
            serial: 99,
            gen_time: "20261230120000Z".into(),
            ..TokenSpec::default()
        },
    );
    let token = TimestampToken::parse(&der).unwrap();
    assert_eq!(token.policy, "1.2.3.4.5");
    assert_eq!(token.digest_name, "SHA256");
    assert_eq!(token.hashed_message, Sha256::digest(data).to_vec());
    assert_eq!(token.serial_number, 99);
    assert_eq!(token.gen_time, "2026-12-30T12:00:00Z");
}

#[test]
fn timestamp_token_verifies_message_imprint() {
    let fx = fixtures();
    let data = b"data being timestamped";
    let der = xades_support::token_for(data, &fx.tsa_key, &fx.tsa_cert, &TokenSpec::default());
    let token = TimestampToken::parse(&der).unwrap();
    assert!(token.message_imprint_valid(data));
    let wrong = [data.as_slice(), b"!"].concat();
    assert!(!token.message_imprint_valid(&wrong));
}

#[test]
fn timestamp_token_verifies_cms_signature_against_tsa_certificate() {
    let fx = fixtures();
    let data = b"data being timestamped";
    let der = xades_support::token_for(data, &fx.tsa_key, &fx.tsa_cert, &TokenSpec::default());
    let token = TimestampToken::parse(&der).unwrap();
    assert!(token.signature_valid(&[fx.tsa_cert.x509()]));
}

#[test]
fn timestamp_token_rejects_cms_signature_against_unrelated_certificate() {
    let fx = fixtures();
    let data = b"data being timestamped";
    let der = xades_support::token_for(data, &fx.tsa_key, &fx.tsa_cert, &TokenSpec::default());
    let token = TimestampToken::parse(&der).unwrap();
    let other_key = TestKey::rsa();
    let other_cert = make_cert(&other_key, "Other TSA", 7, None, false, true);
    assert!(!token.signature_valid(&[other_cert.x509()]));
}

#[test]
fn timestamp_token_detects_corrupted_cms_signature() {
    let fx = fixtures();
    let data = b"data being timestamped";
    let der = xades_support::token_for(
        data,
        &fx.tsa_key,
        &fx.tsa_cert,
        &TokenSpec {
            corrupt_signature: true,
            ..TokenSpec::default()
        },
    );
    let token = TimestampToken::parse(&der).unwrap();
    assert!(token.message_imprint_valid(data));
    assert!(!token.signature_valid(&[fx.tsa_cert.x509()]));
}

#[test]
fn timestamp_token_supports_sha384_message_imprints() {
    let fx = fixtures();
    let data = b"data being timestamped";
    let der = xades_support::token_for(
        data,
        &fx.tsa_key,
        &fx.tsa_cert,
        &TokenSpec {
            digest: TokenDigest::Sha384,
            ..TokenSpec::default()
        },
    );
    let token = TimestampToken::parse(&der).unwrap();
    assert_eq!(token.digest_name, "SHA384");
    assert!(token.message_imprint_valid(data));
    assert!(token.signature_valid(&[fx.tsa_cert.x509()]));
}

#[test]
fn timestamp_token_verifies_ecdsa_tsa_signature() {
    let tsa_key = TestKey::p256();
    let tsa_cert = make_cert(&tsa_key, "EC TSA", 12, None, false, true);
    let data = b"ecdsa timestamped data";
    let der = xades_support::token_for(data, &tsa_key, &tsa_cert, &TokenSpec::default());
    let token = TimestampToken::parse(&der).unwrap();
    assert!(token.message_imprint_valid(data));
    assert!(token.signature_valid(&[tsa_cert.x509()]));
}

#[test]
fn timestamp_token_rejects_garbage_input() {
    let error = TimestampToken::parse(b"not a timestamp token").unwrap_err();
    assert!(matches!(error, XadesError::Timestamp(_)));
}
