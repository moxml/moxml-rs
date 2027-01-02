#![cfg(feature = "crypto")]

//! OR13 RFC 9231bis classical XML Signature vectors (24 fixtures) and
//! fixed RSA-PSS SHA-2/SHA-3 URI round trips (moxml/moxml-rs#96,
//! moxml/moxml-ruby#969).

use std::path::PathBuf;

use moxml::document::Document;
use moxml::signature::{
    sign_and_attach, verify, Key, SignOptions, SignatureError, VerificationCode,
};
use serde_json::Value;

const EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("or13_rfc9231bis")
}

fn load_json(name: &str) -> Value {
    let text = std::fs::read_to_string(fixtures().join(name)).unwrap();
    serde_json::from_str(&text).unwrap()
}

#[test]
fn verifies_all_24_or13_classical_xml_signature_fixtures() {
    let vectors = load_json("xml-signatures.json");
    let vectors = vectors["vectors"].as_array().expect("vectors array");
    assert_eq!(vectors.len(), 24, "OR13 classical fixture count");

    let mut failures = Vec::new();
    let mut partial_coverage = 0usize;
    for vector in vectors {
        let file = vector["file"].as_str().expect("file");
        let pem = vector["public_key_pem"].as_str().expect("public key");
        let xml = std::fs::read_to_string(fixtures().join(file)).unwrap();
        let doc =
            Document::parse(xml.as_bytes()).unwrap_or_else(|e| panic!("{file}: parse failed: {e}"));
        let key = Key::from_pem(pem).unwrap_or_else(|e| panic!("{file}: key failed: {e}"));
        let result =
            verify(&doc, Some(&key)).unwrap_or_else(|e| panic!("{file}: verify failed: {e}"));
        let Some(single) = result.results.first() else {
            failures.push(format!("{file}: no signature results"));
            continue;
        };
        if !single.signature_and_references_valid() {
            failures.push(format!(
                "{file}: signature_valid={} references_valid={:?} error={:?}",
                single.signature_valid(),
                single
                    .references
                    .iter()
                    .map(|reference| reference.is_valid())
                    .collect::<Vec<_>>(),
                single.error
            ));
            continue;
        }
        // OR13's fixtures sign the Payload subtree under an unsigned
        // Envelope root. moxml-rs keeps the hardening policy that
        // `is_valid()` (and VerificationCode::Valid) requires root
        // coverage; these fixtures therefore report PartialCoverage
        // while signature + references are cryptographically valid.
        if !single.coverage.covers_root {
            partial_coverage += 1;
            if single.code != VerificationCode::PartialCoverage {
                failures.push(format!(
                    "{file}: expected PartialCoverage for unsigned root, got {:?}",
                    single.code
                ));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "OR13 classical failures: {failures:#?}"
    );
    assert_eq!(
        partial_coverage, 24,
        "all OR13 classical fixtures sign the Payload subtree under an unsigned Envelope root"
    );
}

#[test]
fn classical_rsapss_fixed_uris_sign_and_verify() {
    let controls = load_json("harness-controls.json");
    let control = controls["controls"]
        .as_array()
        .unwrap()
        .iter()
        .find(|control| control["primitive"]["id"] == "control-pss-sha256")
        .expect("pss control");
    let private_pem = control["primitive"]["private_key_pem"].as_str().unwrap();
    let public_pem = control["primitive"]["public_key_pem"].as_str().unwrap();
    let private = Key::from_pem(private_pem).unwrap();
    let public = Key::from_pem(public_pem).unwrap();

    let uris = [
        "http://www.w3.org/2007/05/xmldsig-more#sha1-rsa-MGF1",
        "http://www.w3.org/2007/05/xmldsig-more#sha224-rsa-MGF1",
        "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1",
        "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1",
        "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1",
        "http://www.w3.org/2007/05/xmldsig-more#sha3-224-rsa-MGF1",
        "http://www.w3.org/2007/05/xmldsig-more#sha3-256-rsa-MGF1",
        "http://www.w3.org/2007/05/xmldsig-more#sha3-384-rsa-MGF1",
        "http://www.w3.org/2007/05/xmldsig-more#sha3-512-rsa-MGF1",
    ];
    for uri in uris {
        let mut doc = Document::parse(b"<doc><greeting>Hello</greeting></doc>").unwrap();
        let opts = SignOptions::default()
            .signature_method(uri)
            .canonicalization_method(EXC_C14N)
            .reference_uri("");
        sign_and_attach(&mut doc, &private, &opts)
            .unwrap_or_else(|e| panic!("{uri}: sign failed: {e}"));
        let result =
            verify(&doc, Some(&public)).unwrap_or_else(|e| panic!("{uri}: verify failed: {e}"));
        let single = &result.results[0];
        assert!(single.is_valid(), "{uri}: {single:?}");
        assert_eq!(single.code, VerificationCode::Valid, "{uri}");
    }
}

#[test]
fn classical_fixture_rejects_duplicate_id_and_digest_tampering() {
    let vectors = load_json("xml-signatures.json")["vectors"]
        .as_array()
        .unwrap()
        .clone();
    let vector = &vectors[0];
    let pem = vector["public_key_pem"].as_str().unwrap();
    let key = Key::from_pem(pem).unwrap();
    let xml = std::fs::read_to_string(fixtures().join(vector["file"].as_str().unwrap())).unwrap();

    // Injection of a duplicate Id after signing is a wrapping vector.
    let duplicate = xml.replacen(
        "<Envelope xmlns=\"urn:xmlsec:test\">",
        "<Envelope xmlns=\"urn:xmlsec:test\"><Payload Id=\"payload\"/>",
        1,
    );
    let doc = Document::parse(duplicate.as_bytes()).unwrap();
    let result = verify(&doc, Some(&key)).unwrap();
    let single = &result.results[0];
    assert_eq!(single.code, VerificationCode::AmbiguousId);
    assert!(matches!(single.error, Some(SignatureError::AmbiguousId(_))));

    // Tampering with the signed payload fails the reference digest.
    let tampered = xml.replace("Hello, XML security!", "Hello, XML tampering!");
    let doc = Document::parse(tampered.as_bytes()).unwrap();
    let result = verify(&doc, Some(&key)).unwrap();
    let single = &result.results[0];
    assert!(single.signature_valid());
    assert_eq!(single.code, VerificationCode::DigestMismatch);
    assert!(!single.signature_and_references_valid());

    // C14N 1.0 with comments, C14N 1.1 and C14N 1.1 with comments
    // fixtures (xml/21..23) must also verify cleanly.
    for index in [20usize, 21, 22] {
        let vector = &vectors[index];
        let key = Key::from_pem(vector["public_key_pem"].as_str().unwrap()).unwrap();
        let xml =
            std::fs::read_to_string(fixtures().join(vector["file"].as_str().unwrap())).unwrap();
        let doc = Document::parse(xml.as_bytes()).unwrap();
        let result = verify(&doc, Some(&key)).unwrap();
        assert!(
            result.results[0].signature_and_references_valid(),
            "{}: {:?}",
            vector["file"],
            result.results[0]
        );
    }
}
