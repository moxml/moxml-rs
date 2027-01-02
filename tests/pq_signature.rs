#![cfg(feature = "crypto")]

//! OR13 RFC 9231bis ML-DSA / SLH-DSA XML Signature vectors and
//! SignatureContext policy (moxml/moxml-ruby#963).

use std::collections::HashMap;
use std::path::PathBuf;

use moxml::document::Document;
use moxml::signature::{sign_and_attach, verify_with_context, Key, SignOptions, VerificationCode};
use serde_json::Value;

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

fn primitives() -> HashMap<String, Value> {
    load_json("primitives.json")["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| (v["id"].as_str().unwrap().to_string(), v.clone()))
        .collect()
}

fn context_hex(v: &Value) -> Option<Vec<u8>> {
    v["application_context_hex"].as_str().map(|hex| {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    })
}

fn verify_fixture(
    v: &Value,
    prims: &HashMap<String, Value>,
) -> moxml::signature::VerificationResult {
    let xml = std::fs::read_to_string(fixtures().join(v["file"].as_str().unwrap())).unwrap();
    let doc = Document::parse(xml.as_bytes()).unwrap();
    let pem = prims[v["primitive_id"].as_str().unwrap()]["public_key_pem"]
        .as_str()
        .unwrap();
    let key = Key::from_pem(pem).unwrap();
    let ctx = context_hex(v);
    verify_with_context(&doc, Some(&key), ctx.as_deref()).unwrap()
}

#[test]
fn verifies_all_or13_extended_pq_xml_fixtures() {
    let prims = primitives();
    let vectors = load_json("extended-xml-signatures.json")["vectors"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(vectors.len(), 30);
    let mut failures = Vec::new();
    for v in &vectors {
        let result = verify_fixture(v, &prims);
        let ok = result
            .results
            .first()
            .map(|r| r.signature_and_references_valid())
            .unwrap_or(false);
        if !ok {
            failures.push(format!(
                "{}: {:?}",
                v["file"].as_str().unwrap(),
                result.results.first().map(|r| &r.error)
            ));
        }
    }
    assert!(failures.is_empty(), "failures: {failures:#?}");
}

#[test]
fn verifies_boundary_fixtures_and_rejects_prehash_negatives() {
    let prims = primitives();
    let manifest = load_json("pq-boundaries.json");
    let positives = manifest["vectors"].as_array().unwrap();
    assert_eq!(positives.len(), 10);
    for v in positives {
        let result = verify_fixture(v, &prims);
        let ok = result
            .results
            .first()
            .map(|r| r.signature_and_references_valid())
            .unwrap_or(false);
        assert!(ok, "{} failed: {:?}", v["file"], result.results.first());
    }
    let negatives = manifest["negative_vectors"].as_array().unwrap();
    assert_eq!(negatives.len(), 2);
    for v in negatives {
        let result = verify_fixture(v, &prims);
        let single = result.results.first().unwrap();
        assert!(!single.signature_and_references_valid(), "{}", v["file"]);
    }
}

#[test]
fn rejects_wrong_key_and_wrong_application_context() {
    let prims = primitives();
    let vectors = load_json("extended-xml-signatures.json")["vectors"]
        .as_array()
        .unwrap()
        .clone();
    let v = vectors
        .iter()
        .find(|v| v["primitive_id"] == "ml-dsa-44-786d6c736563")
        .unwrap();
    let xml = std::fs::read_to_string(fixtures().join(v["file"].as_str().unwrap())).unwrap();
    let doc = Document::parse(xml.as_bytes()).unwrap();
    let good_pem = prims["ml-dsa-44-786d6c736563"]["public_key_pem"]
        .as_str()
        .unwrap();
    let wrong_pem = prims["ml-dsa-65-empty"]["public_key_pem"].as_str().unwrap();
    let good = Key::from_pem(good_pem).unwrap();
    let wrong = Key::from_pem(wrong_pem).unwrap();

    let wrong_ctx = verify_with_context(&doc, Some(&good), Some(b"other")).unwrap();
    assert!(!wrong_ctx.results[0].signature_valid());
    assert_eq!(
        wrong_ctx.results[0].code,
        VerificationCode::MalformedSignature
    );

    let wrong_key = verify_with_context(&doc, Some(&wrong), Some(b"xmlsec")).unwrap();
    assert!(!wrong_key.results[0].signature_valid());
}

#[test]
fn signs_and_verifies_with_ml_dsa_and_slh_dsa_and_binds_context() {
    let prims = primitives();
    let cases = ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "slh-dsa-sha2-128f"];
    for slug in cases {
        let prim = &prims[&format!("{slug}-786d6c736563")];
        let private = Key::from_pem(prim["private_key_pem"].as_str().unwrap()).unwrap();
        let public = Key::from_pem(prim["public_key_pem"].as_str().unwrap()).unwrap();
        let mut doc = Document::parse(b"<doc><greeting>Hello</greeting></doc>").unwrap();
        let opts = SignOptions::default()
            .signature_method(prim["uri"].as_str().unwrap())
            .signature_context(b"xmlsec".to_vec())
            .canonicalization_method("http://www.w3.org/2001/10/xml-exc-c14n#")
            .digest_method("http://www.w3.org/2001/04/xmlenc#sha256")
            .reference_uri("")
            .transforms(vec![
                "http://www.w3.org/2000/09/xmldsig#enveloped-signature".into(),
            ]);
        sign_and_attach(&mut doc, &private, &opts).unwrap();
        let xml = doc.to_xml().unwrap();
        assert!(xml.contains("SignatureContext"), "{slug}");
        assert!(xml.contains("eG1sc2Vj"), "{slug}");

        let ok = verify_with_context(&doc, Some(&public), Some(b"xmlsec")).unwrap();
        assert!(ok.is_valid(), "{slug}: {ok:?}");
        let bad = verify_with_context(&doc, Some(&public), Some(b"wrong")).unwrap();
        assert!(!bad.results[0].signature_valid(), "{slug}");
    }
}
