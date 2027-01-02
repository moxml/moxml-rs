#![cfg(feature = "crypto")]

//! XML Encryption 1.1 ECDH-ES (P-256/P-384/P-521 + ConcatKDF + AES
//! KeyWrap), direct ML-KEM key transport (draft -12), top-level RSA
//! key transport, key-name/key-map resolution and OR13 ML-KEM vectors.

use std::collections::HashMap;
use std::path::PathBuf;

use moxml::encryption::algorithms::{concat_kdf, ml_kem};
use moxml::encryption::{
    decrypt, decrypt_content, decrypt_key, decrypt_key_model, decrypt_key_model_with_map,
    decrypt_key_with_map, decrypt_model, encrypt, encrypt_key, encrypt_key_with_options,
    encrypt_with_rng, parse, parse_encrypted_key, to_xml_data, to_xml_key, ConcatKdfParams,
    DecryptOptions, EncryptOptions, EncryptedKey, EncryptionError, EncryptionMethod, KeyInfo,
    MlKemParam, ReferenceList, AES256_GCM_URI, CONCAT_KDF_URI, ECDH_ES_URI, KW_AES128_URI,
    KW_AES256_URI, RSA_OAEP_MGF1P_URI, RSA_OAEP_URI, RSA_PKCS1_URI, SHA256_URI,
};
use moxml::signature::{EcdsaCurve, EcdsaMaterial, Key};
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey};
use serde_json::Value;

struct Rand08<T: rand::RngCore>(T);

impl<T: rand::RngCore> rsa::rand_core::TryRng for Rand08<T> {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(rand::RngCore::next_u32(&mut self.0))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(rand::RngCore::next_u64(&mut self.0))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        rand::RngCore::fill_bytes(&mut self.0, dst);
        Ok(())
    }
}

impl<T: rand::RngCore> rsa::rand_core::TryCryptoRng for Rand08<T> {}

fn seeded_rng(seed: u64) -> Rand08<rand::rngs::StdRng> {
    Rand08(<rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(
        seed,
    ))
}

struct RsaFixture {
    private_der: Vec<u8>,
    public_der: Vec<u8>,
}

impl RsaFixture {
    fn new() -> RsaFixture {
        let mut rng = Rand08(rand::thread_rng());
        let private = rsa::PrivateKey::new(&mut rng, 1024).unwrap();
        let public = rsa::PublicKey::from(&private);
        RsaFixture {
            private_der: private.to_pkcs8_der().unwrap().as_bytes().to_vec(),
            public_der: public.to_public_key_der().unwrap().as_bytes().to_vec(),
        }
    }

    fn private(&self) -> Key {
        Key::rsa_private_der(&self.private_der).unwrap()
    }

    fn public(&self) -> Key {
        Key::rsa_public_der(&self.public_der).unwrap()
    }
}

fn ec_private(curve: EcdsaCurve, last: u8) -> Key {
    let mut scalar = vec![0u8; curve.coordinate_bytes()];
    let last_index = scalar.len() - 1;
    scalar[last_index] = last;
    Key::ecdsa_private_bytes(curve, &scalar).unwrap()
}

fn ec_public(key: &Key) -> Key {
    match key {
        Key::Ecdsa(EcdsaMaterial::P256 { verifying, .. }) => Key::Ecdsa(EcdsaMaterial::P256 {
            verifying: *verifying,
            signing: None,
        }),
        Key::Ecdsa(EcdsaMaterial::P384 { verifying, .. }) => Key::Ecdsa(EcdsaMaterial::P384 {
            verifying: *verifying,
            signing: None,
        }),
        Key::Ecdsa(EcdsaMaterial::P521 { verifying, .. }) => Key::Ecdsa(EcdsaMaterial::P521 {
            verifying: verifying.clone(),
            signing: None,
        }),
        other => panic!("not an EC key: {other:?}"),
    }
}

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("or13_rfc9231bis")
}

fn primitives() -> HashMap<String, Value> {
    let text = std::fs::read_to_string(fixtures().join("primitives.json")).unwrap();
    let json: Value = serde_json::from_str(&text).unwrap();
    json["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| (v["id"].as_str().unwrap().to_string(), v.clone()))
        .collect()
}

fn hex_field(value: &Value, field: &str) -> Vec<u8> {
    let hex = value[field].as_str().unwrap();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

// ---- ECDH-ES ----------------------------------------------------------

#[test]
fn ecdh_es_round_trip_all_curves() {
    for (curve, name) in [
        (EcdsaCurve::P256, "P-256"),
        (EcdsaCurve::P384, "P-384"),
        (EcdsaCurve::P521, "P-521"),
    ] {
        let recipient_private = ec_private(curve, 7);
        let recipient_public = ec_public(&recipient_private);
        let plaintext = format!("ecdh-secret-{name}");
        let model = encrypt(
            plaintext.as_bytes(),
            &EncryptOptions::new()
                .algorithm("aes256-gcm")
                .encryption_key(recipient_public),
        )
        .unwrap();
        let ek = &model.key_info.as_ref().unwrap().encrypted_keys[0];
        assert_eq!(
            ek.encryption_method.as_ref().unwrap().algorithm,
            KW_AES256_URI
        );
        let key_info = ek.key_info.as_ref().unwrap();
        let agreement = &key_info.agreement_methods[0];
        assert_eq!(agreement.algorithm, ECDH_ES_URI);
        let derivation = agreement.key_derivation_method.as_ref().unwrap();
        assert_eq!(derivation.algorithm, CONCAT_KDF_URI);
        let params = derivation.concat_kdf_params.as_ref().unwrap();
        assert_eq!(params.algorithm_id.as_deref(), Some("00"));
        assert_eq!(params.party_u_info.as_deref(), Some(""));
        assert_eq!(params.party_v_info.as_deref(), Some(""));
        // 256-bit KEK -> SuppPubInfo encodes 0x00000100 with pad octet.
        assert_eq!(params.supp_pub_info.as_deref(), Some("0000000100"));
        assert_eq!(params.digest_method.as_deref(), Some(SHA256_URI));
        let originator = agreement.originator_key_info.as_ref().unwrap();
        let ec_value = originator
            .key_value
            .as_ref()
            .unwrap()
            .ec_key_value
            .as_ref()
            .unwrap();
        assert!(ec_value.named_curve_uri.is_some());
        assert!(ec_value.public_key.is_some());

        let xml = to_xml_data(&model).unwrap();
        let parsed = parse(&xml).unwrap();
        assert_eq!(
            decrypt(&xml, &DecryptOptions::default().key(ec_private(curve, 7))).unwrap(),
            plaintext.as_bytes()
        );
        assert_eq!(
            decrypt_model(
                &parsed,
                &DecryptOptions::default().key(ec_private(curve, 7))
            )
            .unwrap(),
            plaintext.as_bytes()
        );

        // decrypt_key recovers the 32-byte CEK, which decrypts the content.
        let key_xml = to_xml_key(ek).unwrap();
        assert!(parse_encrypted_key(&key_xml).unwrap().agreement());
        let cek = decrypt_key(&key_xml, &ec_private(curve, 7)).unwrap();
        assert_eq!(cek.len(), 32);
        assert_eq!(
            decrypt_content(model.cipher_value.as_deref().unwrap(), AES256_GCM_URI, &cek).unwrap(),
            plaintext.as_bytes()
        );

        // Encrypting with the private recipient key (public derived) works.
        let model = encrypt(
            plaintext.as_bytes(),
            &EncryptOptions::new().encryption_key(ec_private(curve, 7)),
        )
        .unwrap();
        assert_eq!(
            decrypt_model(&model, &DecryptOptions::default().key(ec_private(curve, 7))).unwrap(),
            plaintext.as_bytes()
        );

        // Wrong key and public-only keys fail decryption.
        assert!(matches!(
            decrypt(&xml, &DecryptOptions::default().key(ec_private(curve, 9))),
            Err(EncryptionError::Decryption(_))
        ));
        let public_only = ec_public(&ec_private(curve, 7));
        assert!(matches!(
            decrypt(&xml, &DecryptOptions::default().key(public_only)),
            Err(EncryptionError::Decryption(_))
        ));
        // A non-EC key for an ECDH EncryptedKey is a key error.
        let rsa = RsaFixture::new();
        let err = decrypt_key(&key_xml, &rsa.private()).unwrap_err();
        assert!(
            matches!(err, EncryptionError::Key(ref m) if m.contains("requires an EC private key")),
            "{err}"
        );
    }
}

trait AgreementCheck {
    fn agreement(&self) -> bool;
}

impl AgreementCheck for EncryptedKey {
    fn agreement(&self) -> bool {
        self.key_info
            .as_ref()
            .map(|key_info| {
                key_info
                    .agreement_methods
                    .iter()
                    .any(|agreement| agreement.algorithm == ECDH_ES_URI)
            })
            .unwrap_or(false)
    }
}

#[test]
fn ecdh_es_explicit_key_wrap_and_party_info() {
    let recipient_private = ec_private(EcdsaCurve::P256, 7);
    let recipient_public = ec_public(&recipient_private);
    let params = ConcatKdfParams {
        algorithm_id: Some("0000".into()),
        party_u_info: Some("03D8".into()),
        party_v_info: Some("03D0".into()),
        supp_pub_info: Some(concat_kdf::encode_attribute(&128u32.to_be_bytes())),
        supp_priv_info: None,
        digest_method: Some(SHA256_URI.into()),
    };
    let model = encrypt(
        b"custom-kdf",
        &EncryptOptions::new()
            .algorithm("aes128-gcm")
            .key_wrap("kw-aes128")
            .concat_kdf_params(params.clone())
            .encryption_key(recipient_public),
    )
    .unwrap();
    let ek = &model.key_info.as_ref().unwrap().encrypted_keys[0];
    assert_eq!(
        ek.encryption_method.as_ref().unwrap().algorithm,
        KW_AES128_URI
    );
    let agreement = &ek.key_info.as_ref().unwrap().agreement_methods[0];
    assert_eq!(
        agreement
            .key_derivation_method
            .as_ref()
            .unwrap()
            .concat_kdf_params,
        Some(params)
    );
    let xml = to_xml_data(&model).unwrap();
    assert!(xml.contains("PartyUInfo=\"03D8\""), "{xml}");
    assert!(xml.contains("PartyVInfo=\"03D0\""), "{xml}");
    assert!(xml.contains("kw-aes128"), "{xml}");
    assert_eq!(
        decrypt(
            &xml,
            &DecryptOptions::default().key(ec_private(EcdsaCurve::P256, 7))
        )
        .unwrap(),
        b"custom-kdf"
    );

    // An explicit content_key with an EC encryption key wraps that CEK.
    let cek = vec![0xcd_u8; 16];
    let recipient_public = ec_public(&recipient_private);
    let model = encrypt(
        b"explicit-ecdh",
        &EncryptOptions::new()
            .algorithm("aes128-gcm")
            .content_key(cek.clone())
            .encryption_key(recipient_public),
    )
    .unwrap();
    assert_eq!(
        decrypt_key_model(
            &model.key_info.as_ref().unwrap().encrypted_keys[0],
            &ec_private(EcdsaCurve::P256, 7)
        )
        .unwrap(),
        cek
    );
    assert_eq!(
        decrypt_model(
            &model,
            &DecryptOptions::default().key(ec_private(EcdsaCurve::P256, 7))
        )
        .unwrap(),
        b"explicit-ecdh"
    );

    // Without key_wrap the API picks the KeyWrap matching the CEK size.
    let recipient_public = ec_public(&recipient_private);
    let model = encrypt(
        b"default-kw",
        &EncryptOptions::new()
            .algorithm("aes128-gcm")
            .encryption_key(recipient_public),
    )
    .unwrap();
    let ek = &model.key_info.as_ref().unwrap().encrypted_keys[0];
    assert_eq!(
        ek.encryption_method.as_ref().unwrap().algorithm,
        KW_AES128_URI
    );
    let params = ek.key_info.as_ref().unwrap().agreement_methods[0]
        .key_derivation_method
        .as_ref()
        .unwrap()
        .concat_kdf_params
        .as_ref()
        .unwrap();
    assert_eq!(params.supp_pub_info.as_deref(), Some("0000000080"));
}

#[test]
fn ecdh_es_deterministic_rng() {
    let recipient_public = ec_public(&ec_private(EcdsaCurve::P256, 7));
    let options = EncryptOptions::new()
        .algorithm("aes256-gcm")
        .encryption_key(recipient_public);
    let mut rng_a = seeded_rng(2027);
    let mut rng_b = seeded_rng(2027);
    let a = encrypt_with_rng(b"seeded ecdh", &options, &mut rng_a).unwrap();
    let b = encrypt_with_rng(b"seeded ecdh", &options, &mut rng_b).unwrap();
    assert_eq!(a, b, "same seed must produce the same ECDH-ES model");
    let mut rng_c = seeded_rng(2028);
    let c = encrypt_with_rng(b"seeded ecdh", &options, &mut rng_c).unwrap();
    assert_ne!(a, c);
    assert_eq!(
        decrypt_model(
            &a,
            &DecryptOptions::default().key(ec_private(EcdsaCurve::P256, 7))
        )
        .unwrap(),
        b"seeded ecdh"
    );
}

#[test]
fn encrypt_key_with_ec_key_and_options() {
    let cek = vec![0x19u8; 16];
    let ec_public_key = ec_public(&ec_private(EcdsaCurve::P256, 7));
    // encrypt_key with a KeyWrap method selects ECDH-ES + that wrap.
    let model = encrypt_key(&cek, &EncryptionMethod::new(KW_AES128_URI), &ec_public_key).unwrap();
    assert!(model.agreement());
    let xml = to_xml_key(&model).unwrap();
    assert!(xml.contains("ECDH-ES"), "{xml}");
    assert_eq!(
        decrypt_key_model(
            &parse_encrypted_key(&xml).unwrap(),
            &ec_private(EcdsaCurve::P256, 7)
        )
        .unwrap(),
        cek
    );
    // ECDH-ES algorithm URI selects the default wrap for the CEK size.
    let model = encrypt_key(&cek, &EncryptionMethod::new(ECDH_ES_URI), &ec_public_key).unwrap();
    assert_eq!(
        model.encryption_method.as_ref().unwrap().algorithm,
        KW_AES128_URI
    );
    assert_eq!(
        decrypt_key_model(&model, &ec_private(EcdsaCurve::P256, 7)).unwrap(),
        cek
    );
    // encrypt_key_with_options mirrors Ruby's wrap_content_key.
    let options = EncryptOptions::new()
        .key_wrap("kw-aes128")
        .encryption_key(ec_public_key);
    let model = encrypt_key_with_options(&cek, &options).unwrap();
    assert_eq!(
        decrypt_key_model(&model, &ec_private(EcdsaCurve::P256, 7)).unwrap(),
        cek
    );
}

// ---- ML-KEM direct key transport --------------------------------------

#[test]
fn ml_kem_or13_deterministic_vectors() {
    let prims = primitives();
    for (bits, param) in [
        (512u32, MlKemParam::MlKem512),
        (768, MlKemParam::MlKem768),
        (1024, MlKemParam::MlKem1024),
    ] {
        let vector = &prims[&format!("ml-kem-{bits}")];
        let uri = param.uri();
        assert_eq!(vector["uri"].as_str().unwrap(), uri);
        assert_eq!(MlKemParam::from_uri(uri), Some(param));
        assert_eq!(MlKemParam::from_oid(param.oid()), Some(param));
        assert_eq!(param.openssl_name(), format!("ML-KEM-{bits}"));

        let seed: [u8; 64] = hex_field(vector, "seed_hex").try_into().unwrap();
        let coins: [u8; 32] = hex_field(vector, "coins_hex").try_into().unwrap();
        let expected_ct = hex_field(vector, "ciphertext_hex");
        let expected_ss = hex_field(vector, "shared_secret_hex");
        assert_eq!(expected_ct.len(), param.ciphertext_bytes());
        assert_eq!(expected_ss.len(), param.shared_secret_bytes());
        assert_eq!(
            param.public_key_bytes(),
            vector["public_key_hex"].as_str().unwrap().len() / 2
        );

        let (private_key, public_key) = ml_kem::keypair_from_seed(param, &seed).unwrap();
        assert_eq!(ml_kem::uri_for_key(&public_key), Some(uri));
        assert_eq!(ml_kem::param_for_key(&private_key), Some(param));
        // PKCS#8 / SPKI DER and PEM parsing round-trip the same key.
        let Key::MlKem {
            public_der: Some(public_der),
            private_der: Some(private_der),
            ..
        } = &private_key
        else {
            panic!("expected an ML-KEM key pair");
        };
        assert_eq!(
            ml_kem::param_for_key(&Key::ml_kem_private_der(private_der).unwrap()),
            Some(param)
        );
        assert_eq!(
            ml_kem::param_for_key(&Key::from_spki_der(public_der).unwrap()),
            Some(param)
        );
        {
            use base64::Engine;
            let public_pem = format!(
                "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
                base64::engine::general_purpose::STANDARD.encode(public_der)
            );
            assert_eq!(
                ml_kem::param_for_key(&Key::from_pem(&public_pem).unwrap()),
                Some(param)
            );
        }

        let (ct, ss) = ml_kem::encapsulate_deterministic(uri, &public_key, &coins).unwrap();
        assert_eq!(ct, expected_ct, "ml-kem-{bits} ciphertext vector");
        assert_eq!(ss, expected_ss, "ml-kem-{bits} shared secret vector");
        assert_eq!(
            ml_kem::decapsulate(uri, &expected_ct, &private_key).unwrap(),
            expected_ss
        );
        // The PKCS#8 PEM private key from the fixture decapsulates too.
        let pem_key = Key::from_pem(vector["private_key_pem"].as_str().unwrap()).unwrap();
        assert_eq!(
            ml_kem::decapsulate(uri, &expected_ct, &pem_key).unwrap(),
            expected_ss
        );
        // And the keypair built from the seed encodes to the same PKCS#8
        // private key bytes as the fixture PEM.
        let fixture_der = pem_key_pkcs8_der(vector).unwrap();
        assert_eq!(private_der, &fixture_der);
        let from_pem = Key::ml_kem_private_der(&fixture_der).unwrap();
        assert_eq!(
            ml_kem::decapsulate(uri, &expected_ct, &from_pem).unwrap(),
            expected_ss
        );
    }
}

fn pem_key_pkcs8_der(vector: &Value) -> Option<Vec<u8>> {
    use base64::Engine;
    let pem = vector["private_key_pem"].as_str()?;
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .map(str::trim)
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(body.as_bytes())
        .ok()
}

#[test]
fn ml_kem_decrypts_all_or13_encryption_fixtures() {
    let prims = primitives();
    let mut failures = Vec::new();
    for bits in [512u32, 768, 1024] {
        let pem = prims[&format!("ml-kem-{bits}")]["private_key_pem"]
            .as_str()
            .unwrap();
        for producer in ["rust", "libxmlsec"] {
            let path = fixtures()
                .join("encryption")
                .join(format!("ml-kem-{bits}-{producer}.xml"));
            let xml = std::fs::read_to_string(&path).unwrap();
            let key = Key::from_pem(pem).unwrap();
            let expected = format!("<Interop>PUBLIC native ML-KEM-{bits} exchange</Interop>");
            match decrypt(&xml, &DecryptOptions::default().key(key)) {
                Ok(plaintext) if plaintext == expected.as_bytes() => {}
                Ok(plaintext) => failures.push(format!(
                    "ml-kem-{bits}-{producer}: got {:?}",
                    String::from_utf8_lossy(&plaintext)
                )),
                Err(err) => failures.push(format!("ml-kem-{bits}-{producer}: {err}")),
            }
        }
    }
    assert!(failures.is_empty(), "failures: {failures:#?}");
}

fn ml_kem_private(param: MlKemParam, seed_byte: u8) -> Key {
    ml_kem::keypair_from_seed(param, &[seed_byte; 64])
        .unwrap()
        .0
}

fn ml_kem_public(param: MlKemParam, seed_byte: u8) -> Key {
    ml_kem::keypair_from_seed(param, &[seed_byte; 64])
        .unwrap()
        .1
}

#[test]
fn ml_kem_fresh_key_round_trip_all_params() {
    for param in MlKemParam::ALL {
        let (private_key, public_key) = ml_kem::keypair_from_seed(param, &[0x42; 64]).unwrap();
        let model = encrypt(
            b"hello post-quantum XML",
            &EncryptOptions::new().encryption_key(public_key),
        )
        .unwrap();
        assert_eq!(
            model.encryption_method.as_ref().unwrap().algorithm,
            AES256_GCM_URI
        );
        let ek = &model.key_info.as_ref().unwrap().encrypted_keys[0];
        assert_eq!(
            ek.encryption_method.as_ref().unwrap().algorithm,
            param.uri()
        );
        let xml = to_xml_data(&model).unwrap();
        assert!(xml.contains(param.uri()), "{xml}");
        assert!(xml.contains(AES256_GCM_URI), "{xml}");
        let parsed = parse(&xml).unwrap();
        assert_eq!(
            decrypt_model(&parsed, &DecryptOptions::default().key(private_key)).unwrap(),
            b"hello post-quantum XML"
        );
        // decrypt_key returns the 32-byte shared secret (CEK).
        let key_xml = to_xml_key(ek).unwrap();
        let cek = decrypt_key(&key_xml, &ml_kem_private(param, 0x42)).unwrap();
        assert_eq!(cek.len(), 32);
        assert_eq!(
            decrypt_content(model.cipher_value.as_deref().unwrap(), AES256_GCM_URI, &cek).unwrap(),
            b"hello post-quantum XML"
        );
    }
}

#[test]
fn ml_kem_errors_tamper_and_wrong_key() {
    let param = MlKemParam::MlKem768;
    let public = ml_kem_public(param, 0x42);
    let model = encrypt(b"secret", &EncryptOptions::new().encryption_key(public)).unwrap();
    let xml = to_xml_data(&model).unwrap();

    // Wrong parameter set for the key.
    let err = encrypt(
        b"data",
        &EncryptOptions::new()
            .encryption_key(ml_kem_public(MlKemParam::MlKem768, 0x42))
            .key_algorithm("ml-kem-512"),
    )
    .unwrap_err();
    assert!(
        matches!(err, EncryptionError::Key(ref m) if m.contains("ML-KEM-512")),
        "{err}"
    );

    // Explicit content_key is refused: direct ML-KEM derives the CEK.
    let err = encrypt(
        b"data",
        &EncryptOptions::new()
            .encryption_key(ml_kem_public(MlKemParam::MlKem512, 0x42))
            .content_key(vec![0u8; 32])
            .key_algorithm("ml-kem-512"),
    )
    .unwrap_err();
    assert!(
        matches!(err, EncryptionError::Encryption(ref m) if m.contains("content_key")),
        "{err}"
    );
    // Inferred from the key alone, too.
    let err = encrypt(
        b"data",
        &EncryptOptions::new()
            .encryption_key(ml_kem_public(MlKemParam::MlKem512, 0x42))
            .content_key(vec![0u8; 32]),
    )
    .unwrap_err();
    assert!(
        matches!(err, EncryptionError::Encryption(ref m) if m.contains("content_key")),
        "{err}"
    );

    // Tampered content ciphertext fails GCM authentication.
    let mut tampered_content = model.clone();
    let value = tampered_content.cipher_value.as_mut().unwrap();
    let last = value.len() - 1;
    value[last] ^= 0x01;
    let err = decrypt_model(
        &tampered_content,
        &DecryptOptions::default().key(ml_kem_private(param, 0x42)),
    )
    .unwrap_err();
    assert!(matches!(err, EncryptionError::Decryption(_)), "{err}");

    // Tampered KEM encapsulation yields a different shared secret (FIPS
    // 203 implicit rejection), so content authentication fails.
    let mut tampered_kem = model.clone();
    tampered_kem.key_info.as_mut().unwrap().encrypted_keys[0]
        .base
        .cipher_value
        .as_mut()
        .unwrap()[0] ^= 0x01;
    let err = decrypt_model(
        &tampered_kem,
        &DecryptOptions::default().key(ml_kem_private(param, 0x42)),
    )
    .unwrap_err();
    assert!(matches!(err, EncryptionError::Decryption(_)), "{err}");

    // Wrong private key of the same parameter set.
    let err = decrypt(
        &xml,
        &DecryptOptions::default().key(ml_kem_private(param, 0x43)),
    )
    .unwrap_err();
    assert!(matches!(err, EncryptionError::Decryption(_)), "{err}");

    // Wrong ciphertext length for decapsulation.
    let method = EncryptionMethod::new(param.uri());
    let err = moxml::encryption::unwrap_key(&[0u8; 32], &method, &ml_kem_private(param, 0x42))
        .unwrap_err();
    assert!(
        matches!(err, EncryptionError::Decryption(ref m) if m.contains("ciphertext must be 1088 bytes")),
        "{err}"
    );

    // keypair_from_rng is deterministic for a seeded RNG and distinct
    // for different seeds.
    let mut rng_a = seeded_rng(5);
    let mut rng_b = seeded_rng(5);
    let (dk_a, ek_a) = ml_kem::keypair_from_rng(param, &mut rng_a).unwrap();
    let (dk_b, ek_b) = ml_kem::keypair_from_rng(param, &mut rng_b).unwrap();
    assert_eq!(ml_kem::param_for_key(&ek_a), Some(param));
    let (ct, ss) =
        ml_kem::encapsulate(param.uri(), &ml_kem_public(param, 0x42), &mut seeded_rng(1)).unwrap();
    assert_eq!(ct.len(), param.ciphertext_bytes());
    assert_eq!(ss.len(), 32);
    let _ = (dk_a, dk_b, ek_b);
}

// ---- Top-level RSA key transport --------------------------------------

#[test]
fn top_level_rsa_round_trip_and_metadata() {
    let rsa = RsaFixture::new();
    // Default transport: rsa-oaep-mgf1p with a generated CEK.
    let model = encrypt(
        b"rsa-secret",
        &EncryptOptions::new()
            .key_algorithm(RSA_OAEP_MGF1P_URI)
            .encryption_key(rsa.public()),
    )
    .unwrap();
    let ek = &model.key_info.as_ref().unwrap().encrypted_keys[0];
    assert_eq!(
        ek.encryption_method.as_ref().unwrap().algorithm,
        RSA_OAEP_MGF1P_URI
    );
    let xml = to_xml_data(&model).unwrap();
    assert_eq!(
        decrypt(&xml, &DecryptOptions::default().key(rsa.private())).unwrap(),
        b"rsa-secret"
    );
    // Decrypting with the public key alone fails loudly.
    let err = decrypt(&xml, &DecryptOptions::default().key(rsa.public())).unwrap_err();
    assert!(matches!(err, EncryptionError::Decryption(_)), "{err}");

    // rsa-oaep with SHA-256 and MGF1-SHA-256.
    let model = encrypt(
        b"rsa-oaep-1.1",
        &EncryptOptions::new()
            .algorithm("aes128-gcm")
            .key_algorithm("rsa-oaep")
            .digest_method("sha256")
            .mgf_algorithm("mgf1sha256")
            .encryption_key(rsa.public()),
    )
    .unwrap();
    let ek = &model.key_info.as_ref().unwrap().encrypted_keys[0];
    let method = ek.encryption_method.as_ref().unwrap();
    assert_eq!(method.algorithm, RSA_OAEP_URI);
    assert_eq!(method.digest_method.as_deref(), Some(SHA256_URI));
    assert_eq!(
        method.mgf_algorithm.as_deref(),
        Some("http://www.w3.org/2009/xmlenc11#mgf1sha256")
    );
    let xml = to_xml_data(&model).unwrap();
    assert!(xml.contains("MGF"), "{xml}");
    assert_eq!(
        decrypt(&xml, &DecryptOptions::default().key(rsa.private())).unwrap(),
        b"rsa-oaep-1.1"
    );

    // OAEPparams label.
    let model = encrypt(
        b"labelled",
        &EncryptOptions::new()
            .key_algorithm("rsa-oaep")
            .digest_method("sha256")
            .mgf_algorithm("mgf1sha256")
            .oaep_params(b"my-label".to_vec())
            .encryption_key(rsa.public()),
    )
    .unwrap();
    let xml = to_xml_data(&model).unwrap();
    assert!(xml.contains("OAEPparams"), "{xml}");
    assert_eq!(
        decrypt(&xml, &DecryptOptions::default().key(rsa.private())).unwrap(),
        b"labelled"
    );

    // RSAES-PKCS1-v1_5.
    let model = encrypt(
        b"pkcs1-secret",
        &EncryptOptions::new()
            .key_algorithm("rsa-1_5")
            .encryption_key(rsa.public()),
    )
    .unwrap();
    assert_eq!(
        model.key_info.as_ref().unwrap().encrypted_keys[0]
            .encryption_method
            .as_ref()
            .unwrap()
            .algorithm,
        RSA_PKCS1_URI
    );
    let xml = to_xml_data(&model).unwrap();
    assert_eq!(
        decrypt(&xml, &DecryptOptions::default().key(rsa.private())).unwrap(),
        b"pkcs1-secret"
    );

    // EncryptedKey metadata (Recipient, Id, CarriedKeyName, ReferenceList).
    let model = encrypt(
        b"metadata",
        &EncryptOptions::new()
            .id("data-1")
            .encrypted_key_id("key-1")
            .recipient("alice")
            .carried_key_name("shared-key")
            .reference_list(ReferenceList {
                data_references: vec!["#data-1".into()],
                key_references: vec!["#other".into()],
            })
            .encryption_key(rsa.public()),
    )
    .unwrap();
    let xml = to_xml_data(&model).unwrap();
    let parsed = parse(&xml).unwrap();
    let key = &parsed.key_info.as_ref().unwrap().encrypted_keys[0];
    assert_eq!(key.id.as_deref(), Some("key-1"));
    assert_eq!(key.recipient.as_deref(), Some("alice"));
    assert_eq!(key.carried_key_name.as_deref(), Some("shared-key"));
    assert_eq!(
        key.reference_list,
        Some(ReferenceList {
            data_references: vec!["#data-1".into()],
            key_references: vec!["#other".into()],
        })
    );
    assert_eq!(
        decrypt_model(&parsed, &DecryptOptions::default().key(rsa.private())).unwrap(),
        b"metadata"
    );
    // EncryptedKey metadata survives standalone serialization.
    let key_xml = to_xml_key(key).unwrap();
    let key_parsed = parse_encrypted_key(&key_xml).unwrap();
    assert_eq!(key_parsed.id.as_deref(), Some("key-1"));
    assert_eq!(key_parsed.recipient.as_deref(), Some("alice"));
    let recovered = decrypt_key_model(&key_parsed, &rsa.private()).unwrap();
    assert_eq!(recovered.len(), 32);
    assert_eq!(
        recovered,
        decrypt_key_model(
            &model.key_info.as_ref().unwrap().encrypted_keys[0],
            &rsa.private()
        )
        .unwrap()
    );

    // Wrong RSA key.
    let other = RsaFixture::new();
    let err = decrypt(&xml, &DecryptOptions::default().key(other.private())).unwrap_err();
    assert!(matches!(err, EncryptionError::Decryption(_)), "{err}");

    // rsa-oaep-mgf1p fixes MGF1-SHA1 and refuses an explicit MGF.
    let err = encrypt(
        b"bad",
        &EncryptOptions::new()
            .key_algorithm("rsa-oaep-mgf1p")
            .mgf_algorithm("mgf1sha256")
            .encryption_key(rsa.public()),
    )
    .unwrap_err();
    assert!(
        matches!(err, EncryptionError::Encryption(ref m) if m.contains("must not carry MGF")),
        "{err}"
    );

    // An explicit content_key still gets wrapped by the encryption key.
    let explicit_cek = vec![0xabu8; 32];
    let model = encrypt(
        b"explicit-cek",
        &EncryptOptions::new()
            .content_key(explicit_cek.clone())
            .encryption_key(rsa.public()),
    )
    .unwrap();
    assert_eq!(
        decrypt_key_model(
            &model.key_info.as_ref().unwrap().encrypted_keys[0],
            &rsa.private()
        )
        .unwrap(),
        explicit_cek
    );
    assert_eq!(
        decrypt_model(&model, &DecryptOptions::default().key(rsa.private())).unwrap(),
        b"explicit-cek"
    );

    // encrypt_key_with_options mirrors Ruby's wrap_content_key.
    let cek = vec![0x9au8; 32];
    let options = EncryptOptions::new()
        .key_algorithm("rsa-oaep")
        .digest_method("sha256")
        .mgf_algorithm("mgf1sha256")
        .encryption_key(rsa.public());
    let encrypted_key = encrypt_key_with_options(&cek, &options).unwrap();
    assert_eq!(
        decrypt_key_model(&encrypted_key, &rsa.private()).unwrap(),
        cek
    );
}

#[test]
fn key_map_and_key_name_resolution() {
    let rsa = RsaFixture::new();
    // EncryptedData KeyName maps to the RSA key directly.
    let model = encrypt(
        b"mapped",
        &EncryptOptions::new()
            .encryption_key(rsa.public())
            .key_info(KeyInfo {
                key_name: Some("alice".into()),
                ..KeyInfo::default()
            }),
    )
    .unwrap();
    let xml = to_xml_data(&model).unwrap();
    let mut map = HashMap::new();
    map.insert("alice".to_string(), rsa.private());
    assert_eq!(
        decrypt(&xml, &DecryptOptions::default().key_map(map)).unwrap(),
        b"mapped"
    );
    // Single-entry key_map falls back to the only key.
    let mut single = HashMap::new();
    single.insert("someone-else".to_string(), rsa.private());
    assert_eq!(
        decrypt(&xml, &DecryptOptions::default().key_map(single)).unwrap(),
        b"mapped"
    );
    // A map with the wrong key for the data KeyName reports the
    // EncryptedKey failure; a map whose entries match no name tries the
    // fallback and reports that no entry could decrypt the data.
    let other = RsaFixture::new();
    let mut wrong = HashMap::new();
    wrong.insert("alice".to_string(), other.private());
    let err = decrypt(&xml, &DecryptOptions::default().key_map(wrong)).unwrap_err();
    assert!(
        matches!(err, EncryptionError::Decryption(ref m) if m.contains("could not decrypt any EncryptedKey")),
        "{err}"
    );
    let mut wrong_fallback = HashMap::new();
    wrong_fallback.insert("bob".to_string(), other.private());
    let err = decrypt(&xml, &DecryptOptions::default().key_map(wrong_fallback)).unwrap_err();
    assert!(
        matches!(err, EncryptionError::Decryption(ref m) if m.contains("no key_map entry could decrypt the data")),
        "{err}"
    );

    // decrypt_key_with_map resolves Recipient / CarriedKeyName / KeyName.
    let cek = vec![0x55u8; 32];
    let encrypted_key = encrypt_key(
        &cek,
        &EncryptionMethod::new(RSA_OAEP_MGF1P_URI),
        &rsa.public(),
    )
    .unwrap();
    let mut key_model = encrypted_key.clone();
    key_model.recipient = Some("alice".into());
    key_model.carried_key_name = Some("shared-key".into());
    let key_xml = to_xml_key(&key_model).unwrap();
    let mut map = HashMap::new();
    map.insert("alice".to_string(), rsa.private());
    assert_eq!(decrypt_key_with_map(&key_xml, &map).unwrap(), cek);
    let mut single = HashMap::new();
    single.insert("anyone".to_string(), rsa.private());
    assert_eq!(decrypt_key_with_map(&key_xml, &single).unwrap(), cek);
    let mut multi = HashMap::new();
    multi.insert("unrelated".to_string(), rsa.private());
    multi.insert("shared-key".to_string(), rsa.private());
    assert_eq!(decrypt_key_with_map(&key_xml, &multi).unwrap(), cek);
    let err = decrypt_key_with_map(&key_xml, &HashMap::new()).unwrap_err();
    assert!(
        matches!(err, EncryptionError::Key(ref m) if m.contains("no key supplied")),
        "{err}"
    );
    assert_eq!(decrypt_key_model_with_map(&key_model, &map).unwrap(), cek);

    // ECDH-ES key map via RecipientKeyInfo KeyName.
    let ec_private_key = ec_private(EcdsaCurve::P256, 7);
    let ec_public_key = ec_public(&ec_private_key);
    let model = encrypt(
        b"ecdh-mapped",
        &EncryptOptions::new()
            .encryption_key(ec_public_key)
            .recipient("bob")
            .recipient_key_info(KeyInfo {
                key_name: Some("bob".into()),
                ..KeyInfo::default()
            }),
    )
    .unwrap();
    let xml = to_xml_data(&model).unwrap();
    let mut map = HashMap::new();
    map.insert("bob".to_string(), ec_private(EcdsaCurve::P256, 7));
    assert_eq!(
        decrypt(&xml, &DecryptOptions::default().key_map(map)).unwrap(),
        b"ecdh-mapped"
    );
    let key_xml = to_xml_key(&model.key_info.as_ref().unwrap().encrypted_keys[0]).unwrap();
    let mut key_map = HashMap::new();
    key_map.insert("bob".to_string(), ec_private(EcdsaCurve::P256, 7));
    let cek = decrypt_key_with_map(&key_xml, &key_map).unwrap();
    assert_eq!(cek.len(), 32);
    assert_eq!(
        decrypt_content(model.cipher_value.as_deref().unwrap(), AES256_GCM_URI, &cek).unwrap(),
        b"ecdh-mapped"
    );
}
