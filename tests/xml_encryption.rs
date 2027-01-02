#![cfg(feature = "crypto")]

//! XML Encryption 1.1 model/parser/serializer and RSA key transport
//! (RSA-OAEP, RSAES-PKCS1-v1_5) parity tests. Content ciphers, AES
//! KeyWrap, CipherReference, element in-place encryption, ECDH-ES and
//! ML-KEM are covered by `xml_encryption_ciphers.rs` and
//! `xml_encryption_ecdh_mlkem.rs`.

use moxml::document::Document;
use moxml::encryption::{
    algorithm_uri, decrypt_key, decrypt_key_model, encrypt_key, encrypt_key_with_rng, parse,
    parse_encrypted_key, serialize_data, serialize_key, to_xml_data, to_xml_key, unwrap_key,
    wrap_key, AgreementMethod, CipherReference, ConcatKdfParams, EncryptedData, EncryptedKey,
    EncryptedType, EncryptionError, EncryptionMethod, KeyDerivationMethod, KeyInfo, ReferenceList,
    AES128_GCM_URI, AES256_CBC_URI, AES256_GCM_URI, CONCAT_KDF_URI, DSIG_NS, ECDH_ES_URI,
    ENC_ELEMENT_TYPE, MGF1_SHA1_URI, MGF1_SHA256_URI, ML_KEM_768_URI, RSA_OAEP_MGF1P_URI,
    RSA_OAEP_URI, RSA_PKCS1_URI, SHA256_URI, SHA3_256_URI,
};
use moxml::signature::{Key, KeyValue, RsaKeyValue};
use rand::SeedableRng;
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey};

// rand 0.8 RNGs bridged onto rand_core 0.10's TryCryptoRng.
struct ThreadRng10<T: rand::RngCore>(T);

impl<T: rand::RngCore> rsa::rand_core::TryRng for ThreadRng10<T> {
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

impl<T: rand::RngCore> rsa::rand_core::TryCryptoRng for ThreadRng10<T> {}

fn rsa_keypair() -> (Key, Key) {
    let mut rng = ThreadRng10(rand::thread_rng());
    let private = rsa::PrivateKey::new(&mut rng, 1024).unwrap();
    let public = rsa::PublicKey::from(&private);
    let private_der = private.to_pkcs8_der().unwrap();
    let public_der = public.to_public_key_der().unwrap();
    (
        Key::rsa_private_der(private_der.as_bytes()).unwrap(),
        Key::rsa_public_der(public_der.as_bytes()).unwrap(),
    )
}

#[test]
fn algorithm_uri_aliases_and_passthrough() {
    // aliases from moxml-ruby's ALGORITHM_ALIASES
    assert_eq!(algorithm_uri("aes256-gcm").unwrap(), AES256_GCM_URI);
    assert_eq!(algorithm_uri("aes-128-gcm").unwrap(), AES128_GCM_URI);
    assert_eq!(
        algorithm_uri("aes_128_cbc").unwrap(),
        AES256_CBC_URI.replace("256", "128")
    );
    assert_eq!(algorithm_uri("rsa-1_5").unwrap(), RSA_PKCS1_URI);
    assert_eq!(algorithm_uri("rsa-pkcs1v1.5").unwrap(), RSA_PKCS1_URI);
    assert_eq!(algorithm_uri("rsa-oaep-mgf1p").unwrap(), RSA_OAEP_MGF1P_URI);
    assert_eq!(algorithm_uri("rsa-oaep").unwrap(), RSA_OAEP_URI);
    assert_eq!(algorithm_uri("sha256").unwrap(), SHA256_URI);
    assert_eq!(algorithm_uri("mgf1sha256").unwrap(), MGF1_SHA256_URI);
    assert_eq!(algorithm_uri("ecdh-es").unwrap(), ECDH_ES_URI);
    assert_eq!(algorithm_uri("concat_kdf").unwrap(), CONCAT_KDF_URI);
    assert_eq!(algorithm_uri("ml-kem-768").unwrap(), ML_KEM_768_URI);
    // full URIs pass through
    assert_eq!(algorithm_uri(AES256_GCM_URI).unwrap(), AES256_GCM_URI);
    assert_eq!(
        algorithm_uri("urn:example:algo").unwrap(),
        "urn:example:algo"
    );
    assert!(matches!(
        algorithm_uri("rot13"),
        Err(EncryptionError::Encryption(ref message))
            if message.contains("unknown XML Encryption algorithm")
    ));
}

#[test]
fn encrypted_data_model_round_trip() {
    let model = EncryptedData {
        base: EncryptedType {
            id: Some("ENC-1".into()),
            type_uri: Some(ENC_ELEMENT_TYPE.into()),
            mime_type: Some("application/xml".into()),
            encoding: Some("UTF-8".into()),
            encryption_method: Some(
                EncryptionMethod::new(AES256_GCM_URI)
                    .with_key_size(256)
                    .with_digest_method(SHA256_URI)
                    .with_mgf_algorithm(MGF1_SHA256_URI)
                    .with_oaep_params(b"label"),
            ),
            key_info: Some(KeyInfo {
                key_name: Some("shared-key".into()),
                key_value: Some(KeyValue {
                    rsa_key_value: Some(RsaKeyValue {
                        modulus: Some("bW9kdWx1cw==".into()),
                        exponent: Some("AQAB".into()),
                    }),
                    ..KeyValue::default()
                }),
                ..KeyInfo::default()
            }),
            cipher_value: Some(vec![0xde, 0xad, 0xbe, 0xef]),
            cipher_reference: None,
        },
    };
    let xml = to_xml_data(&model).unwrap();
    assert!(xml.contains("enc:EncryptedData"), "{xml}");
    assert!(
        xml.contains("xmlns:enc=\"http://www.w3.org/2001/04/xmlenc#\"")
            || xml.contains("xmlns:enc=\"http://www.w3.org/2001/04/xmlenc#\""),
        "{xml}"
    );
    assert!(
        xml.contains("Type=\"http://www.w3.org/2001/04/xmlenc#Element\""),
        "{xml}"
    );
    assert!(xml.contains("MimeType=\"application/xml\""), "{xml}");
    assert!(xml.contains("<enc:KeySize>256</enc:KeySize>"), "{xml}");
    assert!(
        xml.contains("<enc:OAEPparams>bGFiZWw=</enc:OAEPparams>"),
        "{xml}"
    );
    assert!(xml.contains("<ds:DigestMethod"), "{xml}");
    assert!(xml.contains("<xenc11:MGF"), "{xml}");
    let parsed = parse(&xml).unwrap();
    assert_eq!(parsed, model);
    // default namespace + alternate prefix are matched by namespace URI.
    let prefixed = xml
        .replacen("enc:", "xenc:", 20)
        .replacen("xmlns:enc=", "xmlns:xenc=", 1);
    let parsed = parse(&prefixed).unwrap();
    assert_eq!(parsed, model);
}

#[test]
fn cipher_reference_round_trip() {
    let model = EncryptedData {
        base: EncryptedType {
            cipher_reference: Some(CipherReference {
                uri: "#ciphertext".into(),
                transforms: vec!["http://www.w3.org/2000/09/xmldsig#base64".into()],
            }),
            ..EncryptedType::default()
        },
    };
    let xml = to_xml_data(&model).unwrap();
    assert!(
        xml.contains("<enc:CipherReference URI=\"#ciphertext\">"),
        "{xml}"
    );
    assert!(xml.contains("<ds:Transform"), "{xml}");
    let parsed = parse(&xml).unwrap();
    assert_eq!(parsed, model);
    assert!(parsed.has_cipher_reference());
}

#[test]
fn encrypted_key_metadata_and_key_info_round_trip() {
    let nested = EncryptedKey {
        base: EncryptedType {
            id: Some("key-inner".into()),
            encryption_method: Some(EncryptionMethod::new(RSA_OAEP_MGF1P_URI)),
            cipher_value: Some(vec![1, 2, 3]),
            ..EncryptedType::default()
        },
        recipient: Some("bob".into()),
        ..EncryptedKey::default()
    };
    let model = EncryptedKey {
        base: EncryptedType {
            id: Some("key-1".into()),
            encryption_method: Some(EncryptionMethod::new(RSA_OAEP_URI)),
            key_info: Some(KeyInfo {
                id: Some("ki-1".into()),
                key_name: Some("alice-key".into()),
                encrypted_keys: vec![nested],
                agreement_methods: vec![AgreementMethod {
                    algorithm: ECDH_ES_URI.into(),
                    ka_nonce: Some(vec![9, 8, 7]),
                    key_derivation_method: Some(KeyDerivationMethod {
                        algorithm: CONCAT_KDF_URI.into(),
                        concat_kdf_params: Some(ConcatKdfParams {
                            algorithm_id: Some("00000020".into()),
                            party_u_info: Some("0000000b".into()),
                            party_v_info: Some("0000000c".into()),
                            supp_pub_info: Some("00000080".into()),
                            supp_priv_info: None,
                            digest_method: Some(SHA256_URI.into()),
                        }),
                    }),
                    originator_key_info: Some(KeyInfo {
                        key_name: Some("originator".into()),
                        ..KeyInfo::default()
                    }),
                    recipient_key_info: Some(KeyInfo {
                        key_name: Some("recipient".into()),
                        ..KeyInfo::default()
                    }),
                }],
                raw_elements: vec!["<ext:Note xmlns:ext=\"urn:ext\">kept</ext:Note>".into()],
                ..KeyInfo::default()
            }),
            cipher_value: Some(vec![0xaa, 0xbb]),
            ..EncryptedType::default()
        },
        recipient: Some("alice".into()),
        reference_list: Some(ReferenceList {
            data_references: vec!["#data-1".into()],
            key_references: vec!["#other".into()],
        }),
        carried_key_name: Some("shared-key".into()),
    };
    let xml = to_xml_key(&model).unwrap();
    assert!(xml.contains("Recipient=\"alice\""), "{xml}");
    assert!(xml.contains("<enc:ReferenceList>"), "{xml}");
    assert!(
        xml.contains("<enc:DataReference URI=\"#data-1\"/>")
            || xml.contains("<enc:DataReference URI=\"#data-1\">"),
        "{xml}"
    );
    assert!(xml.contains("<enc:KeyReference URI=\"#other\""), "{xml}");
    assert!(
        xml.contains("<enc:CarriedKeyName>shared-key</enc:CarriedKeyName>"),
        "{xml}"
    );
    assert!(
        xml.contains("KeyDerivationMethod") || xml.contains("KeyDerivationMethod"),
        "{xml}"
    );
    assert!(
        xml.contains("ConcatKDFParams") || xml.contains("ConcatKDFParams"),
        "{xml}"
    );
    assert!(xml.contains("<ext:Note"), "{xml}");
    let parsed = parse_encrypted_key(&xml).unwrap();
    assert_eq!(parsed.recipient.as_deref(), Some("alice"));
    assert_eq!(parsed.carried_key_name.as_deref(), Some("shared-key"));
    assert_eq!(
        parsed.reference_list,
        Some(ReferenceList {
            data_references: vec!["#data-1".into()],
            key_references: vec!["#other".into()],
        })
    );
    let key_info = parsed.key_info.as_ref().unwrap();
    assert_eq!(key_info.id.as_deref(), Some("ki-1"));
    assert_eq!(key_info.key_name.as_deref(), Some("alice-key"));
    assert_eq!(key_info.encrypted_keys.len(), 1);
    assert_eq!(key_info.encrypted_keys[0].id.as_deref(), Some("key-inner"));
    assert_eq!(key_info.encrypted_keys[0].recipient.as_deref(), Some("bob"));
    let agreement = &key_info.agreement_methods[0];
    assert_eq!(agreement.algorithm, ECDH_ES_URI);
    assert_eq!(agreement.ka_nonce, Some(vec![9, 8, 7]));
    let params = agreement
        .key_derivation_method
        .as_ref()
        .unwrap()
        .concat_kdf_params
        .as_ref()
        .unwrap();
    assert_eq!(params.algorithm_id.as_deref(), Some("00000020"));
    assert_eq!(params.digest_method.as_deref(), Some(SHA256_URI));
    assert_eq!(
        agreement
            .originator_key_info
            .as_ref()
            .unwrap()
            .key_name
            .as_deref(),
        Some("originator")
    );
    assert_eq!(
        agreement
            .recipient_key_info
            .as_ref()
            .unwrap()
            .key_name
            .as_deref(),
        Some("recipient")
    );
    assert_eq!(key_info.raw_elements.len(), 1);
    assert!(key_info.raw_elements[0].contains("kept"));
}

#[test]
fn rsa_oaep_mgf1p_key_transport_round_trip() {
    let (private, public) = rsa_keypair();
    let cek = vec![0x42u8; 32];
    let method = EncryptionMethod::new(RSA_OAEP_MGF1P_URI);
    let model = encrypt_key(&cek, &method, &public).unwrap();
    assert_eq!(
        model.encryption_method.as_ref().unwrap().algorithm,
        RSA_OAEP_MGF1P_URI
    );
    assert!(model.cipher_value.is_some());
    let xml = to_xml_key(&model).unwrap();
    assert!(xml.contains("rsa-oaep-mgf1p"), "{xml}");
    let parsed = parse_encrypted_key(&xml).unwrap();
    assert_eq!(decrypt_key_model(&parsed, &private).unwrap(), cek);
    assert_eq!(decrypt_key(&xml, &private).unwrap(), cek);

    // public-only key cannot decrypt
    let err = decrypt_key_model(&parsed, &public).unwrap_err();
    assert!(
        matches!(err, EncryptionError::Key(ref m) if m.contains("private key")),
        "{err}"
    );
    // wrong key fails with a decryption error
    let (other, _) = rsa_keypair();
    let err = decrypt_key_model(&parsed, &other).unwrap_err();
    assert!(matches!(err, EncryptionError::Decryption(_)), "{err}");
}

#[test]
fn rsa_oaep_sha256_and_label_round_trip() {
    let (private, public) = rsa_keypair();
    let cek = vec![0x11u8; 32];
    let method = EncryptionMethod::new(RSA_OAEP_URI)
        .with_digest_method(SHA256_URI)
        .with_mgf_algorithm(MGF1_SHA256_URI)
        .with_oaep_params(b"label");
    // labels and digest/MGF mismatches work through both the OS RNG
    // convenience path and the caller-RNG path
    let wrapped = wrap_key(&cek, &method, &public).unwrap();
    assert_eq!(unwrap_key(&wrapped, &method, &private).unwrap(), cek);
    let mut rng = ThreadRng10(rand::thread_rng());
    let model = encrypt_key_with_rng(&cek, &method, &public, &mut rng).unwrap();
    let mut rng = ThreadRng10(rand::rngs::StdRng::seed_from_u64(11));
    let first = encrypt_key_with_rng(&cek, &method, &public, &mut rng).unwrap();
    let mut rng = ThreadRng10(rand::rngs::StdRng::seed_from_u64(11));
    let second = encrypt_key_with_rng(&cek, &method, &public, &mut rng).unwrap();
    assert_eq!(first, second, "seeded RNG must be deterministic");
    let xml = to_xml_key(&model).unwrap();
    assert!(xml.contains("<ds:DigestMethod"), "{xml}");
    assert!(xml.contains("<xenc11:MGF"), "{xml}");
    assert!(
        xml.contains("<enc:OAEPparams>bGFiZWw=</enc:OAEPparams>"),
        "{xml}"
    );
    let parsed = parse_encrypted_key(&xml).unwrap();
    assert_eq!(
        parsed
            .encryption_method
            .as_ref()
            .unwrap()
            .digest_method
            .as_deref(),
        Some(SHA256_URI)
    );
    assert_eq!(
        parsed
            .encryption_method
            .as_ref()
            .unwrap()
            .oaep_params
            .as_deref(),
        Some(b"label".as_slice())
    );
    assert_eq!(decrypt_key_model(&parsed, &private).unwrap(), cek);
}

#[test]
fn rsa_oaep_default_digest_mismatch_and_sha3_round_trip() {
    let (private, public) = rsa_keypair();
    let cek = vec![0x5au8; 32];
    // rsa-oaep with digest SHA3-256 and default MGF1-SHA1 (no label)
    let method = EncryptionMethod::new(RSA_OAEP_URI).with_digest_method(SHA3_256_URI);
    let wrapped = wrap_key(&cek, &method, &public).unwrap();
    assert_eq!(unwrap_key(&wrapped, &method, &private).unwrap(), cek);
    let mut rng = ThreadRng10(rand::thread_rng());
    let wrapped = encrypt_key_with_rng(&cek, &method, &public, &mut rng).unwrap();
    assert_eq!(
        unwrap_key(wrapped.cipher_value.as_deref().unwrap(), &method, &private).unwrap(),
        cek
    );
    // default rsa-oaep (SHA-1 / MGF1-SHA1) works without an RNG handle
    let default_method = EncryptionMethod::new(RSA_OAEP_URI);
    let model = encrypt_key(&cek, &default_method, &public).unwrap();
    assert_eq!(decrypt_key_model(&model, &private).unwrap(), cek);
}

#[test]
fn rsa_oaep_wrong_digest_parameters_fail_decryption() {
    let (private, public) = rsa_keypair();
    let cek = vec![0x77u8; 32];
    let encrypted_method = EncryptionMethod::new(RSA_OAEP_URI)
        .with_digest_method(SHA256_URI)
        .with_mgf_algorithm(MGF1_SHA256_URI);
    let mut rng = ThreadRng10(rand::thread_rng());
    let model = encrypt_key_with_rng(&cek, &encrypted_method, &public, &mut rng).unwrap();
    let wrong_method = EncryptionMethod::new(RSA_OAEP_URI);
    let err = unwrap_key(
        model.cipher_value.as_deref().unwrap(),
        &wrong_method,
        &private,
    )
    .unwrap_err();
    assert!(matches!(err, EncryptionError::Decryption(_)), "{err}");
    // MGF1P ignores an explicit MGF and uses SHA-1 / SHA-1 parameters
    let mgf1p = EncryptionMethod::new(RSA_OAEP_MGF1P_URI);
    let model = encrypt_key(&cek, &mgf1p, &public).unwrap();
    let parsed = parse_encrypted_key(&to_xml_key(&model).unwrap()).unwrap();
    assert_eq!(decrypt_key_model(&parsed, &private).unwrap(), cek);
    let _ = MGF1_SHA1_URI;
}

#[test]
fn rsa_pkcs1_v1_5_key_transport_round_trip() {
    let (private, public) = rsa_keypair();
    let cek = vec![0x99u8; 32];
    let method = EncryptionMethod::new(RSA_PKCS1_URI);
    let model = encrypt_key(&cek, &method, &public).unwrap();
    let xml = to_xml_key(&model).unwrap();
    assert!(xml.contains("rsa-1_5"), "{xml}");
    let parsed = parse_encrypted_key(&xml).unwrap();
    assert_eq!(decrypt_key_model(&parsed, &private).unwrap(), cek);
    // rsa 0.10 implements PKCS#1 v1.5 implicit rejection: a wrong key
    // yields a deterministic synthetic plaintext (never the real CEK)
    // rather than a padding error; the enclosing content cipher must
    // authenticate the unwrapped key.
    let (other, _) = rsa_keypair();
    let wrong = decrypt_key_model(&parsed, &other);
    assert!(
        match &wrong {
            Ok(bytes) => bytes.as_slice() != cek.as_slice(),
            Err(EncryptionError::Decryption(_)) => true,
            Err(other) => panic!("unexpected error: {other}"),
        },
        "wrong key must not recover the CEK"
    );
    let err = unwrap_key(model.cipher_value.as_deref().unwrap(), &method, &public).unwrap_err();
    assert!(matches!(err, EncryptionError::Key(_)), "{err}");
}

#[test]
fn wrap_key_rejects_non_key_transport_algorithms() {
    let (private, public) = rsa_keypair();
    for uri in [AES256_GCM_URI, AES256_CBC_URI] {
        let method = EncryptionMethod::new(uri);
        let err = wrap_key(&[0u8; 32], &method, &public).unwrap_err();
        assert!(
            matches!(err, EncryptionError::UnknownAlgorithm { ref category, .. } if category == "key_transport"),
            "{uri}: {err}"
        );
        let err = unwrap_key(&[0u8; 32], &method, &private).unwrap_err();
        assert!(
            matches!(err, EncryptionError::UnknownAlgorithm { ref category, .. } if category == "key_transport"),
            "{uri}: {err}"
        );
    }
    // ECDH-ES is a key agreement, not a bare key wrap
    let method = EncryptionMethod::new(ECDH_ES_URI);
    let err = wrap_key(&[0u8; 32], &method, &public).unwrap_err();
    assert!(
        matches!(err, EncryptionError::Encryption(ref m) if m.contains("key agreement")),
        "{err}"
    );
    // ML-KEM is a direct key transport: wrap_key refuses, unwrap_key
    // decapsulates with an ML-KEM key
    let method = EncryptionMethod::new(ML_KEM_768_URI);
    let err = wrap_key(&[0u8; 32], &method, &public).unwrap_err();
    assert!(
        matches!(err, EncryptionError::Encryption(ref m) if m.contains("ML-KEM")),
        "{err}"
    );
    let err = unwrap_key(&[0u8; 32], &method, &private).unwrap_err();
    assert!(
        matches!(err, EncryptionError::Key(ref m) if m.contains("ML-KEM-768")),
        "{err}"
    );
    let method = EncryptionMethod::new("urn:example:unknown-transport");
    let err = wrap_key(&[0u8; 32], &method, &public).unwrap_err();
    assert!(
        matches!(err, EncryptionError::UnknownAlgorithm { ref category, .. } if category == "key_transport"),
        "{err}"
    );
    // non-RSA key is refused with a key error for supported transport
    let hmac = Key::hmac(b"secret");
    let err = wrap_key(&[0u8; 32], &EncryptionMethod::new(RSA_PKCS1_URI), &hmac).unwrap_err();
    assert!(matches!(err, EncryptionError::Key(_)), "{err}");
}

#[test]
fn parse_errors_and_root_document_serialization() {
    assert!(matches!(
        parse("not xml"),
        Err(EncryptionError::Malformed(_))
    ));
    let err = parse("<root/>").unwrap_err();
    assert!(
        matches!(err, EncryptionError::Malformed(ref m) if m.contains("no xenc:EncryptedData")),
        "{err}"
    );
    let err = parse(
        "<enc:EncryptedData xmlns:enc=\"http://www.w3.org/2001/04/xmlenc#\"><enc:CipherData><enc:CipherValue>!!!</enc:CipherValue></enc:CipherData></enc:EncryptedData>",
    )
    .unwrap_err();
    assert!(
        matches!(err, EncryptionError::Malformed(ref m) if m.contains("invalid base64 in cipher data")),
        "{err}"
    );
    // default namespace (no prefix) is accepted
    let xmlns = "http://www.w3.org/2001/04/xmlenc#";
    let xml = format!(
        "<EncryptedData xmlns=\"{xmlns}\"><EncryptionMethod Algorithm=\"{RSA_OAEP_MGF1P_URI}\"/><CipherData><CipherValue>AQID</CipherValue></CipherData></EncryptedData>"
    );
    let model = parse(&xml).unwrap();
    assert_eq!(model.cipher_value, Some(vec![1, 2, 3]));
    // serialize_data returns a Document with the same content
    let doc = serialize_data(&model).unwrap();
    assert_eq!(doc.local_name(doc.root()).unwrap(), "EncryptedData");
    let key_doc = serialize_key(&EncryptedKey {
        base: EncryptedType {
            encryption_method: Some(EncryptionMethod::new(RSA_PKCS1_URI)),
            cipher_value: Some(vec![9]),
            ..EncryptedType::default()
        },
        ..EncryptedKey::default()
    })
    .unwrap();
    assert_eq!(key_doc.local_name(key_doc.root()).unwrap(), "EncryptedKey");
    // EncryptedKey nested in a document is located by namespace
    let wrapped = format!(
        "<env><payload>{}</payload></env>",
        to_xml_key(&model_to_key()).unwrap()
    );
    assert_eq!(
        parse_encrypted_key(&wrapped).unwrap().id.as_deref(),
        Some("meta")
    );
    let _ = Document::parse(wrapped.as_bytes()).unwrap();
    let _ = DSIG_NS;
}

fn model_to_key() -> EncryptedKey {
    EncryptedKey {
        base: EncryptedType {
            id: Some("meta".into()),
            encryption_method: Some(EncryptionMethod::new(RSA_OAEP_MGF1P_URI)),
            cipher_value: Some(vec![1]),
            ..EncryptedType::default()
        },
        ..EncryptedKey::default()
    }
}
