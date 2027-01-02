#![cfg(feature = "crypto")]

//! XML Encryption 1.1 AES-GCM/AES-CBC content ciphers, AES KeyWrap,
//! ConcatKDF, the `EncryptedData` encrypt/decrypt facade,
//! CipherReference handling and in-place element encryption/decryption.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use moxml::document::{Document, NodeId, NodeKind};
use moxml::encryption::algorithms::{aes_cbc, aes_gcm, aes_key_wrap, concat_kdf};
use moxml::encryption::{
    algorithm_uri, build_data_element, decrypt, decrypt_content, decrypt_document, decrypt_element,
    decrypt_model, encrypt, encrypt_content, encrypt_element, encrypt_with_rng,
    is_content_cipher_uri, parse, parse_element, serialize, to_xml, to_xml_data, to_xml_key,
    CipherReference, ConcatKdfParams, DecryptOptions, DecryptedElement, EncryptOptions,
    EncryptedData, EncryptedType, EncryptionError, EncryptionMethod, AES128_CBC_URI,
    AES128_GCM_URI, AES192_CBC_URI, AES192_GCM_URI, AES256_CBC_URI, AES256_GCM_URI,
    BASE64_TRANSFORM_URI, ENC_CONTENT_TYPE, ENC_ELEMENT_TYPE, KW_AES128_URI, KW_AES192_URI,
    KW_AES256_URI, SHA1_URI, SHA256_URI, SHA384_URI, SHA3_256_URI, SHA512_URI,
};
use moxml::signature::Key;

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

fn hex_decode(hex: &str) -> Vec<u8> {
    let cleaned: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
    (0..cleaned.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&cleaned[i..i + 2], 16).unwrap())
        .collect()
}

fn find_element(doc: &Document, name: &str) -> NodeId {
    let mut stack = vec![doc.root()];
    while let Some(id) = stack.pop() {
        if doc.node_kind(id).unwrap() != NodeKind::Element {
            continue;
        }
        if doc.local_name(id).unwrap() == name {
            return id;
        }
        if let Ok(children) = doc.child_elements(id) {
            stack.extend(children.into_iter().rev());
        }
    }
    panic!("element {name} not found");
}

// ---- AES-GCM ---------------------------------------------------------

#[test]
fn aes_gcm_nist_vectors() {
    let zero_iv = [0u8; 12];
    let cases: [(&str, &str, &str, &str, &str); 6] = [
        // NIST GCM test case 1/2 for AES-128
        (
            AES128_GCM_URI,
            "00000000000000000000000000000000",
            "",
            "",
            "58e2fccefa7e3061367f1d57a4e7455a",
        ),
        (
            AES128_GCM_URI,
            "00000000000000000000000000000000",
            "00000000000000000000000000000000",
            "0388dace60b6a392f328c2b971b2fe78",
            "ab6e47d42cec13bdf53a67b21257bddf",
        ),
        // AES-192
        (
            AES192_GCM_URI,
            "000000000000000000000000000000000000000000000000",
            "",
            "",
            "cd33b28ac773f74ba00ed1f312572435",
        ),
        (
            AES192_GCM_URI,
            "000000000000000000000000000000000000000000000000",
            "00000000000000000000000000000000",
            "98e7247c07f0fe411c267e4384b0f600",
            "2ff58d80033927ab8ef4d4587514f0fb",
        ),
        // AES-256
        (
            AES256_GCM_URI,
            "0000000000000000000000000000000000000000000000000000000000000000",
            "",
            "",
            "530f8afbc74536b9a963b4f1c4cb738b",
        ),
        (
            AES256_GCM_URI,
            "0000000000000000000000000000000000000000000000000000000000000000",
            "00000000000000000000000000000000",
            "cea7403d4d606b6e074ec5d3baf39d18",
            "d0d1c8a799996bf0265b98b5d48ab919",
        ),
    ];
    for (uri, key_hex, plaintext_hex, ciphertext_hex, tag_hex) in cases {
        let key = hex_decode(key_hex);
        let plaintext = hex_decode(plaintext_hex);
        let expected = {
            let mut wire = zero_iv.to_vec();
            wire.extend_from_slice(&hex_decode(ciphertext_hex));
            wire.extend_from_slice(&hex_decode(tag_hex));
            wire
        };
        let wire = aes_gcm::encrypt_with_iv(uri, &plaintext, &key, &zero_iv).unwrap();
        assert_eq!(wire, expected, "{uri}");
        assert_eq!(aes_gcm::decrypt(uri, &wire, &key).unwrap(), plaintext);
    }
}

#[test]
fn aes_gcm_round_trip_and_authentication() {
    for uri in [AES128_GCM_URI, AES192_GCM_URI, AES256_GCM_URI] {
        let key = vec![0x5au8; aes_gcm::key_bytes(uri).unwrap()];
        let plaintext = b"payload for AES-GCM";
        let ciphertext = aes_gcm::encrypt(uri, plaintext, &key).unwrap();
        assert_eq!(
            ciphertext.len(),
            plaintext.len() + aes_gcm::IV_BYTES + aes_gcm::TAG_BYTES
        );
        assert_eq!(aes_gcm::decrypt(uri, &ciphertext, &key).unwrap(), plaintext);

        // Tampered ciphertext is rejected by the GCM tag.
        let mut tampered = ciphertext.clone();
        tampered[15] ^= 0xff;
        let err = aes_gcm::decrypt(uri, &tampered, &key).unwrap_err();
        assert!(
            matches!(err, EncryptionError::Decryption(ref m) if m.contains("AES-GCM authentication failed")),
            "{uri}: {err}"
        );

        // Wrong key fails authentication.
        let wrong = vec![0x11u8; aes_gcm::key_bytes(uri).unwrap()];
        assert!(matches!(
            aes_gcm::decrypt(uri, &ciphertext, &wrong),
            Err(EncryptionError::Decryption(_))
        ));

        // Wrong key length is a key error.
        let err = aes_gcm::encrypt(uri, plaintext, &[0u8; 7]).unwrap_err();
        assert!(
            matches!(err, EncryptionError::Key(ref m) if m.contains("requires a")),
            "{uri}: {err}"
        );

        // Too-short ciphertext is rejected before any crypto runs.
        let err = aes_gcm::decrypt(uri, &[0u8; 27], &key).unwrap_err();
        assert!(
            matches!(err, EncryptionError::Decryption(ref m) if m.contains("too short")),
            "{uri}: {err}"
        );
    }
    // Seeded RNG determinism through the algorithm module.
    let key = [0x42u8; 32];
    let mut rng_a = seeded_rng(7);
    let mut rng_b = seeded_rng(7);
    let a = aes_gcm::encrypt_with_rng(AES256_GCM_URI, b"deterministic", &key, &mut rng_a).unwrap();
    let b = aes_gcm::encrypt_with_rng(AES256_GCM_URI, b"deterministic", &key, &mut rng_b).unwrap();
    assert_eq!(a, b);
    assert_eq!(
        aes_gcm::decrypt(AES256_GCM_URI, &a, &key).unwrap(),
        b"deterministic"
    );
}

// ---- AES-CBC ---------------------------------------------------------

#[test]
fn aes_cbc_nist_vectors_and_padding() {
    // NIST SP 800-38A F.2.1/F.2.3/F.2.5: four-block plaintext where the
    // last block ends in 0x10, so the first three blocks plus the last
    // block as XML Encryption 1.1 §5.2.1 padding reproduce the NIST
    // ciphertext exactly.
    let full_plaintext = hex_decode(
        "6bc1bee22e409f96e93d7e117393172a\
         ae2d8a571e03ac9c9eb76fac45af8e51\
         30c81c46a35ce411e5fbc1191a0a52ef\
         f69f2445df4f9b17ad2b417be66c3710",
    );
    let plaintext = &full_plaintext[..48];
    let padding = &full_plaintext[48..];
    let iv = hex_decode("000102030405060708090a0b0c0d0e0f");
    let cases = [
        (
            AES128_CBC_URI,
            "2b7e151628aed2a6abf7158809cf4f3c",
            "7649abac8119b246cee98e9b12e9197d\
             5086cb9b507219ee95db113a917678b2\
             73bed6b8e3c1743b7116e69e22229516\
             3ff1caa1681fac09120eca307586e1a7",
        ),
        (
            AES192_CBC_URI,
            "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
            "4f021db243bc633d7178183a9fa071e8\
             b4d9ada9ad7dedf4e5e738763f69145a\
             571b242012fb7ae07fa9baac3df102e0\
             08b0e27988598881d920a9e64f5615cd",
        ),
        (
            AES256_CBC_URI,
            "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
            "f58c4c04d6e5f1ba779eabfb5f7bfbd6\
             9cfc4e967edb808d679f777bc6702c7d\
             39f23369a9d9bacfa530e26304231461\
             b2eb05e2c39be9fcda6c19078c6a9d1b",
        ),
    ];
    for (uri, key_hex, ciphertext_hex) in cases {
        let key = hex_decode(key_hex);
        let expected = hex_decode(ciphertext_hex);
        let wire =
            aes_cbc::encrypt_with_iv_and_padding(uri, plaintext, &key, &iv, padding).unwrap();
        assert_eq!(&wire[..16], &iv[..], "{uri}");
        assert_eq!(&wire[16..], &expected[..], "{uri}");
        assert_eq!(aes_cbc::decrypt(uri, &wire, &key).unwrap(), plaintext);

        // PKCS#7-style padding (all padding octets equal the length) is
        // valid XML Encryption padding too.
        let pkcs7 = aes_cbc::encrypt_with_iv(uri, plaintext, &key, &iv).unwrap();
        assert_eq!(aes_cbc::decrypt(uri, &pkcs7, &key).unwrap(), plaintext);
    }

    // Padding validation on encrypt: the last octet must be the count.
    let key = [0u8; 16];
    let bad_padding = [0u8; 15];
    let err =
        aes_cbc::encrypt_with_iv_and_padding(AES128_CBC_URI, b"a", &key, &[0u8; 16], &bad_padding)
            .unwrap_err();
    assert!(
        matches!(err, EncryptionError::Encryption(ref m) if m.contains("padding")),
        "{err}"
    );
    // "a" needs 15 padding octets ending in 0x0f.
    let mut good_padding = [0u8; 15];
    good_padding[14] = 0x0f;
    let wire =
        aes_cbc::encrypt_with_iv_and_padding(AES128_CBC_URI, b"a", &key, &[0u8; 16], &good_padding)
            .unwrap();
    assert_eq!(aes_cbc::decrypt(AES128_CBC_URI, &wire, &key).unwrap(), b"a");
    assert_eq!(aes_cbc::padding_length(1), 15);
    assert_eq!(aes_cbc::padding_length(16), 16);
}

#[test]
fn aes_cbc_round_trip_and_errors() {
    for uri in [AES128_CBC_URI, AES192_CBC_URI, AES256_CBC_URI] {
        let key = vec![0x24u8; aes_cbc::key_bytes(uri).unwrap()];
        for plaintext in [&b""[..], b"short", b"0123456789abcdef"] {
            let ciphertext = aes_cbc::encrypt(uri, plaintext, &key).unwrap();
            assert_eq!((ciphertext.len() - 16) % 16, 0);
            assert_eq!(aes_cbc::decrypt(uri, &ciphertext, &key).unwrap(), plaintext);
        }
        // Invalid wire length (must be IV + at least one block).
        let err = aes_cbc::decrypt(uri, &[0u8; 16], &key).unwrap_err();
        assert!(
            matches!(err, EncryptionError::Decryption(ref m) if m.contains("invalid length")),
            "{uri}: {err}"
        );
        let err = aes_cbc::decrypt(uri, &[0u8; 25], &key).unwrap_err();
        assert!(
            matches!(err, EncryptionError::Decryption(ref m) if m.contains("invalid length")),
            "{uri}: {err}"
        );
        // Wrong key length.
        let err = aes_cbc::encrypt(uri, b"x", &[0u8; 3]).unwrap_err();
        assert!(
            matches!(err, EncryptionError::Key(ref m) if m.contains("requires a")),
            "{uri}: {err}"
        );
    }

    // Invalid padding: a block of zero plaintext decrypted with a valid
    // key/IV ends in 0x00 and must be rejected.
    use aes::Aes128;
    use cbc::cipher::block_padding::NoPadding;
    use cbc::cipher::{BlockModeEncrypt, KeyIvInit};
    type Enc = cbc::Encryptor<Aes128>;
    let key = [0x11u8; 16];
    let iv = [0x22u8; 16];
    let key_arr = cbc::cipher::Key::<Enc>::try_from(&key[..]).unwrap();
    let iv_arr = cbc::cipher::Iv::<Enc>::try_from(&iv[..]).unwrap();
    let mut body = vec![0u8; 16];
    Enc::new(&key_arr, &iv_arr)
        .encrypt_padded_b2b::<NoPadding>(&[0u8; 16], &mut body)
        .unwrap();
    let mut bogus = iv.to_vec();
    bogus.extend_from_slice(&body);
    let err = aes_cbc::decrypt(AES128_CBC_URI, &bogus, &key).unwrap_err();
    assert!(
        matches!(err, EncryptionError::Decryption(ref m) if m.contains("padding is invalid")),
        "{err}"
    );
}

// ---- AES KeyWrap (RFC 3394) -----------------------------------------

#[test]
fn aes_key_wrap_rfc3394_vectors() {
    // RFC 3394 §4.1, §4.2, §4.3, §4.4 and §4.6.
    let vectors: [(&str, &str, &str, &str); 5] = [
        (
            KW_AES128_URI,
            "000102030405060708090A0B0C0D0E0F",
            "00112233445566778899AABBCCDDEEFF",
            "1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5",
        ),
        (
            KW_AES192_URI,
            "000102030405060708090A0B0C0D0E0F1011121314151617",
            "00112233445566778899AABBCCDDEEFF",
            "96778B25AE6CA435F92B5B97C050AED2468AB8A17AD84E5D",
        ),
        (
            KW_AES256_URI,
            "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
            "00112233445566778899AABBCCDDEEFF",
            "64E8C3F9CE0F5BA263E9777905818A2A93C8191E7D6E8AE7",
        ),
        (
            KW_AES192_URI,
            "000102030405060708090A0B0C0D0E0F1011121314151617",
            "00112233445566778899AABBCCDDEEFF0001020304050607",
            "031D33264E15D33268F24EC260743EDCE1C6C7DDEE725A936BA814915C6762D2",
        ),
        (
            KW_AES256_URI,
            "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
            "00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F",
            "28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21",
        ),
    ];
    for (uri, kek_hex, key_hex, wrapped_hex) in vectors {
        let kek = hex_decode(kek_hex);
        let key = hex_decode(key_hex);
        let expected = hex_decode(wrapped_hex);
        let wrapped = aes_key_wrap::wrap(uri, &key, &kek).unwrap();
        assert_eq!(wrapped, expected, "{uri}");
        assert_eq!(aes_key_wrap::unwrap(uri, &wrapped, &kek).unwrap(), key);

        // Tampering trips the integrity check.
        let mut tampered = wrapped.clone();
        tampered[0] ^= 0xff;
        let err = aes_key_wrap::unwrap(uri, &tampered, &kek).unwrap_err();
        assert!(
            matches!(err, EncryptionError::Decryption(ref m) if m.contains("integrity check failed")),
            "{uri}: {err}"
        );
        // Wrong KEK trips the integrity check (or the KEK length check
        // for a different-size KEK).
        let wrong_kek = vec![0u8; kek.len()];
        let err = aes_key_wrap::unwrap(uri, &wrapped, &wrong_kek).unwrap_err();
        assert!(
            matches!(err, EncryptionError::Decryption(_)),
            "{uri}: {err}"
        );
    }

    // Input validation.
    let kek = [0u8; 32];
    let err = aes_key_wrap::wrap(KW_AES256_URI, &[0u8; 8], &kek).unwrap_err();
    assert!(
        matches!(err, EncryptionError::Key(ref m) if m.contains("multiple of 8 bytes")),
        "{err}"
    );
    let err = aes_key_wrap::unwrap(KW_AES256_URI, &[0u8; 16], &kek).unwrap_err();
    assert!(
        matches!(err, EncryptionError::Decryption(ref m) if m.contains("invalid length")),
        "{err}"
    );
    let err = aes_key_wrap::wrap(KW_AES256_URI, &[0u8; 32], &[0u8; 16]).unwrap_err();
    assert!(
        matches!(err, EncryptionError::Key(ref m) if m.contains("32-byte KEK")),
        "{err}"
    );
    let err = aes_key_wrap::wrap("urn:example:wrap", &[0u8; 32], &kek).unwrap_err();
    assert!(
        matches!(err, EncryptionError::UnknownAlgorithm { ref category, .. } if category == "key_wrap"),
        "{err}"
    );
}

#[test]
fn aes_key_wrap_via_top_level_wrap_key() {
    let kek = vec![0x77u8; 32];
    let cek = vec![0x42u8; 32];
    let method = EncryptionMethod::new(KW_AES256_URI);
    let wrapped = moxml::encryption::wrap_key(&cek, &method, &Key::hmac(kek.clone())).unwrap();
    assert_eq!(wrapped.len(), cek.len() + 8);
    assert_eq!(
        moxml::encryption::unwrap_key(&wrapped, &method, &Key::hmac(kek)).unwrap(),
        cek
    );
    // A non-symmetric key is refused.
    let err = moxml::encryption::wrap_key(&cek, &method, &Key::hmac(vec![0u8; 1])).unwrap_err();
    assert!(matches!(err, EncryptionError::Key(_)), "{err}");
}

// ---- ConcatKDF -------------------------------------------------------

#[test]
fn concat_kdf_vectors_and_errors() {
    // XML Encryption 1.1 §5.4.1 bit-string example:
    // AlgorithmID="0000" (8 zero bits), PartyUInfo="03D8" (11011),
    // PartyVInfo="03D0" (11010) -> 00 DE 80.
    let params = ConcatKdfParams {
        algorithm_id: Some("0000".into()),
        party_u_info: Some("03D8".into()),
        party_v_info: Some("03D0".into()),
        ..ConcatKdfParams::default()
    };
    assert_eq!(
        concat_kdf::other_info_bytes(Some(&params)).unwrap(),
        vec![0x00, 0xde, 0x80]
    );
    assert_eq!(
        concat_kdf::encode_attribute(&[0x00, 0x00, 0x01, 0x00]),
        "0000000100"
    );

    // SHA-256(counter=1 || Z || OtherInfo)[..16], Z = 0x00..0x1f.
    let z: Vec<u8> = (0..32u8).collect();
    let derived = concat_kdf::derive(&z, 16, Some(&params), None).unwrap();
    assert_eq!(
        derived,
        hex_decode("16d10c92cedab0ff40afa60779394cd9"),
        "ConcatKDF known vector"
    );
    let default_params = ConcatKdfParams {
        algorithm_id: Some("00".into()),
        party_u_info: Some(String::new()),
        party_v_info: Some(String::new()),
        supp_pub_info: Some("0000000100".into()),
        supp_priv_info: None,
        digest_method: Some(SHA256_URI.into()),
    };
    // "00" encodes an empty bit string and "0000000100" encodes the
    // 4-octet big-endian key length 0x00000100, so OtherInfo is
    // 00 00 01 00.
    assert_eq!(
        concat_kdf::other_info_bytes(Some(&default_params)).unwrap(),
        vec![0x00, 0x00, 0x01, 0x00]
    );
    let derived_default = concat_kdf::derive(&z, 16, Some(&default_params), None).unwrap();
    assert_eq!(
        derived_default,
        hex_decode("ca27ad004f5fc32a7e4c7fa159aa300a")
    );

    // Multi-block output and digest selection.
    let long = concat_kdf::derive(&z, 48, Some(&params), None).unwrap();
    assert_eq!(long.len(), 48);
    let with_sha1 = concat_kdf::derive(&z, 16, Some(&params), Some(SHA1_URI)).unwrap();
    let with_sha384 = concat_kdf::derive(&z, 16, Some(&params), Some(SHA384_URI)).unwrap();
    let with_sha512 = concat_kdf::derive(&z, 16, Some(&params), Some(SHA512_URI)).unwrap();
    let with_sha3 = concat_kdf::derive(&z, 16, Some(&params), Some(SHA3_256_URI)).unwrap();
    for other in [&with_sha384, &with_sha512, &with_sha3] {
        assert_ne!(&with_sha1, other);
    }
    assert_eq!(with_sha1.len(), 16);
    // xmlenc#sha384 alias accepted by ConcatKDF.
    let alias = concat_kdf::derive(
        &z,
        16,
        Some(&params),
        Some("http://www.w3.org/2001/04/xmlenc#sha384"),
    )
    .unwrap();
    assert_eq!(alias, with_sha384);

    // Different shared secrets produce different output.
    let mut other_z = z.clone();
    other_z[0] ^= 1;
    assert_ne!(
        concat_kdf::derive(&other_z, 16, Some(&params), None).unwrap(),
        derived
    );

    // Malformed attributes.
    let bad_hex = ConcatKdfParams {
        algorithm_id: Some("0G".into()),
        ..ConcatKdfParams::default()
    };
    assert!(matches!(
        concat_kdf::other_info_bytes(Some(&bad_hex)),
        Err(EncryptionError::Encryption(ref m)) if m.contains("hexBinary")
    ));
    let bad_pad = ConcatKdfParams {
        algorithm_id: Some("08FF".into()),
        ..ConcatKdfParams::default()
    };
    assert!(matches!(
        concat_kdf::other_info_bytes(Some(&bad_pad)),
        Err(EncryptionError::Encryption(ref m)) if m.contains("padding count 8 exceeds 7")
    ));
    let negative = ConcatKdfParams {
        algorithm_id: Some("07".into()),
        ..ConcatKdfParams::default()
    };
    assert!(matches!(
        concat_kdf::other_info_bytes(Some(&negative)),
        Err(EncryptionError::Encryption(ref m)) if m.contains("negative length")
    ));
    assert!(matches!(
        concat_kdf::derive(&z, 16, Some(&params), Some("urn:example:digest")),
        Err(EncryptionError::UnknownAlgorithm { ref category, .. }) if category == "digest"
    ));
    assert!(concat_kdf::other_info_bytes(None).unwrap().is_empty());
}

// ---- EncryptedData facade (symmetric content) -------------------------

#[test]
fn top_level_symmetric_content_round_trip() {
    for (name, uri, key_len) in [
        ("aes128-gcm", AES128_GCM_URI, 16),
        ("aes192-gcm", AES192_GCM_URI, 24),
        ("aes256-gcm", AES256_GCM_URI, 32),
        ("aes128-cbc", AES128_CBC_URI, 16),
        ("aes192-cbc", AES192_CBC_URI, 24),
        ("aes256-cbc", AES256_CBC_URI, 32),
    ] {
        assert!(is_content_cipher_uri(uri));
        assert_eq!(algorithm_uri(name).unwrap(), uri);
        let cek = vec![0x6bu8; key_len];
        let payload = format!("confidential payload for {name}");
        let model = encrypt(
            payload.as_bytes(),
            &EncryptOptions::new()
                .content_key(cek.clone())
                .algorithm(name),
        )
        .unwrap();
        assert_eq!(model.encryption_method.as_ref().unwrap().algorithm, uri);
        assert!(model.cipher_value.is_some());
        assert!(model.key_info.is_none());
        let xml = to_xml_data(&model).unwrap();
        assert_eq!(
            decrypt(&xml, &DecryptOptions::default().content_key(cek.clone())).unwrap(),
            payload.as_bytes()
        );
        assert_eq!(
            decrypt_model(&model, &DecryptOptions::default().content_key(cek.clone())).unwrap(),
            payload.as_bytes()
        );
        // Prefix variation is matched by namespace URI.
        let prefixed = xml
            .replacen("enc:", "xenc:", 20)
            .replacen("xmlns:enc=", "xmlns:xenc=", 1);
        assert_eq!(
            decrypt(&prefixed, &DecryptOptions::default().content_key(cek)).unwrap(),
            payload.as_bytes()
        );
    }
    // Default algorithm is aes256-gcm via alias resolution.
    let cek = vec![0x10u8; 32];
    let model = encrypt(
        b"default cipher",
        &EncryptOptions::new().content_key(cek.clone()),
    )
    .unwrap();
    assert_eq!(
        model.encryption_method.as_ref().unwrap().algorithm,
        AES256_GCM_URI
    );
    assert_eq!(
        decrypt_model(&model, &DecryptOptions::default().content_key(cek)).unwrap(),
        b"default cipher"
    );
    // Convenience content helpers.
    let ct = encrypt_content(b"content helper", "aes256-gcm", &[0x22u8; 32]).unwrap();
    assert_eq!(
        decrypt_content(&ct, AES256_GCM_URI, &[0x22u8; 32]).unwrap(),
        b"content helper"
    );
    let err = encrypt_content(b"x", "urn:example:unknown", &[0u8; 16]).unwrap_err();
    assert!(matches!(
        err,
        EncryptionError::UnknownAlgorithm { ref category, .. } if category == "content_cipher"
    ));
}

#[test]
fn top_level_symmetric_metadata_and_key_size() {
    let cek = vec![0x44u8; 32];
    let model = encrypt(
        b"<secret/>",
        &EncryptOptions::new()
            .content_key(cek.clone())
            .algorithm("aes256-gcm")
            .id("ENC-1")
            .type_uri(ENC_ELEMENT_TYPE)
            .mime_type("application/xml")
            .encoding("UTF-8"),
    )
    .unwrap();
    let xml = to_xml_data(&model).unwrap();
    let parsed = parse(&xml).unwrap();
    assert_eq!(parsed.id.as_deref(), Some("ENC-1"));
    assert_eq!(parsed.type_uri.as_deref(), Some(ENC_ELEMENT_TYPE));
    assert_eq!(parsed.mime_type.as_deref(), Some("application/xml"));
    assert_eq!(parsed.encoding.as_deref(), Some("UTF-8"));

    // Inconsistent KeySize at decrypt time.
    let mut bad = model.clone();
    bad.encryption_method.as_mut().unwrap().key_size = Some(128);
    let err = decrypt_model(&bad, &DecryptOptions::default().content_key(cek.clone())).unwrap_err();
    assert!(
        matches!(err, EncryptionError::Decryption(ref m) if m.contains("KeySize 128")),
        "{err}"
    );
    // Inconsistent KeySize at encrypt time.
    let err = encrypt(
        b"payload",
        &EncryptOptions::new()
            .content_key(cek.clone())
            .algorithm("aes256-gcm")
            .key_size(128),
    )
    .unwrap_err();
    assert!(
        matches!(err, EncryptionError::Encryption(ref m) if m.contains("KeySize 128")),
        "{err}"
    );
    // Wrong content key length at encrypt time.
    let err = encrypt(
        b"payload",
        &EncryptOptions::new()
            .content_key(vec![0u8; 16])
            .algorithm("aes256-gcm"),
    )
    .unwrap_err();
    assert!(
        matches!(err, EncryptionError::Key(ref m) if m.contains("must be 32 bytes")),
        "{err}"
    );
    // Wrong content key at decrypt time (GCM authentication fails).
    let err = decrypt(&xml, &DecryptOptions::default().content_key(vec![0u8; 32])).unwrap_err();
    assert!(matches!(err, EncryptionError::Decryption(_)), "{err}");
    // Missing key.
    let err = decrypt(&xml, &DecryptOptions::default()).unwrap_err();
    assert!(
        matches!(err, EncryptionError::Decryption(ref m) if m.contains("no key supplied")),
        "{err}"
    );
    // Missing EncryptionMethod.
    let mut no_method = model.clone();
    no_method.encryption_method = None;
    let err = decrypt_model(&no_method, &DecryptOptions::default().content_key(cek)).unwrap_err();
    assert!(
        matches!(err, EncryptionError::Decryption(ref m) if m.contains("no EncryptionMethod")),
        "{err}"
    );
}

#[test]
fn seeded_rng_makes_content_encryption_deterministic() {
    for name in ["aes128-gcm", "aes128-cbc"] {
        let cek = vec![0x5cu8; 16];
        let options = EncryptOptions::new()
            .content_key(cek.clone())
            .algorithm(name);
        let mut rng_a = seeded_rng(99);
        let mut rng_b = seeded_rng(99);
        let a = encrypt_with_rng(b"seeded payload", &options, &mut rng_a).unwrap();
        let b = encrypt_with_rng(b"seeded payload", &options, &mut rng_b).unwrap();
        assert_eq!(a, b, "{name}: same seed must produce the same model");
        assert_eq!(
            decrypt_model(&a, &DecryptOptions::default().content_key(cek)).unwrap(),
            b"seeded payload"
        );
        let mut rng_c = seeded_rng(100);
        let c = encrypt_with_rng(b"seeded payload", &options, &mut rng_c).unwrap();
        assert_ne!(a, c, "{name}: different seeds must produce different IVs");
    }
}

// ---- CipherReference --------------------------------------------------

#[test]
fn cipher_reference_encrypt_decrypt_and_resolver_safety() {
    let cek = vec![0x33u8; 32];
    let stored = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&stored);
    let model = encrypt(
        b"external payload",
        &EncryptOptions::new()
            .content_key(cek.clone())
            .algorithm("aes256-gcm")
            .cipher_reference_uri("https://example.com/cipher.bin")
            .on_ciphertext(move |bytes| {
                *sink.lock().unwrap() = bytes.to_vec();
            }),
    )
    .unwrap();
    assert!(model.has_cipher_reference());
    assert!(model.cipher_value.is_none());
    assert_eq!(
        model.cipher_reference.as_ref().unwrap().uri,
        "https://example.com/cipher.bin"
    );
    let stored_bytes = stored.lock().unwrap().clone();
    assert!(!stored_bytes.is_empty());

    let xml = to_xml_data(&model).unwrap();
    assert!(xml.contains("CipherReference"), "{xml}");
    assert!(!xml.contains("CipherValue"), "{xml}");

    let mut entries = HashMap::new();
    entries.insert(
        "https://example.com/cipher.bin".to_string(),
        stored_bytes.clone(),
    );
    let resolver = |uri: &str| entries.get(uri).cloned();
    let options = DecryptOptions::default()
        .content_key(cek.clone())
        .cipher_reference_resolver(&resolver);
    assert_eq!(decrypt(&xml, &options).unwrap(), b"external payload");
    // Model-based decrypt with a fallback closure.
    let fallback = |_uri: &str| Some(stored_bytes.clone());
    let options = DecryptOptions::default()
        .content_key(cek.clone())
        .cipher_reference_resolver(&fallback);
    assert_eq!(
        decrypt_model(&model, &options).unwrap(),
        b"external payload"
    );

    // No resolver: typed CipherReference error, no network access.
    let err = decrypt(&xml, &DecryptOptions::default().content_key(cek.clone())).unwrap_err();
    assert!(
        matches!(err, EncryptionError::CipherReference(ref m) if m.contains("resolver")),
        "{err}"
    );
    // Resolver without an entry.
    let empty = |_uri: &str| None::<Vec<u8>>;
    let options = DecryptOptions::default()
        .content_key(cek.clone())
        .cipher_reference_resolver(&empty);
    let err = decrypt(&xml, &options).unwrap_err();
    assert!(
        matches!(err, EncryptionError::CipherReference(ref m) if m.contains("no entry")),
        "{err}"
    );

    // Base64 transform on the referenced octets.
    let stored_b64 = Arc::new(Mutex::new(String::new()));
    let sink = Arc::clone(&stored_b64);
    let model = encrypt(
        b"transform payload",
        &EncryptOptions::new()
            .content_key(cek.clone())
            .cipher_reference_uri("urn:example:cipher")
            .cipher_reference_transforms(vec![BASE64_TRANSFORM_URI.to_string()])
            .on_ciphertext(move |bytes| {
                use base64::Engine;
                *sink.lock().unwrap() = base64::engine::general_purpose::STANDARD.encode(bytes);
            }),
    )
    .unwrap();
    let xml = to_xml_data(&model).unwrap();
    assert!(xml.contains("Transforms"), "{xml}");
    let b64 = stored_b64.lock().unwrap().clone().into_bytes();
    let resolver = move |_uri: &str| Some(b64.clone());
    let options = DecryptOptions::default()
        .content_key(cek.clone())
        .cipher_reference_resolver(&resolver);
    assert_eq!(decrypt(&xml, &options).unwrap(), b"transform payload");

    // An unsupported transform is refused rather than skipped.
    let bytes = stored_bytes.clone();
    let resolver = move |_uri: &str| Some(bytes.clone());
    let unsupported = EncryptOptions::new()
        .content_key(cek.clone())
        .cipher_reference(CipherReference {
            uri: "urn:example:cipher".into(),
            transforms: vec!["urn:example:rot13".into()],
        });
    let model = encrypt(b"x", &unsupported).unwrap();
    let err = decrypt_model(
        &model,
        &DecryptOptions::default()
            .content_key(cek)
            .cipher_reference_resolver(&resolver),
    )
    .unwrap_err();
    assert!(
        matches!(err, EncryptionError::Unsupported(ref m) if m.contains("rot13")),
        "{err}"
    );
}

// ---- In-place element encryption/decryption ---------------------------

#[test]
fn encrypt_element_replaces_and_decrypts_in_place() {
    let cek = vec![0x7eu8; 32];
    let mut doc = Document::parse(b"<doc><public>ok</public><secret>Hello</secret></doc>").unwrap();
    let secret = find_element(&doc, "secret");
    let model = encrypt_element(
        &mut doc,
        secret,
        &EncryptOptions::new()
            .content_key(cek.clone())
            .algorithm("aes256-gcm"),
    )
    .unwrap();
    assert_eq!(model.type_uri.as_deref(), Some(ENC_ELEMENT_TYPE));
    let xml = doc.to_xml().unwrap();
    assert!(!xml.contains("Hello"), "{xml}");
    assert!(xml.contains("EncryptedData"), "{xml}");

    let encrypted = find_element(&doc, "EncryptedData");
    let decrypted = decrypt_element(
        &mut doc,
        encrypted,
        &DecryptOptions::default().content_key(cek.clone()),
    )
    .unwrap();
    match decrypted {
        DecryptedElement::Element(node) => {
            assert_eq!(doc.local_name(node).unwrap(), "secret");
            assert_eq!(doc.descendant_text(node).unwrap(), "Hello");
        }
        other => panic!("expected element, got {other:?}"),
    }
    assert_eq!(doc.descendant_text(doc.root()).unwrap(), "okHello");
    assert_eq!(
        doc.descendant_text(find_element(&doc, "public")).unwrap(),
        "ok"
    );
}

#[test]
fn encrypt_element_document_root_and_namespaces() {
    let cek = vec![0x3cu8; 32];
    let mut doc = Document::parse(b"<secret>root text</secret>").unwrap();
    let root = doc.root();
    encrypt_element(
        &mut doc,
        root,
        &EncryptOptions::new().content_key(cek.clone()),
    )
    .unwrap();
    assert_eq!(doc.local_name(doc.root()).unwrap(), "EncryptedData");
    let encrypted_root = doc.root();
    let decrypted = decrypt_element(
        &mut doc,
        encrypted_root,
        &DecryptOptions::default().content_key(cek.clone()),
    )
    .unwrap();
    assert!(matches!(decrypted, DecryptedElement::Element(_)));
    assert_eq!(doc.local_name(doc.root()).unwrap(), "secret");
    assert_eq!(doc.descendant_text(doc.root()).unwrap(), "root text");

    // Namespace bindings inherited by the element are preserved through
    // inclusive C14N 1.0 and restored on decrypt.
    let mut doc =
        Document::parse(b"<doc xmlns:ns=\"urn:x\"><ns:secret a=\"1\">Hello</ns:secret></doc>")
            .unwrap();
    let secret = find_element(&doc, "secret");
    encrypt_element(
        &mut doc,
        secret,
        &EncryptOptions::new().content_key(cek.clone()),
    )
    .unwrap();
    assert!(!doc.to_xml().unwrap().contains("Hello"));
    let encrypted = find_element(&doc, "EncryptedData");
    let node = decrypt_element(
        &mut doc,
        encrypted,
        &DecryptOptions::default().content_key(cek.clone()),
    )
    .unwrap()
    .element()
    .unwrap();
    assert_eq!(doc.local_name(node).unwrap(), "secret");
    assert_eq!(doc.namespace_uri(node).unwrap().as_deref(), Some("urn:x"));
    assert_eq!(doc.descendant_text(node).unwrap(), "Hello");
    let attr = doc.attribute(node, "a").unwrap().map(|attr| attr.value);
    assert_eq!(attr.as_deref(), Some("1"));
}

#[test]
fn decrypt_element_content_type_and_document_decrypt() {
    let cek = vec![0x2au8; 32];
    let mut doc = Document::parse(b"<doc><value>old</value></doc>").unwrap();
    let value = find_element(&doc, "value");
    let model = encrypt(
        b"new content",
        &EncryptOptions::new()
            .content_key(cek.clone())
            .type_uri(ENC_CONTENT_TYPE),
    )
    .unwrap();
    let encrypted = build_data_element(&mut doc, &model).unwrap();
    doc.insert_before(value, encrypted).unwrap();
    doc.remove_node(value).unwrap();
    assert!(doc.to_xml().unwrap().contains("EncryptedData"));
    let result = decrypt_element(
        &mut doc,
        encrypted,
        &DecryptOptions::default().content_key(cek.clone()),
    )
    .unwrap();
    assert_eq!(result, DecryptedElement::Content(b"new content".to_vec()));
    assert_eq!(result.content(), Some(&b"new content"[..]));
    assert_eq!(doc.descendant_text(doc.root()).unwrap(), "new content");
    assert!(doc.to_xml().unwrap().contains("new content"));

    // Decrypting EncryptedData as Content at the root is refused.
    let xml = to_xml_data(&model).unwrap();
    let mut root_doc = Document::parse(xml.as_bytes()).unwrap();
    let encrypted_root = root_doc.root();
    let err = decrypt_element(
        &mut root_doc,
        encrypted_root,
        &DecryptOptions::default().content_key(cek),
    )
    .unwrap_err();
    assert!(
        matches!(err, EncryptionError::Encryption(ref m) if m.contains("root")),
        "{err}"
    );
}

#[test]
fn decrypt_document_and_parse_element_paths() {
    let cek = vec![0x55u8; 32];
    let model = encrypt(
        b"<payload>hidden</payload>",
        &EncryptOptions::new()
            .content_key(cek.clone())
            .type_uri(ENC_ELEMENT_TYPE),
    )
    .unwrap();
    let xml = to_xml_data(&model).unwrap();
    let doc = Document::parse(xml.as_bytes()).unwrap();
    assert_eq!(
        decrypt_document(&doc, &DecryptOptions::default().content_key(cek.clone())).unwrap(),
        b"<payload>hidden</payload>"
    );
    let node = find_element(&doc, "EncryptedData");
    let parsed = parse_element(&doc, node).unwrap();
    assert_eq!(parsed, model);
    assert_eq!(
        decrypt_model(&parsed, &DecryptOptions::default().content_key(cek)).unwrap(),
        b"<payload>hidden</payload>"
    );
}

#[test]
fn generic_serialize_and_to_xml_facade() {
    let cek = vec![0x66u8; 32];
    let model = encrypt(b"facade", &EncryptOptions::new().content_key(cek)).unwrap();
    let doc = serialize(&model).unwrap();
    assert_eq!(doc.local_name(doc.root()).unwrap(), "EncryptedData");
    assert_eq!(to_xml(&model).unwrap(), to_xml_data(&model).unwrap());
    let key = moxml::encryption::EncryptedKey {
        base: EncryptedType {
            encryption_method: Some(EncryptionMethod::new(AES256_GCM_URI)),
            cipher_value: Some(vec![1, 2, 3]),
            ..EncryptedType::default()
        },
        ..Default::default()
    };
    let key_doc = serialize(&key).unwrap();
    assert_eq!(key_doc.local_name(key_doc.root()).unwrap(), "EncryptedKey");
    assert_eq!(to_xml(&key).unwrap(), to_xml_key(&key).unwrap());
    // Empty ciphertext defaults: serializing EncryptedData without a
    // payload still produces a CipherValue element.
    let empty = EncryptedData::default();
    let xml = to_xml_data(&empty).unwrap();
    assert!(xml.contains("CipherData"), "{xml}");
    assert!(xml.contains("CipherValue"), "{xml}");
}
