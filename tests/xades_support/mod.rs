//! Real DER X.509 certificates, CRLs, OCSP responses and RFC 3161
//! `TimeStampToken`s for the XAdES integration tests. Everything is
//! generated with real RSA/P-256 keys; no mocks.

#![allow(dead_code)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use moxml::signature::xades::{X509Certificate, XadesResult};
use moxml::signature::{EcdsaCurve, Key};
use p256::pkcs8::EncodePublicKey as _;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use rsa::sha2::{Digest as RsaDigest, Sha256, Sha384, Sha512};
use rsa::{Pkcs1v15Sign, PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey};

pub const OID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
pub const OID_TST_INFO: &str = "1.2.840.113549.1.9.16.1.4";
pub const OID_CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
pub const OID_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";

// ---- DER encoding -------------------------------------------------------

pub fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let mut bytes = Vec::new();
        let mut remaining = len;
        while remaining > 0 {
            bytes.push((remaining & 0xff) as u8);
            remaining >>= 8;
        }
        bytes.reverse();
        out.push(0x80 | bytes.len() as u8);
        out.extend_from_slice(&bytes);
    }
    out.extend_from_slice(value);
    out
}

pub fn der_seq(parts: Vec<Vec<u8>>) -> Vec<u8> {
    let mut body = Vec::new();
    for part in parts {
        body.extend_from_slice(&part);
    }
    der_tlv(0x30, &body)
}

pub fn der_set(parts: Vec<Vec<u8>>) -> Vec<u8> {
    let mut body = Vec::new();
    for part in parts {
        body.extend_from_slice(&part);
    }
    der_tlv(0x31, &body)
}

pub fn der_int(value: u64) -> Vec<u8> {
    let mut bytes = value.to_be_bytes().to_vec();
    while bytes.len() > 1 && bytes[0] == 0 {
        bytes.remove(0);
    }
    if bytes[0] & 0x80 != 0 {
        bytes.insert(0, 0);
    }
    der_tlv(0x02, &bytes)
}

pub fn der_oid(dotted: &str) -> Vec<u8> {
    let parts: Vec<u64> = dotted.split('.').map(|p| p.parse().unwrap()).collect();
    let mut body = Vec::new();
    encode_base128(parts[0] * 40 + parts[1], &mut body);
    for part in &parts[2..] {
        encode_base128(*part, &mut body);
    }
    der_tlv(0x06, &body)
}

fn encode_base128(mut value: u64, out: &mut Vec<u8>) {
    let mut chunks = vec![(value & 0x7f) as u8];
    value >>= 7;
    while value > 0 {
        chunks.push(((value & 0x7f) as u8) | 0x80);
        value >>= 7;
    }
    chunks.reverse();
    out.extend_from_slice(&chunks);
}

pub fn der_null() -> Vec<u8> {
    vec![0x05, 0x00]
}

pub fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut value = vec![0u8];
    value.extend_from_slice(bytes);
    der_tlv(0x03, &value)
}

pub fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn name(cn: &str) -> Vec<u8> {
    let atv = der_seq(vec![der_oid("2.5.4.3"), der_tlv(0x0C, cn.as_bytes())]);
    der_seq(vec![der_set(vec![atv])])
}

fn ecdsa_der_from_raw(raw: &[u8]) -> Vec<u8> {
    let half = raw.len() / 2;
    let int_from = |bytes: &[u8]| -> Vec<u8> {
        let mut start = 0;
        while start + 1 < bytes.len() && bytes[start] == 0 {
            start += 1;
        }
        let mut value = bytes[start..].to_vec();
        if value.is_empty() {
            value.push(0);
        }
        if value[0] & 0x80 != 0 {
            value.insert(0, 0);
        }
        der_tlv(0x02, &value)
    };
    der_seq(vec![int_from(&raw[..half]), int_from(&raw[half..])])
}

// ---- keys ---------------------------------------------------------------

pub struct ThreadRng10(rand::rngs::ThreadRng);

impl rsa::rand_core::TryRng for ThreadRng10 {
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

impl rsa::rand_core::TryCryptoRng for ThreadRng10 {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Digest {
    Sha256,
    Sha384,
    Sha512,
}

impl Digest {
    fn oid(self) -> &'static str {
        match self {
            Digest::Sha256 => "2.16.840.1.101.3.4.2.1",
            Digest::Sha384 => "2.16.840.1.101.3.4.2.2",
            Digest::Sha512 => "2.16.840.1.101.3.4.2.3",
        }
    }

    fn rsa_oid(self) -> &'static str {
        match self {
            Digest::Sha256 => "1.2.840.113549.1.1.11",
            Digest::Sha384 => "1.2.840.113549.1.1.12",
            Digest::Sha512 => "1.2.840.113549.1.1.13",
        }
    }

    fn ecdsa_oid(self) -> &'static str {
        match self {
            Digest::Sha256 => "1.2.840.10045.4.3.2",
            Digest::Sha384 => "1.2.840.10045.4.3.3",
            Digest::Sha512 => "1.2.840.10045.4.3.4",
        }
    }

    fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            Digest::Sha256 => Sha256::digest(data).to_vec(),
            Digest::Sha384 => Sha384::digest(data).to_vec(),
            Digest::Sha512 => Sha512::digest(data).to_vec(),
        }
    }
}

#[derive(Clone)]
pub enum TestKey {
    Rsa { pkcs8: Vec<u8>, spki: Vec<u8> },
    P256 { scalar: Vec<u8>, spki: Vec<u8> },
}

impl TestKey {
    pub fn rsa() -> TestKey {
        let mut rng = ThreadRng10(rand::thread_rng());
        let private = RsaPrivateKey::new(&mut rng, 1024).expect("RSA keygen");
        let public = RsaPublicKey::from(&private);
        TestKey::Rsa {
            pkcs8: private.to_pkcs8_der().unwrap().as_bytes().to_vec(),
            spki: public.to_public_key_der().unwrap().as_bytes().to_vec(),
        }
    }

    pub fn p256() -> TestKey {
        loop {
            let mut scalar = vec![0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut scalar);
            let Ok(secret) = p256::SecretKey::from_slice(&scalar) else {
                continue;
            };
            let public = secret.public_key();
            let spki = public.to_public_key_der().unwrap().as_bytes().to_vec();
            return TestKey::P256 { scalar, spki };
        }
    }

    pub fn spki(&self) -> &[u8] {
        match self {
            TestKey::Rsa { spki, .. } | TestKey::P256 { spki, .. } => spki,
        }
    }

    pub fn signing_key(&self) -> Key {
        match self {
            TestKey::Rsa { pkcs8, .. } => Key::rsa_private_der(pkcs8).unwrap(),
            TestKey::P256 { scalar, .. } => {
                Key::ecdsa_private_bytes(EcdsaCurve::P256, scalar).unwrap()
            }
        }
    }

    pub fn public_key(&self) -> Key {
        match self {
            TestKey::Rsa { spki, .. } => Key::rsa_public_der(spki).unwrap(),
            TestKey::P256 { spki, .. } => Key::ecdsa_public_der(EcdsaCurve::P256, spki).unwrap(),
        }
    }

    pub fn sign_digest(&self, digest: Digest, data: &[u8]) -> Vec<u8> {
        match self {
            TestKey::Rsa { pkcs8, .. } => {
                let private = RsaPrivateKey::from_pkcs8_der(pkcs8).unwrap();
                match digest {
                    Digest::Sha256 => private
                        .sign(Pkcs1v15Sign::new::<Sha256>(), &Sha256::digest(data))
                        .unwrap(),
                    Digest::Sha384 => private
                        .sign(Pkcs1v15Sign::new::<Sha384>(), &Sha384::digest(data))
                        .unwrap(),
                    Digest::Sha512 => private
                        .sign(Pkcs1v15Sign::new::<Sha512>(), &Sha512::digest(data))
                        .unwrap(),
                }
            }
            TestKey::P256 { scalar, .. } => {
                use p256::ecdsa::signature::Signer;
                let signing = p256::ecdsa::SigningKey::from_slice(scalar).unwrap();
                let signature: p256::ecdsa::Signature = signing.sign(data);
                let raw: Vec<u8> = signature.to_bytes().iter().copied().collect();
                ecdsa_der_from_raw(&raw)
            }
        }
    }

    pub fn sign_sha256(&self, data: &[u8]) -> Vec<u8> {
        self.sign_digest(Digest::Sha256, data)
    }

    pub fn signature_der_for(&self, digest: Digest) -> Vec<u8> {
        match self {
            TestKey::Rsa { .. } => der_seq(vec![der_oid(digest.rsa_oid()), der_null()]),
            TestKey::P256 { .. } => der_seq(vec![der_oid(digest.ecdsa_oid())]),
        }
    }

    pub fn signature_oid_for(&self, digest: Digest) -> &'static str {
        match self {
            TestKey::Rsa { .. } => digest.rsa_oid(),
            TestKey::P256 { .. } => digest.ecdsa_oid(),
        }
    }
}

// ---- certificates, CRL, OCSP -------------------------------------------

#[derive(Clone)]
pub struct TestCert {
    pub der: Vec<u8>,
    pub serial: u64,
    pub issuer_der: Vec<u8>,
    pub subject_der: Vec<u8>,
    pub spki: Vec<u8>,
    pub ski: Vec<u8>,
}

impl TestCert {
    pub fn x509(&self) -> X509Certificate {
        X509Certificate::from_der(&self.der).expect("test certificate parses")
    }

    pub fn pem(&self) -> String {
        let encoded = B64.encode(&self.der);
        let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in encoded.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        out.push_str("-----END CERTIFICATE-----\n");
        out
    }
}

fn extension(oid: &str, critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut parts = vec![der_oid(oid)];
    if critical {
        parts.push(der_tlv(0x01, &[0xff]));
    }
    parts.push(der_octet_string(value_der));
    der_seq(parts)
}

pub fn make_cert(
    key: &TestKey,
    subject_cn: &str,
    serial: u64,
    issuer: Option<(&TestCert, &TestKey)>,
    is_ca: bool,
    tsa: bool,
) -> TestCert {
    let subject_der = name(subject_cn);
    let (issuer_der, signer_key) = match issuer {
        Some((issuer_cert, issuer_key)) => (issuer_cert.subject_der.clone(), issuer_key),
        None => (subject_der.clone(), key),
    };
    let spki = key.spki().to_vec();
    let ski = Sha256::digest(&spki)[..20].to_vec();
    let basic_constraints = if is_ca {
        der_seq(vec![der_tlv(0x01, &[0xff])])
    } else {
        der_seq(Vec::new())
    };
    let mut extensions = vec![
        extension("2.5.29.19", true, &basic_constraints),
        extension("2.5.29.14", false, &der_octet_string(&ski)),
    ];
    if tsa {
        let eku = der_seq(vec![der_oid("1.3.6.1.5.5.7.3.8")]);
        extensions.push(extension("2.5.29.37", false, &eku));
    }
    let extensions_wrapper = der_tlv(0xA3, &der_seq(extensions));
    let signature_algorithm = signer_key.signature_der_for(Digest::Sha256);
    let tbs = der_seq(vec![
        der_tlv(0xA0, &der_int(2)),
        der_int(serial),
        signature_algorithm.clone(),
        issuer_der.clone(),
        der_seq(vec![
            der_tlv(0x17, b"260101000000Z"),
            der_tlv(0x17, b"360101000000Z"),
        ]),
        subject_der.clone(),
        spki.clone(),
        extensions_wrapper,
    ]);
    let signature = signer_key.sign_sha256(&tbs);
    let der = der_seq(vec![tbs, signature_algorithm, der_bit_string(&signature)]);
    TestCert {
        der,
        serial,
        issuer_der,
        subject_der,
        spki,
        ski,
    }
}

pub fn make_crl(issuer_cert: &TestCert, issuer_key: &TestKey) -> Vec<u8> {
    let signature_algorithm = issuer_key.signature_der_for(Digest::Sha256);
    let tbs = der_seq(vec![
        der_int(1),
        signature_algorithm.clone(),
        issuer_cert.subject_der.clone(),
        der_tlv(0x17, b"260101000000Z"),
        der_tlv(0x17, b"360101000000Z"),
    ]);
    let signature = issuer_key.sign_sha256(&tbs);
    der_seq(vec![tbs, signature_algorithm, der_bit_string(&signature)])
}

pub fn ocsp_response() -> Vec<u8> {
    let response_bytes = der_seq(vec![
        der_oid("1.3.6.1.5.5.7.48.1.1"),
        der_octet_string(b"moxml-test-ocsp-response"),
    ]);
    der_seq(vec![der_tlv(0x0A, &[0x00]), der_tlv(0xA0, &response_bytes)])
}

// ---- RFC 3161 TimeStampToken -------------------------------------------

#[derive(Clone)]
pub struct TokenSpec {
    pub digest: Digest,
    pub policy: String,
    pub serial: u64,
    /// GeneralizedTime wire form, e.g. `20261230120000Z`.
    pub gen_time: String,
    pub corrupt_signature: bool,
}

impl Default for TokenSpec {
    fn default() -> TokenSpec {
        TokenSpec {
            digest: Digest::Sha256,
            policy: "1.2.3.4.1".into(),
            serial: 1,
            gen_time: "20261230120000Z".into(),
            corrupt_signature: false,
        }
    }
}

pub fn token_for(data: &[u8], tsa_key: &TestKey, tsa_cert: &TestCert, spec: &TokenSpec) -> Vec<u8> {
    let imprint = der_seq(vec![
        der_seq(vec![der_oid(spec.digest.oid()), der_null()]),
        der_octet_string(&spec.digest.hash(data)),
    ]);
    let tst_info = der_seq(vec![
        der_int(1),
        der_oid(&spec.policy),
        imprint,
        der_int(spec.serial),
        der_tlv(0x18, spec.gen_time.as_bytes()),
    ]);
    let content_digest = spec.digest.hash(&tst_info);
    let content_type_attr = der_seq(vec![
        der_oid(OID_CONTENT_TYPE),
        der_set(vec![der_oid(OID_TST_INFO)]),
    ]);
    let message_digest_attr = der_seq(vec![
        der_oid(OID_MESSAGE_DIGEST),
        der_set(vec![der_octet_string(&content_digest)]),
    ]);
    let mut attrs_body = content_type_attr;
    attrs_body.extend_from_slice(&message_digest_attr);
    let attrs_set = der_tlv(0x31, &attrs_body);
    let mut signature = tsa_key.sign_digest(spec.digest, &attrs_set);
    if spec.corrupt_signature {
        if let Some(last) = signature.last_mut() {
            *last ^= 0xff;
        }
    }
    let attrs_implicit = der_tlv(0xA0, &attrs_body);
    let signer_identifier = der_seq(vec![tsa_cert.issuer_der.clone(), der_int(tsa_cert.serial)]);
    let digest_algorithm = der_seq(vec![der_oid(spec.digest.oid()), der_null()]);
    let signature_algorithm = tsa_key.signature_der_for(spec.digest);
    let signer_info = der_seq(vec![
        der_int(1),
        signer_identifier,
        digest_algorithm,
        attrs_implicit,
        signature_algorithm,
        der_octet_string(&signature),
    ]);
    let encap = der_seq(vec![
        der_oid(OID_TST_INFO),
        der_tlv(0xA0, &der_octet_string(&tst_info)),
    ]);
    let digest_algorithms = der_set(vec![der_seq(vec![der_oid(spec.digest.oid()), der_null()])]);
    let signed_data = der_seq(vec![
        der_int(3),
        digest_algorithms,
        encap,
        der_tlv(0xA0, &tsa_cert.der),
        der_set(vec![signer_info]),
    ]);
    der_seq(vec![der_oid(OID_SIGNED_DATA), der_tlv(0xA0, &signed_data)])
}

// ---- shared fixtures ----------------------------------------------------

pub struct Fixtures {
    pub leaf_key: TestKey,
    pub root_key: TestKey,
    pub tsa_key: TestKey,
    pub leaf_cert: TestCert,
    pub root_cert: TestCert,
    pub tsa_cert: TestCert,
    pub crl: Vec<u8>,
    pub ocsp: Vec<u8>,
    pub document_xml: &'static str,
}

fn build_fixtures() -> Fixtures {
    let leaf_key = TestKey::rsa();
    let root_key = TestKey::rsa();
    let tsa_key = TestKey::rsa();
    let root_cert = make_cert(&root_key, "Test Root CA", 1, None, true, false);
    let leaf_cert = make_cert(
        &leaf_key,
        "Test Signer",
        2,
        Some((&root_cert, &root_key)),
        false,
        false,
    );
    let tsa_cert = make_cert(&tsa_key, "Test TSA", 42, None, false, true);
    let crl = make_crl(&root_cert, &root_key);
    let ocsp = ocsp_response();
    Fixtures {
        leaf_key,
        root_key,
        tsa_key,
        leaf_cert,
        root_cert,
        tsa_cert,
        crl,
        ocsp,
        document_xml: "<doc><greeting>Hello, World!</greeting></doc>",
    }
}

pub fn fixtures() -> &'static Fixtures {
    static FIXTURES: OnceLock<Fixtures> = OnceLock::new();
    FIXTURES.get_or_init(build_fixtures)
}

pub fn tsa_provider(start: u64) -> impl FnMut(&[u8]) -> XadesResult<Vec<u8>> {
    let fx = fixtures();
    let key = fx.tsa_key.clone();
    let cert = fx.tsa_cert.clone();
    let serial = Arc::new(AtomicU64::new(start));
    move |data: &[u8]| {
        let next = serial.fetch_add(1, Ordering::Relaxed) + 1;
        let spec = TokenSpec {
            serial: next,
            ..TokenSpec::default()
        };
        Ok(token_for(data, &key, &cert, &spec))
    }
}

pub fn b64(bytes: &[u8]) -> String {
    B64.encode(bytes)
}
