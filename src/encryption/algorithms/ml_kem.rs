//! ML-KEM key transport (FIPS 203) per
//! `draft-eastlake-rfc9231bis-xmlsec-uris-12` section 3.6.9 and the
//! direct ML-KEM XML Encryption profile.
//!
//! In the direct profile the encapsulated shared secret is the content
//! encryption key (CEK): the `EncryptedKey` `CipherValue` is the KEM
//! ciphertext and the `EncryptedData` content is encrypted under the
//! 32-byte shared secret. Unlike RSA key transport there is no
//! separately chosen CEK to wrap.

use ml_kem::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use ml_kem::{Decapsulate, EncapsulationKey};
use rsa::rand_core::TryCryptoRng;

use crate::encryption::rng::random_bytes;
use crate::encryption::{
    EncryptionError, EncryptionResult, ML_KEM_1024_URI, ML_KEM_512_URI, ML_KEM_768_URI,
};
use crate::signature::Key;

/// ML-KEM parameter set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MlKemParam {
    /// ML-KEM-512 (NIST security category 1).
    MlKem512,
    /// ML-KEM-768 (NIST security category 3).
    MlKem768,
    /// ML-KEM-1024 (NIST security category 5).
    MlKem1024,
}

impl MlKemParam {
    /// All parameter sets.
    pub const ALL: [MlKemParam; 3] = [
        MlKemParam::MlKem512,
        MlKemParam::MlKem768,
        MlKemParam::MlKem1024,
    ];

    /// Provisionally assigned XML Encryption algorithm URI
    /// (draft -12).
    pub fn uri(self) -> &'static str {
        match self {
            MlKemParam::MlKem512 => ML_KEM_512_URI,
            MlKemParam::MlKem768 => ML_KEM_768_URI,
            MlKemParam::MlKem1024 => ML_KEM_1024_URI,
        }
    }

    /// Parameter set for an XML Encryption ML-KEM algorithm URI.
    pub fn from_uri(uri: &str) -> Option<MlKemParam> {
        match uri {
            ML_KEM_512_URI => Some(MlKemParam::MlKem512),
            ML_KEM_768_URI => Some(MlKemParam::MlKem768),
            ML_KEM_1024_URI => Some(MlKemParam::MlKem1024),
            _ => None,
        }
    }

    /// FIPS 203 algorithm name.
    pub fn openssl_name(self) -> &'static str {
        match self {
            MlKemParam::MlKem512 => "ML-KEM-512",
            MlKemParam::MlKem768 => "ML-KEM-768",
            MlKemParam::MlKem1024 => "ML-KEM-1024",
        }
    }

    /// FIPS 203 object identifier.
    pub fn oid(self) -> &'static str {
        match self {
            MlKemParam::MlKem512 => "2.16.840.1.101.3.4.4.1",
            MlKemParam::MlKem768 => "2.16.840.1.101.3.4.4.2",
            MlKemParam::MlKem1024 => "2.16.840.1.101.3.4.4.3",
        }
    }

    /// Parameter set for a FIPS 203 object identifier.
    pub fn from_oid(oid: &str) -> Option<MlKemParam> {
        MlKemParam::ALL.into_iter().find(|param| param.oid() == oid)
    }

    /// Encapsulation key length in bytes.
    pub fn public_key_bytes(self) -> usize {
        match self {
            MlKemParam::MlKem512 => 800,
            MlKemParam::MlKem768 => 1184,
            MlKemParam::MlKem1024 => 1568,
        }
    }

    /// KEM ciphertext length in bytes.
    pub fn ciphertext_bytes(self) -> usize {
        match self {
            MlKemParam::MlKem512 => 768,
            MlKemParam::MlKem768 => 1088,
            MlKemParam::MlKem1024 => 1568,
        }
    }

    /// Shared secret (CEK) length in bytes.
    pub fn shared_secret_bytes(self) -> usize {
        32
    }
}

/// ML-KEM parameter set of `key`, when `key` is an ML-KEM key.
pub fn param_for_key(key: &Key) -> Option<MlKemParam> {
    match key {
        Key::MlKem { param, .. } => Some(*param),
        _ => None,
    }
}

/// Algorithm URI of `key`, when `key` is an ML-KEM key.
pub fn uri_for_key(key: &Key) -> Option<&'static str> {
    param_for_key(key).map(MlKemParam::uri)
}

fn describe_key(key: &Key) -> String {
    match key {
        Key::Hmac(_) => "raw symmetric key".into(),
        Key::Rsa { .. } => "RSA key".into(),
        Key::Ecdsa(_) => "EC key".into(),
        Key::Dsa { .. } => "DSA key".into(),
        Key::Pq { .. } => "post-quantum signature key".into(),
        Key::MlKem { param, .. } => format!("OID {}", param.oid()),
    }
}

fn coerce_key<'a>(uri: &str, key: &'a Key) -> EncryptionResult<(MlKemParam, &'a Key)> {
    let expected = MlKemParam::from_uri(uri).ok_or_else(|| EncryptionError::UnknownAlgorithm {
        category: "key_transport".into(),
        uri: uri.to_string(),
    })?;
    match key {
        Key::MlKem { param, .. } if *param == expected => Ok((expected, key)),
        Key::MlKem { param, .. } => Err(EncryptionError::Key(format!(
            "{uri} requires {} (OID {}), got OID {}",
            expected.openssl_name(),
            expected.oid(),
            param.oid()
        ))),
        _ => Err(EncryptionError::Key(format!(
            "{uri} requires {} (OID {}), got OID nil ({})",
            expected.openssl_name(),
            expected.oid(),
            describe_key(key)
        ))),
    }
}

fn public_der(key: &Key) -> Option<&[u8]> {
    match key {
        Key::MlKem { public_der, .. } => public_der.as_deref(),
        _ => None,
    }
}

fn private_der(key: &Key) -> Option<&[u8]> {
    match key {
        Key::MlKem { private_der, .. } => private_der.as_deref(),
        _ => None,
    }
}

fn encap_key_for(param: MlKemParam, key: &Key) -> EncryptionResult<Vec<u8>> {
    if let Some(der) = public_der(key) {
        return Ok(der.to_vec());
    }
    if let Some(der) = private_der(key) {
        let public = match param {
            MlKemParam::MlKem512 => {
                let dk = ml_kem::DecapsulationKey::<ml_kem::MlKem512>::from_pkcs8_der(der)
                    .map_err(|err| {
                        EncryptionError::Key(format!("invalid ML-KEM private key: {err}"))
                    })?;
                dk.encapsulation_key()
                    .to_public_key_der()
                    .map_err(|err| EncryptionError::Key(format!("invalid ML-KEM key: {err}")))?
                    .as_bytes()
                    .to_vec()
            }
            MlKemParam::MlKem768 => {
                let dk = ml_kem::DecapsulationKey::<ml_kem::MlKem768>::from_pkcs8_der(der)
                    .map_err(|err| {
                        EncryptionError::Key(format!("invalid ML-KEM private key: {err}"))
                    })?;
                dk.encapsulation_key()
                    .to_public_key_der()
                    .map_err(|err| EncryptionError::Key(format!("invalid ML-KEM key: {err}")))?
                    .as_bytes()
                    .to_vec()
            }
            MlKemParam::MlKem1024 => {
                let dk = ml_kem::DecapsulationKey::<ml_kem::MlKem1024>::from_pkcs8_der(der)
                    .map_err(|err| {
                        EncryptionError::Key(format!("invalid ML-KEM private key: {err}"))
                    })?;
                dk.encapsulation_key()
                    .to_public_key_der()
                    .map_err(|err| EncryptionError::Key(format!("invalid ML-KEM key: {err}")))?
                    .as_bytes()
                    .to_vec()
            }
        };
        return Ok(public);
    }
    Err(EncryptionError::Key(
        "ML-KEM key has no public key material".into(),
    ))
}

/// Encapsulates a shared secret to `key` using `coins` as the
/// deterministic FIPS 203 encapsulation randomness.
///
/// Returns `(ciphertext, shared_secret)`.
pub fn encapsulate_deterministic(
    uri: &str,
    key: &Key,
    coins: &[u8; 32],
) -> EncryptionResult<(Vec<u8>, Vec<u8>)> {
    let (param, _) = coerce_key(uri, key)?;
    let public_der = encap_key_for(param, key)?;
    match param {
        MlKemParam::MlKem512 => {
            let ek = EncapsulationKey::<ml_kem::MlKem512>::from_public_key_der(&public_der)
                .map_err(|err| {
                    EncryptionError::Key(format!("invalid ML-KEM-512 public key: {err}"))
                })?;
            let (ct, secret) = ek.encapsulate_deterministic(&ml_kem::B32::from(*coins));
            Ok((
                ct.iter().copied().collect(),
                secret.iter().copied().collect(),
            ))
        }
        MlKemParam::MlKem768 => {
            let ek = EncapsulationKey::<ml_kem::MlKem768>::from_public_key_der(&public_der)
                .map_err(|err| {
                    EncryptionError::Key(format!("invalid ML-KEM-768 public key: {err}"))
                })?;
            let (ct, secret) = ek.encapsulate_deterministic(&ml_kem::B32::from(*coins));
            Ok((
                ct.iter().copied().collect(),
                secret.iter().copied().collect(),
            ))
        }
        MlKemParam::MlKem1024 => {
            let ek = EncapsulationKey::<ml_kem::MlKem1024>::from_public_key_der(&public_der)
                .map_err(|err| {
                    EncryptionError::Key(format!("invalid ML-KEM-1024 public key: {err}"))
                })?;
            let (ct, secret) = ek.encapsulate_deterministic(&ml_kem::B32::from(*coins));
            Ok((
                ct.iter().copied().collect(),
                secret.iter().copied().collect(),
            ))
        }
    }
}

/// Encapsulates a shared secret to `key`, drawing the FIPS 203
/// encapsulation randomness from `rng`.
///
/// Returns `(ciphertext, shared_secret)`.
pub fn encapsulate<R: TryCryptoRng + ?Sized>(
    uri: &str,
    key: &Key,
    rng: &mut R,
) -> EncryptionResult<(Vec<u8>, Vec<u8>)> {
    coerce_key(uri, key)?;
    let coins_vec = random_bytes(rng, 32)?;
    let coins: [u8; 32] = coins_vec.try_into().expect("32 bytes");
    encapsulate_deterministic(uri, key, &coins)
}

/// Decapsulates `ciphertext` with `key`'s ML-KEM private key and
/// returns the 32-byte shared secret.
pub fn decapsulate(uri: &str, ciphertext: &[u8], key: &Key) -> EncryptionResult<Vec<u8>> {
    let (param, _) = coerce_key(uri, key)?;
    let expected = param.ciphertext_bytes();
    if ciphertext.len() != expected {
        return Err(EncryptionError::Decryption(format!(
            "ML-KEM ciphertext must be {expected} bytes, got {}",
            ciphertext.len()
        )));
    }
    let Some(der) = private_der(key) else {
        return Err(EncryptionError::Key(
            "ML-KEM decapsulation requires the private key".into(),
        ));
    };
    match param {
        MlKemParam::MlKem512 => {
            let dk = ml_kem::DecapsulationKey::<ml_kem::MlKem512>::from_pkcs8_der(der).map_err(
                |err| EncryptionError::Key(format!("invalid ML-KEM-512 private key: {err}")),
            )?;
            let secret = dk.decapsulate_slice(ciphertext).map_err(|err| {
                EncryptionError::Decryption(format!("ML-KEM decapsulation failed: {err}"))
            })?;
            Ok(secret.iter().copied().collect())
        }
        MlKemParam::MlKem768 => {
            let dk = ml_kem::DecapsulationKey::<ml_kem::MlKem768>::from_pkcs8_der(der).map_err(
                |err| EncryptionError::Key(format!("invalid ML-KEM-768 private key: {err}")),
            )?;
            let secret = dk.decapsulate_slice(ciphertext).map_err(|err| {
                EncryptionError::Decryption(format!("ML-KEM decapsulation failed: {err}"))
            })?;
            Ok(secret.iter().copied().collect())
        }
        MlKemParam::MlKem1024 => {
            let dk = ml_kem::DecapsulationKey::<ml_kem::MlKem1024>::from_pkcs8_der(der).map_err(
                |err| EncryptionError::Key(format!("invalid ML-KEM-1024 private key: {err}")),
            )?;
            let secret = dk.decapsulate_slice(ciphertext).map_err(|err| {
                EncryptionError::Decryption(format!("ML-KEM decapsulation failed: {err}"))
            })?;
            Ok(secret.iter().copied().collect())
        }
    }
}

/// Builds an ML-KEM key pair from a 64-byte FIPS 203 seed
/// (`d || z`).
///
/// Returns `(private_key, public_key)`.
pub fn keypair_from_seed(param: MlKemParam, seed: &[u8; 64]) -> EncryptionResult<(Key, Key)> {
    let seed = ml_kem::Seed::from(*seed);
    let (private_der, public_der) = match param {
        MlKemParam::MlKem512 => {
            let dk = ml_kem::DecapsulationKey::<ml_kem::MlKem512>::from_seed(seed);
            let private_der = dk
                .to_pkcs8_der()
                .map_err(|err| EncryptionError::Key(format!("ML-KEM key encoding failed: {err}")))?
                .as_bytes()
                .to_vec();
            let public_der = dk
                .encapsulation_key()
                .to_public_key_der()
                .map_err(|err| EncryptionError::Key(format!("ML-KEM key encoding failed: {err}")))?
                .as_bytes()
                .to_vec();
            (private_der, public_der)
        }
        MlKemParam::MlKem768 => {
            let dk = ml_kem::DecapsulationKey::<ml_kem::MlKem768>::from_seed(seed);
            let private_der = dk
                .to_pkcs8_der()
                .map_err(|err| EncryptionError::Key(format!("ML-KEM key encoding failed: {err}")))?
                .as_bytes()
                .to_vec();
            let public_der = dk
                .encapsulation_key()
                .to_public_key_der()
                .map_err(|err| EncryptionError::Key(format!("ML-KEM key encoding failed: {err}")))?
                .as_bytes()
                .to_vec();
            (private_der, public_der)
        }
        MlKemParam::MlKem1024 => {
            let dk = ml_kem::DecapsulationKey::<ml_kem::MlKem1024>::from_seed(seed);
            let private_der = dk
                .to_pkcs8_der()
                .map_err(|err| EncryptionError::Key(format!("ML-KEM key encoding failed: {err}")))?
                .as_bytes()
                .to_vec();
            let public_der = dk
                .encapsulation_key()
                .to_public_key_der()
                .map_err(|err| EncryptionError::Key(format!("ML-KEM key encoding failed: {err}")))?
                .as_bytes()
                .to_vec();
            (private_der, public_der)
        }
    };
    Ok((
        Key::MlKem {
            param,
            public_der: Some(public_der.clone()),
            private_der: Some(private_der),
        },
        Key::MlKem {
            param,
            public_der: Some(public_der),
            private_der: None,
        },
    ))
}

/// Generates an ML-KEM key pair from a random 64-byte seed drawn from
/// `rng`.
pub fn keypair_from_rng<R: TryCryptoRng + ?Sized>(
    param: MlKemParam,
    rng: &mut R,
) -> EncryptionResult<(Key, Key)> {
    let seed_vec = random_bytes(rng, 64)?;
    let seed: [u8; 64] = seed_vec.try_into().expect("64 bytes");
    keypair_from_seed(param, &seed)
}

/// Tries to parse a PKCS#8 DER ML-KEM private key. Returns the
/// parameter set and, when derivable, the SPKI DER public key.
pub(crate) fn parse_private_der(der: &[u8]) -> Option<(MlKemParam, Option<Vec<u8>>)> {
    macro_rules! try_param {
        ($ty:ty, $param:expr) => {{
            if let Ok(dk) = ml_kem::DecapsulationKey::<$ty>::from_pkcs8_der(der) {
                let public_der = dk
                    .encapsulation_key()
                    .to_public_key_der()
                    .ok()
                    .map(|doc| doc.as_bytes().to_vec());
                return Some(($param, public_der));
            }
        }};
    }
    try_param!(ml_kem::MlKem512, MlKemParam::MlKem512);
    try_param!(ml_kem::MlKem768, MlKemParam::MlKem768);
    try_param!(ml_kem::MlKem1024, MlKemParam::MlKem1024);
    None
}

/// Tries to parse a SubjectPublicKeyInfo DER ML-KEM public key.
pub(crate) fn parse_public_der(der: &[u8]) -> Option<MlKemParam> {
    if ml_kem::EncapsulationKey::<ml_kem::MlKem512>::from_public_key_der(der).is_ok() {
        return Some(MlKemParam::MlKem512);
    }
    if ml_kem::EncapsulationKey::<ml_kem::MlKem768>::from_public_key_der(der).is_ok() {
        return Some(MlKemParam::MlKem768);
    }
    if ml_kem::EncapsulationKey::<ml_kem::MlKem1024>::from_public_key_der(der).is_ok() {
        return Some(MlKemParam::MlKem1024);
    }
    None
}
