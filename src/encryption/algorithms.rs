//! XML Encryption 1.1 algorithm implementations.
//!
//! * RSA key transport (RSAES-OAEP, RSAES-PKCS1-v1_5) over `rsa` 0.10;
//! * AES-GCM and AES-CBC content ciphers ([`aes_gcm`], [`aes_cbc`]);
//! * AES KeyWrap (RFC 3394) ([`aes_key_wrap`]);
//! * ECDH-ES key agreement ([`ecdh_es`]) with ConcatKDF ([`concat_kdf`]);
//! * direct ML-KEM key transport ([`ml_kem`]).
//!
//! The top-level `wrap_key` / `unwrap_key` helpers cover the raw key
//! transport/wrap operations; content encryption lives in
//! [`encrypt_content`] / [`decrypt_content`] and the `EncryptedData`
//! facade in the parent module.

pub mod aes_cbc;
pub mod aes_gcm;
pub mod aes_key_wrap;
pub mod concat_kdf;
pub mod ecdh_es;
pub mod ml_kem;

use rsa::oaep::{DecryptingKey, EncryptingKey};
use rsa::rand_core::{TryCryptoRng, TryRng};
use rsa::sha2::digest::{Digest, FixedOutputReset};
use rsa::traits::{Decryptor, RandomizedEncryptor};
use rsa::{PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey};

use crate::signature::Key;

use super::model::EncryptionMethod;
use super::rng::OsRng;
use super::{
    EncryptionError, EncryptionResult, CONCAT_KDF_URI, ECDH_ES_URI, KW_AES128_URI, KW_AES192_URI,
    KW_AES256_URI, MGF1_SHA1_URI, MGF1_SHA224_URI, MGF1_SHA256_URI, MGF1_SHA384_URI,
    MGF1_SHA512_URI, ML_KEM_1024_URI, ML_KEM_512_URI, ML_KEM_768_URI, RSA_OAEP_MGF1P_URI,
    RSA_OAEP_URI, RSA_PKCS1_URI, SHA1_URI, SHA224_URI, SHA256_URI, SHA384_URI, SHA3_256_URI,
    SHA3_512_URI, SHA512_URI,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DigestKind {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Sha3_256,
    Sha3_512,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MgfKind {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

struct ResolvedOaep {
    digest: DigestKind,
    mgf: MgfKind,
    label: Option<Vec<u8>>,
}

fn parse_digest(uri: &str) -> EncryptionResult<DigestKind> {
    Ok(match uri {
        SHA1_URI => DigestKind::Sha1,
        SHA224_URI => DigestKind::Sha224,
        SHA256_URI => DigestKind::Sha256,
        SHA384_URI | "http://www.w3.org/2001/04/xmlenc#sha384" => DigestKind::Sha384,
        SHA512_URI => DigestKind::Sha512,
        SHA3_256_URI => DigestKind::Sha3_256,
        SHA3_512_URI => DigestKind::Sha3_512,
        other => {
            return Err(EncryptionError::UnknownAlgorithm {
                category: "digest".into(),
                uri: other.to_string(),
            })
        }
    })
}

fn parse_mgf(uri: &str) -> EncryptionResult<MgfKind> {
    Ok(match uri {
        MGF1_SHA1_URI => MgfKind::Sha1,
        MGF1_SHA224_URI => MgfKind::Sha224,
        MGF1_SHA256_URI => MgfKind::Sha256,
        MGF1_SHA384_URI => MgfKind::Sha384,
        MGF1_SHA512_URI => MgfKind::Sha512,
        other => {
            return Err(EncryptionError::UnknownAlgorithm {
                category: "mgf".into(),
                uri: other.to_string(),
            })
        }
    })
}

fn resolve_oaep(method: &EncryptionMethod) -> EncryptionResult<ResolvedOaep> {
    let digest = match method.digest_method.as_deref() {
        Some(uri) => parse_digest(uri)?,
        None => DigestKind::Sha1,
    };
    // rsa-oaep-mgf1p fixes MGF1-SHA1; rsa-oaep reads xenc11:MGF and
    // defaults to MGF1-SHA1.
    let mgf = if method.algorithm == RSA_OAEP_MGF1P_URI {
        MgfKind::Sha1
    } else {
        match method.mgf_algorithm.as_deref() {
            Some(uri) => parse_mgf(uri)?,
            None => MgfKind::Sha1,
        }
    };
    let label = method
        .oaep_params
        .as_ref()
        .filter(|label| !label.is_empty())
        .cloned();
    Ok(ResolvedOaep { digest, mgf, label })
}

fn rsa_public<'a>(key: &'a Key, algorithm: &str) -> EncryptionResult<&'a RsaPublicKey> {
    key.rsa_public()
        .ok_or_else(|| EncryptionError::Key(format!("{algorithm} requires an RSA key")))
}

fn rsa_private<'a>(key: &'a Key, algorithm: &str) -> EncryptionResult<&'a RsaPrivateKey> {
    key.rsa_private().ok_or_else(|| {
        if key.rsa_public().is_some() {
            EncryptionError::Key(format!("{algorithm} decryption requires the private key"))
        } else {
            EncryptionError::Key(format!("{algorithm} requires an RSA key"))
        }
    })
}

#[derive(Debug)]
struct RngError(String);

impl std::fmt::Display for RngError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RngError {}

struct CallbackRng<'a> {
    fill: &'a mut dyn FnMut(&mut [u8]) -> std::result::Result<(), RngError>,
}

impl TryRng for CallbackRng<'_> {
    type Error = RngError;

    fn try_next_u32(&mut self) -> std::result::Result<u32, RngError> {
        let mut bytes = [0u8; 4];
        (self.fill)(&mut bytes)?;
        Ok(u32::from_ne_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> std::result::Result<u64, RngError> {
        let mut bytes = [0u8; 8];
        (self.fill)(&mut bytes)?;
        Ok(u64::from_ne_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> std::result::Result<(), RngError> {
        (self.fill)(dst)
    }
}

impl TryCryptoRng for CallbackRng<'_> {}

fn oaep_encrypt_rng<D, M>(
    public: &RsaPublicKey,
    label: Option<&[u8]>,
    data: &[u8],
    rng: &mut CallbackRng<'_>,
) -> EncryptionResult<Vec<u8>>
where
    D: Digest + FixedOutputReset,
    M: Digest + FixedOutputReset,
{
    let encrypting = match label {
        Some(label) if !label.is_empty() => {
            EncryptingKey::<D, M>::new_with_label(public.clone(), label.to_vec())
        }
        _ => EncryptingKey::<D, M>::new(public.clone()),
    };
    encrypting
        .encrypt_with_rng(rng, data)
        .map_err(|err| EncryptionError::Encryption(format!("RSA-OAEP encryption failed: {err}")))
}

fn oaep_decrypt<D, M>(
    private: &RsaPrivateKey,
    label: Option<&[u8]>,
    ciphertext: &[u8],
) -> EncryptionResult<Vec<u8>>
where
    D: Digest + FixedOutputReset,
    M: Digest + FixedOutputReset,
{
    let decrypting = match label {
        Some(label) if !label.is_empty() => {
            DecryptingKey::<D, M>::new_with_label(private.clone(), label.to_vec())
        }
        _ => DecryptingKey::<D, M>::new(private.clone()),
    };
    decrypting
        .decrypt(ciphertext)
        .map_err(|err| EncryptionError::Decryption(format!("RSA-OAEP decryption failed: {err}")))
}

macro_rules! pair_arms {
    ($d:ty, $mgf:expr, $call:ident, $($arg:expr),*) => {
        match $mgf {
            MgfKind::Sha1 => $call::<$d, rsa_sha1::Sha1>($($arg),*),
            MgfKind::Sha224 => $call::<$d, rsa::sha2::Sha224>($($arg),*),
            MgfKind::Sha256 => $call::<$d, rsa::sha2::Sha256>($($arg),*),
            MgfKind::Sha384 => $call::<$d, rsa::sha2::Sha384>($($arg),*),
            MgfKind::Sha512 => $call::<$d, rsa::sha2::Sha512>($($arg),*),
        }
    };
}

macro_rules! with_pair {
    ($digest:expr, $mgf:expr, $call:ident, $($arg:expr),*) => {
        match $digest {
            DigestKind::Sha1 => pair_arms!(rsa_sha1::Sha1, $mgf, $call, $($arg),*),
            DigestKind::Sha224 => pair_arms!(rsa::sha2::Sha224, $mgf, $call, $($arg),*),
            DigestKind::Sha256 => pair_arms!(rsa::sha2::Sha256, $mgf, $call, $($arg),*),
            DigestKind::Sha384 => pair_arms!(rsa::sha2::Sha384, $mgf, $call, $($arg),*),
            DigestKind::Sha512 => pair_arms!(rsa::sha2::Sha512, $mgf, $call, $($arg),*),
            DigestKind::Sha3_256 => pair_arms!(sha3::Sha3_256, $mgf, $call, $($arg),*),
            DigestKind::Sha3_512 => pair_arms!(sha3::Sha3_512, $mgf, $call, $($arg),*),
        }
    };
}

fn describe_key(key: &Key) -> &'static str {
    match key {
        Key::Hmac(_) => "raw symmetric key",
        Key::Rsa { .. } => "RSA key",
        Key::Ecdsa(_) => "EC key",
        Key::Dsa { .. } => "DSA key",
        Key::Pq { .. } => "post-quantum signature key",
        Key::MlKem { .. } => "ML-KEM key",
    }
}

/// Wraps `content_key` with the key transport or key wrap algorithm
/// described by `method`, drawing randomness from the OS RNG.
///
/// * RSA-OAEP / RSAES-PKCS1-v1_5 wrap with an RSA key (every digest,
///   MGF1 and label combination is available);
/// * AES KeyWrap wraps with a raw symmetric KEK carried in
///   [`Key::Hmac`];
/// * ML-KEM is a direct key transport (`wrap_key` returns an error;
///   use [`super::encrypt`] / [`super::encrypt_key_with_options`]).
pub fn wrap_key(
    content_key: &[u8],
    method: &EncryptionMethod,
    key: &Key,
) -> EncryptionResult<Vec<u8>> {
    let mut rng = OsRng;
    wrap_key_with_rng(content_key, method, key, &mut rng)
}

/// [`wrap_key`] with a caller-supplied RNG.
pub fn wrap_key_with_rng<R: TryCryptoRng + ?Sized>(
    content_key: &[u8],
    method: &EncryptionMethod,
    key: &Key,
    rng: &mut R,
) -> EncryptionResult<Vec<u8>> {
    match method.algorithm.as_str() {
        RSA_PKCS1_URI => {
            let public = rsa_public(key, "RSA-PKCS1")?;
            public
                .pkcs1v15_encrypt_with_rng(rng, content_key)
                .map_err(|err| {
                    EncryptionError::Encryption(format!("RSA-PKCS1 encryption failed: {err}"))
                })
        }
        RSA_OAEP_MGF1P_URI | RSA_OAEP_URI => {
            let public = rsa_public(key, "RSA-OAEP")?;
            let resolved = resolve_oaep(method)?;
            let mut fill = |dest: &mut [u8]| {
                rng.try_fill_bytes(dest)
                    .map_err(|err| RngError(err.to_string()))
            };
            let mut adapter = CallbackRng { fill: &mut fill };
            with_pair!(
                resolved.digest,
                resolved.mgf,
                oaep_encrypt_rng,
                public,
                resolved.label.as_deref(),
                content_key,
                &mut adapter
            )
        }
        KW_AES128_URI | KW_AES192_URI | KW_AES256_URI => {
            let Key::Hmac(kek) = key else {
                return Err(EncryptionError::Key(format!(
                    "{} requires a raw symmetric KEK (Key::hmac(kek)), got {}",
                    method.algorithm,
                    describe_key(key)
                )));
            };
            aes_key_wrap::wrap(&method.algorithm, content_key, kek)
        }
        ML_KEM_512_URI | ML_KEM_768_URI | ML_KEM_1024_URI => Err(EncryptionError::Encryption(
            "ML-KEM uses direct key transport: the shared secret is the content encryption \
             key; use encrypt / EncryptOptions with an ML-KEM key"
                .into(),
        )),
        ECDH_ES_URI | CONCAT_KDF_URI => Err(EncryptionError::Encryption(format!(
            "{} is a key agreement algorithm and needs an AgreementMethod; \
             use encrypt_key or encrypt with an EC key",
            method.algorithm
        ))),
        algorithm => Err(EncryptionError::UnknownAlgorithm {
            category: "key_transport".into(),
            uri: algorithm.to_string(),
        }),
    }
}

/// Unwraps a wrapped content key with the key transport or key wrap
/// algorithm described by `method`.
///
/// * RSA-OAEP / RSAES-PKCS1-v1_5 unwrap with an RSA private key;
/// * AES KeyWrap unwraps with a raw symmetric KEK in [`Key::Hmac`];
/// * ML-KEM decapsulates with an ML-KEM private key and returns the
///   32-byte shared secret (the CEK for direct ML-KEM transport).
pub fn unwrap_key(
    ciphertext: &[u8],
    method: &EncryptionMethod,
    key: &Key,
) -> EncryptionResult<Vec<u8>> {
    match method.algorithm.as_str() {
        RSA_PKCS1_URI => {
            let private = rsa_private(key, "RSA-PKCS1")?;
            private.pkcs1v15_decrypt(ciphertext).map_err(|err| {
                EncryptionError::Decryption(format!("RSA-PKCS1 decryption failed: {err}"))
            })
        }
        RSA_OAEP_MGF1P_URI | RSA_OAEP_URI => {
            let private = rsa_private(key, "RSA-OAEP")?;
            let resolved = resolve_oaep(method)?;
            with_pair!(
                resolved.digest,
                resolved.mgf,
                oaep_decrypt,
                private,
                resolved.label.as_deref(),
                ciphertext
            )
        }
        KW_AES128_URI | KW_AES192_URI | KW_AES256_URI => {
            let Key::Hmac(kek) = key else {
                return Err(EncryptionError::Key(format!(
                    "{} requires a raw symmetric KEK (Key::hmac(kek)), got {}",
                    method.algorithm,
                    describe_key(key)
                )));
            };
            aes_key_wrap::unwrap(&method.algorithm, ciphertext, kek)
        }
        ML_KEM_512_URI | ML_KEM_768_URI | ML_KEM_1024_URI => {
            ml_kem::decapsulate(&method.algorithm, ciphertext, key)
        }
        ECDH_ES_URI | CONCAT_KDF_URI => Err(EncryptionError::Decryption(format!(
            "{} is a key agreement algorithm and needs an AgreementMethod; \
             use decrypt_key or decrypt with an EC key",
            method.algorithm
        ))),
        algorithm => Err(EncryptionError::UnknownAlgorithm {
            category: "key_transport".into(),
            uri: algorithm.to_string(),
        }),
    }
}

/// Key size in bytes implied by a content cipher URI (AES-GCM or
/// AES-CBC).
pub fn content_key_bytes(uri: &str) -> Option<usize> {
    aes_gcm::key_bytes(uri).or_else(|| aes_cbc::key_bytes(uri))
}

/// Default AES KeyWrap URI for a content key of `key_bytes` bytes.
pub fn default_key_wrap_uri(key_bytes: usize) -> Option<&'static str> {
    match key_bytes {
        16 => Some(KW_AES128_URI),
        24 => Some(KW_AES192_URI),
        32 => Some(KW_AES256_URI),
        _ => None,
    }
}

/// Encrypts `plaintext` with a content cipher URI, drawing randomness
/// from the OS RNG.
pub fn encrypt_content(uri: &str, plaintext: &[u8], key: &[u8]) -> EncryptionResult<Vec<u8>> {
    let mut rng = OsRng;
    encrypt_content_with_rng(uri, plaintext, key, &mut rng)
}

/// Encrypts `plaintext` with a content cipher URI, drawing randomness
/// from `rng`.
pub fn encrypt_content_with_rng<R: TryCryptoRng + ?Sized>(
    uri: &str,
    plaintext: &[u8],
    key: &[u8],
    rng: &mut R,
) -> EncryptionResult<Vec<u8>> {
    if aes_gcm::key_bytes(uri).is_some() {
        aes_gcm::encrypt_with_rng(uri, plaintext, key, rng)
    } else if aes_cbc::key_bytes(uri).is_some() {
        aes_cbc::encrypt_with_rng(uri, plaintext, key, rng)
    } else {
        Err(EncryptionError::UnknownAlgorithm {
            category: "content_cipher".into(),
            uri: uri.to_string(),
        })
    }
}

/// Decrypts `ciphertext` with a content cipher URI.
pub fn decrypt_content(uri: &str, ciphertext: &[u8], key: &[u8]) -> EncryptionResult<Vec<u8>> {
    if aes_gcm::key_bytes(uri).is_some() {
        aes_gcm::decrypt(uri, ciphertext, key)
    } else if aes_cbc::key_bytes(uri).is_some() {
        aes_cbc::decrypt(uri, ciphertext, key)
    } else {
        Err(EncryptionError::UnknownAlgorithm {
            category: "content_cipher".into(),
            uri: uri.to_string(),
        })
    }
}
