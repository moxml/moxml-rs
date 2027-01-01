//! XML Encryption 1.1 key transport algorithms over the existing `rsa`
//! 0.10 dependency (RSA-OAEP and RSAES-PKCS1-v1_5). AES/ECDH/ML-KEM
//! arms report a typed unsupported error (owner-gated dependencies).

use rsa::oaep::{DecryptingKey, EncryptingKey};
use rsa::rand_core::{TryCryptoRng, TryRng};
use rsa::sha2::digest::{Digest, FixedOutputReset};
use rsa::traits::{Decryptor, RandomizedEncryptor};
use rsa::{PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey};

use crate::signature::Key;

use super::model::EncryptionMethod;
use super::{
    blocked_algorithm_error, is_blocked_algorithm_uri, is_content_cipher_uri, EncryptionError,
    EncryptionResult, CONCAT_KDF_URI, ECDH_ES_URI, KW_AES128_URI, KW_AES192_URI, KW_AES256_URI,
    MGF1_SHA1_URI, MGF1_SHA224_URI, MGF1_SHA256_URI, MGF1_SHA384_URI, MGF1_SHA512_URI,
    RSA_OAEP_MGF1P_URI, RSA_OAEP_URI, RSA_PKCS1_URI, SHA1_URI, SHA224_URI, SHA256_URI, SHA384_URI,
    SHA3_256_URI, SHA3_512_URI, SHA512_URI,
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

/// OS-RNG OAEP encrypt path (same digest for label and MGF1, empty
/// label): `rsa::PublicKey::oaep_encrypt` uses the OS RNG internally.
fn oaep_encrypt_os<D>(public: &RsaPublicKey, data: &[u8]) -> EncryptionResult<Vec<u8>>
where
    D: Digest + FixedOutputReset,
{
    public
        .oaep_encrypt::<D>(data)
        .map_err(|err| EncryptionError::Encryption(format!("RSA-OAEP encryption failed: {err}")))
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

fn same_hash(digest: DigestKind, mgf: MgfKind) -> bool {
    matches!(
        (digest, mgf),
        (DigestKind::Sha1, MgfKind::Sha1)
            | (DigestKind::Sha224, MgfKind::Sha224)
            | (DigestKind::Sha256, MgfKind::Sha256)
            | (DigestKind::Sha384, MgfKind::Sha384)
            | (DigestKind::Sha512, MgfKind::Sha512)
    )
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

macro_rules! with_digest {
    ($digest:expr, $call:ident, $($arg:expr),*) => {
        match $digest {
            DigestKind::Sha1 => $call::<rsa_sha1::Sha1>($($arg),*),
            DigestKind::Sha224 => $call::<rsa::sha2::Sha224>($($arg),*),
            DigestKind::Sha256 => $call::<rsa::sha2::Sha256>($($arg),*),
            DigestKind::Sha384 => $call::<rsa::sha2::Sha384>($($arg),*),
            DigestKind::Sha512 => $call::<rsa::sha2::Sha512>($($arg),*),
            DigestKind::Sha3_256 => $call::<sha3::Sha3_256>($($arg),*),
            DigestKind::Sha3_512 => $call::<sha3::Sha3_512>($($arg),*),
        }
    };
}

fn transport_unsupported(algorithm: &str) -> Option<EncryptionError> {
    if is_content_cipher_uri(algorithm) || is_blocked_algorithm_uri(algorithm) {
        Some(blocked_algorithm_error(algorithm, "key_transport"))
    } else {
        None
    }
}

/// Wraps `content_key` with the key transport algorithm described by
/// `method`.
pub fn wrap_key(
    content_key: &[u8],
    method: &EncryptionMethod,
    key: &Key,
) -> EncryptionResult<Vec<u8>> {
    match method.algorithm.as_str() {
        RSA_PKCS1_URI => {
            let public = rsa_public(key, "RSA-PKCS1")?;
            public.pkcs1v15_encrypt(content_key).map_err(|err| {
                EncryptionError::Encryption(format!("RSA-PKCS1 encryption failed: {err}"))
            })
        }
        RSA_OAEP_MGF1P_URI | RSA_OAEP_URI => {
            let public = rsa_public(key, "RSA-OAEP")?;
            let resolved = resolve_oaep(method)?;
            if resolved.label.is_none() && same_hash(resolved.digest, resolved.mgf) {
                with_digest!(resolved.digest, oaep_encrypt_os, public, content_key)
            } else {
                Err(EncryptionError::Unsupported(
                    "RSA-OAEP with a label or a digest/MGF1 mismatch requires the \
                     caller-supplied RNG API (wrap_key_with_rng / encrypt_key_with_rng)"
                        .into(),
                ))
            }
        }
        algorithm => {
            if let Some(error) = transport_unsupported(algorithm) {
                Err(error)
            } else {
                Err(EncryptionError::UnknownAlgorithm {
                    category: "key_transport".into(),
                    uri: algorithm.to_string(),
                })
            }
        }
    }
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
        algorithm => {
            if let Some(error) = transport_unsupported(algorithm) {
                Err(error)
            } else {
                Err(EncryptionError::UnknownAlgorithm {
                    category: "key_transport".into(),
                    uri: algorithm.to_string(),
                })
            }
        }
    }
}

/// Unwraps a wrapped content key with the key transport algorithm
/// described by `method`.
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
        algorithm => {
            if let Some(error) = transport_unsupported(algorithm) {
                Err(error)
            } else if is_ecdh_or_wrap_or_mlkem(algorithm) {
                Err(blocked_algorithm_error(algorithm, "key_transport"))
            } else {
                Err(EncryptionError::UnknownAlgorithm {
                    category: "key_transport".into(),
                    uri: algorithm.to_string(),
                })
            }
        }
    }
}

fn is_ecdh_or_wrap_or_mlkem(algorithm: &str) -> bool {
    matches!(
        algorithm,
        ECDH_ES_URI | CONCAT_KDF_URI | KW_AES128_URI | KW_AES192_URI | KW_AES256_URI
    ) || algorithm.starts_with("http://www.w3.org/2026/08/xmldsig-more#ml-kem-")
}
