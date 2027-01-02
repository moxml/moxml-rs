//! AES-GCM content encryption per XML Encryption 1.1 §5.2.4.
//!
//! Wire format: 96-bit IV || ciphertext || 128-bit authentication tag.
//! No padding.

use aes::cipher::consts::U12;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm, AesGcm, Nonce};
use rsa::rand_core::TryCryptoRng;

use crate::encryption::rng::{random_bytes, OsRng};
use crate::encryption::{
    EncryptionError, EncryptionResult, AES128_GCM_URI, AES192_GCM_URI, AES256_GCM_URI,
};

/// AES-192-GCM (96-bit nonce, 128-bit tag).
type Aes192Gcm = AesGcm<aes::Aes192, U12>;

/// AES-GCM IV length in bytes (96 bits).
pub const IV_BYTES: usize = 12;
/// AES-GCM authentication tag length in bytes (128 bits).
pub const TAG_BYTES: usize = 16;

/// Key size in bytes implied by an AES-GCM algorithm URI.
pub fn key_bytes(uri: &str) -> Option<usize> {
    match uri {
        AES128_GCM_URI => Some(16),
        AES192_GCM_URI => Some(24),
        AES256_GCM_URI => Some(32),
        _ => None,
    }
}

fn check_key(uri: &str, key: &[u8]) -> EncryptionResult<()> {
    match key_bytes(uri) {
        Some(expected) if key.len() == expected => Ok(()),
        Some(expected) => Err(EncryptionError::Key(format!(
            "{uri} requires a {expected}-byte key, got {}",
            key.len()
        ))),
        None => Err(EncryptionError::UnknownAlgorithm {
            category: "content_cipher".into(),
            uri: uri.to_string(),
        }),
    }
}

fn encrypt_with_iv_inner(
    uri: &str,
    plaintext: &[u8],
    key: &[u8],
    iv: &[u8],
) -> EncryptionResult<Vec<u8>> {
    check_key(uri, key)?;
    if iv.len() != IV_BYTES {
        return Err(EncryptionError::Encryption(format!(
            "AES-GCM IV must be {IV_BYTES} bytes, got {}",
            iv.len()
        )));
    }
    let iv_array: [u8; IV_BYTES] = iv.try_into().expect("checked length");
    let nonce = Nonce::<U12>::from(iv_array);
    let body = match uri {
        AES128_GCM_URI => Aes128Gcm::new_from_slice(key)
            .expect("checked key length")
            .encrypt(&nonce, plaintext),
        AES192_GCM_URI => Aes192Gcm::new_from_slice(key)
            .expect("checked key length")
            .encrypt(&nonce, plaintext),
        AES256_GCM_URI => Aes256Gcm::new_from_slice(key)
            .expect("checked key length")
            .encrypt(&nonce, plaintext),
        _ => unreachable!("checked by check_key"),
    }
    .map_err(|err| EncryptionError::Encryption(format!("AES-GCM encryption failed: {err}")))?;
    let mut out = Vec::with_capacity(IV_BYTES + body.len());
    out.extend_from_slice(iv);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Encrypts `plaintext` with a random 96-bit IV from the OS RNG.
pub fn encrypt(uri: &str, plaintext: &[u8], key: &[u8]) -> EncryptionResult<Vec<u8>> {
    let mut rng = OsRng;
    encrypt_with_rng(uri, plaintext, key, &mut rng)
}

/// Encrypts `plaintext` drawing the 96-bit IV from `rng`.
pub fn encrypt_with_rng<R: TryCryptoRng + ?Sized>(
    uri: &str,
    plaintext: &[u8],
    key: &[u8],
    rng: &mut R,
) -> EncryptionResult<Vec<u8>> {
    let iv = random_bytes(rng, IV_BYTES)?;
    encrypt_with_iv_inner(uri, plaintext, key, &iv)
}

/// Encrypts `plaintext` with an explicit 96-bit IV (deterministic; for
/// known-answer tests and callers that manage IV uniqueness).
pub fn encrypt_with_iv(
    uri: &str,
    plaintext: &[u8],
    key: &[u8],
    iv: &[u8],
) -> EncryptionResult<Vec<u8>> {
    encrypt_with_iv_inner(uri, plaintext, key, iv)
}

/// Decrypts `ciphertext` (`IV || body || tag`) and authenticates the
/// 128-bit GCM tag.
pub fn decrypt(uri: &str, ciphertext: &[u8], key: &[u8]) -> EncryptionResult<Vec<u8>> {
    if ciphertext.len() < IV_BYTES + TAG_BYTES {
        return Err(EncryptionError::Decryption(
            "AES-GCM ciphertext is too short".into(),
        ));
    }
    check_key(uri, key)?;
    let (iv, body) = ciphertext.split_at(IV_BYTES);
    let iv_array: [u8; IV_BYTES] = iv.try_into().expect("split at IV_BYTES");
    let nonce = Nonce::<U12>::from(iv_array);
    match uri {
        AES128_GCM_URI => Aes128Gcm::new_from_slice(key)
            .expect("checked key length")
            .decrypt(&nonce, body),
        AES192_GCM_URI => Aes192Gcm::new_from_slice(key)
            .expect("checked key length")
            .decrypt(&nonce, body),
        AES256_GCM_URI => Aes256Gcm::new_from_slice(key)
            .expect("checked key length")
            .decrypt(&nonce, body),
        _ => unreachable!("checked by check_key"),
    }
    .map_err(|err| EncryptionError::Decryption(format!("AES-GCM authentication failed: {err}")))
}
