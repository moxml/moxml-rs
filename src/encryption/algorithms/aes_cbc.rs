//! AES-CBC content encryption per XML Encryption 1.1 §5.2.3 with the
//! §5.2.1 padding.
//!
//! Wire format: 128-bit IV || ciphertext. Padding is N-1 arbitrary
//! octets followed by the octet N (1..16); decryption reads the last
//! octet and strips that many octets.

use cbc::cipher::block_padding::NoPadding;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, Iv, Key, KeyIvInit};
use cbc::{Decryptor, Encryptor};
use rsa::rand_core::TryCryptoRng;

use crate::encryption::rng::{random_bytes, OsRng};
use crate::encryption::{
    EncryptionError, EncryptionResult, AES128_CBC_URI, AES192_CBC_URI, AES256_CBC_URI,
};

/// AES-CBC IV length in bytes (128 bits).
pub const IV_BYTES: usize = 16;
/// AES block size in bytes.
pub const BLOCK_BYTES: usize = 16;

/// Key size in bytes implied by an AES-CBC algorithm URI.
pub fn key_bytes(uri: &str) -> Option<usize> {
    match uri {
        AES128_CBC_URI => Some(16),
        AES192_CBC_URI => Some(24),
        AES256_CBC_URI => Some(32),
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

/// Padding length for a `plaintext_len`-byte message (1..=16).
pub fn padding_length(plaintext_len: usize) -> usize {
    let rem = plaintext_len % BLOCK_BYTES;
    if rem == 0 {
        BLOCK_BYTES
    } else {
        BLOCK_BYTES - rem
    }
}

fn encrypt_with_iv_and_padding_inner(
    uri: &str,
    plaintext: &[u8],
    key: &[u8],
    iv: &[u8],
    padding: &[u8],
) -> EncryptionResult<Vec<u8>> {
    check_key(uri, key)?;
    if iv.len() != IV_BYTES {
        return Err(EncryptionError::Encryption(format!(
            "AES-CBC IV must be {IV_BYTES} bytes, got {}",
            iv.len()
        )));
    }
    let expected_pad = padding_length(plaintext.len());
    if padding.len() != expected_pad || padding.last().copied() != Some(expected_pad as u8) {
        return Err(EncryptionError::Encryption(format!(
            "AES-CBC padding must be {expected_pad} bytes ending in 0x{expected_pad:02x}"
        )));
    }
    let mut padded = Vec::with_capacity(plaintext.len() + padding.len());
    padded.extend_from_slice(plaintext);
    padded.extend_from_slice(padding);

    let mut out = vec![0u8; padded.len()];
    match uri {
        AES128_CBC_URI => {
            type Cipher = Encryptor<aes::Aes128>;
            let k = Key::<Cipher>::try_from(key).expect("checked key length");
            let i = Iv::<Cipher>::try_from(iv).expect("checked IV length");
            Cipher::new(&k, &i)
                .encrypt_padded_b2b::<NoPadding>(&padded, &mut out)
                .map_err(|err| {
                    EncryptionError::Encryption(format!("AES-CBC encryption failed: {err}"))
                })?;
        }
        AES192_CBC_URI => {
            type Cipher = Encryptor<aes::Aes192>;
            let k = Key::<Cipher>::try_from(key).expect("checked key length");
            let i = Iv::<Cipher>::try_from(iv).expect("checked IV length");
            Cipher::new(&k, &i)
                .encrypt_padded_b2b::<NoPadding>(&padded, &mut out)
                .map_err(|err| {
                    EncryptionError::Encryption(format!("AES-CBC encryption failed: {err}"))
                })?;
        }
        AES256_CBC_URI => {
            type Cipher = Encryptor<aes::Aes256>;
            let k = Key::<Cipher>::try_from(key).expect("checked key length");
            let i = Iv::<Cipher>::try_from(iv).expect("checked IV length");
            Cipher::new(&k, &i)
                .encrypt_padded_b2b::<NoPadding>(&padded, &mut out)
                .map_err(|err| {
                    EncryptionError::Encryption(format!("AES-CBC encryption failed: {err}"))
                })?;
        }
        _ => unreachable!("checked by check_key"),
    }
    let mut wire = Vec::with_capacity(IV_BYTES + out.len());
    wire.extend_from_slice(iv);
    wire.extend_from_slice(&out);
    Ok(wire)
}

/// Encrypts `plaintext` with a random 128-bit IV from the OS RNG and
/// random padding octets (`N-1` random octets followed by `N`).
pub fn encrypt(uri: &str, plaintext: &[u8], key: &[u8]) -> EncryptionResult<Vec<u8>> {
    let mut rng = OsRng;
    encrypt_with_rng(uri, plaintext, key, &mut rng)
}

/// Encrypts `plaintext` drawing the 128-bit IV and the `N-1` random
/// padding octets from `rng` (IV first, then padding octets).
pub fn encrypt_with_rng<R: TryCryptoRng + ?Sized>(
    uri: &str,
    plaintext: &[u8],
    key: &[u8],
    rng: &mut R,
) -> EncryptionResult<Vec<u8>> {
    check_key(uri, key)?;
    let iv = random_bytes(rng, IV_BYTES)?;
    let pad_len = padding_length(plaintext.len());
    let mut padding = random_bytes(rng, pad_len - 1)?;
    padding.push(pad_len as u8);
    encrypt_with_iv_and_padding_inner(uri, plaintext, key, &iv, &padding)
}

/// Encrypts `plaintext` with an explicit 128-bit IV and PKCS#7-style
/// padding (every padding octet equals the padding length, which is
/// valid XML Encryption 1.1 §5.2.1 padding). Deterministic; for
/// known-answer tests and callers that manage IV uniqueness.
pub fn encrypt_with_iv(
    uri: &str,
    plaintext: &[u8],
    key: &[u8],
    iv: &[u8],
) -> EncryptionResult<Vec<u8>> {
    let pad_len = padding_length(plaintext.len());
    let padding = vec![pad_len as u8; pad_len];
    encrypt_with_iv_and_padding_inner(uri, plaintext, key, iv, &padding)
}

/// Encrypts `plaintext` with an explicit 128-bit IV and explicit
/// padding octets. The padding must be exactly the required length and
/// its last octet must equal that length (XML Encryption 1.1 §5.2.1).
pub fn encrypt_with_iv_and_padding(
    uri: &str,
    plaintext: &[u8],
    key: &[u8],
    iv: &[u8],
    padding: &[u8],
) -> EncryptionResult<Vec<u8>> {
    encrypt_with_iv_and_padding_inner(uri, plaintext, key, iv, padding)
}

/// Decrypts `ciphertext` (`IV || body`) and strips the XML Encryption
/// padding.
pub fn decrypt(uri: &str, ciphertext: &[u8], key: &[u8]) -> EncryptionResult<Vec<u8>> {
    if ciphertext.len() <= IV_BYTES || (ciphertext.len() - IV_BYTES) & (BLOCK_BYTES - 1) != 0 {
        return Err(EncryptionError::Decryption(
            "AES-CBC ciphertext has invalid length".into(),
        ));
    }
    check_key(uri, key)?;
    let (iv, body) = ciphertext.split_at(IV_BYTES);
    let mut out = vec![0u8; body.len()];
    match uri {
        AES128_CBC_URI => {
            type Cipher = Decryptor<aes::Aes128>;
            let k = Key::<Cipher>::try_from(key).expect("checked key length");
            let i = Iv::<Cipher>::try_from(iv).expect("split at IV_BYTES");
            Cipher::new(&k, &i)
                .decrypt_padded_b2b::<NoPadding>(body, &mut out)
                .map_err(|err| {
                    EncryptionError::Decryption(format!("AES-CBC decryption failed: {err}"))
                })?;
        }
        AES192_CBC_URI => {
            type Cipher = Decryptor<aes::Aes192>;
            let k = Key::<Cipher>::try_from(key).expect("checked key length");
            let i = Iv::<Cipher>::try_from(iv).expect("split at IV_BYTES");
            Cipher::new(&k, &i)
                .decrypt_padded_b2b::<NoPadding>(body, &mut out)
                .map_err(|err| {
                    EncryptionError::Decryption(format!("AES-CBC decryption failed: {err}"))
                })?;
        }
        AES256_CBC_URI => {
            type Cipher = Decryptor<aes::Aes256>;
            let k = Key::<Cipher>::try_from(key).expect("checked key length");
            let i = Iv::<Cipher>::try_from(iv).expect("split at IV_BYTES");
            Cipher::new(&k, &i)
                .decrypt_padded_b2b::<NoPadding>(body, &mut out)
                .map_err(|err| {
                    EncryptionError::Decryption(format!("AES-CBC decryption failed: {err}"))
                })?;
        }
        _ => unreachable!("checked by check_key"),
    }
    if out.is_empty() {
        return Err(EncryptionError::Decryption(
            "AES-CBC plaintext is empty".into(),
        ));
    }
    let count = *out.last().expect("non-empty") as usize;
    if count == 0 || count > BLOCK_BYTES || count > out.len() {
        return Err(EncryptionError::Decryption(
            "AES-CBC padding is invalid".into(),
        ));
    }
    out.truncate(out.len() - count);
    Ok(out)
}
