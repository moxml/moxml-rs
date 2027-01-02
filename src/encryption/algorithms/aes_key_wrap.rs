//! AES KeyWrap per RFC 3394 (XML Encryption 1.1 §5.7.2).
//!
//! A single-block AES key wrap: the KEK is the AES key (128/192/256
//! bits) and the wrapped key data must be a multiple of 8 bytes and at
//! least 16 bytes long.

use aes::cipher::{Block, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};

use crate::encryption::{
    EncryptionError, EncryptionResult, KW_AES128_URI, KW_AES192_URI, KW_AES256_URI,
};

/// Default RFC 3394 initial value `A6A6A6A6A6A6A6A6`.
const DEFAULT_IV: [u8; 8] = [0xA6; 8];

/// KEK size in bytes implied by an AES KeyWrap algorithm URI.
pub fn key_bytes(uri: &str) -> Option<usize> {
    match uri {
        KW_AES128_URI => Some(16),
        KW_AES192_URI => Some(24),
        KW_AES256_URI => Some(32),
        _ => None,
    }
}

fn check_kek(uri: &str, kek: &[u8]) -> EncryptionResult<usize> {
    match key_bytes(uri) {
        Some(expected) if kek.len() == expected => Ok(expected),
        Some(expected) => Err(EncryptionError::Key(format!(
            "{uri} requires a {expected}-byte KEK, got {}",
            kek.len()
        ))),
        None => Err(EncryptionError::UnknownAlgorithm {
            category: "key_wrap".into(),
            uri: uri.to_string(),
        }),
    }
}

fn encrypt_block(uri: &str, kek: &[u8], block: &[u8; 16]) -> EncryptionResult<[u8; 16]> {
    check_kek(uri, kek)?;
    let mut out = [0u8; 16];
    match uri {
        KW_AES128_URI => {
            let cipher = aes::Aes128::new_from_slice(kek).expect("checked KEK length");
            let mut b = Block::<aes::Aes128>::from(*block);
            cipher.encrypt_block(&mut b);
            out.copy_from_slice(&b);
        }
        KW_AES192_URI => {
            let cipher = aes::Aes192::new_from_slice(kek).expect("checked KEK length");
            let mut b = Block::<aes::Aes192>::from(*block);
            cipher.encrypt_block(&mut b);
            out.copy_from_slice(&b);
        }
        KW_AES256_URI => {
            let cipher = aes::Aes256::new_from_slice(kek).expect("checked KEK length");
            let mut b = Block::<aes::Aes256>::from(*block);
            cipher.encrypt_block(&mut b);
            out.copy_from_slice(&b);
        }
        _ => unreachable!("checked by check_kek"),
    }
    Ok(out)
}

fn decrypt_block(uri: &str, kek: &[u8], block: &[u8; 16]) -> EncryptionResult<[u8; 16]> {
    check_kek(uri, kek)?;
    let mut out = [0u8; 16];
    match uri {
        KW_AES128_URI => {
            let cipher = aes::Aes128::new_from_slice(kek).expect("checked KEK length");
            let mut b = Block::<aes::Aes128>::from(*block);
            cipher.decrypt_block(&mut b);
            out.copy_from_slice(&b);
        }
        KW_AES192_URI => {
            let cipher = aes::Aes192::new_from_slice(kek).expect("checked KEK length");
            let mut b = Block::<aes::Aes192>::from(*block);
            cipher.decrypt_block(&mut b);
            out.copy_from_slice(&b);
        }
        KW_AES256_URI => {
            let cipher = aes::Aes256::new_from_slice(kek).expect("checked KEK length");
            let mut b = Block::<aes::Aes256>::from(*block);
            cipher.decrypt_block(&mut b);
            out.copy_from_slice(&b);
        }
        _ => unreachable!("checked by check_kek"),
    }
    Ok(out)
}

/// Wraps `key` with `kek` under the RFC 3394 algorithm selected by `uri`.
pub fn wrap(uri: &str, key: &[u8], kek: &[u8]) -> EncryptionResult<Vec<u8>> {
    if key.len() < 16 || key.len() & 7 != 0 {
        return Err(EncryptionError::Key(format!(
            "AES KeyWrap input must be a multiple of 8 bytes, at least 16 bytes, got {}",
            key.len()
        )));
    }
    check_kek(uri, kek)?;
    let n = key.len() / 8;
    let mut a = DEFAULT_IV;
    let mut r: Vec<[u8; 8]> = key
        .chunks_exact(8)
        .map(|chunk| chunk.try_into().expect("8-byte chunk"))
        .collect();
    for j in 0..6u64 {
        for (i, block) in r.iter_mut().enumerate() {
            let mut input = [0u8; 16];
            input[..8].copy_from_slice(&a);
            input[8..].copy_from_slice(block);
            let b = encrypt_block(uri, kek, &input)?;
            let t = n as u64 * j + i as u64 + 1;
            let msb = u64::from_be_bytes(b[..8].try_into().expect("8 bytes"));
            a = (msb ^ t).to_be_bytes();
            block.copy_from_slice(&b[8..]);
        }
    }
    let mut out = Vec::with_capacity(8 + key.len());
    out.extend_from_slice(&a);
    for block in r {
        out.extend_from_slice(&block);
    }
    Ok(out)
}

/// Unwraps `wrapped` with `kek` under the RFC 3394 algorithm selected
/// by `uri`, verifying the integrity check value.
pub fn unwrap(uri: &str, wrapped: &[u8], kek: &[u8]) -> EncryptionResult<Vec<u8>> {
    if wrapped.len() < 24 || wrapped.len() & 7 != 0 {
        return Err(EncryptionError::Decryption(
            "AES KeyWrap input has invalid length".into(),
        ));
    }
    check_kek(uri, kek)?;
    let n = wrapped.len() / 8 - 1;
    let mut a: [u8; 8] = wrapped[..8].try_into().expect("8-byte header");
    let mut r: Vec<[u8; 8]> = wrapped[8..]
        .chunks_exact(8)
        .map(|chunk| chunk.try_into().expect("8-byte chunk"))
        .collect();
    for j in (0..6u64).rev() {
        for (i, block) in r.iter_mut().enumerate().rev() {
            let t = n as u64 * j + i as u64 + 1;
            let mut input = [0u8; 16];
            let a_int = u64::from_be_bytes(a) ^ t;
            input[..8].copy_from_slice(&a_int.to_be_bytes());
            input[8..].copy_from_slice(block);
            let b = decrypt_block(uri, kek, &input)?;
            a.copy_from_slice(&b[..8]);
            block.copy_from_slice(&b[8..]);
        }
    }
    if a != DEFAULT_IV {
        return Err(EncryptionError::Decryption(
            "AES KeyWrap integrity check failed".into(),
        ));
    }
    let mut out = Vec::with_capacity(wrapped.len() - 8);
    for block in r {
        out.extend_from_slice(&block);
    }
    Ok(out)
}
