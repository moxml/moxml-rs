//! ConcatKDF (NIST SP 800-56A §5.8.1) per XML Encryption 1.1 §5.4.1.
//!
//! `KDF(counter || Z || OtherInfo)` where `counter` is a 32-bit
//! big-endian integer starting at 1, `Z` is the shared secret and
//! `OtherInfo` is the concatenation of AlgorithmID, PartyUInfo,
//! PartyVInfo, SuppPubInfo and SuppPrivInfo as unpadded bit strings.
//!
//! The XML attributes encode each bit string as:
//! one octet (big-endian count of padding bits) || the big-endian
//! octets of the bit string with zero padding bits; for example the
//! 5-bit value 11011 encodes as `03D8`.

use rsa::sha2::digest::Digest;

use crate::encryption::model::ConcatKdfParams;
use crate::encryption::{
    EncryptionError, EncryptionResult, SHA1_URI, SHA224_URI, SHA256_URI, SHA384_URI, SHA3_224_URI,
    SHA3_256_URI, SHA3_384_URI, SHA3_512_URI, SHA512_URI,
};

/// Default ConcatKDF digest (SHA-256).
pub const DEFAULT_DIGEST_URI: &str = SHA256_URI;
/// `xmlenc#sha384` alias accepted by ConcatKDF.
const SHA384_XMLENC_URI: &str = "http://www.w3.org/2001/04/xmlenc#sha384";

/// Encodes byte-aligned octets as a `ConcatKDFParams` hexBinary
/// attribute (leading padding-bits octet `0x00`).
pub fn encode_attribute(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("00");
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn hex_decode(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("validated hex"))
        .collect()
}

/// Decodes one hexBinary attribute into its unpadded bit string.
fn bitstring_for(value: Option<&str>) -> EncryptionResult<String> {
    let raw_value = value.unwrap_or("");
    let hex = raw_value.trim();
    if hex.is_empty() {
        return Ok(String::new());
    }
    if hex.len() & 1 != 0 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(EncryptionError::Encryption(format!(
            "ConcatKDF attribute is not valid hexBinary: {raw_value:?}"
        )));
    }
    let raw = hex_decode(hex);
    let pad_bits = raw[0] as usize;
    if pad_bits > 7 {
        return Err(EncryptionError::Encryption(format!(
            "ConcatKDF attribute padding count {pad_bits} exceeds 7"
        )));
    }
    let data = &raw[1..];
    let total_bits = data.len() * 8;
    if pad_bits > total_bits {
        return Err(EncryptionError::Encryption(
            "ConcatKDF attribute has negative length".into(),
        ));
    }
    let useful = total_bits - pad_bits;
    if useful == 0 {
        return Ok(String::new());
    }
    let mut bits = String::with_capacity(useful);
    for byte in data {
        for shift in (0..8).rev() {
            if bits.len() == useful {
                break;
            }
            bits.push(if byte & (1 << shift) != 0 { '1' } else { '0' });
        }
    }
    Ok(bits)
}

/// Reconstructs the OtherInfo octet string from `ConcatKDFParams`.
pub fn other_info_bytes(params: Option<&ConcatKdfParams>) -> EncryptionResult<Vec<u8>> {
    let Some(params) = params else {
        return Ok(Vec::new());
    };
    let mut bits = String::new();
    for value in [
        params.algorithm_id.as_deref(),
        params.party_u_info.as_deref(),
        params.party_v_info.as_deref(),
        params.supp_pub_info.as_deref(),
        params.supp_priv_info.as_deref(),
    ] {
        bits.push_str(&bitstring_for(value)?);
    }
    let padding = (8 - (bits.len() % 8)) % 8;
    for _ in 0..padding {
        bits.push('0');
    }
    if bits.is_empty() {
        return Ok(Vec::new());
    }
    Ok((0..bits.len())
        .step_by(8)
        .map(|i| u8::from_str_radix(&bits[i..i + 8], 2).expect("8 binary digits"))
        .collect())
}

fn digest_of<D: Digest>(data: &[u8]) -> Vec<u8> {
    D::digest(data).to_vec()
}

fn digest_bytes(uri: &str, data: &[u8]) -> EncryptionResult<Vec<u8>> {
    Ok(match uri {
        SHA1_URI => digest_of::<rsa_sha1::Sha1>(data),
        SHA224_URI => digest_of::<rsa::sha2::Sha224>(data),
        SHA256_URI => digest_of::<rsa::sha2::Sha256>(data),
        SHA384_URI | SHA384_XMLENC_URI => digest_of::<rsa::sha2::Sha384>(data),
        SHA512_URI => digest_of::<rsa::sha2::Sha512>(data),
        SHA3_224_URI => digest_of::<sha3::Sha3_224>(data),
        SHA3_256_URI => digest_of::<sha3::Sha3_256>(data),
        SHA3_384_URI => digest_of::<sha3::Sha3_384>(data),
        SHA3_512_URI => digest_of::<sha3::Sha3_512>(data),
        other => {
            return Err(EncryptionError::UnknownAlgorithm {
                category: "digest".into(),
                uri: other.to_string(),
            })
        }
    })
}

/// Derives `key_length` bytes from `shared_secret`.
///
/// The digest is `digest_method`, else `params.digest_method`, else
/// SHA-256.
pub fn derive(
    shared_secret: &[u8],
    key_length: usize,
    params: Option<&ConcatKdfParams>,
    digest_method: Option<&str>,
) -> EncryptionResult<Vec<u8>> {
    let digest_uri = digest_method
        .or_else(|| params.and_then(|params| params.digest_method.as_deref()))
        .unwrap_or(DEFAULT_DIGEST_URI);
    let other_info = other_info_bytes(params)?;
    let mut out = Vec::with_capacity(key_length);
    let mut counter: u32 = 0;
    while out.len() < key_length {
        counter += 1;
        let mut input = Vec::with_capacity(4 + shared_secret.len() + other_info.len());
        input.extend_from_slice(&counter.to_be_bytes());
        input.extend_from_slice(shared_secret);
        input.extend_from_slice(&other_info);
        out.extend_from_slice(&digest_bytes(digest_uri, &input)?);
    }
    out.truncate(key_length);
    Ok(out)
}
