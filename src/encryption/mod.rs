//! W3C XML Encryption 1.1 processing (Rust face of moxml-ruby's
//! `Moxml::Encryption`).
//!
//! # Scope landed without new dependencies
//!
//! * The XML Encryption 1.1 model ([`model`]), parser and serializer for
//!   `xenc:EncryptedData`, `xenc:EncryptedKey`, `xenc:EncryptionMethod`,
//!   `xenc:CipherData`/`CipherReference`, `ds:KeyInfo` (with
//!   `xenc:EncryptedKey` / `xenc:AgreementMethod`), `xenc:ReferenceList`,
//!   `xenc:AgreementMethod`, `xenc11:KeyDerivationMethod` and
//!   `xenc11:ConcatKDFParams`.
//! * RSA key transport using the existing `rsa` 0.10 dependency:
//!   RSAES-OAEP (`rsa-oaep-mgf1p` and `rsa-oaep` with `ds:DigestMethod`,
//!   `xenc11:MGF` and `xenc:OAEPparams` label) and RSAES-PKCS1-v1_5
//!   (`rsa-1_5`), for raw content-key wrap/unwrap and for
//!   `xenc:EncryptedKey` models (`encrypt_key` / `decrypt_key`).
//!
//! # Blocked arms (no new Cargo dependencies without owner approval)
//!
//! * AES-GCM / AES-CBC content ciphers and AES KeyWrap need the
//!   `aes`/`aes-gcm`/`cbc` crates;
//! * ECDH-ES key agreement needs the `ecdh` feature on
//!   `p256`/`p384`/`p521` (plus AES KeyWrap for the KEK);
//! * ML-KEM direct key transport needs the `ml-kem` crate.
//!
//! These return a typed [`EncryptionError::Unsupported`] naming the
//! blocked dependency; the dedicated follow-up issue is
//! `moxml/moxml-rs#137`. Custom OAEP label / digest-vs-MGF combinations
//! that the `rsa` crate only exposes through a caller-supplied RNG are
//! available through [`wrap_key_with_rng`] / [`encrypt_key_with_rng`];
//! the convenience [`wrap_key`] covers the OS-RNG paths.

pub mod algorithms;
pub mod model;
pub mod parser;
pub mod serializer;

use std::fmt;

use crate::document::{Document, Error as DocError};
use crate::signature::Key;

pub use model::{
    AgreementMethod, CipherReference, ConcatKdfParams, EncryptedData, EncryptedKey, EncryptedType,
    EncryptionMethod, KeyDerivationMethod, KeyInfo, ReferenceList,
};
pub use parser::{
    locate, parse, parse_document, parse_element, parse_encrypted_key,
    parse_encrypted_key_document, parse_encrypted_key_element,
};
pub use serializer::{serialize_data, serialize_key, to_xml_data, to_xml_key};

/// XML Encryption core namespace.
pub const XMLENC_NS: &str = "http://www.w3.org/2001/04/xmlenc#";
/// XML Encryption 1.1 namespace.
pub const XMLENC11_NS: &str = "http://www.w3.org/2009/xmlenc11#";
/// XML Signature namespace.
pub const DSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
/// XML Signature 1.1 namespace.
pub const DSIG11_NS: &str = "http://www.w3.org/2009/xmldsig11#";

/// `Type` URI for element encryption.
pub const ENC_ELEMENT_TYPE: &str = "http://www.w3.org/2001/04/xmlenc#Element";
/// `Type` URI for content encryption.
pub const ENC_CONTENT_TYPE: &str = "http://www.w3.org/2001/04/xmlenc#Content";

/// AES-128-GCM algorithm URI.
pub const AES128_GCM_URI: &str = "http://www.w3.org/2009/xmlenc11#aes128-gcm";
/// AES-192-GCM algorithm URI.
pub const AES192_GCM_URI: &str = "http://www.w3.org/2009/xmlenc11#aes192-gcm";
/// AES-256-GCM algorithm URI.
pub const AES256_GCM_URI: &str = "http://www.w3.org/2009/xmlenc11#aes256-gcm";
/// AES-128-CBC algorithm URI.
pub const AES128_CBC_URI: &str = "http://www.w3.org/2001/04/xmlenc#aes128-cbc";
/// AES-192-CBC algorithm URI.
pub const AES192_CBC_URI: &str = "http://www.w3.org/2001/04/xmlenc#aes192-cbc";
/// AES-256-CBC algorithm URI.
pub const AES256_CBC_URI: &str = "http://www.w3.org/2001/04/xmlenc#aes256-cbc";

/// RSA-OAEP (MGF1-SHA1) key transport URI.
pub const RSA_OAEP_MGF1P_URI: &str = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p";
/// RSA-OAEP (XML Encryption 1.1) key transport URI.
pub const RSA_OAEP_URI: &str = "http://www.w3.org/2009/xmlenc11#rsa-oaep";
/// RSAES-PKCS1-v1_5 key transport URI.
pub const RSA_PKCS1_URI: &str = "http://www.w3.org/2001/04/xmlenc#rsa-1_5";

/// ECDH-ES key agreement URI.
pub const ECDH_ES_URI: &str = "http://www.w3.org/2009/xmlenc11#ECDH-ES";
/// ConcatKDF key derivation URI.
pub const CONCAT_KDF_URI: &str = "http://www.w3.org/2009/xmlenc11#ConcatKDF";
/// AES-128 key wrap URI.
pub const KW_AES128_URI: &str = "http://www.w3.org/2001/04/xmlenc#kw-aes128";
/// AES-192 key wrap URI.
pub const KW_AES192_URI: &str = "http://www.w3.org/2001/04/xmlenc#kw-aes192";
/// AES-256 key wrap URI.
pub const KW_AES256_URI: &str = "http://www.w3.org/2001/04/xmlenc#kw-aes256";

/// Direct ML-KEM-512 key transport URI (draft -12 provisional).
pub const ML_KEM_512_URI: &str = "http://www.w3.org/2026/08/xmldsig-more#ml-kem-512";
/// Direct ML-KEM-768 key transport URI (draft -12 provisional).
pub const ML_KEM_768_URI: &str = "http://www.w3.org/2026/08/xmldsig-more#ml-kem-768";
/// Direct ML-KEM-1024 key transport URI (draft -12 provisional).
pub const ML_KEM_1024_URI: &str = "http://www.w3.org/2026/08/xmldsig-more#ml-kem-1024";

/// MGF1-SHA1 URI.
pub const MGF1_SHA1_URI: &str = "http://www.w3.org/2009/xmlenc11#mgf1sha1";
/// MGF1-SHA224 URI.
pub const MGF1_SHA224_URI: &str = "http://www.w3.org/2009/xmlenc11#mgf1sha224";
/// MGF1-SHA256 URI.
pub const MGF1_SHA256_URI: &str = "http://www.w3.org/2009/xmlenc11#mgf1sha256";
/// MGF1-SHA384 URI.
pub const MGF1_SHA384_URI: &str = "http://www.w3.org/2009/xmlenc11#mgf1sha384";
/// MGF1-SHA512 URI.
pub const MGF1_SHA512_URI: &str = "http://www.w3.org/2009/xmlenc11#mgf1sha512";

/// SHA-1 digest URI.
pub const SHA1_URI: &str = "http://www.w3.org/2000/09/xmldsig#sha1";
/// SHA-224 digest URI.
pub const SHA224_URI: &str = "http://www.w3.org/2001/04/xmldsig-more#sha224";
/// SHA-256 digest URI.
pub const SHA256_URI: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
/// SHA-384 digest URI.
pub const SHA384_URI: &str = "http://www.w3.org/2001/04/xmldsig-more#sha384";
/// SHA-512 digest URI.
pub const SHA512_URI: &str = "http://www.w3.org/2001/04/xmlenc#sha512";
/// SHA3-224 digest URI.
pub const SHA3_224_URI: &str = "http://www.w3.org/2007/05/xmldsig-more#sha3-224";
/// SHA3-256 digest URI.
pub const SHA3_256_URI: &str = "http://www.w3.org/2007/05/xmldsig-more#sha3-256";
/// SHA3-384 digest URI.
pub const SHA3_384_URI: &str = "http://www.w3.org/2007/05/xmldsig-more#sha3-384";
/// SHA3-512 digest URI.
pub const SHA3_512_URI: &str = "http://www.w3.org/2007/05/xmldsig-more#sha3-512";

/// Default content cipher (matching moxml-ruby).
pub const DEFAULT_CONTENT_ALGORITHM: &str = AES256_GCM_URI;

/// Short-name → algorithm URI aliases (matching moxml-ruby's
/// `ALGORITHM_ALIASES`).
pub fn alias_uri(name: &str) -> Option<&'static str> {
    let lower = name.trim().to_ascii_lowercase();
    let hyphen = lower.replace('_', "-");
    let lookup = |key: &str| -> Option<&'static str> {
        Some(match key {
            "aes128-gcm" | "aes-128-gcm" => AES128_GCM_URI,
            "aes192-gcm" | "aes-192-gcm" => AES192_GCM_URI,
            "aes256-gcm" | "aes-256-gcm" => AES256_GCM_URI,
            "aes128-cbc" | "aes-128-cbc" => AES128_CBC_URI,
            "aes192-cbc" | "aes-192-cbc" => AES192_CBC_URI,
            "aes256-cbc" | "aes-256-cbc" => AES256_CBC_URI,
            "rsa-oaep-mgf1p" | "rsa-oaep-1.0" => RSA_OAEP_MGF1P_URI,
            "rsa-oaep" | "rsa-oaep-1.1" => RSA_OAEP_URI,
            "rsa-1_5" | "rsa-1-5" | "rsa-pkcs1" | "rsa-pkcs1v1.5" => RSA_PKCS1_URI,
            "ecdh-es" => ECDH_ES_URI,
            "concatkdf" | "concat-kdf" => CONCAT_KDF_URI,
            "kw-aes128" | "kw-aes-128" => KW_AES128_URI,
            "kw-aes192" | "kw-aes-192" => KW_AES192_URI,
            "kw-aes256" | "kw-aes-256" => KW_AES256_URI,
            "ml-kem-512" => ML_KEM_512_URI,
            "ml-kem-768" => ML_KEM_768_URI,
            "ml-kem-1024" => ML_KEM_1024_URI,
            "sha1" => SHA1_URI,
            "sha224" => SHA224_URI,
            "sha256" => SHA256_URI,
            "sha384" => SHA384_URI,
            "sha512" => SHA512_URI,
            "sha3-224" => SHA3_224_URI,
            "sha3-256" => SHA3_256_URI,
            "sha3-384" => SHA3_384_URI,
            "sha3-512" => SHA3_512_URI,
            "mgf1sha1" => MGF1_SHA1_URI,
            "mgf1sha224" => MGF1_SHA224_URI,
            "mgf1sha256" => MGF1_SHA256_URI,
            "mgf1sha384" => MGF1_SHA384_URI,
            "mgf1sha512" => MGF1_SHA512_URI,
            _ => return None,
        })
    };
    lookup(&lower).or_else(|| lookup(&hyphen))
}

/// Resolves a short algorithm name or URI to an XML Encryption URI
/// (matching `Moxml::Encryption.algorithm_uri`).
pub fn algorithm_uri(name: &str) -> Result<String, EncryptionError> {
    let trimmed = name.trim();
    if trimmed.contains("://") || trimmed.starts_with("urn:") {
        return Ok(trimmed.to_string());
    }
    if let Some(uri) = alias_uri(trimmed) {
        return Ok(uri.to_string());
    }
    Err(EncryptionError::Encryption(format!(
        "unknown XML Encryption algorithm: {name:?}"
    )))
}

/// Whether `algorithm` is one of the AES-GCM/CBC content cipher URIs
/// (model/parser/serializer only; execution is blocked on dependency
/// approval).
pub fn is_content_cipher_uri(algorithm: &str) -> bool {
    matches!(
        algorithm,
        AES128_GCM_URI
            | AES192_GCM_URI
            | AES256_GCM_URI
            | AES128_CBC_URI
            | AES192_CBC_URI
            | AES256_CBC_URI
    )
}

/// Whether `algorithm` is a key-wrap, key-agreement or ML-KEM URI whose
/// execution is blocked on dependency approval.
pub fn is_blocked_algorithm_uri(algorithm: &str) -> bool {
    matches!(
        algorithm,
        ECDH_ES_URI
            | CONCAT_KDF_URI
            | KW_AES128_URI
            | KW_AES192_URI
            | KW_AES256_URI
            | ML_KEM_512_URI
            | ML_KEM_768_URI
            | ML_KEM_1024_URI
    )
}

/// XML Encryption failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncryptionError {
    /// An algorithm URI/name is not registered.
    UnknownAlgorithm {
        /// Algorithm category (`key_transport`, `digest`, `mgf`, ...).
        category: String,
        /// The unrecognized URI/name.
        uri: String,
    },
    /// Encryption failure.
    Encryption(String),
    /// Decryption failure.
    Decryption(String),
    /// Key material failure (wrong key type, missing private key, ...).
    Key(String),
    /// The operation needs a dependency not present in this build.
    Unsupported(String),
    /// Malformed XML Encryption input.
    Malformed(String),
    /// Underlying document error.
    Document(String),
}

impl fmt::Display for EncryptionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EncryptionError::UnknownAlgorithm { category, uri } => {
                write!(f, "Unknown XML Encryption {category} algorithm: {uri}")
            }
            EncryptionError::Encryption(m) => f.write_str(m),
            EncryptionError::Decryption(m) => f.write_str(m),
            EncryptionError::Key(m) => f.write_str(m),
            EncryptionError::Unsupported(m) => f.write_str(m),
            EncryptionError::Malformed(m) => f.write_str(m),
            EncryptionError::Document(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for EncryptionError {}

impl From<DocError> for EncryptionError {
    fn from(error: DocError) -> EncryptionError {
        EncryptionError::Document(error.to_string())
    }
}

pub type EncryptionResult<T> = std::result::Result<T, EncryptionError>;

/// Wraps `content_key` with the key transport algorithm described by
/// `method` and returns the raw ciphertext bytes.
pub fn wrap_key(
    content_key: &[u8],
    method: &EncryptionMethod,
    key: &Key,
) -> EncryptionResult<Vec<u8>> {
    algorithms::wrap_key(content_key, method, key)
}

/// [`wrap_key`] with a caller-supplied RNG (enables OAEP labels and
/// arbitrary digest/MGF1 combinations on every platform without adding
/// an RNG dependency).
pub fn wrap_key_with_rng<R: rsa::rand_core::TryCryptoRng + ?Sized>(
    content_key: &[u8],
    method: &EncryptionMethod,
    key: &Key,
    rng: &mut R,
) -> EncryptionResult<Vec<u8>> {
    algorithms::wrap_key_with_rng(content_key, method, key, rng)
}

/// Unwraps a wrapped content key with the key transport algorithm
/// described by `method` and returns the plaintext key bytes.
pub fn unwrap_key(
    ciphertext: &[u8],
    method: &EncryptionMethod,
    key: &Key,
) -> EncryptionResult<Vec<u8>> {
    algorithms::unwrap_key(ciphertext, method, key)
}

/// Wraps `content_key` into an `xenc:EncryptedKey` model carrying
/// `method` and the base64-ready cipher value.
pub fn encrypt_key(
    content_key: &[u8],
    method: &EncryptionMethod,
    key: &Key,
) -> EncryptionResult<EncryptedKey> {
    let cipher_value = wrap_key(content_key, method, key)?;
    Ok(EncryptedKey {
        base: EncryptedType {
            encryption_method: Some(method.clone()),
            cipher_value: Some(cipher_value),
            ..EncryptedType::default()
        },
        ..EncryptedKey::default()
    })
}

/// [`encrypt_key`] with a caller-supplied RNG.
pub fn encrypt_key_with_rng<R: rsa::rand_core::TryCryptoRng + ?Sized>(
    content_key: &[u8],
    method: &EncryptionMethod,
    key: &Key,
    rng: &mut R,
) -> EncryptionResult<EncryptedKey> {
    let cipher_value = wrap_key_with_rng(content_key, method, key, rng)?;
    Ok(EncryptedKey {
        base: EncryptedType {
            encryption_method: Some(method.clone()),
            cipher_value: Some(cipher_value),
            ..EncryptedType::default()
        },
        ..EncryptedKey::default()
    })
}

/// Decrypts an `xenc:EncryptedKey` XML document and returns the wrapped
/// content key bytes.
pub fn decrypt_key(source: &str, key: &Key) -> EncryptionResult<Vec<u8>> {
    let model = parse_encrypted_key(source)?;
    decrypt_key_model(&model, key)
}

/// Decrypts an `xenc:EncryptedKey` document model and returns the
/// wrapped content key bytes.
pub fn decrypt_key_model(model: &EncryptedKey, key: &Key) -> EncryptionResult<Vec<u8>> {
    let method = model.encryption_method.as_ref().ok_or_else(|| {
        EncryptionError::Decryption("EncryptedKey has no EncryptionMethod".into())
    })?;
    if model.cipher_reference.is_some() {
        return Err(EncryptionError::Decryption(
            "EncryptedKey carries a CipherReference; resolve and supply the ciphertext explicitly"
                .into(),
        ));
    }
    let ciphertext = model
        .cipher_value
        .as_deref()
        .ok_or_else(|| EncryptionError::Decryption("EncryptedKey has no CipherValue".into()))?;
    unwrap_key(ciphertext, method, key)
}

/// Decrypts the `xenc:EncryptedKey` found in `document`.
pub fn decrypt_key_document(document: &Document, key: &Key) -> EncryptionResult<Vec<u8>> {
    let model = parse_encrypted_key_document(document)?;
    decrypt_key_model(&model, key)
}

/// Returns the unsupported error for a blocked algorithm arm.
pub(crate) fn blocked_algorithm_error(algorithm: &str, category: &str) -> EncryptionError {
    let blocker = if is_content_cipher_uri(algorithm) {
        "AES-GCM/AES-CBC content encryption needs the aes/aes-gcm/cbc crates (owner-gated dependency approval, moxml/moxml-rs#137)"
    } else if matches!(algorithm, KW_AES128_URI | KW_AES192_URI | KW_AES256_URI) {
        "AES KeyWrap needs the aes crate and the p256/p384/p521 ecdh feature (owner-gated dependency approval, moxml/moxml-rs#137)"
    } else if algorithm == ECDH_ES_URI || algorithm == CONCAT_KDF_URI {
        "ECDH-ES key agreement needs the ecdh feature on p256/p384/p521 (owner-gated dependency approval, moxml/moxml-rs#137)"
    } else if matches!(algorithm, ML_KEM_512_URI | ML_KEM_768_URI | ML_KEM_1024_URI) {
        "ML-KEM key transport needs the ml-kem crate (owner-gated dependency approval, moxml/moxml-rs#137)"
    } else {
        return EncryptionError::UnknownAlgorithm {
            category: category.to_string(),
            uri: algorithm.to_string(),
        };
    };
    EncryptionError::Unsupported(format!("{category} algorithm {algorithm}: {blocker}"))
}
