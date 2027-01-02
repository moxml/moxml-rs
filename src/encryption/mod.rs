//! W3C XML Encryption 1.1 processing (Rust face of moxml-ruby's
//! `Moxml::Encryption`).
//!
//! # Scope
//!
//! * The XML Encryption 1.1 model ([`model`]), parser and serializer for
//!   `xenc:EncryptedData`, `xenc:EncryptedKey`, `xenc:EncryptionMethod`,
//!   `xenc:CipherData`/`CipherReference`, `ds:KeyInfo` (with
//!   `xenc:EncryptedKey` / `xenc:AgreementMethod`), `xenc:ReferenceList`,
//!   `xenc:AgreementMethod`, `xenc11:KeyDerivationMethod` and
//!   `xenc11:ConcatKDFParams`.
//! * AES-128/192/256-GCM and AES-128/192/256-CBC content encryption and
//!   decryption (`aes-gcm`/`cbc` over `aes`).
//! * Key transport: RSAES-OAEP (`rsa-oaep-mgf1p` and `rsa-oaep` with
//!   `ds:DigestMethod`, `xenc11:MGF` and `xenc:OAEPparams` label),
//!   RSAES-PKCS1-v1_5 (`rsa-1_5`), ECDH-ES (`ECDH-ES` + `ConcatKDF` +
//!   AES KeyWrap over P-256/P-384/P-521) and direct ML-KEM
//!   (`ml-kem-512`/`768`/`1024`, draft-eastlake-rfc9231bis-xmlsec-uris-12)
//!   through [`encrypt`], [`encrypt_element`], [`decrypt`],
//!   [`decrypt_element`], [`decrypt_key`] and the raw [`wrap_key`] /
//!   [`unwrap_key`] / [`encrypt_key`] helpers.
//! * External ciphertext through `xenc:CipherReference`: the caller
//!   supplies a resolver closure; no network access is ever performed.
//! * Deterministic APIs: every encryption entry point has a
//!   `*_with_rng` sibling accepting any
//!   [`rsa::rand_core::TryCryptoRng`]; the algorithm modules also expose
//!   explicit IV/padding and deterministic-encapsulation hooks for
//!   known-answer tests.
//!
//! Sensitive key bytes are carried in [`crate::signature::Key`]
//! (`Rsa`, `Ecdsa`, `MlKem`, and `Hmac` for raw symmetric CEK/KEK
//! bytes). RSAES-PKCS1-v1_5 wrong-key unwrap uses `rsa` 0.10 implicit
//! rejection as documented in `docs/encryption.md`.

pub mod algorithms;
pub mod model;
pub mod parser;
mod rng;
pub mod serializer;

use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rsa::rand_core::TryCryptoRng;

use crate::c14n_extra::{canonicalize_node, C14nAlgorithm, C14nOptions};
use crate::document::{Document, Error as DocError, NodeId, NodeKind};
use crate::signature::{EcKeyValue, Key, KeyValue};

pub use algorithms::ecdh_es::EphemeralPublicKey;
pub use algorithms::ml_kem::MlKemParam;
pub use model::{
    AgreementMethod, CipherReference, ConcatKdfParams, EncryptedData, EncryptedKey, EncryptedType,
    EncryptionMethod, KeyDerivationMethod, KeyInfo, ReferenceList,
};
pub use parser::{
    locate, parse, parse_document, parse_element, parse_encrypted_key,
    parse_encrypted_key_document, parse_encrypted_key_element,
};
pub use serializer::{
    build_data_element, build_key_element, serialize_data, serialize_key, to_xml_data, to_xml_key,
};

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

/// Base64 transform URI (CipherReference transforms).
pub const BASE64_TRANSFORM_URI: &str = "http://www.w3.org/2000/09/xmldsig#base64";

const C14N_10_URI: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const C14N_10_COMMENTS_URI: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments";
const C14N_11_URI: &str = "http://www.w3.org/2006/12/xml-c14n11";
const C14N_11_COMMENTS_URI: &str = "http://www.w3.org/2006/12/xml-c14n11#WithComments";
const EXC_C14N_10_URI: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const EXC_C14N_10_COMMENTS_URI: &str = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";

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

fn resolve_algorithm(value: Option<&str>) -> EncryptionResult<Option<String>> {
    value.map(algorithm_uri).transpose()
}

/// Whether `algorithm` is one of the AES-GCM/CBC content cipher URIs.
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
    /// A `CipherReference` could not be resolved or transformed (the
    /// caller-supplied resolver had no entry for the reference URI).
    CipherReference(String),
    /// The operation needs a feature not present in this build.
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
            EncryptionError::CipherReference(m) => f.write_str(m),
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

type CiphertextCallbackFn = Box<dyn FnMut(&[u8])>;

/// Callback receiving the ciphertext when [`encrypt`] writes to a
/// `CipherReference` instead of an inline `CipherValue`.
pub struct CiphertextCallback {
    inner: RefCell<CiphertextCallbackFn>,
}

impl CiphertextCallback {
    /// Wraps a callback invoked with the raw ciphertext bytes.
    pub fn new<F>(callback: F) -> CiphertextCallback
    where
        F: FnMut(&[u8]) + 'static,
    {
        CiphertextCallback {
            inner: RefCell::new(Box::new(callback)),
        }
    }

    fn call(&self, ciphertext: &[u8]) {
        (self.inner.borrow_mut())(ciphertext);
    }
}

impl fmt::Debug for CiphertextCallback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CiphertextCallback(..)")
    }
}

/// Options for [`encrypt`], [`encrypt_with_rng`] and
/// [`encrypt_element`]. Mirrors moxml-ruby's `Encryptor#encrypt`
/// keyword options.
#[derive(Debug, Default)]
pub struct EncryptOptions {
    /// Content encryption algorithm (URI or short alias; default
    /// [`AES256_GCM_URI`]).
    pub algorithm: Option<String>,
    /// Raw content encryption key (CEK). Mutually exclusive with
    /// ML-KEM direct key transport.
    pub content_key: Option<Vec<u8>>,
    /// Asymmetric key encryption key (RSA, EC or ML-KEM) used to
    /// wrap/generate the CEK.
    pub encryption_key: Option<Key>,
    /// Key transport / key wrap algorithm URI or alias. RSA defaults to
    /// `rsa-oaep-mgf1p`; EC uses [`key_wrap`](EncryptOptions::key_wrap);
    /// ML-KEM is inferred from the key.
    pub key_algorithm: Option<String>,
    /// AES KeyWrap algorithm for ECDH-ES (defaults by CEK size).
    pub key_wrap: Option<String>,
    /// Digest method for RSA-OAEP or the default ConcatKDF parameters.
    pub digest_method: Option<String>,
    /// MGF1 algorithm for `rsa-oaep` (not allowed with
    /// `rsa-oaep-mgf1p`).
    pub mgf_algorithm: Option<String>,
    /// RSA-OAEP label (`xenc:OAEPparams`).
    pub oaep_params: Option<Vec<u8>>,
    /// Key derivation algorithm for ECDH-ES (default `ConcatKDF`).
    pub key_derivation: Option<String>,
    /// Explicit ConcatKDF parameters for ECDH-ES.
    pub concat_kdf_params: Option<ConcatKdfParams>,
    /// Default ConcatKDF `AlgorithmID` (default `"00"`).
    pub algorithm_id: Option<String>,
    /// Default ConcatKDF `PartyUInfo` (default `""`).
    pub party_u_info: Option<String>,
    /// Default ConcatKDF `PartyVInfo` (default `""`).
    pub party_v_info: Option<String>,
    /// Default ConcatKDF `SuppPubInfo` (default encodes the KEK bit
    /// length).
    pub supp_pub_info: Option<String>,
    /// Default ConcatKDF `SuppPrivInfo`.
    pub supp_priv_info: Option<String>,
    /// `xenc:RecipientKeyInfo` of the ECDH-ES agreement.
    pub recipient_key_info: Option<KeyInfo>,
    /// `Id` of the generated `xenc:EncryptedKey`.
    pub encrypted_key_id: Option<String>,
    /// `Recipient` of the generated `xenc:EncryptedKey`.
    pub recipient: Option<String>,
    /// `xenc:CarriedKeyName` of the generated `xenc:EncryptedKey`.
    pub carried_key_name: Option<String>,
    /// `xenc:ReferenceList` of the generated `xenc:EncryptedKey`.
    pub reference_list: Option<ReferenceList>,
    /// `Id` attribute of the `EncryptedData`.
    pub id: Option<String>,
    /// `Type` attribute of the `EncryptedData`.
    pub type_uri: Option<String>,
    /// `MimeType` attribute of the `EncryptedData`.
    pub mime_type: Option<String>,
    /// `Encoding` attribute of the `EncryptedData`.
    pub encoding: Option<String>,
    /// Additional `ds:KeyInfo` content merged after generated key info.
    pub key_info: Option<KeyInfo>,
    /// `ds:KeySize` of the content `EncryptionMethod` (validated
    /// against the algorithm).
    pub key_size: Option<u32>,
    /// Store the ciphertext as `xenc:CipherReference` instead of a
    /// `CipherValue`.
    pub cipher_reference: Option<CipherReference>,
    /// Build a `CipherReference` for this URI.
    pub cipher_reference_uri: Option<String>,
    /// `ds:Transform` URIs for a `CipherReference` built from
    /// [`cipher_reference_uri`](EncryptOptions::cipher_reference_uri).
    pub cipher_reference_transforms: Vec<String>,
    /// Receives the raw ciphertext when a `CipherReference` is used.
    pub on_ciphertext: Option<CiphertextCallback>,
}

impl EncryptOptions {
    /// Empty options (AES-256-GCM, no key).
    pub fn new() -> EncryptOptions {
        EncryptOptions::default()
    }

    /// Sets the content encryption algorithm (URI or alias).
    pub fn algorithm(mut self, algorithm: impl Into<String>) -> Self {
        self.algorithm = Some(algorithm.into());
        self
    }

    /// Sets the raw content encryption key.
    pub fn content_key(mut self, key: impl Into<Vec<u8>>) -> Self {
        self.content_key = Some(key.into());
        self
    }

    /// Sets the asymmetric encryption key.
    pub fn encryption_key(mut self, key: Key) -> Self {
        self.encryption_key = Some(key);
        self
    }

    /// Sets the key transport / wrap algorithm.
    pub fn key_algorithm(mut self, algorithm: impl Into<String>) -> Self {
        self.key_algorithm = Some(algorithm.into());
        self
    }

    /// Sets the AES KeyWrap algorithm for ECDH-ES.
    pub fn key_wrap(mut self, algorithm: impl Into<String>) -> Self {
        self.key_wrap = Some(algorithm.into());
        self
    }

    /// Sets the digest method.
    pub fn digest_method(mut self, method: impl Into<String>) -> Self {
        self.digest_method = Some(method.into());
        self
    }

    /// Sets the MGF1 algorithm.
    pub fn mgf_algorithm(mut self, algorithm: impl Into<String>) -> Self {
        self.mgf_algorithm = Some(algorithm.into());
        self
    }

    /// Sets the RSA-OAEP label bytes.
    pub fn oaep_params(mut self, label: impl Into<Vec<u8>>) -> Self {
        self.oaep_params = Some(label.into());
        self
    }

    /// Sets the ECDH-ES key derivation algorithm.
    pub fn key_derivation(mut self, algorithm: impl Into<String>) -> Self {
        self.key_derivation = Some(algorithm.into());
        self
    }

    /// Sets explicit ConcatKDF parameters.
    pub fn concat_kdf_params(mut self, params: ConcatKdfParams) -> Self {
        self.concat_kdf_params = Some(params);
        self
    }

    /// Sets the default ConcatKDF `AlgorithmID`.
    pub fn algorithm_id(mut self, value: impl Into<String>) -> Self {
        self.algorithm_id = Some(value.into());
        self
    }

    /// Sets the default ConcatKDF `PartyUInfo`.
    pub fn party_u_info(mut self, value: impl Into<String>) -> Self {
        self.party_u_info = Some(value.into());
        self
    }

    /// Sets the default ConcatKDF `PartyVInfo`.
    pub fn party_v_info(mut self, value: impl Into<String>) -> Self {
        self.party_v_info = Some(value.into());
        self
    }

    /// Sets the default ConcatKDF `SuppPubInfo`.
    pub fn supp_pub_info(mut self, value: impl Into<String>) -> Self {
        self.supp_pub_info = Some(value.into());
        self
    }

    /// Sets the default ConcatKDF `SuppPrivInfo`.
    pub fn supp_priv_info(mut self, value: impl Into<String>) -> Self {
        self.supp_priv_info = Some(value.into());
        self
    }

    /// Sets the ECDH-ES `xenc:RecipientKeyInfo`.
    pub fn recipient_key_info(mut self, key_info: KeyInfo) -> Self {
        self.recipient_key_info = Some(key_info);
        self
    }

    /// Sets the generated `xenc:EncryptedKey/@Id`.
    pub fn encrypted_key_id(mut self, id: impl Into<String>) -> Self {
        self.encrypted_key_id = Some(id.into());
        self
    }

    /// Sets the generated `xenc:EncryptedKey/@Recipient`.
    pub fn recipient(mut self, recipient: impl Into<String>) -> Self {
        self.recipient = Some(recipient.into());
        self
    }

    /// Sets the generated `xenc:CarriedKeyName`.
    pub fn carried_key_name(mut self, name: impl Into<String>) -> Self {
        self.carried_key_name = Some(name.into());
        self
    }

    /// Sets the generated `xenc:ReferenceList`.
    pub fn reference_list(mut self, list: ReferenceList) -> Self {
        self.reference_list = Some(list);
        self
    }

    /// Sets `EncryptedData/@Id`.
    pub fn id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }

    /// Sets `EncryptedData/@Type`.
    pub fn type_uri(mut self, type_uri: impl Into<String>) -> Self {
        self.type_uri = Some(type_uri.into());
        self
    }

    /// Sets `EncryptedData/@MimeType`.
    pub fn mime_type(mut self, mime_type: impl Into<String>) -> Self {
        self.mime_type = Some(mime_type.into());
        self
    }

    /// Sets `EncryptedData/@Encoding`.
    pub fn encoding(mut self, encoding: impl Into<String>) -> Self {
        self.encoding = Some(encoding.into());
        self
    }

    /// Sets additional `ds:KeyInfo` content.
    pub fn key_info(mut self, key_info: KeyInfo) -> Self {
        self.key_info = Some(key_info);
        self
    }

    /// Sets `ds:KeySize` on the content `EncryptionMethod`.
    pub fn key_size(mut self, key_size: u32) -> Self {
        self.key_size = Some(key_size);
        self
    }

    /// Writes the ciphertext to an explicit `CipherReference`.
    pub fn cipher_reference(mut self, reference: CipherReference) -> Self {
        self.cipher_reference = Some(reference);
        self
    }

    /// Writes the ciphertext to a `CipherReference` with this URI.
    pub fn cipher_reference_uri(mut self, uri: impl Into<String>) -> Self {
        self.cipher_reference_uri = Some(uri.into());
        self
    }

    /// Sets the `ds:Transform` URIs for the generated `CipherReference`.
    pub fn cipher_reference_transforms(mut self, transforms: Vec<String>) -> Self {
        self.cipher_reference_transforms = transforms;
        self
    }

    /// Sets the callback that receives the ciphertext for a
    /// `CipherReference`.
    pub fn on_ciphertext<F>(mut self, callback: F) -> Self
    where
        F: FnMut(&[u8]) + 'static,
    {
        self.on_ciphertext = Some(CiphertextCallback::new(callback));
        self
    }
}

/// Caller-supplied resolver for `xenc:CipherReference` URIs. Returns the
/// raw referenced octets; `None` when the URI is unknown. The library
/// never performs network access.
pub type CipherReferenceResolver<'a> = dyn Fn(&str) -> Option<Vec<u8>> + 'a;

/// Options for [`decrypt`], [`decrypt_document`], [`decrypt_model`] and
/// [`decrypt_element`]. Mirrors moxml-ruby's `Decryptor#decrypt`
/// keyword options.
#[derive(Default)]
pub struct DecryptOptions<'a> {
    /// Raw content encryption key (CEK).
    pub content_key: Option<Vec<u8>>,
    /// Key encryption key (RSA/EC/ML-KEM), or `Key::Hmac` for a raw
    /// content key (matching moxml-ruby's String `key:`).
    pub key: Option<Key>,
    /// Key map used when no direct key is supplied, keyed by KeyName /
    /// Recipient / CarriedKeyName (matching moxml-ruby's `key_map:`).
    pub key_map: HashMap<String, Key>,
    /// Caller resolver for `CipherReference` URIs.
    pub cipher_reference_resolver: Option<&'a CipherReferenceResolver<'a>>,
}

impl<'a> DecryptOptions<'a> {
    /// Empty options.
    pub fn new() -> DecryptOptions<'a> {
        DecryptOptions::default()
    }

    /// Sets the raw content encryption key.
    pub fn content_key(mut self, key: impl Into<Vec<u8>>) -> Self {
        self.content_key = Some(key.into());
        self
    }

    /// Sets the key encryption key (or a raw `Key::Hmac` content key).
    pub fn key(mut self, key: Key) -> Self {
        self.key = Some(key);
        self
    }

    /// Sets the key map.
    pub fn key_map(mut self, key_map: HashMap<String, Key>) -> Self {
        self.key_map = key_map;
        self
    }

    /// Adds one key map entry.
    pub fn key_entry(mut self, name: impl Into<String>, key: Key) -> Self {
        self.key_map.insert(name.into(), key);
        self
    }

    /// Sets the `CipherReference` resolver.
    pub fn cipher_reference_resolver(mut self, resolver: &'a CipherReferenceResolver<'a>) -> Self {
        self.cipher_reference_resolver = Some(resolver);
        self
    }
}

/// Result of decrypting an element in place with [`decrypt_element`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecryptedElement {
    /// The replacement element node (`Type=Element` or default).
    Element(NodeId),
    /// The plaintext bytes for `Type=Content` (the encrypted element was
    /// replaced with a text node).
    Content(Vec<u8>),
}

impl DecryptedElement {
    /// The replacement element node, if the result was an element.
    pub fn element(&self) -> Option<NodeId> {
        match self {
            DecryptedElement::Element(id) => Some(*id),
            DecryptedElement::Content(_) => None,
        }
    }

    /// The plaintext bytes, if the result was content.
    pub fn content(&self) -> Option<&[u8]> {
        match self {
            DecryptedElement::Element(_) => None,
            DecryptedElement::Content(bytes) => Some(bytes),
        }
    }
}

/// Model types that serialize as XML Encryption documents.
pub trait EncryptionModel {
    /// Serializes the model into a new [`Document`].
    fn to_document(&self) -> EncryptionResult<Document>;
    /// Serializes the model into XML text.
    fn to_xml(&self) -> EncryptionResult<String>;
}

impl EncryptionModel for EncryptedData {
    fn to_document(&self) -> EncryptionResult<Document> {
        serialize_data(self)
    }

    fn to_xml(&self) -> EncryptionResult<String> {
        to_xml_data(self)
    }
}

impl EncryptionModel for EncryptedKey {
    fn to_document(&self) -> EncryptionResult<Document> {
        serialize_key(self)
    }

    fn to_xml(&self) -> EncryptionResult<String> {
        to_xml_key(self)
    }
}

/// Serializes an `EncryptedData` or `EncryptedKey` model into a new
/// document (matching `Moxml::Encryption.serialize`).
pub fn serialize<M: EncryptionModel + ?Sized>(model: &M) -> EncryptionResult<Document> {
    model.to_document()
}

/// Serializes an `EncryptedData` or `EncryptedKey` model into XML text
/// (matching `Moxml::Encryption.to_xml`).
pub fn to_xml<M: EncryptionModel + ?Sized>(model: &M) -> EncryptionResult<String> {
    EncryptionModel::to_xml(model)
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

fn cipher_key_bytes(uri: &str) -> EncryptionResult<usize> {
    algorithms::content_key_bytes(uri).ok_or_else(|| EncryptionError::UnknownAlgorithm {
        category: "content_cipher".into(),
        uri: uri.to_string(),
    })
}

fn content_algorithm(options: &EncryptOptions) -> EncryptionResult<String> {
    let requested = options
        .algorithm
        .as_deref()
        .unwrap_or(DEFAULT_CONTENT_ALGORITHM);
    let uri = algorithm_uri(requested)?;
    if let Some(key_size) = options.key_size {
        let expected = cipher_key_bytes(&uri)?;
        if key_size as usize != expected * 8 {
            return Err(EncryptionError::Encryption(format!(
                "KeySize {key_size} is inconsistent with {uri}"
            )));
        }
    }
    Ok(uri)
}

fn coerce_content_key(key: &[u8], expected_bytes: usize) -> EncryptionResult<Vec<u8>> {
    if key.len() == expected_bytes {
        Ok(key.to_vec())
    } else {
        Err(EncryptionError::Key(format!(
            "content encryption key must be {expected_bytes} bytes, got {}",
            key.len()
        )))
    }
}

/// Returns the ML-KEM algorithm URI when the configured transport is an
/// ML-KEM direct key transport, mirroring moxml-ruby's
/// `ml_kem_transport`.
fn ml_kem_transport(options: &EncryptOptions) -> EncryptionResult<Option<String>> {
    if let Some(requested) = &options.key_algorithm {
        let uri = algorithm_uri(requested)?;
        if MlKemParam::from_uri(&uri).is_some() {
            return Ok(Some(uri));
        }
        return Ok(None);
    }
    if let Some(key) = &options.encryption_key {
        if let Some(uri) = algorithms::ml_kem::uri_for_key(key) {
            return Ok(Some(uri.to_string()));
        }
    }
    Ok(None)
}

fn key_info_for(encrypted_key: EncryptedKey) -> KeyInfo {
    KeyInfo {
        encrypted_keys: vec![encrypted_key],
        ..KeyInfo::default()
    }
}

fn merge_key_info(generated: Option<KeyInfo>, extra: Option<&KeyInfo>) -> Option<KeyInfo> {
    match (generated, extra) {
        (Some(generated), None) => Some(generated),
        (None, Some(extra)) => Some(extra.clone()),
        (None, None) => None,
        (Some(generated), Some(extra)) => {
            let mut encrypted_keys = generated.encrypted_keys;
            encrypted_keys.extend(extra.encrypted_keys.iter().cloned());
            let mut agreement_methods = generated.agreement_methods;
            agreement_methods.extend(extra.agreement_methods.iter().cloned());
            let mut raw_elements = generated.raw_elements;
            raw_elements.extend(extra.raw_elements.iter().cloned());
            Some(KeyInfo {
                id: extra.id.clone().or(generated.id),
                key_name: extra.key_name.clone().or(generated.key_name),
                key_value: extra.key_value.clone().or(generated.key_value),
                x509_data: extra.x509_data.clone().or(generated.x509_data),
                encrypted_keys,
                agreement_methods,
                raw_elements,
            })
        }
    }
}

fn reference_list_for(model: &ReferenceList) -> ReferenceList {
    model.clone()
}

fn rsa_encryption_method(
    uri: &str,
    options: &EncryptOptions,
) -> EncryptionResult<EncryptionMethod> {
    let digest = resolve_algorithm(options.digest_method.as_deref())?;
    let mgf = resolve_algorithm(options.mgf_algorithm.as_deref())?;
    if uri == RSA_OAEP_MGF1P_URI && mgf.is_some() {
        return Err(EncryptionError::Encryption(
            "rsa-oaep-mgf1p fixes MGF1-SHA1 and must not carry MGF".into(),
        ));
    }
    Ok(EncryptionMethod {
        algorithm: uri.to_string(),
        digest_method: digest,
        mgf_algorithm: mgf,
        oaep_params: options.oaep_params.clone(),
        ..EncryptionMethod::default()
    })
}

fn build_rsa_encrypted_key<R: TryCryptoRng + ?Sized>(
    cek: &[u8],
    key: &Key,
    options: &EncryptOptions,
    rng: &mut R,
) -> EncryptionResult<EncryptedKey> {
    let uri = algorithm_uri(
        options
            .key_algorithm
            .as_deref()
            .unwrap_or(RSA_OAEP_MGF1P_URI),
    )?;
    let method = rsa_encryption_method(&uri, options)?;
    if !matches!(
        uri.as_str(),
        RSA_PKCS1_URI | RSA_OAEP_MGF1P_URI | RSA_OAEP_URI
    ) {
        return Err(EncryptionError::UnknownAlgorithm {
            category: "key_transport".into(),
            uri,
        });
    }
    let wrapped = algorithms::wrap_key_with_rng(cek, &method, key, rng)?;
    Ok(EncryptedKey {
        base: EncryptedType {
            id: options.encrypted_key_id.clone(),
            encryption_method: Some(method),
            cipher_value: Some(wrapped),
            ..EncryptedType::default()
        },
        recipient: options.recipient.clone(),
        reference_list: options.reference_list.as_ref().map(reference_list_for),
        carried_key_name: options.carried_key_name.clone(),
    })
}

fn default_concat_kdf_params(
    options: &EncryptOptions,
    key_bits: usize,
) -> EncryptionResult<ConcatKdfParams> {
    let digest_uri = match options.digest_method.as_deref() {
        Some(value) => algorithm_uri(value)?,
        None => SHA256_URI.to_string(),
    };
    let supp_pub_info = match &options.supp_pub_info {
        Some(value) => value.clone(),
        None => algorithms::concat_kdf::encode_attribute(&(key_bits as u32).to_be_bytes()),
    };
    Ok(ConcatKdfParams {
        algorithm_id: Some(options.algorithm_id.clone().unwrap_or_else(|| "00".into())),
        party_u_info: Some(options.party_u_info.clone().unwrap_or_default()),
        party_v_info: Some(options.party_v_info.clone().unwrap_or_default()),
        supp_pub_info: Some(supp_pub_info),
        supp_priv_info: options.supp_priv_info.clone(),
        digest_method: Some(digest_uri),
    })
}

fn build_agreement<R: TryCryptoRng + ?Sized>(
    recipient_key: &Key,
    wrap_key_bytes: usize,
    options: &EncryptOptions,
    rng: &mut R,
) -> EncryptionResult<(Vec<u8>, AgreementMethod)> {
    let kdf_uri = algorithm_uri(options.key_derivation.as_deref().unwrap_or(CONCAT_KDF_URI))?;
    let params = match &options.concat_kdf_params {
        Some(params) => params.clone(),
        None => default_concat_kdf_params(options, wrap_key_bytes * 8)?,
    };
    let (kek, ephemeral) = algorithms::ecdh_es::derive_as_originator(
        recipient_key,
        wrap_key_bytes,
        Some(&params),
        &kdf_uri,
        rng,
    )?;
    let originator_key_info = KeyInfo {
        key_value: Some(KeyValue {
            ec_key_value: Some(EcKeyValue {
                named_curve_uri: Some(ephemeral.named_curve_uri().to_string()),
                public_key: Some(B64.encode(&ephemeral.point)),
            }),
            ..KeyValue::default()
        }),
        ..KeyInfo::default()
    };
    let agreement = AgreementMethod {
        algorithm: ECDH_ES_URI.into(),
        ka_nonce: None,
        key_derivation_method: Some(KeyDerivationMethod {
            algorithm: kdf_uri,
            concat_kdf_params: Some(params),
        }),
        originator_key_info: Some(originator_key_info),
        recipient_key_info: options.recipient_key_info.clone(),
    };
    Ok((kek, agreement))
}

fn build_ecdh_encrypted_key<R: TryCryptoRng + ?Sized>(
    cek: &[u8],
    recipient_key: &Key,
    options: &EncryptOptions,
    rng: &mut R,
) -> EncryptionResult<EncryptedKey> {
    let wrap_uri = match &options.key_wrap {
        Some(requested) => algorithm_uri(requested)?,
        None => algorithms::default_key_wrap_uri(cek.len())
            .ok_or_else(|| {
                EncryptionError::Key(format!(
                    "no AES KeyWrap size for a {}-byte content key",
                    cek.len()
                ))
            })?
            .to_string(),
    };
    let kek_bytes = algorithms::aes_key_wrap::key_bytes(&wrap_uri).ok_or_else(|| {
        EncryptionError::UnknownAlgorithm {
            category: "key_wrap".into(),
            uri: wrap_uri.clone(),
        }
    })?;
    let (kek, agreement) = build_agreement(recipient_key, kek_bytes, options, rng)?;
    let wrapped = algorithms::aes_key_wrap::wrap(&wrap_uri, cek, &kek)?;
    Ok(EncryptedKey {
        base: EncryptedType {
            id: options.encrypted_key_id.clone(),
            encryption_method: Some(EncryptionMethod::new(wrap_uri)),
            key_info: Some(KeyInfo {
                agreement_methods: vec![agreement],
                ..KeyInfo::default()
            }),
            cipher_value: Some(wrapped),
            ..EncryptedType::default()
        },
        recipient: options.recipient.clone(),
        reference_list: options.reference_list.as_ref().map(reference_list_for),
        carried_key_name: options.carried_key_name.clone(),
    })
}

fn wrap_content_key_with_rng<R: TryCryptoRng + ?Sized>(
    content_key: &[u8],
    encryption_key: &Key,
    options: &EncryptOptions,
    rng: &mut R,
) -> EncryptionResult<EncryptedKey> {
    match encryption_key {
        Key::Ecdsa(_) => build_ecdh_encrypted_key(content_key, encryption_key, options, rng),
        Key::Rsa { .. } => build_rsa_encrypted_key(content_key, encryption_key, options, rng),
        Key::MlKem { .. } => Err(EncryptionError::Encryption(
            "ML-KEM direct key transport derives the CEK from encapsulation; \
             content_key cannot be supplied"
                .into(),
        )),
        _ => Err(EncryptionError::Key(format!(
            "unsupported key encryption key ({})",
            describe_key(encryption_key)
        ))),
    }
}

fn resolve_content_key<R: TryCryptoRng + ?Sized>(
    algorithm: &str,
    options: &EncryptOptions,
    rng: &mut R,
) -> EncryptionResult<(Vec<u8>, Option<KeyInfo>)> {
    let key_bytes = cipher_key_bytes(algorithm)?;
    if let Some(explicit) = &options.content_key {
        if ml_kem_transport(options)?.is_some() {
            return Err(EncryptionError::Encryption(
                "ML-KEM direct key transport derives the CEK from encapsulation; \
                 content_key cannot be supplied"
                    .into(),
            ));
        }
        let cek = coerce_content_key(explicit, key_bytes)?;
        let generated = match options.encryption_key.as_ref() {
            Some(encryption_key) => {
                let encrypted_key = wrap_content_key_with_rng(&cek, encryption_key, options, rng)?;
                Some(key_info_for(encrypted_key))
            }
            None => None,
        };
        return Ok((cek, generated));
    }

    if let Some(kem_uri) = ml_kem_transport(options)? {
        let encryption_key = options.encryption_key.as_ref().ok_or_else(|| {
            EncryptionError::Encryption("no key, content_key or encryption_key supplied".into())
        })?;
        let method = EncryptionMethod::new(kem_uri.clone());
        let (ciphertext, cek) = algorithms::ml_kem::encapsulate(&kem_uri, encryption_key, rng)?;
        let encrypted_key = EncryptedKey {
            base: EncryptedType {
                id: options.encrypted_key_id.clone(),
                encryption_method: Some(method),
                cipher_value: Some(ciphertext),
                ..EncryptedType::default()
            },
            recipient: options.recipient.clone(),
            reference_list: options.reference_list.as_ref().map(reference_list_for),
            carried_key_name: options.carried_key_name.clone(),
        };
        return Ok((cek, Some(key_info_for(encrypted_key))));
    }

    let encryption_key = options.encryption_key.as_ref().ok_or_else(|| {
        EncryptionError::Encryption("no key, content_key or encryption_key supplied".into())
    })?;
    let cek = rng::random_bytes(rng, key_bytes)?;
    let encrypted_key = wrap_content_key_with_rng(&cek, encryption_key, options, rng)?;
    Ok((cek, Some(key_info_for(encrypted_key))))
}

fn assign_cipher_payload(data: &mut EncryptedData, ciphertext: Vec<u8>, options: &EncryptOptions) {
    let reference = options.cipher_reference.clone().or_else(|| {
        options
            .cipher_reference_uri
            .as_ref()
            .map(|uri| CipherReference {
                uri: uri.clone(),
                transforms: options.cipher_reference_transforms.clone(),
            })
    });
    if let Some(reference) = reference {
        data.base.cipher_reference = Some(reference);
        if let Some(callback) = &options.on_ciphertext {
            callback.call(&ciphertext);
        }
    } else {
        data.base.cipher_value = Some(ciphertext);
    }
}

fn encrypt_internal<R: TryCryptoRng + ?Sized>(
    data: &[u8],
    options: &EncryptOptions,
    type_override: Option<&str>,
    rng: &mut R,
) -> EncryptionResult<EncryptedData> {
    let algorithm = content_algorithm(options)?;
    let (cek, generated_key_info) = resolve_content_key(&algorithm, options, rng)?;
    let ciphertext = algorithms::encrypt_content_with_rng(&algorithm, data, &cek, rng)?;
    let method = EncryptionMethod {
        algorithm: algorithm.clone(),
        key_size: options.key_size,
        ..EncryptionMethod::default()
    };
    let mut model = EncryptedData {
        base: EncryptedType {
            id: options.id.clone(),
            type_uri: match type_override {
                Some(value) => Some(value.to_string()),
                None => options.type_uri.clone(),
            },
            mime_type: options.mime_type.clone(),
            encoding: options.encoding.clone(),
            encryption_method: Some(method),
            key_info: merge_key_info(generated_key_info, options.key_info.as_ref()),
            cipher_value: None,
            cipher_reference: None,
        },
    };
    assign_cipher_payload(&mut model, ciphertext, options);
    Ok(model)
}

/// Encrypts `data` and returns an `xenc:EncryptedData` model
/// (matching `Moxml::Encryption.encrypt`).
///
/// `options.content_key` encrypts directly under a raw CEK;
/// `options.encryption_key` generates a CEK and wraps/encapsulates it
/// with RSA-OAEP/PKCS1v1.5, ECDH-ES or direct ML-KEM.
pub fn encrypt(data: &[u8], options: &EncryptOptions) -> EncryptionResult<EncryptedData> {
    let mut rng = rng::OsRng;
    encrypt_with_rng(data, options, &mut rng)
}

/// [`encrypt`] drawing all randomness (CEK, IV, padding, OAEP seed,
/// ephemeral EC scalar, ML-KEM coins) from `rng`.
pub fn encrypt_with_rng<R: TryCryptoRng + ?Sized>(
    data: &[u8],
    options: &EncryptOptions,
    rng: &mut R,
) -> EncryptionResult<EncryptedData> {
    encrypt_internal(data, options, None, rng)
}

/// Encrypts an XML element and replaces it in place with the generated
/// `xenc:EncryptedData` element. The plaintext is the inclusive C14N
/// 1.0 serialization of the element. Defaults `Type` to
/// [`ENC_ELEMENT_TYPE`]. Returns the `EncryptedData` model.
pub fn encrypt_element(
    document: &mut Document,
    element: NodeId,
    options: &EncryptOptions,
) -> EncryptionResult<EncryptedData> {
    let mut rng = rng::OsRng;
    encrypt_element_with_rng(document, element, options, &mut rng)
}

/// [`encrypt_element`] drawing randomness from `rng`.
pub fn encrypt_element_with_rng<R: TryCryptoRng + ?Sized>(
    document: &mut Document,
    element: NodeId,
    options: &EncryptOptions,
    rng: &mut R,
) -> EncryptionResult<EncryptedData> {
    if document.node_kind(element)? != NodeKind::Element {
        return Err(EncryptionError::Document(
            "encrypt_element requires an element node".into(),
        ));
    }
    let c14n_options = C14nOptions {
        algorithm: C14nAlgorithm::Inclusive10,
        ..C14nOptions::default()
    };
    let plaintext = canonicalize_node(document, element, &c14n_options)
        .map_err(|err| EncryptionError::Encryption(format!("C14N of element failed: {err}")))?;
    let type_override = options.type_uri.as_deref().unwrap_or(ENC_ELEMENT_TYPE);
    let model = encrypt_internal(plaintext.as_bytes(), options, Some(type_override), rng)?;
    let encrypted_element = build_data_element(document, &model)?;
    if document.root() == element {
        document.set_root(encrypted_element)?;
    } else {
        document.insert_before(element, encrypted_element)?;
        document.remove_node(element)?;
    }
    Ok(model)
}

fn encrypted_key_ciphertext(encrypted_key: &EncryptedKey) -> EncryptionResult<&[u8]> {
    if encrypted_key.cipher_reference.is_some() {
        return Err(EncryptionError::Decryption(
            "EncryptedKey carries a CipherReference; resolve and supply the ciphertext explicitly"
                .into(),
        ));
    }
    encrypted_key
        .cipher_value
        .as_deref()
        .ok_or_else(|| EncryptionError::Decryption("EncryptedKey has no CipherValue".into()))
}

fn decrypt_transport_key(encrypted_key: &EncryptedKey, key: &Key) -> EncryptionResult<Vec<u8>> {
    let method = encrypted_key.encryption_method.as_ref().ok_or_else(|| {
        EncryptionError::Decryption("EncryptedKey has no EncryptionMethod".into())
    })?;
    let ciphertext = encrypted_key_ciphertext(encrypted_key)?;
    algorithms::unwrap_key(ciphertext, method, key)
}

fn extract_originator_key(key_info: &KeyInfo) -> Option<Key> {
    let signature_key_info = crate::signature::KeyInfo {
        id: key_info.id.clone(),
        key_name: key_info.key_name.clone(),
        x509_data: key_info.x509_data.clone(),
        key_value: key_info.key_value.clone(),
    };
    crate::signature::extract_key_from_key_info(&signature_key_info)
}

fn decrypt_ecdh_key(
    encrypted_key: &EncryptedKey,
    agreement: &AgreementMethod,
    key: &Key,
) -> EncryptionResult<Vec<u8>> {
    if !matches!(key, Key::Ecdsa(_)) {
        return Err(EncryptionError::Key(format!(
            "ECDH-ES EncryptedKey requires an EC private key, got {}",
            describe_key(key)
        )));
    }
    let wrap_uri = encrypted_key
        .encryption_method
        .as_ref()
        .map(|method| method.algorithm.as_str())
        .filter(|algorithm| !algorithm.is_empty())
        .ok_or_else(|| {
            EncryptionError::Decryption(
                "ECDH-ES EncryptedKey has no key wrap EncryptionMethod".into(),
            )
        })?;
    let wrap_bytes = algorithms::aes_key_wrap::key_bytes(wrap_uri).ok_or_else(|| {
        EncryptionError::UnknownAlgorithm {
            category: "key_wrap".into(),
            uri: wrap_uri.to_string(),
        }
    })?;
    let derivation = agreement.key_derivation_method.as_ref();
    let kdf_uri = derivation
        .map(|derivation| derivation.algorithm.as_str())
        .filter(|algorithm| !algorithm.is_empty())
        .unwrap_or(CONCAT_KDF_URI);
    let params = derivation.and_then(|derivation| derivation.concat_kdf_params.as_ref());
    let originator_key_info = agreement.originator_key_info.as_ref().ok_or_else(|| {
        EncryptionError::Decryption("ECDH-ES AgreementMethod has no OriginatorKeyInfo".into())
    })?;
    let originator = extract_originator_key(originator_key_info).ok_or_else(|| {
        EncryptionError::Decryption("ECDH-ES AgreementMethod has no OriginatorKeyInfo".into())
    })?;
    let ciphertext = encrypted_key_ciphertext(encrypted_key)?;
    let kek =
        algorithms::ecdh_es::derive_as_recipient(key, &originator, wrap_bytes, params, kdf_uri)?;
    algorithms::aes_key_wrap::unwrap(wrap_uri, ciphertext, &kek)
}

fn decrypt_encrypted_key(encrypted_key: &EncryptedKey, key: &Key) -> EncryptionResult<Vec<u8>> {
    let agreement = encrypted_key.key_info.as_ref().and_then(|key_info| {
        key_info
            .agreement_methods
            .iter()
            .find(|agreement| agreement.algorithm == ECDH_ES_URI)
    });
    if let Some(agreement) = agreement {
        decrypt_ecdh_key(encrypted_key, agreement, key)
    } else {
        decrypt_transport_key(encrypted_key, key)
    }
}

fn resolve_key_from_map<'a>(
    encrypted_key: &EncryptedKey,
    key_map: &'a HashMap<String, Key>,
) -> Option<&'a Key> {
    if key_map.is_empty() {
        return None;
    }
    let mut names: Vec<&str> = Vec::new();
    if let Some(key_info) = &encrypted_key.key_info {
        if let Some(agreement) = key_info
            .agreement_methods
            .iter()
            .find(|agreement| agreement.algorithm == ECDH_ES_URI)
        {
            if let Some(name) = agreement
                .recipient_key_info
                .as_ref()
                .and_then(|key_info| key_info.key_name.as_deref())
            {
                names.push(name);
            }
        }
        if let Some(name) = key_info.key_name.as_deref() {
            names.push(name);
        }
    }
    if let Some(recipient) = encrypted_key.recipient.as_deref() {
        names.push(recipient);
    }
    if let Some(carried) = encrypted_key.carried_key_name.as_deref() {
        names.push(carried);
    }
    for name in names {
        if let Some(key) = key_map.get(name) {
            return Some(key);
        }
    }
    if key_map.len() == 1 {
        return key_map.values().next();
    }
    None
}

fn resolve_cek_from_encrypted_keys(model: &EncryptedData, key: &Key) -> EncryptionResult<Vec<u8>> {
    let encrypted_keys = model
        .key_info
        .as_ref()
        .map(|key_info| key_info.encrypted_keys.as_slice())
        .unwrap_or(&[]);
    if encrypted_keys.is_empty() {
        return Err(EncryptionError::Decryption(
            "EncryptedData carries no EncryptedKey for the supplied key".into(),
        ));
    }
    let mut errors = Vec::new();
    for encrypted_key in encrypted_keys {
        match decrypt_encrypted_key(encrypted_key, key) {
            Ok(cek) => return Ok(cek),
            Err(error) => errors.push(error.to_string()),
        }
    }
    Err(EncryptionError::Decryption(format!(
        "could not decrypt any EncryptedKey: {}",
        errors.join("; ")
    )))
}

fn resolve_cek_with_key(model: &EncryptedData, key: &Key) -> EncryptionResult<Vec<u8>> {
    if let Key::Hmac(bytes) = key {
        return Ok(bytes.clone());
    }
    resolve_cek_from_encrypted_keys(model, key)
}

fn resolve_cek_from_key_map(
    model: &EncryptedData,
    key_map: &HashMap<String, Key>,
) -> EncryptionResult<Vec<u8>> {
    if let Some(name) = model
        .key_info
        .as_ref()
        .and_then(|key_info| key_info.key_name.as_deref())
    {
        if let Some(key) = key_map.get(name) {
            return resolve_cek_with_key(model, key);
        }
    }
    if key_map.is_empty() {
        return Err(EncryptionError::Decryption(
            "no key supplied for decryption".into(),
        ));
    }
    let encrypted_keys = model
        .key_info
        .as_ref()
        .map(|key_info| key_info.encrypted_keys.as_slice())
        .unwrap_or(&[]);
    for encrypted_key in encrypted_keys {
        if let Some(key) = resolve_key_from_map(encrypted_key, key_map) {
            if let Ok(cek) = decrypt_encrypted_key(encrypted_key, key) {
                return Ok(cek);
            }
        }
    }
    Err(EncryptionError::Decryption(
        "no key_map entry could decrypt the data".into(),
    ))
}

fn resolve_cek(model: &EncryptedData, options: &DecryptOptions<'_>) -> EncryptionResult<Vec<u8>> {
    if let Some(content_key) = &options.content_key {
        return Ok(content_key.clone());
    }
    if let Some(key) = &options.key {
        return resolve_cek_with_key(model, key);
    }
    resolve_cek_from_key_map(model, &options.key_map)
}

fn apply_cipher_reference_transforms(
    bytes: &[u8],
    transforms: &[String],
) -> EncryptionResult<Vec<u8>> {
    let mut current = bytes.to_vec();
    for transform in transforms {
        current = if transform == BASE64_TRANSFORM_URI {
            let text = std::str::from_utf8(&current).map_err(|_| {
                EncryptionError::Decryption(
                    "CipherReference base64 transform expects UTF-8 text".into(),
                )
            })?;
            let stripped: String = text.chars().filter(|ch| !ch.is_whitespace()).collect();
            B64.decode(stripped.as_bytes()).map_err(|err| {
                EncryptionError::Decryption(format!(
                    "CipherReference base64 transform failed: {err}"
                ))
            })?
        } else if let Some((algorithm, with_comments)) = c14n_algorithm(transform) {
            let document = Document::parse(&current).map_err(|err| {
                EncryptionError::Decryption(format!(
                    "CipherReference canonicalization transform failed: {err}"
                ))
            })?;
            let options = C14nOptions {
                with_comments,
                algorithm,
                inclusive_namespaces: Vec::new(),
            };
            crate::c14n_extra::canonicalize_with_algorithm(&document, &options)
                .map_err(|err| {
                    EncryptionError::Decryption(format!(
                        "CipherReference canonicalization transform failed: {err}"
                    ))
                })?
                .into_bytes()
        } else {
            return Err(EncryptionError::Unsupported(format!(
                "CipherReference transform {transform} is not supported"
            )));
        };
    }
    Ok(current)
}

fn c14n_algorithm(uri: &str) -> Option<(C14nAlgorithm, bool)> {
    Some(match uri {
        C14N_10_URI => (C14nAlgorithm::Inclusive10, false),
        C14N_10_COMMENTS_URI => (C14nAlgorithm::Inclusive10, true),
        C14N_11_URI => (C14nAlgorithm::Inclusive11, false),
        C14N_11_COMMENTS_URI => (C14nAlgorithm::Inclusive11, true),
        EXC_C14N_10_URI => (C14nAlgorithm::Exclusive10, false),
        EXC_C14N_10_COMMENTS_URI => (C14nAlgorithm::Exclusive10, true),
        _ => return None,
    })
}

fn ciphertext_for(
    model: &EncryptedData,
    options: &DecryptOptions<'_>,
) -> EncryptionResult<Vec<u8>> {
    if let Some(reference) = &model.cipher_reference {
        let Some(resolver) = options.cipher_reference_resolver else {
            return Err(EncryptionError::CipherReference(format!(
                "CipherReference {:?} requires a cipher_reference_resolver \
                 (no network access is performed)",
                reference.uri
            )));
        };
        let raw = resolver(&reference.uri).ok_or_else(|| {
            EncryptionError::CipherReference(format!(
                "cipher_reference_resolver has no entry for {:?}",
                reference.uri
            ))
        })?;
        return apply_cipher_reference_transforms(&raw, &reference.transforms);
    }
    model.cipher_value.clone().ok_or_else(|| {
        EncryptionError::Decryption(
            "EncryptedData has neither CipherValue nor CipherReference".into(),
        )
    })
}

/// Decrypts an `xenc:EncryptedData` XML document and returns the
/// plaintext bytes (matching `Moxml::Encryption.decrypt`).
pub fn decrypt(source: &str, options: &DecryptOptions<'_>) -> EncryptionResult<Vec<u8>> {
    let model = parse(source)?;
    decrypt_model(&model, options)
}

/// Decrypts the `xenc:EncryptedData` found in `document`.
pub fn decrypt_document(
    document: &Document,
    options: &DecryptOptions<'_>,
) -> EncryptionResult<Vec<u8>> {
    let model = parse_document(document)?;
    decrypt_model(&model, options)
}

/// Decrypts an `EncryptedData` model and returns the plaintext bytes.
pub fn decrypt_model(
    model: &EncryptedData,
    options: &DecryptOptions<'_>,
) -> EncryptionResult<Vec<u8>> {
    let cek = resolve_cek(model, options)?;
    let ciphertext = ciphertext_for(model, options)?;
    let method = model.encryption_method.as_ref().ok_or_else(|| {
        EncryptionError::Decryption("EncryptedData has no EncryptionMethod".into())
    })?;
    let uri = &method.algorithm;
    let key_bytes =
        algorithms::content_key_bytes(uri).ok_or_else(|| EncryptionError::UnknownAlgorithm {
            category: "content_cipher".into(),
            uri: uri.clone(),
        })?;
    if let Some(key_size) = method.key_size {
        if key_size as usize != key_bytes * 8 {
            return Err(EncryptionError::Decryption(format!(
                "KeySize {key_size} is inconsistent with {uri}"
            )));
        }
    }
    algorithms::decrypt_content(uri, &ciphertext, &cek)
}

fn replace_encrypted_element(
    document: &mut Document,
    element: NodeId,
    model: &EncryptedData,
    plaintext: &[u8],
) -> EncryptionResult<DecryptedElement> {
    if model.type_uri.as_deref() == Some(ENC_CONTENT_TYPE) {
        if document.root() == element {
            return Err(EncryptionError::Encryption(
                "cannot replace the document root with encrypted content".into(),
            ));
        }
        let text = String::from_utf8(plaintext.to_vec()).map_err(|_| {
            EncryptionError::Decryption("content plaintext is not valid UTF-8 text".into())
        })?;
        let text_node = document.create_text(&text)?;
        document.insert_before(element, text_node)?;
        document.remove_node(element)?;
        Ok(DecryptedElement::Content(plaintext.to_vec()))
    } else {
        let text = std::str::from_utf8(plaintext).map_err(|_| {
            EncryptionError::Decryption("element plaintext is not valid UTF-8 XML".into())
        })?;
        if document.root() == element {
            let parsed = Document::parse(text.as_bytes()).map_err(|err| {
                EncryptionError::Decryption(format!("cannot parse decrypted element: {err}"))
            })?;
            let new_root = document.import_node(&parsed, parsed.root())?;
            document.set_root(new_root)?;
            Ok(DecryptedElement::Element(new_root))
        } else {
            let fragment = Document::parse_fragment(text.as_bytes()).map_err(|err| {
                EncryptionError::Decryption(format!("cannot parse decrypted element: {err}"))
            })?;
            let nodes: Vec<NodeId> = fragment.nodes().to_vec();
            let mut first = None;
            for node in nodes {
                let imported = document.import_node(fragment.document(), node)?;
                document.insert_before(element, imported)?;
                if first.is_none() {
                    first = Some(imported);
                }
            }
            document.remove_node(element)?;
            first.map(DecryptedElement::Element).ok_or_else(|| {
                EncryptionError::Decryption("decrypted element plaintext is empty".into())
            })
        }
    }
}

/// Decrypts an `xenc:EncryptedData` element in place inside `document`.
///
/// For `Type=Content` the element is replaced by a text node and the
/// plaintext bytes are returned as [`DecryptedElement::Content`];
/// otherwise the element (or the document root) is replaced by the
/// parsed plaintext element and its node id is returned as
/// [`DecryptedElement::Element`].
pub fn decrypt_element(
    document: &mut Document,
    element: NodeId,
    options: &DecryptOptions<'_>,
) -> EncryptionResult<DecryptedElement> {
    let model = parse_element(document, element)?;
    let plaintext = decrypt_model(&model, options)?;
    replace_encrypted_element(document, element, &model, &plaintext)
}

/// Wraps `content_key` into an `xenc:EncryptedKey` model carrying
/// `method` and the raw cipher value.
///
/// For an RSA key the method is RSA-OAEP/RSAES-PKCS1-v1_5; for an AES
/// KeyWrap method with a raw `Key::Hmac` KEK it performs RFC 3394 key
/// wrap; for an EC key the method selects the AES KeyWrap algorithm
/// (or `ECDH-ES` for the default wrap) and an `AgreementMethod` is
/// generated with default ConcatKDF parameters.
pub fn encrypt_key(
    content_key: &[u8],
    method: &EncryptionMethod,
    key: &Key,
) -> EncryptionResult<EncryptedKey> {
    let mut rng = rng::OsRng;
    encrypt_key_with_rng(content_key, method, key, &mut rng)
}

/// [`encrypt_key`] with a caller-supplied RNG.
pub fn encrypt_key_with_rng<R: TryCryptoRng + ?Sized>(
    content_key: &[u8],
    method: &EncryptionMethod,
    key: &Key,
    rng: &mut R,
) -> EncryptionResult<EncryptedKey> {
    if matches!(key, Key::Ecdsa(_)) {
        let options = EncryptOptions {
            key_wrap: if algorithms::aes_key_wrap::key_bytes(&method.algorithm).is_some() {
                Some(method.algorithm.clone())
            } else if method.algorithm == ECDH_ES_URI || method.algorithm.is_empty() {
                None
            } else {
                return Err(EncryptionError::UnknownAlgorithm {
                    category: "key_wrap".into(),
                    uri: method.algorithm.clone(),
                });
            },
            digest_method: method.digest_method.clone(),
            ..EncryptOptions::default()
        };
        return build_ecdh_encrypted_key(content_key, key, &options, rng);
    }
    let cipher_value = algorithms::wrap_key_with_rng(content_key, method, key, rng)?;
    Ok(EncryptedKey {
        base: EncryptedType {
            encryption_method: Some(method.clone()),
            cipher_value: Some(cipher_value),
            ..EncryptedType::default()
        },
        ..EncryptedKey::default()
    })
}

/// Wraps `content_key` using the asymmetric/EC options in `options`
/// (matching moxml-ruby's `Encryptor#wrap_content_key`). The
/// encryption key is `options.encryption_key`.
pub fn encrypt_key_with_options(
    content_key: &[u8],
    options: &EncryptOptions,
) -> EncryptionResult<EncryptedKey> {
    let mut rng = rng::OsRng;
    encrypt_key_with_options_rng(content_key, options, &mut rng)
}

/// [`encrypt_key_with_options`] with a caller-supplied RNG.
pub fn encrypt_key_with_options_rng<R: TryCryptoRng + ?Sized>(
    content_key: &[u8],
    options: &EncryptOptions,
    rng: &mut R,
) -> EncryptionResult<EncryptedKey> {
    let encryption_key = options
        .encryption_key
        .as_ref()
        .ok_or_else(|| EncryptionError::Key("no encryption_key supplied".into()))?;
    wrap_content_key_with_rng(content_key, encryption_key, options, rng)
}

/// Decrypts an `xenc:EncryptedKey` XML document and returns the wrapped
/// content key bytes.
pub fn decrypt_key(source: &str, key: &Key) -> EncryptionResult<Vec<u8>> {
    let model = parse_encrypted_key(source)?;
    decrypt_key_model(&model, key)
}

/// Decrypts an `xenc:EncryptedKey` document model and returns the
/// wrapped content key bytes (ECDH-ES agreements and direct ML-KEM
/// encapsulation are handled from the model).
pub fn decrypt_key_model(model: &EncryptedKey, key: &Key) -> EncryptionResult<Vec<u8>> {
    decrypt_encrypted_key(model, key)
}

/// Decrypts the `xenc:EncryptedKey` found in `document`.
pub fn decrypt_key_document(document: &Document, key: &Key) -> EncryptionResult<Vec<u8>> {
    let model = parse_encrypted_key_document(document)?;
    decrypt_key_model(&model, key)
}

/// Decrypts an `xenc:EncryptedKey` XML document resolving the key from
/// `key_map` by KeyName / Recipient / CarriedKeyName (or the sole map
/// entry when the map has one element), matching moxml-ruby's
/// `Decryptor#decrypt_key(key_map:)`.
pub fn decrypt_key_with_map(
    source: &str,
    key_map: &HashMap<String, Key>,
) -> EncryptionResult<Vec<u8>> {
    let model = parse_encrypted_key(source)?;
    decrypt_key_model_with_map(&model, key_map)
}

/// [`decrypt_key_with_map`] for an `EncryptedKey` model.
pub fn decrypt_key_model_with_map(
    model: &EncryptedKey,
    key_map: &HashMap<String, Key>,
) -> EncryptionResult<Vec<u8>> {
    let key = resolve_key_from_map(model, key_map)
        .ok_or_else(|| EncryptionError::Key("no key supplied to decrypt EncryptedKey".into()))?;
    decrypt_encrypted_key(model, key)
}

/// Wraps `content_key` with the key transport algorithm described by
/// `method` and returns the raw ciphertext bytes (matching
/// `Moxml::Encryption::Algorithms` key transport).
///
/// Supports RSA-OAEP (`rsa-oaep-mgf1p`, `rsa-oaep` with
/// `ds:DigestMethod`/`xenc11:MGF`/`xenc:OAEPparams`),
/// RSAES-PKCS1-v1_5 and AES KeyWrap (with a raw `Key::Hmac` KEK).
/// ECDH-ES is a key agreement and is available through [`encrypt_key`]
/// and [`encrypt`]; ML-KEM is a direct key transport and errors here.
pub fn wrap_key(
    content_key: &[u8],
    method: &EncryptionMethod,
    key: &Key,
) -> EncryptionResult<Vec<u8>> {
    algorithms::wrap_key(content_key, method, key)
}

/// [`wrap_key`] with a caller-supplied RNG (deterministic OAEP/RSA
/// encryption).
pub fn wrap_key_with_rng<R: TryCryptoRng + ?Sized>(
    content_key: &[u8],
    method: &EncryptionMethod,
    key: &Key,
    rng: &mut R,
) -> EncryptionResult<Vec<u8>> {
    algorithms::wrap_key_with_rng(content_key, method, key, rng)
}

/// Unwraps a wrapped content key with the key transport algorithm
/// described by `method` and returns the plaintext key bytes.
///
/// Supports RSA-OAEP, RSAES-PKCS1-v1_5, AES KeyWrap (raw `Key::Hmac`
/// KEK) and direct ML-KEM decapsulation.
pub fn unwrap_key(
    ciphertext: &[u8],
    method: &EncryptionMethod,
    key: &Key,
) -> EncryptionResult<Vec<u8>> {
    algorithms::unwrap_key(ciphertext, method, key)
}

/// Encrypts `plaintext` with a content cipher algorithm (URI or alias)
/// and raw key, drawing randomness from the OS RNG.
pub fn encrypt_content(plaintext: &[u8], algorithm: &str, key: &[u8]) -> EncryptionResult<Vec<u8>> {
    let uri = algorithm_uri(algorithm)?;
    algorithms::encrypt_content(&uri, plaintext, key)
}

/// Encrypts `plaintext` with a content cipher algorithm, drawing the
/// IV and (for CBC) padding from `rng`.
pub fn encrypt_content_with_rng<R: TryCryptoRng + ?Sized>(
    plaintext: &[u8],
    algorithm: &str,
    key: &[u8],
    rng: &mut R,
) -> EncryptionResult<Vec<u8>> {
    let uri = algorithm_uri(algorithm)?;
    algorithms::encrypt_content_with_rng(&uri, plaintext, key, rng)
}

/// Decrypts `ciphertext` with a content cipher algorithm (URI or alias)
/// and raw key.
pub fn decrypt_content(
    ciphertext: &[u8],
    algorithm: &str,
    key: &[u8],
) -> EncryptionResult<Vec<u8>> {
    let uri = algorithm_uri(algorithm)?;
    algorithms::decrypt_content(&uri, ciphertext, key)
}
