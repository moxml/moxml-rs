//! Plain-data model of the W3C XML Encryption 1.1 schema
//! (`xenc-schema.xsd` + `xenc-schema-11.xsd`), mirroring
//! `Moxml::Encryption::Model`.

use std::ops::{Deref, DerefMut};

/// Shared shape of `xenc:EncryptedData` and `xenc:EncryptedKey`
/// (`xenc:EncryptedType`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EncryptedType {
    /// `Id` attribute.
    pub id: Option<String>,
    /// `Type` attribute (for example `ENC_ELEMENT_TYPE` or
    /// `ENC_CONTENT_TYPE`).
    pub type_uri: Option<String>,
    /// `MimeType` attribute.
    pub mime_type: Option<String>,
    /// `Encoding` attribute.
    pub encoding: Option<String>,
    /// `xenc:EncryptionMethod` child.
    pub encryption_method: Option<EncryptionMethod>,
    /// `ds:KeyInfo` child.
    pub key_info: Option<KeyInfo>,
    /// Decoded `xenc:CipherValue` bytes.
    pub cipher_value: Option<Vec<u8>>,
    /// `xenc:CipherReference` child.
    pub cipher_reference: Option<CipherReference>,
}

impl EncryptedType {
    /// True when a `CipherReference` is present instead of an inline
    /// cipher value.
    pub fn has_cipher_reference(&self) -> bool {
        self.cipher_reference.is_some()
    }
}

/// `xenc:EncryptedData`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EncryptedData {
    /// The shared `EncryptedType` fields.
    pub base: EncryptedType,
}

impl EncryptedData {
    /// Wraps shared fields as `EncryptedData`.
    pub fn new(base: EncryptedType) -> EncryptedData {
        EncryptedData { base }
    }
}

impl Deref for EncryptedData {
    type Target = EncryptedType;

    fn deref(&self) -> &EncryptedType {
        &self.base
    }
}

impl DerefMut for EncryptedData {
    fn deref_mut(&mut self) -> &mut EncryptedType {
        &mut self.base
    }
}

impl From<EncryptedData> for EncryptedType {
    fn from(data: EncryptedData) -> EncryptedType {
        data.base
    }
}

/// `xenc:EncryptedKey` — an encrypted content encryption key.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EncryptedKey {
    /// The shared `EncryptedType` fields.
    pub base: EncryptedType,
    /// `Recipient` attribute.
    pub recipient: Option<String>,
    /// `xenc:ReferenceList` child.
    pub reference_list: Option<ReferenceList>,
    /// `xenc:CarriedKeyName` child text.
    pub carried_key_name: Option<String>,
}

impl EncryptedKey {
    /// Wraps shared fields as `EncryptedKey`.
    pub fn new(base: EncryptedType) -> EncryptedKey {
        EncryptedKey {
            base,
            recipient: None,
            reference_list: None,
            carried_key_name: None,
        }
    }
}

impl Deref for EncryptedKey {
    type Target = EncryptedType;

    fn deref(&self) -> &EncryptedType {
        &self.base
    }
}

impl DerefMut for EncryptedKey {
    fn deref_mut(&mut self) -> &mut EncryptedType {
        &mut self.base
    }
}

impl From<EncryptedKey> for EncryptedType {
    fn from(key: EncryptedKey) -> EncryptedType {
        key.base
    }
}

/// `xenc:EncryptionMethod`. The typed children cover the XML Encryption
/// 1.1 parameters used by the supported algorithms: `ds:KeySize`,
/// `xenc:OAEPparams`, `ds:DigestMethod` and `xenc11:MGF`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EncryptionMethod {
    /// `Algorithm` URI.
    pub algorithm: String,
    /// `ds:KeySize` value.
    pub key_size: Option<u32>,
    /// `ds:DigestMethod/@Algorithm` URI.
    pub digest_method: Option<String>,
    /// `xenc11:MGF/@Algorithm` URI.
    pub mgf_algorithm: Option<String>,
    /// Decoded `xenc:OAEPparams` label bytes.
    pub oaep_params: Option<Vec<u8>>,
}

impl EncryptionMethod {
    /// Builds an `EncryptionMethod` for `algorithm`.
    pub fn new(algorithm: impl Into<String>) -> EncryptionMethod {
        EncryptionMethod {
            algorithm: algorithm.into(),
            ..EncryptionMethod::default()
        }
    }

    /// Sets the optional `ds:KeySize`.
    pub fn with_key_size(mut self, key_size: u32) -> EncryptionMethod {
        self.key_size = Some(key_size);
        self
    }

    /// Sets the optional `ds:DigestMethod` URI.
    pub fn with_digest_method(mut self, uri: impl Into<String>) -> EncryptionMethod {
        self.digest_method = Some(uri.into());
        self
    }

    /// Sets the optional `xenc11:MGF` URI.
    pub fn with_mgf_algorithm(mut self, uri: impl Into<String>) -> EncryptionMethod {
        self.mgf_algorithm = Some(uri.into());
        self
    }

    /// Sets the optional `xenc:OAEPparams` label bytes.
    pub fn with_oaep_params(mut self, label: impl Into<Vec<u8>>) -> EncryptionMethod {
        self.oaep_params = Some(label.into());
        self
    }
}

/// `xenc:CipherReference`. `transforms` is a list of algorithm URIs
/// applied to the dereferenced octets.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CipherReference {
    /// `URI` attribute.
    pub uri: String,
    /// `ds:Transform/@Algorithm` URIs from `xenc:Transforms`.
    pub transforms: Vec<String>,
}

impl CipherReference {
    /// Builds a CipherReference for `uri`.
    pub fn new(uri: impl Into<String>) -> CipherReference {
        CipherReference {
            uri: uri.into(),
            transforms: Vec::new(),
        }
    }
}

/// `ds:KeyInfo` as used inside `EncryptedData` / `EncryptedKey` and as
/// the content of `xenc:OriginatorKeyInfo` / `xenc:RecipientKeyInfo`.
///
/// `key_value` and `x509_data` reuse the XML Signature model classes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeyInfo {
    /// `Id` attribute.
    pub id: Option<String>,
    /// `ds:KeyName` text.
    pub key_name: Option<String>,
    /// `ds:KeyValue`.
    pub key_value: Option<crate::signature::KeyValue>,
    /// `ds:X509Data`.
    pub x509_data: Option<crate::signature::X509Data>,
    /// Encrypted content keys carried in this KeyInfo.
    pub encrypted_keys: Vec<EncryptedKey>,
    /// Agreement methods carried in this KeyInfo.
    pub agreement_methods: Vec<AgreementMethod>,
    /// Unknown child elements, serialized as XML strings.
    pub raw_elements: Vec<String>,
}

impl KeyInfo {
    /// True when the KeyInfo carries no information at all.
    pub fn is_empty(&self) -> bool {
        self.key_name.is_none()
            && self.key_value.is_none()
            && self.x509_data.is_none()
            && self.encrypted_keys.is_empty()
            && self.agreement_methods.is_empty()
            && self.raw_elements.is_empty()
    }
}

/// `xenc:ReferenceList` — `DataReference` / `KeyReference` entries.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReferenceList {
    /// `xenc:DataReference/@URI` values.
    pub data_references: Vec<String>,
    /// `xenc:KeyReference/@URI` values.
    pub key_references: Vec<String>,
}

/// `xenc:AgreementMethod` (XML Encryption 1.1 §5.6). Carries the key
/// derivation method and originator/recipient key info used by ECDH-ES.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AgreementMethod {
    /// `Algorithm` URI.
    pub algorithm: String,
    /// Decoded `xenc:KA-Nonce` bytes.
    pub ka_nonce: Option<Vec<u8>>,
    /// `xenc11:KeyDerivationMethod` child.
    pub key_derivation_method: Option<KeyDerivationMethod>,
    /// `xenc:OriginatorKeyInfo` child.
    pub originator_key_info: Option<KeyInfo>,
    /// `xenc:RecipientKeyInfo` child.
    pub recipient_key_info: Option<KeyInfo>,
}

/// `xenc11:KeyDerivationMethod`. For ConcatKDF it carries
/// `ConcatKDFParams`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeyDerivationMethod {
    /// `Algorithm` URI.
    pub algorithm: String,
    /// `xenc11:ConcatKDFParams` child.
    pub concat_kdf_params: Option<ConcatKdfParams>,
}

/// `xenc11:ConcatKDFParams`. The five hexBinary attributes are kept
/// exactly as they appear on the wire (the XML Encryption 1.1
/// padding-bits-octet encoding).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConcatKdfParams {
    /// `AlgorithmID` hex string.
    pub algorithm_id: Option<String>,
    /// `PartyUInfo` hex string.
    pub party_u_info: Option<String>,
    /// `PartyVInfo` hex string.
    pub party_v_info: Option<String>,
    /// `SuppPubInfo` hex string.
    pub supp_pub_info: Option<String>,
    /// `SuppPrivInfo` hex string.
    pub supp_priv_info: Option<String>,
    /// `ds:DigestMethod/@Algorithm` URI.
    pub digest_method: Option<String>,
}
