//! W3C XML Signature (xmldsig-core) processing for moxml documents.
//!
//! Mirrors Ruby's `Moxml::Signature` model/serializer/parser/signer/
//! verifier flow with explicit key material.

pub mod context_policy;
mod key;
pub(crate) mod model;
pub mod pq;
pub mod xades;

pub use key::{EcdsaCurve, EcdsaMaterial, Key};
pub use model::*;

use crate::document::{Document, Error as DocError};

pub const DSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
pub const DSIG11_NS: &str = "http://www.w3.org/2009/xmldsig11#";
pub const DSIG_MORE_NS: &str = "http://www.w3.org/2001/04/xmldsig-more#";

/// XML Signature failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureError {
    UnknownAlgorithm {
        category: String,
        uri: String,
    },
    Signing(String),
    Verification(String),
    Transform(String),
    Canonicalization(String),
    Malformed(String),
    Key(String),
    Unsupported(String),
    /// A transform is not on the verification allowlist (XPath, XSLT,
    /// XInclude and extension transforms are refused, never ignored).
    UnsupportedTransform(String),
    /// A reference URI (or XPointer) does not resolve to a document
    /// element.
    ReferenceNotFound(String),
    /// A reference Id resolves to more than one element: ambiguous
    /// resolution is an XML Signature wrapping vector and is refused.
    AmbiguousId(String),
    Document(String),
}

impl std::fmt::Display for SignatureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignatureError::UnknownAlgorithm { category, uri } => {
                write!(f, "Unknown {category} algorithm: {uri}")
            }
            SignatureError::Signing(m) => write!(f, "signing failed: {m}"),
            SignatureError::Verification(m) => write!(f, "verification failed: {m}"),
            SignatureError::Transform(m) => write!(f, "transform failed: {m}"),
            SignatureError::Canonicalization(m) => write!(f, "canonicalization failed: {m}"),
            SignatureError::Malformed(m) => write!(f, "malformed signature: {m}"),
            SignatureError::Key(m) => write!(f, "key error: {m}"),
            SignatureError::Unsupported(m) => write!(f, "unsupported: {m}"),
            SignatureError::UnsupportedTransform(uri) => {
                write!(f, "unsupported transform: {uri}")
            }
            SignatureError::ReferenceNotFound(uri) => {
                write!(f, "reference does not resolve: {uri}")
            }
            SignatureError::AmbiguousId(id) => {
                write!(f, "ambiguous reference Id: {id}")
            }
            SignatureError::Document(m) => write!(f, "document error: {m}"),
        }
    }
}

impl std::error::Error for SignatureError {}

impl From<DocError> for SignatureError {
    fn from(e: DocError) -> Self {
        SignatureError::Document(e.to_string())
    }
}

pub type SignatureResult<T> = std::result::Result<T, SignatureError>;

// Crypto implementation follows in crypto.rs; sign/verify in this file.
mod crypto;

pub(crate) use crypto::extract_key_from_key_info;
mod verify;

pub use verify::{
    verify, verify_with_context, verify_with_key_map, verify_with_key_map_and_context, Coverage,
    ReferenceResult, SingleVerificationResult, VerificationCode, VerificationResult,
};

/// Options for signing a document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignOptions {
    pub signature_id: Option<String>,
    pub reference_uri: Option<String>,
    pub canonicalization_method: String,
    pub signature_method: String,
    pub digest_method: String,
    pub transforms: Vec<String>,
    pub key_info: Option<KeyInfo>,
    /// Optional SignatureContext for the draft -12 PQ algorithms
    /// (`Some(vec![])` is an explicit empty context; `None` is absent).
    pub signature_context: Option<Vec<u8>>,
}

impl Default for SignOptions {
    fn default() -> Self {
        SignOptions {
            signature_id: None,
            reference_uri: Some(String::new()),
            canonicalization_method: "http://www.w3.org/2001/10/xml-exc-c14n#".into(),
            signature_method: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256".into(),
            digest_method: "http://www.w3.org/2001/04/xmlenc#sha256".into(),
            transforms: vec!["http://www.w3.org/2000/09/xmldsig#enveloped-signature".into()],
            key_info: None,
            signature_context: None,
        }
    }
}

impl SignOptions {
    pub fn signature_id(mut self, id: &str) -> Self {
        self.signature_id = Some(id.to_string());
        self
    }
    pub fn reference_uri(mut self, uri: &str) -> Self {
        self.reference_uri = Some(uri.to_string());
        self
    }
    pub fn canonicalization_method(mut self, uri: &str) -> Self {
        self.canonicalization_method = uri.to_string();
        self
    }
    pub fn signature_method(mut self, uri: &str) -> Self {
        self.signature_method = uri.to_string();
        self
    }
    pub fn digest_method(mut self, uri: &str) -> Self {
        self.digest_method = uri.to_string();
        self
    }
    pub fn transforms(mut self, transforms: Vec<String>) -> Self {
        self.transforms = transforms;
        self
    }
    pub fn key_info(mut self, key_info: KeyInfo) -> Self {
        self.key_info = Some(key_info);
        self
    }
    /// Attach a SignatureContext (including an explicit empty context).
    pub fn signature_context(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.signature_context = Some(bytes.into());
        self
    }
}

/// Builds a signature model for `document` and signs it per spec §3.1.
pub fn sign(document: &Document, key: &Key, options: &SignOptions) -> SignatureResult<Signature> {
    let signed_info = SignedInfo::new(
        Some(AlgorithmMethod {
            algorithm: options.canonicalization_method.clone(),
            hmac_output_length: None,
            signature_context: SignatureContextParam::Absent,
        }),
        Some(AlgorithmMethod {
            algorithm: options.signature_method.clone(),
            hmac_output_length: None,
            signature_context: options
                .signature_context
                .as_ref()
                .map(|b| SignatureContextParam::Present(b.clone()))
                .unwrap_or(SignatureContextParam::Absent),
        }),
        vec![Reference::new(
            options.reference_uri.clone(),
            options
                .transforms
                .iter()
                .map(|t| Transform {
                    algorithm: t.clone(),
                    xpaths: Vec::new(),
                    inclusive_namespaces: Vec::new(),
                })
                .collect(),
            options.digest_method.clone(),
            String::new(),
        )],
    );
    let mut signature = Signature {
        id: options.signature_id.clone(),
        signed_info: Some(signed_info),
        signature_value: None,
        key_info: options.key_info.clone(),
        objects: Vec::new(),
    };

    // 1. Reference digests.
    {
        let si = signature.signed_info.as_mut().unwrap();
        for reference in &mut si.references {
            reference.digest_value = crypto::compute_reference_digest(document, reference, None)?;
        }
    }

    // 2. Canonicalize standalone SignedInfo and sign.
    let si = signature.signed_info.as_ref().unwrap();
    let signed_info_doc = serialize_signed_info(si)?;
    let c14n_opts =
        crypto::c14n_options(&si.canonicalization_method.as_ref().unwrap().algorithm, &[])?;
    let canonical =
        crate::c14n_extra::canonicalize_node(&signed_info_doc, signed_info_doc.root(), &c14n_opts)
            .map_err(|e| SignatureError::Canonicalization(e.to_string()))?;
    let sm = si.signature_method.as_ref().unwrap();
    let context = context_policy::resolve(&sm.algorithm, &sm.signature_context, None)
        .map_err(SignatureError::Signing)?;
    let value = crypto::sign_bytes(
        &sm.algorithm,
        sm.hmac_output_length,
        canonical.as_bytes(),
        key,
        &context,
    )?;
    signature.signature_value = Some(SignatureValue {
        id: None,
        value: Some(value),
    });
    Ok(signature)
}

/// Signs and attaches the serialized `ds:Signature` to the document root.
pub fn sign_and_attach(
    document: &mut Document,
    key: &Key,
    options: &SignOptions,
) -> SignatureResult<Signature> {
    let signature = sign(document, key, options)?;
    let sig_doc = serialize_signature(&signature)?;
    let root = document.root();
    let imported = document.import_node(&sig_doc, sig_doc.root())?;
    document.append_child(root, imported)?;
    Ok(signature)
}

impl Document {
    /// Signs this document and returns the signature model.
    pub fn sign(&self, key: &Key, options: &SignOptions) -> SignatureResult<Signature> {
        sign(self, key, options)
    }

    /// Signs and attaches the signature element to the document root.
    pub fn sign_and_attach(
        &mut self,
        key: &Key,
        options: &SignOptions,
    ) -> SignatureResult<Signature> {
        sign_and_attach(self, key, options)
    }

    /// Verifies signatures in this document.
    pub fn verify_signature(&self, key: Option<&Key>) -> SignatureResult<VerificationResult> {
        verify(self, key)
    }
}
