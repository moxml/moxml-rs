//! XAdES baseline signer (ETSI EN 319 132-1: B-B, B-T, B-LT, B-LTA).
//!
//! The `ds:Signature` (with `ds:Object/xades:QualifyingProperties`) is
//! appended to the document root. No network access is performed:
//! timestamp tokens, certificates, CRLs and OCSP responses are supplied
//! by the caller.

use std::cell::RefCell;
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;

use crate::c14n_extra::canonicalize_node;
use crate::document::{Document, NodeId};
use crate::signature::crypto;
use crate::signature::model::serialize_signature;
use crate::signature::{
    context_policy, EcdsaMaterial, Key, KeyInfo, ObjectElement, Reference, Signature,
    SignatureContextParam, SignatureError, SignatureValue, SignedInfo, Transform, Transforms,
    X509Data,
};

use super::model::{
    ArchiveTimeStamp, Cert, CertDigest, CertificateValues, QualifyingProperties, RevocationValues,
    SignatureTimeStamp, SignedProperties, SignedSignatureProperties, SigningCertificateV2,
    UnsignedProperty,
};
use super::parser::Parser;
use super::serializer::Serializer;
use super::x509::X509Certificate;
use super::{
    Profile, XadesError, XadesResult, DSIG_NS, SIGNED_PROPERTIES_TYPE, XADES141_NS, XADES_NS,
};

/// Default canonicalization algorithm (exclusive C14N 1.0).
pub const DEFAULT_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
/// Default digest algorithm (SHA-256).
pub const DEFAULT_DIGEST: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
/// Enveloped-signature transform URI.
const ENVELOPED_SIGNATURE: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

/// Caller-supplied RFC 3161 timestamp provider.
///
/// Receives the exact octets to timestamp and returns the DER bytes of
/// an RFC 3161 `TimeStampToken` (obtained from a TSA by the caller).
type TimestampCallback = Box<dyn FnMut(&[u8]) -> XadesResult<Vec<u8>>>;

pub struct TimestampProvider {
    inner: RefCell<TimestampCallback>,
}

impl TimestampProvider {
    pub fn new<F>(provider: F) -> TimestampProvider
    where
        F: FnMut(&[u8]) -> XadesResult<Vec<u8>> + 'static,
    {
        TimestampProvider {
            inner: RefCell::new(Box::new(provider)),
        }
    }

    pub fn timestamp(&self, data: &[u8]) -> XadesResult<Vec<u8>> {
        (self.inner.borrow_mut())(data)
    }
}

/// Options for [`sign`].
pub struct SignOptions {
    pub profile: Profile,
    /// Signing certificate (required).
    pub certificate: Option<X509Certificate>,
    /// Additional chain certificates embedded in `ds:KeyInfo`.
    pub chain: Vec<X509Certificate>,
    /// Override the default `ds:KeyInfo` built from the certificate.
    pub key_info: Option<KeyInfo>,
    pub signature_id: Option<String>,
    pub signed_properties_id: Option<String>,
    pub qualifying_properties_id: Option<String>,
    pub unsigned_properties_id: Option<String>,
    pub certificate_uri: Option<String>,
    pub certificate_digest_method: Option<String>,
    pub canonicalization_method: Option<String>,
    pub digest_method: Option<String>,
    pub signature_method: Option<String>,
    pub signature_context: Option<Vec<u8>>,
    /// `None` selects the enveloped-signature transform; `Some(vec![])`
    /// selects no transforms.
    pub transforms: Option<Vec<String>>,
    pub reference_uri: String,
    pub signing_time: Option<String>,
    pub timestamp_provider: Option<TimestampProvider>,
    pub archive_timestamp_provider: Option<TimestampProvider>,
    pub crls: Vec<Vec<u8>>,
    pub ocsp_responses: Vec<Vec<u8>>,
    /// Validation certificates for B-LT/B-LTA; default is the signing
    /// certificate plus `chain`.
    pub validation_certificates: Option<Vec<X509Certificate>>,
}

impl Default for SignOptions {
    fn default() -> SignOptions {
        SignOptions {
            profile: Profile::BB,
            certificate: None,
            chain: Vec::new(),
            key_info: None,
            signature_id: None,
            signed_properties_id: None,
            qualifying_properties_id: None,
            unsigned_properties_id: None,
            certificate_uri: None,
            certificate_digest_method: None,
            canonicalization_method: None,
            digest_method: None,
            signature_method: None,
            signature_context: None,
            transforms: None,
            reference_uri: String::new(),
            signing_time: None,
            timestamp_provider: None,
            archive_timestamp_provider: None,
            crls: Vec::new(),
            ocsp_responses: Vec::new(),
            validation_certificates: None,
        }
    }
}

impl SignOptions {
    pub fn profile(mut self, profile: Profile) -> SignOptions {
        self.profile = profile;
        self
    }

    pub fn certificate(mut self, certificate: X509Certificate) -> SignOptions {
        self.certificate = Some(certificate);
        self
    }

    pub fn chain(mut self, chain: Vec<X509Certificate>) -> SignOptions {
        self.chain = chain;
        self
    }

    pub fn key_info(mut self, key_info: KeyInfo) -> SignOptions {
        self.key_info = Some(key_info);
        self
    }

    pub fn signature_id(mut self, id: impl Into<String>) -> SignOptions {
        self.signature_id = Some(id.into());
        self
    }

    pub fn signed_properties_id(mut self, id: impl Into<String>) -> SignOptions {
        self.signed_properties_id = Some(id.into());
        self
    }

    pub fn qualifying_properties_id(mut self, id: impl Into<String>) -> SignOptions {
        self.qualifying_properties_id = Some(id.into());
        self
    }

    pub fn unsigned_properties_id(mut self, id: impl Into<String>) -> SignOptions {
        self.unsigned_properties_id = Some(id.into());
        self
    }

    pub fn certificate_uri(mut self, uri: impl Into<String>) -> SignOptions {
        self.certificate_uri = Some(uri.into());
        self
    }

    pub fn certificate_digest_method(mut self, uri: impl Into<String>) -> SignOptions {
        self.certificate_digest_method = Some(uri.into());
        self
    }

    pub fn canonicalization_method(mut self, uri: impl Into<String>) -> SignOptions {
        self.canonicalization_method = Some(uri.into());
        self
    }

    pub fn digest_method(mut self, uri: impl Into<String>) -> SignOptions {
        self.digest_method = Some(uri.into());
        self
    }

    pub fn signature_method(mut self, uri: impl Into<String>) -> SignOptions {
        self.signature_method = Some(uri.into());
        self
    }

    pub fn signature_context(mut self, bytes: impl Into<Vec<u8>>) -> SignOptions {
        self.signature_context = Some(bytes.into());
        self
    }

    pub fn transforms(mut self, transforms: Vec<String>) -> SignOptions {
        self.transforms = Some(transforms);
        self
    }

    pub fn reference_uri(mut self, uri: impl Into<String>) -> SignOptions {
        self.reference_uri = uri.into();
        self
    }

    pub fn signing_time(mut self, value: impl Into<String>) -> SignOptions {
        self.signing_time = Some(value.into());
        self
    }

    pub fn timestamp_provider<F>(mut self, provider: F) -> SignOptions
    where
        F: FnMut(&[u8]) -> XadesResult<Vec<u8>> + 'static,
    {
        self.timestamp_provider = Some(TimestampProvider::new(provider));
        self
    }

    pub fn archive_timestamp_provider<F>(mut self, provider: F) -> SignOptions
    where
        F: FnMut(&[u8]) -> XadesResult<Vec<u8>> + 'static,
    {
        self.archive_timestamp_provider = Some(TimestampProvider::new(provider));
        self
    }

    pub fn crls(mut self, crls: Vec<Vec<u8>>) -> SignOptions {
        self.crls = crls;
        self
    }

    pub fn ocsp_responses(mut self, responses: Vec<Vec<u8>>) -> SignOptions {
        self.ocsp_responses = responses;
        self
    }

    pub fn validation_certificates(mut self, certificates: Vec<X509Certificate>) -> SignOptions {
        self.validation_certificates = Some(certificates);
        self
    }
}

/// Outcome of [`sign`].
#[derive(Debug, Clone)]
pub struct SigningResult {
    /// The attached `ds:Signature` element.
    pub signature_element: NodeId,
    pub signature: Signature,
    pub profile: Profile,
    pub signing_time: String,
    pub qualifying_properties: QualifyingProperties,
    pub signature_value: Vec<u8>,
}

impl SigningResult {
    pub fn profile_label(&self) -> &'static str {
        self.profile.label()
    }

    pub fn signature_id(&self) -> Option<&str> {
        self.signature.id.as_deref()
    }
}

/// Signs `document` with an XAdES baseline profile. The `ds:Signature`
/// (with `ds:Object/xades:QualifyingProperties`) is appended to the
/// document root.
pub fn sign(
    document: &mut Document,
    key: &Key,
    options: &SignOptions,
) -> XadesResult<SigningResult> {
    let profile = options.profile;
    let certificate = options
        .certificate
        .as_ref()
        .ok_or(XadesError::MissingCertificate)?
        .clone();
    let signature_id = options
        .signature_id
        .clone()
        .unwrap_or_else(|| format!("Signature-{}", random_id()));
    let signed_properties_id = options
        .signed_properties_id
        .clone()
        .unwrap_or_else(|| format!("SignedProperties-{}", random_id()));
    let c14n_uri = options
        .canonicalization_method
        .clone()
        .unwrap_or_else(|| DEFAULT_C14N.to_string());
    let digest_uri = options
        .digest_method
        .clone()
        .unwrap_or_else(|| DEFAULT_DIGEST.to_string());
    let signature_method_uri = match &options.signature_method {
        Some(uri) => uri.clone(),
        None => default_signature_method(key)?,
    };
    let signing_time = options.signing_time.clone().unwrap_or_else(now_utc_string);

    let qualifying_properties = build_qualifying_properties_model(
        &certificate,
        &signature_id,
        &signed_properties_id,
        &signing_time,
        options,
    )?;
    let key_info = options
        .key_info
        .clone()
        .unwrap_or_else(|| default_key_info(&certificate, &options.chain));
    let mut signature_model = build_signature_model(
        &signature_id,
        &signed_properties_id,
        &c14n_uri,
        &digest_uri,
        &signature_method_uri,
        key_info,
        options,
    );

    // Serialize the signature with its QualifyingProperties and attach
    // it to the document root before computing reference digests.
    let mut signature_document = serialize_signature(&signature_model)?;
    let signature_root = signature_document.root();
    let object_element = signature_document
        .child_elements(signature_root)?
        .into_iter()
        .find(|child| {
            signature_document.local_name(*child).ok().as_deref() == Some("Object")
                && signature_document
                    .namespace_uri(*child)
                    .ok()
                    .flatten()
                    .as_deref()
                    == Some(DSIG_NS)
        })
        .ok_or_else(|| XadesError::Malformed("serialized signature has no ds:Object".into()))?;
    let serializer = Serializer::new();
    let qp_in_document =
        serializer.build_qualifying_properties(&qualifying_properties, &mut signature_document)?;
    signature_document.append_child(object_element, qp_in_document)?;

    let root = document.root();
    let signature_element = document.import_node(&signature_document, signature_root)?;
    document.append_child(root, signature_element)?;

    // 1. Reference digests.
    let signed_info_element = find_child_in_ns(document, signature_element, "SignedInfo", DSIG_NS)
        .ok_or_else(|| XadesError::Malformed("Signature has no SignedInfo".into()))?;
    let reference_elements = children_in_ns(document, signed_info_element, "Reference", DSIG_NS);
    let mut digests = Vec::new();
    {
        let signed_info = signature_model
            .signed_info
            .as_ref()
            .ok_or_else(|| XadesError::Malformed("signature has no SignedInfo model".into()))?;
        for reference in &signed_info.references {
            digests.push(crypto::compute_reference_digest(
                document,
                reference,
                Some(signature_element),
            )?);
        }
    }
    for (index, value) in digests.iter().enumerate() {
        signature_model
            .signed_info
            .as_mut()
            .expect("signed_info was built above")
            .references[index]
            .digest_value = value.clone();
        let reference_element = reference_elements.get(index).ok_or_else(|| {
            XadesError::Malformed(format!(
                "signature Reference {index} missing after serialization"
            ))
        })?;
        let digest_value_element =
            find_child_in_ns(document, *reference_element, "DigestValue", DSIG_NS)
                .ok_or_else(|| XadesError::Malformed("Reference has no DigestValue".into()))?;
        document.set_content(digest_value_element, value)?;
    }

    // 2. Canonicalize SignedInfo and sign.
    let (canonical, signature_method_uri, context) = {
        let signed_info = signature_model
            .signed_info
            .as_ref()
            .ok_or_else(|| XadesError::Malformed("signature has no SignedInfo model".into()))?;
        let c14n = signed_info
            .canonicalization_method
            .as_ref()
            .map(|method| method.algorithm.clone())
            .unwrap_or_else(|| DEFAULT_C14N.to_string());
        let canonical = crypto::c14n_signed_info(document, signed_info_element, &c14n, &[])?;
        let method = signed_info
            .signature_method
            .as_ref()
            .ok_or_else(|| XadesError::Malformed("SignedInfo has no SignatureMethod".into()))?;
        let context = context_policy::resolve(&method.algorithm, &method.signature_context, None)
            .map_err(SignatureError::Signing)?;
        (canonical, method.algorithm.clone(), context)
    };
    let signature_bytes = crypto::sign_bytes(
        &signature_method_uri,
        None,
        canonical.as_bytes(),
        key,
        &context,
    )?;
    let signature_value_element =
        find_child_in_ns(document, signature_element, "SignatureValue", DSIG_NS)
            .ok_or_else(|| XadesError::Malformed("Signature has no SignatureValue".into()))?;
    document.set_content(signature_value_element, &B64.encode(&signature_bytes))?;
    signature_model.signature_value = Some(SignatureValue {
        id: None,
        value: Some(signature_bytes.clone()),
    });

    // 3. Unsigned properties by profile.
    let qualifying_element = Parser::new()
        .find_qualifying_properties(document, signature_element)
        .ok_or_else(|| {
            XadesError::Malformed(
                "signature has no QualifyingProperties after serialization".into(),
            )
        })?;
    let mut usp_element = find_usp_element(document, qualifying_element);
    let mut counters: HashMap<&'static str, usize> = HashMap::new();
    match profile {
        Profile::BB => {}
        Profile::BT => add_signature_time_stamp(
            document,
            signature_element,
            qualifying_element,
            &mut usp_element,
            &c14n_uri,
            options,
            &mut counters,
        )?,
        Profile::BLT => {
            add_signature_time_stamp(
                document,
                signature_element,
                qualifying_element,
                &mut usp_element,
                &c14n_uri,
                options,
                &mut counters,
            )?;
            add_validation_data(
                document,
                qualifying_element,
                &mut usp_element,
                &certificate,
                options,
                &mut counters,
            )?;
        }
        Profile::BLTA => {
            add_signature_time_stamp(
                document,
                signature_element,
                qualifying_element,
                &mut usp_element,
                &c14n_uri,
                options,
                &mut counters,
            )?;
            add_validation_data(
                document,
                qualifying_element,
                &mut usp_element,
                &certificate,
                options,
                &mut counters,
            )?;
            add_archive_time_stamp(
                document,
                signature_element,
                qualifying_element,
                &mut usp_element,
                &c14n_uri,
                options,
                &mut counters,
            )?;
        }
    }

    Ok(SigningResult {
        signature_element,
        signature: signature_model,
        profile,
        signing_time,
        qualifying_properties,
        signature_value: signature_bytes,
    })
}

fn build_qualifying_properties_model(
    certificate: &X509Certificate,
    signature_id: &str,
    signed_properties_id: &str,
    signing_time: &str,
    options: &SignOptions,
) -> XadesResult<QualifyingProperties> {
    let digest_uri = options
        .certificate_digest_method
        .clone()
        .unwrap_or_else(|| DEFAULT_DIGEST.to_string());
    let digest_value = digest_base64(&digest_uri, certificate.der())?;
    let issuer_serial_v2 = B64.encode(certificate.issuer_and_serial_der());
    let mut cert = Cert::new(CertDigest::new(digest_uri, digest_value))
        .with_issuer_serial_v2(issuer_serial_v2);
    if let Some(uri) = &options.certificate_uri {
        cert = cert.with_uri(uri.clone());
    }
    let signed = SignedProperties {
        id: Some(signed_properties_id.to_string()),
        signed_signature_properties: Some(SignedSignatureProperties {
            id: None,
            signing_time: Some(signing_time.to_string()),
            signing_certificate_v2: Some(SigningCertificateV2::new(vec![cert])),
        }),
    };
    Ok(QualifyingProperties {
        target: Some(format!("#{signature_id}")),
        id: options.qualifying_properties_id.clone(),
        signed_properties: Some(signed),
        unsigned_properties: None,
    })
}

fn build_signature_model(
    signature_id: &str,
    signed_properties_id: &str,
    c14n_uri: &str,
    digest_uri: &str,
    signature_method_uri: &str,
    key_info: KeyInfo,
    options: &SignOptions,
) -> Signature {
    let document_transforms: Vec<Transform> = match &options.transforms {
        Some(list) => list
            .iter()
            .map(|algorithm| Transform {
                algorithm: algorithm.clone(),
                xpaths: Vec::new(),
                inclusive_namespaces: Vec::new(),
            })
            .collect(),
        None => vec![Transform {
            algorithm: ENVELOPED_SIGNATURE.to_string(),
            xpaths: Vec::new(),
            inclusive_namespaces: Vec::new(),
        }],
    };
    let document_reference = Reference {
        id: None,
        uri: Some(options.reference_uri.clone()),
        type_: None,
        transforms: if document_transforms.is_empty() {
            None
        } else {
            Some(Transforms {
                transforms: document_transforms,
            })
        },
        digest_method: Some(crate::signature::DigestMethod {
            algorithm: digest_uri.to_string(),
        }),
        digest_value: String::new(),
    };
    let signed_properties_reference = Reference {
        id: None,
        uri: Some(format!("#{signed_properties_id}")),
        type_: Some(SIGNED_PROPERTIES_TYPE.to_string()),
        transforms: Some(Transforms {
            transforms: vec![Transform {
                algorithm: c14n_uri.to_string(),
                xpaths: Vec::new(),
                inclusive_namespaces: Vec::new(),
            }],
        }),
        digest_method: Some(crate::signature::DigestMethod {
            algorithm: digest_uri.to_string(),
        }),
        digest_value: String::new(),
    };
    let signature_context = options
        .signature_context
        .as_ref()
        .map(|bytes| SignatureContextParam::Present(bytes.clone()))
        .unwrap_or(SignatureContextParam::Absent);
    let signed_info = SignedInfo::new(
        Some(crate::signature::AlgorithmMethod {
            algorithm: c14n_uri.to_string(),
            hmac_output_length: None,
            signature_context: SignatureContextParam::Absent,
        }),
        Some(crate::signature::AlgorithmMethod {
            algorithm: signature_method_uri.to_string(),
            hmac_output_length: None,
            signature_context,
        }),
        vec![document_reference, signed_properties_reference],
    );
    Signature {
        id: Some(signature_id.to_string()),
        signed_info: Some(signed_info),
        signature_value: Some(SignatureValue {
            id: None,
            value: None,
        }),
        key_info: Some(key_info),
        objects: vec![ObjectElement::default()],
    }
}

fn default_key_info(certificate: &X509Certificate, chain: &[X509Certificate]) -> KeyInfo {
    let mut certificates = vec![B64.encode(certificate.der())];
    certificates.extend(chain.iter().map(|cert| B64.encode(cert.der())));
    KeyInfo {
        id: None,
        key_name: None,
        x509_data: Some(X509Data {
            certificates,
            ..X509Data::default()
        }),
        key_value: None,
    }
}

fn default_signature_method(key: &Key) -> XadesResult<String> {
    match key {
        Key::Rsa { .. } => Ok("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256".into()),
        Key::Ecdsa(EcdsaMaterial::P256 { .. }) => {
            Ok("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256".into())
        }
        Key::Ecdsa(EcdsaMaterial::P384 { .. }) => {
            Ok("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384".into())
        }
        Key::Ecdsa(EcdsaMaterial::P521 { .. }) => {
            Ok("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512".into())
        }
        Key::Dsa { .. } => Ok("http://www.w3.org/2009/xmldsig11#dsa-sha256".into()),
        Key::Hmac(_) => Ok("http://www.w3.org/2001/04/xmldsig-more#hmac-sha256".into()),
        Key::Pq { param, .. } => Ok(param.uri()),
        Key::MlKem { .. } => Err(XadesError::Signature(
            crate::signature::SignatureError::Key(
                "ML-KEM is a key encapsulation key for XML Encryption, not a signature key".into(),
            ),
        )),
    }
}

fn add_signature_time_stamp(
    document: &mut Document,
    signature_element: NodeId,
    qualifying_element: NodeId,
    usp_element: &mut Option<NodeId>,
    c14n_uri: &str,
    options: &SignOptions,
    counters: &mut HashMap<&'static str, usize>,
) -> XadesResult<()> {
    let provider = options
        .timestamp_provider
        .as_ref()
        .ok_or(XadesError::MissingTimestampProvider(options.profile))?;
    let signature_value_element =
        find_child_in_ns(document, signature_element, "SignatureValue", DSIG_NS)
            .ok_or_else(|| XadesError::Malformed("Signature has no SignatureValue".into()))?;
    let input = canonicalize_element(document, signature_value_element, c14n_uri)?;
    let token = provider_token(provider, input.as_bytes())?;
    let model = SignatureTimeStamp {
        id: Some(next_id(counters, "SignatureTimeStamp")),
        canonicalization_method: Some(c14n_uri.to_string()),
        encapsulated_time_stamp: Some(token),
        namespace: None,
    };
    append_unsigned_property(
        document,
        qualifying_element,
        usp_element,
        options,
        model.into(),
    )
}

fn add_validation_data(
    document: &mut Document,
    qualifying_element: NodeId,
    usp_element: &mut Option<NodeId>,
    certificate: &X509Certificate,
    options: &SignOptions,
    counters: &mut HashMap<&'static str, usize>,
) -> XadesResult<()> {
    if options.crls.is_empty() && options.ocsp_responses.is_empty() {
        return Err(XadesError::MissingValidationData(options.profile));
    }
    let certificates = match &options.validation_certificates {
        Some(explicit) => explicit.clone(),
        None => {
            let mut list = vec![certificate.clone()];
            list.extend(options.chain.iter().cloned());
            list
        }
    };
    if certificates.is_empty() {
        return Err(XadesError::MissingValidationCertificates(options.profile));
    }
    let certificate_values = CertificateValues {
        id: Some(next_id(counters, "CertificateValues")),
        certificates: certificates
            .iter()
            .map(|cert| cert.der().to_vec())
            .collect(),
    };
    append_unsigned_property(
        document,
        qualifying_element,
        usp_element,
        options,
        certificate_values.into(),
    )?;
    let revocation_values = RevocationValues {
        id: Some(next_id(counters, "RevocationValues")),
        crl_values: options.crls.clone(),
        ocsp_values: options.ocsp_responses.clone(),
    };
    append_unsigned_property(
        document,
        qualifying_element,
        usp_element,
        options,
        revocation_values.into(),
    )
}

fn add_archive_time_stamp(
    document: &mut Document,
    signature_element: NodeId,
    qualifying_element: NodeId,
    usp_element: &mut Option<NodeId>,
    c14n_uri: &str,
    options: &SignOptions,
    counters: &mut HashMap<&'static str, usize>,
) -> XadesResult<()> {
    let provider = options
        .archive_timestamp_provider
        .as_ref()
        .ok_or(XadesError::MissingArchiveTimestampProvider)?;
    let input = archive_timestamp_input(document, signature_element, usp_element, c14n_uri)?;
    let token = provider_token(provider, &input)?;
    let model = ArchiveTimeStamp {
        id: Some(next_id(counters, "ArchiveTimeStamp")),
        canonicalization_method: Some(c14n_uri.to_string()),
        encapsulated_time_stamp: Some(token),
        namespace: None,
    };
    append_unsigned_property(
        document,
        qualifying_element,
        usp_element,
        options,
        model.into(),
    )
}

/// XAdES-A / LTA archive time-stamp input: the concatenation of the
/// canonicalized `ds:SignatureValue`, all `xades:SignatureTimeStamp`
/// elements and all pre-existing `xades:ArchiveTimeStamp` elements.
fn archive_timestamp_input(
    document: &Document,
    signature_element: NodeId,
    usp_element: &Option<NodeId>,
    c14n_uri: &str,
) -> XadesResult<Vec<u8>> {
    let mut parts: Vec<u8> = Vec::new();
    if let Some(signature_value_element) =
        find_child_in_ns(document, signature_element, "SignatureValue", DSIG_NS)
    {
        parts.extend(
            canonicalize_element(document, signature_value_element, c14n_uri)?.into_bytes(),
        );
    }
    if let Some(usp) = usp_element {
        let usp = *usp;
        for element in children_in_ns(document, usp, "SignatureTimeStamp", XADES_NS) {
            parts.extend(canonicalize_element(document, element, c14n_uri)?.into_bytes());
        }
        for element in archive_time_stamp_elements(document, usp) {
            parts.extend(canonicalize_element(document, element, c14n_uri)?.into_bytes());
        }
    }
    Ok(parts)
}

fn append_unsigned_property(
    document: &mut Document,
    qualifying_element: NodeId,
    usp_element: &mut Option<NodeId>,
    options: &SignOptions,
    property: UnsignedProperty,
) -> XadesResult<()> {
    let serializer = Serializer::new();
    let usp = match *usp_element {
        Some(id) => id,
        None => {
            let id = serializer.append_unsigned_signature_properties(
                qualifying_element,
                document,
                options.unsigned_properties_id.as_deref(),
            )?;
            *usp_element = Some(id);
            id
        }
    };
    let property_element = serializer.build_unsigned_signature_property(&property, document)?;
    document.append_child(usp, property_element)?;
    Ok(())
}

fn provider_token(provider: &TimestampProvider, input: &[u8]) -> XadesResult<Vec<u8>> {
    let token = provider.timestamp(input)?;
    if token.is_empty() {
        return Err(XadesError::Timestamp(
            "timestamp provider must return the DER bytes of an RFC 3161 TimeStampToken".into(),
        ));
    }
    Ok(token)
}

fn find_usp_element(document: &Document, qualifying_element: NodeId) -> Option<NodeId> {
    let unsigned = find_child_in_ns(document, qualifying_element, "UnsignedProperties", XADES_NS)?;
    find_child_in_ns(document, unsigned, "UnsignedSignatureProperties", XADES_NS)
}

fn archive_time_stamp_elements(document: &Document, usp: NodeId) -> Vec<NodeId> {
    document
        .child_elements(usp)
        .map(|children| {
            children
                .into_iter()
                .filter(|child| {
                    document.local_name(*child).ok().as_deref() == Some("ArchiveTimeStamp")
                        && matches!(
                            document.namespace_uri(*child).ok().flatten().as_deref(),
                            Some(XADES_NS) | Some(XADES141_NS)
                        )
                })
                .collect()
        })
        .unwrap_or_default()
}

fn find_child_in_ns(
    document: &Document,
    parent: NodeId,
    local: &str,
    namespace: &str,
) -> Option<NodeId> {
    document
        .child_elements(parent)
        .ok()?
        .into_iter()
        .find(|child| {
            document.local_name(*child).ok().as_deref() == Some(local)
                && document.namespace_uri(*child).ok().flatten().as_deref() == Some(namespace)
        })
}

fn children_in_ns(
    document: &Document,
    parent: NodeId,
    local: &str,
    namespace: &str,
) -> Vec<NodeId> {
    document
        .child_elements(parent)
        .map(|children| {
            children
                .into_iter()
                .filter(|child| {
                    document.local_name(*child).ok().as_deref() == Some(local)
                        && document.namespace_uri(*child).ok().flatten().as_deref()
                            == Some(namespace)
                })
                .collect()
        })
        .unwrap_or_default()
}

fn canonicalize_element(
    document: &Document,
    element: NodeId,
    c14n_uri: &str,
) -> XadesResult<String> {
    let options = crypto::c14n_options(c14n_uri, &[])?;
    canonicalize_node(document, element, &options)
        .map_err(|error| SignatureError::Canonicalization(error.to_string()).into())
}

fn digest_base64(uri: &str, data: &[u8]) -> XadesResult<String> {
    let algorithm = crypto::digest_uri_alg(uri)?;
    Ok(B64.encode(crypto::hash_bytes(algorithm, data)))
}

fn next_id(counters: &mut HashMap<&'static str, usize>, prefix: &'static str) -> String {
    let counter = counters.entry(prefix).or_insert(0);
    *counter += 1;
    format!("{prefix}-{counter}")
}

fn random_id() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0);
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut state = nanos ^ sequence.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    state ^= state >> 33;
    state = state.wrapping_mul(0xff51_afd7_ed55_8ccd);
    state ^= state >> 33;
    format!("{state:016x}")
}

fn now_utc_string() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    format_unix_utc(seconds)
}

fn format_unix_utc(seconds: u64) -> String {
    let days = (seconds / 86_400) as i64;
    let remainder = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    let hour = remainder / 3_600;
    let minute = (remainder % 3_600) / 60;
    let second = remainder % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Howard Hinnant's civil-from-days algorithm.
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_utc_signing_times() {
        assert_eq!(format_unix_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(format_unix_utc(1_767_225_600), "2026-01-01T00:00:00Z");
        assert_eq!(format_unix_utc(1_798_848_000), "2027-01-02T00:00:00Z");
    }

    #[test]
    fn random_ids_are_hex_and_unique() {
        let first = random_id();
        let second = random_id();
        assert_eq!(first.len(), 16);
        assert!(first.chars().all(|ch| ch.is_ascii_hexdigit()));
        assert_ne!(first, second);
    }
}
