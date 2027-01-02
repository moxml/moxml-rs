//! Plain-data XAdES models (ETSI EN 319 132-1 / XAdES 1.3.2, 1.4.1).

/// `xades:QualifyingProperties` inside `ds:Object`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QualifyingProperties {
    pub target: Option<String>,
    pub id: Option<String>,
    pub signed_properties: Option<SignedProperties>,
    pub unsigned_properties: Option<UnsignedProperties>,
}

impl QualifyingProperties {
    /// True when the model carries no unsigned properties.
    pub fn unsigned_is_empty(&self) -> bool {
        self.unsigned_properties
            .as_ref()
            .and_then(|unsigned| unsigned.unsigned_signature_properties.as_ref())
            .is_none_or(|usp| usp.is_empty())
    }

    /// Returns a mutable reference to the unsigned signature properties,
    /// creating the container chain when absent.
    pub fn unsigned_signature_properties_mut(&mut self) -> &mut UnsignedSignatureProperties {
        self.unsigned_properties
            .get_or_insert_with(UnsignedProperties::default)
            .unsigned_signature_properties
            .get_or_insert_with(UnsignedSignatureProperties::default)
    }
}

/// `xades:SignedProperties` — covered by the signature through a
/// Reference with Type `http://uri.etsi.org/01903#SignedProperties`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SignedProperties {
    pub id: Option<String>,
    pub signed_signature_properties: Option<SignedSignatureProperties>,
}

/// `xades:SignedSignatureProperties`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SignedSignatureProperties {
    pub id: Option<String>,
    pub signing_time: Option<String>,
    pub signing_certificate_v2: Option<SigningCertificateV2>,
}

/// `xades:SigningCertificateV2`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SigningCertificateV2 {
    pub certs: Vec<Cert>,
}

impl SigningCertificateV2 {
    pub fn new(certs: Vec<Cert>) -> SigningCertificateV2 {
        SigningCertificateV2 { certs }
    }
}

/// `xades:Cert` (CertIDTypeV2): `CertDigest` plus optional
/// `IssuerSerialV2` (base64 wire form of the DER IssuerAndSerialNumber).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Cert {
    pub cert_digest: Option<CertDigest>,
    pub issuer_serial_v2: Option<String>,
    pub uri: Option<String>,
}

impl Cert {
    pub fn new(cert_digest: CertDigest) -> Cert {
        Cert {
            cert_digest: Some(cert_digest),
            issuer_serial_v2: None,
            uri: None,
        }
    }

    pub fn with_issuer_serial_v2(mut self, value: impl Into<String>) -> Cert {
        self.issuer_serial_v2 = Some(value.into());
        self
    }

    pub fn with_uri(mut self, value: impl Into<String>) -> Cert {
        self.uri = Some(value.into());
        self
    }
}

/// `xades:CertDigest` — `ds:DigestMethod` + `ds:DigestValue` (base64).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CertDigest {
    pub digest_method: Option<String>,
    pub digest_value: Option<String>,
}

impl CertDigest {
    pub fn new(digest_method: impl Into<String>, digest_value: impl Into<String>) -> CertDigest {
        CertDigest {
            digest_method: Some(digest_method.into()),
            digest_value: Some(digest_value.into()),
        }
    }
}

/// `xades:UnsignedProperties`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UnsignedProperties {
    pub id: Option<String>,
    pub unsigned_signature_properties: Option<UnsignedSignatureProperties>,
}

/// `xades:UnsignedSignatureProperties` — container for timestamps,
/// validation data and renewed digests.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UnsignedSignatureProperties {
    pub id: Option<String>,
    pub signature_time_stamps: Vec<SignatureTimeStamp>,
    pub sig_and_refs_time_stamps: Vec<SigAndRefsTimeStamp>,
    pub refs_only_time_stamps: Vec<RefsOnlyTimeStamp>,
    pub certificate_values: Option<CertificateValues>,
    pub revocation_values: Option<RevocationValues>,
    pub archive_time_stamps: Vec<ArchiveTimeStamp>,
    pub renewed_digests_v2: Vec<RenewedDigestsV2>,
}

impl UnsignedSignatureProperties {
    pub fn new() -> UnsignedSignatureProperties {
        UnsignedSignatureProperties::default()
    }

    pub fn is_empty(&self) -> bool {
        self.signature_time_stamps.is_empty()
            && self.sig_and_refs_time_stamps.is_empty()
            && self.refs_only_time_stamps.is_empty()
            && self.certificate_values.is_none()
            && self.revocation_values.is_none()
            && self.archive_time_stamps.is_empty()
            && self.renewed_digests_v2.is_empty()
    }

    /// Ruby-parity alias for [`is_empty`](Self::is_empty).
    pub fn empty(&self) -> bool {
        self.is_empty()
    }
}

macro_rules! time_stamp_model {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Debug, Clone, PartialEq, Eq, Default)]
        pub struct $name {
            pub id: Option<String>,
            pub canonicalization_method: Option<String>,
            /// Raw DER bytes of the RFC 3161 `TimeStampToken` (base64 on
            /// the wire).
            pub encapsulated_time_stamp: Option<Vec<u8>>,
            /// Wire namespace URI for this time-stamp element (defaults
            /// to the XAdES 1.3.2 namespace).
            pub namespace: Option<String>,
        }

        impl $name {
            pub fn new(
                id: Option<String>,
                canonicalization_method: Option<String>,
                encapsulated_time_stamp: Option<Vec<u8>>,
                namespace: Option<String>,
            ) -> $name {
                $name {
                    id,
                    canonicalization_method,
                    encapsulated_time_stamp,
                    namespace,
                }
            }
        }
    };
}

time_stamp_model!(
    SignatureTimeStamp,
    "`xades:SignatureTimeStamp` — covers `ds:SignatureValue`."
);
time_stamp_model!(
    SigAndRefsTimeStamp,
    "`xades:SigAndRefsTimeStamp` (XAdES-X) — covers `ds:SignatureValue`, \
     `xades:SignatureTimeStamp`, `xades:CompleteCertificateRefs` and \
     `xades:CompleteRevocationRefs`."
);
time_stamp_model!(
    RefsOnlyTimeStamp,
    "`xades:RefsOnlyTimeStamp` (XAdES-X) — covers \
     `xades:CompleteCertificateRefs` and `xades:CompleteRevocationRefs`."
);
time_stamp_model!(
    ArchiveTimeStamp,
    "`xades:ArchiveTimeStamp` (XAdES-A / XAdES-LTA). Emitted in the \
     EN 319 132-1 XAdES 1.3.2 namespace; parsed in 1.3.2 and 1.4.1."
);

/// `xades:CertificateValues` — X.509 certificates (raw DER bytes).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CertificateValues {
    pub id: Option<String>,
    pub certificates: Vec<Vec<u8>>,
}

impl CertificateValues {
    pub fn new(id: Option<String>, certificates: Vec<Vec<u8>>) -> CertificateValues {
        CertificateValues { id, certificates }
    }
}

/// `xades:RevocationValues` — CRLs and OCSP responses (raw DER bytes).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RevocationValues {
    pub id: Option<String>,
    pub crl_values: Vec<Vec<u8>>,
    pub ocsp_values: Vec<Vec<u8>>,
}

impl RevocationValues {
    pub fn new(
        id: Option<String>,
        crl_values: Vec<Vec<u8>>,
        ocsp_values: Vec<Vec<u8>>,
    ) -> RevocationValues {
        RevocationValues {
            id,
            crl_values,
            ocsp_values,
        }
    }
}

/// `xades:RecomputedDigestValue` (ETSI EN 319 132-1 clause 5.5.3).
///
/// `new_sd_digest_value` is the digest of the detached object after
/// XMLDSIG reference processing; `original_ref_digest` identifies the
/// signed `ds:Reference` inside a `ds:Manifest` by digesting its
/// canonicalized element.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RecomputedDigestValue {
    pub new_sd_digest_value: String,
    pub original_ref_digest: String,
}

impl RecomputedDigestValue {
    pub fn new(
        new_sd_digest_value: impl Into<String>,
        original_ref_digest: impl Into<String>,
    ) -> RecomputedDigestValue {
        RecomputedDigestValue {
            new_sd_digest_value: new_sd_digest_value.into(),
            original_ref_digest: original_ref_digest.into(),
        }
    }
}

/// `xades141:RenewedDigestsV2` (XAdES 1.4.1 namespace only).
///
/// Carries a newer digest algorithm for detached objects protected by a
/// signed `ds:Manifest` so long-lived archives can migrate away from
/// weakening hash algorithms without invalidating history.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RenewedDigestsV2 {
    pub id: Option<String>,
    pub canonicalization_method: String,
    pub digest_method: String,
    pub values: Vec<RecomputedDigestValue>,
}

impl RenewedDigestsV2 {
    pub fn new(
        id: Option<String>,
        canonicalization_method: impl Into<String>,
        digest_method: impl Into<String>,
        values: Vec<RecomputedDigestValue>,
    ) -> RenewedDigestsV2 {
        RenewedDigestsV2 {
            id,
            canonicalization_method: canonicalization_method.into(),
            digest_method: digest_method.into(),
            values,
        }
    }
}

/// Any unsigned signature property accepted by the XAdES serializer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnsignedProperty {
    SignatureTimeStamp(SignatureTimeStamp),
    SigAndRefsTimeStamp(SigAndRefsTimeStamp),
    RefsOnlyTimeStamp(RefsOnlyTimeStamp),
    ArchiveTimeStamp(ArchiveTimeStamp),
    CertificateValues(CertificateValues),
    RevocationValues(RevocationValues),
    RenewedDigestsV2(RenewedDigestsV2),
}

impl From<SignatureTimeStamp> for UnsignedProperty {
    fn from(value: SignatureTimeStamp) -> Self {
        UnsignedProperty::SignatureTimeStamp(value)
    }
}

impl From<SigAndRefsTimeStamp> for UnsignedProperty {
    fn from(value: SigAndRefsTimeStamp) -> Self {
        UnsignedProperty::SigAndRefsTimeStamp(value)
    }
}

impl From<RefsOnlyTimeStamp> for UnsignedProperty {
    fn from(value: RefsOnlyTimeStamp) -> Self {
        UnsignedProperty::RefsOnlyTimeStamp(value)
    }
}

impl From<ArchiveTimeStamp> for UnsignedProperty {
    fn from(value: ArchiveTimeStamp) -> Self {
        UnsignedProperty::ArchiveTimeStamp(value)
    }
}

impl From<CertificateValues> for UnsignedProperty {
    fn from(value: CertificateValues) -> Self {
        UnsignedProperty::CertificateValues(value)
    }
}

impl From<RevocationValues> for UnsignedProperty {
    fn from(value: RevocationValues) -> Self {
        UnsignedProperty::RevocationValues(value)
    }
}

impl From<RenewedDigestsV2> for UnsignedProperty {
    fn from(value: RenewedDigestsV2) -> Self {
        UnsignedProperty::RenewedDigestsV2(value)
    }
}
