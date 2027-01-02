//! XAdES baseline profiles (ETSI EN 319 132-1): B-B, B-T, B-LT and
//! B-LTA, over the existing [`crate::signature`] and
//! [`crate::c14n_extra`] faces.
//!
//! The Rust face mirrors moxml-ruby's `Moxml::Signature::XAdES`:
//! `xades:QualifyingProperties` model, parser, serializer, signer,
//! verifier, RFC 3161 `TimeStampToken` handling, profile detection and
//! `RenewedDigestsV2` archive digest renewal.
//!
//! Signing and verification are **offline only**: timestamp tokens,
//! certificates, CRLs and OCSP responses are supplied by the caller.
//! No network access is performed.
//!
//! ```
//! use moxml::document::Document;
//! use moxml::signature::xades::{sign, verify, Profile, SignOptions, VerifyOptions, X509Certificate};
//! # fn demo(key: &moxml::signature::Key, cert_der: &[u8]) {
//! let cert = X509Certificate::from_der(cert_der).unwrap();
//! let mut doc = Document::parse(b"<doc><greeting>Hello</greeting></doc>").unwrap();
//! let result = sign(
//!     &mut doc,
//!     key,
//!     &SignOptions::default()
//!         .profile(Profile::BB)
//!         .certificate(cert)
//!         .signing_time("2026-12-30T12:00:00Z"),
//! )
//! .unwrap();
//! assert_eq!(result.profile.label(), "XAdES-B-B");
//! let verification = verify(&doc, None, &VerifyOptions::default()).unwrap();
//! assert!(verification.valid());
//! # }
//! ```

pub(crate) mod asn1;
pub mod model;
pub mod parser;
pub mod profile;
pub mod renewal;
pub mod serializer;
pub mod signer;
pub mod timestamp;
pub mod verifier;
pub mod x509;

pub use model::*;
pub use parser::Parser;
pub use profile::{Profile, ProfileSatisfaction};
pub use renewal::{
    build_renewed_digests_v2, renew_digests, resolver_fn, verify_renewed_digests, DetachedResolver,
    FnResolver, RenewOptions, RenewVerifyOptions, RenewalEntryResult, RenewedDigestsVerification,
    DEFAULT_C14N as RENEWAL_DEFAULT_C14N, DEFAULT_DIGEST as RENEWAL_DEFAULT_DIGEST,
};
pub use serializer::Serializer;
pub use signer::{sign, SignOptions, SigningResult, TimestampProvider};
pub use timestamp::TimestampToken;
pub use verifier::{
    verify, verify_with_key_map, TimestampVerification, VerificationChecks, VerificationResult,
    VerifyOptions,
};
pub use x509::X509Certificate;

/// XAdES 1.3.2 namespace (ETSI EN 319 132-1 v1.3.2).
pub const XADES_NS: &str = "http://uri.etsi.org/01903/v1.3.2#";
/// XAdES 1.4.1 namespace (used by `RenewedDigestsV2`).
pub const XADES141_NS: &str = "http://uri.etsi.org/01903/v1.4.1#";
/// Reference `Type` URI for `xades:SignedProperties`.
pub const SIGNED_PROPERTIES_TYPE: &str = "http://uri.etsi.org/01903#SignedProperties";

/// XML Signature namespace.
pub use crate::signature::DSIG_NS;

/// XAdES failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XadesError {
    /// An unrecognized baseline profile name.
    UnknownProfile(String),
    /// Signing requires the signing certificate.
    MissingCertificate,
    /// A profile that needs a signature timestamp has no provider.
    MissingTimestampProvider(Profile),
    /// B-LT/B-LTA has neither CRLs nor OCSP responses.
    MissingValidationData(Profile),
    /// B-LT/B-LTA has no validation certificates.
    MissingValidationCertificates(Profile),
    /// B-LTA has no archive timestamp provider.
    MissingArchiveTimestampProvider,
    /// Timestamp token parse, imprint or provider failure.
    Timestamp(String),
    /// Structure is incomplete or malformed.
    Malformed(String),
    /// Underlying XML Signature / algorithm failure.
    Signature(crate::signature::SignatureError),
}

impl std::fmt::Display for XadesError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            XadesError::UnknownProfile(value) => write!(
                f,
                "unknown XAdES baseline profile {value:?}; expected one of \
                 xades-b-b, xades-b-t, xades-b-lt, xades-b-lta"
            ),
            XadesError::MissingCertificate => {
                write!(
                    f,
                    "XAdES signing requires certificate: (signing certificate)"
                )
            }
            XadesError::MissingTimestampProvider(profile) => write!(
                f,
                "{} requires timestamp_provider: (caller-injected RFC 3161 token)",
                profile.label()
            ),
            XadesError::MissingValidationData(profile) => write!(
                f,
                "{} requires crls: or ocsp_responses: validation data",
                profile.label()
            ),
            XadesError::MissingValidationCertificates(profile) => {
                write!(f, "{} requires validation certificates", profile.label())
            }
            XadesError::MissingArchiveTimestampProvider => write!(
                f,
                "XAdES-B-LTA requires archive_timestamp_provider: \
                 (caller-injected RFC 3161 token)"
            ),
            XadesError::Timestamp(message) => write!(f, "{message}"),
            XadesError::Malformed(message) => write!(f, "malformed XAdES: {message}"),
            XadesError::Signature(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for XadesError {}

impl From<crate::signature::SignatureError> for XadesError {
    fn from(error: crate::signature::SignatureError) -> Self {
        XadesError::Signature(error)
    }
}

impl From<crate::document::Error> for XadesError {
    fn from(error: crate::document::Error) -> Self {
        XadesError::Malformed(format!("document error: {error}"))
    }
}

/// XAdES operation result.
pub type XadesResult<T> = Result<T, XadesError>;
