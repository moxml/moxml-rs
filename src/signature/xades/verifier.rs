//! XAdES baseline verifier and profile detection (B-B, B-T, B-LT, B-LTA).
//!
//! No network access is performed. TSA certificates for optional
//! `TimeStampToken` signature verification are supplied by the caller
//! via [`VerifyOptions::tsa_certificates`]; candidate certificates for
//! the `SigningCertificateV2` digest check can be supplied via
//! [`VerifyOptions::certificates`].

use std::collections::HashMap;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;

use crate::c14n_extra::{canonicalize_node, C14nAlgorithm, C14nOptions};
use crate::document::{Document, NodeId};
use crate::signature::crypto;
use crate::signature::verify_with_key_map as core_verify_with_key_map;
use crate::signature::{parse_signature, Key, Signature, SignatureError, SingleVerificationResult};

use super::asn1::Der;
use super::model::*;
use super::parser::Parser;
use super::signer::DEFAULT_C14N;
use super::timestamp::TimestampToken;
use super::x509::{self, X509Certificate};
use super::{
    Profile, ProfileSatisfaction, XadesError, XadesResult, DSIG_NS, SIGNED_PROPERTIES_TYPE,
    XADES141_NS, XADES_NS,
};

/// Options for [`verify`] and [`verify_with_key_map`].
#[derive(Debug, Clone, Default)]
pub struct VerifyOptions {
    /// Optional required minimum profile level.
    pub profile: Option<Profile>,
    /// TSA certificates for optional `TimeStampToken` signature checks.
    pub tsa_certificates: Vec<X509Certificate>,
    /// Candidate certificates for `SigningCertificateV2` digest checks
    /// when no certificate is embedded.
    pub certificates: Vec<X509Certificate>,
    /// Verify a specific `ds:Signature` by `Id`.
    pub signature_id: Option<String>,
}

impl VerifyOptions {
    pub fn profile(mut self, profile: Profile) -> VerifyOptions {
        self.profile = Some(profile);
        self
    }

    pub fn tsa_certificates(mut self, certificates: Vec<X509Certificate>) -> VerifyOptions {
        self.tsa_certificates = certificates;
        self
    }

    pub fn certificates(mut self, certificates: Vec<X509Certificate>) -> VerifyOptions {
        self.certificates = certificates;
        self
    }

    pub fn signature_id(mut self, id: impl Into<String>) -> VerifyOptions {
        self.signature_id = Some(id.into());
        self
    }
}

/// Verification of one XAdES time-stamp container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimestampVerification {
    pub kind: String,
    pub id: Option<String>,
    pub token: Option<TimestampToken>,
    pub imprint_valid: bool,
    /// `None` when no TSA certificates were supplied (signature not
    /// checked); `Some(true/false)` otherwise.
    pub signature_valid: Option<bool>,
    pub error: Option<String>,
}

impl TimestampVerification {
    pub fn imprint_valid(&self) -> bool {
        self.imprint_valid
    }

    /// `None` when no TSA certificates were supplied (signature not
    /// checked); `Some(true)` / `Some(false)` otherwise.
    pub fn signature_valid(&self) -> Option<bool> {
        self.signature_valid
    }

    pub fn signature_checked(&self) -> bool {
        self.signature_valid.is_some()
    }

    pub fn valid(&self) -> bool {
        self.error.is_none() && self.imprint_valid && self.signature_valid != Some(false)
    }
}

/// Per-feature verification checks behind a [`VerificationResult`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VerificationChecks {
    pub signature_valid: bool,
    pub references_valid: bool,
    pub signed_properties_valid: bool,
    pub signing_certificate_valid: bool,
    pub signature_timestamp_valid: bool,
    pub validation_data_valid: bool,
    pub archive_timestamp_valid: bool,
    pub certificate_values_valid: bool,
    pub revocation_values_valid: bool,
}

/// Verification outcome for an XAdES signature, reporting the detected
/// baseline profile level and per-feature checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationResult {
    pub requested_profile: Option<Profile>,
    pub detected_profile: Option<Profile>,
    pub valid: bool,
    pub core_result: Option<SingleVerificationResult>,
    pub qualifying_properties: Option<QualifyingProperties>,
    pub timestamp_results: Vec<TimestampVerification>,
    pub archive_timestamp_results: Vec<TimestampVerification>,
    pub errors: Vec<String>,
    pub signature_id: Option<String>,
    pub checks: VerificationChecks,
}

impl VerificationResult {
    pub fn valid(&self) -> bool {
        self.valid
    }

    pub fn is_valid(&self) -> bool {
        self.valid
    }

    /// The highest baseline profile detected in the signature.
    pub fn profile(&self) -> Option<Profile> {
        self.detected_profile
    }

    pub fn profile_label(&self) -> Option<&'static str> {
        self.detected_profile.map(Profile::label)
    }

    pub fn requested_profile_label(&self) -> Option<&'static str> {
        self.requested_profile.map(Profile::label)
    }

    pub fn signature_valid(&self) -> bool {
        self.checks.signature_valid
    }

    pub fn references_valid(&self) -> bool {
        self.checks.references_valid
    }

    pub fn signed_properties_valid(&self) -> bool {
        self.checks.signed_properties_valid
    }

    pub fn signing_certificate_valid(&self) -> bool {
        self.checks.signing_certificate_valid
    }

    pub fn signature_timestamp_valid(&self) -> bool {
        self.checks.signature_timestamp_valid
    }

    pub fn validation_data_valid(&self) -> bool {
        self.checks.validation_data_valid
    }

    pub fn archive_timestamp_valid(&self) -> bool {
        self.checks.archive_timestamp_valid
    }

    pub fn profile_satisfied(&self, level: Profile) -> bool {
        self.detected_profile
            .is_some_and(|detected| detected.at_least(level))
    }

    /// Ruby-parity summary map.
    pub fn summary(&self) -> serde_json::Value {
        serde_json::json!({
            "valid": self.valid,
            "signature_id": self.signature_id,
            "requested_profile": self.requested_profile_label(),
            "detected_profile": self.profile_label(),
            "signature_valid": self.signature_valid(),
            "references_valid": self.references_valid(),
            "signed_properties_valid": self.signed_properties_valid(),
            "signing_certificate_valid": self.signing_certificate_valid(),
            "signature_timestamp_valid": self.signature_timestamp_valid(),
            "validation_data_valid": self.validation_data_valid(),
            "archive_timestamp_valid": self.archive_timestamp_valid(),
            "errors": &self.errors,
        })
    }
}

/// Verifies the XAdES signature in `document` and reports the detected
/// profile level. Tolerant of tampered input: failures are reported in
/// the result rather than as errors.
pub fn verify(
    document: &Document,
    key: Option<&Key>,
    options: &VerifyOptions,
) -> XadesResult<VerificationResult> {
    verify_with_key_map(document, key, &HashMap::new(), options)
}

/// Verifies with a `KeyName` → key map used by the underlying XML
/// Signature verification.
pub fn verify_with_key_map(
    document: &Document,
    key: Option<&Key>,
    key_map: &HashMap<String, Key>,
    options: &VerifyOptions,
) -> XadesResult<VerificationResult> {
    match verify_inner(document, key, key_map, options) {
        Ok(result) => Ok(result),
        Err(error) => Ok(empty_result(options, error.to_string())),
    }
}

fn verify_inner(
    document: &Document,
    key: Option<&Key>,
    key_map: &HashMap<String, Key>,
    options: &VerifyOptions,
) -> XadesResult<VerificationResult> {
    let mut namespaces = HashMap::new();
    namespaces.insert("ds".to_string(), DSIG_NS.to_string());
    let signatures = document
        .xpath_elements("//ds:Signature", &namespaces)
        .map_err(|error| XadesError::Malformed(error.to_string()))?;
    if signatures.is_empty() {
        return Err(XadesError::Malformed(
            "no ds:Signature element found".into(),
        ));
    }
    let parser = Parser::new();
    let target_index = if options.signature_id.is_some() {
        let wanted = options.signature_id.as_deref();
        signatures
            .iter()
            .position(|element| attr(document, *element, "Id").as_deref() == wanted)
    } else {
        signatures
            .iter()
            .position(|element| {
                parser
                    .find_qualifying_properties(document, *element)
                    .is_some()
            })
            .or(Some(0))
    };
    let Some(target_index) = target_index else {
        return Err(XadesError::Malformed(format!(
            "no ds:Signature with Id {}",
            ruby_inspect_option(options.signature_id.as_deref())
        )));
    };
    let signature_element = signatures[target_index];

    let signature_model = parse_signature(document, signature_element)?;
    let core = core_verify_with_key_map(document, key, key_map)?;
    let core_result = core
        .results
        .get(target_index)
        .cloned()
        .or_else(|| core.results.first().cloned());

    let qualifying_element = parser.find_qualifying_properties(document, signature_element);
    let qualifying_properties = qualifying_element
        .map(|element| parser.parse_qualifying_properties(document, element))
        .transpose()?;
    let signed_properties_element = qualifying_element
        .and_then(|element| child_in_ns(document, element, "SignedProperties", XADES_NS));
    let usp: Option<UnsignedSignatureProperties> = qualifying_properties
        .as_ref()
        .and_then(|qp| qp.unsigned_properties.as_ref())
        .and_then(|unsigned| unsigned.unsigned_signature_properties.as_ref())
        .cloned();
    let usp_element = qualifying_element.and_then(|element| find_usp_element(document, element));
    let emitted_certs =
        collect_embedded_certs(&signature_model, usp.as_ref(), &options.certificates);
    let default_c14n = signature_model
        .signed_info
        .as_ref()
        .and_then(|signed_info| signed_info.canonicalization_method.as_ref())
        .map(|method| method.algorithm.clone())
        .unwrap_or_else(|| DEFAULT_C14N.to_string());

    let mut errors: Vec<String> = Vec::new();
    let mut checks = VerificationChecks::default();

    // --- signed properties ---
    let signature_valid = core_result
        .as_ref()
        .is_some_and(|result| result.signature_valid);
    let references_valid = core_result.as_ref().is_some_and(|result| {
        !result.references.is_empty()
            && result
                .references
                .iter()
                .all(|reference| reference.is_valid())
    });
    let (target_ok, target_error) = check_target(&signature_model, qualifying_properties.as_ref());
    if let Some(error) = target_error {
        errors.push(error);
    }
    let (signed_properties_reference_ok, signed_properties_reference_error) =
        check_signed_properties_reference(
            document,
            &signature_model,
            core_result.as_ref(),
            qualifying_properties.as_ref(),
            signed_properties_element,
        );
    if let Some(error) = signed_properties_reference_error {
        errors.push(error);
    }
    let (signing_time_ok, signing_time_error) = check_signing_time(qualifying_properties.as_ref());
    if let Some(error) = signing_time_error {
        errors.push(error);
    }
    checks.signature_valid = signature_valid;
    checks.references_valid = references_valid;
    checks.signed_properties_valid = qualifying_properties.is_some()
        && signed_properties_element.is_some()
        && target_ok
        && signed_properties_reference_ok
        && signing_time_ok;

    // --- signing certificate ---
    let (signing_certificate_ok, certificate_errors) =
        evaluate_signing_certificate(qualifying_properties.as_ref(), &emitted_certs);
    checks.signing_certificate_valid = signing_certificate_ok;
    errors.extend(certificate_errors);

    // --- validation data ---
    let certificate_values = usp.as_ref().and_then(|usp| usp.certificate_values.as_ref());
    let revocation_values = usp.as_ref().and_then(|usp| usp.revocation_values.as_ref());
    let (certificate_values_ok, certificate_value_errors) =
        validate_certificate_values(certificate_values);
    let (revocation_values_ok, revocation_value_errors) =
        validate_revocation_values(revocation_values);
    errors.extend(certificate_value_errors);
    errors.extend(revocation_value_errors);
    checks.certificate_values_valid = certificate_values_ok;
    checks.revocation_values_valid = revocation_values_ok;
    checks.validation_data_valid = certificate_values_ok && revocation_values_ok;

    // --- signature time stamps ---
    let signature_time_stamps: &[SignatureTimeStamp] = usp
        .as_ref()
        .map(|usp| usp.signature_time_stamps.as_slice())
        .unwrap_or(&[]);
    let mut timestamp_results = Vec::new();
    for stamp in signature_time_stamps {
        let c14n = stamp
            .canonicalization_method
            .as_deref()
            .unwrap_or(&default_c14n);
        let input = signature_value_input(document, signature_element, c14n)?;
        timestamp_results.push(verify_timestamp(
            "SignatureTimeStamp",
            stamp.id.clone(),
            stamp.encapsulated_time_stamp.as_deref(),
            &input,
            &options.tsa_certificates,
        ));
    }
    checks.signature_timestamp_valid = false;

    // --- archive time stamps ---
    let archive_time_stamps: &[ArchiveTimeStamp] = usp
        .as_ref()
        .map(|usp| usp.archive_time_stamps.as_slice())
        .unwrap_or(&[]);
    let mut archive_timestamp_results = Vec::new();
    if !archive_time_stamps.is_empty() {
        let mut input = archive_base_input(
            document,
            signature_element,
            usp.as_ref(),
            usp_element,
            &default_c14n,
        )?;
        let elements = usp_element
            .map(|element| archive_time_stamp_elements(document, element))
            .unwrap_or_default();
        for (index, stamp) in archive_time_stamps.iter().enumerate() {
            archive_timestamp_results.push(verify_timestamp(
                "ArchiveTimeStamp",
                stamp.id.clone(),
                stamp.encapsulated_time_stamp.as_deref(),
                &input,
                &options.tsa_certificates,
            ));
            if let Some(element) = elements.get(index) {
                let c14n = stamp
                    .canonicalization_method
                    .as_deref()
                    .unwrap_or(&default_c14n);
                input.extend(canonicalize_element(document, *element, c14n)?.into_bytes());
            }
        }
    }
    checks.archive_timestamp_valid = false;

    // --- timestamp checks ---
    checks.signature_timestamp_valid =
        !timestamp_results.is_empty() && timestamp_results.iter().all(|result| result.valid());
    checks.archive_timestamp_valid = !archive_timestamp_results.is_empty()
        && archive_timestamp_results
            .iter()
            .all(|result| result.valid());
    for result in timestamp_results
        .iter()
        .chain(archive_timestamp_results.iter())
    {
        if let Some(error) = &result.error {
            errors.push(error.clone());
        }
    }

    // --- profile detection ---
    let b_b = checks.signature_valid
        && checks.references_valid
        && checks.signed_properties_valid
        && checks.signing_certificate_valid;
    let b_t = b_b && checks.signature_timestamp_valid;
    let b_lt = b_t && checks.validation_data_valid;
    let b_lta = b_lt && checks.archive_timestamp_valid;
    let satisfied = ProfileSatisfaction {
        b_b,
        b_t,
        b_lt,
        b_lta,
    };
    let detected = Profile::detect(&satisfied);
    let required = options.profile;
    let error_count_before = errors.len();
    if let Some(required) = required {
        let meets = detected.is_some_and(|detected| detected.at_least(required));
        if !meets {
            errors.push(format!(
                "{} not satisfied (detected {})",
                required.label(),
                detected.map(Profile::label).unwrap_or("none")
            ));
        }
    }
    let valid = detected.is_some()
        && errors.len() == error_count_before
        && required
            .is_none_or(|required| detected.is_some_and(|detected| detected.at_least(required)));

    Ok(VerificationResult {
        requested_profile: required,
        detected_profile: detected,
        valid,
        core_result,
        qualifying_properties,
        timestamp_results,
        archive_timestamp_results,
        errors,
        signature_id: signature_model.id.clone(),
        checks,
    })
}

fn empty_result(options: &VerifyOptions, message: String) -> VerificationResult {
    VerificationResult {
        requested_profile: options.profile,
        detected_profile: None,
        valid: false,
        core_result: None,
        qualifying_properties: None,
        timestamp_results: Vec::new(),
        archive_timestamp_results: Vec::new(),
        errors: vec![message],
        signature_id: None,
        checks: VerificationChecks::default(),
    }
}

fn check_target(
    signature_model: &Signature,
    qualifying_properties: Option<&QualifyingProperties>,
) -> (bool, Option<String>) {
    let Some(qualifying_properties) = qualifying_properties else {
        return (true, None);
    };
    let signature_id = signature_model.id.as_deref();
    let target = qualifying_properties.target.as_deref();
    if target.is_none() && signature_id.is_none() {
        return (true, None);
    }
    if let Some(signature_id) = signature_id {
        let expected = format!("#{signature_id}");
        if target == Some(expected.as_str()) {
            return (true, None);
        }
    }
    (
        false,
        Some(format!(
            "QualifyingProperties Target {} does not match Signature Id {}",
            ruby_inspect_option(target),
            ruby_inspect_option(signature_id)
        )),
    )
}

fn check_signed_properties_reference(
    document: &Document,
    signature_model: &Signature,
    core_result: Option<&SingleVerificationResult>,
    qualifying_properties: Option<&QualifyingProperties>,
    signed_properties_element: Option<NodeId>,
) -> (bool, Option<String>) {
    if qualifying_properties.is_none() {
        return (false, Some("signature has no QualifyingProperties".into()));
    }
    let Some(signed_properties_element) = signed_properties_element else {
        return (
            false,
            Some("QualifyingProperties has no SignedProperties".into()),
        );
    };
    let Some(signed_properties_id) = attr(document, signed_properties_element, "Id") else {
        return (false, Some("SignedProperties has no Id".into()));
    };
    let expected_uri = format!("#{signed_properties_id}");
    let references = signature_model
        .signed_info
        .as_ref()
        .map(|signed_info| signed_info.references.as_slice())
        .unwrap_or(&[]);
    let index = references.iter().position(|reference| {
        reference.type_.as_deref() == Some(SIGNED_PROPERTIES_TYPE)
            || reference.uri.as_deref() == Some(expected_uri.as_str())
    });
    let Some(index) = index else {
        return (
            false,
            Some("SignedInfo has no Reference to SignedProperties".into()),
        );
    };
    let reference = &references[index];
    if reference.uri.as_deref() != Some(expected_uri.as_str()) {
        return (
            false,
            Some(format!(
                "SignedProperties Reference URI {} does not match #{}",
                ruby_inspect_option(reference.uri.as_deref()),
                signed_properties_id
            )),
        );
    }
    let reference_result = core_result.and_then(|result| result.references.get(index));
    if !reference_result.is_some_and(|result| result.is_valid()) {
        return (
            false,
            Some("SignedProperties reference digest does not verify".into()),
        );
    }
    let resolved = match crypto::reference_target(document, reference) {
        Ok(Some(node)) => node,
        Ok(None) => {
            return (
                false,
                Some("SignedProperties Reference does not resolve".into()),
            )
        }
        Err(error) => return (false, Some(error.to_string())),
    };
    let options = C14nOptions {
        with_comments: false,
        algorithm: C14nAlgorithm::Inclusive10,
        inclusive_namespaces: Vec::new(),
    };
    let resolved_form = match canonicalize_node(document, resolved, &options) {
        Ok(form) => form,
        Err(error) => return (false, Some(error.to_string())),
    };
    let signed_form = match canonicalize_node(document, signed_properties_element, &options) {
        Ok(form) => form,
        Err(error) => return (false, Some(error.to_string())),
    };
    if resolved_form != signed_form {
        return (
            false,
            Some("SignedProperties Reference resolves to a different node".into()),
        );
    }
    (true, None)
}

fn check_signing_time(
    qualifying_properties: Option<&QualifyingProperties>,
) -> (bool, Option<String>) {
    let signing_time = qualifying_properties
        .and_then(|qp| qp.signed_properties.as_ref())
        .and_then(|signed| signed.signed_signature_properties.as_ref())
        .and_then(|properties| properties.signing_time.as_deref());
    match signing_time {
        Some(value) if !value.trim().is_empty() => (true, None),
        _ => (
            false,
            Some("SignedSignatureProperties has no SigningTime".into()),
        ),
    }
}

fn evaluate_signing_certificate(
    qualifying_properties: Option<&QualifyingProperties>,
    emitted_certs: &[Vec<u8>],
) -> (bool, Vec<String>) {
    let signing_certificate_v2 = qualifying_properties
        .and_then(|qp| qp.signed_properties.as_ref())
        .and_then(|signed| signed.signed_signature_properties.as_ref())
        .and_then(|properties| properties.signing_certificate_v2.as_ref());
    let Some(signing_certificate_v2) = signing_certificate_v2 else {
        return (
            false,
            vec!["SignedSignatureProperties has no SigningCertificateV2".into()],
        );
    };
    if signing_certificate_v2.certs.is_empty() {
        return (
            false,
            vec!["SignedSignatureProperties has no SigningCertificateV2".into()],
        );
    }
    let mut valid = true;
    let mut errors = Vec::new();
    for entry in &signing_certificate_v2.certs {
        let (entry_ok, error) = verify_signing_cert_entry(entry, emitted_certs);
        if entry_ok {
            continue;
        }
        valid = false;
        if let Some(error) = error {
            errors.push(error);
        }
    }
    (valid, errors)
}

fn verify_signing_cert_entry(entry: &Cert, emitted_certs: &[Vec<u8>]) -> (bool, Option<String>) {
    let Some(digest) = &entry.cert_digest else {
        return (
            false,
            Some("SigningCertificateV2 Cert has no CertDigest".into()),
        );
    };
    let (Some(method), Some(value)) = (
        digest.digest_method.as_deref(),
        digest.digest_value.as_deref(),
    ) else {
        return (
            false,
            Some("SigningCertificateV2 Cert has no CertDigest".into()),
        );
    };
    let expected = value.trim();
    let matched = emitted_certs
        .iter()
        .find(|der| match digest_base64(method, der) {
            Ok(computed) => computed == expected,
            Err(_) => false,
        });
    let Some(cert_der) = matched else {
        return (
            false,
            Some(
                "SigningCertificateV2 CertDigest does not match any embedded or supplied certificate"
                    .into(),
            ),
        );
    };
    if let Some(issuer_serial_v2) = &entry.issuer_serial_v2 {
        if let Err(error) = check_issuer_serial(issuer_serial_v2, cert_der) {
            return (false, Some(error));
        }
    }
    (true, None)
}

fn check_issuer_serial(issuer_serial_v2: &str, cert_der: &[u8]) -> Result<(), String> {
    let stripped: String = issuer_serial_v2
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect();
    let der = B64
        .decode(stripped.as_bytes())
        .map_err(|error| format!("IssuerSerialV2 is malformed: {error}"))?;
    let serial = parse_issuer_and_serial(&der)
        .map_err(|error| format!("IssuerSerialV2 is malformed: {error}"))?;
    let certificate = x509::parse_certificate_der(cert_der)
        .map_err(|error| format!("IssuerSerialV2 is malformed: {error}"))?;
    if serial == certificate.serial_number() {
        Ok(())
    } else {
        Err("IssuerSerialV2 serial does not match the certificate".into())
    }
}

fn parse_issuer_and_serial(der: &[u8]) -> Result<Vec<u8>, String> {
    let mut cursor = Der::new(der);
    let sequence = cursor.expect(0x30)?;
    cursor.finish()?;
    let mut fields = sequence.children();
    let _issuer = fields.expect(0x30)?;
    let serial = fields.expect(0x02)?;
    serial.as_unsigned_integer()
}

fn validate_certificate_values(values: Option<&CertificateValues>) -> (bool, Vec<String>) {
    let Some(values) = values else {
        return (false, Vec::new());
    };
    if values.certificates.is_empty() {
        return (false, Vec::new());
    }
    let mut errors = Vec::new();
    for (index, der) in values.certificates.iter().enumerate() {
        if let Err(message) = x509::parse_certificate_der(der) {
            errors.push(format!(
                "CertificateValues entry {index} is not an X.509 certificate: {message}"
            ));
        }
    }
    (errors.is_empty(), errors)
}

fn validate_revocation_values(values: Option<&RevocationValues>) -> (bool, Vec<String>) {
    let Some(values) = values else {
        return (false, Vec::new());
    };
    if values.crl_values.is_empty() && values.ocsp_values.is_empty() {
        return (false, Vec::new());
    }
    let mut errors = Vec::new();
    for (index, der) in values.crl_values.iter().enumerate() {
        if let Err(message) = x509::validate_crl_der(der) {
            errors.push(format!(
                "RevocationValues CRL {index} is malformed: {message}"
            ));
        }
    }
    for (index, der) in values.ocsp_values.iter().enumerate() {
        if let Err(message) = x509::validate_ocsp_der(der) {
            errors.push(format!(
                "RevocationValues OCSP {index} is malformed: {message}"
            ));
        }
    }
    (errors.is_empty(), errors)
}

fn collect_embedded_certs(
    signature_model: &Signature,
    usp: Option<&UnsignedSignatureProperties>,
    supplied: &[X509Certificate],
) -> Vec<Vec<u8>> {
    let mut ders: Vec<Vec<u8>> = Vec::new();
    if let Some(x509_data) = signature_model
        .key_info
        .as_ref()
        .and_then(|key_info| key_info.x509_data.as_ref())
    {
        for encoded in &x509_data.certificates {
            let stripped: String = encoded.chars().filter(|ch| !ch.is_whitespace()).collect();
            if let Ok(der) = B64.decode(stripped.as_bytes()) {
                if !ders.contains(&der) {
                    ders.push(der);
                }
            }
        }
    }
    if let Some(values) = usp.and_then(|usp| usp.certificate_values.as_ref()) {
        for der in &values.certificates {
            if !ders.contains(der) {
                ders.push(der.clone());
            }
        }
    }
    for certificate in supplied {
        let der = certificate.der().to_vec();
        if !ders.contains(&der) {
            ders.push(der);
        }
    }
    ders
}

fn signature_value_input(
    document: &Document,
    signature_element: NodeId,
    c14n_uri: &str,
) -> XadesResult<Vec<u8>> {
    let signature_value = find_child_in_ns(document, signature_element, "SignatureValue", DSIG_NS)
        .ok_or_else(|| XadesError::Malformed("Signature has no SignatureValue".into()))?;
    Ok(canonicalize_element(document, signature_value, c14n_uri)?.into_bytes())
}

fn archive_base_input(
    document: &Document,
    signature_element: NodeId,
    usp: Option<&UnsignedSignatureProperties>,
    usp_element: Option<NodeId>,
    default_c14n: &str,
) -> XadesResult<Vec<u8>> {
    let mut input: Vec<u8> = Vec::new();
    if let Some(signature_value) =
        find_child_in_ns(document, signature_element, "SignatureValue", DSIG_NS)
    {
        input.extend(canonicalize_element(document, signature_value, default_c14n)?.into_bytes());
    }
    let elements = usp_element
        .map(|element| signature_time_stamp_elements(document, element))
        .unwrap_or_default();
    let stamps = usp
        .map(|usp| usp.signature_time_stamps.as_slice())
        .unwrap_or(&[]);
    for (index, element) in elements.iter().enumerate() {
        let c14n = stamps
            .get(index)
            .and_then(|stamp| stamp.canonicalization_method.as_deref())
            .unwrap_or(default_c14n);
        input.extend(canonicalize_element(document, *element, c14n)?.into_bytes());
    }
    Ok(input)
}

fn verify_timestamp(
    kind: &str,
    id: Option<String>,
    token_der: Option<&[u8]>,
    input: &[u8],
    tsa_certificates: &[X509Certificate],
) -> TimestampVerification {
    let token = match TimestampToken::parse(token_der.unwrap_or(&[])) {
        Ok(token) => token,
        Err(error) => {
            return TimestampVerification {
                kind: kind.to_string(),
                id,
                token: None,
                imprint_valid: false,
                signature_valid: None,
                error: Some(error.to_string()),
            }
        }
    };
    let imprint_valid = token.message_imprint_valid(input);
    let signature_valid = if tsa_certificates.is_empty() {
        None
    } else {
        Some(token.signature_valid(tsa_certificates))
    };
    let error = if imprint_valid {
        None
    } else {
        Some(format!("{kind} message imprint does not match"))
    };
    TimestampVerification {
        kind: kind.to_string(),
        id,
        token: Some(token),
        imprint_valid,
        signature_valid,
        error,
    }
}

fn find_usp_element(document: &Document, qualifying_element: NodeId) -> Option<NodeId> {
    let unsigned = find_child_in_ns(document, qualifying_element, "UnsignedProperties", XADES_NS)?;
    find_child_in_ns(document, unsigned, "UnsignedSignatureProperties", XADES_NS)
}

fn signature_time_stamp_elements(document: &Document, usp: NodeId) -> Vec<NodeId> {
    children_in_ns(document, usp, "SignatureTimeStamp", XADES_NS)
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

fn child_in_ns(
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

fn find_child_in_ns(
    document: &Document,
    parent: NodeId,
    local: &str,
    namespace: &str,
) -> Option<NodeId> {
    child_in_ns(document, parent, local, namespace)
}

fn canonicalize_element(
    document: &Document,
    element: NodeId,
    c14n_uri: &str,
) -> XadesResult<String> {
    let options = crypto::c14n_options(c14n_uri, &[])?;
    canonicalize_node(document, element, &options)
        .map_err(|error| XadesError::Signature(SignatureError::Canonicalization(error.to_string())))
}

fn digest_base64(uri: &str, data: &[u8]) -> XadesResult<String> {
    let algorithm = crypto::digest_uri_alg(uri)?;
    Ok(B64.encode(crypto::hash_bytes(algorithm, data)))
}

fn attr(document: &Document, element: NodeId, name: &str) -> Option<String> {
    document
        .attribute(element, name)
        .ok()
        .flatten()
        .map(|attribute| attribute.value)
}

fn ruby_inspect_option(value: Option<&str>) -> String {
    match value {
        None => "nil".into(),
        Some(value) => format!("{value:?}"),
    }
}
