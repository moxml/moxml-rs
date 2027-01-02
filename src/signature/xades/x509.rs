//! Minimal X.509 certificate, CRL and OCSP response handling for XAdES.
//!
//! No new dependency is used: certificates are parsed structurally from
//! DER to extract the fields XAdES needs (serial number, issuer name,
//! `SubjectPublicKeyInfo`, subject key identifier), while CRL and OCSP
//! responses are validated structurally. Certificate and revocation
//! signature verification is out of scope for offline XAdES validation
//! (matching the caller-supplied trust model).

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;

use super::asn1::{encode_sequence, Der};
use super::XadesError;
use crate::signature::Key;

/// A parsed X.509 certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X509Certificate {
    der: Vec<u8>,
    serial_integer: Vec<u8>,
    serial_tlv: Vec<u8>,
    issuer_der: Vec<u8>,
    subject_der: Vec<u8>,
    spki_der: Vec<u8>,
    subject_key_identifier: Option<Vec<u8>>,
}

impl X509Certificate {
    /// Parses a DER-encoded X.509 certificate.
    pub fn from_der(der: &[u8]) -> Result<X509Certificate, XadesError> {
        parse_certificate_der(der).map_err(|message| {
            XadesError::Malformed(format!("invalid X.509 certificate: {message}"))
        })
    }

    /// Parses a PEM-encoded X.509 certificate.
    pub fn from_pem(pem: &str) -> Result<X509Certificate, XadesError> {
        let der = pem_certificate_der(pem).map_err(|message| {
            XadesError::Malformed(format!("invalid X.509 certificate: {message}"))
        })?;
        X509Certificate::from_der(&der)
    }

    /// Parses either DER or PEM certificate bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<X509Certificate, XadesError> {
        if let Some(start) = bytes.iter().position(|b| !b.is_ascii_whitespace()) {
            if bytes[start..].starts_with(b"-----BEGIN") {
                let text = std::str::from_utf8(&bytes[start..]).map_err(|_| {
                    XadesError::Malformed(
                        "invalid X.509 certificate: PEM is not valid UTF-8".into(),
                    )
                })?;
                return X509Certificate::from_pem(text);
            }
            return X509Certificate::from_der(&bytes[start..]);
        }
        X509Certificate::from_der(bytes)
    }

    /// The original DER bytes.
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// Serial number magnitude (DER INTEGER content without leading
    /// zero padding; empty for zero).
    pub fn serial_number(&self) -> &[u8] {
        &self.serial_integer
    }

    /// The issuer `Name` DER (complete TLV).
    pub fn issuer_der(&self) -> &[u8] {
        &self.issuer_der
    }

    /// The subject `Name` DER (complete TLV).
    pub fn subject_der(&self) -> &[u8] {
        &self.subject_der
    }

    /// The `SubjectPublicKeyInfo` DER (complete TLV).
    pub fn subject_public_key_info(&self) -> &[u8] {
        &self.spki_der
    }

    /// Subject key identifier extension value, when present.
    pub fn subject_key_identifier(&self) -> Option<&[u8]> {
        self.subject_key_identifier.as_deref()
    }

    /// Extracts the certificate's public key.
    pub fn public_key(&self) -> Result<Key, XadesError> {
        Key::from_spki_der(&self.spki_der).map_err(XadesError::Signature)
    }

    /// DER `IssuerAndSerialNumber` for `xades:IssuerSerialV2`.
    pub fn issuer_and_serial_der(&self) -> Vec<u8> {
        encode_sequence(&[&self.issuer_der, &self.serial_tlv])
    }

    /// True when this certificate's issuer name and serial match the
    /// `IssuerAndSerialNumber` components from a CMS `SignerIdentifier`.
    pub(crate) fn matches_issuer_and_serial(&self, issuer_der: &[u8], serial: &[u8]) -> bool {
        self.issuer_der == issuer_der && self.serial_integer == serial
    }
}

fn pem_certificate_der(pem: &str) -> Result<Vec<u8>, String> {
    let start_marker = "-----BEGIN CERTIFICATE-----";
    let start = pem
        .find(start_marker)
        .ok_or("PEM has no CERTIFICATE block")?;
    let rest = &pem[start + start_marker.len()..];
    let end = rest
        .find("-----END CERTIFICATE-----")
        .ok_or("PEM CERTIFICATE block is not terminated")?;
    let body: String = rest[..end]
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect();
    B64.decode(body.as_bytes())
        .map_err(|err| format!("invalid base64 in PEM CERTIFICATE: {err}"))
}

pub(crate) fn parse_certificate_der(der: &[u8]) -> Result<X509Certificate, String> {
    let mut top = Der::new(der);
    let certificate = top.expect(0x30)?;
    top.finish()?;
    let mut fields = certificate.children();
    let tbs = fields.expect(0x30)?;
    let _signature_algorithm = fields.expect(0x30)?;
    let _signature_value = fields.expect(0x03)?;
    fields.finish()?;

    let mut tbs_fields = tbs.children();
    // Optional [0] EXPLICIT version.
    if tbs_fields.peek_tag() == Some(0xA0) {
        let version = tbs_fields.expect(0xA0)?;
        let mut version_fields = version.children();
        let _version_number = version_fields.expect(0x02)?.as_unsigned_integer()?;
        version_fields.finish()?;
    }
    let serial = tbs_fields.expect(0x02)?;
    let serial_integer = serial.as_unsigned_integer()?;
    let _signature = tbs_fields.expect(0x30)?;
    let issuer = tbs_fields.expect(0x30)?;
    let validity = tbs_fields.expect(0x30)?;
    let mut validity_fields = validity.children();
    let not_before = validity_fields
        .next()?
        .ok_or("certificate has no notBefore")?;
    let _ = not_before.as_time()?;
    let not_after = validity_fields
        .next()?
        .ok_or("certificate has no notAfter")?;
    let _ = not_after.as_time()?;
    validity_fields.finish()?;
    let subject = tbs_fields.expect(0x30)?;
    let spki = tbs_fields.expect(0x30)?;
    let mut spki_fields = spki.children();
    let _spki_algorithm = spki_fields.expect(0x30)?;
    let _spki_key = spki_fields.expect(0x03)?;
    spki_fields.finish()?;

    let mut subject_key_identifier = None;
    while let Some(field) = tbs_fields.next()? {
        if field.tag == 0xA3 {
            subject_key_identifier = parse_subject_key_identifier(field)?;
        }
    }

    Ok(X509Certificate {
        der: der.to_vec(),
        serial_integer,
        serial_tlv: serial.full.to_vec(),
        issuer_der: issuer.full.to_vec(),
        subject_der: subject.full.to_vec(),
        spki_der: spki.full.to_vec(),
        subject_key_identifier,
    })
}

fn parse_subject_key_identifier(
    extensions_wrapper: super::asn1::Tlv<'_>,
) -> Result<Option<Vec<u8>>, String> {
    let mut wrapper = extensions_wrapper.children();
    let extensions = wrapper.expect(0x30)?;
    wrapper.finish()?;
    let mut fields = extensions.children();
    while let Some(extension) = fields.next()? {
        if extension.tag != 0x30 {
            return Err(format!(
                "extension is not a SEQUENCE: tag 0x{:02x}",
                extension.tag
            ));
        }
        let mut ext_fields = extension.children();
        let oid = ext_fields.expect(0x06)?.as_oid()?;
        if ext_fields.peek_tag() == Some(0x01) {
            let _critical = ext_fields.expect(0x01)?;
        }
        let value = ext_fields.expect(0x04)?;
        if oid == "2.5.29.14" {
            let mut inner = Der::new(value.value);
            let key_id = inner.expect(0x04)?;
            inner.finish()?;
            return Ok(Some(key_id.value.to_vec()));
        }
    }
    Ok(None)
}

/// Structural validation of a DER X.509 CRL.
pub(crate) fn validate_crl_der(der: &[u8]) -> Result<(), String> {
    let mut top = Der::new(der);
    let crl = top.expect(0x30)?;
    top.finish()?;
    let mut fields = crl.children();
    let tbs = fields.expect(0x30)?;
    let signature_algorithm = fields.expect(0x30)?;
    let _signature_value = fields.expect(0x03)?;
    fields.finish()?;
    let mut algorithm_fields = signature_algorithm.children();
    let _algorithm = algorithm_fields.expect(0x06)?;
    let mut tbs_fields = tbs.children();
    if tbs_fields.peek_tag() == Some(0x02) {
        let _version = tbs_fields.expect(0x02)?;
    }
    let _signature = tbs_fields.expect(0x30)?;
    let _issuer = tbs_fields.expect(0x30)?;
    let this_update = tbs_fields.next()?.ok_or("CRL has no thisUpdate")?;
    let _ = this_update.as_time()?;
    if matches!(tbs_fields.peek_tag(), Some(0x17) | Some(0x18)) {
        let next_update = tbs_fields.next()?.ok_or("CRL nextUpdate")?;
        let _ = next_update.as_time()?;
    }
    if tbs_fields.peek_tag() == Some(0x30) {
        let _revoked = tbs_fields.expect(0x30)?;
    }
    if tbs_fields.peek_tag() == Some(0xA0) {
        let _extensions = tbs_fields.expect(0xA0)?;
    }
    Ok(())
}

/// Structural validation of a DER OCSP response.
pub(crate) fn validate_ocsp_der(der: &[u8]) -> Result<(), String> {
    let mut top = Der::new(der);
    let response = top.expect(0x30)?;
    top.finish()?;
    let mut fields = response.children();
    let status = fields.expect(0x0A)?;
    if status.value.len() != 1 {
        return Err("invalid OCSP responseStatus ENUMERATED".into());
    }
    if fields.peek_tag() == Some(0xA0) {
        let response_bytes = fields.expect(0xA0)?;
        let mut rb_fields = response_bytes.children();
        let rb_sequence = rb_fields.expect(0x30)?;
        rb_fields.finish()?;
        let mut inner = rb_sequence.children();
        let _response_type = inner.expect(0x06)?;
        let _response = inner.expect(0x04)?;
        inner.finish()?;
    }
    fields.finish()?;
    Ok(())
}
