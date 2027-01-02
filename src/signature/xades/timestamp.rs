//! Minimal RFC 3161 `TimeStampToken` parser and verifier.
//!
//! A token is a CMS `SignedData` whose eContent is a `TSTInfo`. The
//! `TSTInfo` message imprint carries the cryptographic binding to the
//! timestamped data; the CMS signature is verified against
//! caller-supplied TSA certificates. No network access is ever
//! performed.

use super::asn1::{Der, Tlv};
use super::x509::X509Certificate;
use super::{XadesError, XadesResult};
use crate::signature::crypto;
use crate::signature::{EcdsaMaterial, Key};

const OID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
const OID_TST_INFO: &str = "1.2.840.113549.1.9.16.1.4";
const OID_CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
const OID_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";

pub(crate) fn digest_oid_uri(oid: &str) -> Option<&'static str> {
    match oid {
        "1.3.14.3.2.26" => Some("http://www.w3.org/2000/09/xmldsig#sha1"),
        "2.16.840.1.101.3.4.2.4" => Some("http://www.w3.org/2001/04/xmldsig-more#sha224"),
        "2.16.840.1.101.3.4.2.1" => Some("http://www.w3.org/2001/04/xmlenc#sha256"),
        "2.16.840.1.101.3.4.2.2" => Some("http://www.w3.org/2001/04/xmldsig-more#sha384"),
        "2.16.840.1.101.3.4.2.3" => Some("http://www.w3.org/2001/04/xmlenc#sha512"),
        "2.16.840.1.101.3.4.2.7" => Some("http://www.w3.org/2007/05/xmldsig-more#sha3-224"),
        "2.16.840.1.101.3.4.2.8" => Some("http://www.w3.org/2007/05/xmldsig-more#sha3-256"),
        "2.16.840.1.101.3.4.2.9" => Some("http://www.w3.org/2007/05/xmldsig-more#sha3-384"),
        "2.16.840.1.101.3.4.2.10" => Some("http://www.w3.org/2007/05/xmldsig-more#sha3-512"),
        _ => None,
    }
}

fn digest_oid_name(oid: &str) -> Option<&'static str> {
    match oid {
        "1.3.14.3.2.26" => Some("SHA1"),
        "2.16.840.1.101.3.4.2.4" => Some("SHA224"),
        "2.16.840.1.101.3.4.2.1" => Some("SHA256"),
        "2.16.840.1.101.3.4.2.2" => Some("SHA384"),
        "2.16.840.1.101.3.4.2.3" => Some("SHA512"),
        "2.16.840.1.101.3.4.2.7" => Some("SHA3-224"),
        "2.16.840.1.101.3.4.2.8" => Some("SHA3-256"),
        "2.16.840.1.101.3.4.2.9" => Some("SHA3-384"),
        "2.16.840.1.101.3.4.2.10" => Some("SHA3-512"),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SignerId {
    IssuerAndSerial {
        issuer_der: Vec<u8>,
        serial: Vec<u8>,
    },
    SubjectKeyIdentifier(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SignerInfo {
    sid: SignerId,
    digest_oid: String,
    /// Full `[0] IMPLICIT` signedAttrs TLV, when present.
    signed_attrs: Option<Vec<u8>>,
    signature_oid: String,
    signature: Vec<u8>,
}

/// A parsed RFC 3161 TimeStampToken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimestampToken {
    /// Original DER bytes of the token.
    pub der: Vec<u8>,
    /// TSTInfo policy OID.
    pub policy: String,
    /// TSTInfo message-imprint digest name (`SHA256`, `SHA384`, …).
    pub digest_name: String,
    /// TSTInfo message-imprint digest OID.
    pub digest_oid: String,
    /// TSTInfo hashedMessage octets.
    pub hashed_message: Vec<u8>,
    /// TSTInfo serial number.
    pub serial_number: i64,
    /// TSTInfo genTime as ISO 8601 UTC (`YYYY-MM-DDThh:mm:ssZ`).
    pub gen_time: String,
    /// DER bytes of the TSTInfo (the CMS eContent).
    pub tst_info_der: Vec<u8>,
    econtent_type: String,
    signer_infos: Vec<SignerInfo>,
}

impl TimestampToken {
    /// Parses a DER `TimeStampToken`.
    pub fn parse(der: &[u8]) -> XadesResult<TimestampToken> {
        parse_token(der).map_err(|message| {
            XadesError::Timestamp(format!("malformed timestamp token: {message}"))
        })
    }

    /// True when the message imprint hashes `data` to the token's
    /// `hashedMessage` using the token's digest algorithm.
    pub fn message_imprint_valid(&self, data: &[u8]) -> bool {
        let Some(uri) = digest_oid_uri(&self.digest_oid) else {
            return false;
        };
        let Ok(alg) = crypto::digest_uri_alg(uri) else {
            return false;
        };
        let computed = crypto::hash_bytes(alg, data);
        computed.len() == self.hashed_message.len()
            && constant_time_eq(&computed, &self.hashed_message)
    }

    /// Verifies the CMS `SignedData` signature against caller-supplied
    /// TSA certificates. Returns `false` when no certificate matches the
    /// signer or the signature is malformed/unsupported.
    pub fn signature_valid(&self, tsa_certificates: &[X509Certificate]) -> bool {
        if tsa_certificates.is_empty() || self.signer_infos.is_empty() {
            return false;
        }
        for signer in &self.signer_infos {
            if !self.verify_signer(signer, tsa_certificates) {
                return false;
            }
        }
        true
    }

    fn verify_signer(&self, signer: &SignerInfo, tsa_certificates: &[X509Certificate]) -> bool {
        let Some(cert) = tsa_certificates.iter().find(|cert| match &signer.sid {
            SignerId::IssuerAndSerial { issuer_der, serial } => {
                cert.matches_issuer_and_serial(issuer_der, serial)
            }
            SignerId::SubjectKeyIdentifier(id) => {
                cert.subject_key_identifier() == Some(id.as_slice())
            }
        }) else {
            return false;
        };
        let Some(digest_uri) = digest_oid_uri(&signer.digest_oid) else {
            return false;
        };
        let Ok(alg) = crypto::digest_uri_alg(digest_uri) else {
            return false;
        };
        let content_digest = crypto::hash_bytes(alg, &self.tst_info_der);
        let data = if let Some(attrs) = &signer.signed_attrs {
            if !verify_signed_attributes(attrs, &content_digest, &self.econtent_type) {
                return false;
            }
            let mut set = attrs.clone();
            if set.is_empty() || set[0] != 0xA0 {
                return false;
            }
            set[0] = 0x31;
            set
        } else {
            self.tst_info_der.clone()
        };
        let Some(signature_uri) = cms_signature_uri(&signer.signature_oid, &signer.digest_oid)
        else {
            return false;
        };
        let Ok(key) = cert.public_key() else {
            return false;
        };
        let signature = if signature_uri.contains("#ecdsa-") {
            let Some(coord_len) = ecdsa_coordinate_len(&key) else {
                return false;
            };
            let Some(raw) = ecdsa_der_to_raw(&signer.signature, coord_len) else {
                return false;
            };
            raw
        } else {
            signer.signature.clone()
        };
        matches!(
            crypto::verify_bytes(signature_uri, None, &data, &key, &signature, &[]),
            Ok(true)
        )
    }
}

fn parse_token(der: &[u8]) -> Result<TimestampToken, String> {
    let mut top = Der::new(der);
    let content_info = top
        .expect(0x30)
        .map_err(|_| "timestamp token is not a CMS ContentInfo".to_string())?;
    top.finish()?;
    let mut ci = content_info.children();
    let content_type = ci
        .expect(0x06)
        .map_err(|_| "timestamp token is not a CMS ContentInfo".to_string())?;
    if content_type.as_oid().map_err(|e| e.to_string())? != OID_SIGNED_DATA {
        return Err("timestamp token is not CMS SignedData".into());
    }
    let wrapped = ci
        .expect(0xA0)
        .map_err(|_| "timestamp token has no SignedData".to_string())?;
    let mut wrapped_fields = wrapped.children();
    let signed_data = wrapped_fields
        .expect(0x30)
        .map_err(|_| "timestamp token has no SignedData".to_string())?;

    let mut sd = signed_data.children();
    let _version = sd.expect(0x02)?;
    let _digest_algorithms = sd.expect(0x31)?;
    let encap = sd
        .expect(0x30)
        .map_err(|_| "timestamp token has no eContentInfo".to_string())?;
    let mut encap_fields = encap.children();
    let econtent_type = encap_fields
        .expect(0x06)
        .map_err(|_| "timestamp token has no eContentInfo".to_string())?
        .as_oid()?;
    if econtent_type != OID_TST_INFO {
        return Err("timestamp token eContentType is not id-ct-TSTInfo".into());
    }
    let econtent_wrapper = encap_fields
        .expect(0xA0)
        .map_err(|_| "timestamp token has no TSTInfo content".to_string())?;
    let mut econtent_fields = econtent_wrapper.children();
    let econtent_octets = econtent_fields
        .expect(0x04)
        .map_err(|_| "timestamp token has no TSTInfo content".to_string())?;
    let tst_info_der = econtent_octets.value.to_vec();

    let mut signer_infos_tlv = None;
    while let Some(field) = sd.next()? {
        match field.tag {
            // certificates [0] IMPLICIT / crls [1] IMPLICIT: skip
            0xA0 | 0xA1 => {}
            0x31 => {
                signer_infos_tlv = Some(field);
                break;
            }
            other => {
                return Err(format!("unexpected SignedData field tag 0x{other:02x}"));
            }
        }
    }
    let signer_infos_tlv = signer_infos_tlv.ok_or("timestamp token has no SignerInfo")?;
    let mut signer_infos = Vec::new();
    let mut signer_fields = signer_infos_tlv.children();
    while let Some(field) = signer_fields.next()? {
        if field.tag != 0x30 {
            return Err("SignerInfo is not a SEQUENCE".into());
        }
        signer_infos.push(parse_signer_info(field)?);
    }

    let mut tst_cursor = Der::new(&tst_info_der);
    let tst = tst_cursor.expect(0x30)?;
    tst_cursor.finish()?;
    let mut tst_fields = tst.children();
    let _tst_version = tst_fields.expect(0x02)?;
    let policy = tst_fields
        .expect(0x06)
        .map_err(|_| "TSTInfo has no policy".to_string())?
        .as_oid()?;
    let imprint = tst_fields
        .expect(0x30)
        .map_err(|_| "TSTInfo has no messageImprint".to_string())?;
    let mut imprint_fields = imprint.children();
    let imprint_algorithm = imprint_fields.expect(0x30)?;
    let mut algorithm_fields = imprint_algorithm.children();
    let digest_oid = algorithm_fields.expect(0x06)?.as_oid()?;
    let digest_name = digest_oid_name(&digest_oid)
        .ok_or_else(|| format!("unsupported TSTInfo digest algorithm {digest_oid}"))?;
    let hashed_message = imprint_fields.expect(0x04)?.value.to_vec();
    let serial_number = tst_fields.expect(0x02)?.as_unsigned_i64()?;
    let gen_time = tst_fields
        .next()?
        .ok_or("TSTInfo has no genTime")?
        .as_time()?;

    Ok(TimestampToken {
        der: der.to_vec(),
        policy,
        digest_name: digest_name.to_string(),
        digest_oid,
        hashed_message,
        serial_number,
        gen_time,
        tst_info_der,
        econtent_type,
        signer_infos,
    })
}

fn parse_signer_info(tlv: Tlv<'_>) -> Result<SignerInfo, String> {
    let mut fields = tlv.children();
    let _version = fields.expect(0x02)?;
    let sid_tlv = fields
        .next()?
        .ok_or("SignerInfo has no signer identifier")?;
    let sid = if sid_tlv.tag == 0x30 {
        let mut sid_fields = sid_tlv.children();
        let issuer = sid_fields.expect(0x30)?;
        let serial = sid_fields.expect(0x02)?;
        SignerId::IssuerAndSerial {
            issuer_der: issuer.full.to_vec(),
            serial: serial.as_unsigned_integer()?,
        }
    } else if sid_tlv.tag == 0x80 {
        SignerId::SubjectKeyIdentifier(sid_tlv.value.to_vec())
    } else {
        return Err("unsupported SignerIdentifier".into());
    };
    let digest_algorithm = fields.expect(0x30)?;
    let digest_oid = algorithm_oid(&digest_algorithm)?;
    let signed_attrs = if fields.peek_tag() == Some(0xA0) {
        Some(fields.expect(0xA0)?.full.to_vec())
    } else {
        None
    };
    let signature_algorithm = fields.expect(0x30)?;
    let signature_oid = algorithm_oid(&signature_algorithm)?;
    let signature = fields.expect(0x04)?.value.to_vec();
    Ok(SignerInfo {
        sid,
        digest_oid,
        signed_attrs,
        signature_oid,
        signature,
    })
}

fn algorithm_oid(algorithm: &Tlv<'_>) -> Result<String, String> {
    let mut fields = algorithm.children();
    fields.expect(0x06)?.as_oid()
}

fn verify_signed_attributes(attrs_full: &[u8], content_digest: &[u8], econtent_type: &str) -> bool {
    let mut outer = Der::new(attrs_full);
    let attrs = match outer.next() {
        Ok(Some(tlv)) if tlv.tag == 0xA0 => tlv,
        _ => return false,
    };
    if !outer.is_empty() {
        return false;
    }
    let mut children = attrs.children();
    let mut saw_message_digest = false;
    loop {
        let attr = match children.next() {
            Ok(Some(attr)) => attr,
            Ok(None) => break,
            Err(_) => return false,
        };
        if attr.tag != 0x30 {
            return false;
        }
        let mut attr_fields = attr.children();
        let oid = match attr_fields.expect(0x06).and_then(|t| t.as_oid()) {
            Ok(oid) => oid,
            Err(_) => return false,
        };
        let values = match attr_fields.expect(0x31) {
            Ok(values) => values,
            Err(_) => return false,
        };
        if !attr_fields.is_empty() {
            return false;
        }
        match oid.as_str() {
            OID_MESSAGE_DIGEST => {
                let mut value_fields = values.children();
                let value = match value_fields.next() {
                    Ok(Some(tlv)) if tlv.tag == 0x04 => tlv.value,
                    _ => return false,
                };
                if value != content_digest {
                    return false;
                }
                saw_message_digest = true;
            }
            OID_CONTENT_TYPE => {
                let mut value_fields = values.children();
                let value = match value_fields.next() {
                    Ok(Some(tlv)) if tlv.tag == 0x06 => tlv,
                    _ => return false,
                };
                match value.as_oid() {
                    Ok(oid) if oid == econtent_type => {}
                    _ => return false,
                }
            }
            _ => {}
        }
    }
    saw_message_digest
}

fn cms_signature_uri(signature_oid: &str, digest_oid: &str) -> Option<&'static str> {
    let rsa_for_digest = match digest_oid {
        "1.3.14.3.2.26" => "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
        "2.16.840.1.101.3.4.2.4" => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha224",
        "2.16.840.1.101.3.4.2.1" => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        "2.16.840.1.101.3.4.2.2" => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
        "2.16.840.1.101.3.4.2.3" => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
        _ => "",
    };
    match signature_oid {
        "1.2.840.113549.1.1.1" => {
            if rsa_for_digest.is_empty() {
                None
            } else {
                Some(rsa_for_digest)
            }
        }
        "1.2.840.113549.1.1.5" => Some("http://www.w3.org/2000/09/xmldsig#rsa-sha1"),
        "1.2.840.113549.1.1.14" => Some("http://www.w3.org/2001/04/xmldsig-more#rsa-sha224"),
        "1.2.840.113549.1.1.11" => Some("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"),
        "1.2.840.113549.1.1.12" => Some("http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"),
        "1.2.840.113549.1.1.13" => Some("http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"),
        "1.2.840.10045.4.1" => Some("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1"),
        "1.2.840.10045.4.3.1" => Some("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha224"),
        "1.2.840.10045.4.3.2" => Some("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"),
        "1.2.840.10045.4.3.3" => Some("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384"),
        "1.2.840.10045.4.3.4" => Some("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512"),
        _ => None,
    }
}

fn ecdsa_coordinate_len(key: &Key) -> Option<usize> {
    match key {
        Key::Ecdsa(EcdsaMaterial::P256 { .. }) => Some(32),
        Key::Ecdsa(EcdsaMaterial::P384 { .. }) => Some(48),
        Key::Ecdsa(EcdsaMaterial::P521 { .. }) => Some(66),
        _ => None,
    }
}

fn ecdsa_der_to_raw(der: &[u8], coord_len: usize) -> Option<Vec<u8>> {
    let mut cursor = Der::new(der);
    let sequence = cursor.expect(0x30).ok()?;
    cursor.finish().ok()?;
    let mut fields = sequence.children();
    let r = fields.expect(0x02).ok()?.as_unsigned_integer().ok()?;
    let s = fields.expect(0x02).ok()?.as_unsigned_integer().ok()?;
    if r.len() > coord_len || s.len() > coord_len {
        return None;
    }
    let mut out = vec![0u8; coord_len * 2];
    out[coord_len - r.len()..coord_len].copy_from_slice(&r);
    out[2 * coord_len - s.len()..].copy_from_slice(&s);
    Some(out)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
