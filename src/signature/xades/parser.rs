//! Parser from XAdES XML structures back into XAdES models.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;

use crate::document::{Document, NodeId};

use super::model::*;
use super::{XadesError, XadesResult, DSIG_NS, XADES141_NS, XADES_NS};

/// Translates XAdES XML structures back into XAdES models.
#[derive(Debug, Clone, Copy, Default)]
pub struct Parser;

impl Parser {
    pub fn new() -> Parser {
        Parser
    }

    /// Finds the `xades:QualifyingProperties` element inside a
    /// `ds:Signature` element (direct child of a `ds:Object`).
    pub fn find_qualifying_properties(
        &self,
        document: &Document,
        signature_element: NodeId,
    ) -> Option<NodeId> {
        let objects = document.child_elements(signature_element).ok()?;
        for child in objects {
            if !qname_is(document, child, "Object", DSIG_NS) {
                continue;
            }
            let Ok(grandchildren) = document.child_elements(child) else {
                continue;
            };
            for grandchild in grandchildren {
                if document.local_name(grandchild).ok().as_deref() == Some("QualifyingProperties") {
                    let namespace = namespace_of(document, grandchild);
                    if namespace.as_deref() == Some(XADES_NS)
                        || namespace.as_deref() == Some(XADES141_NS)
                    {
                        return Some(grandchild);
                    }
                }
            }
        }
        None
    }

    /// Parses a `xades:QualifyingProperties` element into its model.
    pub fn parse_qualifying_properties(
        &self,
        document: &Document,
        element: NodeId,
    ) -> XadesResult<QualifyingProperties> {
        let signed_properties = child_in_ns(document, element, "SignedProperties", XADES_NS)
            .map(|child| self.parse_signed_properties(document, child))
            .transpose()?;
        let unsigned_properties = child_in_ns(document, element, "UnsignedProperties", XADES_NS)
            .map(|child| self.parse_unsigned_properties(document, child))
            .transpose()?;
        Ok(QualifyingProperties {
            target: attr(document, element, "Target"),
            id: attr(document, element, "Id"),
            signed_properties,
            unsigned_properties,
        })
    }

    fn parse_signed_properties(
        &self,
        document: &Document,
        element: NodeId,
    ) -> XadesResult<SignedProperties> {
        let signed_signature_properties =
            child_in_ns(document, element, "SignedSignatureProperties", XADES_NS)
                .map(|child| self.parse_signed_signature_properties(document, child))
                .transpose()?;
        Ok(SignedProperties {
            id: attr(document, element, "Id"),
            signed_signature_properties,
        })
    }

    fn parse_signed_signature_properties(
        &self,
        document: &Document,
        element: NodeId,
    ) -> XadesResult<SignedSignatureProperties> {
        let signing_time = child_in_ns(document, element, "SigningTime", XADES_NS)
            .map(|child| text_of(document, child));
        let signing_certificate_v2 =
            child_in_ns(document, element, "SigningCertificateV2", XADES_NS)
                .map(|child| self.parse_signing_certificate_v2(document, child))
                .transpose()?;
        Ok(SignedSignatureProperties {
            id: attr(document, element, "Id"),
            signing_time,
            signing_certificate_v2,
        })
    }

    fn parse_signing_certificate_v2(
        &self,
        document: &Document,
        element: NodeId,
    ) -> XadesResult<SigningCertificateV2> {
        let mut certs = Vec::new();
        for child in children_in_ns(document, element, "Cert", XADES_NS) {
            certs.push(self.parse_cert(document, child)?);
        }
        Ok(SigningCertificateV2 { certs })
    }

    fn parse_cert(&self, document: &Document, element: NodeId) -> XadesResult<Cert> {
        let cert_digest = child_in_ns(document, element, "CertDigest", XADES_NS)
            .map(|child| self.parse_cert_digest(document, child))
            .transpose()?;
        let issuer_serial_v2 = child_in_ns(document, element, "IssuerSerialV2", XADES_NS)
            .map(|child| text_of(document, child).trim().to_string());
        Ok(Cert {
            cert_digest,
            issuer_serial_v2,
            uri: attr(document, element, "URI"),
        })
    }

    fn parse_cert_digest(&self, document: &Document, element: NodeId) -> XadesResult<CertDigest> {
        let digest_method = child_in_ns(document, element, "DigestMethod", DSIG_NS)
            .and_then(|child| attr(document, child, "Algorithm"));
        let digest_value = child_in_ns(document, element, "DigestValue", DSIG_NS)
            .map(|child| text_of(document, child).trim().to_string());
        Ok(CertDigest {
            digest_method,
            digest_value,
        })
    }

    fn parse_unsigned_properties(
        &self,
        document: &Document,
        element: NodeId,
    ) -> XadesResult<UnsignedProperties> {
        let unsigned_signature_properties =
            child_in_ns(document, element, "UnsignedSignatureProperties", XADES_NS)
                .map(|child| self.parse_unsigned_signature_properties(document, child))
                .transpose()?;
        Ok(UnsignedProperties {
            id: attr(document, element, "Id"),
            unsigned_signature_properties,
        })
    }

    fn parse_unsigned_signature_properties(
        &self,
        document: &Document,
        element: NodeId,
    ) -> XadesResult<UnsignedSignatureProperties> {
        let mut usp = UnsignedSignatureProperties {
            id: attr(document, element, "Id"),
            ..UnsignedSignatureProperties::default()
        };
        for child in document.child_elements(element)? {
            self.parse_unsigned_property(document, &mut usp, child)?;
        }
        Ok(usp)
    }

    fn parse_unsigned_property(
        &self,
        document: &Document,
        usp: &mut UnsignedSignatureProperties,
        node: NodeId,
    ) -> XadesResult<()> {
        let Some(namespace) = namespace_of(document, node) else {
            return Ok(());
        };
        if namespace != XADES_NS && namespace != XADES141_NS {
            return Ok(());
        }
        let Some(local) = document.local_name(node).ok() else {
            return Ok(());
        };
        match local.as_str() {
            "SignatureTimeStamp" => {
                let fields = parse_time_stamp(document, node)?;
                usp.signature_time_stamps.push(SignatureTimeStamp {
                    id: fields.id,
                    canonicalization_method: fields.canonicalization_method,
                    encapsulated_time_stamp: fields.encapsulated_time_stamp,
                    namespace: None,
                });
            }
            "SigAndRefsTimeStamp" => {
                let fields = parse_time_stamp(document, node)?;
                usp.sig_and_refs_time_stamps.push(SigAndRefsTimeStamp {
                    id: fields.id,
                    canonicalization_method: fields.canonicalization_method,
                    encapsulated_time_stamp: fields.encapsulated_time_stamp,
                    namespace: None,
                });
            }
            "RefsOnlyTimeStamp" => {
                let fields = parse_time_stamp(document, node)?;
                usp.refs_only_time_stamps.push(RefsOnlyTimeStamp {
                    id: fields.id,
                    canonicalization_method: fields.canonicalization_method,
                    encapsulated_time_stamp: fields.encapsulated_time_stamp,
                    namespace: None,
                });
            }
            "ArchiveTimeStamp" => {
                let fields = parse_time_stamp(document, node)?;
                usp.archive_time_stamps.push(ArchiveTimeStamp {
                    id: fields.id,
                    canonicalization_method: fields.canonicalization_method,
                    encapsulated_time_stamp: fields.encapsulated_time_stamp,
                    namespace: Some(namespace),
                });
            }
            "CertificateValues" if usp.certificate_values.is_none() => {
                usp.certificate_values = Some(parse_certificate_values(document, node)?);
            }
            "RevocationValues" if usp.revocation_values.is_none() => {
                usp.revocation_values = Some(parse_revocation_values(document, node)?);
            }
            "RenewedDigestsV2" if namespace == XADES141_NS => {
                usp.renewed_digests_v2
                    .push(parse_renewed_digests_v2(document, node)?);
            }
            _ => {}
        }
        Ok(())
    }
}

struct TimeStampFields {
    id: Option<String>,
    canonicalization_method: Option<String>,
    encapsulated_time_stamp: Option<Vec<u8>>,
}

fn parse_time_stamp(document: &Document, node: NodeId) -> XadesResult<TimeStampFields> {
    let canonicalization_method = child_in_ns(document, node, "CanonicalizationMethod", DSIG_NS)
        .and_then(|child| attr(document, child, "Algorithm"));
    let token_text = child_in_ns(document, node, "EncapsulatedTimeStamp", XADES_NS)
        .map(|child| text_of(document, child));
    let encapsulated_time_stamp = decode_base64(token_text.as_deref())?;
    Ok(TimeStampFields {
        id: attr(document, node, "Id"),
        canonicalization_method,
        encapsulated_time_stamp,
    })
}

fn parse_certificate_values(document: &Document, node: NodeId) -> XadesResult<CertificateValues> {
    let mut certificates = Vec::new();
    for child in children_in_ns(document, node, "EncapsulatedX509Certificate", XADES_NS) {
        let text = text_of(document, child);
        if let Some(bytes) = decode_base64(Some(&text))? {
            certificates.push(bytes);
        }
    }
    Ok(CertificateValues {
        id: attr(document, node, "Id"),
        certificates,
    })
}

fn parse_revocation_values(document: &Document, node: NodeId) -> XadesResult<RevocationValues> {
    let mut crl_values = Vec::new();
    if let Some(crls) = child_in_ns(document, node, "CRLValues", XADES_NS) {
        for child in children_in_ns(document, crls, "EncapsulatedCRLValue", XADES_NS) {
            let text = text_of(document, child);
            if let Some(bytes) = decode_base64(Some(&text))? {
                crl_values.push(bytes);
            }
        }
    }
    let mut ocsp_values = Vec::new();
    if let Some(ocsps) = child_in_ns(document, node, "OCSPValues", XADES_NS) {
        for child in children_in_ns(document, ocsps, "EncapsulatedOCSPValue", XADES_NS) {
            let text = text_of(document, child);
            if let Some(bytes) = decode_base64(Some(&text))? {
                ocsp_values.push(bytes);
            }
        }
    }
    Ok(RevocationValues {
        id: attr(document, node, "Id"),
        crl_values,
        ocsp_values,
    })
}

fn parse_renewed_digests_v2(document: &Document, node: NodeId) -> XadesResult<RenewedDigestsV2> {
    let c14n = child_in_ns(document, node, "CanonicalizationMethod", DSIG_NS)
        .or_else(|| child_in_ns(document, node, "canonicalizationMethod", DSIG_NS));
    let canonicalization_method = c14n
        .and_then(|child| attr(document, child, "Algorithm"))
        .unwrap_or_default();
    let digest_method = child_in_ns(document, node, "DigestMethod", DSIG_NS)
        .and_then(|child| attr(document, child, "Algorithm"))
        .unwrap_or_default();
    let mut values = Vec::new();
    for child in children_in_ns(document, node, "RecomputedDigestValue", XADES141_NS) {
        let new_digest = child_in_ns(document, child, "NewSDODigestValue", XADES141_NS)
            .or_else(|| child_in_ns(document, child, "NewSDDigestValue", XADES141_NS));
        let original = child_in_ns(document, child, "OriginalRefDigest", XADES141_NS);
        values.push(RecomputedDigestValue {
            new_sd_digest_value: new_digest
                .map(|el| text_of(document, el).trim().to_string())
                .unwrap_or_default(),
            original_ref_digest: original
                .map(|el| text_of(document, el).trim().to_string())
                .unwrap_or_default(),
        });
    }
    Ok(RenewedDigestsV2 {
        id: attr(document, node, "Id"),
        canonicalization_method,
        digest_method,
        values,
    })
}

fn decode_base64(text: Option<&str>) -> XadesResult<Option<Vec<u8>>> {
    let Some(text) = text else {
        return Ok(None);
    };
    let stripped: String = text.chars().filter(|ch| !ch.is_whitespace()).collect();
    if stripped.is_empty() {
        return Ok(None);
    }
    B64.decode(stripped.as_bytes())
        .map(Some)
        .map_err(|err| XadesError::Malformed(format!("invalid base64 in XADES structure: {err}")))
}

fn qname_is(document: &Document, node: NodeId, local: &str, namespace: &str) -> bool {
    document.local_name(node).ok().as_deref() == Some(local)
        && namespace_of(document, node).as_deref() == Some(namespace)
}

fn namespace_of(document: &Document, node: NodeId) -> Option<String> {
    document.namespace_uri(node).ok().flatten()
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
        .find(|child| qname_is(document, *child, local, namespace))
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
                .filter(|child| qname_is(document, *child, local, namespace))
                .collect()
        })
        .unwrap_or_default()
}

fn attr(document: &Document, element: NodeId, name: &str) -> Option<String> {
    document
        .attribute(element, name)
        .ok()
        .flatten()
        .map(|attribute| attribute.value)
}

fn text_of(document: &Document, element: NodeId) -> String {
    document.descendant_text(element).unwrap_or_default()
}

/// Parses a `ds:Signature` element to find its XAdES
/// `QualifyingProperties` model when present.
pub fn find_and_parse_qualifying_properties(
    document: &Document,
    signature_element: NodeId,
) -> XadesResult<Option<QualifyingProperties>> {
    let parser = Parser::new();
    match parser.find_qualifying_properties(document, signature_element) {
        Some(element) => parser
            .parse_qualifying_properties(document, element)
            .map(Some),
        None => Ok(None),
    }
}
