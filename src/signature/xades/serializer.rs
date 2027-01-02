//! Serializer from XAdES models to moxml elements (`xades:` /
//! `xades141:` namespaces).

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;

use crate::document::{Document, NodeId, QName};

use super::model::*;
use super::{XadesError, XadesResult, DSIG_NS, XADES141_NS, XADES_NS};

const XADES_PREFIX: &str = "xades";
const XADES141_PREFIX: &str = "xades141";
const DS_PREFIX: &str = "ds";

/// Translates XAdES models into moxml elements.
#[derive(Debug, Clone, Copy, Default)]
pub struct Serializer;

impl Serializer {
    pub fn new() -> Serializer {
        Serializer
    }

    /// Builds `xades:QualifyingProperties` for `model` inside
    /// `document` (detached; the caller appends it to `ds:Object`).
    pub fn build_qualifying_properties(
        &self,
        model: &QualifyingProperties,
        document: &mut Document,
    ) -> XadesResult<NodeId> {
        let element = create_element(document, "QualifyingProperties", XADES_PREFIX, XADES_NS)?;
        if let Some(target) = &model.target {
            set_attr(document, element, "Target", target)?;
        }
        if let Some(id) = &model.id {
            set_attr(document, element, "Id", id)?;
        }
        if let Some(signed) = &model.signed_properties {
            let child = build_signed_properties(signed, document)?;
            document.append_child(element, child)?;
        }
        if let Some(unsigned) = &model.unsigned_properties {
            let include = unsigned
                .unsigned_signature_properties
                .as_ref()
                .is_none_or(|usp| !usp.is_empty());
            if include {
                let child = build_unsigned_properties(unsigned, document)?;
                document.append_child(element, child)?;
            }
        }
        Ok(element)
    }

    /// Appends an empty `xades:UnsignedProperties` /
    /// `xades:UnsignedSignatureProperties` pair to `qualifying_element`
    /// and returns the `UnsignedSignatureProperties` element.
    pub fn append_unsigned_signature_properties(
        &self,
        qualifying_element: NodeId,
        document: &mut Document,
        id: Option<&str>,
    ) -> XadesResult<NodeId> {
        let unsigned = append_element(
            document,
            qualifying_element,
            "UnsignedProperties",
            XADES_PREFIX,
            XADES_NS,
        )?;
        if let Some(id) = id {
            set_attr(document, unsigned, "Id", id)?;
        }
        append_element(
            document,
            unsigned,
            "UnsignedSignatureProperties",
            XADES_PREFIX,
            XADES_NS,
        )
    }

    /// Builds any unsigned-signature-property child element (detached).
    pub fn build_unsigned_signature_property(
        &self,
        model: &UnsignedProperty,
        document: &mut Document,
    ) -> XadesResult<NodeId> {
        match model {
            UnsignedProperty::SignatureTimeStamp(stamp) => build_time_stamp(
                document,
                "SignatureTimeStamp",
                &stamp.id,
                &stamp.canonicalization_method,
                &stamp.encapsulated_time_stamp,
                &stamp.namespace,
            ),
            UnsignedProperty::SigAndRefsTimeStamp(stamp) => build_time_stamp(
                document,
                "SigAndRefsTimeStamp",
                &stamp.id,
                &stamp.canonicalization_method,
                &stamp.encapsulated_time_stamp,
                &stamp.namespace,
            ),
            UnsignedProperty::RefsOnlyTimeStamp(stamp) => build_time_stamp(
                document,
                "RefsOnlyTimeStamp",
                &stamp.id,
                &stamp.canonicalization_method,
                &stamp.encapsulated_time_stamp,
                &stamp.namespace,
            ),
            UnsignedProperty::ArchiveTimeStamp(stamp) => build_time_stamp(
                document,
                "ArchiveTimeStamp",
                &stamp.id,
                &stamp.canonicalization_method,
                &stamp.encapsulated_time_stamp,
                &stamp.namespace,
            ),
            UnsignedProperty::CertificateValues(values) => {
                build_certificate_values(values, document)
            }
            UnsignedProperty::RevocationValues(values) => build_revocation_values(values, document),
            UnsignedProperty::RenewedDigestsV2(renewed) => {
                build_renewed_digests_v2(renewed, document)
            }
        }
    }
}

fn build_signed_properties(
    signed: &SignedProperties,
    document: &mut Document,
) -> XadesResult<NodeId> {
    let element = create_element(document, "SignedProperties", XADES_PREFIX, XADES_NS)?;
    if let Some(id) = &signed.id {
        set_attr(document, element, "Id", id)?;
    }
    if let Some(props) = &signed.signed_signature_properties {
        let child = build_signed_signature_properties(props, document)?;
        document.append_child(element, child)?;
    }
    Ok(element)
}

fn build_signed_signature_properties(
    props: &SignedSignatureProperties,
    document: &mut Document,
) -> XadesResult<NodeId> {
    let element = create_element(
        document,
        "SignedSignatureProperties",
        XADES_PREFIX,
        XADES_NS,
    )?;
    if let Some(id) = &props.id {
        set_attr(document, element, "Id", id)?;
    }
    if let Some(signing_time) = &props.signing_time {
        let child = text_element(
            document,
            element,
            "SigningTime",
            signing_time,
            XADES_PREFIX,
            XADES_NS,
        )?;
        let _ = child;
    }
    if let Some(cert_list) = &props.signing_certificate_v2 {
        let child = build_signing_certificate_v2(cert_list, document)?;
        document.append_child(element, child)?;
    }
    Ok(element)
}

fn build_signing_certificate_v2(
    cert_list: &SigningCertificateV2,
    document: &mut Document,
) -> XadesResult<NodeId> {
    let element = create_element(document, "SigningCertificateV2", XADES_PREFIX, XADES_NS)?;
    for cert in &cert_list.certs {
        let child = build_cert(cert, document)?;
        document.append_child(element, child)?;
    }
    Ok(element)
}

fn build_cert(cert: &Cert, document: &mut Document) -> XadesResult<NodeId> {
    let element = create_element(document, "Cert", XADES_PREFIX, XADES_NS)?;
    if let Some(uri) = &cert.uri {
        set_attr(document, element, "URI", uri)?;
    }
    let digest = cert
        .cert_digest
        .as_ref()
        .ok_or_else(|| XadesError::Malformed("xades:Cert has no CertDigest".into()))?;
    let digest_el = build_cert_digest(digest, document)?;
    document.append_child(element, digest_el)?;
    if let Some(issuer_serial) = &cert.issuer_serial_v2 {
        text_element(
            document,
            element,
            "IssuerSerialV2",
            issuer_serial,
            XADES_PREFIX,
            XADES_NS,
        )?;
    }
    Ok(element)
}

fn build_cert_digest(digest: &CertDigest, document: &mut Document) -> XadesResult<NodeId> {
    let element = create_element(document, "CertDigest", XADES_PREFIX, XADES_NS)?;
    let method = digest
        .digest_method
        .as_deref()
        .ok_or_else(|| XadesError::Malformed("xades:CertDigest has no DigestMethod".into()))?;
    let value = digest
        .digest_value
        .as_deref()
        .ok_or_else(|| XadesError::Malformed("xades:CertDigest has no DigestValue".into()))?;
    let digest_method = append_element(document, element, "DigestMethod", DS_PREFIX, DSIG_NS)?;
    set_attr(document, digest_method, "Algorithm", method)?;
    text_element(document, element, "DigestValue", value, DS_PREFIX, DSIG_NS)?;
    Ok(element)
}

fn build_unsigned_properties(
    unsigned: &UnsignedProperties,
    document: &mut Document,
) -> XadesResult<NodeId> {
    let element = create_element(document, "UnsignedProperties", XADES_PREFIX, XADES_NS)?;
    if let Some(id) = &unsigned.id {
        set_attr(document, element, "Id", id)?;
    }
    if let Some(usp) = &unsigned.unsigned_signature_properties {
        let child = build_unsigned_signature_properties(usp, document)?;
        document.append_child(element, child)?;
    }
    Ok(element)
}

fn build_unsigned_signature_properties(
    usp: &UnsignedSignatureProperties,
    document: &mut Document,
) -> XadesResult<NodeId> {
    let element = create_element(
        document,
        "UnsignedSignatureProperties",
        XADES_PREFIX,
        XADES_NS,
    )?;
    if let Some(id) = &usp.id {
        set_attr(document, element, "Id", id)?;
    }
    for stamp in &usp.signature_time_stamps {
        let child = build_time_stamp(
            document,
            "SignatureTimeStamp",
            &stamp.id,
            &stamp.canonicalization_method,
            &stamp.encapsulated_time_stamp,
            &stamp.namespace,
        )?;
        document.append_child(element, child)?;
    }
    for stamp in &usp.refs_only_time_stamps {
        let child = build_time_stamp(
            document,
            "RefsOnlyTimeStamp",
            &stamp.id,
            &stamp.canonicalization_method,
            &stamp.encapsulated_time_stamp,
            &stamp.namespace,
        )?;
        document.append_child(element, child)?;
    }
    for stamp in &usp.sig_and_refs_time_stamps {
        let child = build_time_stamp(
            document,
            "SigAndRefsTimeStamp",
            &stamp.id,
            &stamp.canonicalization_method,
            &stamp.encapsulated_time_stamp,
            &stamp.namespace,
        )?;
        document.append_child(element, child)?;
    }
    if let Some(values) = &usp.certificate_values {
        let child = build_certificate_values(values, document)?;
        document.append_child(element, child)?;
    }
    if let Some(values) = &usp.revocation_values {
        let child = build_revocation_values(values, document)?;
        document.append_child(element, child)?;
    }
    for stamp in &usp.archive_time_stamps {
        let child = build_time_stamp(
            document,
            "ArchiveTimeStamp",
            &stamp.id,
            &stamp.canonicalization_method,
            &stamp.encapsulated_time_stamp,
            &stamp.namespace,
        )?;
        document.append_child(element, child)?;
    }
    for renewed in &usp.renewed_digests_v2 {
        let child = build_renewed_digests_v2(renewed, document)?;
        document.append_child(element, child)?;
    }
    Ok(element)
}

fn build_renewed_digests_v2(
    model: &RenewedDigestsV2,
    document: &mut Document,
) -> XadesResult<NodeId> {
    let element = create_element(document, "RenewedDigestsV2", XADES141_PREFIX, XADES141_NS)?;
    if let Some(id) = &model.id {
        set_attr(document, element, "Id", id)?;
    }
    let c14n = append_element(
        document,
        element,
        "CanonicalizationMethod",
        DS_PREFIX,
        DSIG_NS,
    )?;
    set_attr(document, c14n, "Algorithm", &model.canonicalization_method)?;
    let digest = append_element(document, element, "DigestMethod", DS_PREFIX, DSIG_NS)?;
    set_attr(document, digest, "Algorithm", &model.digest_method)?;
    for value in &model.values {
        let item = append_element(
            document,
            element,
            "RecomputedDigestValue",
            XADES141_PREFIX,
            XADES141_NS,
        )?;
        text_element(
            document,
            item,
            "NewSDODigestValue",
            &value.new_sd_digest_value,
            XADES141_PREFIX,
            XADES141_NS,
        )?;
        text_element(
            document,
            item,
            "OriginalRefDigest",
            &value.original_ref_digest,
            XADES141_PREFIX,
            XADES141_NS,
        )?;
    }
    Ok(element)
}

#[allow(clippy::too_many_arguments)]
fn build_time_stamp(
    document: &mut Document,
    local_name: &str,
    id: &Option<String>,
    canonicalization_method: &Option<String>,
    encapsulated_time_stamp: &Option<Vec<u8>>,
    namespace: &Option<String>,
) -> XadesResult<NodeId> {
    let uri = namespace.as_deref().unwrap_or(XADES_NS);
    let (prefix, namespace_uri) = if uri == XADES141_NS {
        (XADES141_PREFIX, XADES141_NS)
    } else {
        (XADES_PREFIX, XADES_NS)
    };
    let element = create_element(document, local_name, prefix, namespace_uri)?;
    if let Some(id) = id {
        set_attr(document, element, "Id", id)?;
    }
    if let Some(c14n_uri) = canonicalization_method {
        let c14n = append_element(
            document,
            element,
            "CanonicalizationMethod",
            DS_PREFIX,
            DSIG_NS,
        )?;
        set_attr(document, c14n, "Algorithm", c14n_uri)?;
    }
    if let Some(token) = encapsulated_time_stamp {
        text_element(
            document,
            element,
            "EncapsulatedTimeStamp",
            &B64.encode(token),
            XADES_PREFIX,
            XADES_NS,
        )?;
    }
    Ok(element)
}

fn build_certificate_values(
    values: &CertificateValues,
    document: &mut Document,
) -> XadesResult<NodeId> {
    let element = create_element(document, "CertificateValues", XADES_PREFIX, XADES_NS)?;
    if let Some(id) = &values.id {
        set_attr(document, element, "Id", id)?;
    }
    for cert in &values.certificates {
        text_element(
            document,
            element,
            "EncapsulatedX509Certificate",
            &B64.encode(cert),
            XADES_PREFIX,
            XADES_NS,
        )?;
    }
    Ok(element)
}

fn build_revocation_values(
    values: &RevocationValues,
    document: &mut Document,
) -> XadesResult<NodeId> {
    let element = create_element(document, "RevocationValues", XADES_PREFIX, XADES_NS)?;
    if let Some(id) = &values.id {
        set_attr(document, element, "Id", id)?;
    }
    if !values.crl_values.is_empty() {
        let crls = create_element(document, "CRLValues", XADES_PREFIX, XADES_NS)?;
        document.append_child(element, crls)?;
        for crl in &values.crl_values {
            text_element(
                document,
                crls,
                "EncapsulatedCRLValue",
                &B64.encode(crl),
                XADES_PREFIX,
                XADES_NS,
            )?;
        }
    }
    if !values.ocsp_values.is_empty() {
        let ocsps = create_element(document, "OCSPValues", XADES_PREFIX, XADES_NS)?;
        document.append_child(element, ocsps)?;
        for ocsp in &values.ocsp_values {
            text_element(
                document,
                ocsps,
                "EncapsulatedOCSPValue",
                &B64.encode(ocsp),
                XADES_PREFIX,
                XADES_NS,
            )?;
        }
    }
    Ok(element)
}

fn create_element(
    document: &mut Document,
    local: &str,
    prefix: &str,
    uri: &str,
) -> XadesResult<NodeId> {
    let element = document.create_element(QName::ns(Some(prefix), local, uri))?;
    document.declare_namespace(element, Some(prefix), uri)?;
    Ok(element)
}

fn append_element(
    document: &mut Document,
    parent: NodeId,
    local: &str,
    prefix: &str,
    uri: &str,
) -> XadesResult<NodeId> {
    let element = create_element(document, local, prefix, uri)?;
    document.append_child(parent, element)?;
    Ok(element)
}

fn text_element(
    document: &mut Document,
    parent: NodeId,
    local: &str,
    text: &str,
    prefix: &str,
    uri: &str,
) -> XadesResult<NodeId> {
    let element = append_element(document, parent, local, prefix, uri)?;
    if !text.is_empty() {
        let node = document.create_text(text)?;
        document.append_child(element, node)?;
    }
    Ok(element)
}

fn set_attr(document: &mut Document, element: NodeId, name: &str, value: &str) -> XadesResult<()> {
    document.set_attribute(element, QName::local(name), value)?;
    Ok(())
}
