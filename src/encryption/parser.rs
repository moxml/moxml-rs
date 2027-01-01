//! Parser from XML (`xenc:EncryptedData` / `xenc:EncryptedKey`) to the
//! XML Encryption models. Robust against prefix variations by matching
//! namespace URIs.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;

use crate::document::{Document, NodeId};

use super::model::{
    AgreementMethod, CipherReference, ConcatKdfParams, EncryptedData, EncryptedKey, EncryptedType,
    EncryptionMethod, KeyDerivationMethod, KeyInfo, ReferenceList,
};
use super::{EncryptionError, EncryptionResult, DSIG_NS, XMLENC11_NS, XMLENC_NS};

/// Parses an XML string containing an `xenc:EncryptedData` element.
pub fn parse(source: &str) -> EncryptionResult<EncryptedData> {
    let document = parse_xml(source)?;
    parse_document(&document)
}

/// Finds the `xenc:EncryptedData` element in `document` and parses it.
pub fn parse_document(document: &Document) -> EncryptionResult<EncryptedData> {
    let elem = locate(document, "EncryptedData").ok_or_else(|| {
        EncryptionError::Malformed("no xenc:EncryptedData element found in document".into())
    })?;
    parse_element(document, elem)
}

/// Parses a known `xenc:EncryptedData` element.
pub fn parse_element(document: &Document, elem: NodeId) -> EncryptionResult<EncryptedData> {
    if !qname_is(document, elem, "EncryptedData", XMLENC_NS) {
        return Err(EncryptionError::Malformed(
            "element is not xenc:EncryptedData".into(),
        ));
    }
    Ok(EncryptedData {
        base: parse_common_fields(document, elem)?,
    })
}

/// Parses an XML string containing an `xenc:EncryptedKey` element.
pub fn parse_encrypted_key(source: &str) -> EncryptionResult<EncryptedKey> {
    let document = parse_xml(source)?;
    parse_encrypted_key_document(&document)
}

/// Finds the `xenc:EncryptedKey` element in `document` and parses it.
pub fn parse_encrypted_key_document(document: &Document) -> EncryptionResult<EncryptedKey> {
    let elem = locate(document, "EncryptedKey").ok_or_else(|| {
        EncryptionError::Malformed("no xenc:EncryptedKey element found in document".into())
    })?;
    parse_encrypted_key_element(document, elem)
}

/// Parses a known `xenc:EncryptedKey` element.
pub fn parse_encrypted_key_element(
    document: &Document,
    elem: NodeId,
) -> EncryptionResult<EncryptedKey> {
    if !qname_is(document, elem, "EncryptedKey", XMLENC_NS) {
        return Err(EncryptionError::Malformed(
            "element is not xenc:EncryptedKey".into(),
        ));
    }
    let reference_list = child_in_ns(document, elem, "ReferenceList", XMLENC_NS)
        .map(|child| parse_reference_list(document, child))
        .transpose()?;
    let carried_key_name = child_in_ns(document, elem, "CarriedKeyName", XMLENC_NS)
        .map(|child| text_of(document, child));
    Ok(EncryptedKey {
        base: parse_common_fields(document, elem)?,
        recipient: attr(document, elem, "Recipient"),
        reference_list,
        carried_key_name,
    })
}

/// Locates the first xenc:`local_name` element in document order.
pub fn locate(document: &Document, local_name: &str) -> Option<NodeId> {
    let mut stack = vec![document.root()];
    let mut found = None;
    while let Some(id) = stack.pop() {
        if document.node_kind(id).ok()? != crate::document::NodeKind::Element {
            continue;
        }
        if qname_is(document, id, local_name, XMLENC_NS) {
            found = Some(id);
            break;
        }
        if let Ok(children) = document.child_elements(id) {
            for child in children.into_iter().rev() {
                stack.push(child);
            }
        }
    }
    found
}

fn parse_xml(source: &str) -> EncryptionResult<Document> {
    Document::parse(source.as_bytes()).map_err(|err| {
        EncryptionError::Malformed(format!("invalid XML Encryption document: {err}"))
    })
}

fn parse_common_fields(document: &Document, elem: NodeId) -> EncryptionResult<EncryptedType> {
    let encryption_method = child_in_ns(document, elem, "EncryptionMethod", XMLENC_NS)
        .map(|child| parse_encryption_method(document, child))
        .transpose()?;
    let key_info = child_in_ns(document, elem, "KeyInfo", DSIG_NS)
        .map(|child| parse_key_info(document, child))
        .transpose()?;
    let mut ty = EncryptedType {
        id: attr(document, elem, "Id"),
        type_uri: attr(document, elem, "Type"),
        mime_type: attr(document, elem, "MimeType"),
        encoding: attr(document, elem, "Encoding"),
        encryption_method,
        key_info,
        cipher_value: None,
        cipher_reference: None,
    };
    if let Some(cipher_data) = child_in_ns(document, elem, "CipherData", XMLENC_NS) {
        parse_cipher_data(document, cipher_data, &mut ty)?;
    }
    Ok(ty)
}

fn parse_cipher_data(
    document: &Document,
    elem: NodeId,
    ty: &mut EncryptedType,
) -> EncryptionResult<()> {
    if let Some(value_el) = child_in_ns(document, elem, "CipherValue", XMLENC_NS) {
        let text = text_of(document, value_el);
        ty.cipher_value = Some(decode_base64(&text)?);
    } else if let Some(reference_el) = child_in_ns(document, elem, "CipherReference", XMLENC_NS) {
        ty.cipher_reference = Some(parse_cipher_reference(document, reference_el)?);
    }
    Ok(())
}

fn parse_cipher_reference(document: &Document, elem: NodeId) -> EncryptionResult<CipherReference> {
    let mut transforms = Vec::new();
    if let Some(transforms_el) = child_in_ns(document, elem, "Transforms", XMLENC_NS) {
        transforms = children_in_ns(document, transforms_el, "Transform", DSIG_NS)
            .into_iter()
            .filter_map(|tr| attr(document, tr, "Algorithm"))
            .collect();
    }
    Ok(CipherReference {
        uri: attr(document, elem, "URI").unwrap_or_default(),
        transforms,
    })
}

fn parse_encryption_method(
    document: &Document,
    elem: NodeId,
) -> EncryptionResult<EncryptionMethod> {
    let key_size = child_in_ns(document, elem, "KeySize", XMLENC_NS)
        .and_then(|child| integer_text(document, child));
    let oaep_params = child_in_ns(document, elem, "OAEPparams", XMLENC_NS)
        .map(|child| decode_base64(&text_of(document, child)))
        .transpose()?;
    let digest_method = child_in_ns(document, elem, "DigestMethod", DSIG_NS)
        .and_then(|child| attr(document, child, "Algorithm"));
    let mgf_algorithm = child_in_ns(document, elem, "MGF", XMLENC11_NS)
        .and_then(|child| attr(document, child, "Algorithm"));
    Ok(EncryptionMethod {
        algorithm: attr(document, elem, "Algorithm").unwrap_or_default(),
        key_size,
        digest_method,
        mgf_algorithm,
        oaep_params,
    })
}

fn parse_key_info(document: &Document, elem: NodeId) -> EncryptionResult<KeyInfo> {
    let base = crate::signature::model::parse_key_info(document, elem)
        .map_err(|err| EncryptionError::Malformed(format!("invalid ds:KeyInfo: {err}")))?;
    let encrypted_keys = children_in_ns(document, elem, "EncryptedKey", XMLENC_NS)
        .into_iter()
        .map(|child| parse_encrypted_key_element(document, child))
        .collect::<EncryptionResult<Vec<_>>>()?;
    let agreement_methods = children_in_ns(document, elem, "AgreementMethod", XMLENC_NS)
        .into_iter()
        .map(|child| parse_agreement_method(document, child))
        .collect::<EncryptionResult<Vec<_>>>()?;
    let mut raw_elements = Vec::new();
    for child in document.child_elements(elem).unwrap_or_default() {
        let namespace = namespace_of(document, child);
        let local = document.local_name(child).unwrap_or_default();
        let known = (namespace.as_deref() == Some(DSIG_NS)
            && matches!(local.as_str(), "KeyName" | "KeyValue" | "X509Data"))
            || (namespace.as_deref() == Some(XMLENC_NS)
                && matches!(local.as_str(), "EncryptedKey" | "AgreementMethod"));
        if !known {
            let xml = document.to_xml_node(child)?;
            raw_elements.push(xml);
        }
    }
    Ok(KeyInfo {
        id: base.id,
        key_name: base.key_name,
        key_value: base.key_value,
        x509_data: base.x509_data,
        encrypted_keys,
        agreement_methods,
        raw_elements,
    })
}

fn parse_agreement_method(document: &Document, elem: NodeId) -> EncryptionResult<AgreementMethod> {
    let ka_nonce = child_in_ns(document, elem, "KA-Nonce", XMLENC_NS)
        .map(|child| decode_base64(&text_of(document, child)))
        .transpose()?;
    let key_derivation_method = child_in_ns(document, elem, "KeyDerivationMethod", XMLENC11_NS)
        .map(|child| parse_key_derivation_method(document, child))
        .transpose()?;
    let originator_key_info = child_in_ns(document, elem, "OriginatorKeyInfo", XMLENC_NS)
        .map(|child| parse_key_info(document, child))
        .transpose()?;
    let recipient_key_info = child_in_ns(document, elem, "RecipientKeyInfo", XMLENC_NS)
        .map(|child| parse_key_info(document, child))
        .transpose()?;
    Ok(AgreementMethod {
        algorithm: attr(document, elem, "Algorithm").unwrap_or_default(),
        ka_nonce,
        key_derivation_method,
        originator_key_info,
        recipient_key_info,
    })
}

fn parse_key_derivation_method(
    document: &Document,
    elem: NodeId,
) -> EncryptionResult<KeyDerivationMethod> {
    let concat_kdf_params = child_in_ns(document, elem, "ConcatKDFParams", XMLENC11_NS)
        .map(|child| parse_concat_kdf_params(document, child))
        .transpose()?;
    Ok(KeyDerivationMethod {
        algorithm: attr(document, elem, "Algorithm").unwrap_or_default(),
        concat_kdf_params,
    })
}

fn parse_concat_kdf_params(document: &Document, elem: NodeId) -> EncryptionResult<ConcatKdfParams> {
    let digest_method = child_in_ns(document, elem, "DigestMethod", DSIG_NS)
        .and_then(|child| attr(document, child, "Algorithm"));
    Ok(ConcatKdfParams {
        algorithm_id: attr(document, elem, "AlgorithmID"),
        party_u_info: attr(document, elem, "PartyUInfo"),
        party_v_info: attr(document, elem, "PartyVInfo"),
        supp_pub_info: attr(document, elem, "SuppPubInfo"),
        supp_priv_info: attr(document, elem, "SuppPrivInfo"),
        digest_method,
    })
}

fn parse_reference_list(document: &Document, elem: NodeId) -> EncryptionResult<ReferenceList> {
    let data_references = children_in_ns(document, elem, "DataReference", XMLENC_NS)
        .into_iter()
        .filter_map(|child| attr(document, child, "URI"))
        .collect();
    let key_references = children_in_ns(document, elem, "KeyReference", XMLENC_NS)
        .into_iter()
        .filter_map(|child| attr(document, child, "URI"))
        .collect();
    Ok(ReferenceList {
        data_references,
        key_references,
    })
}

fn decode_base64(text: &str) -> EncryptionResult<Vec<u8>> {
    let stripped: String = text.chars().filter(|ch| !ch.is_whitespace()).collect();
    B64.decode(stripped.as_bytes())
        .map_err(|err| EncryptionError::Malformed(format!("invalid base64 in cipher data: {err}")))
}

fn qname_is(document: &Document, elem: NodeId, local_name: &str, namespace_uri: &str) -> bool {
    document.local_name(elem).ok().as_deref() == Some(local_name)
        && namespace_of(document, elem).as_deref() == Some(namespace_uri)
}

fn namespace_of(document: &Document, elem: NodeId) -> Option<String> {
    document.namespace_uri(elem).ok().flatten()
}

fn child_in_ns(
    document: &Document,
    parent: NodeId,
    local_name: &str,
    namespace_uri: &str,
) -> Option<NodeId> {
    document
        .child_elements(parent)
        .unwrap_or_default()
        .into_iter()
        .find(|child| qname_is(document, *child, local_name, namespace_uri))
}

fn children_in_ns(
    document: &Document,
    parent: NodeId,
    local_name: &str,
    namespace_uri: &str,
) -> Vec<NodeId> {
    document
        .child_elements(parent)
        .unwrap_or_default()
        .into_iter()
        .filter(|child| qname_is(document, *child, local_name, namespace_uri))
        .collect()
}

fn attr(document: &Document, elem: NodeId, name: &str) -> Option<String> {
    document
        .attribute(elem, name)
        .ok()
        .flatten()
        .map(|attribute| attribute.value)
}

fn text_of(document: &Document, elem: NodeId) -> String {
    document.descendant_text(elem).unwrap_or_default()
}

fn integer_text(document: &Document, elem: NodeId) -> Option<u32> {
    let text = text_of(document, elem);
    text.trim().parse::<u32>().ok()
}
