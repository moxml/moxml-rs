//! Serializer from XML Encryption models to moxml documents
//! (`xenc:EncryptedData` / `xenc:EncryptedKey`). All XML construction
//! goes through moxml document primitives.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;

use crate::document::{Document, NodeId, QName};
use crate::signature::model::{append_key_info_children, build_key_info_node};
use crate::signature::KeyInfo as SignatureKeyInfo;

use super::model::{
    AgreementMethod, CipherReference, ConcatKdfParams, EncryptedData, EncryptedKey, EncryptedType,
    EncryptionMethod, KeyDerivationMethod, KeyInfo, ReferenceList,
};
use super::{EncryptionResult, DSIG_NS, XMLENC11_NS, XMLENC_NS};

/// Serializes an `EncryptedData` model into a new document.
pub fn serialize_data(model: &EncryptedData) -> EncryptionResult<Document> {
    let mut document = Document::with_root(enc("EncryptedData"))?;
    let root = document.root();
    populate_encrypted_type(&mut document, root, &model.base)?;
    Ok(document)
}

/// Serializes an `EncryptedKey` model into a new document.
pub fn serialize_key(model: &EncryptedKey) -> EncryptionResult<Document> {
    let mut document = Document::with_root(enc("EncryptedKey"))?;
    let root = document.root();
    populate_encrypted_key(&mut document, root, model)?;
    Ok(document)
}

/// Builds a detached `enc:EncryptedData` element for `model` inside an
/// existing document (used by in-place element encryption and by
/// callers embedding an `EncryptedData` into a larger document).
pub fn build_data_element(
    document: &mut Document,
    model: &EncryptedData,
) -> EncryptionResult<NodeId> {
    let element = document.create_element(enc("EncryptedData"))?;
    populate_encrypted_type(document, element, &model.base)?;
    Ok(element)
}

/// Builds a detached `enc:EncryptedKey` element for `model` inside an
/// existing document.
pub fn build_key_element(
    document: &mut Document,
    model: &EncryptedKey,
) -> EncryptionResult<NodeId> {
    let element = document.create_element(enc("EncryptedKey"))?;
    populate_encrypted_key(document, element, model)?;
    Ok(element)
}

fn populate_encrypted_key(
    document: &mut Document,
    element: NodeId,
    model: &EncryptedKey,
) -> EncryptionResult<()> {
    if let Some(recipient) = &model.recipient {
        set_attr(document, element, "Recipient", recipient)?;
    }
    populate_encrypted_type(document, element, &model.base)?;
    if let Some(reference_list) = &model.reference_list {
        build_reference_list(document, element, reference_list)?;
    }
    if let Some(carried) = &model.carried_key_name {
        let carried_el = append_enc(document, element, "CarriedKeyName")?;
        append_text(document, carried_el, carried)?;
    }
    Ok(())
}

/// Serializes an `EncryptedData` model and returns its XML text.
pub fn to_xml_data(model: &EncryptedData) -> EncryptionResult<String> {
    Ok(serialize_data(model)?.to_xml()?)
}

/// Serializes an `EncryptedKey` model and returns its XML text.
pub fn to_xml_key(model: &EncryptedKey) -> EncryptionResult<String> {
    Ok(serialize_key(model)?.to_xml()?)
}

fn populate_encrypted_type(
    document: &mut Document,
    element: NodeId,
    model: &EncryptedType,
) -> EncryptionResult<()> {
    if let Some(id) = &model.id {
        set_attr(document, element, "Id", id)?;
    }
    if let Some(type_uri) = &model.type_uri {
        set_attr(document, element, "Type", type_uri)?;
    }
    if let Some(mime_type) = &model.mime_type {
        set_attr(document, element, "MimeType", mime_type)?;
    }
    if let Some(encoding) = &model.encoding {
        set_attr(document, element, "Encoding", encoding)?;
    }
    if let Some(method) = &model.encryption_method {
        build_encryption_method(document, element, method)?;
    }
    if let Some(key_info) = &model.key_info {
        if !key_info.is_empty() {
            build_key_info(document, element, key_info)?;
        }
    }
    build_cipher_data(document, element, model)?;
    Ok(())
}

fn build_encryption_method(
    document: &mut Document,
    parent: NodeId,
    method: &EncryptionMethod,
) -> EncryptionResult<()> {
    let element = append_enc(document, parent, "EncryptionMethod")?;
    set_attr(document, element, "Algorithm", &method.algorithm)?;
    if let Some(key_size) = method.key_size {
        let size = append_enc(document, element, "KeySize")?;
        append_text(document, size, &key_size.to_string())?;
    }
    if let Some(params) = &method.oaep_params {
        let params_el = append_enc(document, element, "OAEPparams")?;
        append_text(document, params_el, &B64.encode(params))?;
    }
    if let Some(digest) = &method.digest_method {
        let method_el = append_ds(document, element, "DigestMethod")?;
        set_attr(document, method_el, "Algorithm", digest)?;
    }
    if let Some(mgf) = &method.mgf_algorithm {
        let mgf_el = append_xenc11(document, element, "MGF")?;
        set_attr(document, mgf_el, "Algorithm", mgf)?;
    }
    Ok(())
}

fn build_key_info(
    document: &mut Document,
    parent: NodeId,
    key_info: &KeyInfo,
) -> EncryptionResult<NodeId> {
    let base = signature_key_info(key_info);
    let element = build_key_info_node(document, parent, &base)?;
    append_key_info_extras(document, element, key_info)?;
    Ok(element)
}

fn build_key_info_container(
    document: &mut Document,
    parent: NodeId,
    local_name: &str,
    key_info: &KeyInfo,
) -> EncryptionResult<NodeId> {
    let element = append_enc(document, parent, local_name)?;
    let base = signature_key_info(key_info);
    append_key_info_children(document, element, &base)?;
    append_key_info_extras(document, element, key_info)?;
    Ok(element)
}

fn signature_key_info(key_info: &KeyInfo) -> SignatureKeyInfo {
    SignatureKeyInfo {
        id: key_info.id.clone(),
        key_name: key_info.key_name.clone(),
        x509_data: key_info.x509_data.clone(),
        key_value: key_info.key_value.clone(),
    }
}

fn append_key_info_extras(
    document: &mut Document,
    element: NodeId,
    key_info: &KeyInfo,
) -> EncryptionResult<()> {
    for agreement in &key_info.agreement_methods {
        build_agreement_method(document, element, agreement)?;
    }
    for encrypted_key in &key_info.encrypted_keys {
        build_encrypted_key(document, element, encrypted_key)?;
    }
    for raw in &key_info.raw_elements {
        document.append_xml(element, raw)?;
    }
    Ok(())
}

fn build_cipher_data(
    document: &mut Document,
    parent: NodeId,
    model: &EncryptedType,
) -> EncryptionResult<()> {
    let cipher_data = append_enc(document, parent, "CipherData")?;
    if let Some(reference) = &model.cipher_reference {
        build_cipher_reference(document, cipher_data, reference)?;
    } else {
        let value = append_enc(document, cipher_data, "CipherValue")?;
        let bytes = model.cipher_value.as_deref().unwrap_or(&[]);
        append_text(document, value, &B64.encode(bytes))?;
    }
    Ok(())
}

fn build_cipher_reference(
    document: &mut Document,
    parent: NodeId,
    reference: &CipherReference,
) -> EncryptionResult<()> {
    let element = append_enc(document, parent, "CipherReference")?;
    set_attr(document, element, "URI", &reference.uri)?;
    if !reference.transforms.is_empty() {
        let transforms = append_enc(document, element, "Transforms")?;
        for algorithm in &reference.transforms {
            let transform = append_ds(document, transforms, "Transform")?;
            set_attr(document, transform, "Algorithm", algorithm)?;
        }
    }
    Ok(())
}

fn build_agreement_method(
    document: &mut Document,
    parent: NodeId,
    agreement: &AgreementMethod,
) -> EncryptionResult<()> {
    let element = append_enc(document, parent, "AgreementMethod")?;
    set_attr(document, element, "Algorithm", &agreement.algorithm)?;
    if let Some(nonce) = &agreement.ka_nonce {
        let nonce_el = append_enc(document, element, "KA-Nonce")?;
        append_text(document, nonce_el, &B64.encode(nonce))?;
    }
    if let Some(derivation) = &agreement.key_derivation_method {
        build_key_derivation_method(document, element, derivation)?;
    }
    if let Some(originator) = &agreement.originator_key_info {
        build_key_info_container(document, element, "OriginatorKeyInfo", originator)?;
    }
    if let Some(recipient) = &agreement.recipient_key_info {
        build_key_info_container(document, element, "RecipientKeyInfo", recipient)?;
    }
    Ok(())
}

fn build_key_derivation_method(
    document: &mut Document,
    parent: NodeId,
    derivation: &KeyDerivationMethod,
) -> EncryptionResult<()> {
    let element = append_xenc11(document, parent, "KeyDerivationMethod")?;
    set_attr(document, element, "Algorithm", &derivation.algorithm)?;
    if let Some(params) = &derivation.concat_kdf_params {
        build_concat_kdf_params(document, element, params)?;
    }
    Ok(())
}

fn build_concat_kdf_params(
    document: &mut Document,
    parent: NodeId,
    params: &ConcatKdfParams,
) -> EncryptionResult<()> {
    let element = append_xenc11(document, parent, "ConcatKDFParams")?;
    for (name, value) in [
        ("AlgorithmID", &params.algorithm_id),
        ("PartyUInfo", &params.party_u_info),
        ("PartyVInfo", &params.party_v_info),
        ("SuppPubInfo", &params.supp_pub_info),
        ("SuppPrivInfo", &params.supp_priv_info),
    ] {
        if let Some(value) = value {
            set_attr(document, element, name, value)?;
        }
    }
    if let Some(digest) = &params.digest_method {
        let digest_el = append_ds(document, element, "DigestMethod")?;
        set_attr(document, digest_el, "Algorithm", digest)?;
    }
    Ok(())
}

fn build_encrypted_key(
    document: &mut Document,
    parent: NodeId,
    model: &EncryptedKey,
) -> EncryptionResult<NodeId> {
    let element = append_enc(document, parent, "EncryptedKey")?;
    populate_encrypted_key(document, element, model)?;
    Ok(element)
}

fn build_reference_list(
    document: &mut Document,
    parent: NodeId,
    list: &ReferenceList,
) -> EncryptionResult<()> {
    let element = append_enc(document, parent, "ReferenceList")?;
    for uri in &list.data_references {
        let reference = append_enc(document, element, "DataReference")?;
        set_attr(document, reference, "URI", uri)?;
    }
    for uri in &list.key_references {
        let reference = append_enc(document, element, "KeyReference")?;
        set_attr(document, reference, "URI", uri)?;
    }
    Ok(())
}

fn enc(local_name: &str) -> QName {
    QName::ns(Some("enc"), local_name, XMLENC_NS)
}

fn ds(local_name: &str) -> QName {
    QName::ns(Some("ds"), local_name, DSIG_NS)
}

fn xenc11(local_name: &str) -> QName {
    QName::ns(Some("xenc11"), local_name, XMLENC11_NS)
}

fn append_enc(
    document: &mut Document,
    parent: NodeId,
    local_name: &str,
) -> EncryptionResult<NodeId> {
    Ok(document.append_element(parent, enc(local_name))?)
}

fn append_ds(
    document: &mut Document,
    parent: NodeId,
    local_name: &str,
) -> EncryptionResult<NodeId> {
    Ok(document.append_element(parent, ds(local_name))?)
}

fn append_xenc11(
    document: &mut Document,
    parent: NodeId,
    local_name: &str,
) -> EncryptionResult<NodeId> {
    Ok(document.append_element(parent, xenc11(local_name))?)
}

fn set_attr(
    document: &mut Document,
    element: NodeId,
    name: &str,
    value: &str,
) -> EncryptionResult<()> {
    Ok(document.set_attribute(element, QName::local(name), value)?)
}

fn append_text(document: &mut Document, parent: NodeId, text: &str) -> EncryptionResult<()> {
    if !text.is_empty() {
        document.append_text(parent, text)?;
    }
    Ok(())
}
