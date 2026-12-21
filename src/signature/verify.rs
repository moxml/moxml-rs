//! Verification results (signer/verifier implementation lives in crypto
//! and mod).

use std::collections::HashMap;

use crate::document::{Document, NodeId, NodeKind};

use super::crypto;
use super::model::parse_signature;
use super::model::SignedInfo;
use super::{Key, SignatureError, SignatureResult, DSIG_NS};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenceResult {
    pub uri: Option<String>,
    pub digest_method: String,
    pub expected: String,
    pub computed: String,
}

impl ReferenceResult {
    pub fn is_valid(&self) -> bool {
        self.expected.trim() == self.computed
    }

    pub fn valid(&self) -> bool {
        self.is_valid()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SingleVerificationResult {
    pub signature_id: Option<String>,
    pub signature_valid: bool,
    pub references: Vec<ReferenceResult>,
    pub error: Option<SignatureError>,
}

impl SingleVerificationResult {
    pub fn signature_valid(&self) -> bool {
        self.signature_valid
    }

    pub fn is_valid(&self) -> bool {
        self.signature_valid && self.references.iter().all(|r| r.is_valid())
    }

    pub fn valid(&self) -> bool {
        self.is_valid()
    }

    pub fn failing_references(&self) -> Vec<&ReferenceResult> {
        self.references.iter().filter(|r| !r.is_valid()).collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VerificationResult {
    pub results: Vec<SingleVerificationResult>,
}

impl VerificationResult {
    pub fn is_valid(&self) -> bool {
        self.results.iter().all(|r| r.is_valid())
    }

    pub fn valid(&self) -> bool {
        self.is_valid()
    }

    pub fn signature_count(&self) -> usize {
        self.results.len()
    }

    pub fn failing(&self) -> Vec<&SingleVerificationResult> {
        self.results.iter().filter(|r| !r.is_valid()).collect()
    }
}

fn child_in_ns(doc: &Document, parent: NodeId, local: &str, ns: &str) -> Option<NodeId> {
    for child in doc.child_ids(parent).ok()? {
        if doc.node_kind(child).ok() == Some(NodeKind::Element) {
            if let Ok(name) = doc.name(child) {
                if name.local == local && name.namespace.as_deref() == Some(ns) {
                    return Some(child);
                }
            }
        }
    }
    None
}

fn resolve_verification_key<'a>(
    signature: &super::Signature,
    key: Option<&'a Key>,
    key_map: &'a HashMap<String, Key>,
    owned: &'a mut Option<Key>,
) -> Option<&'a Key> {
    if let Some(key) = key {
        return Some(key);
    }
    let key_info = signature.key_info.as_ref()?;
    if let Some(name) = &key_info.key_name {
        if let Some(mapped) = key_map.get(name) {
            return Some(mapped);
        }
    }
    *owned = crypto::extract_key_from_key_info(key_info);
    owned.as_ref()
}

fn verify_signature_value(
    document: &Document,
    signature_element: NodeId,
    signature: &super::Signature,
    key: Option<&Key>,
    key_map: &HashMap<String, Key>,
) -> SignatureResult<bool> {
    let Some(signed_info) = &signature.signed_info else {
        return Ok(false);
    };
    let Some(signature_value) = &signature.signature_value else {
        return Ok(false);
    };
    let Some(signature_bytes) = &signature_value.value else {
        return Ok(false);
    };
    let Some(signed_info_element) = child_in_ns(document, signature_element, "SignedInfo", DSIG_NS)
    else {
        return Ok(false);
    };
    let Some(c14n_method) = &signed_info.canonicalization_method else {
        return Ok(false);
    };
    let Some(signature_method) = &signed_info.signature_method else {
        return Ok(false);
    };
    let canonical =
        crypto::c14n_signed_info(document, signed_info_element, &c14n_method.algorithm, &[])?;
    let mut owned: Option<Key> = None;
    let Some(key) = resolve_verification_key(signature, key, key_map, &mut owned) else {
        return Ok(false);
    };
    crypto::verify_bytes(
        &signature_method.algorithm,
        signature_method.hmac_output_length,
        canonical.as_bytes(),
        key,
        signature_bytes,
    )
}

fn verify_references(
    document: &Document,
    signature_element: NodeId,
    signed_info: &SignedInfo,
) -> (Vec<ReferenceResult>, Option<SignatureError>) {
    let mut results = Vec::new();
    let mut error = None;
    for reference in &signed_info.references {
        let expected = reference.digest_value.trim().to_string();
        let digest_method = reference
            .digest_method
            .as_ref()
            .map(|m| m.algorithm.clone())
            .unwrap_or_default();
        match crypto::compute_reference_digest(document, reference, Some(signature_element)) {
            Ok(computed) => results.push(ReferenceResult {
                uri: reference.uri.clone(),
                digest_method,
                expected,
                computed,
            }),
            Err(e) => {
                if error.is_none() {
                    error = Some(e);
                }
                results.push(ReferenceResult {
                    uri: reference.uri.clone(),
                    digest_method,
                    expected,
                    computed: String::new(),
                });
            }
        }
    }
    (results, error)
}

fn verify_one(
    document: &Document,
    signature_element: NodeId,
    key: Option<&Key>,
    key_map: &HashMap<String, Key>,
) -> SignatureResult<SingleVerificationResult> {
    let signature = parse_signature(document, signature_element)?;
    let signature_id = signature.id.clone();
    let (signature_valid, mut error) =
        match verify_signature_value(document, signature_element, &signature, key, key_map) {
            Ok(ok) => (ok, None),
            Err(e) => (false, Some(e)),
        };
    let references = if signature_valid {
        if let Some(signed_info) = &signature.signed_info {
            let (refs, ref_err) = verify_references(document, signature_element, signed_info);
            if let Some(e) = ref_err {
                if error.is_none() {
                    error = Some(e);
                }
            }
            refs
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };
    Ok(SingleVerificationResult {
        signature_id,
        signature_valid,
        references,
        error,
    })
}

/// Verifies every `ds:Signature` in `document`.
pub fn verify_with_key_map(
    document: &Document,
    key: Option<&Key>,
    key_map: &HashMap<String, Key>,
) -> SignatureResult<VerificationResult> {
    let mut namespaces = HashMap::new();
    namespaces.insert("ds".to_string(), DSIG_NS.to_string());
    let signatures = document
        .xpath_elements("//ds:Signature", &namespaces)
        .map_err(|e| SignatureError::Document(e.to_string()))?;
    let mut results = Vec::with_capacity(signatures.len());
    for signature_element in signatures {
        results.push(verify_one(document, signature_element, key, key_map)?);
    }
    Ok(VerificationResult { results })
}

/// Verifies every `ds:Signature` in `document` with an optional explicit
/// verification key (auto-extracted from KeyInfo when omitted).
pub fn verify(document: &Document, key: Option<&Key>) -> SignatureResult<VerificationResult> {
    verify_with_key_map(document, key, &HashMap::new())
}
