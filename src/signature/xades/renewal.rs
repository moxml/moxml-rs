//! XAdES archive digest renewal (ETSI EN 319 132-1 clause 5.5.3,
//! `xades:RenewedDigestsV2` in the XAdES 1.4.1 namespace).
//!
//! A long-lived archive can add a `RenewedDigestsV2` unsigned property
//! carrying a newer digest algorithm for detached objects protected by a
//! signed `ds:Manifest`, without invalidating the original signature.
//! For each `ds:Reference` inside the signed Manifest:
//!
//! * `NewSDODigestValue` = digest(new algorithm, detached object after
//!   reference processing/transforms);
//! * `OriginalRefDigest` = digest(new algorithm, canonicalized
//!   `ds:Reference` element).
//!
//! No network access is ever performed: detached objects come from a
//! caller-supplied [`DetachedResolver`].

use std::collections::{BTreeMap, HashMap};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;

use crate::c14n_extra::canonicalize_node;
use crate::document::{Document, NodeId, NodeKind};
use crate::signature::crypto;

use super::model::{RecomputedDigestValue, RenewedDigestsV2, UnsignedProperty};
use super::parser::Parser;
use super::serializer::Serializer;
pub use super::signer::{DEFAULT_C14N, DEFAULT_DIGEST};
use super::{XadesError, XadesResult, DSIG_NS, XADES_NS};

/// Supplies detached object bytes for a non-fragment reference URI.
pub trait DetachedResolver {
    fn resolve(&self, uri: &str) -> Option<Vec<u8>>;
}

impl DetachedResolver for HashMap<String, Vec<u8>> {
    fn resolve(&self, uri: &str) -> Option<Vec<u8>> {
        self.get(uri).cloned()
    }
}

impl DetachedResolver for HashMap<String, String> {
    fn resolve(&self, uri: &str) -> Option<Vec<u8>> {
        self.get(uri).map(|value| value.as_bytes().to_vec())
    }
}

impl DetachedResolver for BTreeMap<String, Vec<u8>> {
    fn resolve(&self, uri: &str) -> Option<Vec<u8>> {
        self.get(uri).cloned()
    }
}

/// Adapter making a closure a [`DetachedResolver`].
pub struct FnResolver<F>(pub F);

impl<F> FnResolver<F> {
    pub fn new(resolver: F) -> FnResolver<F> {
        FnResolver(resolver)
    }
}

impl<F> DetachedResolver for FnResolver<F>
where
    F: Fn(&str) -> Option<Vec<u8>>,
{
    fn resolve(&self, uri: &str) -> Option<Vec<u8>> {
        (self.0)(uri)
    }
}

/// Convenience constructor for a closure resolver.
pub fn resolver_fn<F>(resolver: F) -> FnResolver<F>
where
    F: Fn(&str) -> Option<Vec<u8>>,
{
    FnResolver(resolver)
}

/// Options for [`renew_digests`] and [`build_renewed_digests_v2`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RenewOptions {
    pub digest_method: Option<String>,
    pub canonicalization_method: Option<String>,
    pub id: Option<String>,
    pub signature_id: Option<String>,
}

impl RenewOptions {
    pub fn digest_method(mut self, uri: impl Into<String>) -> RenewOptions {
        self.digest_method = Some(uri.into());
        self
    }

    pub fn canonicalization_method(mut self, uri: impl Into<String>) -> RenewOptions {
        self.canonicalization_method = Some(uri.into());
        self
    }

    pub fn id(mut self, id: impl Into<String>) -> RenewOptions {
        self.id = Some(id.into());
        self
    }

    pub fn signature_id(mut self, id: impl Into<String>) -> RenewOptions {
        self.signature_id = Some(id.into());
        self
    }
}

/// Options for [`verify_renewed_digests`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RenewVerifyOptions {
    pub signature_id: Option<String>,
}

impl RenewVerifyOptions {
    pub fn signature_id(mut self, id: impl Into<String>) -> RenewVerifyOptions {
        self.signature_id = Some(id.into());
        self
    }
}

/// Verification of one `RenewedDigestsV2` entry.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RenewalEntryResult {
    pub uri: Option<String>,
    pub original_ref_digest: String,
    pub new_sd_digest_value: String,
    pub reference_matched: bool,
    pub digest_matched: bool,
}

impl RenewalEntryResult {
    pub fn valid(&self) -> bool {
        self.reference_matched && self.digest_matched
    }
}

/// Verification outcome of [`verify_renewed_digests`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RenewedDigestsVerification {
    pub valid: bool,
    pub entries: Vec<RenewalEntryResult>,
    pub errors: Vec<String>,
}

impl RenewedDigestsVerification {
    pub fn valid(&self) -> bool {
        self.valid
    }

    pub fn is_valid(&self) -> bool {
        self.valid
    }
}

/// Computes and adds a `RenewedDigestsV2` unsigned property to the
/// target signature in `document`. Returns the model.
pub fn renew_digests(
    document: &mut Document,
    options: &RenewOptions,
    resolver: Option<&dyn DetachedResolver>,
) -> XadesResult<RenewedDigestsV2> {
    let model = build_renewed_digests_v2(document, options, resolver)?;
    let signature_element = locate_signature(document, options.signature_id.as_deref())
        .ok_or_else(|| XadesError::Malformed("no ds:Signature element found".into()))?;
    append_model(document, signature_element, &model)?;
    Ok(model)
}

/// Computes a `RenewedDigestsV2` model without mutating the document.
pub fn build_renewed_digests_v2(
    document: &Document,
    options: &RenewOptions,
    resolver: Option<&dyn DetachedResolver>,
) -> XadesResult<RenewedDigestsV2> {
    let signature_element = locate_signature(document, options.signature_id.as_deref())
        .ok_or_else(|| XadesError::Malformed("no ds:Signature element found".into()))?;
    let digest_method = options
        .digest_method
        .clone()
        .unwrap_or_else(|| DEFAULT_DIGEST.to_string());
    let canonicalization_method = options
        .canonicalization_method
        .clone()
        .unwrap_or_else(|| DEFAULT_C14N.to_string());
    validate_methods(&digest_method, &canonicalization_method)?;
    let manifests = signed_manifests(document, signature_element)?;
    if manifests.is_empty() {
        return Err(XadesError::Malformed(
            "signature has no signed ds:Manifest to renew".into(),
        ));
    }
    let mut values = Vec::new();
    for manifest in manifests {
        for reference_element in children_in_ns(document, manifest, "Reference", DSIG_NS) {
            values.push(recompute_entry(
                document,
                signature_element,
                reference_element,
                &digest_method,
                &canonicalization_method,
                resolver,
            )?);
        }
    }
    if values.is_empty() {
        return Err(XadesError::Malformed(
            "signed ds:Manifest contains no ds:Reference".into(),
        ));
    }
    Ok(RenewedDigestsV2 {
        id: options.id.clone(),
        canonicalization_method,
        digest_method,
        values,
    })
}

/// Verifies every `RenewedDigestsV2` property present in the target
/// signature. `resolver` supplies detached object bytes; same-document
/// references resolve without it.
pub fn verify_renewed_digests(
    document: &Document,
    options: &RenewVerifyOptions,
    resolver: Option<&dyn DetachedResolver>,
) -> RenewedDigestsVerification {
    match verify_renewed_inner(document, options, resolver) {
        Ok(result) => result,
        Err(error) => RenewedDigestsVerification {
            valid: false,
            entries: Vec::new(),
            errors: vec![error.to_string()],
        },
    }
}

fn verify_renewed_inner(
    document: &Document,
    options: &RenewVerifyOptions,
    resolver: Option<&dyn DetachedResolver>,
) -> XadesResult<RenewedDigestsVerification> {
    let Some(signature_element) = locate_signature(document, options.signature_id.as_deref())
    else {
        return Ok(RenewedDigestsVerification {
            valid: false,
            entries: Vec::new(),
            errors: vec!["no ds:Signature element found".into()],
        });
    };
    let parser = Parser::new();
    let usp = parser
        .find_qualifying_properties(document, signature_element)
        .map(|element| parser.parse_qualifying_properties(document, element))
        .transpose()?
        .and_then(|qp| qp.unsigned_properties)
        .and_then(|unsigned| unsigned.unsigned_signature_properties);
    let renewals: &[RenewedDigestsV2] = usp
        .as_ref()
        .map(|usp| usp.renewed_digests_v2.as_slice())
        .unwrap_or(&[]);
    if renewals.is_empty() {
        return Ok(RenewedDigestsVerification {
            valid: true,
            entries: Vec::new(),
            errors: Vec::new(),
        });
    }

    let manifests = signed_manifests(document, signature_element)?;
    let reference_elements: Vec<NodeId> = manifests
        .iter()
        .flat_map(|manifest| children_in_ns(document, *manifest, "Reference", DSIG_NS))
        .collect();
    let mut errors = Vec::new();
    let mut entries = Vec::new();
    let mut seen: Vec<usize> = Vec::new();
    if reference_elements.is_empty() {
        errors.push("signature has no signed ds:Manifest references to renew".into());
    }

    for renewal in renewals {
        if let Err(error) =
            validate_methods(&renewal.digest_method, &renewal.canonicalization_method)
        {
            errors.push(error.to_string());
            continue;
        }
        for value in &renewal.values {
            let matched = match match_reference(
                document,
                &reference_elements,
                value,
                &renewal.digest_method,
                &renewal.canonicalization_method,
            )? {
                MatchOutcome::Matched(found) => found,
                MatchOutcome::Error(message) => {
                    errors.push(message);
                    entries.push(RenewalEntryResult {
                        uri: None,
                        original_ref_digest: value.original_ref_digest.clone(),
                        new_sd_digest_value: value.new_sd_digest_value.clone(),
                        reference_matched: false,
                        digest_matched: false,
                    });
                    continue;
                }
            };
            if seen.contains(&matched.index) {
                errors.push(format!(
                    "duplicate RenewedDigestsV2 entry for {:?}",
                    matched.uri
                ));
                entries.push(RenewalEntryResult {
                    uri: Some(matched.uri),
                    original_ref_digest: value.original_ref_digest.clone(),
                    new_sd_digest_value: value.new_sd_digest_value.clone(),
                    reference_matched: false,
                    digest_matched: false,
                });
                continue;
            }
            seen.push(matched.index);
            match compute_reference_digest(
                document,
                signature_element,
                matched.element,
                &renewal.digest_method,
                resolver,
            ) {
                Ok(computed) => {
                    let digest_ok = secure_compare_base64(&computed, &value.new_sd_digest_value);
                    if !digest_ok {
                        errors.push(format!("NewSDODigestValue mismatch for {:?}", matched.uri));
                    }
                    entries.push(RenewalEntryResult {
                        uri: Some(matched.uri),
                        original_ref_digest: value.original_ref_digest.clone(),
                        new_sd_digest_value: value.new_sd_digest_value.clone(),
                        reference_matched: true,
                        digest_matched: digest_ok,
                    });
                }
                Err(error) => {
                    errors.push(format!("cannot verify {:?}: {error}", matched.uri));
                    entries.push(RenewalEntryResult {
                        uri: Some(matched.uri),
                        original_ref_digest: value.original_ref_digest.clone(),
                        new_sd_digest_value: value.new_sd_digest_value.clone(),
                        reference_matched: true,
                        digest_matched: false,
                    });
                }
            }
        }
    }

    for (index, element) in reference_elements.iter().enumerate() {
        if !seen.contains(&index) {
            errors.push(format!(
                "signed Manifest Reference {} has no RenewedDigestsV2 entry",
                ruby_inspect_option(attr(document, *element, "URI").as_deref())
            ));
        }
    }

    let valid = errors.is_empty() && entries.iter().all(|entry| entry.valid());
    Ok(RenewedDigestsVerification {
        valid,
        entries,
        errors,
    })
}

// ---- internals ---------------------------------------------------------

fn locate_signature(document: &Document, signature_id: Option<&str>) -> Option<NodeId> {
    let mut namespaces = HashMap::new();
    namespaces.insert("ds".to_string(), DSIG_NS.to_string());
    let signatures = document
        .xpath_elements("//ds:Signature", &namespaces)
        .ok()?;
    if let Some(signature_id) = signature_id {
        signatures
            .into_iter()
            .find(|element| attr(document, *element, "Id").as_deref() == Some(signature_id))
    } else {
        let parser = Parser::new();
        signatures
            .iter()
            .copied()
            .find(|element| {
                parser
                    .find_qualifying_properties(document, *element)
                    .is_some()
            })
            .or_else(|| signatures.first().copied())
    }
}

fn validate_methods(digest_method: &str, canonicalization_method: &str) -> XadesResult<()> {
    crypto::digest_uri_alg(digest_method)?;
    crypto::c14n_options(canonicalization_method, &[])?;
    Ok(())
}

/// `ds:Manifest` elements covered by a SignedInfo Reference of the
/// target signature (directly, or as descendants of the referenced
/// `ds:Object`).
fn signed_manifests(document: &Document, signature_element: NodeId) -> XadesResult<Vec<NodeId>> {
    let Some(signed_info) = find_child_in_ns(document, signature_element, "SignedInfo", DSIG_NS)
    else {
        return Ok(Vec::new());
    };
    let mut seen: Vec<(NodeId, String)> = Vec::new();
    for reference_element in children_in_ns(document, signed_info, "Reference", DSIG_NS) {
        let uri = attr(document, reference_element, "URI").unwrap_or_default();
        if !(uri.is_empty() || uri.starts_with('#')) {
            continue;
        }
        let reference = reference_model(document, reference_element)?;
        let Ok(Some(target)) = crypto::reference_target(document, &reference) else {
            continue;
        };
        let mut candidates = Vec::new();
        if is_manifest(document, target) {
            candidates.push(target);
        } else {
            for node in document.descendants(target)? {
                if document.node_kind(node)? == NodeKind::Element && is_manifest(document, node) {
                    candidates.push(node);
                }
            }
        }
        for candidate in candidates {
            let serialized = document.to_xml_node(candidate).unwrap_or_default();
            if !seen.iter().any(|(_, existing)| *existing == serialized) {
                seen.push((candidate, serialized));
            }
        }
    }
    Ok(seen.into_iter().map(|(element, _)| element).collect())
}

fn recompute_entry(
    document: &Document,
    signature_element: NodeId,
    reference_element: NodeId,
    digest_method: &str,
    canonicalization_method: &str,
    resolver: Option<&dyn DetachedResolver>,
) -> XadesResult<RecomputedDigestValue> {
    let original = digest_base64(
        digest_method,
        canonicalize_element(document, reference_element, canonicalization_method)?.as_bytes(),
    )?;
    let new_digest = compute_reference_digest(
        document,
        signature_element,
        reference_element,
        digest_method,
        resolver,
    )?;
    Ok(RecomputedDigestValue::new(new_digest, original))
}

fn compute_reference_digest(
    document: &Document,
    signature_element: NodeId,
    reference_element: NodeId,
    digest_method: &str,
    resolver: Option<&dyn DetachedResolver>,
) -> XadesResult<String> {
    let uri = attr(document, reference_element, "URI").unwrap_or_default();
    let mut reference = reference_model(document, reference_element)?;
    reference.digest_method = Some(crate::signature::DigestMethod {
        algorithm: digest_method.to_string(),
    });
    if uri.is_empty() || uri.starts_with('#') {
        Ok(crypto::compute_reference_digest(
            document,
            &reference,
            Some(signature_element),
        )?)
    } else {
        let resolver = resolver.ok_or_else(|| {
            XadesError::Malformed(format!("detached reference {uri:?} requires a resolver"))
        })?;
        let input = resolver
            .resolve(&uri)
            .ok_or_else(|| XadesError::Malformed(format!("resolver returned nil for {uri:?}")))?;
        Ok(crypto::compute_reference_digest_from_octets(
            input, &reference,
        )?)
    }
}

fn reference_model(
    document: &Document,
    reference_element: NodeId,
) -> XadesResult<crate::signature::Reference> {
    let mut transforms = Vec::new();
    if let Some(transforms_element) =
        find_child_in_ns(document, reference_element, "Transforms", DSIG_NS)
    {
        for transform_element in children_in_ns(document, transforms_element, "Transform", DSIG_NS)
        {
            let algorithm = attr(document, transform_element, "Algorithm").unwrap_or_default();
            let xpaths = children_in_ns(document, transform_element, "XPath", DSIG_NS)
                .into_iter()
                .map(|xpath| text_of(document, xpath))
                .collect();
            let mut inclusive_namespaces = Vec::new();
            for child in document
                .child_elements(transform_element)
                .unwrap_or_default()
            {
                if document.local_name(child).ok().as_deref() == Some("InclusiveNamespaces") {
                    if let Some(prefix_list) = attr(document, child, "PrefixList") {
                        inclusive_namespaces
                            .extend(prefix_list.split_whitespace().map(str::to_string));
                    }
                }
            }
            transforms.push(crate::signature::Transform {
                algorithm,
                xpaths,
                inclusive_namespaces,
            });
        }
    }
    let digest_algorithm = find_child_in_ns(document, reference_element, "DigestMethod", DSIG_NS)
        .and_then(|element| attr(document, element, "Algorithm"));
    Ok(crate::signature::Reference {
        id: attr(document, reference_element, "Id"),
        uri: attr(document, reference_element, "URI"),
        type_: attr(document, reference_element, "Type"),
        transforms: if transforms.is_empty() {
            None
        } else {
            Some(crate::signature::Transforms { transforms })
        },
        digest_method: digest_algorithm
            .map(|algorithm| crate::signature::DigestMethod { algorithm }),
        digest_value: find_child_in_ns(document, reference_element, "DigestValue", DSIG_NS)
            .map(|element| text_of(document, element))
            .unwrap_or_default(),
    })
}

struct ReferenceMatch {
    index: usize,
    uri: String,
    element: NodeId,
}

enum MatchOutcome {
    Matched(ReferenceMatch),
    Error(String),
}

fn match_reference(
    document: &Document,
    reference_elements: &[NodeId],
    value: &RecomputedDigestValue,
    digest_method: &str,
    canonicalization_method: &str,
) -> XadesResult<MatchOutcome> {
    let mut matches: Vec<(usize, NodeId)> = Vec::new();
    for (index, element) in reference_elements.iter().enumerate() {
        let original = digest_base64(
            digest_method,
            canonicalize_element(document, *element, canonicalization_method)?.as_bytes(),
        )?;
        if original == value.original_ref_digest {
            matches.push((index, *element));
        }
    }
    if matches.is_empty() {
        return Ok(MatchOutcome::Error(format!(
            "OriginalRefDigest {:?} matches no signed Manifest Reference",
            value.original_ref_digest
        )));
    }
    if matches.len() > 1 {
        return Ok(MatchOutcome::Error(format!(
            "OriginalRefDigest {:?} is ambiguous ({} References)",
            value.original_ref_digest,
            matches.len()
        )));
    }
    let (index, element) = matches[0];
    Ok(MatchOutcome::Matched(ReferenceMatch {
        index,
        uri: attr(document, element, "URI").unwrap_or_default(),
        element,
    }))
}

fn append_model(
    document: &mut Document,
    signature_element: NodeId,
    model: &RenewedDigestsV2,
) -> XadesResult<()> {
    let parser = Parser::new();
    let qualifying_element = parser
        .find_qualifying_properties(document, signature_element)
        .ok_or_else(|| {
            XadesError::Malformed("signature has no xades:QualifyingProperties".into())
        })?;
    let serializer = Serializer::new();
    let usp_element = match find_usp_element(document, qualifying_element) {
        Some(element) => element,
        None => {
            serializer.append_unsigned_signature_properties(qualifying_element, document, None)?
        }
    };
    let property = serializer.build_unsigned_signature_property(
        &UnsignedProperty::RenewedDigestsV2(model.clone()),
        document,
    )?;
    document.append_child(usp_element, property)?;
    Ok(())
}

fn find_usp_element(document: &Document, qualifying_element: NodeId) -> Option<NodeId> {
    let unsigned = find_child_in_ns(document, qualifying_element, "UnsignedProperties", XADES_NS)?;
    find_child_in_ns(document, unsigned, "UnsignedSignatureProperties", XADES_NS)
}

fn is_manifest(document: &Document, node: NodeId) -> bool {
    document.local_name(node).ok().as_deref() == Some("Manifest")
        && document.namespace_uri(node).ok().flatten().as_deref() == Some(DSIG_NS)
}

fn canonicalize_element(
    document: &Document,
    element: NodeId,
    c14n_uri: &str,
) -> XadesResult<String> {
    let options = crypto::c14n_options(c14n_uri, &[])?;
    canonicalize_node(document, element, &options).map_err(|error| {
        XadesError::Signature(crate::signature::SignatureError::Canonicalization(
            error.to_string(),
        ))
    })
}

fn digest_base64(uri: &str, data: &[u8]) -> XadesResult<String> {
    let algorithm = crypto::digest_uri_alg(uri)?;
    Ok(B64.encode(crypto::hash_bytes(algorithm, data)))
}

fn secure_compare_base64(left: &str, right: &str) -> bool {
    let left = left.trim().as_bytes();
    let right = right.trim().as_bytes();
    left.len() == right.len() && constant_time_eq(left, right)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn find_child_in_ns(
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

fn ruby_inspect_option(value: Option<&str>) -> String {
    match value {
        None => "nil".into(),
        Some(value) => format!("{value:?}"),
    }
}
