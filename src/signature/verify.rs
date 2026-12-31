//! Verification results (signer/verifier implementation lives in crypto
//! and mod).

use std::collections::HashMap;

use crate::document::{Document, NodeId, NodeKind};

use super::context_policy;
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

/// What a signature's references cover in the document.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Coverage {
    /// True when a reference resolves to the document root (URI `""`,
    /// `#xpointer(/)`, or an `Id` on the root element): the whole
    /// document is signed.
    pub covers_root: bool,
    /// Elements outside every reference's subtree and outside the
    /// `ds:Signature` element itself. Non-zero means unsigned siblings
    /// or ancestors remain — the XML Signature wrapping-attack surface.
    pub unsigned_elements: usize,
}

/// The stable outcome code of one `ds:Signature` verification. One
/// code per outcome, so callers never parse error strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationCode {
    /// The signature value and every reference digest verify, and the
    /// references cover the document root.
    Valid,
    /// The signature value did not verify against the key.
    InvalidSignature,
    /// The signature value verifies but a reference digest does not match.
    DigestMismatch,
    /// The SignedInfo carries no reference to verify.
    MissingReference,
    /// A reference URI / XPointer does not resolve to a document element.
    ReferenceNotFound,
    /// A reference Id matches more than one element (a wrapping vector).
    AmbiguousId,
    /// A transform is not on the allowlist (XPath, XSLT, XInclude, ...).
    UnsupportedTransform,
    /// An algorithm URI is unknown or not allowed.
    UnsupportedAlgorithm,
    /// No verification key: none was passed and none is derivable from
    /// KeyInfo.
    KeyUnavailable,
    /// The signature data is incomplete or malformed.
    MalformedSignature,
    /// The signature value and references verify, but the signature
    /// does not cover the document root (unsigned elements remain).
    PartialCoverage,
    /// Any other failure.
    Other,
}

impl VerificationCode {
    /// The stable snake_case code (CLI JSON, cross-runtime reports).
    pub fn as_str(self) -> &'static str {
        match self {
            VerificationCode::Valid => "valid",
            VerificationCode::InvalidSignature => "invalid_signature",
            VerificationCode::DigestMismatch => "digest_mismatch",
            VerificationCode::MissingReference => "missing_reference",
            VerificationCode::ReferenceNotFound => "reference_not_found",
            VerificationCode::AmbiguousId => "ambiguous_id",
            VerificationCode::UnsupportedTransform => "unsupported_transform",
            VerificationCode::UnsupportedAlgorithm => "unsupported_algorithm",
            VerificationCode::KeyUnavailable => "key_unavailable",
            VerificationCode::MalformedSignature => "malformed_signature",
            VerificationCode::PartialCoverage => "partial_coverage",
            VerificationCode::Other => "other",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SingleVerificationResult {
    pub signature_id: Option<String>,
    pub signature_valid: bool,
    pub references: Vec<ReferenceResult>,
    pub error: Option<SignatureError>,
    /// The primary outcome: [`VerificationCode::Valid`] only when the
    /// signature value and every reference verify AND the references
    /// cover the document root.
    pub code: VerificationCode,
    /// What the signature's references cover; see [`Coverage`].
    pub coverage: Coverage,
}

impl SingleVerificationResult {
    pub fn signature_valid(&self) -> bool {
        self.signature_valid
    }

    /// The signature value and every reference digest verify, regardless
    /// of coverage. Use this for a deliberate subtree signature; the
    /// default [`is_valid`](Self::is_valid) also requires root coverage.
    pub fn signature_and_references_valid(&self) -> bool {
        self.signature_valid
            && !self.references.is_empty()
            && self.references.iter().all(|r| r.is_valid())
    }

    /// The document-level answer: the signature value and every
    /// reference verify and the signature covers the document root (no
    /// unsigned elements remain).
    pub fn is_valid(&self) -> bool {
        self.signature_and_references_valid() && self.coverage.covers_root
    }

    pub fn valid(&self) -> bool {
        self.is_valid()
    }

    pub fn covers_root(&self) -> bool {
        self.coverage.covers_root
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
    /// True when the document carries at least one signature and every
    /// signature is valid and covers the document root.
    pub fn is_valid(&self) -> bool {
        !self.results.is_empty() && self.results.iter().all(|r| r.is_valid())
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

/// The outcome of the SignatureValue check.
enum SignatureCheck {
    Valid,
    /// The signature value does not verify against the key.
    Invalid,
    /// No key was passed and none is derivable from KeyInfo.
    KeyUnavailable,
    /// The signature data is incomplete (a required part is missing).
    Incomplete(&'static str),
}

fn verify_signature_value(
    document: &Document,
    signature_element: NodeId,
    signature: &super::Signature,
    key: Option<&Key>,
    key_map: &HashMap<String, Key>,
    application_context: Option<&[u8]>,
) -> SignatureResult<SignatureCheck> {
    let Some(signed_info) = &signature.signed_info else {
        return Ok(SignatureCheck::Incomplete("missing SignedInfo"));
    };
    let Some(signature_value) = &signature.signature_value else {
        return Ok(SignatureCheck::Incomplete("missing SignatureValue"));
    };
    let Some(signature_bytes) = &signature_value.value else {
        return Ok(SignatureCheck::Incomplete("missing SignatureValue bytes"));
    };
    let Some(signed_info_element) = child_in_ns(document, signature_element, "SignedInfo", DSIG_NS)
    else {
        return Ok(SignatureCheck::Incomplete("missing SignedInfo element"));
    };
    let Some(c14n_method) = &signed_info.canonicalization_method else {
        return Ok(SignatureCheck::Incomplete("missing CanonicalizationMethod"));
    };
    let Some(signature_method) = &signed_info.signature_method else {
        return Ok(SignatureCheck::Incomplete("missing SignatureMethod"));
    };
    let canonical =
        crypto::c14n_signed_info(document, signed_info_element, &c14n_method.algorithm, &[])?;
    let mut owned: Option<Key> = None;
    let Some(key) = resolve_verification_key(signature, key, key_map, &mut owned) else {
        return Ok(SignatureCheck::KeyUnavailable);
    };
    let context = context_policy::resolve(
        &signature_method.algorithm,
        &signature_method.signature_context,
        application_context,
    )
    .map_err(SignatureError::Malformed)?;
    let ok = crypto::verify_bytes(
        &signature_method.algorithm,
        signature_method.hmac_output_length,
        canonical.as_bytes(),
        key,
        signature_bytes,
        &context,
    )?;
    Ok(if ok {
        SignatureCheck::Valid
    } else {
        SignatureCheck::Invalid
    })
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

fn element_nodes(document: &Document, root: NodeId) -> Vec<NodeId> {
    let mut out = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if document.node_kind(node).ok() != Some(NodeKind::Element) {
            continue;
        }
        out.push(node);
        if let Ok(children) = document.child_ids(node) {
            stack.extend(children);
        }
    }
    out
}

/// Reports what the signature's references cover: the root when a
/// reference resolves to it, otherwise the count of elements outside
/// the signed subtree(s) and outside the `ds:Signature` itself.
fn compute_coverage(
    document: &Document,
    signature_element: NodeId,
    signed_info: Option<&SignedInfo>,
) -> Coverage {
    let Some(signed_info) = signed_info else {
        return Coverage::default();
    };
    let mut targets = Vec::new();
    for reference in &signed_info.references {
        if let Ok(Some(node)) = crypto::reference_target(document, reference) {
            targets.push(node);
        }
    }
    let root = document.root();
    if targets.contains(&root) {
        return Coverage {
            covers_root: true,
            unsigned_elements: 0,
        };
    }
    let unsigned_elements = element_nodes(document, root)
        .into_iter()
        .filter(|&node| {
            !crypto::is_descendant(document, node, signature_element)
                && !targets
                    .iter()
                    .any(|&target| crypto::is_descendant(document, node, target))
        })
        .count();
    Coverage {
        covers_root: false,
        unsigned_elements,
    }
}

fn code_for_error(error: &SignatureError) -> VerificationCode {
    match error {
        SignatureError::UnsupportedTransform(_) => VerificationCode::UnsupportedTransform,
        SignatureError::UnknownAlgorithm { .. } => VerificationCode::UnsupportedAlgorithm,
        SignatureError::ReferenceNotFound(_) => VerificationCode::ReferenceNotFound,
        SignatureError::AmbiguousId(_) => VerificationCode::AmbiguousId,
        SignatureError::Key(_) => VerificationCode::KeyUnavailable,
        SignatureError::Malformed(_) => VerificationCode::MalformedSignature,
        _ => VerificationCode::Other,
    }
}

fn outcome_code(
    signature_valid: bool,
    key_unavailable: bool,
    error: Option<&SignatureError>,
    references: &[ReferenceResult],
    reference_error: Option<&SignatureError>,
    coverage: &Coverage,
) -> VerificationCode {
    if !signature_valid {
        if key_unavailable {
            return VerificationCode::KeyUnavailable;
        }
        if let Some(error) = error {
            return code_for_error(error);
        }
        return VerificationCode::InvalidSignature;
    }
    if references.is_empty() {
        return VerificationCode::MissingReference;
    }
    if let Some(error) = reference_error {
        return code_for_error(error);
    }
    if references.iter().any(|reference| !reference.is_valid()) {
        return VerificationCode::DigestMismatch;
    }
    if !coverage.covers_root {
        return VerificationCode::PartialCoverage;
    }
    VerificationCode::Valid
}

fn verify_one(
    document: &Document,
    signature_element: NodeId,
    key: Option<&Key>,
    key_map: &HashMap<String, Key>,
    application_context: Option<&[u8]>,
) -> SignatureResult<SingleVerificationResult> {
    let signature = parse_signature(document, signature_element)?;
    let signature_id = signature.id.clone();
    let (signature_valid, key_unavailable, mut error) =
        match verify_signature_value(
            document,
            signature_element,
            &signature,
            key,
            key_map,
            application_context,
        ) {
            Ok(SignatureCheck::Valid) => (true, false, None),
            Ok(SignatureCheck::Invalid) => (false, false, None),
            Ok(SignatureCheck::KeyUnavailable) => (false, true, None),
            Ok(SignatureCheck::Incomplete(reason)) => (
                false,
                false,
                Some(SignatureError::Malformed(reason.to_string())),
            ),
            Err(e) => (false, false, Some(e)),
        };
    let mut reference_error: Option<SignatureError> = None;
    let references = if signature_valid {
        if let Some(signed_info) = &signature.signed_info {
            let (refs, ref_err) = verify_references(document, signature_element, signed_info);
            if let Some(e) = ref_err {
                reference_error = Some(e.clone());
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
    let coverage = compute_coverage(document, signature_element, signature.signed_info.as_ref());
    let code = outcome_code(
        signature_valid,
        key_unavailable,
        error.as_ref(),
        &references,
        reference_error.as_ref(),
        &coverage,
    );
    Ok(SingleVerificationResult {
        signature_id,
        signature_valid,
        references,
        error,
        code,
        coverage,
    })
}

/// Verifies every `ds:Signature` in `document`.
pub fn verify_with_key_map(
    document: &Document,
    key: Option<&Key>,
    key_map: &HashMap<String, Key>,
) -> SignatureResult<VerificationResult> {
    verify_with_key_map_and_context(document, key, key_map, None)
}

/// Verify with a key map and an optional expected application context.
/// `Some(bytes)` requires the embedded SignatureContext to match exactly
/// (including `Some(&[])` requiring an empty context).
pub fn verify_with_key_map_and_context(
    document: &Document,
    key: Option<&Key>,
    key_map: &HashMap<String, Key>,
    application_context: Option<&[u8]>,
) -> SignatureResult<VerificationResult> {
    let mut namespaces = HashMap::new();
    namespaces.insert("ds".to_string(), DSIG_NS.to_string());
    let signatures = document
        .xpath_elements("//ds:Signature", &namespaces)
        .map_err(|e| SignatureError::Document(e.to_string()))?;
    let mut results = Vec::with_capacity(signatures.len());
    for signature_element in signatures {
        results.push(verify_one(
            document,
            signature_element,
            key,
            key_map,
            application_context,
        )?);
    }
    Ok(VerificationResult { results })
}

/// Verifies every `ds:Signature` in `document` with an optional explicit
/// verification key (auto-extracted from KeyInfo when omitted).
pub fn verify(document: &Document, key: Option<&Key>) -> SignatureResult<VerificationResult> {
    verify_with_key_map(document, key, &HashMap::new())
}

/// Verify with an optional application SignatureContext policy.
pub fn verify_with_context(
    document: &Document,
    key: Option<&Key>,
    application_context: Option<&[u8]>,
) -> SignatureResult<VerificationResult> {
    verify_with_key_map_and_context(document, key, &HashMap::new(), application_context)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference(valid: bool) -> ReferenceResult {
        ReferenceResult {
            uri: Some(String::new()),
            digest_method: "sha256".into(),
            expected: "a".into(),
            computed: if valid { "a".into() } else { "b".into() },
        }
    }

    fn root_coverage() -> Coverage {
        Coverage {
            covers_root: true,
            unsigned_elements: 0,
        }
    }

    fn partial_coverage() -> Coverage {
        Coverage {
            covers_root: false,
            unsigned_elements: 2,
        }
    }

    #[test]
    fn outcome_codes_classify_every_failure_class() {
        let ok = [reference(true)];
        assert_eq!(
            outcome_code(true, false, None, &ok, None, &root_coverage()),
            VerificationCode::Valid
        );
        assert_eq!(
            outcome_code(true, false, None, &ok, None, &partial_coverage()),
            VerificationCode::PartialCoverage
        );
        assert_eq!(
            outcome_code(
                true,
                false,
                None,
                &[reference(false)],
                None,
                &root_coverage()
            ),
            VerificationCode::DigestMismatch
        );
        assert_eq!(
            outcome_code(true, false, None, &[], None, &root_coverage()),
            VerificationCode::MissingReference
        );
        assert_eq!(
            outcome_code(false, false, None, &[], None, &root_coverage()),
            VerificationCode::InvalidSignature
        );
        assert_eq!(
            outcome_code(false, true, None, &[], None, &root_coverage()),
            VerificationCode::KeyUnavailable
        );

        let unsupported_transform = SignatureError::UnsupportedTransform(
            "http://www.w3.org/TR/1999/REC-xpath-19991116".into(),
        );
        assert_eq!(
            outcome_code(
                true,
                false,
                Some(&unsupported_transform),
                &ok,
                Some(&unsupported_transform),
                &root_coverage()
            ),
            VerificationCode::UnsupportedTransform
        );
        assert_eq!(
            outcome_code(
                false,
                false,
                Some(&unsupported_transform),
                &[],
                None,
                &root_coverage()
            ),
            VerificationCode::UnsupportedTransform
        );

        let ambiguous = SignatureError::AmbiguousId("x".into());
        assert_eq!(
            outcome_code(true, false, None, &ok, Some(&ambiguous), &root_coverage()),
            VerificationCode::AmbiguousId
        );
        let missing_ref = SignatureError::ReferenceNotFound("#x".into());
        assert_eq!(
            outcome_code(true, false, None, &ok, Some(&missing_ref), &root_coverage()),
            VerificationCode::ReferenceNotFound
        );
        let unknown_alg = SignatureError::UnknownAlgorithm {
            category: "signature_method".into(),
            uri: "urn:unknown".into(),
        };
        assert_eq!(
            outcome_code(
                false,
                false,
                Some(&unknown_alg),
                &[],
                None,
                &root_coverage()
            ),
            VerificationCode::UnsupportedAlgorithm
        );
        let malformed = SignatureError::Malformed("missing SignedInfo".into());
        assert_eq!(
            outcome_code(false, false, Some(&malformed), &[], None, &root_coverage()),
            VerificationCode::MalformedSignature
        );
    }

    #[test]
    fn result_validity_requires_references_and_root_coverage() {
        let mut single = SingleVerificationResult {
            signature_id: None,
            signature_valid: true,
            references: vec![reference(true)],
            error: None,
            code: VerificationCode::Valid,
            coverage: root_coverage(),
        };
        assert!(single.is_valid());
        single.coverage = partial_coverage();
        single.code = VerificationCode::PartialCoverage;
        assert!(single.signature_and_references_valid());
        assert!(!single.is_valid());

        let empty = VerificationResult::default();
        assert!(!empty.is_valid(), "an unsigned document is not valid");
    }

    #[test]
    fn verification_codes_render_snake_case() {
        assert_eq!(VerificationCode::Valid.as_str(), "valid");
        assert_eq!(VerificationCode::DigestMismatch.as_str(), "digest_mismatch");
        assert_eq!(
            VerificationCode::UnsupportedTransform.as_str(),
            "unsupported_transform"
        );
        assert_eq!(VerificationCode::KeyUnavailable.as_str(), "key_unavailable");
    }
}
