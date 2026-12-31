//! SignatureContext policy for draft-eastlake-rfc9231bis-xmlsec-uris-12
//! section 3.3.17 (provisional namespace `http://www.w3.org/2026/08/xmldsig-more#`).

use super::model::SignatureContextParam;
use super::pq::{DSIG_MORE_2026_NS, ML_DSA_URIS, SLH_DSA_URIS};

pub const MAX_CONTEXT_BYTES: usize = 255;

/// Extract a SignatureContext parameter from the raw children of a
/// ds:SignatureMethod element. `nodes` are `(local_name, namespace,
/// text, has_element_children)` for each child element. This pure helper
/// keeps the policy testable without building a document.
pub fn parse_children<'a, I>(nodes: I) -> SignatureContextParam
where
    I: IntoIterator<Item = (&'a str, Option<&'a str>, &'a str, bool)>,
{
    let contexts: Vec<_> = nodes
        .into_iter()
        .filter(|(local, ns, _, _)| {
            *local == "SignatureContext" && *ns == Some(DSIG_MORE_2026_NS)
        })
        .collect();
    if contexts.is_empty() {
        return SignatureContextParam::Absent;
    }
    if contexts.len() > 1 {
        return SignatureContextParam::Invalid("duplicate SignatureContext".into());
    }
    let (_, _, text, has_elements) = contexts[0];
    if has_elements {
        return SignatureContextParam::Invalid(
            "SignatureContext must be simple content".into(),
        );
    }
    let mut encoded = String::new();
    for ch in text.chars() {
        match ch {
            ' ' | '\t' | '\r' | '\n' => {}
            c if c.is_whitespace() => {
                return SignatureContextParam::Invalid(
                    "SignatureContext contains non-XML whitespace".into(),
                )
            }
            c => encoded.push(c),
        }
    }
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    let bytes = match B64.decode(encoded.as_bytes()) {
        Ok(bytes) => bytes,
        Err(_) => {
            return SignatureContextParam::Invalid(
                "invalid base64 in SignatureContext".into(),
            )
        }
    };
    if B64.encode(&bytes) != encoded {
        return SignatureContextParam::Invalid(
            "noncanonical base64 in SignatureContext".into(),
        );
    }
    if bytes.len() > MAX_CONTEXT_BYTES {
        return SignatureContextParam::Invalid(
            "SignatureContext exceeds 255 octets".into(),
        );
    }
    SignatureContextParam::Present(bytes)
}

/// Algorithms for which the draft permits SignatureContext (same set as
/// the Ruby ContextPolicy).
pub fn context_allowed(algorithm: &str) -> bool {
    if let Some(suffix) = algorithm.strip_prefix(DSIG_MORE_2026_NS) {
        if ML_DSA_URIS.iter().any(|(slug, _)| *slug == suffix)
            || SLH_DSA_URIS.iter().any(|(slug, _)| *slug == suffix)
        {
            return true;
        }
    }
    matches!(
        algorithm,
        "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519ctx"
            | "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519ph"
            | "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed448"
            | "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed448ph"
    )
}

/// Resolve the context parameter. Returns the effective context bytes
/// (empty when absent) or a human-readable policy error.
pub fn resolve(
    algorithm: &str,
    param: &SignatureContextParam,
    application_context: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    let present = !matches!(param, SignatureContextParam::Absent);
    if let SignatureContextParam::Invalid(message) = param {
        return Err(message.clone());
    }
    if present && !context_allowed(algorithm) {
        return Err(format!(
            "SignatureContext is forbidden for algorithm {algorithm}"
        ));
    }
    let context = match param {
        SignatureContextParam::Present(bytes) => bytes.clone(),
        _ => Vec::new(),
    };
    if context.len() > MAX_CONTEXT_BYTES {
        return Err("SignatureContext exceeds 255 octets".into());
    }
    if algorithm == "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519ctx"
        && context.is_empty()
    {
        return Err("ed25519ctx requires nonempty SignatureContext".into());
    }
    if let Some(expected) = application_context {
        if context.as_slice() != expected {
            return Err("SignatureContext does not match application context".into());
        }
    }
    Ok(context)
}
