//! The runtime capability report (moxml-ruby#493): the faces this
//! crate serves, under the model's capability names. The same key set
//! is reported by every moxml runtime (Rust, Python, TypeScript,
//! Ruby), so a capability matrix can be built from the runtimes
//! themselves rather than from version-gate constants.

/// The model's capability names, in report order.
pub const CAPABILITY_KEYS: [&str; 24] = [
    "parse",
    "dom",
    "xpath",
    "xpath2",
    "css",
    "xsd",
    "xsd_set",
    "relaxng",
    "schematron",
    "xslt",
    "c14n",
    "streaming",
    "digest",
    "html",
    "signature",
    "source_spans",
    "parse_error_positions",
    "recover_diagnostics",
    "untrusted_profile",
    "data_plane_rows",
    "unified",
    "yaml",
    "json",
    "toml",
];

/// Whether a face that needs the native engine stack is served.
fn native_face(face: &str) -> bool {
    #[cfg(not(target_arch = "wasm32"))]
    {
        match face {
            "css" | "xsd_set" | "streaming" | "html" | "unified" | "yaml" | "json" | "toml" => true,
            "signature" => cfg!(feature = "crypto"),
            "relaxng" => crate::relaxng::supported(),
            "schematron" => crate::schematron::supported(),
            "xslt" => crate::xslt::supported(),
            _ => false,
        }
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = face;
        false
    }
}

fn capability(key: &str) -> bool {
    match key {
        "parse"
        | "dom"
        | "xpath"
        | "c14n"
        | "digest"
        | "source_spans"
        | "parse_error_positions"
        | "recover_diagnostics"
        | "untrusted_profile"
        | "data_plane_rows" => true,
        "xpath2" => true,
        "xsd" => crate::xsd::supported(),
        "css" | "xsd_set" | "relaxng" | "schematron" | "xslt" | "streaming" | "html"
        | "signature" | "unified" | "yaml" | "json" | "toml" => native_face(key),
        _ => false,
    }
}

/// The faces this build serves, as `(capability name, served)` pairs in
/// [`CAPABILITY_KEYS`] order.
pub fn capabilities() -> Vec<(&'static str, bool)> {
    CAPABILITY_KEYS
        .iter()
        .map(|key| (*key, capability(key)))
        .collect()
}
