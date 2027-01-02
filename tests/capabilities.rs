//! The runtime capability report: the model's capability names and the
//! faces this crate serves (native build).

use moxml::capabilities::{capabilities, CAPABILITY_KEYS};

#[test]
fn capability_report_carries_every_model_face() {
    let report = capabilities();
    let keys: Vec<&str> = report.iter().map(|(key, _)| *key).collect();
    assert_eq!(keys, CAPABILITY_KEYS.to_vec());
    assert_eq!(
        keys,
        vec![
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
        ]
    );
}

#[test]
fn native_build_serves_every_face() {
    let report = capabilities();
    for (key, served) in &report {
        if *key == "signature" && !cfg!(feature = "crypto") {
            assert!(!*served, "signature requires the crypto feature");
            continue;
        }
        assert!(*served, "capability {key}");
    }
}
