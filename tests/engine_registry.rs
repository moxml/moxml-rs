//! Engine selection registry, capability manifests and the C↔Rust XML
//! engine swap (moxml-rs#106; engine SPI: leptris/leptris#2687).

#![cfg(not(target_arch = "wasm32"))]

use std::sync::Mutex;

use moxml::document::{Document, Engine, Error, LeptrisEngine, ParserPolicy, ReferenceEngine};
use moxml::engine_registry::{
    engine_error_kind, engine_error_name, engines, AbiCheck, EngineError, EngineErrorKind,
    EngineLimits, EngineManifest, EngineRegistry, Implementation, SelectionError, SelectionReason,
    XmlBackend, REPORT_SCHEMA, SPI_VERSION,
};

/// Environment overrides are process-global; every test that touches the
/// XML backend or the override variables holds this lock.
static ENV_LOCK: Mutex<()> = Mutex::new(());

struct EnvGuard {
    name: &'static str,
}

impl EnvGuard {
    fn set(name: &'static str, value: &str) -> EnvGuard {
        std::env::set_var(name, value);
        EnvGuard { name }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        std::env::remove_var(self.name);
    }
}

/// `Result<Document, Error>::unwrap_err` needs `Document: Debug`, which
/// the arena does not provide.
fn expect_doc_err(result: Result<Document, Error>) -> Error {
    match result {
        Ok(_) => panic!("expected a document error"),
        Err(error) => error,
    }
}

#[test]
fn capability_report_lists_engines_formats_and_manifest_contract() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let report = engines();
    assert_eq!(report.schema, REPORT_SCHEMA);
    assert_eq!(report.spi_version, SPI_VERSION);
    for name in ["leptris", "yeptris", "teptris", "reference", "reptirs"] {
        let engine = report
            .engine(name)
            .unwrap_or_else(|| panic!("engine {name} missing from the report"));
        assert_eq!(engine.manifest.schema, "moxml.engine-manifest/1");
        assert_eq!(engine.manifest.spi_version, SPI_VERSION);
        assert_eq!(engine.manifest.abi_version, 1);
    }
    // The linked engines pass their ABI check and report a runtime
    // version; the known-but-unlinked Rust RDF engine reports its blocker.
    for name in ["leptris", "yeptris", "teptris", "reference"] {
        let engine = report.engine(name).unwrap();
        assert!(
            engine.available,
            "{name} should be available: {:?}",
            engine.abi
        );
        assert_eq!(engine.abi, AbiCheck::Ok);
        let runtime = engine
            .runtime
            .as_ref()
            .expect("linked engine has runtime info");
        assert!(!runtime.engine_version.is_empty());
        assert!(!runtime.target.is_empty());
    }
    let reptirs = report.engine("reptirs").unwrap();
    assert!(!reptirs.available);
    assert!(matches!(reptirs.abi, AbiCheck::Unavailable { .. }));

    // Format selection by priority.
    assert_eq!(report.selected("xml"), Some("reference"));
    assert_eq!(report.selected("html"), Some("leptris"));
    assert_eq!(report.selected("json"), Some("yeptris"));
    assert_eq!(report.selected("yaml"), Some("yeptris"));
    assert_eq!(report.selected("cbor"), Some("yeptris"));
    assert_eq!(report.selected("toml"), Some("teptris"));
    assert_eq!(report.selected("json-schema"), Some("yeptris"));
    // Blocked faces carry the tracked blocker and select nothing.
    for format in ["rdf", "jsonld", "shacl", "shex", "package"] {
        let row = report
            .formats
            .iter()
            .find(|row| row.format == format)
            .unwrap_or_else(|| panic!("format row {format} missing"));
        assert_eq!(row.selected, None, "{format} has no engine yet");
        assert!(
            row.blocked.as_deref().is_some(),
            "{format} must name its blocker"
        );
    }
    let package = report
        .formats
        .iter()
        .find(|r| r.format == "package")
        .unwrap();
    assert!(package.blocked.as_deref().unwrap().contains("2689"));
    let rdf = report.formats.iter().find(|r| r.format == "rdf").unwrap();
    assert!(rdf.blocked.as_deref().unwrap().contains("reptirs"));
}

#[test]
fn report_serializes_to_the_versioned_json_document() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let report = engines();
    let text = report.to_json();
    let parsed: serde_json::Value = serde_json::from_str(&text).expect("report JSON parses");
    assert_eq!(parsed["schema"], REPORT_SCHEMA);
    assert_eq!(parsed["spi_version"], SPI_VERSION);
    assert!(parsed["engines"].is_array());
    assert!(parsed["formats"].is_array());
    let formats = parsed["formats"].as_array().unwrap();
    let xml = formats.iter().find(|row| row["format"] == "xml").unwrap();
    assert_eq!(xml["selected"], "reference");
    assert_eq!(xml["implementation"], "rust");
    assert_eq!(xml["reason"]["kind"], "priority");
    // The document round-trips back into the report type.
    let round: moxml::engine_registry::EngineReport =
        serde_json::from_str(&text).expect("report JSON round-trips");
    assert_eq!(round, report);
}

#[test]
fn manifests_parse_and_validate_externally() {
    let json = include_str!("../data/engines/yeptris.json");
    let manifest = EngineManifest::parse(json).expect("shipped manifest parses");
    assert_eq!(manifest.name, "yeptris");
    assert_eq!(manifest.implementation, Implementation::C);
    assert!(manifest.supports("json"));
    assert!(manifest.supports("yaml"));
    assert!(manifest.supports("cbor"));
    assert!(manifest.supports("json-schema"));
    assert!(manifest.supports_feature("yaml", "multi-document"));
    assert!(manifest.supports_feature("json", "events"));
    assert!(!manifest.supports_feature("yaml", "no-such-feature"));

    let reptirs = EngineManifest::parse(include_str!("../data/engines/examples/reptirs.json"))
        .expect("example Rust manifest parses");
    assert_eq!(reptirs.implementation, Implementation::Rust);
    assert!(reptirs.supports("rdf"));
    assert!(reptirs.supports("jsonld"));

    // A manifest of the wrong schema or SPI generation is refused.
    let wrong_schema = json.replace("moxml.engine-manifest/1", "moxml.engine-manifest/0");
    assert!(EngineManifest::parse(&wrong_schema).is_err());
    let wrong_spi = json.replace("\"spi_version\": 1", "\"spi_version\": 9");
    assert!(EngineManifest::parse(&wrong_spi).is_err());
    let no_formats = r#"{"schema":"moxml.engine-manifest/1","name":"empty","implementation":"c","spi_version":1,"abi_version":1,"engine_version_min":"0.1.0","formats":[]}"#;
    assert!(EngineManifest::parse(no_formats).is_err());
}

#[test]
fn registry_registers_external_engines_and_checks_abi_contract() {
    let mut registry = EngineRegistry::new();
    let manifest = EngineManifest::parse(include_str!("../data/engines/leptris.json")).unwrap();
    let runtime = moxml::engine_registry::RuntimeInfo::current("1.10.32");
    registry
        .register(moxml::engine_registry::RegisteredEngine::linked(
            manifest,
            runtime,
            &[("xml", 5)],
        ))
        .unwrap();
    // Duplicate names are refused.
    let manifest = EngineManifest::parse(include_str!("../data/engines/leptris.json")).unwrap();
    let duplicate = registry.register(moxml::engine_registry::RegisteredEngine::linked(
        manifest,
        moxml::engine_registry::RuntimeInfo::current("1.10.32"),
        &[("xml", 5)],
    ));
    assert!(duplicate.is_err());

    // A manifest requiring a newer engine than the linked runtime is
    // reported as VersionTooOld and never selected.
    let mut future = EngineManifest::parse(include_str!("../data/engines/reference.json")).unwrap();
    future.name = "future".into();
    future.engine_version_min = "99.0.0".into();
    registry
        .register(moxml::engine_registry::RegisteredEngine::linked(
            future,
            moxml::engine_registry::RuntimeInfo::current("0.1.27"),
            &[("xml", 100)],
        ))
        .unwrap();
    let selection = registry.select_with("xml", |_| None).unwrap();
    assert_eq!(selection.engine, "leptris");
    let report = registry.report_with(|_| None);
    let future_row = report.engine("future").unwrap();
    assert!(!future_row.available);
    assert!(matches!(future_row.abi, AbiCheck::VersionTooOld { .. }));
}

#[test]
fn selection_honours_env_override_by_engine_name_or_implementation() {
    let registry = EngineRegistry::builtin();
    let by_name = registry
        .select_with("xml", |var| {
            (var == "MOXML_ENGINE_XML").then(|| "leptris".to_string())
        })
        .unwrap();
    assert_eq!(by_name.engine, "leptris");
    assert_eq!(by_name.implementation, Implementation::C);
    assert_eq!(
        by_name.reason,
        SelectionReason::EnvOverride {
            variable: "MOXML_ENGINE_XML".into(),
            value: "leptris".into(),
        }
    );
    let by_impl = registry
        .select_with("xml", |var| {
            (var == "MOXML_ENGINE_XML").then(|| "rust".to_string())
        })
        .unwrap();
    assert_eq!(by_impl.engine, "reference");
    assert_eq!(by_impl.implementation, Implementation::Rust);

    // Unknown override values and unavailable engines are loud errors.
    let unknown = registry
        .select_with("xml", |_| Some("nope".into()))
        .unwrap_err();
    assert!(matches!(unknown, SelectionError::OverrideUnknown { .. }));
    let unavailable = registry
        .select_with("rdf", |_| Some("reptirs".into()))
        .unwrap_err();
    assert!(matches!(
        unavailable,
        SelectionError::OverrideUnavailable { .. }
    ));
    let blocked = registry.select_with("package", |_| None).unwrap_err();
    assert!(matches!(blocked, SelectionError::Unavailable { .. }));
    assert!(matches!(
        registry.select_with("nonesuch", |_| None).unwrap_err(),
        SelectionError::UnknownFormat { .. }
    ));
}

#[test]
fn env_override_swaps_the_xml_backend_without_api_change() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let xml = b"<root><a>1</a></root>";

    // Default: the Rust reference engine (records source spans).
    std::env::remove_var("MOXML_ENGINE_XML");
    assert_eq!(
        moxml::engine_registry::selected_xml_backend().unwrap(),
        XmlBackend::Reference
    );
    let reference_doc = Document::parse(xml).unwrap();
    assert!(reference_doc.node_span(reference_doc.root()).is_some());
    assert_eq!(reference_doc.to_xml().unwrap(), "<root><a>1</a></root>");
    assert_eq!(engines().selected("xml"), Some("reference"));

    // MOXML_ENGINE_XML=leptris swaps parse and serialize to the C engine.
    {
        let _guard = EnvGuard::set("MOXML_ENGINE_XML", "leptris");
        assert_eq!(
            moxml::engine_registry::selected_xml_backend().unwrap(),
            XmlBackend::Leptris
        );
        let report = engines();
        assert_eq!(report.selected("xml"), Some("leptris"));
        let row = report.formats.iter().find(|r| r.format == "xml").unwrap();
        assert_eq!(row.override_variable.as_deref(), Some("MOXML_ENGINE_XML"));
        assert_eq!(row.override_value.as_deref(), Some("leptris"));
        let leptris_doc = Document::parse(xml).unwrap();
        // The C engine's DOM carries no source offsets: observable proof
        // the backend switched, while the model output is identical.
        assert!(leptris_doc.node_span(leptris_doc.root()).is_none());
        assert_eq!(leptris_doc.to_xml().unwrap(), "<root><a>1</a></root>");
        assert_eq!(
            leptris_doc.element_rows(),
            reference_doc.element_rows(),
            "the two XML engines answer identically"
        );
    }

    // MOXML_ENGINE_XML=rust and =reference both resolve to the Rust engine.
    for value in ["rust", "reference"] {
        let _guard = EnvGuard::set("MOXML_ENGINE_XML", value);
        assert_eq!(
            moxml::engine_registry::selected_xml_backend().unwrap(),
            XmlBackend::Reference
        );
    }

    // An unknown override value fails loudly instead of silently falling
    // back.
    {
        let _guard = EnvGuard::set("MOXML_ENGINE_XML", "nonexistent");
        let error = expect_doc_err(Document::parse(xml));
        assert!(matches!(error, Error::Engine(_)), "got {error:?}");
        assert!(error.to_string().contains("MOXML_ENGINE_XML"));
    }
    std::env::remove_var("MOXML_ENGINE_XML");
}

#[test]
fn limits_propagate_to_the_leptris_engine() {
    // The engine-side REJECT_DOCTYPE flag maps to DoctypeForbidden.
    let policy = ParserPolicy::default();
    let doctype = b"<!DOCTYPE a><a/>";
    assert_eq!(
        expect_doc_err(LeptrisEngine.parse(doctype, &policy)),
        Error::DoctypeForbidden
    );
    assert_eq!(
        expect_doc_err(ReferenceEngine.parse(doctype, &policy)),
        Error::DoctypeForbidden
    );

    // The nesting cap propagates in moxml's element-level accounting.
    let shallow = ParserPolicy {
        max_depth: 2,
        ..ParserPolicy::default()
    };
    assert!(LeptrisEngine.parse(b"<a><b/></a>", &shallow).is_ok());
    assert_eq!(
        expect_doc_err(LeptrisEngine.parse(b"<a><b><c/></b></a>", &shallow)),
        Error::DepthLimit
    );

    // The entity-expansion budget propagates to the engine: a document
    // whose expansion exceeds the policy cap is rejected as EntityLimit.
    let budget = ParserPolicy {
        allow_doctype: true,
        max_entity_expansion: 64,
        ..ParserPolicy::default()
    };
    let bomb = b"<!DOCTYPE a [<!ENTITY e \"01234567890123456789\">]><a>&e;&e;&e;&e;&e;</a>";
    assert_eq!(
        expect_doc_err(LeptrisEngine.parse(bomb, &budget)),
        Error::EntityLimit
    );
    let allowed = ParserPolicy {
        allow_doctype: true,
        ..ParserPolicy::default()
    };
    assert!(LeptrisEngine.parse(bomb, &allowed).is_ok());

    // EngineLimits drives both the policy and the libleptris options.
    let limits = EngineLimits::new()
        .with_max_depth(2)
        .with_max_entity_expansion(64);
    assert_eq!(limits.parser_policy().max_depth, 2);
    let (options, parse_limits) = limits.leptris_options(false);
    assert_eq!(
        options.flags & leptris::parse_flags::REJECT_DOCTYPE,
        leptris::parse_flags::REJECT_DOCTYPE
    );
    assert_eq!(options.max_depth, 1);
    assert_eq!(parse_limits.max_entity_expansion, 64);
}

#[test]
fn typed_engine_error_taxonomy_maps_engine_codes() {
    assert_eq!(engine_error_name("leptris", -2), "parse");
    assert_eq!(engine_error_kind("leptris", -3), EngineErrorKind::XPath);
    assert_eq!(engine_error_name("yeptris", 3), "depth_limit");
    assert_eq!(engine_error_name("yeptris", 9), "schema");
    assert_eq!(engine_error_kind("yeptris", 14), EngineErrorKind::Query);
    assert_eq!(engine_error_name("teptris", 5), "depth_limit");
    assert_eq!(engine_error_kind("teptris", 1), EngineErrorKind::Memory);

    // A real engine error snapshots engine, code, name, kind and position.
    let parse_error = yeptris::json::parse("{\"a\": }").unwrap_err();
    let mapped = EngineError::from_yeptris(&parse_error);
    assert_eq!(mapped.engine, "yeptris");
    assert_eq!(mapped.kind, EngineErrorKind::Parse);
    assert_eq!(mapped.name, "parse");
    assert!(mapped.message.is_some());

    let tomllib_error = match teptris::Document::parse(b"key = [") {
        Ok(_) => panic!("expected a teptris parse failure"),
        Err(error) => error,
    };
    let mapped = EngineError::from_teptris_parse(&tomllib_error);
    assert_eq!(mapped.engine, "teptris");
    assert_eq!(mapped.kind, EngineErrorKind::Parse);
    assert!(mapped.line >= 1);

    let mapped = EngineError::from_leptris(leptris::Error::InvalidArg);
    assert_eq!(mapped.name, "argument");
    assert_eq!(mapped.kind, EngineErrorKind::Argument);
    let doc_error = mapped.into_document_error();
    assert!(matches!(doc_error, Error::Engine(_)));
}
