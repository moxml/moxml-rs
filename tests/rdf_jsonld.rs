//! RDF dataset model and JSON-LD processor face (moxml-rs#108): the
//! model slices that work without the `reptirs` engine, plus the
//! explicit tracked blockers on the parser/processor entry points.

use moxml::jsonld::{self, DocumentLoaderPolicy, JsonLdError, JsonLdVersion, ProcessorOptions};
use moxml::rdf::{self, Dataset, Literal, Quad, RdfError, RdfSyntax, Term, TextDirection, Triple};

#[test]
fn rdf_dataset_model_covers_rdf12_terms_quads_and_named_graphs() {
    let s = Term::iri("https://example.org/s");
    let p = Term::iri("https://example.org/p");
    let o = Term::iri("https://example.org/o");
    let triple = Triple::new(s.clone(), p.clone(), o.clone());

    // Default graph quad.
    let mut dataset = Dataset::new();
    assert!(dataset.is_empty());
    dataset.insert(Quad::triple(triple.clone()));

    // Named graph quad.
    let graph = Term::iri("https://example.org/g");
    dataset.insert(Quad::in_graph(triple.clone(), graph.clone()));

    // RDF 1.2 triple term (reification term) as an object.
    let triple_term = Term::triple(triple.clone());
    assert!(triple_term.is_triple_term());
    dataset.insert(Quad::triple(Triple::new(
        Term::iri("https://example.org/r"),
        Term::iri("https://example.org/says"),
        triple_term.clone(),
    )));

    // RDF 1.2 directional language-tagged string.
    let directional = Literal::with_direction("مرحبا", "ar", TextDirection::Rtl);
    assert_eq!(directional.language.as_deref(), Some("ar"));
    assert_eq!(directional.direction, Some(TextDirection::Rtl));
    assert_eq!(TextDirection::Rtl.as_str(), "rtl");
    let lang = Literal::with_language("hello", "en");
    assert_eq!(lang.direction, None);
    let typed = Literal::with_datatype("42", "http://www.w3.org/2001/XMLSchema#integer");
    assert_eq!(typed.language, None);

    assert_eq!(dataset.len(), 3);
    assert_eq!(dataset.default_graph().count(), 2);
    assert_eq!(dataset.graph(&graph).count(), 1);
    let names = dataset.graph_names();
    assert_eq!(names, vec![&graph]);
    assert_eq!(dataset.quads()[1].as_triple(), triple);

    let from_quads = Dataset::from_quads(dataset.quads().iter().cloned());
    assert_eq!(from_quads, dataset);
}

#[test]
fn rdf_face_reports_its_tracked_engine_blocker() {
    assert!(!rdf::supported());
    let capability = rdf::capability();
    assert_eq!(capability.face, "rdf");
    assert_eq!(capability.engine, "reptirs");
    assert!(!capability.supported);
    assert!(capability.blockers.contains(&"leptris/reptirs#1"));
    assert!(capability.blockers.contains(&"leptris/reptirs#2"));

    let error = rdf::parse(RdfSyntax::NQuads, b"<a> <b> <c> .").unwrap_err();
    match &error {
        RdfError::EngineUnavailable(capability) => {
            assert_eq!(capability.face, "rdf");
            assert!(capability.blockers.contains(&"leptris/reptirs#2"));
        }
        other => panic!("expected EngineUnavailable, got {other:?}"),
    }
    assert!(error.to_string().contains("reptirs"));

    let dataset = Dataset::new();
    let error = rdf::serialize(&dataset, RdfSyntax::Turtle).unwrap_err();
    assert!(matches!(error, RdfError::EngineUnavailable(_)));

    assert_eq!(RdfSyntax::parse("n-quads"), Some(RdfSyntax::NQuads));
    assert_eq!(RdfSyntax::parse("N-Triples"), Some(RdfSyntax::NTriples));
    assert_eq!(RdfSyntax::parse("ttl"), Some(RdfSyntax::Turtle));
    assert_eq!(RdfSyntax::parse("trig"), Some(RdfSyntax::TriG));
    assert_eq!(RdfSyntax::parse("rdf-xml"), Some(RdfSyntax::RdfXml));
    assert_eq!(RdfSyntax::parse("nope"), None);
    assert_eq!(RdfSyntax::NQuads.as_str(), "n-quads");
    let error = rdf::parse_named("nope", b"").unwrap_err();
    assert!(matches!(error, RdfError::UnknownSyntax(_)));
}

#[test]
fn jsonld_processor_policy_defaults_to_no_network() {
    assert!(!jsonld::supported());
    let capability = jsonld::capability();
    assert_eq!(capability.face, "jsonld");
    assert_eq!(capability.engine, "reptirs");
    assert!(capability.blockers.contains(&"leptris/reptirs#2"));

    let options = ProcessorOptions::new();
    assert_eq!(options.version, JsonLdVersion::V1_1);
    assert!(!options.loader.allow_network);
    assert_eq!(options.loader.max_documents, Some(64));
    assert_eq!(options.loader.max_depth, Some(128));

    // The document-loader policy hook refuses remote fetches by default.
    let refused = options
        .loader
        .check_fetch("https://example.org/context.jsonld")
        .unwrap_err();
    assert!(matches!(
        refused,
        JsonLdError::NetworkFetchRefused { ref iri } if iri.contains("context.jsonld")
    ));
    let permissive = DocumentLoaderPolicy::no_network()
        .with_network(true)
        .with_base_iri("https://example.org/");
    assert!(permissive
        .check_fetch("https://example.org/context.jsonld")
        .is_ok());
    assert_eq!(permissive.base_iri.as_deref(), Some("https://example.org/"));

    // Processor entry points report the tracked blocker loudly.
    let v12 = ProcessorOptions::new()
        .with_version(JsonLdVersion::V1_2)
        .with_loader(permissive);
    assert_eq!(v12.version.as_str(), "1.2");
    let error = jsonld::expand(r#"{"@id":"https://example.org/x"}"#, &v12).unwrap_err();
    match &error {
        JsonLdError::EngineUnavailable(capability) => {
            assert_eq!(capability.face, "jsonld");
            assert!(capability.blockers.contains(&"leptris/reptirs#2"));
        }
        other => panic!("expected EngineUnavailable, got {other:?}"),
    }
    assert!(error.to_string().contains("reptirs"));
    let error = jsonld::to_rdf("{}", &v12).unwrap_err();
    assert!(matches!(error, JsonLdError::EngineUnavailable(_)));

    let limits = DocumentLoaderPolicy::no_network()
        .with_max_documents(8)
        .with_max_depth(16);
    assert_eq!(limits.max_documents, Some(8));
    assert_eq!(limits.max_depth, Some(16));
}
