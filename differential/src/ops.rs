//! Per-surface fuzz operations over raw bytes.
//!
//! These are the operations the `cargo-fuzz` targets in `../fuzz` run
//! (one target per surface) and the regression tests replay over the
//! committed seeds. Nothing here panics on arbitrary input: every
//! engine call returns `Result` and failures are discarded, so a
//! panic or abort is a genuine finding.
//!
//! Two-part surfaces (XPath expression, XSD/RELAX NG schema + document,
//! XSLT stylesheet + document) split their input with a 2-byte
//! big-endian length prefix: `[lo_hi][first part][second part]`. That
//! keeps an exact split stable under mutation and makes seeds
//! straightforward to write.

use std::collections::HashMap;

use moxml::c14n::{
    canonical_digest, canonical_digest_xml, canonicalize, canonicalize_exclusive,
    canonicalize_exclusive_xml, canonicalize_xml, CanonicalizeOptions, ExclusiveOptions,
};
use moxml::c14n_extra::{
    canonicalize_node, canonicalize_subset, canonicalize_with_algorithm,
    canonicalize_xml_with_algorithm, C14nAlgorithm, C14nOptions, SubsetOptions,
};
use moxml::document::LineEnding;
use moxml::document::{
    AttributeWhitespace, Document, Engine, EntityMode, HtmlSerializeOptions, LeptrisEngine,
    ParseConfig, ParserPolicy, QName, ReferenceDecodingOptions, ReferenceEngine, SerializeOptions,
    TextReferenceRecovery,
};
use moxml::xpath::{
    evaluate_with_variables, xpath20_function_expression, XPathEvaluator, XPathVariable,
};

/// Cap for single-document surfaces.
pub const MAX_INPUT: usize = 256 * 1024;
/// Cap per half of a two-part surface.
pub const MAX_PART: usize = 64 * 1024;
/// Cap for XPath expressions.
pub const MAX_EXPR: usize = 4096;

/// The differential and fuzz parse policy: the safe default with a
/// DOCTYPE carrying an internal subset allowed (external entities and
/// external subsets stay refused). This is the closest moxml profile
/// to the oracle engines' default no-network parse.
pub fn parse_policy() -> ParserPolicy {
    ParserPolicy {
        allow_doctype: true,
        ..ParserPolicy::default()
    }
}

/// Splits a two-part input: 2-byte big-endian prefix length, then the
/// first and second parts. Missing bytes yield empty parts.
pub fn split_two(data: &[u8]) -> (&[u8], &[u8]) {
    if data.len() < 2 {
        return (&[], &[]);
    }
    let len = u16::from_be_bytes([data[0], data[1]]) as usize;
    let len = len.min(data.len() - 2);
    (&data[2..2 + len], &data[2 + len..])
}

/// Encodes a two-part input (for seeds and tests).
pub fn join_two(first: &[u8], second: &[u8]) -> Vec<u8> {
    let len = first.len().min(u16::MAX as usize) as u16;
    let mut out = Vec::with_capacity(2 + first.len() + second.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(first);
    out.extend_from_slice(second);
    out
}

/// Parse: strict under the safe default policy and the DOCTYPE-allowed
/// policy, recover mode (`strict: false`, diagnostics + fallback),
/// entity modes (expand / keep / disabled), the Ox text-reference
/// recovery and attribute whitespace options, and the leptris engine.
pub fn parse(data: &[u8]) {
    if data.len() > MAX_INPUT {
        return;
    }
    let allowed = parse_policy();
    let _ = Document::parse(data);
    let _ = Document::parse_with(data, &allowed);
    let _ = LeptrisEngine.parse(data, &allowed);
    let _ = LeptrisEngine.parse(data, &ParserPolicy::default());

    let recover = ParseConfig {
        strict: false,
        ..ParseConfig::default()
    };
    let _ = Document::parse_with_config(data, &recover);
    let recover_doctype = ParseConfig {
        strict: false,
        allow_doctype: true,
        ..ParseConfig::default()
    };
    if let Ok(doc) = Document::parse_with_config(data, &recover_doctype) {
        let _ = doc.to_xml();
        let _ = doc.canonicalize();
    }
    for entity_mode in [EntityMode::Keep, EntityMode::Disabled] {
        let config = ParseConfig {
            allow_doctype: true,
            entity_mode,
            ..ParseConfig::default()
        };
        let _ = Document::parse_with_config(data, &config);
    }
    let keep = ParseConfig {
        allow_doctype: true,
        entity_mode: EntityMode::Keep,
        ..ParseConfig::default()
    };
    if let Ok(doc) = Document::parse_with_config(data, &keep) {
        let _ = doc.to_xml();
        let _ = canonicalize(&doc, &CanonicalizeOptions::default());
    }

    let _ = ReferenceEngine.parse_with_text_recovery(
        data,
        &allowed,
        TextReferenceRecovery::OxLookahead31,
    );
    let _ = ReferenceEngine.parse_with_decoding_options(
        data,
        &allowed,
        ReferenceDecodingOptions {
            text_references: TextReferenceRecovery::OxLookahead31,
            attribute_whitespace: AttributeWhitespace::Preserve,
        },
    );
}

/// Canonicalization: inclusive C14N 1.0 and 1.1, exclusive C14N 1.0,
/// comments kept and dropped, digests, node and subset forms.
pub fn c14n(data: &[u8]) {
    if data.len() > MAX_INPUT {
        return;
    }
    let _ = canonicalize_xml(data, &CanonicalizeOptions::default());
    let _ = canonicalize_xml(data, &CanonicalizeOptions::with_comments());
    let _ = canonical_digest_xml(data, &CanonicalizeOptions::default());
    let _ = canonicalize_exclusive_xml(data, &ExclusiveOptions::default());
    let _ = canonicalize_exclusive_xml(data, &ExclusiveOptions::with_comments());
    let _ = canonicalize_xml_with_algorithm(data, &C14nOptions::default());

    let Ok(doc) = Document::parse_with(data, &parse_policy()) else {
        return;
    };
    let _ = canonicalize(&doc, &CanonicalizeOptions::default());
    let _ = canonicalize(&doc, &CanonicalizeOptions::with_comments());
    let _ = canonical_digest(&doc, &CanonicalizeOptions::default());
    let _ = canonicalize_exclusive(&doc, &ExclusiveOptions::default());
    let _ = canonicalize_exclusive(&doc, &ExclusiveOptions::with_comments());
    for algorithm in [
        C14nAlgorithm::Inclusive10,
        C14nAlgorithm::Inclusive11,
        C14nAlgorithm::Exclusive10,
    ] {
        for with_comments in [false, true] {
            let opts = C14nOptions {
                with_comments,
                algorithm,
                inclusive_namespaces: Vec::new(),
            };
            let _ = canonicalize_with_algorithm(&doc, &opts);
        }
    }
    let _ = canonicalize_node(&doc, doc.root(), &C14nOptions::default());
    let _ = canonicalize_subset(&doc, "//*", &SubsetOptions::default());
    let _ = canonicalize_subset(
        &doc,
        "/*",
        &SubsetOptions {
            with_comments: true,
            algorithm: C14nAlgorithm::Exclusive10,
            inclusive_namespaces: vec!["p".into()],
        },
    );
}

/// XPath 1.0 evaluation (plus the XPath 2.0 function detector),
/// namespaced and variable-bound forms, and prepared evaluation.
pub fn xpath(data: &[u8]) {
    let (xml, expr_bytes) = split_two(data);
    if expr_bytes.len() > MAX_EXPR || xml.len() > MAX_INPUT {
        return;
    }
    let Ok(expression) = std::str::from_utf8(expr_bytes) else {
        return;
    };
    let Ok(doc) = Document::parse_with(xml, &parse_policy()) else {
        return;
    };
    let mut namespaces = HashMap::new();
    namespaces.insert("p".to_string(), "urn:p".to_string());
    namespaces.insert("x".to_string(), "urn:x".to_string());
    namespaces.insert("a".to_string(), "urn:a".to_string());

    let _ = xpath20_function_expression(expression);
    let _ = doc.xpath(expression);
    let _ = doc.xpath_with(expression, &namespaces);
    let _ = doc.xpath_elements(expression, &namespaces);
    let _ = doc.at_xpath(expression, &namespaces);

    let mut variables = HashMap::new();
    variables.insert("v".to_string(), XPathVariable::Number(1.0));
    variables.insert("s".to_string(), XPathVariable::String("v".into()));
    variables.insert("b".to_string(), XPathVariable::Boolean(true));
    let _ = evaluate_with_variables(&doc, None, expression, &namespaces, &variables);
    if let Ok(evaluator) = XPathEvaluator::new(&doc) {
        let _ = evaluator.evaluate(&doc, None, expression, &namespaces, &variables);
        let root = doc.root();
        let _ = evaluator.evaluate(&doc, Some(root), expression, &namespaces, &variables);
    }
}

/// XSD compilation and validation: first part is the schema, second
/// the document to validate.
pub fn xsd(data: &[u8]) {
    let (schema_bytes, doc_bytes) = split_two(data);
    if schema_bytes.len() > MAX_PART || doc_bytes.len() > MAX_PART {
        return;
    }
    let Ok(schema_source) = std::str::from_utf8(schema_bytes) else {
        return;
    };
    let Ok(schema) = moxml::xsd::Schema::compile(schema_source) else {
        return;
    };
    let _ = schema.declarations();
    let _ = schema.version();
    if let Ok(doc) = Document::parse_with(doc_bytes, &parse_policy()) {
        let _ = schema.validate(&doc);
        let _ = schema.structured_errors(&doc);
        let _ = schema.is_valid(&doc);
    }
    if let Ok(doc) = Document::parse(doc_bytes) {
        let _ = schema.valid(&doc);
        let _ = schema.validate(&doc);
    }
    if let Ok(doc_source) = std::str::from_utf8(doc_bytes) {
        let _ = schema.validate_xml(doc_source);
    }
    let _ = schema.simple_valid("xs:int", "42");
}

/// RELAX NG compilation and validation: first part is the schema,
/// second the document.
pub fn relaxng(data: &[u8]) {
    let (schema_bytes, doc_bytes) = split_two(data);
    if schema_bytes.len() > MAX_PART || doc_bytes.len() > MAX_PART {
        return;
    }
    let Ok(schema_source) = std::str::from_utf8(schema_bytes) else {
        return;
    };
    let Ok(schema) = moxml::relaxng::Schema::compile(schema_source) else {
        return;
    };
    let _ = schema.valid_xml(doc_bytes);
    let _ = schema.validate_xml(doc_bytes);
    if let Ok(doc) = Document::parse_with(doc_bytes, &parse_policy()) {
        let _ = schema.validate_errors(&doc);
        let _ = schema.valid(&doc);
        let _ = schema.validate(&doc);
    }
}

/// Serialization: XML forms and options, subtree/fragment serialization,
/// round-trips through parse, and the XML emitter helpers.
pub fn serialize(data: &[u8]) {
    if data.len() > MAX_INPUT {
        return;
    }
    let policy = parse_policy();
    if let Ok(doc) = Document::parse_with(data, &policy) {
        let _ = doc.to_xml();
        let variants = [
            SerializeOptions {
                xml_declaration: true,
                ..SerializeOptions::default()
            },
            SerializeOptions {
                expand_empty: false,
                ..SerializeOptions::default()
            },
            SerializeOptions {
                indent: Some(2),
                ..SerializeOptions::default()
            },
            SerializeOptions {
                indent_text: Some("\t".into()),
                xml_declaration: true,
                line_ending: LineEnding::CrLf,
                expand_empty: false,
                ..SerializeOptions::default()
            },
        ];
        for opts in &variants {
            let _ = doc.to_xml_with(opts);
        }
        let root = doc.root();
        let _ = doc.to_xml_node(root);
        let _ = doc.to_xml_node_with(root, &variants[0]);
        let _ = doc.outer_xml(root);
        let _ = doc.inner_xml(root);
        let _ = doc.element_rows();
        if let Ok(serialized) = doc.to_xml() {
            if let Ok(reparsed) = Document::parse_with(serialized.as_bytes(), &policy) {
                let _ = reparsed.to_xml();
                let _ = reparsed.canonicalize();
                let _ = reparsed.canonicalize_exclusive();
            }
        }
    }
    if let Ok(fragment) = Document::parse_fragment(data) {
        let _ = fragment.to_xml();
        if let Ok(mut container) = Document::with_root(QName::local("root")) {
            let _ = container.append_fragment(&fragment, container.root());
            let _ = container.to_xml();
        }
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = moxml::xml_emitter::escape_text(text);
    let _ = moxml::xml_emitter::escape_attribute(text);
    let _ = moxml::xml_emitter::cdata(text);
    let _ = moxml::xml_emitter::declaration_xml(text, Some(text), Some(text));
    let _ = moxml::xml_emitter::doctype_xml(text, Some(text), Some(text), Some(text));
}

/// HTML5: WHATWG and HTML4 parse lanes, HTML/XHTML serialization,
/// fragment parsing across context elements, and XML face reuse.
pub fn html(data: &[u8]) {
    if data.len() > MAX_INPUT {
        return;
    }
    if let Ok(doc) = Document::parse_html(data) {
        let _ = doc.to_html();
        let _ = doc.to_html_with(&HtmlSerializeOptions {
            indent: Some(2),
            ..HtmlSerializeOptions::default()
        });
        let _ = doc.to_xhtml();
        let _ = doc.to_xml();
        let _ = doc.canonicalize();
        let _ = doc.element_rows();
    }
    if let Ok(doc) = Document::parse_html4(data) {
        let _ = doc.to_html();
        let _ = doc.to_xhtml();
        let _ = doc.to_xml();
    }
    if let Ok(fragment) = Document::parse_html_fragment(data) {
        let _ = fragment.to_html();
    }
    if std::str::from_utf8(data).is_ok() {
        for context in [
            "body", "head", "div", "table", "tbody", "tr", "select", "p", "html", "template",
        ] {
            if let Ok(fragment) = Document::parse_html_fragment_with(data, context) {
                let _ = fragment.to_html();
            }
        }
    }
}

/// XSLT: first part is the stylesheet, second the source document.
pub fn xslt(data: &[u8]) {
    let (style_bytes, doc_bytes) = split_two(data);
    if style_bytes.len() > MAX_PART || doc_bytes.len() > MAX_PART {
        return;
    }
    let Ok(style_source) = std::str::from_utf8(style_bytes) else {
        return;
    };
    let Ok(stylesheet) = moxml::xslt::Stylesheet::compile(style_source) else {
        return;
    };
    let Ok(doc) = Document::parse_with(doc_bytes, &parse_policy()) else {
        return;
    };
    let _ = stylesheet.apply_to_string(&doc);
    let _ = stylesheet.apply_to(&doc);
    let mut params = HashMap::new();
    params.insert("param".to_string(), "1".to_string());
    let _ = stylesheet.apply_to_string_with_params(&doc, &params);
}
