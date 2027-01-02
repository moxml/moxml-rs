//! Custom XPath/XSLT extension functions, transform options, record-window
//! streaming, and the schema-aware capability placeholder.

use std::collections::HashMap;

use moxml::document::{Document, Error};
use moxml::extension::{Arity, ExtensionError, ExtensionFunction, ExtensionFunctions};
use moxml::pipeline::Selector;
use moxml::xpath::{self, XPathEvaluator, XPathValue};
use moxml::xslt::{
    self, RecordStreamError, RecordStreamer, SchemaAwareStylesheet, Stylesheet, TransformOptions,
};

const SHEETS: &str = r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:param name="label" select="'default'"/>
  <xsl:template match="/">
    <out label="{$label}">
      <direct><xsl:value-of select="shout(//item)"/></direct>
      <variable><xsl:variable name="upper" select="shout(//item)"/><xsl:value-of select="$upper"/></variable>
      <pair><xsl:value-of select="pair(//item, 'world')"/></pair>
      <conditional><xsl:if test="flag(//item, 'hello')">yes</xsl:if></conditional>
    </out>
  </xsl:template>
</xsl:stylesheet>"#;

fn demo_functions() -> ExtensionFunctions {
    ExtensionFunctions::new()
        .with(
            ExtensionFunction::new("shout", |args: &[String]| {
                Ok(args.first().map(|s| s.to_uppercase()).unwrap_or_default())
            })
            .with_arity(Arity::exact(1)),
        )
        .with(
            ExtensionFunction::new("pair", |args: &[String]| {
                Ok(format!("{}:{}", args[0], args[1]))
            })
            .with_arity(Arity::exact(2)),
        )
        .with(
            ExtensionFunction::new("flag", |args: &[String]| {
                Ok(if args[0] == args[1] { "1" } else { "" }.to_string())
            })
            .with_arity(Arity::range(2, 2)),
        )
}

#[test]
fn extension_functions_are_callable_from_value_of_and_select() {
    let sheet = Stylesheet::compile(SHEETS).unwrap();
    let doc = Document::parse(b"<root><item>hello</item></root>").unwrap();
    let options = TransformOptions::new()
        .with_param("label", "run")
        .with_functions(&demo_functions());
    let output = sheet.apply_to_string_with_options(&doc, &options).unwrap();
    assert!(output.contains("label=\"run\""), "{output}");
    assert!(output.contains("<direct>HELLO</direct>"), "{output}");
    assert!(output.contains("<variable>HELLO</variable>"), "{output}");
    assert!(output.contains("<pair>hello:world</pair>"), "{output}");
    assert!(
        output.contains("<conditional>yes</conditional>"),
        "{output}"
    );

    // The same functions through the Document-returning face.
    let transformed = sheet.apply_to_with_options(&doc, &options).unwrap();
    assert_eq!(transformed.node_name(transformed.root()).unwrap(), "out");
}

#[test]
fn convenience_apply_with_functions_matches_options_form() {
    let sheet = Stylesheet::compile(SHEETS).unwrap();
    let doc = Document::parse(b"<root><item>hello</item></root>").unwrap();
    let functions = demo_functions();
    let options_output = sheet
        .apply_to_string_with_options(&doc, &TransformOptions::new().with_functions(&functions))
        .unwrap();
    let convenience = sheet
        .apply_to_string_with_functions(&doc, &functions)
        .unwrap();
    assert_eq!(options_output, convenience);
    assert!(convenience.contains("HELLO"));
    let document = sheet.apply_with_functions(&doc, &functions).unwrap();
    assert_eq!(document.node_name(document.root()).unwrap(), "out");
}

#[test]
fn callbacks_receive_stringified_arguments() {
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Vec<String>>::new()));
    let sink = seen.clone();
    let sheet = Stylesheet::compile(
        r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
          <xsl:template match="/"><out><xsl:value-of select="observe(//item, 42, true())"/></out></xsl:template>
        </xsl:stylesheet>"#,
    )
    .unwrap();
    let doc = Document::parse(b"<root><item>a</item><item>b</item></root>").unwrap();
    let functions = ExtensionFunctions::new().with(
        ExtensionFunction::new("observe", move |args: &[String]| {
            sink.lock().unwrap().push(args.to_vec());
            Ok(format!("{}|{}|{}", args[0], args[1], args[2]))
        })
        .with_arity(Arity::exact(3)),
    );
    let output = sheet
        .apply_to_string_with_functions(&doc, &functions)
        .unwrap();
    // A node-set argument arrives as its string value (first node).
    assert!(output.contains("<out>a|42|true</out>"), "{output}");
    assert_eq!(
        *seen.lock().unwrap(),
        vec![vec!["a".to_string(), "42".to_string(), "true".to_string()]]
    );
}

#[test]
fn registrations_do_not_leak_across_transforms_or_documents() {
    let sheet = Stylesheet::compile(
        r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
          <xsl:template match="/"><out><xsl:value-of select="secret(//item)"/></out></xsl:template>
        </xsl:stylesheet>"#,
    )
    .unwrap();
    let doc = Document::parse(b"<root><item>x</item></root>").unwrap();
    let functions = ExtensionFunctions::new().with(ExtensionFunction::new("secret", |_| {
        Ok("classified".to_string())
    }));

    let first = sheet
        .apply_to_string_with_functions(&doc, &functions)
        .unwrap();
    assert!(first.contains("<out>classified</out>"), "{first}");

    // The next transform on the same stylesheet and document has no
    // registration: the function is unknown.
    let err = sheet.apply_to_string(&doc).unwrap_err();
    assert!(matches!(err, Error::Xslt(_)), "{err}");
    assert!(err.to_string().contains("secret"), "{err}");

    // A different document with the same functions is independent.
    let other = Document::parse(b"<root><item>y</item></root>").unwrap();
    let second = sheet
        .apply_to_string_with_functions(&other, &functions)
        .unwrap();
    assert!(second.contains("<out>classified</out>"), "{second}");

    // XPath: functions are scoped to the one call as well.
    let value = doc
        .xpath_with_functions("secret(//item)", &HashMap::new(), &functions)
        .unwrap();
    assert_eq!(value, XPathValue::String("classified".into()));
    let err = doc.xpath("secret(//item)").unwrap_err();
    assert!(matches!(err, Error::XPath(_)), "{err}");
}

#[test]
fn xpath_evaluator_keeps_functions_for_its_lifetime_and_clears_errors() {
    let doc = Document::parse(b"<root><item>hello</item></root>").unwrap();
    let functions = ExtensionFunctions::new().with(
        ExtensionFunction::new("maybe", |args: &[String]| {
            if args[0] == "bad" {
                Err(ExtensionError::new("rejected input"))
            } else {
                Ok(args[0].to_uppercase())
            }
        })
        .with_arity(Arity::exact(1)),
    );
    let evaluator = XPathEvaluator::new_with_functions(&doc, &functions).unwrap();
    let namespaces = HashMap::new();
    let variables = HashMap::new();
    assert_eq!(
        evaluator
            .evaluate(&doc, None, "maybe('ok')", &namespaces, &variables)
            .unwrap(),
        XPathValue::String("OK".into())
    );
    let err = evaluator
        .evaluate(&doc, None, "maybe('bad')", &namespaces, &variables)
        .unwrap_err();
    assert!(err.to_string().contains("rejected input"), "{err}");

    // A later failure for another reason must not report the stale
    // callback error.
    let err = evaluator
        .evaluate(&doc, None, "unknown-fn()", &namespaces, &variables)
        .unwrap_err();
    assert!(!err.to_string().contains("rejected input"), "{err}");
    assert!(err.to_string().contains("unknown-fn"), "{err}");

    // Variadic evaluate_with_functions on a node context still works.
    let value = xpath::evaluate_with_functions(
        &doc,
        Some(doc.root()),
        "maybe(//item)",
        &namespaces,
        &variables,
        &functions,
    )
    .unwrap();
    assert_eq!(value, XPathValue::String("HELLO".into()));
}

#[test]
fn arity_mismatch_is_an_error_naming_the_function() {
    let sheet = Stylesheet::compile(
        r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
          <xsl:template match="/"><out><xsl:value-of select="shout('a', 'b')"/></out></xsl:template>
        </xsl:stylesheet>"#,
    )
    .unwrap();
    let doc = Document::parse(b"<root/>").unwrap();
    let functions = ExtensionFunctions::new().with(
        ExtensionFunction::new("shout", |args: &[String]| Ok(args.concat()))
            .with_arity(Arity::exact(1)),
    );
    let err = sheet
        .apply_to_string_with_functions(&doc, &functions)
        .unwrap_err();
    let text = err.to_string();
    assert!(text.contains("extension function `shout`"), "{text}");
    assert!(text.contains("expects exactly 1 argument, got 2"), "{text}");
}

#[test]
fn callback_errors_propagate_to_the_transform_error() {
    let sheet = Stylesheet::compile(
        r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
          <xsl:template match="/"><out><xsl:value-of select="sabotage(//item)"/></out></xsl:template>
        </xsl:stylesheet>"#,
    )
    .unwrap();
    let doc = Document::parse(b"<root><item>x</item></root>").unwrap();
    let functions = ExtensionFunctions::new().with(ExtensionFunction::new("sabotage", |_| {
        Err(ExtensionError::new("disk is on fire"))
    }));
    let err = sheet
        .apply_to_string_with_functions(&doc, &functions)
        .unwrap_err();
    assert!(err.to_string().contains("disk is on fire"), "{err}");
    assert!(err.to_string().contains("sabotage"), "{err}");

    // The same on the XPath face.
    let err = doc
        .xpath_with_functions("sabotage(//item)", &HashMap::new(), &functions)
        .unwrap_err();
    assert!(err.to_string().contains("disk is on fire"), "{err}");
}

#[test]
fn callback_panic_is_contained_and_surfaces_as_error() {
    let sheet = Stylesheet::compile(
        r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
          <xsl:template match="/"><out><xsl:value-of select="explode(//item)"/></out></xsl:template>
        </xsl:stylesheet>"#,
    )
    .unwrap();
    let doc = Document::parse(b"<root><item>x</item></root>").unwrap();
    let functions = ExtensionFunctions::new().with(ExtensionFunction::new(
        "explode",
        |_| -> Result<String, ExtensionError> { panic!("callback exploded") },
    ));
    let err = sheet
        .apply_to_string_with_functions(&doc, &functions)
        .unwrap_err();
    let text = err.to_string();
    assert!(text.contains("explode"), "{text}");
    assert!(text.contains("callback exploded"), "{text}");
}

#[test]
fn collisions_and_invalid_declarations_are_rejected_at_registration() {
    let sheet = Stylesheet::compile(
        r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
          <xsl:template match="/"><out><xsl:value-of select="count(//*)"/></out></xsl:template>
        </xsl:stylesheet>"#,
    )
    .unwrap();
    let doc = Document::parse(b"<root><a/></root>").unwrap();

    let colliding =
        ExtensionFunctions::new().with(ExtensionFunction::new("count", |_| Ok("nope".into())));
    let err = sheet
        .apply_to_string_with_functions(&doc, &colliding)
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("collides with a standard XPath 1.0 function"),
        "{err}"
    );

    let invalid_name =
        ExtensionFunctions::new().with(ExtensionFunction::new("bad name", |_| Ok(String::new())));
    let err = sheet
        .apply_to_string_with_functions(&doc, &invalid_name)
        .unwrap_err();
    assert!(
        err.to_string().contains("invalid extension function name"),
        "{err}"
    );

    let bad_arity = ExtensionFunctions::new()
        .with(ExtensionFunction::new("f", |_| Ok(String::new())).with_arity(Arity::exact(33)));
    let err = sheet
        .apply_to_string_with_functions(&doc, &bad_arity)
        .unwrap_err();
    assert!(
        err.to_string().contains("exceeds the engine maximum"),
        "{err}"
    );
}

#[test]
fn xpath_function_in_compiled_select_expression_works_without_unsafe() {
    let doc = Document::parse(b"<root><n>2</n><n>3</n></root>").unwrap();
    let functions = ExtensionFunctions::new().with(
        ExtensionFunction::new("sum-string", |args: &[String]| {
            let total: i64 = args.iter().map(|s| s.parse::<i64>().unwrap_or(0)).sum();
            Ok(total.to_string())
        })
        .with_arity(Arity::range(1, 4)),
    );
    let value = doc
        .xpath_with_functions("sum-string(2, 3, 4)", &HashMap::new(), &functions)
        .unwrap();
    assert_eq!(value, XPathValue::String("9".into()));
    assert_eq!(value.to_string_value(), "9");
}

const RECORD_SHEET: &str = r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:template match="/">
    <item><xsl:value-of select="/*/@id"/>:<xsl:value-of select="shout(/*/name)"/></item>
  </xsl:template>
</xsl:stylesheet>"#;

fn record_functions() -> ExtensionFunctions {
    ExtensionFunctions::new().with(
        ExtensionFunction::new("shout", |args: &[String]| {
            Ok(args.first().map(|s| s.to_uppercase()).unwrap_or_default())
        })
        .with_arity(Arity::exact(1)),
    )
}

#[test]
fn record_streamer_transforms_each_record_with_bounded_state() {
    let sheet = Stylesheet::compile(RECORD_SHEET).unwrap();
    let xml = b"<feed><record id=\"1\"><name>a</name></record><record id=\"2\"><name>b</name></record></feed>";
    let selector = Selector::parse("//record").unwrap();
    let streamer = RecordStreamer::new(&sheet, selector)
        .with_separator("\n")
        .with_functions(&record_functions());
    let mut output = Vec::new();
    let result = streamer.run(&xml[..], &mut output).unwrap();
    let text = String::from_utf8(output).unwrap();
    assert_eq!(result.records, 2);
    assert_eq!(result.bytes_in, xml.len() as u64);
    assert_eq!(result.bytes_written, text.len() as u64);
    assert!(result.largest_record_bytes > 0);
    assert!(text.contains("<item>1:A</item>"), "{text}");
    assert!(text.contains("<item>2:B</item>"), "{text}");
    assert!(!text.contains("<?xml"), "{text}");
    assert_eq!(text.matches("<item>").count(), 2);
    assert!(text.contains("</item>\n<item>"), "{text}");

    // The stylesheet convenience runs with defaults (no functions).
    let plain = Stylesheet::compile(
        r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
          <xsl:template match="/"><item><xsl:value-of select="/*/@id"/></item></xsl:template>
        </xsl:stylesheet>"#,
    )
    .unwrap();
    let mut output = Vec::new();
    let result = plain
        .stream_records(&xml[..], Selector::parse("//record").unwrap(), &mut output)
        .unwrap();
    assert_eq!(result.records, 2);
    let text = String::from_utf8(output).unwrap();
    assert!(text.contains("<item>1</item>"), "{text}");
    assert!(text.contains("<item>2</item>"), "{text}");
}

#[test]
fn record_streamer_injects_inherited_namespaces_and_callbacks() {
    let sheet = Stylesheet::compile(
        r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
            xmlns:f="urn:feed" exclude-result-prefixes="f">
          <xsl:template match="/"><out><xsl:value-of select="shout(/*/f:name)"/></out></xsl:template>
        </xsl:stylesheet>"#,
    )
    .unwrap();
    let xml = b"<f:feed xmlns:f=\"urn:feed\"><f:record><f:name>alpha</f:name></f:record></f:feed>";
    let selector = Selector::parse("//record").unwrap();
    let mut output = Vec::new();
    RecordStreamer::new(&sheet, selector)
        .with_functions(&record_functions())
        .run(&xml[..], &mut output)
        .unwrap();
    let text = String::from_utf8(output).unwrap();
    assert!(text.contains(">ALPHA</out>"), "{text}");
}

#[test]
fn record_streamer_enforces_max_record_bytes() {
    let sheet = Stylesheet::compile(
        r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
          <xsl:template match="/"><item/></xsl:template>
        </xsl:stylesheet>"#,
    )
    .unwrap();
    let xml = b"<feed><record><name>a very long record name</name></record></feed>";
    let selector = Selector::parse("//record").unwrap();
    let mut output = Vec::new();
    let err = RecordStreamer::new(&sheet, selector)
        .with_max_record_bytes(8)
        .run(&xml[..], &mut output)
        .unwrap_err();
    assert!(
        matches!(err, RecordStreamError::BufferLimit { .. }),
        "{err}"
    );
}

#[test]
fn capabilities_report_schema_aware_and_streaming_faces() {
    let caps = xslt::capabilities();
    assert!(xslt::supported());
    assert!(caps.transform);
    assert!(caps.extension_functions);
    assert!(caps.typed_extension_functions);
    assert!(caps.result_documents);
    assert!(caps.result_streaming);
    assert!(caps.record_window_streaming);
    assert!(caps.schema_aware);
    assert!(caps.streaming_mode);
    assert!(xslt::schema_aware_supported());
    // An inline schema compiles through the schema-aware lane and
    // validates a source document.
    let schema = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:element name="r" type="xs:integer"/></xs:schema>"#;
    let sheet = SchemaAwareStylesheet::compile(schema, "<xsl:stylesheet version=\"3.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:template match=\"/\"><out/></xsl:template></xsl:stylesheet>").unwrap();
    assert!(sheet.is_schema_aware());
    let valid = moxml::document::Document::parse(b"<r>1</r>").unwrap();
    sheet.validate_source(&valid).unwrap();
    let invalid = moxml::document::Document::parse(b"<r>x</r>").unwrap();
    assert!(sheet.validate_source(&invalid).is_err());
}
