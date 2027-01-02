//! Typed transform-scoped XSLT extension functions
//! (`leptris_xslt_register_function_ex`): typed arguments and returns,
//! node-set/sequence arguments, focus/`current()`, namespace URI
//! resolution, per-transform state, and `xsl:try`-catchable failures.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use moxml::document::{Document, Error};
use moxml::extension::{
    Arity, ExtensionError, FunctionArgKind, FunctionNodeKind, FunctionValue,
    TypedExtensionFunction, TypedExtensionFunctions,
};
use moxml::pipeline::Selector;
use moxml::xslt::{self, RecordStreamer, Stylesheet, TransformOptions};

const EXT: &str = "urn:moxml:test:ext";

fn sheet(body: &str) -> String {
    format!(
        r#"<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:my="{EXT}" exclude-result-prefixes="my" version="3.0">{body}</xsl:stylesheet>"#
    )
}

#[test]
fn typed_functions_run_from_select_predicate_avt_and_report_available() {
    let style = Stylesheet::compile(&sheet(
        r#"<xsl:template match="/"><out sum="{my:double(21)}">
          <direct><xsl:value-of select="my:double(count(//item))"/></direct>
          <big><xsl:for-each select="//item[my:is-big(.)]"><x><xsl:value-of select="."/></x></xsl:for-each></big>
          <available><xsl:value-of select="function-available('my:double')"/></available>
        </out></xsl:template>"#,
    ))
    .unwrap();
    let doc = Document::parse(b"<r><item>1</item><item>5</item><item>2</item></r>").unwrap();
    let options = TransformOptions::new()
        .with_typed_function(TypedExtensionFunction::new(EXT, "double", |call| {
            let n = call.arg_number(0).unwrap_or(f64::NAN);
            Ok(FunctionValue::number(n * 2.0))
        }))
        .with_typed_function(TypedExtensionFunction::new(EXT, "is-big", |call| {
            let n: f64 = call
                .arg_string(0)
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(0.0);
            Ok(FunctionValue::boolean(n >= 3.0))
        }));
    let out = style.apply_to_string_with_options(&doc, &options).unwrap();
    assert!(out.contains("sum=\"42\""), "{out}");
    assert!(out.contains("<direct>6</direct>"), "{out}");
    assert!(out.contains("<x>5</x>"), "{out}");
    assert!(!out.contains("<x>1</x>"), "{out}");
    assert!(out.contains("<available>true</available>"), "{out}");
}

#[test]
fn namespace_resolution_uses_uri_not_prefix() {
    let style = Stylesheet::compile(
        r#"<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
             xmlns:a="urn:one" xmlns:b="urn:one" xmlns:c="urn:two" exclude-result-prefixes="a b c">
             <xsl:template match="/"><out>
               <xsl:value-of select="a:f(2)"/>|<xsl:value-of select="b:f(3)"/>|<xsl:value-of select="c:f(4)"/>|<xsl:value-of select="f(5)"/>
             </out></xsl:template></xsl:stylesheet>"#,
    )
    .unwrap();
    let doc = Document::parse(b"<r/>").unwrap();
    let functions = TypedExtensionFunctions::new()
        .with(TypedExtensionFunction::new("urn:one", "f", |call| {
            Ok(FunctionValue::string(format!(
                "one:{}",
                call.arg_number(0).unwrap_or(0.0)
            )))
        }))
        .with(TypedExtensionFunction::new("urn:two", "f", |call| {
            Ok(FunctionValue::string(format!(
                "two:{}",
                call.arg_number(0).unwrap_or(0.0)
            )))
        }))
        .with(TypedExtensionFunction::unqualified("f", |call| {
            Ok(FunctionValue::string(format!(
                "plain:{}",
                call.arg_number(0).unwrap_or(0.0)
            )))
        }));
    let out = style
        .apply_to_string_with_typed_functions(&doc, &functions)
        .unwrap();
    assert!(
        out.contains("one:2|one:3|two:4|plain:5"),
        "expanded-name resolution: {out}"
    );
}

#[test]
fn typed_args_node_sets_focus_current_and_namespace_uri() {
    let seen = Arc::new(Mutex::new(Vec::<(String, String, f64, f64)>::new()));
    let seen_probe = Arc::clone(&seen);
    let style = Stylesheet::compile(&sheet(
        r#"<xsl:template match="/"><out>
          <xsl:value-of select="my:describe(42, true(), 'txt', //item)"/>
          <xsl:for-each select="//item[my:pick()]"><hit><xsl:value-of select="."/></hit></xsl:for-each>
        </out></xsl:template>"#,
    ))
    .unwrap();
    let doc = Document::parse(b"<r><item>1</item><item>2</item></r>").unwrap();
    let describe = TypedExtensionFunction::new(EXT, "describe", |call| {
        assert_eq!(call.arg_count(), 4);
        assert_eq!(call.arg_kind(0), FunctionArgKind::Number);
        assert_eq!(call.arg_number(0), Some(42.0));
        assert_eq!(call.arg_kind(1), FunctionArgKind::Boolean);
        assert_eq!(call.arg_boolean(1), Some(true));
        assert_eq!(call.arg_kind(2), FunctionArgKind::String);
        assert_eq!(call.arg_string(2), Some("txt"));
        assert_eq!(call.arg_item_count(2), 1);
        assert_eq!(call.arg_item_string(2, 0), Some("txt"));
        assert_eq!(call.arg_kind(3), FunctionArgKind::NodeSet);
        assert_eq!(call.arg_node_count(3), 2);
        let nodes = call.arg_nodes(3);
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].kind(), FunctionNodeKind::Element);
        assert_eq!(nodes[0].name().as_deref(), Some("item"));
        assert_eq!(nodes[0].text().as_deref(), Some("1"));
        assert_eq!(nodes[1].text().as_deref(), Some("2"));
        assert_eq!(call.arg_type_name(0), None);
        assert_eq!(call.namespace_uri("my"), Some(EXT));
        assert_eq!(
            call.namespace_uri("xsl"),
            Some("http://www.w3.org/1999/XSL/Transform")
        );
        assert_eq!(call.namespace_uri("no-such-prefix"), None);
        Ok(FunctionValue::string("args-ok"))
    });
    let pick = TypedExtensionFunction::new(EXT, "pick", move |call| {
        let context = call.context_node().expect("context node");
        let current = call.current_node().expect("current node");
        assert_eq!(context.kind(), FunctionNodeKind::Element);
        assert_eq!(context.name().as_deref(), Some("item"));
        assert_eq!(current.kind(), FunctionNodeKind::Document);
        // The template's current() node is the document node here; in
        // a predicate it is not the candidate item.
        let current_name = current.name().unwrap_or_default();
        assert!(current_name.is_empty());
        let position = call.context_position();
        let size = call.context_size();
        seen_probe.lock().unwrap().push((
            context.name().unwrap_or_default(),
            current_name.clone(),
            position,
            size,
        ));
        assert_eq!(size, 2.0);
        assert!(position == 1.0 || position == 2.0, "position {position}");
        Ok(FunctionValue::boolean(true))
    });
    let options = TransformOptions::new()
        .with_typed_function(describe)
        .with_typed_function(pick);
    let out = style.apply_to_string_with_options(&doc, &options).unwrap();
    assert!(
        out.contains("<out>args-ok<hit>1</hit><hit>2</hit></out>"),
        "{out}"
    );
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].0, "item");
    assert_eq!(seen[1].0, "item");
    assert_eq!(seen[0].2, 1.0);
    assert_eq!(seen[1].2, 2.0);
}

#[test]
fn current_node_is_distinct_from_predicate_context_node() {
    let names = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let names_cb = Arc::clone(&names);
    let style = Stylesheet::compile(&sheet(
        r#"<xsl:template match="group">
          <g><xsl:for-each select="item[my:pick()]"><xsl:value-of select="."/></xsl:for-each></g>
        </xsl:template>"#,
    ))
    .unwrap();
    let doc = Document::parse(b"<root><group><item>a</item><item>b</item></group></root>").unwrap();
    let pick = TypedExtensionFunction::new(EXT, "pick", move |call| {
        let context = call.context_node().expect("context");
        let current = call.current_node().expect("current");
        let pair = (
            context.name().unwrap_or_default(),
            current.name().unwrap_or_default(),
        );
        names_cb.lock().unwrap().push(pair);
        Ok(FunctionValue::boolean(true))
    });
    let out = style
        .apply_to_string_with_typed_functions(&doc, &TypedExtensionFunctions::new().with(pick))
        .unwrap();
    assert!(out.contains("<g>ab</g>"), "{out}");
    let names = names.lock().unwrap();
    assert_eq!(*names, vec![("item".to_string(), "group".to_string()); 2]);
}

#[test]
fn cast_arguments_expose_the_atomic_type_name() {
    let style = Stylesheet::compile(&sheet(
        r#"<xsl:template match="/"><out><xsl:value-of select="my:typed(1.5 cast as xs:decimal)"/>:<xsl:value-of select="my:typed(xs:date('2020-01-02'))"/></out></xsl:template>"#,
    ))
    .unwrap();
    let doc = Document::parse(b"<r/>").unwrap();
    let seen = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
    let seen_cb = Arc::clone(&seen);
    let typed = TypedExtensionFunction::new(EXT, "typed", move |call| {
        seen_cb
            .lock()
            .unwrap()
            .push(call.arg_type_name(0).map(str::to_string));
        Ok(FunctionValue::string(
            call.arg_string(0).unwrap_or_default(),
        ))
    });
    let out = style
        .apply_to_string_with_typed_functions(&doc, &TypedExtensionFunctions::new().with(typed))
        .unwrap();
    assert!(out.contains("<out>1.5:2020-01-02</out>"), "{out}");
    let seen = seen.lock().unwrap();
    assert_eq!(
        *seen,
        vec![Some("xs:decimal".to_string()), Some("xs:date".to_string()),]
    );
}

#[test]
fn node_set_results_are_returned_to_xpath() {
    let style = Stylesheet::compile(&sheet(
        r#"<xsl:template match="/"><out>
          <xsl:value-of select="count(my:first(//item))"/>:<xsl:value-of select="my:first(//item)"/>
        </out></xsl:template>"#,
    ))
    .unwrap();
    let doc = Document::parse(b"<r><item>a</item><item>b</item></r>").unwrap();
    let first = TypedExtensionFunction::new(EXT, "first", |call| {
        let nodes = call.arg_nodes(0);
        Ok(FunctionValue::nodes(nodes.into_iter().take(1).collect()))
    });
    let out = style
        .apply_to_string_with_typed_functions(&doc, &TypedExtensionFunctions::new().with(first))
        .unwrap();
    assert!(out.contains("<out>1:a</out>"), "{out}");
}

#[test]
fn sequence_arguments_arrive_through_the_engine_with_counts_and_string_value() {
    // libleptris 1.10.40 represents an XSLT literal sequence argument as
    // a node-set carrier of opaque atomic nodes: the item/node count and
    // the XPath string value are available, and each carrier node is
    // reported as `FunctionNodeKind::Other` (per-item `arg_item_string`
    // is populated only for engine `\x03SEQ` carriers).
    let style = Stylesheet::compile(&sheet(
        r#"<xsl:template match="/"><out>
          <xsl:value-of select="my:count-seq(('a', 'b', 'c'))"/>
        </out></xsl:template>"#,
    ))
    .unwrap();
    let doc = Document::parse(b"<r/>").unwrap();
    let count_seq = TypedExtensionFunction::new(EXT, "count-seq", |call| {
        assert_eq!(call.arg_kind(0), FunctionArgKind::NodeSet);
        assert_eq!(call.arg_item_count(0), 3);
        assert_eq!(call.arg_node_count(0), 3);
        assert_eq!(call.arg_string(0), Some("a"));
        let nodes = call.arg_nodes(0);
        assert_eq!(nodes.len(), 3);
        assert!(nodes
            .iter()
            .all(|node| node.kind() == FunctionNodeKind::Other));
        Ok(FunctionValue::number(call.arg_item_count(0) as f64))
    });
    let out = style
        .apply_to_string_with_typed_functions(&doc, &TypedExtensionFunctions::new().with(count_seq))
        .unwrap();
    assert!(out.contains("<out>3</out>"), "{out}");
}

#[test]
fn typed_returns_number_boolean_string_and_empty() {
    let style = Stylesheet::compile(&sheet(
        r#"<xsl:template match="/"><out>
          <num><xsl:value-of select="my:num() + 1"/></num>
          <bool><xsl:if test="my:flag()">yes</xsl:if></bool>
          <str><xsl:value-of select="my:str()"/></str>
          <empty>|<xsl:value-of select="my:empty()"/>|</empty>
        </out></xsl:template>"#,
    ))
    .unwrap();
    let doc = Document::parse(b"<r/>").unwrap();
    let functions = TypedExtensionFunctions::new()
        .with(TypedExtensionFunction::new(EXT, "num", |_| {
            Ok(FunctionValue::number(41.0))
        }))
        .with(TypedExtensionFunction::new(EXT, "flag", |_| {
            Ok(FunctionValue::boolean(true))
        }))
        .with(TypedExtensionFunction::new(EXT, "str", |_| {
            Ok(FunctionValue::string("hi"))
        }))
        .with(TypedExtensionFunction::new(EXT, "empty", |_| {
            Ok(FunctionValue::empty())
        }));
    let out = style
        .apply_to_string_with_typed_functions(&doc, &functions)
        .unwrap();
    assert!(out.contains("<num>42</num>"), "{out}");
    assert!(out.contains("<bool>yes</bool>"), "{out}");
    assert!(out.contains("<str>hi</str>"), "{out}");
    assert!(out.contains("<empty>||</empty>"), "{out}");
}

#[test]
fn per_transform_state_resets_and_drops_after_each_transform() {
    struct Counter {
        n: u64,
        drops: Arc<AtomicUsize>,
    }
    impl Drop for Counter {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    let drops = Arc::new(AtomicUsize::new(0));
    let drops_init = Arc::clone(&drops);
    let style = Stylesheet::compile(&sheet(
        r#"<xsl:template match="/"><out>
          <xsl:value-of select="my:next()"/>-<xsl:value-of select="my:next()"/>
        </out></xsl:template>"#,
    ))
    .unwrap();
    let next = TypedExtensionFunction::with_state(
        EXT,
        "next",
        move || Counter {
            n: 0,
            drops: Arc::clone(&drops_init),
        },
        |_call, state: &mut Counter| {
            state.n += 1;
            Ok(FunctionValue::number(state.n as f64))
        },
    );
    let functions = TypedExtensionFunctions::new().with(next);
    let doc = Document::parse(b"<r/>").unwrap();
    let first = style
        .apply_to_string_with_typed_functions(&doc, &functions)
        .unwrap();
    assert!(first.contains("<out>1-2</out>"), "{first}");
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    let second = style
        .apply_to_string_with_typed_functions(&doc, &functions)
        .unwrap();
    assert!(second.contains("<out>1-2</out>"), "{second}");
    assert_eq!(drops.load(Ordering::SeqCst), 2);
    drop(style);
    assert_eq!(drops.load(Ordering::SeqCst), 2);
}

#[test]
fn callback_errors_and_arity_mismatches_are_xsl_try_catchable() {
    let failing = Stylesheet::compile(&sheet(
        r#"<xsl:template match="/"><out><xsl:value-of select="my:boom()"/></out></xsl:template>"#,
    ))
    .unwrap();
    let boom = TypedExtensionFunction::new(EXT, "boom", |_| {
        Err(ExtensionError::with_code("FOER0000", "disk is on fire"))
    });
    let doc = Document::parse(b"<r/>").unwrap();
    let err = failing
        .apply_to_string_with_typed_functions(
            &doc,
            &TypedExtensionFunctions::new().with(boom.clone()),
        )
        .unwrap_err();
    assert!(matches!(err, Error::Xslt(_)), "{err}");
    let text = err.to_string();
    assert!(text.contains("disk is on fire"), "{text}");
    assert!(text.contains("boom"), "{text}");

    let caught = Stylesheet::compile(&sheet(
        r#"<xsl:template match="/"><out><xsl:try>
          <xsl:value-of select="my:boom()"/>
          <xsl:catch><caught><xsl:value-of select="$err:description"/></caught></xsl:catch>
        </xsl:try></out></xsl:template>"#,
    ))
    .unwrap();
    let out = caught
        .apply_to_string_with_typed_functions(&doc, &TypedExtensionFunctions::new().with(boom))
        .unwrap();
    assert!(out.contains("<caught>"), "{out}");
    assert!(out.contains("disk is on fire"), "{out}");

    let arity_sheet = Stylesheet::compile(&sheet(
        r#"<xsl:template match="/"><out><xsl:value-of select="my:one('a', 'b')"/></out></xsl:template>"#,
    ))
    .unwrap();
    let one = TypedExtensionFunction::new(EXT, "one", |_| Ok(FunctionValue::empty()))
        .with_arity(Arity::exact(1));
    let err = arity_sheet
        .apply_to_string_with_typed_functions(&doc, &TypedExtensionFunctions::new().with(one))
        .unwrap_err();
    let text = err.to_string();
    assert!(text.contains("extension function"), "{text}");
    assert!(text.contains("one"), "{text}");
    assert!(text.contains("expects exactly 1 argument, got 2"), "{text}");
}

#[test]
fn panicking_callback_is_contained_and_named() {
    let style = Stylesheet::compile(&sheet(
        r#"<xsl:template match="/"><out><xsl:value-of select="my:explode()"/></out></xsl:template>"#,
    ))
    .unwrap();
    let doc = Document::parse(b"<r/>").unwrap();
    fn panicking_callback<'a>(
        _call: &'a moxml::extension::FunctionCall,
    ) -> Result<FunctionValue<'a>, ExtensionError> {
        panic!("callback exploded")
    }
    let explode = TypedExtensionFunction::new(EXT, "explode", panicking_callback);
    let err = style
        .apply_to_string_with_typed_functions(&doc, &TypedExtensionFunctions::new().with(explode))
        .unwrap_err();
    let text = err.to_string();
    assert!(text.contains("explode"), "{text}");
    assert!(text.contains("callback exploded"), "{text}");
}

#[test]
fn typed_registrations_are_scoped_to_one_transform_and_replace_in_place() {
    let style = Stylesheet::compile(&sheet(
        r#"<xsl:template match="/"><out><xsl:value-of select="my:f(2)"/></out></xsl:template>"#,
    ))
    .unwrap();
    let doc = Document::parse(b"<r/>").unwrap();
    let first = TypedExtensionFunctions::new()
        .with(TypedExtensionFunction::new(EXT, "f", |call| {
            Ok(FunctionValue::number(
                call.arg_number(0).unwrap_or(0.0) * 2.0,
            ))
        }))
        .with(TypedExtensionFunction::new(EXT, "f", |call| {
            Ok(FunctionValue::number(
                call.arg_number(0).unwrap_or(0.0) * 10.0,
            ))
        }));
    assert_eq!(first.len(), 1);
    let out = style
        .apply_to_string_with_typed_functions(&doc, &first)
        .unwrap();
    assert!(out.contains("<out>20</out>"), "{out}");

    // The next transform has no registration: the function is unknown.
    let err = style.apply_to_string(&doc).unwrap_err();
    assert!(err.to_string().contains("f"), "{err}");
}

#[test]
fn invalid_declarations_are_rejected_before_the_transform_runs() {
    let style =
        Stylesheet::compile(&sheet(r#"<xsl:template match="/"><out/></xsl:template>"#)).unwrap();
    let doc = Document::parse(b"<r/>").unwrap();
    let invalid_name =
        TypedExtensionFunctions::new().with(TypedExtensionFunction::new(EXT, "bad name", |_| {
            Ok(FunctionValue::empty())
        }));
    let err = style
        .apply_to_string_with_typed_functions(&doc, &invalid_name)
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("invalid extension function local name"),
        "{err}"
    );

    let bad_arity = TypedExtensionFunctions::new().with(
        TypedExtensionFunction::new(EXT, "f", |_| Ok(FunctionValue::empty()))
            .with_arity(Arity::exact(33)),
    );
    let err = style
        .apply_to_string_with_typed_functions(&doc, &bad_arity)
        .unwrap_err();
    assert!(
        err.to_string().contains("exceeds the engine maximum"),
        "{err}"
    );

    let colliding = TypedExtensionFunctions::new()
        .with(TypedExtensionFunction::unqualified("count", |_| {
            Ok(FunctionValue::empty())
        }));
    let err = style
        .apply_to_string_with_typed_functions(&doc, &colliding)
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("collides with a standard XPath 1.0 function"),
        "{err}"
    );
}

#[test]
fn record_streamer_forwards_typed_functions() {
    let sheet = r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
        xmlns:my="urn:stream" exclude-result-prefixes="my">
        <xsl:template match="/"><item><xsl:value-of select="my:shout(/*/name)"/></item></xsl:template>
      </xsl:stylesheet>"#;
    let style = Stylesheet::compile(sheet).unwrap();
    let xml = b"<feed><record><name>a</name></record><record><name>b</name></record></feed>";
    let shout = TypedExtensionFunction::new("urn:stream", "shout", |call| {
        Ok(FunctionValue::string(
            call.arg_string(0).unwrap_or_default().to_uppercase(),
        ))
    });
    let mut output = Vec::new();
    let result = RecordStreamer::new(&style, Selector::parse("//record").unwrap())
        .with_typed_function(shout)
        .run(&xml[..], &mut output)
        .unwrap();
    assert_eq!(result.records, 2);
    let text = String::from_utf8(output).unwrap();
    assert!(text.contains("<item>A</item>"), "{text}");
    assert!(text.contains("<item>B</item>"), "{text}");
}

#[test]
fn capabilities_report_typed_functions_and_documents() {
    let caps = xslt::capabilities();
    assert!(caps.typed_extension_functions);
    assert!(caps.result_documents);
    // Typed functions work through the Document-returning convenience.
    let style = Stylesheet::compile(&sheet(
        r#"<xsl:template match="/"><out><xsl:value-of select="my:f()"/></out></xsl:template>"#,
    ))
    .unwrap();
    let doc = Document::parse(b"<r/>").unwrap();
    let functions =
        TypedExtensionFunctions::new().with(TypedExtensionFunction::new(EXT, "f", |_| {
            Ok(FunctionValue::string("ok"))
        }));
    let result = style.apply_with_typed_functions(&doc, &functions).unwrap();
    assert_eq!(result.node_name(result.root()).unwrap(), "out");
    assert_eq!(result.text(result.root()).unwrap(), "ok");
}

#[test]
fn extension_error_code_accessor_is_exposed() {
    let err = ExtensionError::with_code("XPTY0004", "bad type");
    assert_eq!(err.code(), Some("XPTY0004"));
    assert_eq!(err.message(), "bad type");
    assert_eq!(ExtensionError::new("plain").code(), None);
    let mut params = HashMap::new();
    params.insert("x", "y");
    assert_eq!(params.len(), 1);
}
