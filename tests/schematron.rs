//! Native ISO/IEC 19757-3 Schematron validation (moxml-rs#883).

use std::fs;
use std::path::PathBuf;

use moxml::document::Document;
use moxml::schematron::{
    FindingKind, QueryBinding, SchematronSchema, ValidateOptions, ValidationSummary,
};

const NS: &str = "http://purl.oclc.org/dsdl/schematron";

fn schema(xml: &str) -> SchematronSchema {
    SchematronSchema::parse(xml.as_bytes()).unwrap()
}

fn schema_wrapped(body: &str) -> SchematronSchema {
    let xml = format!(r#"<sch:schema xmlns:sch="{NS}">{body}</sch:schema>"#);
    schema(&xml)
}

#[test]
fn assert_failure_carries_structured_finding() {
    let sch = schema(&format!(
        r#"<sch:schema xmlns:sch="{NS}">
             <sch:title>Root rules</sch:title>
             <sch:pattern id="root-pattern">
               <sch:title>Document root</sch:title>
               <sch:rule context="/" id="root-rule">
                 <sch:assert id="root-version" test="root/@version = '1'"
                             role="error" flag="fatal">Root requires version 1</sch:assert>
               </sch:rule>
             </sch:pattern>
           </sch:schema>"#
    ));
    let findings = sch.validate_xml(b"<root/>").unwrap();
    assert_eq!(findings.len(), 1);
    let finding = &findings[0];
    assert_eq!(finding.kind, FindingKind::Assert);
    assert!(finding.is_assert());
    assert!(!finding.is_report());
    assert_eq!(finding.pattern_id.as_deref(), Some("root-pattern"));
    assert_eq!(finding.pattern_title.as_deref(), Some("Document root"));
    assert_eq!(finding.rule_id.as_deref(), Some("root-rule"));
    assert_eq!(finding.rule_context, "/");
    assert_eq!(finding.assertion_id.as_deref(), Some("root-version"));
    assert_eq!(finding.role.as_deref(), Some("error"));
    assert_eq!(finding.flag.as_deref(), Some("fatal"));
    assert_eq!(finding.test, "root/@version = '1'");
    assert_eq!(finding.message, "Root requires version 1");
    assert_eq!(finding.location.path, "/");
    assert_eq!(finding.location.span, None);

    // Valid document produces no findings and is valid.
    let valid = Document::parse(b"<root version=\"1\"/>").unwrap();
    assert!(sch.validate(&valid).unwrap().is_empty());
    assert!(sch.is_valid(&valid).unwrap());
    let summary = sch.check(&valid).unwrap();
    assert_eq!(
        summary,
        ValidationSummary {
            valid: true,
            failed_assertions: 0,
            reports: 0,
            total: 0,
        }
    );

    let summary = sch.check_xml(b"<root/>").unwrap();
    assert!(!summary.valid);
    assert!(!summary.is_valid());
    assert_eq!(summary.failed_assertions, 1);
    assert_eq!(summary.reports, 0);
    assert_eq!(summary.total, 1);
}

#[test]
fn report_fires_when_test_is_true_and_does_not_invalidate() {
    let sch = schema_wrapped(
        r#"<sch:pattern id="reports">
             <sch:rule context="item">
               <sch:report id="ok-item" test="@ok = 'yes'">item <sch:value-of select="@id"/> is ok</sch:report>
             </sch:rule>
           </sch:pattern>"#,
    );
    let findings = sch
        .validate_xml(b"<root><item id=\"a\" ok=\"yes\"/><item id=\"b\" ok=\"no\"/></root>")
        .unwrap();
    assert_eq!(findings.len(), 1);
    let finding = &findings[0];
    assert_eq!(finding.kind, FindingKind::Report);
    assert!(finding.is_report());
    assert_eq!(finding.assertion_id.as_deref(), Some("ok-item"));
    assert_eq!(finding.message, "item a is ok");
    assert_eq!(finding.location.path, "/root[1]/item[1]");

    // Reports are informational: no failed assert means still valid.
    let summary = ValidationSummary::from_findings(&findings);
    assert!(summary.valid);
    assert_eq!(summary.reports, 1);
    assert_eq!(summary.failed_assertions, 0);
    assert_eq!(summary.total, 1);
    assert!(sch
        .is_valid_xml(b"<root><item id=\"a\" ok=\"yes\"/></root>")
        .unwrap());
}

#[test]
fn multiple_patterns_all_run_and_findings_keep_pattern_order() {
    let sch = schema_wrapped(
        r#"<sch:pattern id="needs-id">
             <sch:rule context="item">
               <sch:assert id="id-required" test="@id">missing id</sch:assert>
             </sch:rule>
           </sch:pattern>
           <sch:pattern id="needs-name">
             <sch:rule context="item">
               <sch:assert id="name-required" test="@name">missing name</sch:assert>
             </sch:rule>
           </sch:pattern>"#,
    );
    let findings = sch.validate_xml(b"<root><item/></root>").unwrap();
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].pattern_id.as_deref(), Some("needs-id"));
    assert_eq!(findings[0].assertion_id.as_deref(), Some("id-required"));
    assert_eq!(findings[1].pattern_id.as_deref(), Some("needs-name"));
    assert_eq!(findings[1].assertion_id.as_deref(), Some("name-required"));
    assert_eq!(
        sch.check_xml(b"<root><item/></root>")
            .unwrap()
            .failed_assertions,
        2
    );
}

#[test]
fn first_matching_rule_wins_per_pattern_per_node() {
    let sch = schema_wrapped(
        r#"<sch:pattern id="ordered">
             <sch:rule context="element">
               <sch:assert id="element-ok" test="true()"/>
             </sch:rule>
             <sch:rule context="*">
               <sch:assert id="everything-else" test="false()">not element</sch:assert>
             </sch:rule>
           </sch:pattern>"#,
    );
    // The root element matches both rules; only the first fires.
    assert!(sch.validate_xml(b"<element/>").unwrap().is_empty());
    let findings = sch
        .validate_xml(b"<root><element/><other/></root>")
        .unwrap();
    let paths: Vec<&str> = findings.iter().map(|f| f.location.path.as_str()).collect();
    assert_eq!(paths, ["/root[1]", "/root[1]/other[1]"]);
    assert!(findings
        .iter()
        .all(|f| f.assertion_id.as_deref() == Some("everything-else")));

    // Overlap inside one pattern: a node matching rule 1 never reaches rule 2.
    let sch = schema_wrapped(
        r#"<sch:pattern>
             <sch:rule context="item[@id]">
               <sch:assert id="has-id" test="true()"/>
             </sch:rule>
             <sch:rule context="item">
               <sch:assert id="needs-id" test="false()">missing id</sch:assert>
             </sch:rule>
           </sch:pattern>"#,
    );
    let findings = sch
        .validate_xml(b"<root><item id=\"a\"/><item/></root>")
        .unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].assertion_id.as_deref(), Some("needs-id"));
    assert_eq!(findings[0].location.path, "/root[1]/item[2]");
}

#[test]
fn let_variables_at_rule_scope_and_uniqueness_count() {
    let sch = schema_wrapped(
        r#"<sch:pattern id="ids">
             <sch:rule context="item">
               <sch:let name="id" value="@id"/>
               <sch:assert id="unique-id" test="count(//*[@id = $id]) = 1">
                 duplicate id <sch:value-of select="$id"/> at <sch:name/>
               </sch:assert>
             </sch:rule>
           </sch:pattern>"#,
    );
    let findings = sch
        .validate_xml(b"<root><item id=\"a\"/><item id=\"b\"/><item id=\"a\"/></root>")
        .unwrap();
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].location.path, "/root[1]/item[1]");
    assert_eq!(findings[1].location.path, "/root[1]/item[3]");
    for finding in &findings {
        assert_eq!(finding.assertion_id.as_deref(), Some("unique-id"));
        assert_eq!(finding.message, "duplicate id a at item");
    }
    assert!(sch
        .validate_xml(b"<root><item id=\"a\"/><item id=\"b\"/></root>")
        .unwrap()
        .is_empty());
}

#[test]
fn let_variable_scopes_shadow_and_propagate_like_iso_2016() {
    let sch = schema(&format!(
        r#"<sch:schema xmlns:sch="{NS}">
             <sch:let name="limit" value="2"/>
             <sch:let name="greeting" value="'hi'"/>
             <sch:pattern id="scoped">
               <sch:let name="limit" value="1"/>
               <sch:rule context="item">
                 <sch:assert id="at-most-limit" test="count(../item) &lt;= $limit"/>
               </sch:rule>
             </sch:pattern>
             <sch:pattern id="global-visible">
               <sch:rule context="/">
                 <sch:assert id="sees-global" test="$limit = 2 and $greeting = 'hi'"/>
               </sch:rule>
             </sch:pattern>
           </sch:schema>"#
    ));
    let findings = sch.validate_xml(b"<root><item/><item/></root>").unwrap();
    // The pattern-scoped `limit` shadows the schema variable inside the
    // first pattern only (2 > 1), and does not leak into the second one.
    assert_eq!(findings.len(), 2);
    assert!(findings
        .iter()
        .all(|f| f.assertion_id.as_deref() == Some("at-most-limit")));

    // A pattern variable with a new name is visible to later patterns.
    let sch = schema_wrapped(
        r#"<sch:pattern id="defines">
             <sch:let name="newvar" value="'ok'"/>
             <sch:rule context="/">
               <sch:assert test="true()"/>
             </sch:rule>
           </sch:pattern>
           <sch:pattern id="uses">
             <sch:rule context="/">
               <sch:assert id="sees-pattern-var" test="$newvar = 'ok'"/>
             </sch:rule>
           </sch:pattern>"#,
    );
    assert!(sch.validate_xml(b"<root/>").unwrap().is_empty());

    // Rule variables can use schema variables and shadow outer names.
    let sch = schema_wrapped(
        r#"<sch:let name="global-var" value="1"/>
           <sch:let name="shadow" value="'outer'"/>
           <sch:pattern>
             <sch:rule context="item">
               <sch:let name="rule-var" value="$global-var + 1"/>
               <sch:let name="shadow" value="'inner'"/>
               <sch:assert id="rule-let" test="$rule-var = 2 and $shadow = 'inner'"/>
             </sch:rule>
           </sch:pattern>"#,
    );
    assert!(sch
        .validate_xml(b"<root><item/></root>")
        .unwrap()
        .is_empty());

    // A node-set let value is bound to its string value.
    let sch = schema_wrapped(
        r#"<sch:pattern>
             <sch:rule context="item">
               <sch:let name="kind" value="@kind"/>
               <sch:assert id="kind-check" test="$kind = 'x'">kind is <sch:value-of select="$kind"/></sch:assert>
             </sch:rule>
           </sch:pattern>"#,
    );
    let findings = sch
        .validate_xml(b"<root><item kind=\"y\"/></root>")
        .unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].message, "kind is y");
}

#[test]
fn namespaces_declared_with_ns_and_on_schema_root() {
    let sch = schema(&format!(
        r#"<sch:schema xmlns:sch="{NS}">
             <sch:ns prefix="p" uri="urn:example:p"/>
             <sch:pattern id="ns-pattern">
               <sch:rule context="p:item">
                 <sch:assert id="kind" test="@p:kind = 'ok'">
                   p:kind must be ok, got <sch:value-of select="@p:kind"/>
                 </sch:assert>
               </sch:rule>
             </sch:pattern>
           </sch:schema>"#
    ));
    let findings = sch
        .validate_xml(
            br#"<p:root xmlns:p="urn:example:p"><p:item p:kind="bad"/><p:item p:kind="ok"/></p:root>"#,
        )
        .unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].message, "p:kind must be ok, got bad");
    assert_eq!(findings[0].location.path, "/p:root[1]/p:item[1]");

    // The prefix may also come from the schema document's own xmlns
    // declaration (no sch:ns element).
    let sch = schema(&format!(
        r#"<sch:schema xmlns:sch="{NS}" xmlns:p="urn:example:p">
             <sch:pattern>
               <sch:rule context="p:item">
                 <sch:assert id="prefixed" test="@p:kind = 'ok'"/>
               </sch:rule>
             </sch:pattern>
           </sch:schema>"#
    ));
    assert_eq!(
        sch.validate_xml(br#"<p:root xmlns:p="urn:example:p"><p:item p:kind="bad"/></p:root>"#)
            .unwrap()
            .len(),
        1
    );

    // Default Schematron namespace and an arbitrary prefix are both accepted.
    let default_ns = schema(&format!(
        r#"<schema xmlns="{NS}">
             <pattern><rule context="item"><assert id="a" test="@id"/></rule></pattern>
           </schema>"#
    ));
    assert_eq!(
        default_ns
            .validate_xml(b"<root><item/></root>")
            .unwrap()
            .len(),
        1
    );
    let alt_prefix = schema(&format!(
        r#"<s:schema xmlns:s="{NS}">
             <s:pattern><s:rule context="item"><s:assert id="a" test="@id"/></s:rule></s:pattern>
           </s:schema>"#
    ));
    assert_eq!(
        alt_prefix
            .validate_xml(b"<root><item/></root>")
            .unwrap()
            .len(),
        1
    );
    assert!(!default_ns
        .namespaces()
        .values()
        .any(|u| u == "urn:example:p"));
}

#[test]
fn phases_default_phase_selection_and_phase_lets() {
    let sch = schema(&format!(
        r#"<sch:schema xmlns:sch="{NS}" defaultPhase="minimal">
             <sch:phase id="minimal">
               <sch:active pattern="p-pass"/>
             </sch:phase>
             <sch:phase id="full">
               <sch:let name="mode" value="'strict'"/>
               <sch:active pattern="p-pass"/>
               <sch:active pattern="p-fail"/>
             </sch:phase>
             <sch:pattern id="p-pass">
               <sch:rule context="*"><sch:assert test="true()"/></sch:rule>
             </sch:pattern>
             <sch:pattern id="p-fail">
               <sch:rule context="*"><sch:assert id="must-fail" test="false()">nope</sch:assert></sch:rule>
             </sch:pattern>
           </sch:schema>"#
    ));
    assert_eq!(sch.default_phase(), Some("minimal"));
    assert_eq!(sch.phases().len(), 2);
    assert_eq!(sch.phases()[1].id, "full");
    assert_eq!(sch.phases()[1].active_patterns, ["p-pass", "p-fail"]);
    assert_eq!(sch.phases()[1].let_count, 1);

    // No explicit phase: defaultPhase (`minimal`) applies.
    assert!(sch.validate_xml(b"<root/>").unwrap().is_empty());
    assert!(sch
        .validate_with_options(
            &Document::parse(b"<root/>").unwrap(),
            &ValidateOptions::new()
        )
        .unwrap()
        .is_empty());

    // Explicit phase `full` activates p-fail.
    let findings = sch
        .validate_with_options(
            &Document::parse(b"<root/>").unwrap(),
            &ValidateOptions::with_phase("full"),
        )
        .unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].assertion_id.as_deref(), Some("must-fail"));

    // #DEFAULT resolves to defaultPhase; #ALL activates every pattern.
    let opts = ValidateOptions {
        phase: Some("#DEFAULT".into()),
    };
    assert!(sch
        .validate_with_options(&Document::parse(b"<root/>").unwrap(), &opts)
        .unwrap()
        .is_empty());
    let opts = ValidateOptions {
        phase: Some("#ALL".into()),
    };
    let findings = sch
        .validate_with_options(&Document::parse(b"<root/>").unwrap(), &opts)
        .unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].assertion_id.as_deref(), Some("must-fail"));

    // Unknown phase is an error.
    let err = sch
        .validate_with_options(
            &Document::parse(b"<root/>").unwrap(),
            &ValidateOptions::with_phase("missing"),
        )
        .unwrap_err();
    assert!(format!("{err}").contains("unknown Schematron phase 'missing'"));

    // A phase let shadows the schema let and is visible in rule contexts.
    let sch = schema(&format!(
        r#"<sch:schema xmlns:sch="{NS}">
             <sch:let name="foo" value="0"/>
             <sch:phase id="phase">
               <sch:let name="foo" value="1"/>
               <sch:active pattern="p"/>
             </sch:phase>
             <sch:pattern id="p">
               <sch:rule context="/"><sch:assert id="phase-let" test="$foo = 1"/></sch:rule>
             </sch:pattern>
           </sch:schema>"#
    ));
    assert!(sch
        .validate_with_options(
            &Document::parse(b"<root/>").unwrap(),
            &ValidateOptions::with_phase("phase")
        )
        .unwrap()
        .is_empty());
    // Without the phase the schema variable (0) is in scope, so the same
    // rule fails.
    let findings = sch.validate_xml(b"<root/>").unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].assertion_id.as_deref(), Some("phase-let"));
}

#[test]
fn pattern_active_attribute_controls_execution() {
    let sch = schema_wrapped(
        r#"<sch:pattern id="off" active="false">
             <sch:rule context="*"><sch:assert test="false()">never</sch:assert></sch:rule>
           </sch:pattern>
           <sch:pattern id="on" active="true">
             <sch:rule context="*"><sch:assert id="always" test="false()">always</sch:assert></sch:rule>
           </sch:pattern>
           <sch:phase id="only-other">
             <sch:active pattern="other"/>
           </sch:phase>
           <sch:pattern id="other">
             <sch:rule context="*"><sch:assert test="true()"/></sch:rule>
           </sch:pattern>"#,
    );
    let infos = sch.patterns();
    assert_eq!(infos.len(), 3);
    assert_eq!(infos[0].active, Some(false));
    assert_eq!(infos[1].active, Some(true));

    let findings = sch.validate_xml(b"<root/>").unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].pattern_id.as_deref(), Some("on"));

    // active="true" keeps the pattern active even in a phase that does not
    // list it; active="false" never runs.
    let findings = sch
        .validate_with_options(
            &Document::parse(b"<root/>").unwrap(),
            &ValidateOptions::with_phase("only-other"),
        )
        .unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].pattern_id.as_deref(), Some("on"));
}

#[test]
fn abstract_pattern_is_instantiated_with_params() {
    let sch = schema(&format!(
        r#"<sch:schema xmlns:sch="{NS}">
             <sch:pattern abstract="true" id="abstract-pattern">
               <sch:rule context="$target">
                 <sch:assert id="param-assert" test="$placeholder = 0">expected 0 for <sch:name/></sch:assert>
               </sch:rule>
             </sch:pattern>
             <sch:pattern is-a="abstract-pattern" id="instance">
               <sch:param name="target" value="element"/>
               <sch:param name="placeholder" value="1"/>
             </sch:pattern>
           </sch:schema>"#
    ));
    assert_eq!(sch.patterns().len(), 1);
    let info = &sch.patterns()[0];
    assert_eq!(info.id.as_deref(), Some("instance"));
    assert_eq!(info.is_a.as_deref(), Some("abstract-pattern"));
    assert_eq!(info.rule_count, 1);

    let findings = sch.validate_xml(b"<root><element/></root>").unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].pattern_id.as_deref(), Some("instance"));
    assert_eq!(findings[0].rule_context, "element");
    assert_eq!(findings[0].test, "1 = 0");
    assert_eq!(findings[0].message, "expected 0 for element");
    assert_eq!(findings[0].location.path, "/root[1]/element[1]");

    // Params also substitute inside message text and value-of selects.
    let sch = schema(&format!(
        r#"<sch:schema xmlns:sch="{NS}">
             <sch:pattern abstract="true" id="abs">
               <sch:rule context="$ctx">
                 <sch:assert test="$cond">bad <sch:value-of select="$attr"/></sch:assert>
               </sch:rule>
             </sch:pattern>
             <sch:pattern is-a="abs">
               <sch:param name="ctx" value="item"/>
               <sch:param name="cond" value="@id = 'x'"/>
               <sch:param name="attr" value="@id"/>
             </sch:pattern>
           </sch:schema>"#
    ));
    let findings = sch.validate_xml(b"<root><item id=\"y\"/></root>").unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].message, "bad y");
}

#[test]
fn abstract_rule_extends_merges_lets_and_assertions() {
    let sch = schema_wrapped(
        r#"<sch:pattern id="p">
             <sch:rule abstract="true" id="check-ok">
               <sch:let name="expected" value="'yes'"/>
               <sch:assert id="ok-check" test="@ok = $expected">@ok must be yes, got <sch:value-of select="@ok"/></sch:assert>
             </sch:rule>
             <sch:rule abstract="true" id="check-id">
               <sch:assert id="id-check" test="@id">missing id</sch:assert>
             </sch:rule>
             <sch:rule context="item">
               <sch:extends rule="check-ok"/>
               <sch:extends rule="check-id"/>
             </sch:rule>
           </sch:pattern>"#,
    );
    // Both extended rules fire in order, and the extended rule's let is in
    // scope for its assertion.
    let findings = sch
        .validate_xml(b"<root><item ok=\"no\"/><item ok=\"yes\" id=\"1\"/></root>")
        .unwrap();
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].assertion_id.as_deref(), Some("ok-check"));
    assert_eq!(findings[0].message, "@ok must be yes, got no");
    assert_eq!(findings[0].location.path, "/root[1]/item[1]");
    assert_eq!(findings[1].assertion_id.as_deref(), Some("id-check"));
    assert_eq!(findings[1].location.path, "/root[1]/item[1]");

    // A rule can combine its own assertions with an extended rule.
    let sch = schema_wrapped(
        r#"<sch:pattern>
             <sch:rule abstract="true" id="base">
               <sch:assert id="base" test="@id"/>
             </sch:rule>
             <sch:rule context="item">
               <sch:extends rule="base"/>
               <sch:assert id="own" test="@kind"/>
             </sch:rule>
           </sch:pattern>"#,
    );
    let findings = sch.validate_xml(b"<root><item/></root>").unwrap();
    assert_eq!(
        findings
            .iter()
            .map(|f| f.assertion_id.as_deref().unwrap())
            .collect::<Vec<_>>(),
        ["base", "own"]
    );

    // Recursive extends (an abstract rule extending another) works.
    let sch = schema_wrapped(
        r#"<sch:pattern>
             <sch:rule abstract="true" id="outer">
               <sch:extends rule="inner"/>
               <sch:assert id="outer-assert" test="@id"/>
             </sch:rule>
             <sch:rule abstract="true" id="inner">
               <sch:assert id="inner-assert" test="@name"/>
             </sch:rule>
             <sch:rule context="item">
               <sch:extends rule="outer"/>
             </sch:rule>
           </sch:pattern>"#,
    );
    let findings = sch.validate_xml(b"<root><item/></root>").unwrap();
    assert_eq!(
        findings
            .iter()
            .map(|f| f.assertion_id.as_deref().unwrap())
            .collect::<Vec<_>>(),
        ["inner-assert", "outer-assert"]
    );

    // Extending a rule from another pattern is an error.
    let err = SchematronSchema::parse(
        format!(
            r#"<sch:schema xmlns:sch="{NS}">
                 <sch:pattern>
                   <sch:rule abstract="true" id="abstract-rule"><sch:report test="self::element"/></sch:rule>
                 </sch:pattern>
                 <sch:pattern>
                   <sch:rule context="element"><sch:extends rule="abstract-rule"/></sch:rule>
                 </sch:pattern>
               </sch:schema>"#
        )
        .as_bytes(),
    )
    .unwrap_err();
    assert!(format!("{err}").contains("unknown abstract rule 'abstract-rule'"));

    // Extends cycles are errors.
    let err = SchematronSchema::parse(
        format!(
            r#"<sch:schema xmlns:sch="{NS}">
                 <sch:pattern>
                   <sch:rule abstract="true" id="a"><sch:extends rule="b"/></sch:rule>
                   <sch:rule abstract="true" id="b"><sch:extends rule="a"/></sch:rule>
                   <sch:rule context="item"><sch:extends rule="a"/></sch:rule>
                 </sch:pattern>
               </sch:schema>"#
        )
        .as_bytes(),
    )
    .unwrap_err();
    assert!(format!("{err}").contains("recursive sch:extends cycle"));
}

#[test]
fn message_expands_name_value_of_and_flattened_markup() {
    let sch = schema_wrapped(
        r#"<sch:pattern>
             <sch:rule context="item">
               <sch:assert id="msg" test="false()">Bad <sch:emph><sch:name/></sch:emph> id <sch:value-of select="@id"/> (<sch:name path="@id"/>) text <sch:value-of select="."/>!</sch:assert>
             </sch:rule>
           </sch:pattern>"#,
    );
    let findings = sch
        .validate_xml(b"<root><item id=\"x\">T</item></root>")
        .unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].message, "Bad item id x (x) text T!");

    // Surrounding indentation and `<span>`/`<dir>` markup are flattened,
    // and an empty message is allowed.
    let sch = schema_wrapped(
        r#"<sch:pattern>
             <sch:rule context="item">
               <sch:assert id="multiline" test="false()">
                 Missing <sch:span><sch:dir>value</sch:dir></sch:span>
               </sch:assert>
               <sch:assert id="empty" test="false()"/>
             </sch:rule>
           </sch:pattern>"#,
    );
    let findings = sch.validate_xml(b"<root><item/></root>").unwrap();
    assert_eq!(findings.len(), 2);
    assert_eq!(
        findings
            .iter()
            .find(|f| f.assertion_id.as_deref() == Some("multiline"))
            .unwrap()
            .message,
        "Missing value"
    );
    assert_eq!(
        findings
            .iter()
            .find(|f| f.assertion_id.as_deref() == Some("empty"))
            .unwrap()
            .message,
        ""
    );
}

#[test]
fn query_binding_accepts_xpath1_family_and_refuses_xpath2() {
    for binding in [
        None,
        Some("xslt"),
        Some("xslt1"),
        Some("xpath"),
        Some("xpath1"),
    ] {
        let attr = binding
            .map(|b| format!(" queryBinding=\"{b}\""))
            .unwrap_or_default();
        let sch = schema(&format!(
            r#"<sch:schema xmlns:sch="{NS}"{attr}>
                 <sch:pattern><sch:rule context="item"><sch:assert test="true()"/></sch:rule></sch:pattern>
               </sch:schema>"#
        ));
        assert_eq!(sch.query_binding(), QueryBinding::XPath1);
        assert!(sch
            .validate_xml(b"<root><item/></root>")
            .unwrap()
            .is_empty());
    }
    for binding in ["xslt2", "xpath2", "xslt3", "xpath3", "unknown"] {
        let err = SchematronSchema::parse(
            format!(
                r#"<sch:schema xmlns:sch="{NS}" queryBinding="{binding}">
                     <sch:pattern><sch:rule context="item"><sch:assert test="true()"/></sch:rule></sch:pattern>
                   </sch:schema>"#
            )
            .as_bytes(),
        )
        .unwrap_err();
        let message = format!("{err}");
        assert!(
            message.contains("unsupported queryBinding") && message.contains(binding),
            "unexpected error: {message}"
        );
    }
}

#[test]
fn rule_context_forms_and_document_order() {
    let sch = schema_wrapped(
        r#"<sch:pattern id="forms">
             <sch:rule context="a | b">
               <sch:assert id="ab" test="false()">ab</sch:assert>
             </sch:rule>
           </sch:pattern>"#,
    );
    let findings = sch.validate_xml(b"<root><a/><c/><b/><a/></root>").unwrap();
    let paths: Vec<&str> = findings.iter().map(|f| f.location.path.as_str()).collect();
    assert_eq!(paths, ["/root[1]/a[1]", "/root[1]/b[1]", "/root[1]/a[2]"]);

    // `/*` matches the root element; a context variable can appear in a
    // predicate (variables in rule contexts see schema/pattern/phase lets).
    let sch = schema_wrapped(
        r#"<sch:pattern>
             <sch:let name="wanted" value="'item'"/>
             <sch:rule context="/*">
               <sch:assert id="root-only" test="self::root">not root</sch:assert>
             </sch:rule>
             <sch:rule context="*[local-name() = $wanted]">
               <sch:assert id="item-ok" test="true()"/>
             </sch:rule>
             <sch:rule context="*">
               <sch:assert id="other" test="false()">other</sch:assert>
             </sch:rule>
           </sch:pattern>"#,
    );
    let findings = sch.validate_xml(b"<root><item/><other/></root>").unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].assertion_id.as_deref(), Some("other"));
    assert_eq!(findings[0].location.path, "/root[1]/other[1]");

    // An absolute context with predicates and descendant steps.
    let sch = schema_wrapped(
        r#"<sch:pattern>
             <sch:rule context="/root/item[2]/title">
               <sch:assert id="second-title" test="false()">second title</sch:assert>
             </sch:rule>
           </sch:pattern>"#,
    );
    let findings = sch
        .validate_xml(b"<root><item><title/></item><item><title/></item></root>")
        .unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].location.path, "/root[1]/item[2]/title[1]");
}

#[test]
fn non_element_contexts_match_and_evaluate_through_the_proxy() {
    // Attribute context: `.` is the attribute value, `..` the owner element.
    let sch = schema_wrapped(
        r#"<sch:pattern>
             <sch:rule context="@kind">
               <sch:assert id="kind" test=". = 'ok' and string-length(.) = 2">
                 <sch:name/> = <sch:value-of select="."/> is not ok
               </sch:assert>
             </sch:rule>
           </sch:pattern>"#,
    );
    let xml = br#"<root><item kind="ok"/><item kind="bad"/></root>"#;
    let findings = sch.validate_xml(xml).unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].message, "kind = bad is not ok");
    assert_eq!(findings[0].location.path, "/root[1]/item[2]/@kind");
    let doc = Document::parse(xml).unwrap();
    let owner = doc.xpath("//item[2]").unwrap().node_ids()[0];
    assert_eq!(findings[0].location.span, doc.node_span(owner));

    // Attribute context with a leading `..` step (parent/owner element).
    let sch = schema_wrapped(
        r#"<sch:pattern>
             <sch:rule context="@kind">
               <sch:assert id="parent-check" test="../@other = 'x' and ../@other"/>
             </sch:rule>
           </sch:pattern>"#,
    );
    assert!(sch
        .validate_xml(br#"<root><item kind="a" other="x"/></root>"#)
        .unwrap()
        .is_empty());
    assert_eq!(
        sch.validate_xml(br#"<root><item kind="a" other="y"/></root>"#)
            .unwrap()
            .len(),
        1
    );

    // Attribute first-rule-wins: @id is claimed by the first rule, other
    // attributes fall through to the second.
    let sch = schema_wrapped(
        r#"<sch:pattern>
             <sch:rule context="@id"><sch:assert id="id-ok" test="true()"/></sch:rule>
             <sch:rule context="@*"><sch:assert id="other-attr" test="false()">other</sch:assert></sch:rule>
           </sch:pattern>"#,
    );
    let findings = sch.validate_xml(br#"<root a="1" id="x"/>"#).unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].location.path, "/root[1]/@a");

    // Text context.
    let sch = schema_wrapped(
        r#"<sch:pattern>
             <sch:rule context="text()">
               <sch:assert id="text-check" test="normalize-space(.) != 'bad'">bad text: <sch:value-of select="."/></sch:assert>
             </sch:rule>
           </sch:pattern>"#,
    );
    let findings = sch.validate_xml(b"<root>good<c/>bad</root>").unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].message, "bad text: bad");
    assert_eq!(findings[0].location.path, "/root[1]/text()[2]");

    // Comment context.
    let sch = schema_wrapped(
        r#"<sch:pattern>
             <sch:rule context="comment()">
               <sch:assert id="no-comment" test=". != ' forbidden '" role="warning">comment: <sch:value-of select="."/></sch:assert>
             </sch:rule>
           </sch:pattern>"#,
    );
    let findings = sch
        .validate_xml(b"<root><!-- allowed --><!-- forbidden --></root>")
        .unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].message, "comment:  forbidden");
    assert_eq!(findings[0].location.path, "/root[1]/comment()[2]");

    // Processing-instruction context; name() is the PI target.
    let sch = schema_wrapped(
        r#"<sch:pattern>
             <sch:rule context="processing-instruction()">
               <sch:assert id="no-pi" test="false()">PI <sch:name/> says <sch:value-of select="."/></sch:assert>
             </sch:rule>
           </sch:pattern>"#,
    );
    let findings = sch.validate_xml(b"<root><?target data?></root>").unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].message, "PI target says data");
    assert_eq!(
        findings[0].location.path,
        "/root[1]/processing-instruction()[1]"
    );
}

#[test]
fn findings_carry_spans_paths_and_line_columns() {
    let sch = schema_wrapped(
        r#"<sch:pattern>
             <sch:rule context="item">
               <sch:assert id="item-id" test="@id = '1'">item id must be 1</sch:assert>
             </sch:rule>
           </sch:pattern>"#,
    );
    let xml = b"<root>\n  <item id=\"1\"/>\n  <item id=\"2\"/>\n</root>";
    let doc = Document::parse(xml).unwrap();
    let expected_span = doc
        .node_source_span(doc.xpath("//item[2]").unwrap().node_ids()[0])
        .unwrap()
        .full;

    let findings = sch.validate_xml(xml).unwrap();
    assert_eq!(findings.len(), 1);
    let location = &findings[0].location;
    assert_eq!(location.path, "/root[1]/item[2]");
    assert_eq!(location.span, Some(expected_span.clone()));
    assert_eq!(&xml[location.span.clone().unwrap()], b"<item id=\"2\"/>");
    assert_eq!(location.line, Some(3));
    assert_eq!(location.column, Some(3));
    assert_eq!(findings[0].to_string(), "3:3: item id must be 1");

    // Validating an already-parsed document keeps path and span but has no
    // source bytes for line/column.
    let doc = Document::parse(xml).unwrap();
    let findings = sch.validate(&doc).unwrap();
    assert_eq!(findings[0].location.path, "/root[1]/item[2]");
    assert_eq!(findings[0].location.span, Some(expected_span));
    assert_eq!(findings[0].location.line, None);
    assert_eq!(findings[0].location.column, None);
    assert_eq!(
        findings[0].to_string(),
        "/root[1]/item[2]: item id must be 1"
    );

    // Built documents have no source spans.
    let built = Document::build(moxml::document::ElementSpec::new(
        moxml::document::QName::local("root"),
    ))
    .unwrap();
    assert_eq!(sch.validate(&built).unwrap(), Vec::new());
}

#[test]
fn invalid_schemas_are_rejected_loudly() {
    let err = |xml: &str| {
        SchematronSchema::parse(xml.as_bytes())
            .expect_err("schema should be rejected")
            .to_string()
    };

    // Malformed XML.
    assert!(err("<sch:schema").contains("malformed"));
    // Wrong root / missing namespace.
    assert!(err("<root/>").contains("sch:schema"));
    assert!(err("<schema><pattern/></schema>").contains("sch:schema"));

    // Missing required attributes.
    assert!(err(&format!(
        r#"<sch:schema xmlns:sch="{NS}"><sch:pattern><sch:rule context="a"><sch:assert/></sch:rule></sch:pattern></sch:schema>"#
    ))
    .contains("test attribute"));
    assert!(err(&format!(
        r#"<sch:schema xmlns:sch="{NS}"><sch:pattern><sch:rule><sch:assert test="true()"/></sch:rule></sch:pattern></sch:schema>"#
    ))
    .contains("context attribute"));
    assert!(err(&format!(
        r#"<sch:schema xmlns:sch="{NS}"><sch:pattern><sch:rule context="a"><sch:report>no test</sch:report></sch:rule></sch:pattern></sch:schema>"#
    ))
    .contains("test attribute"));
    assert!(err(&format!(
        r#"<sch:schema xmlns:sch="{NS}"><sch:let value="1"/><sch:pattern/></sch:schema>"#
    ))
    .contains("name attribute"));
    assert!(err(&format!(
        r#"<sch:schema xmlns:sch="{NS}"><sch:let name="x"/><sch:pattern/></sch:schema>"#
    ))
    .contains("value attribute"));
    assert!(err(&format!(
        r#"<sch:schema xmlns:sch="{NS}"><sch:ns prefix="p"/></sch:schema>"#
    ))
    .contains("uri attribute"));
    assert!(err(&format!(
        r#"<sch:schema xmlns:sch="{NS}"><sch:phase><sch:active pattern="p"/></sch:phase></sch:schema>"#
    ))
    .contains("id attribute"));
    assert!(err(&format!(
        r#"<sch:schema xmlns:sch="{NS}"><sch:phase id="x"><sch:active/></sch:phase></sch:schema>"#
    ))
    .contains("pattern attribute"));
    assert!(err(&format!(
        r#"<sch:schema xmlns:sch="{NS}"><sch:pattern><sch:rule context="a"><sch:assert test="false()"><sch:value-of/></sch:assert></sch:rule></sch:pattern></sch:schema>"#
    ))
    .contains("select attribute"));

    // Element-content let is explicitly unsupported.
    assert!(err(&format!(
        r#"<sch:schema xmlns:sch="{NS}"><sch:let name="x"><p>text</p></sch:let><sch:pattern/></sch:schema>"#
    ))
    .contains("element-content"));

    // Duplicate lets in each scope.
    for (body, scope) in [
        (
            r#"<sch:let name="x" value="1"/><sch:let name="x" value="2"/>"#,
            "schema",
        ),
        (
            r#"<sch:pattern><sch:let name="x" value="1"/><sch:let name="x" value="2"/></sch:pattern>"#,
            "pattern",
        ),
        (
            r#"<sch:phase id="p"><sch:let name="x" value="1"/><sch:let name="x" value="2"/></sch:phase>"#,
            "phase",
        ),
        (
            r#"<sch:pattern><sch:rule context="a"><sch:let name="x" value="1"/><sch:let name="x" value="2"/></sch:rule></sch:pattern>"#,
            "rule",
        ),
    ] {
        let message = err(&format!(
            r#"<sch:schema xmlns:sch="{NS}">{body}</sch:schema>"#
        ));
        assert!(
            message.contains("duplicate sch:let 'x'") && message.contains(scope),
            "unexpected error for {scope}: {message}"
        );
    }

    // Undefined variable references in every expression site.
    for (body, site) in [
        (
            r#"<sch:pattern><sch:rule context="*[local-name() = $missing]"><sch:assert test="true()"/></sch:rule></sch:pattern>"#,
            "rule context",
        ),
        (
            r#"<sch:pattern><sch:rule context="*"><sch:assert test="$missing = 1"/></sch:rule></sch:pattern>"#,
            "assertion test",
        ),
        (
            r#"<sch:pattern><sch:rule context="*"><sch:report test="$missing = 1"/></sch:rule></sch:pattern>"#,
            "assertion test",
        ),
        (
            r#"<sch:pattern><sch:rule context="*"><sch:let name="v" value="$missing"/><sch:assert test="true()"/></sch:rule></sch:pattern>"#,
            "rule let",
        ),
        (
            r#"<sch:pattern><sch:rule context="*"><sch:assert test="false()"><sch:value-of select="$missing"/></sch:assert></sch:rule></sch:pattern>"#,
            "sch:value-of select",
        ),
        (
            r#"<sch:pattern><sch:rule context="*"><sch:assert test="false()"><sch:name path="$missing"/></sch:assert></sch:rule></sch:pattern>"#,
            "sch:name path",
        ),
        (
            r#"<sch:pattern documents="$missing"><sch:rule context="*"><sch:assert test="true()"/></sch:rule></sch:pattern>"#,
            "pattern",
        ),
    ] {
        let message = err(&format!(
            r#"<sch:schema xmlns:sch="{NS}">{body}</sch:schema>"#
        ));
        assert!(
            message.contains("undefined variable '$missing'") && message.contains(site),
            "unexpected error for {site}: {message}"
        );
    }
    // Variables must be declared before they are referenced.
    let message = err(&format!(
        r#"<sch:schema xmlns:sch="{NS}">
             <sch:let name="a" value="$b"/>
             <sch:let name="b" value="1"/>
             <sch:pattern/>
           </sch:schema>"#
    ));
    assert!(
        message.contains("undefined variable '$b'") && message.contains("schema let 'a'"),
        "unexpected error: {message}"
    );

    // A `$` inside a string literal is not a variable reference.
    let ok = schema_wrapped(
        r#"<sch:pattern><sch:rule context="*"><sch:assert test="@x = '$missing'"/></sch:rule></sch:pattern>"#,
    );
    assert!(ok
        .validate_xml(br#"<root x="$missing"/>"#)
        .unwrap()
        .is_empty());

    // Abstract pattern / rule reference errors.
    assert!(err(&format!(
        r#"<sch:schema xmlns:sch="{NS}"><sch:pattern is-a="nope"/></sch:schema>"#
    ))
    .contains("unknown abstract pattern 'nope'"));
    assert!(err(&format!(
        r#"<sch:schema xmlns:sch="{NS}"><sch:pattern abstract="true"><sch:rule context="a"/></sch:pattern></sch:schema>"#
    ))
    .contains("requires an id"));
    assert!(err(&format!(
        r#"<sch:schema xmlns:sch="{NS}"><sch:pattern><sch:rule context="a"><sch:extends rule="nope"/></sch:rule></sch:pattern></sch:schema>"#
    ))
    .contains("unknown abstract rule 'nope'"));
    assert!(err(&format!(
        r#"<sch:schema xmlns:sch="{NS}"><sch:pattern><sch:rule context="a"><sch:extends/></sch:rule></sch:pattern></sch:schema>"#
    ))
    .contains("rule attribute"));

    // Duplicate ids / unknown phase references.
    assert!(err(&format!(
        r#"<sch:schema xmlns:sch="{NS}"><sch:pattern id="p"/><sch:pattern id="p"/></sch:schema>"#
    ))
    .contains("duplicate sch:pattern id 'p'"));
    assert!(err(&format!(
        r#"<sch:schema xmlns:sch="{NS}"><sch:phase id="p"/><sch:phase id="p"/></sch:schema>"#
    ))
    .contains("duplicate sch:phase id 'p'"));
    assert!(err(&format!(
        r#"<sch:schema xmlns:sch="{NS}" defaultPhase="nope"><sch:phase id="p"/></sch:schema>"#
    ))
    .contains("defaultPhase references unknown phase 'nope'"));
    assert!(err(&format!(
        r#"<sch:schema xmlns:sch="{NS}"><sch:phase id="p"><sch:active pattern="nope"/></sch:phase></sch:schema>"#
    ))
    .contains("activates unknown pattern 'nope'"));

    // include / extends href without a file base are clearly unsupported.
    assert!(err(&format!(
        r#"<sch:schema xmlns:sch="{NS}"><sch:pattern><sch:include href="other.sch"/></sch:pattern></sch:schema>"#
    ))
    .contains("parse_file"));
    assert!(err(&format!(
        r#"<sch:schema xmlns:sch="{NS}"><sch:pattern><sch:rule context="/"><sch:extends href="other.sch"/></sch:rule></sch:pattern></sch:schema>"#
    ))
    .contains("parse_file"));

    // Invalid XPath in a context surfaces at validation time, not silently.
    let sch = schema_wrapped(r#"<sch:pattern><sch:rule context="a["/></sch:pattern>"#);
    assert!(sch.validate_xml(b"<a/>").is_err());
}

#[test]
fn patterns_expose_metadata_and_documents_does_not_error() {
    let sch = schema(&format!(
        r#"<sch:schema xmlns:sch="{NS}" id="schema-1">
             <sch:title> Metadata title </sch:title>
             <sch:ns prefix="p" uri="urn:example:p"/>
             <sch:pattern id="meta" documents="concat(/root/@src, '.xml')">
               <sch:title>Meta pattern</sch:title>
               <sch:rule context="item"><sch:assert test="true()"/></sch:rule>
             </sch:pattern>
           </sch:schema>"#
    ));
    assert_eq!(sch.title(), Some("Metadata title"));
    assert_eq!(sch.schema_id(), Some("schema-1"));
    assert_eq!(sch.query_binding(), QueryBinding::XPath1);
    assert_eq!(
        sch.namespaces().get("p").map(String::as_str),
        Some("urn:example:p")
    );
    let info = &sch.patterns()[0];
    assert_eq!(info.id.as_deref(), Some("meta"));
    assert_eq!(info.title.as_deref(), Some("Meta pattern"));
    assert_eq!(
        info.documents.as_deref(),
        Some("concat(/root/@src, '.xml')")
    );
    assert_eq!(info.is_a, None);
    assert_eq!(info.rule_count, 1);
    assert_eq!(info.active, None);
    assert!(sch
        .validate_xml(b"<root><item/></root>")
        .unwrap()
        .is_empty());
}

fn temp_schematron_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("moxml-schematron-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn parse_file_resolves_includes_and_extends_href() {
    let dir = temp_schematron_dir("includes");
    fs::create_dir_all(dir.join("subdir")).unwrap();
    fs::write(
        dir.join("subdir").join("list-rule.sch"),
        format!(
            r#"<sch:rule xmlns:sch="{NS}" context="item">
                 <sch:assert id="included-rule" test="@id">missing id</sch:assert>
               </sch:rule>"#
        ),
    )
    .unwrap();
    let path = dir.join("schema.sch");
    fs::write(
        &path,
        format!(
            r#"<sch:schema xmlns:sch="{NS}">
                 <sch:pattern id="included">
                   <sch:include href="subdir/list-rule.sch"/>
                 </sch:pattern>
               </sch:schema>"#
        ),
    )
    .unwrap();
    let sch = SchematronSchema::parse_file(&path).unwrap();
    let findings = sch.validate_xml(b"<root><item/></root>").unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].assertion_id.as_deref(), Some("included-rule"));

    // `extends href` splices an external rule fragment, recursively.
    fs::write(
        dir.join("subdir").join("true.sch"),
        format!(
            r#"<sch:rule xmlns:sch="{NS}" context="/">
                 <sch:assert id="external-assert" test="false()">external</sch:assert>
               </sch:rule>"#
        ),
    )
    .unwrap();
    fs::write(
        dir.join("subdir").join("include.sch"),
        format!(
            r#"<sch:rule xmlns:sch="{NS}">
                 <sch:extends href="true.sch"/>
               </sch:rule>"#
        ),
    )
    .unwrap();
    let path = dir.join("extends.sch");
    fs::write(
        &path,
        format!(
            r#"<sch:schema xmlns:sch="{NS}">
                 <sch:pattern>
                   <sch:rule context="/">
                     <sch:extends href="subdir/include.sch"/>
                   </sch:rule>
                 </sch:pattern>
               </sch:schema>"#
        ),
    )
    .unwrap();
    let sch = SchematronSchema::parse_file(&path).unwrap();
    let findings = sch.validate_xml(b"<root/>").unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].assertion_id.as_deref(), Some("external-assert"));
    assert_eq!(findings[0].location.path, "/");

    // Recursive includes are rejected.
    let a = dir.join("a.sch");
    let b = dir.join("b.sch");
    fs::write(
        &a,
        format!(r#"<sch:schema xmlns:sch="{NS}"><sch:include href="b.sch"/></sch:schema>"#),
    )
    .unwrap();
    fs::write(
        &b,
        format!(r#"<sch:schema xmlns:sch="{NS}"><sch:include href="a.sch"/></sch:schema>"#),
    )
    .unwrap();
    let err = SchematronSchema::parse_file(&a).unwrap_err().to_string();
    assert!(err.contains("recursive Schematron include"), "{err}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn validation_summary_counts_and_validity() {
    let sch = schema_wrapped(
        r#"<sch:pattern>
             <sch:rule context="item">
               <sch:assert id="a1" test="@id"/>
               <sch:assert id="a2" test="@name"/>
               <sch:report id="r1" test="true()"/>
             </sch:rule>
           </sch:pattern>"#,
    );
    let summary = sch
        .check_xml(b"<root><item/><item id=\"1\"/></root>")
        .unwrap();
    assert!(!summary.valid);
    assert_eq!(summary.failed_assertions, 3);
    assert_eq!(summary.reports, 2);
    assert_eq!(summary.total, 5);

    let sch = schema_wrapped(
        r#"<sch:pattern>
             <sch:rule context="item"><sch:report id="r" test="true()">seen</sch:report></sch:rule>
           </sch:pattern>"#,
    );
    let findings = sch.validate_xml(b"<root><item/></root>").unwrap();
    assert_eq!(findings.len(), 1);
    let summary = ValidationSummary::from_findings(&findings);
    assert!(summary.valid);
    assert_eq!(summary.reports, 1);
}

#[test]
fn convenience_entry_points_all_work() {
    let sch = SchematronSchema::parse_str(&format!(
        r#"<sch:schema xmlns:sch="{NS}" defaultPhase="strict">
             <sch:phase id="strict"><sch:active pattern="p"/></sch:phase>
             <sch:phase id="lenient"/>
             <sch:pattern id="p">
               <sch:rule context="item"><sch:assert test="@id">missing id</sch:assert></sch:rule>
             </sch:pattern>
           </sch:schema>"#
    ))
    .unwrap();
    assert!(moxml::schematron::supported());
    let doc = Document::parse(b"<root><item/></root>").unwrap();

    // defaultPhase (strict) applies to both doc and XML entry points.
    assert_eq!(sch.validate(&doc).unwrap().len(), 1);
    assert_eq!(sch.validate_xml(b"<root><item/></root>").unwrap().len(), 1);
    assert_eq!(
        sch.check_with_options(&doc, &ValidateOptions::new())
            .unwrap()
            .failed_assertions,
        1
    );
    assert_eq!(
        sch.check_xml_with_options(b"<root><item/></root>", &ValidateOptions::new())
            .unwrap()
            .failed_assertions,
        1
    );
    assert!(!sch.is_valid(&doc).unwrap());
    assert!(!sch.is_valid_xml(b"<root><item/></root>").unwrap());
    assert!(sch.is_valid_xml(b"<root><item id=\"1\"/></root>").unwrap());

    // The lenient phase activates no pattern.
    let lenient = ValidateOptions::with_phase("lenient");
    assert!(sch
        .validate_xml_with_options(b"<root><item/></root>", &lenient)
        .unwrap()
        .is_empty());
    assert!(sch.check_with_options(&doc, &lenient).unwrap().valid);
}
