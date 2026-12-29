//! Native ISO/IEC 19757-3 (Schematron) validation over the moxml model.
//!
//! Schematron rules are XPath expressions over the document tree, so the
//! validator is built directly on [`Document`] and the crate's XPath 1.0
//! engine ([`crate::xpath`]): no Saxon, no XSLT pipeline. A schema compiles
//! once ([`SchematronSchema::parse`], [`SchematronSchema::parse_file`]) and
//! validates any number of documents, returning structured [`Finding`]s
//! (pattern, rule, assertion, rendered message, node location) and a
//! [`ValidationSummary`].
//!
//! ```no_run
//! use moxml::schematron::SchematronSchema;
//!
//! # fn main() -> moxml::document::Result<()> {
//! let schema = SchematronSchema::parse(br#"
//!   <schema xmlns="http://purl.oclc.org/dsdl/schematron">
//!     <pattern id="ids">
//!       <rule context="item">
//!         <let name="id" value="@id"/>
//!         <assert id="id-unique" test="count(//*[@id = $id]) = 1">
//!           duplicate id <value-of select="$id"/>
//!         </assert>
//!       </rule>
//!     </pattern>
//!   </schema>"#)?;
//!
//! let findings = schema.validate_xml(b"<root><item id=\"a\"/><item id=\"a\"/></root>")?;
//! assert_eq!(findings[0].assertion_id.as_deref(), Some("id-unique"));
//! assert_eq!(findings[0].location.path, "/root[1]/item[1]");
//! # Ok(())
//! # }
//! ```
//!
//! # Supported vocabulary
//!
//! - `sch:schema` (any prefix bound to `http://purl.oclc.org/dsdl/schematron`),
//!   `queryBinding` (`xslt`, `xslt1`, `xpath`, `xpath1` — all evaluated as
//!   XPath 1.0; `xslt2`/`xpath2`/unknown bindings are refused loudly),
//!   `defaultPhase`, `id`, `title`.
//! - `sch:ns` prefix/uri bindings, plus the prefix declarations in scope on
//!   the schema root as a fallback.
//! - `sch:pattern` (`id`, `title`, `documents`, `abstract`/`is-abstract`,
//!   `is-a` abstract-pattern instantiation with `sch:param` substitution,
//!   optional non-standard `active` boolean) and `sch:phase` (`id`,
//!   `sch:active`, phase-scoped `sch:let`).
//! - `sch:rule` (`context`, `id`, `abstract`); first-rule-wins per pattern
//!   per node; `sch:extends rule="..."` expands an abstract rule from the
//!   same pattern; `sch:extends href="..."` and `sch:include href="..."`
//!   resolve local files under [`SchematronSchema::parse_file`].
//! - `sch:assert` / `sch:report` (`id`, `test`, `role`, `flag`) with message
//!   content, `sch:name` (with optional `path`) and `sch:value-of`
//!   (including inside `sch:emph`/`sch:dir`/`sch:span` or foreign markup,
//!   whose text is flattened into the message).
//! - `sch:let` at schema, phase, pattern and rule scope, with ISO 2016
//!   visibility rules: schema and phase variables are global; pattern
//!   variables shadow globals inside their pattern and new names are
//!   visible to later patterns; rule variables shadow outer names.
//! - Rule contexts match elements, attributes, text, comment, processing
//!   instruction and the document node (`/`), with XSLT-pattern matching
//!   semantics (relative contexts match at any depth, unions are split and
//!   patternized branch by branch).
//!
//! # Unsupported / documented limitations
//!
//! - **XPath 2.0 bindings** (`xslt2`, `xpath2`, `xslt3`, `xpath3`, …) are
//!   rejected at parse time with an explicit unsupported-`queryBinding`
//!   error; the engine is XPath 1.0. XPath 2.0 constructs and XSLT
//!   functions (`key()`, `document()`, `matches()`, …) are not evaluated.
//! - **Variable values are scalar** (string, number or boolean), matching
//!   the XPath engine's variable binding surface. A `let` whose value is an
//!   XPath node-set is bound to the node-set's string value (first node in
//!   document order); node-set variables cannot be used as node-sets (for
//!   example `count($nodes)` or `$nodes/@id`).
//! - **Non-element context nodes** (attribute, text, comment, PI) are
//!   matched and located precisely, but XPath context itself is element
//!   only in the engine. Their tests are evaluated from the owner/parent
//!   element with a proxy: top-level `.` is the context node's string
//!   value, `name()` / `local-name()` are the context node's name, and a
//!   leading `..` step is shifted to the owner/parent element. This is
//!   exact for value/string/number tests (the common case, e.g.
//!   `string-length(.) > 0`) but differs for node-set tests that depend on
//!   the context node being a node (boolean conversion of an empty
//!   attribute value, `count(.)`, `self::*`, `@*` from an attribute
//!   context). Expressions inside predicates always evaluate natively.
//! - **Element-content `sch:let`** (ISO 2016: a `let` whose value is its
//!   child element content rather than `@value`) is refused at parse time;
//!   the `@value` expression form is supported.
//! - **`sch:pattern/@documents`** is parsed, stored and exposed through
//!   [`PatternInfo::documents`] (and checked for undefined variables), but
//!   subordinate-document loading/validation is not performed: findings
//!   apply to the single document passed to `validate`.
//! - **SVRL output** is not emitted; [`Finding`] is the structured report
//!   (with equivalent pattern/rule/assertion/test/message/location data).

#![cfg(not(target_arch = "wasm32"))]

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::ops::Range;
use std::path::{Path, PathBuf};

use crate::document::{Child, Document, Error, NodeId, NodeKind, QName, Result};
use crate::xpath::{XPathEvaluator, XPathNodeKind, XPathValue, XPathVariable};

/// The ISO Schematron namespace (`http://purl.oclc.org/dsdl/schematron`).
pub const SCHEMATRON_NS: &str = "http://purl.oclc.org/dsdl/schematron";

/// XPath variable names used by the non-element context proxy.
const CTX_VALUE_VAR: &str = "__moxml_schematron_context_value";
const CTX_NAME_VAR: &str = "__moxml_schematron_context_name";
const CTX_LOCAL_NAME_VAR: &str = "__moxml_schematron_context_local_name";

/// Whether the native Schematron validator is available.
pub fn supported() -> bool {
    true
}

/// The query language binding declared by `queryBinding`.
///
/// Only the XPath 1.0 bindings are implemented: the legacy XSLT 1.0
/// default (`xslt`) and the explicit `xpath` / `xpath1` names. Declaring
/// `xslt2`, `xpath2` or any other binding is refused at parse time rather
/// than evaluated with the wrong semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryBinding {
    /// XPath 1.0 (`xslt`, `xslt1`, `xpath`, `xpath1`).
    XPath1,
}

impl QueryBinding {
    /// Resolves a `queryBinding` attribute value.
    pub fn parse(value: Option<&str>) -> Result<QueryBinding> {
        let raw = value.map(str::trim).unwrap_or("");
        if raw.is_empty()
            || raw.eq_ignore_ascii_case("xslt")
            || raw.eq_ignore_ascii_case("xslt1")
            || raw.eq_ignore_ascii_case("xpath")
            || raw.eq_ignore_ascii_case("xpath1")
        {
            return Ok(QueryBinding::XPath1);
        }
        Err(Error::Schematron(format!(
            "unsupported queryBinding '{raw}': this validator implements the XPath 1.0 bindings (xslt, xpath, xpath1)"
        )))
    }

    /// The canonical binding name.
    pub fn as_str(&self) -> &'static str {
        match self {
            QueryBinding::XPath1 => "xpath1",
        }
    }
}

impl fmt::Display for QueryBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Options controlling a validation run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValidateOptions {
    /// Phase id to activate. `None` uses the schema's `defaultPhase` (or
    /// every pattern when there is none). `"#DEFAULT"` explicitly selects
    /// `defaultPhase`; `"#ALL"` activates every pattern.
    pub phase: Option<String>,
}

impl ValidateOptions {
    /// Default options (no explicit phase).
    pub fn new() -> Self {
        ValidateOptions { phase: None }
    }

    /// Options activating `phase`.
    pub fn with_phase(phase: impl Into<String>) -> Self {
        ValidateOptions {
            phase: Some(phase.into()),
        }
    }
}

/// Whether a [`Finding`] comes from a failed `sch:assert` or a fired
/// `sch:report`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingKind {
    /// A `sch:assert` whose test evaluated to false (SVRL `failed-assert`).
    Assert,
    /// A `sch:report` whose test evaluated to true (SVRL `successful-report`).
    Report,
}

/// Where in the validated document a finding was raised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Location {
    /// XPath-like path of the matched node: `/root[1]/item[2]` for an
    /// element, `/root[1]/item[2]/@id` for an attribute, and
    /// `/root[1]/item[2]/text()[1]` (or `comment()`,
    /// `processing-instruction()`) for other node kinds. The document node
    /// is `/`.
    pub path: String,
    /// Source byte range of the matched element (the owner element for an
    /// attribute or the parent element for a text/comment/PI node), when
    /// the document was parsed with source spans.
    pub span: Option<Range<usize>>,
    /// 1-based line of `span.start`; populated by the `validate_xml`
    /// entry points, which have the source bytes. `None` when validating
    /// an already-parsed `Document`.
    pub line: Option<usize>,
    /// 1-based column of `span.start`; populated by the `validate_xml`
    /// entry points.
    pub column: Option<usize>,
}

/// One failed assertion or fired report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// `sch:assert` (failed) or `sch:report` (fired).
    pub kind: FindingKind,
    /// `sch:pattern/@id` of the pattern containing the rule.
    pub pattern_id: Option<String>,
    /// Text of the pattern's `sch:title`, when present.
    pub pattern_title: Option<String>,
    /// `sch:rule/@id` when present.
    pub rule_id: Option<String>,
    /// The rule's `context` XPath as written in the schema.
    pub rule_context: String,
    /// `sch:assert/@id` or `sch:report/@id` when present.
    pub assertion_id: Option<String>,
    /// `role` attribute when present.
    pub role: Option<String>,
    /// `flag` attribute when present.
    pub flag: Option<String>,
    /// The assertion/report `test` XPath.
    pub test: String,
    /// The rendered message text (`sch:name`, `sch:value-of` expanded;
    /// surrounding whitespace trimmed).
    pub message: String,
    /// The matched node's location in the document.
    pub location: Location,
}

impl Finding {
    /// Whether this finding is a fired `sch:report`.
    pub fn is_report(&self) -> bool {
        self.kind == FindingKind::Report
    }

    /// Whether this finding is a failed `sch:assert`.
    pub fn is_assert(&self) -> bool {
        self.kind == FindingKind::Assert
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.location.line, self.location.column) {
            (Some(line), Some(column)) => write!(f, "{line}:{column}: {}", self.message),
            _ => write!(f, "{}: {}", self.location.path, self.message),
        }
    }
}

/// Outcome counts for a validation run.
///
/// `valid` follows ISO Schematron semantics: a document is valid when no
/// `sch:assert` failed. Fired `sch:report` entries are informational and
/// do not affect validity.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ValidationSummary {
    /// True when no `sch:assert` failed.
    pub valid: bool,
    /// Number of failed `sch:assert` findings.
    pub failed_assertions: usize,
    /// Number of fired `sch:report` findings.
    pub reports: usize,
    /// Total findings (`failed_assertions + reports`).
    pub total: usize,
}

impl ValidationSummary {
    /// Summarizes a findings list.
    pub fn from_findings(findings: &[Finding]) -> ValidationSummary {
        let failed_assertions = findings
            .iter()
            .filter(|f| f.kind == FindingKind::Assert)
            .count();
        let reports = findings
            .iter()
            .filter(|f| f.kind == FindingKind::Report)
            .count();
        ValidationSummary {
            valid: failed_assertions == 0,
            failed_assertions,
            reports,
            total: failed_assertions + reports,
        }
    }

    /// True when no `sch:assert` failed.
    pub fn is_valid(&self) -> bool {
        self.valid
    }
}

/// Description of one executable pattern in a compiled schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatternInfo {
    /// Pattern id (`is-a` instances fall back to the abstract pattern id,
    /// and are also matched by it in phases).
    pub id: Option<String>,
    /// Pattern title text, when present.
    pub title: Option<String>,
    /// Raw `documents` expression as declared (recorded only; subordinate
    /// documents are not loaded or validated).
    pub documents: Option<String>,
    /// Non-standard `active` boolean attribute when present.
    pub active: Option<bool>,
    /// Abstract pattern id when this pattern was instantiated with `is-a`.
    pub is_a: Option<String>,
    /// Number of executable rules in the pattern.
    pub rule_count: usize,
}

/// Description of one `sch:phase`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhaseInfo {
    /// Phase id.
    pub id: String,
    /// Pattern ids activated by `sch:active pattern="..."`.
    pub active_patterns: Vec<String>,
    /// Number of phase-scoped `sch:let` declarations.
    pub let_count: usize,
}

/// A compiled ISO Schematron schema.
#[derive(Debug, Clone)]
pub struct SchematronSchema {
    query_binding: QueryBinding,
    title: Option<String>,
    schema_id: Option<String>,
    namespaces: HashMap<String, String>,
    default_phase: Option<String>,
    phases: Vec<Phase>,
    lets: Vec<Let>,
    patterns: Vec<Pattern>,
    pattern_infos: Vec<PatternInfo>,
    phase_infos: Vec<PhaseInfo>,
}

impl SchematronSchema {
    /// Compiles a Schematron schema from XML bytes.
    ///
    /// `sch:include` and `sch:extends href` cannot be resolved without a
    /// file base and are reported as unsupported; use
    /// [`SchematronSchema::parse_file`] for schemas that include local
    /// fragments. All other vocabulary errors (wrong root, unsupported
    /// `queryBinding`, missing required attributes, unknown abstract
    /// pattern/rule references, duplicate variables, undefined variable
    /// references, unknown phases) are returned as errors.
    pub fn parse(schema_xml: &[u8]) -> Result<SchematronSchema> {
        let doc = Document::parse(schema_xml)?;
        let root = raw_from_document(&doc, doc.root(), None)?;
        SchematronSchema::from_raw(root)
    }

    /// Compiles a Schematron schema from a string of XML.
    pub fn parse_str(schema_xml: &str) -> Result<SchematronSchema> {
        SchematronSchema::parse(schema_xml.as_bytes())
    }

    /// Compiles a Schematron schema from a file path.
    ///
    /// `sch:include href` and `sch:extends href` are resolved relative to
    /// the including file's directory (recursively, with cycle detection).
    pub fn parse_file<P: AsRef<Path>>(path: P) -> Result<SchematronSchema> {
        let path = path.as_ref();
        let bytes = std::fs::read(path).map_err(|e| {
            Error::Schematron(format!(
                "cannot read Schematron schema {}: {e}",
                path.display()
            ))
        })?;
        let doc = Document::parse(&bytes)?;
        let root = raw_from_document(&doc, doc.root(), path.parent().map(Path::to_path_buf))?;
        let mut stack = Vec::new();
        stack.push(path.canonicalize().unwrap_or_else(|_| path.to_path_buf()));
        let resolved = resolve_includes(root, &mut stack)?;
        SchematronSchema::from_raw(resolved)
    }

    /// The declared query binding (always XPath 1.0; others fail at parse).
    pub fn query_binding(&self) -> QueryBinding {
        self.query_binding
    }

    /// The schema's `sch:title` text, when present.
    pub fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }

    /// The schema's `id` attribute, when present.
    pub fn schema_id(&self) -> Option<&str> {
        self.schema_id.as_deref()
    }

    /// The schema's `defaultPhase` id (or `#ALL`), when declared.
    pub fn default_phase(&self) -> Option<&str> {
        self.default_phase.as_deref()
    }

    /// XPath namespace prefix bindings (`sch:ns` plus schema-root `xmlns`
    /// declarations).
    pub fn namespaces(&self) -> &HashMap<String, String> {
        &self.namespaces
    }

    /// Executable patterns in declaration order (abstract pattern
    /// templates are not listed; `is-a` instances are).
    pub fn patterns(&self) -> &[PatternInfo] {
        &self.pattern_infos
    }

    /// Phases in declaration order.
    pub fn phases(&self) -> &[PhaseInfo] {
        &self.phase_infos
    }

    /// Validates an already-parsed document using the schema's
    /// `defaultPhase` (or every pattern).
    pub fn validate(&self, doc: &Document) -> Result<Vec<Finding>> {
        self.validate_with_options(doc, &ValidateOptions::default())
    }

    /// Validates an already-parsed document with explicit options.
    pub fn validate_with_options(
        &self,
        doc: &Document,
        options: &ValidateOptions,
    ) -> Result<Vec<Finding>> {
        self.validate_inner(doc, options, None)
    }

    /// Parses `xml` and validates it using `defaultPhase` (or every
    /// pattern). Findings carry source spans and line/column positions.
    pub fn validate_xml(&self, xml: &[u8]) -> Result<Vec<Finding>> {
        self.validate_xml_with_options(xml, &ValidateOptions::default())
    }

    /// Parses `xml` and validates it with explicit options. Findings carry
    /// source spans and line/column positions.
    pub fn validate_xml_with_options(
        &self,
        xml: &[u8],
        options: &ValidateOptions,
    ) -> Result<Vec<Finding>> {
        let doc = Document::parse(xml)?;
        self.validate_inner(&doc, options, Some(xml))
    }

    /// Validates an already-parsed document and returns the summary.
    pub fn check(&self, doc: &Document) -> Result<ValidationSummary> {
        Ok(ValidationSummary::from_findings(&self.validate(doc)?))
    }

    /// Validates an already-parsed document with explicit options and
    /// returns the summary.
    pub fn check_with_options(
        &self,
        doc: &Document,
        options: &ValidateOptions,
    ) -> Result<ValidationSummary> {
        Ok(ValidationSummary::from_findings(
            &self.validate_with_options(doc, options)?,
        ))
    }

    /// Parses `xml`, validates it, and returns the summary.
    pub fn check_xml(&self, xml: &[u8]) -> Result<ValidationSummary> {
        Ok(ValidationSummary::from_findings(&self.validate_xml(xml)?))
    }

    /// Parses `xml`, validates it with explicit options, and returns the
    /// summary.
    pub fn check_xml_with_options(
        &self,
        xml: &[u8],
        options: &ValidateOptions,
    ) -> Result<ValidationSummary> {
        Ok(ValidationSummary::from_findings(
            &self.validate_xml_with_options(xml, options)?,
        ))
    }

    /// Whether `doc` is valid (no failed `sch:assert`).
    pub fn is_valid(&self, doc: &Document) -> Result<bool> {
        Ok(self.check(doc)?.valid)
    }

    /// Parses `xml` and reports whether it is valid (no failed
    /// `sch:assert`).
    pub fn is_valid_xml(&self, xml: &[u8]) -> Result<bool> {
        Ok(self.check_xml(xml)?.valid)
    }

    fn validate_inner(
        &self,
        doc: &Document,
        options: &ValidateOptions,
        source: Option<&[u8]>,
    ) -> Result<Vec<Finding>> {
        let evaluator = XPathEvaluator::new(doc)?;
        let selected_phase = self.selected_phase(options)?;

        // Schema-level and active-phase variables (document-root context).
        let mut global_env: HashMap<String, XPathVariable> = HashMap::new();
        for let_ in &self.lets {
            let value = eval_at(
                doc,
                &evaluator,
                &MatchNode::Document,
                &let_.value,
                &self.namespaces,
                &global_env,
            )?;
            global_env.insert(let_.name.clone(), value_to_variable(value));
        }
        if let Some(phase) = selected_phase {
            for let_ in &phase.lets {
                let value = eval_at(
                    doc,
                    &evaluator,
                    &MatchNode::Document,
                    &let_.value,
                    &self.namespaces,
                    &global_env,
                )?;
                global_env.insert(let_.name.clone(), value_to_variable(value));
            }
        }

        let preorder = preorder_index(doc);
        let mut findings = Vec::new();

        for pattern in &self.patterns {
            if !pattern_active(pattern, selected_phase) {
                continue;
            }
            // Pattern-scoped variables. New names become globally visible
            // to later patterns; shadowed global names stay local.
            let mut env = global_env.clone();
            let mut new_globals: Vec<(String, XPathVariable)> = Vec::new();
            for let_ in &pattern.lets {
                let value = eval_at(
                    doc,
                    &evaluator,
                    &MatchNode::Document,
                    &let_.value,
                    &self.namespaces,
                    &env,
                )?;
                let var = value_to_variable(value);
                if !global_env.contains_key(&let_.name) {
                    new_globals.push((let_.name.clone(), var.clone()));
                }
                env.insert(let_.name.clone(), var);
            }

            // First matching rule in the pattern wins for each node.
            let mut claimed: HashSet<NodeKey> = HashSet::new();
            let mut matched: Vec<(usize, MatchNode)> = Vec::new();
            for (rule_index, rule) in pattern.rules.iter().enumerate() {
                for node in match_context(doc, &evaluator, &rule.context, &self.namespaces, &env)? {
                    if claimed.insert(node.key()) {
                        matched.push((rule_index, node));
                    }
                }
            }
            matched.sort_by_key(|(_, node)| node_order_key(doc, &preorder, node));

            for (rule_index, node) in matched {
                let rule = &pattern.rules[rule_index];
                let mut rule_env = env.clone();
                for let_ in &rule.lets {
                    let value = eval_at(
                        doc,
                        &evaluator,
                        &node,
                        &let_.value,
                        &self.namespaces,
                        &rule_env,
                    )?;
                    rule_env.insert(let_.name.clone(), value_to_variable(value));
                }
                for assertion in &rule.assertions {
                    let value = eval_at(
                        doc,
                        &evaluator,
                        &node,
                        &assertion.test,
                        &self.namespaces,
                        &rule_env,
                    )
                    .map_err(|e| xpath_context(e, &format!("test '{}'", assertion.test)))?;
                    let truthy = value.to_bool();
                    let fires = match assertion.kind {
                        FindingKind::Assert => !truthy,
                        FindingKind::Report => truthy,
                    };
                    if !fires {
                        continue;
                    }
                    let message = render_message(
                        doc,
                        &evaluator,
                        &node,
                        &assertion.message,
                        &self.namespaces,
                        &rule_env,
                    )?;
                    let mut location = location_of(doc, &node);
                    if let (Some(source), Some(span)) = (source, &location.span) {
                        let (line, column) = line_column(source, span.start);
                        location.line = Some(line);
                        location.column = Some(column);
                    }
                    findings.push(Finding {
                        kind: assertion.kind,
                        pattern_id: pattern.id.clone(),
                        pattern_title: pattern.title.clone(),
                        rule_id: rule.id.clone(),
                        rule_context: rule.context.clone(),
                        assertion_id: assertion.id.clone(),
                        role: assertion.role.clone(),
                        flag: assertion.flag.clone(),
                        test: assertion.test.clone(),
                        message,
                        location,
                    });
                }
            }

            for (name, var) in new_globals {
                global_env.entry(name).or_insert(var);
            }
        }
        Ok(findings)
    }

    fn selected_phase<'a>(&'a self, options: &ValidateOptions) -> Result<Option<&'a Phase>> {
        let requested = options
            .phase
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty());
        let effective = match requested {
            None => self.default_phase.as_deref(),
            Some("#ALL") => return Ok(None),
            Some("#DEFAULT") => self.default_phase.as_deref(),
            Some(id) => Some(id),
        };
        match effective {
            None | Some("#ALL") => Ok(None),
            Some(id) => self
                .phases
                .iter()
                .find(|phase| phase.id == id)
                .map(Some)
                .ok_or_else(|| Error::Schematron(format!("unknown Schematron phase '{id}'"))),
        }
    }

    fn from_raw(root: RawNode) -> Result<SchematronSchema> {
        if !is_sch(&root, "schema") {
            return Err(Error::Schematron(format!(
                "Schematron schema root must be sch:schema in namespace {SCHEMATRON_NS}"
            )));
        }
        let query_binding = QueryBinding::parse(raw_attr(&root, "queryBinding"))?;
        let schema_id = raw_attr(&root, "id")
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let default_phase = raw_attr(&root, "defaultPhase")
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        // Prefix declarations in scope on the schema root (fallback for
        // XPath name tests); sch:ns declarations override them below.
        let mut namespaces: HashMap<String, String> = HashMap::new();
        for (prefix, uri) in &root.xmlns {
            if let Some(prefix) = prefix {
                if !prefix.is_empty() && !uri.is_empty() {
                    namespaces.insert(prefix.clone(), uri.clone());
                }
            }
        }

        let RawNode {
            children: root_children,
            ..
        } = root;

        let mut title: Option<String> = None;
        let mut schema_lets: Vec<Let> = Vec::new();
        let mut schema_let_names: HashSet<String> = HashSet::new();
        let mut phases: Vec<Phase> = Vec::new();
        let mut phase_ids: HashSet<String> = HashSet::new();
        let mut pattern_nodes: Vec<RawNode> = Vec::new();

        for child in root_children {
            let RawChild::Element(el) = child else {
                continue;
            };
            if is_sch(&el, "ns") {
                let prefix = raw_attr(&el, "prefix")
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        Error::Schematron("sch:ns requires a prefix attribute".into())
                    })?;
                let uri = raw_attr(&el, "uri").ok_or_else(|| {
                    Error::Schematron(format!("sch:ns '{prefix}' requires a uri attribute"))
                })?;
                if !uri.is_empty() {
                    namespaces.insert(prefix.to_string(), uri.to_string());
                }
            } else if is_sch(&el, "let") {
                let let_ = parse_let(&el, "schema")?;
                if !schema_let_names.insert(let_.name.clone()) {
                    return Err(Error::Schematron(format!(
                        "duplicate sch:let '{}' in schema scope",
                        let_.name
                    )));
                }
                schema_lets.push(let_);
            } else if is_sch(&el, "phase") {
                let phase = parse_phase(&el)?;
                if !phase_ids.insert(phase.id.clone()) {
                    return Err(Error::Schematron(format!(
                        "duplicate sch:phase id '{}'",
                        phase.id
                    )));
                }
                phases.push(phase);
            } else if is_sch(&el, "title") {
                if title.is_none() {
                    title = Some(raw_text_trimmed(&el));
                }
            } else if is_sch(&el, "pattern") {
                pattern_nodes.push(el);
            } else if is_sch(&el, "include") {
                return Err(unsupported_include_error(&el));
            }
        }

        // Duplicate declared pattern ids (abstract templates included).
        let mut declared_ids: HashSet<String> = HashSet::new();
        for pat in &pattern_nodes {
            if let Some(id) = raw_attr(pat, "id").filter(|s| !s.is_empty()) {
                if !declared_ids.insert(id.to_string()) {
                    return Err(Error::Schematron(format!(
                        "duplicate sch:pattern id '{id}'"
                    )));
                }
            }
        }

        // Collect abstract pattern bodies first: instances may precede them.
        let mut abstract_patterns: HashMap<String, RawNode> = HashMap::new();
        for pat in &pattern_nodes {
            if pattern_is_abstract(pat)? {
                let id = raw_attr(pat, "id")
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        Error::Schematron("abstract sch:pattern requires an id".into())
                    })?;
                abstract_patterns.insert(id.to_string(), pat.clone());
            }
        }

        let mut patterns: Vec<Pattern> = Vec::new();
        let mut pattern_infos: Vec<PatternInfo> = Vec::new();
        for pat in &pattern_nodes {
            if pattern_is_abstract(pat)? {
                continue;
            }
            let is_a = raw_attr(pat, "is-a")
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let effective = if let Some(ref abstract_id) = is_a {
                let definition = abstract_patterns.get(abstract_id).ok_or_else(|| {
                    Error::Schematron(format!(
                        "sch:pattern is-a references unknown abstract pattern '{abstract_id}'"
                    ))
                })?;
                instantiate_pattern(definition, pat)?
            } else {
                pat.clone()
            };
            let (pattern, info) = parse_pattern(&effective, is_a)?;
            patterns.push(pattern);
            pattern_infos.push(info);
        }

        let phase_infos = phases
            .iter()
            .map(|phase| PhaseInfo {
                id: phase.id.clone(),
                active_patterns: phase.active_patterns.clone(),
                let_count: phase.lets.len(),
            })
            .collect();

        let schema = SchematronSchema {
            query_binding,
            title,
            schema_id,
            namespaces,
            default_phase,
            phases,
            lets: schema_lets,
            patterns,
            pattern_infos,
            phase_infos,
        };
        schema.validate_references()?;
        schema.validate_variables()?;
        Ok(schema)
    }

    fn validate_references(&self) -> Result<()> {
        for phase in &self.phases {
            for reference in &phase.active_patterns {
                let known = self.patterns.iter().any(|pattern| {
                    pattern.id.as_deref() == Some(reference.as_str())
                        || pattern.is_a.as_deref() == Some(reference.as_str())
                });
                if !known {
                    return Err(Error::Schematron(format!(
                        "phase '{}' activates unknown pattern '{}'",
                        phase.id, reference
                    )));
                }
            }
        }
        if let Some(default_phase) = &self.default_phase {
            if default_phase != "#ALL" && !self.phases.iter().any(|p| &p.id == default_phase) {
                return Err(Error::Schematron(format!(
                    "defaultPhase references unknown phase '{default_phase}'"
                )));
            }
        }
        Ok(())
    }

    fn validate_variables(&self) -> Result<()> {
        // Variables must be declared before they are referenced (the
        // runtime evaluates each scope in declaration order).
        let mut schema_names: HashSet<String> = HashSet::new();
        for let_ in &self.lets {
            check_variables(
                &let_.value,
                &schema_names,
                &format!("schema let '{}'", let_.name),
            )?;
            schema_names.insert(let_.name.clone());
        }
        for phase in &self.phases {
            let mut allowed = schema_names.clone();
            for let_ in &phase.lets {
                check_variables(
                    &let_.value,
                    &allowed,
                    &format!("phase '{}' let '{}'", phase.id, let_.name),
                )?;
                allowed.insert(let_.name.clone());
            }
        }
        // Phase variables are visible to patterns when their phase is
        // active; any phase's variables are accepted at parse time.
        let mut pattern_visible = schema_names;
        for phase in &self.phases {
            for let_ in &phase.lets {
                pattern_visible.insert(let_.name.clone());
            }
        }

        for pattern in &self.patterns {
            let label = pattern_label(pattern);
            let mut pattern_allowed = pattern_visible.clone();
            for let_ in &pattern.lets {
                check_variables(
                    &let_.value,
                    &pattern_allowed,
                    &format!("pattern '{label}' let '{}'", let_.name),
                )?;
                pattern_allowed.insert(let_.name.clone());
            }
            // Pattern variables are visible to later patterns (new names).
            for let_ in &pattern.lets {
                pattern_visible.insert(let_.name.clone());
            }
            if let Some(documents) = &pattern.documents {
                check_variables(
                    documents,
                    &pattern_allowed,
                    &format!("pattern '{label}' documents"),
                )?;
            }
            for rule in &pattern.rules {
                check_variables(
                    &rule.context,
                    &pattern_allowed,
                    &format!("rule context '{}'", rule.context),
                )?;
                let mut rule_allowed = pattern_allowed.clone();
                for let_ in &rule.lets {
                    check_variables(
                        &let_.value,
                        &rule_allowed,
                        &format!("rule let '{}'", let_.name),
                    )?;
                    rule_allowed.insert(let_.name.clone());
                }
                for assertion in &rule.assertions {
                    check_variables(
                        &assertion.test,
                        &rule_allowed,
                        &format!("assertion test '{}'", assertion.test),
                    )?;
                    for part in &assertion.message {
                        match part {
                            MessagePart::ValueOf { select } => {
                                check_variables(select, &rule_allowed, "sch:value-of select")?;
                            }
                            MessagePart::Name { path: Some(path) } => {
                                check_variables(path, &rule_allowed, "sch:name path")?;
                            }
                            MessagePart::Text(_) | MessagePart::Name { path: None } => {}
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------
// Internal schema IR
// ---------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Let {
    name: String,
    value: String,
}

#[derive(Debug, Clone)]
struct Phase {
    id: String,
    active_patterns: Vec<String>,
    lets: Vec<Let>,
}

#[derive(Debug, Clone)]
struct Pattern {
    id: Option<String>,
    title: Option<String>,
    documents: Option<String>,
    active: Option<bool>,
    is_a: Option<String>,
    lets: Vec<Let>,
    rules: Vec<Rule>,
}

#[derive(Debug, Clone)]
struct Rule {
    context: String,
    id: Option<String>,
    lets: Vec<Let>,
    assertions: Vec<Assertion>,
}

#[derive(Debug, Clone)]
struct Assertion {
    kind: FindingKind,
    id: Option<String>,
    test: String,
    role: Option<String>,
    flag: Option<String>,
    message: Vec<MessagePart>,
}

#[derive(Debug, Clone)]
enum MessagePart {
    Text(String),
    Name { path: Option<String> },
    ValueOf { select: String },
}

fn pattern_label(pattern: &Pattern) -> String {
    pattern.id.clone().unwrap_or_else(|| "(anonymous)".into())
}

// ---------------------------------------------------------------------
// Raw schema tree (document-agnostic, for include resolution and the
// abstract-pattern parameter substitution pass)
// ---------------------------------------------------------------------

#[derive(Debug, Clone)]
struct RawNode {
    ns: Option<String>,
    local: String,
    attrs: Vec<RawAttr>,
    children: Vec<RawChild>,
    xmlns: Vec<(Option<String>, String)>,
    base_dir: Option<PathBuf>,
}

#[derive(Debug, Clone)]
struct RawAttr {
    ns: Option<String>,
    local: String,
    value: String,
}

#[derive(Debug, Clone)]
enum RawChild {
    Element(RawNode),
    Text(String),
}

fn raw_from_document(doc: &Document, id: NodeId, base_dir: Option<PathBuf>) -> Result<RawNode> {
    let name: &QName = doc.name(id)?;
    let ns = name.namespace.as_ref().map(|u| u.to_string());
    let local = name.local.clone();
    let attrs = doc
        .attributes(id)?
        .iter()
        .map(|attribute| RawAttr {
            ns: attribute.name.namespace.as_ref().map(|u| u.to_string()),
            local: attribute.name.local.clone(),
            value: attribute.value.clone(),
        })
        .collect();
    let xmlns = doc
        .namespace_declarations(id)?
        .into_iter()
        .map(|decl| (decl.prefix, decl.uri))
        .collect();
    let mut children = Vec::new();
    for child in doc.children(id)? {
        match child {
            Child::Element(child_id) => children.push(RawChild::Element(raw_from_document(
                doc,
                child_id,
                base_dir.clone(),
            )?)),
            Child::Text(text) | Child::CData(text) => children.push(RawChild::Text(text)),
            _ => {}
        }
    }
    Ok(RawNode {
        ns,
        local,
        attrs,
        children,
        xmlns,
        base_dir,
    })
}

fn is_sch(node: &RawNode, local: &str) -> bool {
    node.ns.as_deref() == Some(SCHEMATRON_NS) && node.local == local
}

fn raw_attr<'a>(node: &'a RawNode, local: &str) -> Option<&'a str> {
    attrs_get(&node.attrs, local)
}

fn attrs_get<'a>(attrs: &'a [RawAttr], local: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|a| a.ns.is_none() && a.local == local)
        .map(|a| a.value.as_str())
}

fn raw_text_content(node: &RawNode) -> String {
    let mut out = String::new();
    for child in &node.children {
        match child {
            RawChild::Text(text) => out.push_str(text),
            RawChild::Element(el) => out.push_str(&raw_text_content(el)),
        }
    }
    out
}

fn raw_text_trimmed(node: &RawNode) -> String {
    raw_text_content(node).trim().to_string()
}

fn parse_bool(value: &str, what: &str) -> Result<bool> {
    match value.trim() {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        other => Err(Error::Schematron(format!(
            "invalid boolean value '{other}' for {what}"
        ))),
    }
}

fn pattern_is_abstract(node: &RawNode) -> Result<bool> {
    for attr in ["abstract", "is-abstract"] {
        if let Some(value) = raw_attr(node, attr) {
            if parse_bool(value, &format!("sch:pattern @{attr}"))? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn rule_is_abstract(node: &RawNode) -> Result<bool> {
    if let Some(value) = raw_attr(node, "abstract") {
        parse_bool(value, "sch:rule @abstract")
    } else {
        Ok(false)
    }
}

fn unsupported_include_error(node: &RawNode) -> Error {
    let href = raw_attr(node, "href").unwrap_or("");
    let element = if is_sch(node, "extends") {
        "sch:extends href"
    } else {
        "sch:include"
    };
    Error::Schematron(format!(
        "unsupported {element} '{href}' without a file base; use SchematronSchema::parse_file"
    ))
}

// ---------------------------------------------------------------------
// Include / extends href resolution (parse_file)
// ---------------------------------------------------------------------

fn resolve_href(href: &str, base_dir: &Option<PathBuf>, what: &str) -> Result<PathBuf> {
    if href.starts_with('#') || href.contains("://") {
        return Err(Error::Schematron(format!(
            "unsupported {what} href '{href}' (only local relative file paths are resolved)"
        )));
    }
    let Some(base) = base_dir else {
        return Err(Error::Schematron(format!(
            "unsupported {what} href '{href}' without a file base; use SchematronSchema::parse_file"
        )));
    };
    Ok(base.join(href))
}

fn load_fragment(path: &Path, stack: &mut Vec<PathBuf>) -> Result<RawNode> {
    let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    if stack.iter().any(|entry| entry == &canonical) {
        return Err(Error::Schematron(format!(
            "recursive Schematron include: {}",
            path.display()
        )));
    }
    let bytes = std::fs::read(path).map_err(|e| {
        Error::Schematron(format!(
            "cannot read Schematron fragment {}: {e}",
            path.display()
        ))
    })?;
    let doc = Document::parse(&bytes)?;
    let root = raw_from_document(&doc, doc.root(), path.parent().map(Path::to_path_buf))?;
    stack.push(canonical);
    let resolved = resolve_includes(root, stack);
    stack.pop();
    resolved
}

fn resolve_includes(node: RawNode, stack: &mut Vec<PathBuf>) -> Result<RawNode> {
    let RawNode {
        ns,
        local,
        attrs,
        children,
        xmlns,
        base_dir,
    } = node;
    let mut out = Vec::new();
    for child in children {
        match child {
            RawChild::Text(text) => out.push(RawChild::Text(text)),
            RawChild::Element(el) => {
                if is_sch(&el, "include") {
                    let href =
                        raw_attr(&el, "href")
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| {
                                Error::Schematron("sch:include requires an href attribute".into())
                            })?;
                    let target = resolve_href(href, &el.base_dir, "sch:include")?;
                    let loaded = load_fragment(&target, stack)?;
                    out.push(RawChild::Element(loaded));
                } else if is_sch(&el, "extends") && raw_attr(&el, "href").is_some() {
                    let href = raw_attr(&el, "href").unwrap().to_string();
                    let target = resolve_href(&href, &el.base_dir, "sch:extends")?;
                    let loaded = load_fragment(&target, stack)?;
                    if !is_sch(&loaded, "rule") {
                        return Err(Error::Schematron(format!(
                            "sch:extends href '{href}' must reference a sch:rule fragment"
                        )));
                    }
                    out.extend(loaded.children);
                } else {
                    out.push(RawChild::Element(resolve_includes(el, stack)?));
                }
            }
        }
    }
    Ok(RawNode {
        ns,
        local,
        attrs,
        children: out,
        xmlns,
        base_dir,
    })
}

// ---------------------------------------------------------------------
// Schema parsing
// ---------------------------------------------------------------------

fn parse_phase(node: &RawNode) -> Result<Phase> {
    let id = raw_attr(node, "id")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::Schematron("sch:phase requires an id attribute".into()))?;
    let mut active_patterns = Vec::new();
    let mut lets = Vec::new();
    let mut let_names: HashSet<String> = HashSet::new();
    for child in &node.children {
        let RawChild::Element(el) = child else {
            continue;
        };
        if is_sch(el, "active") {
            let pattern = raw_attr(el, "pattern")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    Error::Schematron(format!(
                        "sch:active in phase '{id}' requires a pattern attribute"
                    ))
                })?;
            active_patterns.push(pattern.to_string());
        } else if is_sch(el, "let") {
            let let_ = parse_let(el, &format!("phase '{id}'"))?;
            if !let_names.insert(let_.name.clone()) {
                return Err(Error::Schematron(format!(
                    "duplicate sch:let '{}' in phase '{id}'",
                    let_.name
                )));
            }
            lets.push(let_);
        }
    }
    Ok(Phase {
        id: id.to_string(),
        active_patterns,
        lets,
    })
}

fn is_ncname(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

fn parse_let(node: &RawNode, scope: &str) -> Result<Let> {
    let name = raw_attr(node, "name")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            Error::Schematron(format!("sch:let in {scope} requires a name attribute"))
        })?;
    if !is_ncname(name) {
        return Err(Error::Schematron(format!(
            "invalid variable name '{name}' in sch:let"
        )));
    }
    let Some(value) = raw_attr(node, "value") else {
        if node.children.iter().any(|c| match c {
            RawChild::Text(t) => !t.trim().is_empty(),
            RawChild::Element(_) => true,
        }) {
            return Err(Error::Schematron(format!(
                "element-content sch:let '{name}' (ISO 2016) is not supported; use the value attribute"
            )));
        }
        return Err(Error::Schematron(format!(
            "sch:let '{name}' requires a value attribute"
        )));
    };
    if value.trim().is_empty() {
        return Err(Error::Schematron(format!(
            "sch:let '{name}' has an empty value expression"
        )));
    }
    Ok(Let {
        name: name.to_string(),
        value: value.to_string(),
    })
}

fn parse_pattern(raw: &RawNode, is_a: Option<String>) -> Result<(Pattern, PatternInfo)> {
    let id = raw_attr(raw, "id")
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| is_a.clone());
    let documents = raw_attr(raw, "documents")
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let active = match raw_attr(raw, "active") {
        Some(value) => Some(parse_bool(value, "sch:pattern @active")?),
        None => None,
    };

    let mut title: Option<String> = None;
    let mut lets: Vec<Let> = Vec::new();
    let mut let_names: HashSet<String> = HashSet::new();
    let mut rule_nodes: Vec<&RawNode> = Vec::new();

    for child in &raw.children {
        let RawChild::Element(el) = child else {
            continue;
        };
        if is_sch(el, "title") {
            if title.is_none() {
                title = Some(raw_text_trimmed(el));
            }
        } else if is_sch(el, "let") {
            let let_ = parse_let(el, "pattern")?;
            if !let_names.insert(let_.name.clone()) {
                return Err(Error::Schematron(format!(
                    "duplicate sch:let '{}' in pattern",
                    let_.name
                )));
            }
            lets.push(let_);
        } else if is_sch(el, "rule") {
            rule_nodes.push(el);
        } else if is_sch(el, "include") {
            return Err(unsupported_include_error(el));
        }
    }

    let mut abstract_rules: HashMap<String, &RawNode> = HashMap::new();
    for rule in &rule_nodes {
        if rule_is_abstract(rule)? {
            let rule_id = raw_attr(rule, "id")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    Error::Schematron("abstract sch:rule requires an id attribute".into())
                })?;
            if abstract_rules.contains_key(rule_id) {
                return Err(Error::Schematron(format!(
                    "duplicate abstract sch:rule id '{rule_id}' in pattern"
                )));
            }
            abstract_rules.insert(rule_id.to_string(), rule);
        }
    }

    let mut rules = Vec::new();
    for rule in &rule_nodes {
        if rule_is_abstract(rule)? {
            continue;
        }
        rules.push(parse_rule(rule, &abstract_rules)?);
    }

    let info = PatternInfo {
        id: id.clone(),
        title: title.clone(),
        documents: documents.clone(),
        active,
        is_a: is_a.clone(),
        rule_count: rules.len(),
    };
    Ok((
        Pattern {
            id,
            title,
            documents,
            active,
            is_a,
            lets,
            rules,
        },
        info,
    ))
}

fn parse_rule(node: &RawNode, abstract_rules: &HashMap<String, &RawNode>) -> Result<Rule> {
    let context = raw_attr(node, "context")
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| Error::Schematron("sch:rule requires a context attribute".into()))?
        .to_string();
    let id = raw_attr(node, "id")
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mut lets = Vec::new();
    let mut assertions = Vec::new();
    let mut visiting = Vec::new();
    collect_rule_items(
        node,
        abstract_rules,
        &mut visiting,
        &mut lets,
        &mut assertions,
    )?;

    let mut let_names: HashSet<String> = HashSet::new();
    for let_ in &lets {
        if !let_names.insert(let_.name.clone()) {
            return Err(Error::Schematron(format!(
                "duplicate sch:let '{}' in rule context '{context}'",
                let_.name
            )));
        }
    }
    Ok(Rule {
        context,
        id,
        lets,
        assertions,
    })
}

fn collect_rule_items(
    node: &RawNode,
    abstract_rules: &HashMap<String, &RawNode>,
    visiting: &mut Vec<String>,
    lets: &mut Vec<Let>,
    assertions: &mut Vec<Assertion>,
) -> Result<()> {
    for child in &node.children {
        let RawChild::Element(el) = child else {
            continue;
        };
        if is_sch(el, "let") {
            lets.push(parse_let(el, "rule")?);
        } else if is_sch(el, "assert") {
            assertions.push(parse_assertion(el, FindingKind::Assert)?);
        } else if is_sch(el, "report") {
            assertions.push(parse_assertion(el, FindingKind::Report)?);
        } else if is_sch(el, "extends") {
            if raw_attr(el, "href").is_some() {
                return Err(unsupported_include_error(el));
            }
            let rule_id = raw_attr(el, "rule")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| Error::Schematron("sch:extends requires a rule attribute".into()))?;
            if visiting.iter().any(|v| v == rule_id) {
                return Err(Error::Schematron(format!(
                    "recursive sch:extends cycle involving abstract rule '{rule_id}'"
                )));
            }
            let target = abstract_rules.get(rule_id).ok_or_else(|| {
                Error::Schematron(format!(
                    "sch:extends references unknown abstract rule '{rule_id}' in this pattern"
                ))
            })?;
            visiting.push(rule_id.to_string());
            let result = collect_rule_items(target, abstract_rules, visiting, lets, assertions);
            visiting.pop();
            result?;
        } else if is_sch(el, "include") {
            return Err(unsupported_include_error(el));
        }
    }
    Ok(())
}

fn parse_assertion(node: &RawNode, kind: FindingKind) -> Result<Assertion> {
    let element = match kind {
        FindingKind::Assert => "sch:assert",
        FindingKind::Report => "sch:report",
    };
    let test = raw_attr(node, "test")
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| Error::Schematron(format!("{element} requires a test attribute")))?
        .to_string();
    let id = raw_attr(node, "id")
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let role = raw_attr(node, "role")
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let flag = raw_attr(node, "flag")
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let message = parse_message(node)?;
    Ok(Assertion {
        kind,
        id,
        test,
        role,
        flag,
        message,
    })
}

fn parse_message(node: &RawNode) -> Result<Vec<MessagePart>> {
    let mut parts = Vec::new();
    for child in &node.children {
        match child {
            RawChild::Text(text) => parts.push(MessagePart::Text(text.clone())),
            RawChild::Element(el) => {
                if is_sch(el, "name") {
                    let path = raw_attr(el, "path")
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    parts.push(MessagePart::Name { path });
                } else if is_sch(el, "value-of") {
                    let select = raw_attr(el, "select")
                        .filter(|s| !s.trim().is_empty())
                        .ok_or_else(|| {
                            Error::Schematron("sch:value-of requires a select attribute".into())
                        })?;
                    parts.push(MessagePart::ValueOf {
                        select: select.to_string(),
                    });
                } else {
                    // sch:emph / sch:dir / sch:span / foreign markup:
                    // flatten nested content into the plain-text message.
                    parts.extend(parse_message(el)?);
                }
            }
        }
    }
    Ok(parts)
}

fn instantiate_pattern(definition: &RawNode, instance: &RawNode) -> Result<RawNode> {
    let mut params: HashMap<String, String> = HashMap::new();
    let mut collect_params = |node: &RawNode| -> Result<()> {
        for child in &node.children {
            let RawChild::Element(el) = child else {
                continue;
            };
            if is_sch(el, "param") {
                let name = raw_attr(el, "name")
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        Error::Schematron("sch:param requires a name attribute".into())
                    })?;
                let value = raw_attr(el, "value").ok_or_else(|| {
                    Error::Schematron(format!("sch:param '{name}' requires a value attribute"))
                })?;
                params.insert(name.to_string(), value.to_string());
            }
        }
        Ok(())
    };
    // Abstract-pattern params act as defaults; instance params override.
    collect_params(definition)?;
    collect_params(instance)?;

    let mut attrs: Vec<RawAttr> = instance
        .attrs
        .iter()
        .filter(|a| !(a.ns.is_none() && a.local == "is-a"))
        .cloned()
        .collect();
    for attr in ["id", "documents", "active"] {
        if attrs_get(&attrs, attr).is_none() {
            if let Some(value) = raw_attr(definition, attr) {
                attrs.push(RawAttr {
                    ns: None,
                    local: attr.to_string(),
                    value: value.to_string(),
                });
            }
        }
    }

    let mut children = Vec::new();
    for child in &definition.children {
        match child {
            RawChild::Element(el) if is_sch(el, "param") => continue,
            other => children.push(substitute_child(other, &params)),
        }
    }
    for child in &instance.children {
        match child {
            RawChild::Element(el) if is_sch(el, "param") => continue,
            other => children.push(substitute_child(other, &params)),
        }
    }

    Ok(RawNode {
        ns: definition.ns.clone(),
        local: "pattern".into(),
        attrs,
        children,
        xmlns: definition.xmlns.clone(),
        base_dir: definition.base_dir.clone(),
    })
}

fn substitute_child(child: &RawChild, params: &HashMap<String, String>) -> RawChild {
    match child {
        RawChild::Text(text) => RawChild::Text(substitute_params(text, params)),
        RawChild::Element(el) => RawChild::Element(RawNode {
            ns: el.ns.clone(),
            local: el.local.clone(),
            attrs: el
                .attrs
                .iter()
                .map(|a| RawAttr {
                    ns: a.ns.clone(),
                    local: a.local.clone(),
                    value: substitute_params(&a.value, params),
                })
                .collect(),
            children: el
                .children
                .iter()
                .map(|c| substitute_child(c, params))
                .collect(),
            xmlns: el.xmlns.clone(),
            base_dir: el.base_dir.clone(),
        }),
    }
}

fn substitute_params(text: &str, params: &HashMap<String, String>) -> String {
    if params.is_empty() || !text.contains('$') {
        return text.to_string();
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '$'
            && i + 1 < chars.len()
            && (chars[i + 1].is_alphabetic() || chars[i + 1] == '_')
        {
            let start = i + 1;
            let mut end = start + 1;
            while end < chars.len()
                && (chars[end].is_alphanumeric() || matches!(chars[end], '_' | '-' | '.'))
            {
                end += 1;
            }
            let name: String = chars[start..end].iter().collect();
            if let Some(value) = params.get(&name) {
                out.push_str(value);
                i = end;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

// ---------------------------------------------------------------------
// Variable reference validation
// ---------------------------------------------------------------------

fn dollar_refs(expression: &str) -> Vec<String> {
    let chars: Vec<char> = expression.chars().collect();
    let mut refs = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\'' || c == '"' {
            let quote = c;
            i += 1;
            while i < chars.len() && chars[i] != quote {
                i += 1;
            }
            i += 1;
            continue;
        }
        if c == '$' {
            i += 1;
            let start = i;
            if i < chars.len() && (chars[i].is_alphabetic() || chars[i] == '_') {
                i += 1;
                while i < chars.len()
                    && (chars[i].is_alphanumeric() || matches!(chars[i], '_' | '-' | '.'))
                {
                    i += 1;
                }
                refs.push(chars[start..i].iter().collect());
            }
            continue;
        }
        i += 1;
    }
    refs
}

fn check_variables(expression: &str, allowed: &HashSet<String>, what: &str) -> Result<()> {
    for name in dollar_refs(expression) {
        if !allowed.contains(&name) {
            return Err(Error::Schematron(format!(
                "undefined variable '${name}' in {what}"
            )));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------
// Evaluation
// ---------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum MatchNode {
    Document,
    Element(NodeId),
    Attribute {
        owner: NodeId,
        name: String,
        value: String,
    },
    /// Text, CDATA, comment or processing instruction node.
    Other(NodeId),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum NodeKey {
    Document,
    Node(NodeId),
    Attribute(NodeId, String),
}

impl MatchNode {
    fn key(&self) -> NodeKey {
        match self {
            MatchNode::Document => NodeKey::Document,
            MatchNode::Element(id) | MatchNode::Other(id) => NodeKey::Node(*id),
            MatchNode::Attribute { owner, name, .. } => NodeKey::Attribute(*owner, name.clone()),
        }
    }
}

fn pattern_active(pattern: &Pattern, phase: Option<&Phase>) -> bool {
    if pattern.active == Some(false) {
        return false;
    }
    match phase {
        None => true,
        Some(phase) => {
            if pattern.active == Some(true) {
                return true;
            }
            let phase_has = |reference: &String| phase.active_patterns.contains(reference);
            pattern.id.as_ref().is_some_and(phase_has)
                || pattern.is_a.as_ref().is_some_and(phase_has)
        }
    }
}

/// Splits an XSLT pattern on top-level `|` union branches, respecting
/// string literals and bracket/parenthesis nesting.
fn split_union(pattern: &str) -> Vec<&str> {
    let bytes = pattern.as_bytes();
    let mut branches = Vec::new();
    let mut start = 0;
    let mut index = 0;
    let mut brackets = 0usize;
    let mut parens = 0usize;
    while index < bytes.len() {
        let c = bytes[index] as char;
        if c == '\'' || c == '"' {
            let quote = c;
            index += 1;
            while index < bytes.len() && bytes[index] as char != quote {
                index += 1;
            }
            index += 1;
            continue;
        }
        match c {
            '[' => brackets += 1,
            ']' => brackets = brackets.saturating_sub(1),
            '(' => parens += 1,
            ')' => parens = parens.saturating_sub(1),
            '|' if brackets == 0 && parens == 0 => {
                branches.push(&pattern[start..index]);
                start = index + 1;
            }
            _ => {}
        }
        index += 1;
    }
    branches.push(&pattern[start..]);
    branches
}

/// Turns one XSLT pattern branch into a selection expression evaluated
/// from the document node: relative patterns match at any depth (`item`
/// becomes `//item`); absolute patterns pass through.
fn patternize(branch: &str) -> String {
    let branch = branch.trim();
    if branch.starts_with('/') || branch.starts_with('(') {
        branch.to_string()
    } else {
        format!("//{branch}")
    }
}

fn match_context(
    doc: &Document,
    evaluator: &XPathEvaluator,
    context: &str,
    namespaces: &HashMap<String, String>,
    variables: &HashMap<String, XPathVariable>,
) -> Result<Vec<MatchNode>> {
    let mut out = Vec::new();
    for branch in split_union(context) {
        let branch = branch.trim();
        if branch.is_empty() {
            return Err(Error::Schematron(format!(
                "empty branch in rule context '{context}'"
            )));
        }
        if branch == "/" {
            out.push(MatchNode::Document);
            continue;
        }
        let selection = patternize(branch);
        let value = evaluator
            .evaluate(doc, None, &selection, namespaces, variables)
            .map_err(|e| xpath_context(e, &format!("rule context '{context}'")))?;
        match value {
            XPathValue::NodeSet(nodes) => {
                for node in nodes {
                    if let Some(matched) = matched_node_from_xpath(doc, &node) {
                        out.push(matched);
                    }
                }
            }
            _ => {
                return Err(Error::Schematron(format!(
                    "rule context '{context}' did not evaluate to a node-set"
                )));
            }
        }
    }
    Ok(out)
}

fn matched_node_from_xpath(doc: &Document, node: &crate::xpath::XPathNode) -> Option<MatchNode> {
    match node.kind {
        XPathNodeKind::Element => node.node.map(MatchNode::Element),
        XPathNodeKind::Attribute => match (node.owner, node.name.as_ref()) {
            (Some(owner), Some(name)) => {
                let value = node.value.clone().or_else(|| {
                    doc.attributes(owner).ok().and_then(|attrs| {
                        attrs
                            .iter()
                            .find(|a| a.name.qualified() == *name)
                            .map(|a| a.value.clone())
                    })
                });
                Some(MatchNode::Attribute {
                    owner,
                    name: name.clone(),
                    value: value.unwrap_or_default(),
                })
            }
            _ => None,
        },
        XPathNodeKind::Text => node.node.map(MatchNode::Other),
        XPathNodeKind::Other => match node.node {
            Some(id) => Some(MatchNode::Other(id)),
            // `//.` / `.` select the document node, which the engine
            // represents without an arena handle.
            None => Some(MatchNode::Document),
        },
        XPathNodeKind::Namespace => None,
    }
}

fn value_to_variable(value: XPathValue) -> XPathVariable {
    match value {
        XPathValue::Boolean(b) => XPathVariable::Boolean(b),
        XPathValue::Number(n) => XPathVariable::Number(n),
        XPathValue::String(s) => XPathVariable::String(s),
        XPathValue::NodeSet(_) => XPathVariable::String(value.to_string_value()),
    }
}

fn xpath_context(error: Error, what: &str) -> Error {
    match error {
        Error::XPath(message) => Error::XPath(format!("{what}: {message}")),
        other => other,
    }
}

fn eval_at(
    doc: &Document,
    evaluator: &XPathEvaluator,
    node: &MatchNode,
    expression: &str,
    namespaces: &HashMap<String, String>,
    variables: &HashMap<String, XPathVariable>,
) -> Result<XPathValue> {
    match node {
        MatchNode::Document => evaluator.evaluate(doc, None, expression, namespaces, variables),
        MatchNode::Element(id) => {
            evaluator.evaluate(doc, Some(*id), expression, namespaces, variables)
        }
        MatchNode::Attribute { owner, name, value } => {
            let local = name.rsplit(':').next().unwrap_or(name).to_string();
            let mut bound = variables.clone();
            bound.insert(
                CTX_VALUE_VAR.to_string(),
                XPathVariable::String(value.clone()),
            );
            bound.insert(
                CTX_NAME_VAR.to_string(),
                XPathVariable::String(name.clone()),
            );
            bound.insert(CTX_LOCAL_NAME_VAR.to_string(), XPathVariable::String(local));
            let rewritten = rewrite_context_expression(expression);
            evaluator.evaluate(doc, Some(*owner), &rewritten, namespaces, &bound)
        }
        MatchNode::Other(id) => {
            let value = doc.content(*id)?;
            let kind = doc.node_kind(*id)?;
            let (name, local_name) = match kind {
                NodeKind::ProcessingInstruction => {
                    let target = doc.node_name(*id)?;
                    (target.clone(), target)
                }
                _ => (String::new(), String::new()),
            };
            let mut bound = variables.clone();
            bound.insert(CTX_VALUE_VAR.to_string(), XPathVariable::String(value));
            bound.insert(CTX_NAME_VAR.to_string(), XPathVariable::String(name));
            bound.insert(
                CTX_LOCAL_NAME_VAR.to_string(),
                XPathVariable::String(local_name),
            );
            let rewritten = rewrite_context_expression(expression);
            let parent = match doc.parent(*id)? {
                Some(parent) if doc.node_kind(parent)? == NodeKind::Element => Some(parent),
                _ => None,
            };
            evaluator.evaluate(doc, parent, &rewritten, namespaces, &bound)
        }
    }
}

/// Rewrites an XPath expression so it can be evaluated with the
/// owner/parent element as the engine context while preserving the
/// non-element context node's value semantics.
///
/// At predicate depth 0:
/// - a standalone `.` becomes the context node's string value variable;
/// - a leading `..` step becomes `.` (the parent/owner element);
/// - bare `name()` / `local-name()` calls become the context node's name
///   variables.
///
/// Inside predicates (`[...]`) nothing is rewritten: those expressions
/// navigate from their own step context and evaluate natively.
fn rewrite_context_expression(expression: &str) -> String {
    let chars: Vec<char> = expression.chars().collect();
    let mut out = String::with_capacity(expression.len() + 96);
    let mut i = 0;
    let mut predicate_depth = 0usize;
    let mut prev_sig: Option<char> = None;
    let mut prev_word = String::new();

    while i < chars.len() {
        let c = chars[i];
        if c == '\'' || c == '"' {
            let quote = c;
            let start = i;
            i += 1;
            while i < chars.len() && chars[i] != quote {
                i += 1;
            }
            if i < chars.len() {
                i += 1;
            }
            out.extend(&chars[start..i]);
            prev_sig = Some(quote);
            prev_word.clear();
            continue;
        }
        if c.is_whitespace() {
            out.push(c);
            i += 1;
            continue;
        }
        if c.is_alphabetic() || c == '_' {
            let start = i;
            i += 1;
            while i < chars.len()
                && (chars[i].is_alphanumeric() || matches!(chars[i], '_' | '-' | '.'))
            {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            let is_name_call = (word == "name" || word == "local-name")
                && predicate_depth == 0
                && !matches!(prev_sig, Some('$') | Some('@') | Some(':'));
            if is_name_call {
                let mut j = i;
                while j < chars.len() && chars[j].is_whitespace() {
                    j += 1;
                }
                if j < chars.len() && chars[j] == '(' {
                    let mut k = j + 1;
                    while k < chars.len() && chars[k].is_whitespace() {
                        k += 1;
                    }
                    if k < chars.len() && chars[k] == ')' {
                        out.push('$');
                        out.push_str(if word == "name" {
                            CTX_NAME_VAR
                        } else {
                            CTX_LOCAL_NAME_VAR
                        });
                        i = k + 1;
                        prev_sig = Some(')');
                        prev_word.clear();
                        continue;
                    }
                }
            }
            out.push_str(&word);
            prev_sig = word.chars().last();
            prev_word = word;
            continue;
        }
        if c == '$' || c == '@' {
            out.push(c);
            prev_sig = Some(c);
            prev_word.clear();
            i += 1;
            continue;
        }
        if c.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '.') {
                i += 1;
            }
            out.extend(&chars[start..i]);
            prev_sig = Some('0');
            prev_word.clear();
            continue;
        }
        if c == '.' {
            // Numeric literal starting with a dot (`.5`).
            if i + 1 < chars.len()
                && chars[i + 1].is_ascii_digit()
                && !matches!(prev_sig, Some(p) if p.is_alphanumeric() || p == '_' || p == ')' || p == ']')
            {
                let start = i;
                i += 1;
                while i < chars.len() && chars[i].is_ascii_digit() {
                    i += 1;
                }
                out.extend(&chars[start..i]);
                prev_sig = Some('0');
                prev_word.clear();
                continue;
            }
            // `..` parent step.
            if i + 1 < chars.len() && chars[i + 1] == '.' {
                let path_start = match prev_sig {
                    None => true,
                    Some(p) => matches!(
                        p,
                        '(' | '[' | ',' | '|' | '=' | '!' | '<' | '>' | '+' | '-' | '*'
                    ),
                } || matches!(prev_word.as_str(), "and" | "or" | "div" | "mod");
                if predicate_depth == 0 && path_start {
                    out.push('.');
                } else {
                    out.push_str("..");
                }
                i += 2;
                prev_sig = Some('.');
                prev_word.clear();
                continue;
            }
            let in_name = matches!(
                prev_sig,
                Some(p) if p.is_alphanumeric() || p == '_' || p == '.' || p == ')'
            );
            if predicate_depth == 0 && !in_name {
                out.push('$');
                out.push_str(CTX_VALUE_VAR);
            } else {
                out.push('.');
            }
            i += 1;
            prev_sig = Some('.');
            prev_word.clear();
            continue;
        }
        if c == '[' {
            predicate_depth += 1;
        } else if c == ']' {
            predicate_depth = predicate_depth.saturating_sub(1);
        }
        out.push(c);
        prev_sig = Some(c);
        prev_word.clear();
        i += 1;
    }
    out
}

fn render_message(
    doc: &Document,
    evaluator: &XPathEvaluator,
    node: &MatchNode,
    parts: &[MessagePart],
    namespaces: &HashMap<String, String>,
    variables: &HashMap<String, XPathVariable>,
) -> Result<String> {
    let mut out = String::new();
    for part in parts {
        match part {
            MessagePart::Text(text) => out.push_str(text),
            MessagePart::Name { path: None } => out.push_str(&context_node_name(doc, node)),
            MessagePart::Name { path: Some(path) } => {
                let value = eval_at(doc, evaluator, node, path, namespaces, variables)
                    .map_err(|e| xpath_context(e, &format!("sch:name path '{path}'")))?;
                out.push_str(&value.to_string_value());
            }
            MessagePart::ValueOf { select } => {
                let value = eval_at(doc, evaluator, node, select, namespaces, variables)
                    .map_err(|e| xpath_context(e, &format!("sch:value-of select '{select}'")))?;
                out.push_str(&value.to_string_value());
            }
        }
    }
    Ok(out.trim().to_string())
}

fn context_node_name(doc: &Document, node: &MatchNode) -> String {
    match node {
        MatchNode::Document => String::new(),
        MatchNode::Element(id) => doc
            .name(*id)
            .map(|name| name.qualified())
            .unwrap_or_default(),
        MatchNode::Attribute { name, .. } => name.clone(),
        MatchNode::Other(id) => match doc.node_kind(*id) {
            Ok(NodeKind::ProcessingInstruction) => doc.node_name(*id).unwrap_or_default(),
            _ => String::new(),
        },
    }
}

// ---------------------------------------------------------------------
// Locations and document order
// ---------------------------------------------------------------------

fn preorder_index(doc: &Document) -> HashMap<NodeId, usize> {
    let mut out = HashMap::new();
    let mut counter = 1usize;
    let mut roots: Vec<NodeId> = Vec::new();
    roots.extend(doc.prolog().iter().copied());
    roots.push(doc.root());
    roots.extend(doc.epilog().iter().copied());
    let mut stack: Vec<NodeId> = roots.into_iter().rev().collect();
    while let Some(id) = stack.pop() {
        if out.contains_key(&id) {
            continue;
        }
        out.insert(id, counter);
        counter += 1;
        if let Ok(children) = doc.child_ids(id) {
            for child in children.into_iter().rev() {
                stack.push(child);
            }
        }
    }
    out
}

fn node_order_key(
    doc: &Document,
    preorder: &HashMap<NodeId, usize>,
    node: &MatchNode,
) -> (usize, u8, usize) {
    match node {
        MatchNode::Document => (0, 0, 0),
        MatchNode::Element(id) | MatchNode::Other(id) => {
            (preorder.get(id).copied().unwrap_or(usize::MAX), 0, 0)
        }
        MatchNode::Attribute { owner, name, .. } => {
            let index = doc
                .attributes(*owner)
                .ok()
                .and_then(|attrs| attrs.iter().position(|a| a.name.qualified() == *name))
                .unwrap_or(0);
            (preorder.get(owner).copied().unwrap_or(usize::MAX), 1, index)
        }
    }
}

fn element_path(doc: &Document, id: NodeId) -> String {
    let mut segments = Vec::new();
    let mut current = Some(id);
    while let Some(node) = current {
        if doc.node_kind(node).ok() == Some(NodeKind::Element) {
            let qualified = doc
                .name(node)
                .map(|name| name.qualified())
                .unwrap_or_default();
            let mut index = 1usize;
            if let Ok(Some(parent)) = doc.parent(node) {
                if doc.node_kind(parent).ok() == Some(NodeKind::Element) {
                    if let Ok(siblings) = doc.child_elements(parent) {
                        for sibling in siblings {
                            if sibling == node {
                                break;
                            }
                            if doc
                                .name(sibling)
                                .map(|name| name.qualified())
                                .ok()
                                .as_deref()
                                == Some(qualified.as_str())
                            {
                                index += 1;
                            }
                        }
                    }
                }
            }
            segments.push(format!("{qualified}[{index}]"));
        }
        current = doc.parent(node).ok().flatten();
    }
    segments.reverse();
    format!("/{}", segments.join("/"))
}

fn sibling_index<F>(doc: &Document, parent: Option<NodeId>, id: NodeId, matches: F) -> usize
where
    F: Fn(&Document, NodeId) -> bool,
{
    let siblings: Vec<NodeId> = match parent {
        Some(parent) => doc.child_ids(parent).unwrap_or_default(),
        None => doc
            .prolog()
            .iter()
            .chain(doc.epilog().iter())
            .copied()
            .collect(),
    };
    let mut index = 0usize;
    for sibling in siblings {
        if matches(doc, sibling) {
            index += 1;
        }
        if sibling == id {
            break;
        }
    }
    index.max(1)
}

fn location_of(doc: &Document, node: &MatchNode) -> Location {
    let (path, span) = match node {
        MatchNode::Document => ("/".to_string(), None),
        MatchNode::Element(id) => (element_path(doc, *id), doc.node_span(*id)),
        MatchNode::Attribute { owner, name, .. } => (
            format!("{}/@{}", element_path(doc, *owner), name),
            doc.node_span(*owner),
        ),
        MatchNode::Other(id) => {
            let parent = doc.parent(*id).ok().flatten();
            let base = parent
                .map(|parent| element_path(doc, parent))
                .unwrap_or_default();
            let kind = doc.node_kind(*id).ok();
            let (label, index) = match kind {
                Some(NodeKind::Text) | Some(NodeKind::CData) => (
                    "text()",
                    sibling_index(doc, parent, *id, |doc, sib| {
                        matches!(doc.node_kind(sib), Ok(NodeKind::Text) | Ok(NodeKind::CData))
                    }),
                ),
                Some(NodeKind::Comment) => (
                    "comment()",
                    sibling_index(doc, parent, *id, |doc, sib| {
                        doc.node_kind(sib).ok() == Some(NodeKind::Comment)
                    }),
                ),
                Some(NodeKind::ProcessingInstruction) => (
                    "processing-instruction()",
                    sibling_index(doc, parent, *id, |doc, sib| {
                        doc.node_kind(sib).ok() == Some(NodeKind::ProcessingInstruction)
                    }),
                ),
                _ => ("node()", sibling_index(doc, parent, *id, |_, _| true)),
            };
            let span = parent.and_then(|parent| doc.node_span(parent));
            (format!("{base}/{label}[{index}]"), span)
        }
    };
    Location {
        path,
        span,
        line: None,
        column: None,
    }
}

fn line_column(source: &[u8], offset: usize) -> (usize, usize) {
    let offset = offset.min(source.len());
    let prefix = &source[..offset];
    let line = prefix.iter().filter(|&&b| b == b'\n').count() + 1;
    let line_start = prefix
        .iter()
        .rposition(|&b| b == b'\n')
        .map(|index| index + 1)
        .unwrap_or(0);
    let column = String::from_utf8_lossy(&prefix[line_start..])
        .chars()
        .count()
        + 1;
    (line, column)
}
