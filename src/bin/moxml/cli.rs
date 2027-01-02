//! The `moxml` command-line interface implementation.
//!
//! Argument parsing is hand-rolled over `std` (no CLI framework
//! dependency). Each subcommand lives in its own function and returns
//! an exit code: 0 success, 1 runtime or verification failure, 2 usage
//! error.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsString;
use std::io::{Read, Write};

use moxml::c14n::{self, CanonicalizeOptions, ExclusiveOptions};
use moxml::document::{Document, Error as DocError, NodeId, NodeKind, SerializeOptions};
use moxml::formatter;
use moxml::relaxng;
use moxml::schematron;
#[cfg(feature = "crypto")]
use moxml::signature::{self, Key, SingleVerificationResult, VerificationCode};
use moxml::xpath::{self, XPathNode, XPathNodeKind, XPathValue};
use moxml::xsd;

use super::help;

/// Maximum `--indent` value accepted by `moxml format`.
const MAX_INDENT: usize = 64;

struct CommandSpec {
    usage: &'static str,
    help: &'static str,
    positionals: &'static str,
    positional_count: usize,
    /// When true the positional count is a minimum and any number of
    /// further positionals is accepted (`fmt [FILE...]`).
    variable_positionals: bool,
    flags: &'static [&'static str],
    value_options: &'static [&'static str],
    repeatable: &'static [&'static str],
}

const XPATH_SPEC: CommandSpec = CommandSpec {
    usage: help::XPATH_USAGE,
    help: help::XPATH_HELP,
    positionals: "<expression> <file|->",
    positional_count: 2,
    variable_positionals: false,
    flags: &["--json"],
    value_options: &["--ns"],
    repeatable: &["--ns"],
};

const VALIDATE_SPEC: CommandSpec = CommandSpec {
    usage: help::VALIDATE_USAGE,
    help: help::VALIDATE_HELP,
    positionals: "<file|->",
    positional_count: 1,
    variable_positionals: false,
    flags: &["--json"],
    value_options: &["--xsd", "--relaxng", "--schematron", "--phase"],
    repeatable: &[],
};

const C14N_SPEC: CommandSpec = CommandSpec {
    usage: help::C14N_USAGE,
    help: help::C14N_HELP,
    positionals: "<file|->",
    positional_count: 1,
    variable_positionals: false,
    flags: &["--with-comments", "--exclusive"],
    value_options: &[],
    repeatable: &[],
};

const DIGEST_SPEC: CommandSpec = CommandSpec {
    usage: help::DIGEST_USAGE,
    help: help::DIGEST_HELP,
    positionals: "<file|->",
    positional_count: 1,
    variable_positionals: false,
    flags: &["--with-comments", "--exclusive"],
    value_options: &[],
    repeatable: &[],
};

const DIFF_SPEC: CommandSpec = CommandSpec {
    usage: help::DIFF_USAGE,
    help: help::DIFF_HELP,
    positionals: "<a> <b>",
    positional_count: 2,
    variable_positionals: false,
    flags: &["--json"],
    value_options: &[],
    repeatable: &[],
};

const FORMAT_SPEC: CommandSpec = CommandSpec {
    usage: help::FORMAT_USAGE,
    help: help::FORMAT_HELP,
    positionals: "<file|->",
    positional_count: 1,
    variable_positionals: false,
    flags: &[],
    value_options: &["--indent"],
    repeatable: &[],
};

const FMT_SPEC: CommandSpec = CommandSpec {
    usage: help::FMT_USAGE,
    help: help::FMT_HELP,
    positionals: "[FILE...]",
    positional_count: 0,
    variable_positionals: true,
    flags: &[
        "--attribute-wrap",
        "--sort-attributes",
        "--preserve-whitespace",
        "--check",
    ],
    value_options: &["--indent"],
    repeatable: &[],
};

const LSP_SPEC: CommandSpec = CommandSpec {
    usage: help::LSP_USAGE,
    help: help::LSP_HELP,
    positionals: "",
    positional_count: 0,
    variable_positionals: false,
    flags: &["--stdio"],
    value_options: &[],
    repeatable: &[],
};

const MCP_SPEC: CommandSpec = CommandSpec {
    usage: help::MCP_USAGE,
    help: help::MCP_HELP,
    positionals: "",
    positional_count: 0,
    variable_positionals: false,
    flags: &["--stdio"],
    value_options: &[],
    repeatable: &[],
};

const VERIFY_SPEC: CommandSpec = CommandSpec {
    usage: help::VERIFY_USAGE,
    help: help::VERIFY_HELP,
    positionals: "<signed-xml>",
    positional_count: 1,
    variable_positionals: false,
    flags: &["--json"],
    value_options: &["--key"],
    repeatable: &[],
};

enum CliError {
    Usage {
        message: String,
        usage: &'static str,
    },
    Runtime(String),
}

impl CliError {
    fn usage(message: impl Into<String>, usage: &'static str) -> CliError {
        CliError::Usage {
            message: message.into(),
            usage,
        }
    }

    fn runtime(message: impl Into<String>) -> CliError {
        CliError::Runtime(message.into())
    }
}

impl From<DocError> for CliError {
    fn from(error: DocError) -> CliError {
        CliError::Runtime(error.to_string())
    }
}

#[derive(Default)]
struct Parsed {
    flags: Vec<String>,
    values: BTreeMap<String, Vec<String>>,
    positionals: Vec<String>,
}

impl Parsed {
    fn flag(&self, name: &str) -> bool {
        self.flags.iter().any(|flag| flag == name)
    }

    fn value(&self, name: &str) -> Option<&str> {
        self.values
            .get(name)
            .and_then(|values| values.first())
            .map(String::as_str)
    }

    fn values(&self, name: &str) -> &[String] {
        self.values.get(name).map(Vec::as_slice).unwrap_or(&[])
    }
}

/// Entry point: dispatches the arguments (program name excluded) and
/// returns the process exit code.
pub fn run(args: Vec<OsString>) -> i32 {
    let mut strings = Vec::with_capacity(args.len());
    for arg in args {
        match arg.into_string() {
            Ok(text) => strings.push(text),
            Err(_) => {
                eprintln!("error: arguments must be valid UTF-8");
                eprintln!();
                eprintln!("{}", help::MAIN_USAGE);
                return 2;
            }
        }
    }
    match dispatch(&strings) {
        Ok(code) => code,
        Err(CliError::Usage { message, usage }) => {
            eprintln!("error: {message}");
            eprintln!();
            eprintln!("{usage}");
            2
        }
        Err(CliError::Runtime(message)) => {
            eprintln!("error: {message}");
            1
        }
    }
}

fn dispatch(args: &[String]) -> Result<i32, CliError> {
    let Some(first) = args.first() else {
        return Err(CliError::usage("missing command", help::MAIN_USAGE));
    };
    match first.as_str() {
        "-h" | "--help" => {
            write_stdout(help::MAIN_HELP);
            Ok(0)
        }
        "-V" | "--version" => {
            write_stdout(&format!("moxml {}\n", env!("CARGO_PKG_VERSION")));
            Ok(0)
        }
        "help" => match args.get(1).map(String::as_str) {
            None => {
                write_stdout(help::MAIN_HELP);
                Ok(0)
            }
            Some(command) => match help::subcommand_help(command) {
                Some(text) => {
                    write_stdout(text);
                    Ok(0)
                }
                None => Err(CliError::usage(
                    format!("unknown command '{command}'"),
                    help::MAIN_USAGE,
                )),
            },
        },
        "xpath" => cmd_xpath(&args[1..]),
        "validate" => cmd_validate(&args[1..]),
        "c14n" => cmd_c14n(&args[1..]),
        "digest" => cmd_digest(&args[1..]),
        "diff" => cmd_diff(&args[1..]),
        "format" => cmd_format(&args[1..]),
        "fmt" => cmd_fmt(&args[1..]),
        "lsp" => cmd_lsp(&args[1..]),
        "mcp" => cmd_mcp(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
        other => Err(CliError::usage(
            format!("unknown command '{other}'"),
            help::MAIN_USAGE,
        )),
    }
}

fn parse_args(args: &[String], spec: &CommandSpec) -> Result<Option<Parsed>, CliError> {
    if args.iter().any(|arg| arg == "-h" || arg == "--help") {
        write_stdout(spec.help);
        return Ok(None);
    }
    let mut parsed = Parsed::default();
    let mut options_done = false;
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if !options_done && arg == "--" {
            options_done = true;
            index += 1;
            continue;
        }
        if !options_done && arg.starts_with("--") && arg.len() > 2 {
            let (name, inline) = match arg.split_once('=') {
                Some((name, value)) => (name, Some(value.to_string())),
                None => (arg.as_str(), None),
            };
            if spec.flags.contains(&name) {
                if inline.is_some() {
                    return Err(CliError::usage(
                        format!("option '{name}' does not take a value"),
                        spec.usage,
                    ));
                }
                parsed.flags.push(name.to_string());
            } else if spec.value_options.contains(&name) {
                let value = match inline {
                    Some(value) => value,
                    None => {
                        index += 1;
                        match args.get(index) {
                            Some(value) => value.clone(),
                            None => {
                                return Err(CliError::usage(
                                    format!("option '{name}' requires a value"),
                                    spec.usage,
                                ))
                            }
                        }
                    }
                };
                if !spec.repeatable.contains(&name) && parsed.values.contains_key(name) {
                    return Err(CliError::usage(
                        format!("option '{name}' may be given only once"),
                        spec.usage,
                    ));
                }
                parsed
                    .values
                    .entry(name.to_string())
                    .or_default()
                    .push(value);
            } else {
                return Err(CliError::usage(
                    format!("unknown option '{name}'"),
                    spec.usage,
                ));
            }
            index += 1;
            continue;
        }
        if !options_done && arg.starts_with('-') && arg.len() > 1 {
            return Err(CliError::usage(
                format!("unknown option '{arg}'"),
                spec.usage,
            ));
        }
        parsed.positionals.push(arg.clone());
        index += 1;
    }
    let positionals_ok = if spec.variable_positionals {
        parsed.positionals.len() >= spec.positional_count
    } else {
        parsed.positionals.len() == spec.positional_count
    };
    if !positionals_ok {
        let message = if spec.variable_positionals {
            format!(
                "expected at least {} positional argument(s) ({}), got {}",
                spec.positional_count,
                spec.positionals,
                parsed.positionals.len()
            )
        } else {
            format!(
                "expected {} positional argument(s) ({}), got {}",
                spec.positional_count,
                spec.positionals,
                parsed.positionals.len()
            )
        };
        return Err(CliError::usage(message, spec.usage));
    }
    Ok(Some(parsed))
}

fn write_stdout(text: &str) {
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let _ = out.write_all(text.as_bytes());
    let _ = out.flush();
}

fn print_lines(lines: &[String]) {
    if lines.is_empty() {
        return;
    }
    let mut text = lines.join("\n");
    text.push('\n');
    write_stdout(&text);
}

fn print_text(text: &str) {
    if text.is_empty() {
        return;
    }
    let mut output = text.to_string();
    if !output.ends_with('\n') {
        output.push('\n');
    }
    write_stdout(&output);
}

fn print_json(value: &serde_json::Value) -> Result<(), CliError> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|e| CliError::runtime(format!("cannot serialize JSON output: {e}")))?;
    print_text(&text);
    Ok(())
}

fn read_input(path: &str) -> Result<Vec<u8>, CliError> {
    if path == "-" {
        let mut buffer = Vec::new();
        std::io::stdin()
            .read_to_end(&mut buffer)
            .map_err(|e| CliError::runtime(format!("cannot read standard input: {e}")))?;
        Ok(buffer)
    } else {
        std::fs::read(path).map_err(|e| CliError::runtime(format!("cannot read '{path}': {e}")))
    }
}

fn input_label(path: &str) -> String {
    if path == "-" {
        "standard input".to_string()
    } else {
        format!("'{path}'")
    }
}

fn parse_document(path: &str) -> Result<Document, CliError> {
    let bytes = read_input(path)?;
    Document::parse(&bytes)
        .map_err(|e| CliError::runtime(format!("cannot parse {}: {e}", input_label(path))))
}

// ---------------------------------------------------------------------------
// xpath
// ---------------------------------------------------------------------------

fn cmd_xpath(args: &[String]) -> Result<i32, CliError> {
    let Some(parsed) = parse_args(args, &XPATH_SPEC)? else {
        return Ok(0);
    };
    let expression = &parsed.positionals[0];
    let file = &parsed.positionals[1];
    let namespaces = parse_namespaces(parsed.values("--ns"))?;
    let doc = parse_document(file)?;
    let value = xpath::evaluate(&doc, expression, &namespaces)
        .map_err(|e| CliError::runtime(e.to_string()))?;
    if parsed.flag("--json") {
        let json = xpath_json(&doc, &value);
        print_json(&json)?;
    } else {
        let lines: Vec<String> = match &value {
            XPathValue::NodeSet(nodes) => nodes
                .iter()
                .map(|node| render_xpath_node(&doc, node))
                .collect::<Result<Vec<_>, CliError>>()?,
            _ => vec![value.to_string_value()],
        };
        print_lines(&lines);
    }
    Ok(0)
}

fn parse_namespaces(bindings: &[String]) -> Result<HashMap<String, String>, CliError> {
    let mut namespaces = HashMap::new();
    for binding in bindings {
        let Some((prefix, uri)) = binding.split_once('=') else {
            return Err(CliError::usage(
                format!("invalid --ns binding '{binding}': expected prefix=uri"),
                help::XPATH_USAGE,
            ));
        };
        if prefix.is_empty() || uri.is_empty() {
            return Err(CliError::usage(
                format!("invalid --ns binding '{binding}': prefix and URI must be non-empty"),
                help::XPATH_USAGE,
            ));
        }
        if let Some(previous) = namespaces.insert(prefix.to_string(), uri.to_string()) {
            if previous != uri {
                return Err(CliError::usage(
                    format!(
                        "namespace prefix '{prefix}' is bound to both '{previous}' and '{uri}'"
                    ),
                    help::XPATH_USAGE,
                ));
            }
        }
    }
    Ok(namespaces)
}

fn render_xpath_node(doc: &Document, node: &XPathNode) -> Result<String, CliError> {
    match node.kind {
        XPathNodeKind::Element | XPathNodeKind::Other => match node.node {
            Some(id) => Ok(doc.to_xml_node(id)?),
            None => Ok(node
                .value
                .clone()
                .or_else(|| node.name.clone())
                .unwrap_or_default()),
        },
        XPathNodeKind::Attribute | XPathNodeKind::Namespace | XPathNodeKind::Text => {
            Ok(node.value.clone().unwrap_or_default())
        }
    }
}

fn xpath_json(doc: &Document, value: &XPathValue) -> serde_json::Value {
    match value {
        XPathValue::NodeSet(nodes) => serde_json::Value::Array(
            nodes
                .iter()
                .map(|node| xpath_node_json(doc, node))
                .collect(),
        ),
        XPathValue::Boolean(flag) => serde_json::Value::Bool(*flag),
        XPathValue::Number(number) => xpath_number_json(*number),
        XPathValue::String(text) => serde_json::Value::String(text.clone()),
    }
}

fn xpath_number_json(number: f64) -> serde_json::Value {
    if number.is_nan() {
        return serde_json::Value::String("NaN".to_string());
    }
    if number.is_infinite() {
        let label = if number.is_sign_positive() {
            "Infinity"
        } else {
            "-Infinity"
        };
        return serde_json::Value::String(label.to_string());
    }
    const MAX_EXACT_INTEGER: f64 = 9_007_199_254_740_992.0;
    if number.fract() == 0.0 && number.abs() < MAX_EXACT_INTEGER {
        return serde_json::Value::from(number as i64);
    }
    serde_json::Number::from_f64(number)
        .map(serde_json::Value::Number)
        .unwrap_or(serde_json::Value::Null)
}

fn xpath_node_json(doc: &Document, node: &XPathNode) -> serde_json::Value {
    let kind = xpath_node_kind(doc, node);
    let name = xpath_node_name(doc, node);
    let path = xpath_node_path(doc, node);
    let value = node.value.clone().unwrap_or_default();
    let xml = match node.kind {
        XPathNodeKind::Attribute | XPathNodeKind::Namespace => None,
        _ => node.node.and_then(|id| doc.to_xml_node(id).ok()),
    };
    serde_json::json!({
        "kind": kind,
        "name": name,
        "path": path,
        "value": value,
        "xml": xml,
    })
}

fn xpath_node_kind(doc: &Document, node: &XPathNode) -> &'static str {
    match node.kind {
        XPathNodeKind::Element => "element",
        XPathNodeKind::Attribute => "attribute",
        XPathNodeKind::Text => "text",
        XPathNodeKind::Namespace => "namespace",
        XPathNodeKind::Other => match node.node.and_then(|id| doc.node_kind(id).ok()) {
            Some(NodeKind::Comment) => "comment",
            Some(NodeKind::ProcessingInstruction) => "processing-instruction",
            Some(NodeKind::CData) => "cdata",
            Some(NodeKind::Text) => "text",
            Some(NodeKind::EntityReference) => "entity-reference",
            _ => "other",
        },
    }
}

fn xpath_node_name(doc: &Document, node: &XPathNode) -> Option<String> {
    if let Some(name) = &node.name {
        return Some(name.clone());
    }
    match node.kind {
        XPathNodeKind::Element => node
            .node
            .and_then(|id| doc.name(id).ok().map(|name| name.qualified())),
        _ => None,
    }
}

fn xpath_node_path(doc: &Document, node: &XPathNode) -> Option<String> {
    match node.kind {
        XPathNodeKind::Attribute => {
            let owner = node.owner?;
            let owner_path = document_node_path(doc, owner)?;
            let name = node.name.as_deref().unwrap_or("");
            Some(format!("{owner_path}/@{name}"))
        }
        XPathNodeKind::Namespace => {
            let owner = node.owner?;
            let owner_path = document_node_path(doc, owner)?;
            let prefix = node.name.as_deref().unwrap_or("");
            Some(format!("{owner_path}/namespace::{prefix}"))
        }
        _ => document_node_path(doc, node.node?),
    }
}

fn document_node_path(doc: &Document, id: NodeId) -> Option<String> {
    let kind = doc.node_kind(id).ok()?;
    match kind {
        NodeKind::Element => doc.node_path(id).ok(),
        NodeKind::Text => Some(format!("{}/text()", parent_element_path(doc, id)?)),
        NodeKind::CData => Some(format!("{}/cdata()", parent_element_path(doc, id)?)),
        NodeKind::Comment => Some(format!("{}/comment()", parent_element_path(doc, id)?)),
        NodeKind::ProcessingInstruction => Some(format!(
            "{}/processing-instruction()",
            parent_element_path(doc, id)?
        )),
        NodeKind::EntityReference => Some(format!(
            "{}/entity-reference()",
            parent_element_path(doc, id)?
        )),
    }
}

fn parent_element_path(doc: &Document, id: NodeId) -> Option<String> {
    let parent = doc.parent(id).ok()??;
    document_node_path(doc, parent)
}

// ---------------------------------------------------------------------------
// validate
// ---------------------------------------------------------------------------

struct Finding {
    validator: &'static str,
    message: String,
    path: Option<String>,
    line: Option<usize>,
    column: Option<usize>,
    /// Whether the finding makes the document invalid. Every XSD and
    /// RELAX NG finding fails validation; for Schematron, failed
    /// assertions fail validation and fired reports are informational.
    failing: bool,
    kind: Option<&'static str>,
    pattern: Option<String>,
    rule: Option<String>,
    assertion: Option<String>,
    test: Option<String>,
}

impl Finding {
    fn to_json(&self) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        map.insert("validator".to_string(), serde_json::json!(self.validator));
        if let Some(kind) = self.kind {
            map.insert("kind".to_string(), serde_json::json!(kind));
        }
        map.insert("message".to_string(), serde_json::json!(self.message));
        map.insert("path".to_string(), serde_json::json!(self.path));
        map.insert("line".to_string(), serde_json::json!(self.line));
        map.insert("column".to_string(), serde_json::json!(self.column));
        if let Some(pattern) = &self.pattern {
            map.insert("pattern".to_string(), serde_json::json!(pattern));
        }
        if let Some(rule) = &self.rule {
            map.insert("rule".to_string(), serde_json::json!(rule));
        }
        if let Some(assertion) = &self.assertion {
            map.insert("assertion".to_string(), serde_json::json!(assertion));
        }
        if let Some(test) = &self.test {
            map.insert("test".to_string(), serde_json::json!(test));
        }
        serde_json::Value::Object(map)
    }

    fn human(&self) -> String {
        let mut line = format!("{}: {}", self.validator, self.message);
        if let Some(kind) = self.kind {
            line.push_str(&format!(" [kind: {kind}]"));
        }
        if let Some(pattern) = &self.pattern {
            line.push_str(&format!(" [pattern: {pattern}]"));
        }
        if let Some(rule) = &self.rule {
            line.push_str(&format!(" [rule: {rule}]"));
        }
        if let Some(assertion) = &self.assertion {
            line.push_str(&format!(" [assertion: {assertion}]"));
        }
        if let Some(path) = &self.path {
            line.push_str(&format!(" [path: {path}]"));
        }
        match (self.line, self.column) {
            (Some(line_number), Some(column)) => {
                line.push_str(&format!(" [line {line_number}, column {column}]"))
            }
            (Some(line_number), None) => line.push_str(&format!(" [line {line_number}]")),
            (None, Some(column)) => line.push_str(&format!(" [column {column}]")),
            (None, None) => {}
        }
        line
    }
}

fn cmd_validate(args: &[String]) -> Result<i32, CliError> {
    let Some(parsed) = parse_args(args, &VALIDATE_SPEC)? else {
        return Ok(0);
    };
    let file = &parsed.positionals[0];
    let xsd_path = parsed.value("--xsd");
    let relaxng_path = parsed.value("--relaxng");
    let schematron_path = parsed.value("--schematron");
    let phase = parsed.value("--phase");
    if xsd_path.is_none() && relaxng_path.is_none() && schematron_path.is_none() {
        return Err(CliError::usage(
            "validate requires --xsd <schema>, --relaxng <schema> or --schematron <schema>",
            help::VALIDATE_USAGE,
        ));
    }
    if phase.is_some() && schematron_path.is_none() {
        return Err(CliError::usage(
            "--phase requires --schematron <schema>",
            help::VALIDATE_USAGE,
        ));
    }
    let xsd_schema =
        match xsd_path {
            Some(path) => Some(xsd::Schema::compile_file(path).map_err(|e| {
                CliError::runtime(format!("cannot compile XSD schema '{path}': {e}"))
            })?),
            None => None,
        };
    let relaxng_schema = match relaxng_path {
        Some(path) => Some(relaxng::Schema::compile_file(path).map_err(|e| {
            CliError::runtime(format!("cannot compile RELAX NG schema '{path}': {e}"))
        })?),
        None => None,
    };
    let schematron_schema = match schematron_path {
        Some(path) => Some(schematron::SchematronSchema::parse_file(path).map_err(|e| {
            CliError::runtime(format!("cannot compile Schematron schema '{path}': {e}"))
        })?),
        None => None,
    };
    let bytes = read_input(file)?;
    let doc = Document::parse(&bytes)
        .map_err(|e| CliError::runtime(format!("cannot parse {}: {e}", input_label(file))))?;
    let mut findings = Vec::new();
    if let Some(schema) = &xsd_schema {
        for error in schema.validate(&doc) {
            findings.push(Finding {
                validator: "xsd",
                message: error.message,
                path: error.path,
                line: error.line,
                column: error.column,
                failing: true,
                kind: None,
                pattern: None,
                rule: None,
                assertion: None,
                test: None,
            });
        }
    }
    if let Some(schema) = &relaxng_schema {
        let errors = schema
            .validate_errors(&doc)
            .map_err(|e| CliError::runtime(format!("RELAX NG validation failed: {e}")))?;
        for error in errors {
            let located = error.line > 0;
            findings.push(Finding {
                validator: "relaxng",
                message: error.message,
                path: None,
                line: if located {
                    Some(error.line as usize)
                } else {
                    None
                },
                column: if located {
                    Some(error.column.max(0) as usize)
                } else {
                    None
                },
                failing: true,
                kind: None,
                pattern: None,
                rule: None,
                assertion: None,
                test: None,
            });
        }
    }
    if let Some(schema) = &schematron_schema {
        let options = schematron::ValidateOptions {
            phase: phase.map(str::to_string),
        };
        let errors = schema
            .validate_xml_with_options(&bytes, &options)
            .map_err(|e| CliError::runtime(format!("Schematron validation failed: {e}")))?;
        for error in errors {
            let is_assert = error.is_assert();
            findings.push(Finding {
                validator: "schematron",
                message: error.message,
                path: Some(error.location.path),
                line: error.location.line,
                column: error.location.column,
                failing: is_assert,
                kind: Some(if is_assert {
                    "failed-assert"
                } else {
                    "successful-report"
                }),
                pattern: error.pattern_id,
                rule: error.rule_id,
                assertion: error.assertion_id,
                test: Some(error.test),
            });
        }
    }
    let valid = findings.iter().all(|finding| !finding.failing);
    if parsed.flag("--json") {
        let findings_json: Vec<serde_json::Value> = findings.iter().map(Finding::to_json).collect();
        let value = serde_json::json!({
            "file": file,
            "valid": valid,
            "findings": findings_json,
        });
        print_json(&value)?;
    } else if findings.is_empty() {
        print_lines(&["valid".to_string()]);
    } else {
        let lines: Vec<String> = findings.iter().map(Finding::human).collect();
        print_lines(&lines);
    }
    Ok(if valid { 0 } else { 1 })
}

// ---------------------------------------------------------------------------
// c14n / digest
// ---------------------------------------------------------------------------

fn canonical_form(
    doc: &Document,
    with_comments: bool,
    exclusive: bool,
) -> Result<String, CliError> {
    if exclusive {
        let options = ExclusiveOptions {
            with_comments,
            inclusive_namespaces: Vec::new(),
        };
        c14n::canonicalize_exclusive(doc, &options).map_err(|e| CliError::runtime(e.to_string()))
    } else {
        let options = CanonicalizeOptions { with_comments };
        c14n::canonicalize(doc, &options).map_err(|e| CliError::runtime(e.to_string()))
    }
}

fn cmd_c14n(args: &[String]) -> Result<i32, CliError> {
    let Some(parsed) = parse_args(args, &C14N_SPEC)? else {
        return Ok(0);
    };
    let doc = parse_document(&parsed.positionals[0])?;
    let canonical = canonical_form(
        &doc,
        parsed.flag("--with-comments"),
        parsed.flag("--exclusive"),
    )?;
    print_text(&canonical);
    Ok(0)
}

fn cmd_digest(args: &[String]) -> Result<i32, CliError> {
    let Some(parsed) = parse_args(args, &DIGEST_SPEC)? else {
        return Ok(0);
    };
    let doc = parse_document(&parsed.positionals[0])?;
    let with_comments = parsed.flag("--with-comments");
    let digest = if parsed.flag("--exclusive") {
        let canonical = canonical_form(&doc, with_comments, true)?;
        sha256_hex(canonical.as_bytes())
    } else {
        c14n::canonical_digest(&doc, &CanonicalizeOptions { with_comments })
            .map_err(|e| CliError::runtime(e.to_string()))?
    };
    print_text(&digest);
    Ok(0)
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

// ---------------------------------------------------------------------------
// diff
// ---------------------------------------------------------------------------

struct ElementSnapshot {
    path: String,
    qualified_name: String,
    expanded_name: String,
    namespaces: BTreeMap<String, String>,
    attributes: BTreeMap<String, String>,
    text: String,
}

struct Change {
    op: &'static str,
    kind: &'static str,
    path: String,
    name: Option<String>,
    before: Option<String>,
    after: Option<String>,
}

impl Change {
    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "op": self.op,
            "kind": self.kind,
            "path": self.path,
            "name": self.name,
            "before": self.before,
            "after": self.after,
        })
    }

    fn human(&self) -> String {
        match self.kind {
            "element" => format!(
                "{} element {} <{}>",
                change_sign(self.op),
                self.path,
                self.name.as_deref().unwrap_or("")
            ),
            "attribute" | "namespace" => {
                let label = self.name.clone().unwrap_or_else(|| "(default)".to_string());
                match (self.op, self.before.as_deref(), self.after.as_deref()) {
                    ("changed", Some(before), Some(after)) => format!(
                        "~ {} {} {}: {:?} -> {:?}",
                        self.kind, self.path, label, before, after
                    ),
                    ("removed", Some(before), _) => {
                        format!("- {} {} {}: {:?}", self.kind, self.path, label, before)
                    }
                    ("added", _, Some(after)) => {
                        format!("+ {} {} {}: {:?}", self.kind, self.path, label, after)
                    }
                    _ => format!(
                        "{} {} {} {}",
                        change_sign(self.op),
                        self.kind,
                        self.path,
                        label
                    ),
                }
            }
            _ => format!(
                "~ {} {}: {:?} -> {:?}",
                self.kind,
                self.path,
                self.before.as_deref().unwrap_or(""),
                self.after.as_deref().unwrap_or("")
            ),
        }
    }
}

fn change_sign(op: &str) -> &'static str {
    match op {
        "added" => "+",
        "removed" => "-",
        _ => "~",
    }
}

fn cmd_diff(args: &[String]) -> Result<i32, CliError> {
    let Some(parsed) = parse_args(args, &DIFF_SPEC)? else {
        return Ok(0);
    };
    let left_path = &parsed.positionals[0];
    let right_path = &parsed.positionals[1];
    if left_path == "-" && right_path == "-" {
        return Err(CliError::usage(
            "only one of the two documents may be read from standard input",
            help::DIFF_USAGE,
        ));
    }
    let left_doc = parse_document(left_path)?;
    let right_doc = parse_document(right_path)?;
    let left = snapshot_document(&left_doc)?;
    let right = snapshot_document(&right_doc)?;
    let changes = diff_snapshots(&left, &right);
    if parsed.flag("--json") {
        let changes_json: Vec<serde_json::Value> = changes.iter().map(Change::to_json).collect();
        let value = serde_json::json!({
            "equal": changes.is_empty(),
            "changes": changes_json,
        });
        print_json(&value)?;
    } else {
        let lines: Vec<String> = changes.iter().map(Change::human).collect();
        print_lines(&lines);
    }
    Ok(0)
}

fn snapshot_document(doc: &Document) -> Result<Vec<ElementSnapshot>, CliError> {
    let mut snapshots = Vec::new();
    let mut stack = vec![doc.root()];
    while let Some(id) = stack.pop() {
        let path = doc.node_path(id)?;
        let qualified_name = doc.name(id)?.qualified();
        let expanded_name = doc.expanded_name(id)?;
        let mut namespaces = BTreeMap::new();
        for declaration in doc.namespace_declarations(id)? {
            namespaces.insert(declaration.prefix.unwrap_or_default(), declaration.uri);
        }
        let mut attributes = BTreeMap::new();
        for attribute in doc.attributes(id)? {
            attributes.insert(attribute.name.qualified(), attribute.value.clone());
        }
        let text = doc.text(id)?;
        snapshots.push(ElementSnapshot {
            path,
            qualified_name,
            expanded_name,
            namespaces,
            attributes,
            text,
        });
        let children = doc.child_elements(id)?;
        for child in children.into_iter().rev() {
            stack.push(child);
        }
    }
    Ok(snapshots)
}

fn diff_snapshots(left: &[ElementSnapshot], right: &[ElementSnapshot]) -> Vec<Change> {
    let right_by_path: HashMap<&str, &ElementSnapshot> = right
        .iter()
        .map(|snapshot| (snapshot.path.as_str(), snapshot))
        .collect();
    let left_by_path: HashMap<&str, &ElementSnapshot> = left
        .iter()
        .map(|snapshot| (snapshot.path.as_str(), snapshot))
        .collect();
    let mut changes = Vec::new();
    for before in left {
        match right_by_path.get(before.path.as_str()) {
            None => changes.push(Change {
                op: "removed",
                kind: "element",
                path: before.path.clone(),
                name: Some(before.qualified_name.clone()),
                before: None,
                after: None,
            }),
            Some(after) => diff_element(before, after, &mut changes),
        }
    }
    for after in right {
        if !left_by_path.contains_key(after.path.as_str()) {
            changes.push(Change {
                op: "added",
                kind: "element",
                path: after.path.clone(),
                name: Some(after.qualified_name.clone()),
                before: None,
                after: None,
            });
        }
    }
    changes
}

fn diff_element(before: &ElementSnapshot, after: &ElementSnapshot, changes: &mut Vec<Change>) {
    if before.expanded_name != after.expanded_name {
        changes.push(Change {
            op: "changed",
            kind: "name",
            path: before.path.clone(),
            name: None,
            before: Some(before.expanded_name.clone()),
            after: Some(after.expanded_name.clone()),
        });
    }
    let mut prefixes: BTreeSet<&str> = BTreeSet::new();
    prefixes.extend(before.namespaces.keys().map(String::as_str));
    prefixes.extend(after.namespaces.keys().map(String::as_str));
    for prefix in prefixes {
        let name = if prefix.is_empty() {
            None
        } else {
            Some(prefix.to_string())
        };
        match (before.namespaces.get(prefix), after.namespaces.get(prefix)) {
            (Some(left), Some(right)) if left != right => changes.push(Change {
                op: "changed",
                kind: "namespace",
                path: before.path.clone(),
                name,
                before: Some(left.clone()),
                after: Some(right.clone()),
            }),
            (Some(left), None) => changes.push(Change {
                op: "removed",
                kind: "namespace",
                path: before.path.clone(),
                name,
                before: Some(left.clone()),
                after: None,
            }),
            (None, Some(right)) => changes.push(Change {
                op: "added",
                kind: "namespace",
                path: before.path.clone(),
                name,
                before: None,
                after: Some(right.clone()),
            }),
            _ => {}
        }
    }
    let mut attribute_names: BTreeSet<&str> = BTreeSet::new();
    attribute_names.extend(before.attributes.keys().map(String::as_str));
    attribute_names.extend(after.attributes.keys().map(String::as_str));
    for name in attribute_names {
        match (before.attributes.get(name), after.attributes.get(name)) {
            (Some(left), Some(right)) if left != right => changes.push(Change {
                op: "changed",
                kind: "attribute",
                path: before.path.clone(),
                name: Some(name.to_string()),
                before: Some(left.clone()),
                after: Some(right.clone()),
            }),
            (Some(left), None) => changes.push(Change {
                op: "removed",
                kind: "attribute",
                path: before.path.clone(),
                name: Some(name.to_string()),
                before: Some(left.clone()),
                after: None,
            }),
            (None, Some(right)) => changes.push(Change {
                op: "added",
                kind: "attribute",
                path: before.path.clone(),
                name: Some(name.to_string()),
                before: None,
                after: Some(right.clone()),
            }),
            _ => {}
        }
    }
    if before.text != after.text {
        changes.push(Change {
            op: "changed",
            kind: "text",
            path: before.path.clone(),
            name: None,
            before: Some(before.text.clone()),
            after: Some(after.text.clone()),
        });
    }
}

// ---------------------------------------------------------------------------
// format
// ---------------------------------------------------------------------------

fn cmd_format(args: &[String]) -> Result<i32, CliError> {
    let Some(parsed) = parse_args(args, &FORMAT_SPEC)? else {
        return Ok(0);
    };
    let indent = match parsed.value("--indent") {
        None => 2,
        Some(raw) => match raw.parse::<usize>() {
            Ok(value) if value <= MAX_INDENT => value,
            Ok(_) => {
                return Err(CliError::usage(
                    format!("--indent must be between 0 and {MAX_INDENT}"),
                    help::FORMAT_USAGE,
                ))
            }
            Err(_) => {
                return Err(CliError::usage(
                    format!("invalid --indent value '{raw}': expected a non-negative integer"),
                    help::FORMAT_USAGE,
                ))
            }
        },
    };
    let doc = parse_document(&parsed.positionals[0])?;
    let options = SerializeOptions {
        indent: if indent == 0 { None } else { Some(indent) },
        ..SerializeOptions::default()
    };
    let output = doc
        .to_xml_with(&options)
        .map_err(|e| CliError::runtime(e.to_string()))?;
    print_text(&output);
    Ok(0)
}

// ---------------------------------------------------------------------------
// fmt
// ---------------------------------------------------------------------------

fn cmd_fmt(args: &[String]) -> Result<i32, CliError> {
    let Some(parsed) = parse_args(args, &FMT_SPEC)? else {
        return Ok(0);
    };
    let indent = match parsed.value("--indent") {
        None => 2,
        Some(raw) => match raw.parse::<usize>() {
            Ok(value) if value <= formatter::MAX_INDENT => value,
            Ok(_) => {
                return Err(CliError::usage(
                    format!("--indent must be between 0 and {}", formatter::MAX_INDENT),
                    help::FMT_USAGE,
                ))
            }
            Err(_) => {
                return Err(CliError::usage(
                    format!("invalid --indent value '{raw}': expected a non-negative integer"),
                    help::FMT_USAGE,
                ))
            }
        },
    };
    let options = formatter::Options {
        indent,
        attribute_wrap: parsed.flag("--attribute-wrap"),
        sort_attributes: parsed.flag("--sort-attributes"),
        preserve_whitespace: parsed.flag("--preserve-whitespace"),
    };
    let check = parsed.flag("--check");
    let files = &parsed.positionals;

    if files.is_empty() || (files.len() == 1 && files[0] == "-") {
        let bytes = read_input("-")?;
        let formatted = format_for_cli("-", &bytes, &options)?;
        if check {
            return Ok(if formatted.as_bytes() == bytes.as_slice() {
                0
            } else {
                1
            });
        }
        write_stdout(&formatted);
        return Ok(0);
    }
    if files.iter().any(|file| file == "-") {
        return Err(CliError::usage(
            "standard input '-' cannot be combined with file arguments",
            help::FMT_USAGE,
        ));
    }
    let mut unformatted: Vec<&str> = Vec::new();
    for file in files {
        let bytes = std::fs::read(file)
            .map_err(|error| CliError::runtime(format!("cannot read '{file}': {error}")))?;
        let formatted = format_for_cli(file, &bytes, &options)?;
        if formatted.as_bytes() == bytes.as_slice() {
            continue;
        }
        if check {
            unformatted.push(file);
        } else {
            std::fs::write(file, formatted.as_bytes())
                .map_err(|error| CliError::runtime(format!("cannot write '{file}': {error}")))?;
        }
    }
    if check {
        if unformatted.is_empty() {
            return Ok(0);
        }
        let mut text = unformatted.join("\n");
        text.push('\n');
        write_stdout(&text);
        return Ok(1);
    }
    Ok(0)
}

fn format_for_cli(
    path: &str,
    bytes: &[u8],
    options: &formatter::Options,
) -> Result<String, CliError> {
    formatter::format_bytes(bytes, options)
        .map_err(|error| CliError::runtime(format!("cannot parse {}: {error}", input_label(path))))
}

// ---------------------------------------------------------------------------
// lsp
// ---------------------------------------------------------------------------

fn cmd_lsp(args: &[String]) -> Result<i32, CliError> {
    let Some(_parsed) = parse_args(args, &LSP_SPEC)? else {
        return Ok(0);
    };
    Ok(moxml::lsp::run_stdio())
}

// ---------------------------------------------------------------------------
// mcp
// ---------------------------------------------------------------------------

fn cmd_mcp(args: &[String]) -> Result<i32, CliError> {
    let Some(_parsed) = parse_args(args, &MCP_SPEC)? else {
        return Ok(0);
    };
    Ok(moxml::mcp::run_stdio())
}

// ---------------------------------------------------------------------------
// verify
// ---------------------------------------------------------------------------

#[cfg(feature = "crypto")]
fn cmd_verify(args: &[String]) -> Result<i32, CliError> {
    let Some(parsed) = parse_args(args, &VERIFY_SPEC)? else {
        return Ok(0);
    };
    let file = &parsed.positionals[0];
    let key = match parsed.value("--key") {
        Some(path) => {
            let pem = std::fs::read_to_string(path)
                .map_err(|e| CliError::runtime(format!("cannot read key file '{path}': {e}")))?;
            Some(
                Key::from_pem(&pem)
                    .map_err(|e| CliError::runtime(format!("invalid key in '{path}': {e}")))?,
            )
        }
        None => None,
    };
    let doc = parse_document(file)?;
    let (valid, verification, mut error) = match signature::verify(&doc, key.as_ref()) {
        Ok(result) => {
            if result.signature_count() == 0 {
                (
                    false,
                    None,
                    Some("no ds:Signature element found".to_string()),
                )
            } else {
                (result.is_valid(), Some(result), None)
            }
        }
        Err(e) => (false, None, Some(e.to_string())),
    };
    // A failed signature carries an explicit outcome code: surface its
    // diagnostic as the top-level error.
    if !valid && error.is_none() {
        if let Some(result) = &verification {
            if let Some(single) = result.results.iter().find(|single| !single.is_valid()) {
                error = Some(match single.code {
                    VerificationCode::KeyUnavailable => {
                        "verification key unavailable: pass --key <pem-file> or embed KeyInfo in the signature"
                            .to_string()
                    }
                    VerificationCode::MalformedSignature => {
                        "signature verification failed: incomplete signature data".to_string()
                    }
                    VerificationCode::InvalidSignature => {
                        "signature verification failed: signature value does not verify".to_string()
                    }
                    VerificationCode::DigestMismatch => {
                        "signature verification failed: reference digest mismatch".to_string()
                    }
                    VerificationCode::MissingReference => {
                        "signature verification failed: no reference to verify".to_string()
                    }
                    VerificationCode::ReferenceNotFound => {
                        "signature verification failed: reference does not resolve".to_string()
                    }
                    VerificationCode::AmbiguousId => {
                        "signature verification failed: reference Id is ambiguous".to_string()
                    }
                    VerificationCode::UnsupportedTransform => {
                        "signature verification failed: unsupported transform".to_string()
                    }
                    VerificationCode::UnsupportedAlgorithm => {
                        "signature verification failed: unsupported algorithm".to_string()
                    }
                    VerificationCode::PartialCoverage => {
                        "signature verification failed: signature does not cover the document root"
                            .to_string()
                    }
                    VerificationCode::Valid | VerificationCode::Other => single
                        .error
                        .as_ref()
                        .map(|error| error.to_string())
                        .unwrap_or_else(|| "signature verification failed".to_string()),
                });
            }
        }
    }
    let signature_count = verification
        .as_ref()
        .map(|result| result.signature_count())
        .unwrap_or(0);
    if parsed.flag("--json") {
        let signatures: Vec<serde_json::Value> = verification
            .as_ref()
            .map(|result| result.results.iter().map(verification_json).collect())
            .unwrap_or_default();
        let value = serde_json::json!({
            "file": file,
            "valid": valid,
            "signature_count": signature_count,
            "error": error,
            "signatures": signatures,
        });
        print_json(&value)?;
    } else {
        let mut lines = vec![
            format!("valid: {}", if valid { "yes" } else { "no" }),
            format!("signatures: {signature_count}"),
        ];
        if let Some(result) = &verification {
            for (index, single) in result.results.iter().enumerate() {
                lines.push(format!(
                    "signature {}: {}",
                    index + 1,
                    if single.is_valid() {
                        "valid"
                    } else {
                        "invalid"
                    }
                ));
                if single.code != VerificationCode::Valid {
                    lines.push(format!("  code: {}", single.code.as_str()));
                }
                if !single.coverage.covers_root && single.coverage.unsigned_elements > 0 {
                    lines.push(format!(
                        "  unsigned elements: {}",
                        single.coverage.unsigned_elements
                    ));
                }
                for reference in &single.references {
                    let uri = reference.uri.as_deref().unwrap_or("");
                    lines.push(format!(
                        "  reference {:?}: {}",
                        uri,
                        if reference.is_valid() {
                            "valid"
                        } else {
                            "invalid"
                        }
                    ));
                    if !reference.is_valid() {
                        lines.push(format!("    expected: {}", reference.expected));
                        lines.push(format!("    computed: {}", reference.computed));
                    }
                }
                if let Some(signature_error) = &single.error {
                    lines.push(format!("  error: {signature_error}"));
                }
            }
        }
        if let Some(top_error) = &error {
            lines.push(format!("error: {top_error}"));
        }
        print_lines(&lines);
    }
    Ok(if valid { 0 } else { 1 })
}

#[cfg(feature = "crypto")]
fn verification_json(single: &SingleVerificationResult) -> serde_json::Value {
    let references: Vec<serde_json::Value> = single
        .references
        .iter()
        .map(|reference| {
            serde_json::json!({
                "uri": reference.uri,
                "digest_method": reference.digest_method,
                "expected": reference.expected,
                "computed": reference.computed,
                "valid": reference.is_valid(),
            })
        })
        .collect();
    serde_json::json!({
        "signature_id": single.signature_id,
        "valid": single.is_valid(),
        "signature_valid": single.signature_valid,
        "code": single.code.as_str(),
        "coverage": {
            "covers_root": single.coverage.covers_root,
            "unsigned_elements": single.coverage.unsigned_elements,
        },
        "error": single.error.as_ref().map(|error| error.to_string()),
        "references": references,
    })
}

#[cfg(not(feature = "crypto"))]
fn cmd_verify(args: &[String]) -> Result<i32, CliError> {
    let Some(_parsed) = parse_args(args, &VERIFY_SPEC)? else {
        return Ok(0);
    };
    Err(CliError::runtime(
        "this build was compiled without the `crypto` feature; XML Signature verification is unavailable (rebuild with --features crypto)",
    ))
}
