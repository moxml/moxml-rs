//! Pure-Rust XSD schema document checker: the facade's own reading of
//! the Schema Component Constraints (XML Schema Part 1) and the
//! built-in datatype facet constraints (Part 2), over the parsed
//! schema source — no engine involvement.
//!
//! The engine's schema-compile face accepts schemas whose component
//! constraints it does not model; the facade re-checks the source and
//! rejects what violates a constraint. The checker is the Rust mirror
//! of moxml/moxml-ruby's `Moxml::XSD::SchemaCheck`; a valid schema
//! never produces a finding (the conformance suite pins valid schemas
//! as the false-positive oracle).
//!
//! Findings are strings of the form `"<rule>: <message>"`.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use crate::document::{Child, Document, NodeId, ParserPolicy};
use crate::lexical;

const XSD_NS: &str = "http://www.w3.org/2001/XMLSchema";
const XSI_NS: &str = "http://www.w3.org/2001/XMLSchema-instance";
const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";
const VC_NS: &str = "http://www.w3.org/2007/XMLSchema-versioning";

const BUILTIN_TYPES: &[&str] = &[
    "anyType",
    "anySimpleType",
    "anyAtomicType",
    "string",
    "normalizedString",
    "token",
    "language",
    "NMTOKEN",
    "NMTOKENS",
    "Name",
    "NCName",
    "ID",
    "IDREF",
    "IDREFS",
    "ENTITY",
    "ENTITIES",
    "boolean",
    "decimal",
    "integer",
    "nonPositiveInteger",
    "negativeInteger",
    "long",
    "int",
    "short",
    "byte",
    "nonNegativeInteger",
    "unsignedLong",
    "unsignedInt",
    "unsignedShort",
    "unsignedByte",
    "positiveInteger",
    "float",
    "double",
    "duration",
    "dateTime",
    "dateTimeStamp",
    "time",
    "date",
    "gYearMonth",
    "gYear",
    "gMonthDay",
    "gDay",
    "gMonth",
    "hexBinary",
    "base64Binary",
    "anyURI",
    "QName",
    "NOTATION",
    "error",
    "dayTimeDuration",
    "yearMonthDuration",
    "precisionDecimal",
];

const BUILTIN_BASE: &[(&str, &str)] = &[
    ("anyAtomicType", "anySimpleType"),
    ("string", "anyAtomicType"),
    ("normalizedString", "string"),
    ("token", "normalizedString"),
    ("language", "token"),
    ("NMTOKEN", "token"),
    ("Name", "token"),
    ("NCName", "Name"),
    ("ID", "NCName"),
    ("IDREF", "NCName"),
    ("ENTITY", "NCName"),
    ("NMTOKENS", "anySimpleType"),
    ("IDREFS", "anySimpleType"),
    ("ENTITIES", "anySimpleType"),
    ("boolean", "anyAtomicType"),
    ("decimal", "anyAtomicType"),
    ("integer", "decimal"),
    ("nonPositiveInteger", "integer"),
    ("negativeInteger", "nonPositiveInteger"),
    ("long", "integer"),
    ("int", "long"),
    ("short", "int"),
    ("byte", "short"),
    ("nonNegativeInteger", "integer"),
    ("unsignedLong", "nonNegativeInteger"),
    ("unsignedInt", "unsignedLong"),
    ("unsignedShort", "unsignedInt"),
    ("unsignedByte", "unsignedShort"),
    ("positiveInteger", "nonNegativeInteger"),
    ("float", "anyAtomicType"),
    ("double", "anyAtomicType"),
    ("duration", "anyAtomicType"),
    ("dateTime", "anyAtomicType"),
    ("dateTimeStamp", "dateTime"),
    ("time", "anyAtomicType"),
    ("date", "anyAtomicType"),
    ("gYearMonth", "anyAtomicType"),
    ("gYear", "anyAtomicType"),
    ("gMonthDay", "anyAtomicType"),
    ("gDay", "anyAtomicType"),
    ("gMonth", "anyAtomicType"),
    ("hexBinary", "anyAtomicType"),
    ("base64Binary", "anyAtomicType"),
    ("anyURI", "anyAtomicType"),
    ("QName", "anyAtomicType"),
    ("NOTATION", "anyAtomicType"),
    ("error", "anySimpleType"),
    ("dayTimeDuration", "duration"),
    ("yearMonthDuration", "duration"),
    ("precisionDecimal", "anyAtomicType"),
];

const LIST_BUILTINS: &[&str] = &["NMTOKENS", "IDREFS", "ENTITIES"];
const LENGTH_FACET_TYPES: &[&str] = &[
    "string",
    "normalizedString",
    "token",
    "language",
    "NMTOKEN",
    "Name",
    "NCName",
    "ID",
    "IDREF",
    "ENTITY",
    "anyURI",
    "QName",
    "NOTATION",
    "hexBinary",
    "base64Binary",
    "NMTOKENS",
    "IDREFS",
    "ENTITIES",
];
const ORDERED_TYPES: &[&str] = &[
    "decimal",
    "integer",
    "nonPositiveInteger",
    "negativeInteger",
    "long",
    "int",
    "short",
    "byte",
    "nonNegativeInteger",
    "unsignedLong",
    "unsignedInt",
    "unsignedShort",
    "unsignedByte",
    "positiveInteger",
    "float",
    "double",
    "duration",
    "dayTimeDuration",
    "yearMonthDuration",
    "dateTime",
    "dateTimeStamp",
    "time",
    "date",
    "gYearMonth",
    "gYear",
    "gMonthDay",
    "gDay",
    "gMonth",
];
const DIGITS_TYPES: &[&str] = &[
    "decimal",
    "integer",
    "nonPositiveInteger",
    "negativeInteger",
    "long",
    "int",
    "short",
    "byte",
    "nonNegativeInteger",
    "unsignedLong",
    "unsignedInt",
    "unsignedShort",
    "unsignedByte",
    "positiveInteger",
];
const PRIMITIVE_TYPES: &[&str] = &[
    "string",
    "boolean",
    "decimal",
    "float",
    "double",
    "duration",
    "dateTime",
    "time",
    "date",
    "gYearMonth",
    "gYear",
    "gMonthDay",
    "gDay",
    "gMonth",
    "hexBinary",
    "base64Binary",
    "anyURI",
    "QName",
    "NOTATION",
];

const FACET_ELEMENTS: &[&str] = &[
    "minExclusive",
    "minInclusive",
    "maxExclusive",
    "maxInclusive",
    "totalDigits",
    "fractionDigits",
    "length",
    "minLength",
    "maxLength",
    "enumeration",
    "whiteSpace",
    "pattern",
];
const ASSERTION_FACET_ELEMENTS: &[&str] = &["assertion", "explicitTimezone"];

const BOOLEAN_VALUES: &[&str] = &["true", "false", "1", "0"];
const PROCESS_CONTENTS: &[&str] = &["strict", "lax", "skip"];
const FORM_VALUES: &[&str] = &["qualified", "unqualified"];
const USE_VALUES: &[&str] = &["optional", "required", "prohibited"];
const DERIVATION_TOKENS: &[&str] = &["extension", "restriction"];
const SIMPLE_DERIVATION_TOKENS: &[&str] = &["restriction", "list", "union"];

const DECLARATION_ELEMENTS: &[&str] = &[
    "element",
    "attribute",
    "complexType",
    "simpleType",
    "group",
    "attributeGroup",
    "notation",
];
const DIRECTIVE_ELEMENTS: &[&str] = &["include", "import", "redefine", "override"];

const FACET_ATTRIBUTES: &[&str] = &["value", "fixed"];

fn allowed_attributes(element: &str) -> &'static [&'static str] {
    match element {
        "schema" => &[
            "targetNamespace",
            "version",
            "finalDefault",
            "blockDefault",
            "attributeFormDefault",
            "elementFormDefault",
        ],
        "include" => &["schemaLocation"],
        "import" => &["namespace", "schemaLocation"],
        "redefine" => &["schemaLocation"],
        "override" => &["schemaLocation"],
        "annotation" => &[],
        "appinfo" => &["source"],
        "documentation" => &["source", "xml:lang"],
        "element" => &[
            "name",
            "ref",
            "type",
            "substitutionGroup",
            "minOccurs",
            "maxOccurs",
            "default",
            "fixed",
            "nillable",
            "abstract",
            "final",
            "block",
            "form",
        ],
        "attribute" => &["name", "ref", "type", "use", "default", "fixed", "form"],
        "complexType" => &["name", "mixed", "abstract", "final", "block"],
        "simpleType" => &["name", "final"],
        "group" => &["name", "ref", "minOccurs", "maxOccurs"],
        "attributeGroup" => &["name", "ref"],
        "sequence" | "choice" | "all" => &["minOccurs", "maxOccurs"],
        "any" => &[
            "minOccurs",
            "maxOccurs",
            "namespace",
            "processContents",
            "notNamespace",
            "notQName",
        ],
        "anyAttribute" => &["namespace", "processContents", "notNamespace", "notQName"],
        "simpleContent" => &[],
        "complexContent" => &["mixed"],
        "restriction" => &["base"],
        "extension" => &["base"],
        "list" => &["itemType"],
        "union" => &["memberTypes"],
        "unique" | "key" => &["name"],
        "keyref" => &["name", "refer"],
        "selector" | "field" => &["xpath"],
        "notation" => &["name", "public", "system"],
        "assert" => &["test", "xpathDefaultNamespace"],
        "assertion" => &["test", "xpathDefaultNamespace"],
        "alternative" => &["test", "type", "xpathDefaultNamespace"],
        "openContent" => &["mode", "appliesToEmpty"],
        "defaultOpenContent" => &["mode", "appliesToEmpty"],
        "explicitTimezone" => &["value"],
        _ => &[],
    }
}

fn is_ncname_start(c: char) -> bool {
    c.is_ascii_alphabetic()
        || c == '_'
        || ('\u{C0}'..='\u{D6}').contains(&c)
        || ('\u{D8}'..='\u{F6}').contains(&c)
        || ('\u{F8}'..='\u{2FF}').contains(&c)
        || ('\u{370}'..='\u{37D}').contains(&c)
        || ('\u{37F}'..='\u{1FFF}').contains(&c)
        || ('\u{200C}'..='\u{200D}').contains(&c)
        || ('\u{2070}'..='\u{218F}').contains(&c)
        || ('\u{2C00}'..='\u{2FEF}').contains(&c)
        || ('\u{3001}'..='\u{D7FF}').contains(&c)
        || ('\u{F900}'..='\u{FDCF}').contains(&c)
        || ('\u{FDF0}'..='\u{FFFD}').contains(&c)
}

fn is_ncname_char(c: char) -> bool {
    is_ncname_start(c)
        || c.is_ascii_digit()
        || c == '.'
        || c == '-'
        || c == '\u{B7}'
        || ('\u{300}'..='\u{36F}').contains(&c)
        || ('\u{203F}'..='\u{2040}').contains(&c)
}

fn is_ncname(value: &str) -> bool {
    let mut chars = value.chars();
    match chars.next() {
        Some(first) if is_ncname_start(first) => chars.all(is_ncname_char),
        _ => false,
    }
}

fn is_qname(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    if let Some((prefix, local)) = value.split_once(':') {
        is_ncname(prefix) && is_ncname(local)
    } else {
        is_ncname(value)
    }
}

fn is_nonnegative_integer(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
}

fn is_positive_integer(value: &str) -> bool {
    let trimmed = value.trim_start_matches('0');
    !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit())
}

fn collapse(value: &str) -> String {
    let mut out = String::new();
    let mut in_space = false;
    for c in value.chars() {
        if matches!(c, ' ' | '\t' | '\r' | '\n') {
            if !in_space && !out.is_empty() {
                out.push(' ');
            }
            in_space = true;
        } else {
            if in_space && !out.is_empty() && out.ends_with(' ') {
                // keep the single separator
            } else if in_space && out.is_empty() {
                // leading whitespace dropped
            }
            out.push(c);
            in_space = false;
        }
    }
    // rebuild properly: split_whitespace joins with single spaces
    let _ = out;
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn tokens(value: &str) -> Vec<String> {
    value.split_whitespace().map(String::from).collect()
}

fn local_of(qname: &str) -> String {
    match qname.split_once('}') {
        Some((_, local)) => local.to_string(),
        None => qname.to_string(),
    }
}

fn namespace_of(qname: &str) -> String {
    if let Some(rest) = qname.strip_prefix('{') {
        if let Some((ns, _)) = rest.split_once('}') {
            return ns.to_string();
        }
    }
    String::new()
}

fn absolute_path(p: &Path) -> PathBuf {
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|d| d.join(p))
            .unwrap_or_else(|_| p.to_path_buf())
    }
}

fn looks_external_url(loc: &str) -> bool {
    let lower = loc.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

// --- node helpers over Document -------------------------------------------

fn local(d: &Document, id: NodeId) -> String {
    d.name(id).map(|q| q.local.clone()).unwrap_or_default()
}

fn namespace_uri(d: &Document, id: NodeId) -> String {
    d.name(id)
        .ok()
        .and_then(|q| q.namespace.as_ref().map(|s| s.to_string()))
        .unwrap_or_default()
}

fn is_xs(d: &Document, id: NodeId) -> bool {
    namespace_uri(d, id) == XSD_NS
}

fn child_elements(d: &Document, id: NodeId) -> Vec<NodeId> {
    d.child_elements(id).unwrap_or_default()
}

fn xs_children(d: &Document, id: NodeId) -> Vec<NodeId> {
    child_elements(d, id)
        .into_iter()
        .filter(|c| is_xs(d, *c))
        .collect()
}

fn attr_with_ns(d: &Document, id: NodeId, ns: Option<&str>, name: &str) -> Option<String> {
    let attrs = d.attributes(id).ok()?;
    for a in attrs {
        let a_ns = a.name.namespace.as_deref().unwrap_or("");
        let ns_ok = match ns {
            None => a_ns.is_empty(),
            Some(uri) => a_ns == uri,
        };
        if ns_ok && a.name.local == name {
            return Some(a.value.clone());
        }
    }
    None
}

fn plain_attr(d: &Document, id: NodeId, name: &str) -> Option<String> {
    attr_with_ns(d, id, None, name)
}

fn namespaced_attr(d: &Document, id: NodeId, uri: &str, name: &str) -> Option<String> {
    attr_with_ns(d, id, Some(uri), name)
}

fn in_scope(d: &Document, id: NodeId) -> HashMap<String, String> {
    let mut bindings: HashMap<String, String> = HashMap::new();
    bindings.insert("xml".into(), XML_NS.into());
    if let Ok(list) = d.in_scope_namespaces(id) {
        for nd in list {
            bindings.insert(nd.prefix.unwrap_or_default(), nd.uri);
        }
    }
    bindings
}

// --- XSD regex syntax (W3C XML Schema Part 2, App. F) ----------------------

const UNICODE_CATEGORIES: &[&str] = &[
    "L", "Lu", "Ll", "Lt", "Lm", "Lo", "M", "Mn", "Mc", "Me", "N", "Nd", "Nl", "No", "P", "Pc",
    "Pd", "Ps", "Pe", "Pi", "Pf", "Po", "S", "Sm", "Sc", "Sk", "So", "Z", "Zs", "Zl", "Zp", "C",
    "Cc", "Cf", "Cs", "Co", "Cn",
];

fn block_name_ok(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first.is_ascii_uppercase() => {
            chars.all(|c| c.is_ascii_alphanumeric() || c == '-')
        }
        _ => false,
    }
}

struct RegexParser {
    s: Vec<char>,
    i: usize,
}

impl RegexParser {
    fn valid(pattern: &str) -> bool {
        let mut p = RegexParser {
            s: pattern.chars().collect(),
            i: 0,
        };
        p.parse_regexp() && p.at_end()
    }

    fn at_end(&self) -> bool {
        self.i >= self.s.len()
    }

    fn peek(&self) -> Option<char> {
        self.s.get(self.i).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<char> {
        self.s.get(self.i + offset).copied()
    }

    fn parse_regexp(&mut self) -> bool {
        if !self.parse_branch() {
            return false;
        }
        while self.peek() == Some('|') {
            self.i += 1;
            if !self.parse_branch() {
                return false;
            }
        }
        true
    }

    fn parse_branch(&mut self) -> bool {
        while !self.at_end() && self.peek() != Some('|') && self.peek() != Some(')') {
            if !self.parse_piece() {
                return false;
            }
        }
        true
    }

    fn parse_piece(&mut self) -> bool {
        if !self.parse_atom() {
            return false;
        }
        self.parse_quantifier()
    }

    fn parse_atom(&mut self) -> bool {
        match self.peek() {
            Some('(') => {
                self.i += 1;
                if !self.parse_regexp() {
                    return false;
                }
                if self.peek() != Some(')') {
                    return false;
                }
                self.i += 1;
                true
            }
            Some('[') => self.char_class(),
            Some('\\') => self.parse_escape_outside(),
            Some(')') | Some('|') | None | Some('?') | Some('*') | Some('+') | Some('{')
            | Some('}') | Some(']') => false,
            Some(_) => {
                self.i += 1;
                true
            }
        }
    }

    fn parse_quantifier(&mut self) -> bool {
        match self.peek() {
            Some('?') | Some('*') | Some('+') => {
                self.i += 1;
                true
            }
            Some('{') => self.parse_quantity(),
            _ => true,
        }
    }

    fn parse_quantity(&mut self) -> bool {
        self.i += 1;
        if self.i >= self.s.len() {
            return false;
        }
        let Some(first) = self.digits() else {
            return false;
        };
        if self.peek() == Some('}') {
            self.i += 1;
            return true;
        }
        if self.peek() != Some(',') {
            return false;
        }
        self.i += 1;
        if self.peek() == Some('}') {
            self.i += 1;
            return true;
        }
        let Some(second) = self.digits() else {
            return false;
        };
        if self.peek() != Some('}') {
            return false;
        }
        self.i += 1;
        first <= second
    }

    fn digits(&mut self) -> Option<u64> {
        let start = self.i;
        while let Some(c) = self.peek() {
            if !c.is_ascii_digit() {
                break;
            }
            self.i += 1;
        }
        if self.i == start {
            return None;
        }
        self.s[start..self.i]
            .iter()
            .collect::<String>()
            .parse::<u64>()
            .ok()
    }

    fn char_class(&mut self) -> bool {
        self.i += 1;
        if self.peek() == Some('^') {
            self.i += 1;
        }
        if self.at_end() {
            return false;
        }
        let mut group = false;
        if self.peek() == Some('-') {
            self.i += 1;
            group = true;
        }
        loop {
            if self.at_end() {
                break;
            }
            if self.peek() == Some(']') {
                self.i += 1;
                return group;
            }
            if self.peek() == Some('-') && self.peek_at(1) == Some(']') {
                self.i += 1;
                group = true;
                continue;
            }
            if self.peek() == Some('-') && self.peek_at(1) == Some('-') {
                self.i += 1;
                group = true;
                continue;
            }
            if !self.char_group_item() {
                return false;
            }
            group = true;
        }
        false
    }

    fn char_group_item(&mut self) -> bool {
        if self.peek() == Some('-') && self.peek_at(1) == Some('[') {
            self.i += 1;
            return self.char_class();
        }
        if self.peek() == Some(']') {
            return false;
        }
        self.parse_range()
    }

    fn parse_range(&mut self) -> bool {
        let Some((first, first_class)) = self.char_or_escape() else {
            return false;
        };
        if self.peek() == Some('-') && self.peek_at(1) != Some('[') && self.peek_at(1) != Some(']')
        {
            self.i += 1;
            let Some((second, second_class)) = self.char_or_escape() else {
                return false;
            };
            if first_class || second_class {
                return false;
            }
            if second < first {
                return false;
            }
        }
        true
    }

    /// Inside a character class: returns the consumed char and whether
    /// it was a category/class escape (which may not be a range endpoint).
    fn char_or_escape(&mut self) -> Option<(char, bool)> {
        let c = self.peek()?;
        if c == '\\' {
            self.escape_inside()
        } else if c == ']' || c == '[' || c == '-' {
            None
        } else {
            self.i += 1;
            Some((c, false))
        }
    }

    fn parse_escape_outside(&mut self) -> bool {
        self.i += 1;
        let Some(kind) = self.peek() else {
            return false;
        };
        match kind {
            'p' | 'P' => self.parse_category_escape(),
            's' | 'S' | 'i' | 'I' | 'c' | 'C' | 'd' | 'D' | 'w' | 'W' | 'n' | 'r' | 't' | '\\'
            | '|' | '.' | '-' | '^' | '?' | '*' | '+' | '{' | '}' | '(' | ')' | '[' | ']' => {
                self.i += 1;
                true
            }
            _ => false,
        }
    }

    fn escape_inside(&mut self) -> Option<(char, bool)> {
        self.i += 1;
        let kind = self.peek()?;
        match kind {
            'p' | 'P' => {
                if self.parse_category_escape() {
                    Some(('x', true))
                } else {
                    None
                }
            }
            's' | 'S' | 'i' | 'I' | 'c' | 'C' | 'd' | 'D' | 'w' | 'W' => {
                self.i += 1;
                Some(('x', true))
            }
            'n' => {
                self.i += 1;
                Some(('\n', false))
            }
            'r' => {
                self.i += 1;
                Some(('\r', false))
            }
            't' => {
                self.i += 1;
                Some(('\t', false))
            }
            '\\' | '|' | '.' | '-' | '^' | '?' | '*' | '+' | '{' | '}' | '(' | ')' | '[' | ']' => {
                self.i += 1;
                Some((kind, false))
            }
            _ => None,
        }
    }

    fn parse_category_escape(&mut self) -> bool {
        self.i += 1;
        if self.peek() != Some('{') {
            return false;
        }
        let mut close = None;
        let mut j = self.i + 1;
        while j < self.s.len() {
            if self.s[j] == '}' {
                close = Some(j);
                break;
            }
            j += 1;
        }
        let Some(close) = close else {
            return false;
        };
        let body: String = self.s[self.i + 1..close].iter().collect();
        self.i = close + 1;
        if body.is_empty() {
            return false;
        }
        if let Some(rest) = body.strip_prefix("Is") {
            return block_name_ok(rest);
        }
        UNICODE_CATEGORIES.contains(&body.as_str())
    }
}

// --- the checker ----------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct NodeRef {
    unit: usize,
    id: NodeId,
}

struct Unit {
    doc: Rc<Document>,
    root: NodeId,
    tns: String,
    base: Option<PathBuf>,
    effective_tns: String,
    chameleon: bool,
    imports: HashSet<String>,
}

#[derive(Default)]
struct Globals {
    element: HashMap<String, NodeRef>,
    attribute: HashMap<String, NodeRef>,
    complex_type: HashMap<String, NodeRef>,
    simple_type: HashMap<String, NodeRef>,
    group: HashMap<String, NodeRef>,
    attribute_group: HashMap<String, NodeRef>,
    notation: HashMap<String, NodeRef>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum DeclKind {
    Element,
    ElementLocal,
    Attribute,
    AttributeLocal,
    ComplexType,
    ComplexTypeLocal,
    SimpleType,
    SimpleTypeLocal,
    Group,
    GroupRef,
    AttributeGroup,
    AttributeGroupRef,
    Notation,
    Facet,
    IdentityConstraint,
}

struct Decl {
    kind: DeclKind,
    node: NodeRef,
    qname: Option<String>,
    ic_type: Option<String>,
    name: Option<String>,
    redefine: bool,
}

#[derive(Clone, Default)]
struct BaseInfo {
    primitive: String,
    builtin: Option<String>,
    list: bool,
    union: bool,
    facets: HashMap<String, NodeRef>,
}

struct Checker {
    version_override: Option<String>,
    findings: Vec<String>,
    units: Vec<Unit>,
    globals: Globals,
    declarations: Vec<Decl>,
    external_namespaces: HashSet<String>,
    remote_namespaces: HashSet<String>,
    id_values: HashMap<usize, HashMap<String, NodeRef>>,
    seen_id_nodes: HashSet<NodeRef>,
    checked_restrictions: HashSet<NodeRef>,
}

/// Check a schema from a source string and/or a set of file paths.
/// Returns the findings (empty = conforming).
pub fn check_schema(
    source: Option<&str>,
    path: Option<&Path>,
    paths: &[PathBuf],
    version: Option<&str>,
) -> Vec<String> {
    let mut checker = Checker {
        version_override: version.map(String::from),
        findings: Vec::new(),
        units: Vec::new(),
        globals: Globals::default(),
        declarations: Vec::new(),
        external_namespaces: HashSet::new(),
        remote_namespaces: HashSet::new(),
        id_values: HashMap::new(),
        seen_id_nodes: HashSet::new(),
        checked_restrictions: HashSet::new(),
    };
    checker.run(source, path, paths);
    checker.findings
}

/// Check a schema file on disk (with include/import composition).
pub fn check_schema_file(path: &Path, version: Option<&str>) -> Vec<String> {
    check_schema(None, Some(path), &[path.to_path_buf()], version)
}

impl Checker {
    fn run(&mut self, source: Option<&str>, path: Option<&Path>, paths: &[PathBuf]) {
        self.build_units(source, path, paths);
        let units_len = self.units.len();
        for unit_index in 0..units_len {
            let root = self.units[unit_index].root;
            let n = NodeRef {
                unit: unit_index,
                id: root,
            };
            let d = self.dn(n);
            let is_schema = local(&d, root) == "schema" && is_xs(&d, root);
            if !is_schema {
                self.add(
                    "scc-root",
                    "root element of a schema document must be xs:schema",
                );
                continue;
            }
            self.check_schema_unit(n);
        }
        self.check_references();
    }

    fn add(&mut self, rule: &str, message: impl AsRef<str>) {
        self.findings
            .push(format!("{}: {}", rule, message.as_ref()));
    }

    fn dn(&self, n: NodeRef) -> Rc<Document> {
        Rc::clone(&self.units[n.unit].doc)
    }

    fn plain_attr(&self, n: NodeRef, name: &str) -> Option<String> {
        let d = self.dn(n);
        plain_attr(&d, n.id, name)
    }

    fn attr_present(&self, n: NodeRef, name: &str) -> bool {
        self.plain_attr(n, name).is_some()
    }

    fn xs_children(&self, n: NodeRef) -> Vec<NodeRef> {
        let d = self.dn(n);
        xs_children(&d, n.id)
            .into_iter()
            .map(|id| NodeRef { unit: n.unit, id })
            .collect()
    }

    fn children(&self, n: NodeRef) -> Vec<NodeRef> {
        let d = self.dn(n);
        child_elements(&d, n.id)
            .into_iter()
            .map(|id| NodeRef { unit: n.unit, id })
            .collect()
    }

    fn version_of(&self, n: NodeRef) -> String {
        if let Some(v) = &self.version_override {
            return v.clone();
        }
        let d = self.dn(n);
        let root = self.units[n.unit].root;
        if let Some(min) = namespaced_attr(&d, root, VC_NS, "minVersion") {
            if min.starts_with("1.1") {
                return "1.1".into();
            }
        }
        match plain_attr(&d, root, "version") {
            Some(v) if v.starts_with("1.1") => "1.1".into(),
            _ => "1.0".into(),
        }
    }

    fn resolve_qname(&self, value: &str, n: NodeRef) -> Option<Result<String, ()>> {
        let value = value.trim();
        if value.is_empty() || !is_qname(value) {
            return None;
        }
        let d = self.dn(n);
        let bindings = in_scope(&d, n.id);
        let (ns, local_part) = if let Some((prefix, local)) = value.split_once(':') {
            if prefix == "xml" {
                (XML_NS.to_string(), local.to_string())
            } else {
                let bound = bindings.get(prefix)?.clone();
                (bound, local.to_string())
            }
        } else {
            let mut ns = bindings.get("").cloned().unwrap_or_default();
            if ns.is_empty() {
                let unit = &self.units[n.unit];
                ns = if unit.chameleon {
                    unit.effective_tns.clone()
                } else {
                    String::new()
                };
            }
            (ns, value.to_string())
        };
        if self.external_namespaces.contains(&ns)
            || (ns.starts_with("http://") && self.remote_namespaces.contains(&ns))
        {
            return Some(Err(()));
        }
        Some(Ok(format!("{{{}}}", ns) + &local_part))
    }

    fn check_qname_attr(&mut self, n: NodeRef, name: &str) -> Option<Result<String, ()>> {
        let value = self.plain_attr(n, name)?;
        let value = collapse(&value);
        if value.is_empty() {
            return None;
        }
        if !is_qname(&value) {
            self.add(
                "scc-qname",
                format!("the {name} attribute value '{value}' is not a QName"),
            );
            return None;
        }
        let resolved = match self.resolve_qname(&value, n) {
            Some(r) => r,
            None => {
                self.add(
                    "scc-qname",
                    format!("the QName '{value}' in @{name} uses an undeclared prefix"),
                );
                return None;
            }
        };
        if let Ok(qname) = &resolved {
            self.check_foreign_import(n, qname);
        }
        Some(resolved)
    }

    fn check_foreign_import(&mut self, n: NodeRef, qname: &str) {
        let ns = namespace_of(qname);
        if ns.is_empty() || ns == XSD_NS || ns == XML_NS {
            return;
        }
        let unit = &self.units[n.unit];
        if ns == unit.tns {
            return;
        }
        if unit.imports.contains(&ns) {
            return;
        }
        if self.external_namespaces.contains(&ns) {
            return;
        }
        self.add(
            "scc-import",
            format!("the namespace '{ns}' referenced by a QName is not imported"),
        );
    }

    fn qname_list(&mut self, n: NodeRef, name: &str) -> Option<Vec<(String, Result<String, ()>)>> {
        let value = self.plain_attr(n, name)?;
        let toks = tokens(&value);
        if toks.is_empty() {
            self.add("scc-qname", format!("@{name} must list at least one QName"));
            return Some(Vec::new());
        }
        let mut out = Vec::new();
        for tok in toks {
            if !is_qname(&tok) {
                self.add("scc-qname", format!("@{name} lists '{tok}', not a QName"));
                continue;
            }
            match self.resolve_qname(&tok, n) {
                None => {
                    self.add(
                        "scc-qname",
                        format!("@{name} lists '{tok}' with an undeclared prefix"),
                    );
                }
                Some(resolved) => out.push((tok, resolved)),
            }
        }
        Some(out)
    }

    // --- units -------------------------------------------------------------

    fn parse_document(source: &str) -> Option<Rc<Document>> {
        let policy = ParserPolicy {
            allow_doctype: true,
            ..ParserPolicy::default()
        };
        Document::parse_with(source.as_bytes(), &policy)
            .ok()
            .map(Rc::new)
    }

    fn parse_file(path: &Path) -> Option<Rc<Document>> {
        if !path.is_file() {
            return None;
        }
        let bytes = std::fs::read(path).ok()?;
        let policy = ParserPolicy {
            allow_doctype: true,
            ..ParserPolicy::default()
        };
        Document::parse_with(&bytes, &policy).ok().map(Rc::new)
    }

    fn build_units(&mut self, source: Option<&str>, path: Option<&Path>, paths: &[PathBuf]) {
        // queue item: (doc, path, inherited_tns, inherited_imports)
        type QueueItem = (
            Rc<Document>,
            Option<PathBuf>,
            Option<String>,
            Option<HashSet<String>>,
        );
        let mut queue: VecDeque<QueueItem> = VecDeque::new();
        if !paths.is_empty() {
            for p in paths {
                let expanded = absolute_path(p);
                if let Some(doc) = Self::parse_file(&expanded) {
                    queue.push_back((doc, Some(expanded), None, None));
                }
            }
        } else {
            let Some(src) = source else { return };
            let Some(doc) = Self::parse_document(src) else {
                return;
            };
            queue.push_back((doc, path.map(absolute_path), None, None));
        }
        let mut seen: HashSet<(String, String)> = HashSet::new();
        while let Some((doc, file_path, inherited_tns, inherited_imports)) = queue.pop_front() {
            let root = doc.root();
            let raw_tns = plain_attr(&doc, root, "targetNamespace");
            let tns = raw_tns
                .clone()
                .or_else(|| inherited_tns.clone())
                .unwrap_or_default();
            let key = match &file_path {
                Some(p) => (
                    std::fs::canonicalize(p)
                        .unwrap_or_else(|_| p.clone())
                        .to_string_lossy()
                        .into_owned(),
                    tns.clone(),
                ),
                None => ("\0root".to_string(), tns.clone()),
            };
            if seen.contains(&key) {
                continue;
            }
            seen.insert(key);
            let unit_index = self.units.len();
            let mut imports = HashSet::new();
            if let Some(inherited) = &inherited_imports {
                imports.extend(inherited.iter().cloned());
            }
            let unit = Unit {
                doc: Rc::clone(&doc),
                root,
                tns: tns.clone(),
                base: file_path
                    .as_ref()
                    .and_then(|p| p.parent().map(Path::to_path_buf)),
                effective_tns: tns.clone(),
                chameleon: raw_tns.is_none() && inherited_tns.is_some(),
                imports,
            };
            self.units.push(unit);
            let is_schema = local(&doc, root) == "schema" && is_xs(&doc, root);
            if !is_schema {
                continue;
            }
            let schema_kids = xs_children(&doc, root);
            // process directives in document order, refreshing unit.imports
            for child in schema_kids {
                let name = local(&doc, child);
                match name.as_str() {
                    "include" | "redefine" | "override" => {
                        let Some(loc) = plain_attr(&doc, child, "schemaLocation") else {
                            continue;
                        };
                        let Some(target) = self.resolve_location(&loc, unit_index) else {
                            continue;
                        };
                        let Some(target_doc) = Self::parse_file(&target) else {
                            continue;
                        };
                        let target_root = target_doc.root();
                        if let Some(target_raw_tns) =
                            plain_attr(&target_doc, target_root, "targetNamespace")
                        {
                            if !target_raw_tns.is_empty() && target_raw_tns != tns {
                                self.add(
                                    &format!("scc-{name}-tns"),
                                    format!(
                                        "{name} target namespace '{target_raw_tns}' does not match the including schema's '{tns}'"
                                    ),
                                );
                            }
                        }
                        let inherited_imports = if raw_tns.is_none() {
                            Some(self.units[unit_index].imports.clone())
                        } else {
                            None
                        };
                        queue.push_back((
                            target_doc,
                            Some(target),
                            Some(tns.clone()),
                            inherited_imports,
                        ));
                    }
                    "import" => {
                        let ns = plain_attr(&doc, child, "namespace").unwrap_or_default();
                        if !ns.is_empty() {
                            self.units[unit_index].imports.insert(ns.clone());
                        }
                        let Some(loc) = plain_attr(&doc, child, "schemaLocation") else {
                            continue;
                        };
                        if looks_external_url(&loc) {
                            if !ns.is_empty() {
                                self.external_namespaces.insert(ns.clone());
                                self.remote_namespaces.insert(ns);
                            }
                            continue;
                        }
                        let Some(target) = self.resolve_location(&loc, unit_index) else {
                            continue;
                        };
                        if let Some(target_doc) = Self::parse_file(&target) {
                            let target_root = target_doc.root();
                            let target_raw_tns =
                                plain_attr(&target_doc, target_root, "targetNamespace");
                            if ns.is_empty() {
                                if let Some(tt) = &target_raw_tns {
                                    if !tt.is_empty() {
                                        self.add(
                                            "scc-import-tns",
                                            format!(
                                                "import without @namespace points at a schema with targetNamespace '{tt}'"
                                            ),
                                        );
                                    }
                                }
                            } else if target_raw_tns.as_deref() != Some(ns.as_str()) {
                                self.add(
                                    "scc-import-tns",
                                    format!(
                                        "import @namespace '{ns}' does not match the imported schema's targetNamespace '{}'",
                                        target_raw_tns.unwrap_or_default()
                                    ),
                                );
                            }
                            queue.push_back((target_doc, Some(target), None, None));
                        } else if !ns.is_empty() {
                            self.external_namespaces.insert(ns);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    fn resolve_location(&self, loc: &str, unit_index: usize) -> Option<PathBuf> {
        let base = self.units[unit_index].base.as_ref()?;
        let p = Path::new(loc);
        if p.is_absolute() {
            Some(p.to_path_buf())
        } else {
            Some(base.join(p))
        }
    }

    // --- schema unit -------------------------------------------------------

    fn check_schema_unit(&mut self, root: NodeRef) {
        let allowed = allowed_attributes("schema");
        self.check_allowed_attributes(root, allowed);
        self.check_common_attrs(root);

        if self.attr_present(root, "targetNamespace")
            && self
                .plain_attr(root, "targetNamespace")
                .unwrap_or_default()
                .is_empty()
        {
            self.add("scc-targetNamespace", "targetNamespace must not be empty");
        }
        if self.plain_attr(root, "targetNamespace").as_deref() == Some(XSI_NS)
            && self.plain_attr(root, "attributeFormDefault").as_deref() == Some("qualified")
        {
            self.add(
                "scc-no-xsi",
                "targetNamespace must not be the XMLSchema-instance namespace when attributeFormDefault is qualified",
            );
        }
        self.check_form_default(root, "elementFormDefault");
        self.check_form_default(root, "attributeFormDefault");
        let mut final_allowed: Vec<&str> = DERIVATION_TOKENS.to_vec();
        final_allowed.extend(["substitution", "list", "union"]);
        self.check_derivation_tokens(root, "finalDefault", &final_allowed);
        let mut block_allowed: Vec<&str> = DERIVATION_TOKENS.to_vec();
        block_allowed.push("substitution");
        self.check_derivation_tokens(root, "blockDefault", &block_allowed);

        let mut seen_declaration = false;
        let mut seen_default_open = false;
        for child in self.xs_children(root) {
            self.record_id(child);
            let name = self.local(child);
            if DIRECTIVE_ELEMENTS.contains(&name.as_str()) {
                if seen_declaration {
                    self.add("scc-schema", format!("xs:{name} must precede declarations"));
                }
                self.check_directive(child);
            } else if name == "defaultOpenContent" {
                if seen_default_open || seen_declaration {
                    self.add(
                        "scc-schema",
                        "xs:defaultOpenContent must appear once, before declarations",
                    );
                }
                seen_default_open = true;
                self.check_default_open_content(child);
            } else if DECLARATION_ELEMENTS.contains(&name.as_str()) {
                seen_declaration = true;
                self.check_declaration(child, true);
            } else if name == "annotation" {
                self.check_annotation(child);
            } else {
                self.add(
                    "scc-schema",
                    format!("xs:{name} is not allowed as a schema child"),
                );
            }
        }
        self.check_schema_children_foreign(root);
        self.check_schema_directives(root);
    }

    fn local(&self, n: NodeRef) -> String {
        let d = self.dn(n);
        local(&d, n.id)
    }

    fn check_schema_children_foreign(&mut self, root: NodeRef) {
        let d = self.dn(root);
        for child in child_elements(&d, root.id) {
            if !is_xs(&d, child) {
                self.add(
                    "scc-schema",
                    format!(
                        "element {} is not in the XML Schema namespace",
                        local(&d, child)
                    ),
                );
            }
        }
    }

    fn check_form_default(&mut self, root: NodeRef, name: &str) {
        if !self.attr_present(root, name) {
            return;
        }
        let value = self.plain_attr(root, name).unwrap_or_default();
        if !FORM_VALUES.contains(&value.as_str()) {
            self.add(
                "scc-schema",
                format!("@{name} must be qualified or unqualified, got '{value}'"),
            );
        }
    }

    fn check_derivation_tokens(&mut self, n: NodeRef, name: &str, allowed: &[&str]) {
        let Some(value) = self.plain_attr(n, name) else {
            return;
        };
        if value.trim().is_empty() {
            return;
        }
        let toks = tokens(&value);
        if toks.iter().any(|t| t == "#all") && toks.len() > 1 {
            self.add(
                "scc-derivation-tokens",
                format!("@{name} #all cannot combine with other tokens"),
            );
        }
        for token in toks {
            if token == "#all" || allowed.contains(&token.as_str()) {
                continue;
            }
            self.add(
                "scc-derivation-tokens",
                format!("@{name} lists unknown token '{token}'"),
            );
        }
    }

    fn check_directive(&mut self, child: NodeRef) {
        let name = self.local(child);
        let allowed = allowed_attributes(&name);
        self.check_allowed_attributes(child, allowed);
        if name == "redefine" || name == "override" {
            let allowed_body: &[&str] = if name == "redefine" {
                &["simpleType", "complexType", "group", "attributeGroup"]
            } else {
                DECLARATION_ELEMENTS
            };
            for grand in self.xs_children(child) {
                let gname = self.local(grand);
                if gname == "annotation" {
                    self.check_annotation(grand);
                } else if allowed_body.contains(&gname.as_str()) {
                    self.check_declaration(grand, true);
                } else {
                    self.add(
                        &format!("scc-{name}"),
                        format!("xs:{name} may not contain xs:{gname}"),
                    );
                }
            }
        } else {
            self.check_annotation_position(child, true);
            for grand in self.xs_children(child) {
                if self.local(grand) == "annotation" {
                    continue;
                }
                self.add(
                    &format!("scc-{name}"),
                    format!("xs:{name} may not contain xs:{}", self.local(grand)),
                );
            }
        }
        let loc = self.plain_attr(child, "schemaLocation");
        match name.as_str() {
            "include" => {
                if loc.is_none_or(|l| l.is_empty()) {
                    self.add("scc-include", "xs:include requires schemaLocation");
                }
            }
            "redefine" | "override" => {
                if loc.is_none_or(|l| l.is_empty()) {
                    self.add(
                        &format!("scc-{name}"),
                        format!("xs:{name} requires schemaLocation"),
                    );
                }
            }
            "import" => {
                let d = self.dn(child);
                let root = self.units[child.unit].root;
                let tns = plain_attr(&d, root, "targetNamespace");
                let ns = self.plain_attr(child, "namespace");
                if tns.is_none() && ns.as_deref().is_none_or(|s| s.is_empty()) {
                    self.add(
                        "scc-import",
                        "xs:import requires @namespace in a schema without targetNamespace",
                    );
                }
                if let (Some(ns), Some(tns)) = (&ns, &tns) {
                    if !ns.is_empty() && ns == tns {
                        self.add(
                            "scc-import.2",
                            "xs:import namespace must differ from the schema targetNamespace",
                        );
                    }
                }
            }
            _ => {}
        }
    }

    fn check_schema_directives(&mut self, root: NodeRef) {
        if self.units[root.unit].base.is_none() {
            return;
        }
        for child in self.xs_children(root) {
            let name = self.local(child);
            if !DIRECTIVE_ELEMENTS.contains(&name.as_str()) {
                continue;
            }
            let Some(loc) = self.plain_attr(child, "schemaLocation") else {
                continue;
            };
            if looks_external_url(&loc) {
                continue;
            }
            let Some(target) = self.resolve_location(&loc, root.unit) else {
                continue;
            };
            if !target.is_file() {
                continue;
            }
            let ok = match Self::parse_file(&target) {
                Some(doc) => {
                    let r = doc.root();
                    local(&doc, r) == "schema" && is_xs(&doc, r)
                }
                None => false,
            };
            if !ok {
                self.add(
                    &format!("scc-{name}"),
                    format!("the schemaLocation target '{loc}' is not an xs:schema document"),
                );
            }
        }
    }

    // --- annotation / ids --------------------------------------------------

    fn check_annotation_position(&mut self, n: NodeRef, allow_annotation: bool) {
        let kids = self.xs_children(n);
        let annotations: Vec<NodeRef> = kids
            .iter()
            .copied()
            .filter(|k| self.local(*k) == "annotation")
            .collect();
        if annotations.len() > 1 {
            self.add(
                "scc-annotation-count",
                format!("xs:{} may carry at most one xs:annotation", self.local(n)),
            );
        }
        if allow_annotation
            && !annotations.is_empty()
            && kids.first().map(|k| self.local(*k)).as_deref() != Some("annotation")
        {
            self.add(
                "scc-annotation-position",
                format!(
                    "xs:annotation must be the first child of xs:{}",
                    self.local(n)
                ),
            );
        }
        for a in annotations {
            self.check_annotation(a);
        }
    }

    fn check_annotation(&mut self, node: NodeRef) {
        self.check_allowed_attributes(node, &[]);
        for child in self.children(node) {
            let d = self.dn(child);
            if is_xs(&d, child.id) {
                let name = local(&d, child.id);
                if name != "appinfo" && name != "documentation" {
                    self.add(
                        "scc-annotation",
                        format!("xs:annotation may not contain xs:{name}"),
                    );
                    continue;
                }
            }
            self.check_appinfo_or_documentation(child);
        }
    }

    fn check_appinfo_or_documentation(&mut self, node: NodeRef) {
        let d = self.dn(node);
        if !is_xs(&d, node.id) {
            return;
        }
        let name = local(&d, node.id);
        self.check_allowed_attributes(node, allowed_attributes(&name));
        if let Some(lang) = namespaced_attr(&d, node.id, XML_NS, "lang") {
            if !lexical::valid("xs:language", &lang).unwrap_or(false) {
                self.add(
                    "scc-annotation",
                    format!("xml:lang '{lang}' is not a valid language"),
                );
            }
        }
    }

    fn record_id(&mut self, node: NodeRef) {
        let d = self.dn(node);
        if !is_xs(&d, node.id) {
            return;
        }
        if self.seen_id_nodes.contains(&node) {
            return;
        }
        self.seen_id_nodes.insert(node);
        let Some(value) = plain_attr(&d, node.id, "id") else {
            return;
        };
        let value = collapse(&value);
        if !is_ncname(&value) {
            self.add("scc-id", format!("id '{value}' is not an NCName"));
            return;
        }
        let seen = self.id_values.entry(node.unit).or_default();
        let duplicate = match seen.entry(value.clone()) {
            Entry::Occupied(_) => true,
            Entry::Vacant(slot) => {
                slot.insert(node);
                false
            }
        };
        if duplicate {
            self.add("scc-id-unique", format!("duplicate id '{value}'"));
        }
    }

    fn check_common_attrs(&mut self, node: NodeRef) {
        self.record_id(node);
    }

    fn check_allowed_attributes(&mut self, node: NodeRef, allowed: &[&str]) {
        self.record_id(node);
        let d = self.dn(node);
        let node_name = local(&d, node.id);
        let attrs = d.attributes(node.id).unwrap_or(&[]).to_vec();
        for a in &attrs {
            let ns = a.name.namespace.as_deref().unwrap_or("");
            if ns == XSD_NS {
                self.add(
                    "scc-attribute",
                    format!(
                        "attribute '{}' must not be in the XML Schema namespace",
                        a.name.local
                    ),
                );
                continue;
            }
            if !ns.is_empty() {
                continue;
            }
            if a.name.local == "id" || allowed.contains(&a.name.local.as_str()) {
                continue;
            }
            self.add(
                "scc-attribute",
                format!(
                    "attribute '{}' is not allowed on xs:{node_name}",
                    a.name.local
                ),
            );
        }
        if node_name != "documentation" && node_name != "appinfo" {
            if let Ok(kids) = d.children(node.id) {
                for child in kids {
                    if let Child::Text(text) = child {
                        if !text.trim().is_empty() {
                            self.add(
                                "scc-content",
                                format!("unexpected text content inside xs:{node_name}"),
                            );
                            break;
                        }
                    }
                }
            }
        }
    }

    // --- declarations ------------------------------------------------------

    fn check_declaration(&mut self, node: NodeRef, global: bool) {
        self.record_id(node);
        match self.local(node).as_str() {
            "element" => self.check_element(node, global),
            "attribute" => self.check_attribute(node, global),
            "complexType" => self.check_complex_type(node, global),
            "simpleType" => self.check_simple_type(node, global),
            "group" => self.check_group(node, global),
            "attributeGroup" => self.check_attribute_group(node, global),
            "notation" => self.check_notation(node),
            _ => {}
        }
    }

    fn register_global(&mut self, kind: &str, node: NodeRef, name: Option<String>) {
        let name = name.or_else(|| self.plain_attr(node, "name"));
        let Some(name) = name else { return };
        if name.is_empty() {
            return;
        }
        let unit = &self.units[node.unit];
        let qname = format!("{{{}}}{}", unit.tns, name);
        let kind = match kind {
            "element" => DeclKind::Element,
            "attribute" => DeclKind::Attribute,
            "complexType" => DeclKind::ComplexType,
            "simpleType" => DeclKind::SimpleType,
            "group" => DeclKind::Group,
            "attributeGroup" => DeclKind::AttributeGroup,
            "notation" => DeclKind::Notation,
            _ => return,
        };
        let redefine = self.inside_redefine(node);
        self.declarations.push(Decl {
            kind,
            node,
            qname: Some(qname),
            ic_type: None,
            name: Some(name),
            redefine,
        });
    }

    fn register_decl(&mut self, kind: DeclKind, node: NodeRef) {
        self.declarations.push(Decl {
            kind,
            node,
            qname: None,
            ic_type: None,
            name: None,
            redefine: false,
        });
    }

    fn inside_redefine(&self, node: NodeRef) -> bool {
        let d = self.dn(node);
        let mut current = d.parent(node.id).ok().flatten();
        while let Some(id) = current {
            let name = local(&d, id);
            if name == "redefine" || name == "override" {
                return true;
            }
            if name == "schema" {
                return false;
            }
            current = d.parent(id).ok().flatten();
        }
        false
    }

    fn check_name_attr(&mut self, node: NodeRef, global: bool) {
        let node_name = self.local(node);
        let name = self.plain_attr(node, "name").map(|n| collapse(&n));
        let ref_attr = self.plain_attr(node, "ref");
        if global {
            match &name {
                None => self.add("scc-name", format!("global xs:{node_name} requires @name")),
                Some(n) if n.is_empty() => {
                    self.add("scc-name", format!("global xs:{node_name} requires @name"));
                }
                Some(n) if !is_ncname(n) => {
                    self.add("scc-name", format!("@name '{n}' is not an NCName"));
                }
                _ => {}
            }
            if ref_attr.is_some() {
                self.add(
                    "scc-ref",
                    format!("global xs:{node_name} cannot carry @ref"),
                );
            }
        } else {
            if name.is_some() && ref_attr.is_some() {
                self.add(
                    "scc-name",
                    format!("xs:{node_name} cannot carry both @name and @ref"),
                );
            } else if name.is_none() && ref_attr.is_none() {
                self.add("scc-name", format!("xs:{node_name} requires @name or @ref"));
            }
            if let Some(n) = &name {
                if !n.is_empty() && !is_ncname(n) {
                    self.add("scc-name", format!("@name '{n}' is not an NCName"));
                }
            }
            if let Some(r) = &ref_attr {
                if !r.is_empty() {
                    self.check_qname_attr(node, "ref");
                }
            }
        }
    }

    // --- element / attribute ----------------------------------------------

    fn check_element(&mut self, node: NodeRef, global: bool) {
        self.check_allowed_attributes(node, allowed_attributes("element"));
        self.check_name_attr(node, global);
        let name = self.plain_attr(node, "name");
        let ref_attr = self.plain_attr(node, "ref");
        let is_ref = ref_attr.as_deref().is_some_and(|r| !r.is_empty());
        if is_ref {
            for forbidden in ["type", "nillable", "form"] {
                if self.attr_present(node, forbidden) {
                    self.add(
                        "scc-element",
                        format!("element ref cannot carry @{forbidden}"),
                    );
                }
            }
            if name.as_deref().is_some_and(|n| !n.is_empty()) {
                self.add("scc-element", "element ref cannot carry @name");
            }
        }
        if global {
            for forbidden in ["minOccurs", "maxOccurs", "form"] {
                if self.attr_present(node, forbidden) {
                    self.add(
                        "scc-element",
                        format!("global element cannot carry @{forbidden}"),
                    );
                }
            }
        } else if !is_ref {
            for forbidden in ["abstract", "final"] {
                if self.attr_present(node, forbidden) {
                    self.add(
                        "scc-element",
                        format!("a local element declaration cannot carry @{forbidden}"),
                    );
                }
            }
        }
        self.check_occurrence(node);

        if self.attr_present(node, "default") && self.attr_present(node, "fixed") {
            self.add(
                "scc-element",
                "element cannot carry both @default and @fixed",
            );
        }
        if self.attr_present(node, "type")
            && !self.plain_attr(node, "type").unwrap_or_default().is_empty()
        {
            self.check_qname_attr(node, "type");
        }
        if self.attr_present(node, "substitutionGroup")
            && !self
                .plain_attr(node, "substitutionGroup")
                .unwrap_or_default()
                .is_empty()
        {
            self.check_qname_attr(node, "substitutionGroup");
        }
        for flag in ["nillable", "abstract"] {
            if let Some(value) = self.plain_attr(node, flag) {
                if !BOOLEAN_VALUES.contains(&value.as_str()) {
                    self.add(
                        "scc-element",
                        format!("@{flag} must be boolean, got '{value}'"),
                    );
                }
            }
        }
        self.check_derivation_tokens(node, "final", &["extension", "restriction"]);
        self.check_derivation_tokens(node, "block", &["extension", "restriction", "substitution"]);

        let kids = self.xs_children(node);
        self.check_annotation_position(node, true);
        let content_kids: Vec<NodeRef> = kids
            .into_iter()
            .filter(|k| self.local(*k) != "annotation")
            .collect();
        let d = self.dn(node);
        for c in child_elements(&d, node.id) {
            if !is_xs(&d, c) {
                self.add(
                    "scc-element",
                    format!("element may not contain foreign element {}", local(&d, c)),
                );
            }
        }
        let mut seen_type = false;
        let mut idc_seen = false;
        let mut alternative_seen = false;
        for child in content_kids {
            let cname = self.local(child);
            match cname.as_str() {
                "simpleType" | "complexType" => {
                    if seen_type || alternative_seen {
                        self.add("scc-element", "element may declare only one type");
                    }
                    seen_type = true;
                    if idc_seen {
                        self.add(
                            "scc-element",
                            "element type must precede identity constraints",
                        );
                    }
                    self.check_declaration(child, false);
                }
                "alternative" => {
                    alternative_seen = true;
                    if idc_seen {
                        self.add(
                            "scc-element",
                            "xs:alternative must precede identity constraints",
                        );
                    }
                    self.check_alternative(child);
                }
                "unique" | "key" | "keyref" => {
                    idc_seen = true;
                    self.check_identity_constraint(child);
                }
                _ => {
                    self.add(
                        "scc-element",
                        format!("xs:{cname} is not allowed in xs:element"),
                    );
                }
            }
        }
        if global {
            self.register_global("element", node, None);
        } else {
            self.register_decl(DeclKind::ElementLocal, node);
        }
    }

    fn check_attribute(&mut self, node: NodeRef, global: bool) {
        self.check_allowed_attributes(node, allowed_attributes("attribute"));
        self.check_name_attr(node, global);
        let ref_attr = self.plain_attr(node, "ref");
        let is_ref = ref_attr.as_deref().is_some_and(|r| !r.is_empty());
        if is_ref {
            for forbidden in ["type", "form"] {
                if self.attr_present(node, forbidden) {
                    self.add(
                        "scc-attribute",
                        format!("attribute ref cannot carry @{forbidden}"),
                    );
                }
            }
            if !self.plain_attr(node, "name").unwrap_or_default().is_empty() {
                self.add("scc-attribute", "attribute ref cannot carry @name");
            }
        }
        if global {
            for forbidden in ["use", "form"] {
                if self.attr_present(node, forbidden) {
                    self.add(
                        "scc-attribute",
                        format!("global attribute cannot carry @{forbidden}"),
                    );
                }
            }
        }
        let use_ = self.plain_attr(node, "use");
        if let Some(u) = &use_ {
            if !USE_VALUES.contains(&u.as_str()) {
                self.add(
                    "scc-attribute",
                    format!("@use must be optional|required|prohibited, got '{u}'"),
                );
            }
        }
        if self.attr_present(node, "default") && self.attr_present(node, "fixed") {
            self.add(
                "scc-attribute",
                "attribute cannot carry both @default and @fixed",
            );
        }
        if use_.as_deref() == Some("prohibited") && self.attr_present(node, "default") {
            self.add(
                "scc-attribute",
                "a prohibited attribute use cannot carry @default",
            );
        }
        if use_.as_deref() == Some("required") && self.attr_present(node, "default") {
            self.add(
                "scc-attribute",
                "a required attribute use cannot carry @default",
            );
        }
        if self.attr_present(node, "type")
            && !self.plain_attr(node, "type").unwrap_or_default().is_empty()
        {
            self.check_qname_attr(node, "type");
        }
        let form = self.plain_attr(node, "form");
        if let Some(f) = &form {
            if !FORM_VALUES.contains(&f.as_str()) {
                self.add(
                    "scc-attribute",
                    format!("@form must be qualified|unqualified, got '{f}'"),
                );
            }
        }
        if form.is_some() && global {
            self.add("scc-attribute", "global attribute cannot carry @form");
        }
        if form.as_deref() == Some("qualified") {
            let d = self.dn(node);
            let root = self.units[node.unit].root;
            if plain_attr(&d, root, "targetNamespace").is_none() {
                self.add(
                    "scc-attribute",
                    "form='qualified' requires a targetNamespace",
                );
            }
        }
        let kids = self.xs_children(node);
        self.check_annotation_position(node, true);
        let content_kids: Vec<NodeRef> = kids
            .into_iter()
            .filter(|k| self.local(*k) != "annotation")
            .collect();
        for child in content_kids {
            let cname = self.local(child);
            if cname == "simpleType" && !is_ref {
                self.check_declaration(child, false);
            } else {
                self.add(
                    "scc-attribute",
                    format!("xs:{cname} is not allowed in xs:attribute"),
                );
            }
        }
        let d = self.dn(node);
        for c in child_elements(&d, node.id) {
            if !is_xs(&d, c) {
                self.add(
                    "scc-attribute",
                    format!("attribute may not contain foreign element {}", local(&d, c)),
                );
            }
        }
        if global {
            self.register_global("attribute", node, None);
        } else {
            self.register_decl(DeclKind::AttributeLocal, node);
        }
    }

    // --- complexType -------------------------------------------------------

    fn check_complex_type(&mut self, node: NodeRef, global: bool) {
        self.check_allowed_attributes(node, allowed_attributes("complexType"));
        let name = self.plain_attr(node, "name");
        if global {
            match &name {
                None => self.add("scc-name", "global xs:complexType requires @name"),
                Some(n) if n.is_empty() => {
                    self.add("scc-name", "global xs:complexType requires @name");
                }
                Some(n) if !is_ncname(n) => {
                    self.add("scc-name", format!("@name '{n}' is not an NCName"));
                }
                _ => {}
            }
            if self.attr_present(node, "ref") {
                self.add("scc-ref", "complexType cannot carry @ref");
            }
        } else if name.as_deref().is_some_and(|n| !n.is_empty()) {
            self.add("scc-name", "local xs:complexType cannot carry @name");
        }
        for flag in ["mixed", "abstract"] {
            if let Some(value) = self.plain_attr(node, flag) {
                if !BOOLEAN_VALUES.contains(&value.as_str()) {
                    self.add(
                        "scc-complexType",
                        format!("@{flag} must be boolean, got '{value}'"),
                    );
                }
            }
        }
        self.check_derivation_tokens(node, "final", DERIVATION_TOKENS);
        self.check_derivation_tokens(node, "block", DERIVATION_TOKENS);

        let kids = self.xs_children(node);
        self.check_annotation_position(node, true);
        let d = self.dn(node);
        for c in child_elements(&d, node.id) {
            if !is_xs(&d, c) {
                self.add(
                    "scc-complexType",
                    format!(
                        "complexType may not contain foreign element {}",
                        local(&d, c)
                    ),
                );
            }
        }
        let content_kids: Vec<NodeRef> = kids
            .into_iter()
            .filter(|k| self.local(*k) != "annotation")
            .collect();
        let content: Vec<NodeRef> = content_kids
            .iter()
            .copied()
            .filter(|c| matches!(self.local(*c).as_str(), "simpleContent" | "complexContent"))
            .collect();
        if content.len() > 1 {
            self.add(
                "scc-complexType",
                "complexType may contain only one content model",
            );
        }
        if let Some(first) = content.first().copied() {
            for other in &content_kids {
                if content.contains(other) {
                    continue;
                }
                if self.local(*other) == "assert" {
                    self.check_assert(*other);
                } else {
                    self.add(
                        "scc-complexType",
                        format!(
                            "complexType with {} cannot also carry xs:{}",
                            self.local(first),
                            self.local(*other)
                        ),
                    );
                }
            }
            self.check_content_wrapper(first);
        } else {
            self.check_complex_type_content(node, &content_kids);
        }
        if global {
            self.register_global("complexType", node, None);
        } else {
            self.register_decl(DeclKind::ComplexTypeLocal, node);
        }
    }

    fn check_content_wrapper(&mut self, node: NodeRef) {
        let name = self.local(node);
        let allowed = allowed_attributes(&name);
        self.check_allowed_attributes(node, allowed);
        let kids = self.xs_children(node);
        self.check_annotation_position(node, true);
        let content_kids: Vec<NodeRef> = kids
            .into_iter()
            .filter(|k| self.local(*k) != "annotation")
            .collect();
        let ok = content_kids.len() == 1
            && matches!(
                content_kids
                    .first()
                    .map(|c| self.local(*c))
                    .unwrap_or_default()
                    .as_str(),
                "restriction" | "extension"
            );
        if !ok {
            self.add(
                &format!("scc-{name}"),
                format!("xs:{name} must contain exactly one restriction or extension"),
            );
            return;
        }
        let inner = content_kids[0];
        if name == "simpleContent" {
            self.check_simple_content_derivation(inner);
        } else {
            self.check_complex_content_derivation(inner);
        }
    }

    fn check_simple_content_derivation(&mut self, node: NodeRef) {
        let name = self.local(node);
        let allowed = allowed_attributes(&name);
        self.check_allowed_attributes(node, allowed);
        if self.attr_present(node, "base") {
            self.check_qname_attr(node, "base");
        } else {
            self.add(&format!("scc-{name}"), format!("xs:{name} requires @base"));
        }
        let kids = self.xs_children(node);
        self.check_annotation_position(node, true);
        let content_kids: Vec<NodeRef> = kids
            .into_iter()
            .filter(|k| self.local(*k) != "annotation")
            .collect();
        let mut attrs_seen = false;
        let mut any_attr_count = 0;
        for child in content_kids {
            let cname = self.local(child);
            match cname.as_str() {
                "attribute" | "attributeGroup" => {
                    if attrs_seen {
                        self.add("scc-simpleContent", "attributes must precede anyAttribute");
                    }
                    self.check_declaration(child, false);
                }
                "anyAttribute" => {
                    any_attr_count += 1;
                    if any_attr_count > 1 {
                        self.add("scc-simpleContent", "only one xs:anyAttribute is allowed");
                    }
                    attrs_seen = true;
                    self.check_any_attribute(child);
                }
                "assert" => self.check_assert(child),
                _ if FACET_ELEMENTS.contains(&cname.as_str())
                    || ASSERTION_FACET_ELEMENTS.contains(&cname.as_str()) =>
                {
                    if name == "extension" {
                        self.add(
                            "scc-simpleContent",
                            "simpleContent extension cannot carry facets",
                        );
                    } else {
                        self.check_facet(child);
                    }
                }
                "simpleType" => {
                    if name == "extension" {
                        self.add(
                            "scc-simpleContent",
                            "simpleContent extension cannot carry a simpleType",
                        );
                    }
                }
                _ => {
                    self.add(
                        "scc-simpleContent",
                        format!("xs:{cname} is not allowed here"),
                    );
                }
            }
        }
    }

    fn check_complex_content_derivation(&mut self, node: NodeRef) {
        let name = self.local(node);
        let allowed = allowed_attributes(&name);
        self.check_allowed_attributes(node, allowed);
        if !self.attr_present(node, "base") {
            self.add(&format!("scc-{name}"), format!("xs:{name} requires @base"));
        }
        if self.attr_present(node, "base") {
            self.check_qname_attr(node, "base");
        }
        let kids = self.xs_children(node);
        self.check_annotation_position(node, true);
        let content_kids: Vec<NodeRef> = kids
            .into_iter()
            .filter(|k| self.local(*k) != "annotation")
            .collect();
        self.check_complex_type_content(node, &content_kids);
    }

    fn check_complex_type_content(&mut self, _node: NodeRef, content_kids: &[NodeRef]) {
        let mut particle_seen = false;
        let mut attrs_seen = false;
        let mut any_attr_seen = false;
        for child in content_kids {
            let cname = self.local(*child);
            match cname.as_str() {
                "group" | "all" | "choice" | "sequence" => {
                    if particle_seen {
                        self.add(
                            "scc-complexType",
                            "content model may declare only one particle",
                        );
                    }
                    if attrs_seen || any_attr_seen {
                        self.add(
                            "scc-complexType",
                            "content model particle must precede attributes",
                        );
                    }
                    particle_seen = true;
                    self.check_particle(*child);
                }
                "attribute" | "attributeGroup" => {
                    if any_attr_seen {
                        self.add("scc-complexType", "attributes must precede anyAttribute");
                    }
                    attrs_seen = true;
                    self.check_declaration(*child, false);
                }
                "anyAttribute" => {
                    if any_attr_seen {
                        self.add("scc-complexType", "only one xs:anyAttribute is allowed");
                    }
                    any_attr_seen = true;
                    self.check_any_attribute(*child);
                }
                "openContent" => self.check_open_content(*child),
                "assert" => self.check_assert(*child),
                _ if FACET_ELEMENTS.contains(&cname.as_str()) => {
                    self.add(
                        "scc-complexType",
                        format!("facet xs:{cname} is not allowed in complexType"),
                    );
                }
                _ => {
                    self.add("scc-complexType", format!("xs:{cname} is not allowed here"));
                }
            }
        }
    }

    // --- simpleType --------------------------------------------------------

    fn check_simple_type(&mut self, node: NodeRef, global: bool) {
        self.check_allowed_attributes(node, allowed_attributes("simpleType"));
        let name = self.plain_attr(node, "name");
        if global {
            match &name {
                None => self.add("scc-name", "global xs:simpleType requires @name"),
                Some(n) if n.is_empty() => {
                    self.add("scc-name", "global xs:simpleType requires @name");
                }
                Some(n) if !is_ncname(n) => {
                    self.add("scc-name", format!("@name '{n}' is not an NCName"));
                }
                _ => {}
            }
            if self.attr_present(node, "ref") {
                self.add("scc-ref", "simpleType cannot carry @ref");
            }
        } else if name.as_deref().is_some_and(|n| !n.is_empty()) {
            self.add("scc-name", "local xs:simpleType cannot carry @name");
        }
        self.check_derivation_tokens(node, "final", SIMPLE_DERIVATION_TOKENS);

        let kids = self.xs_children(node);
        self.check_annotation_position(node, true);
        let d = self.dn(node);
        for c in child_elements(&d, node.id) {
            if !is_xs(&d, c) {
                self.add(
                    "scc-simpleType",
                    format!(
                        "simpleType may not contain foreign element {}",
                        local(&d, c)
                    ),
                );
            }
        }
        let content_kids: Vec<NodeRef> = kids
            .into_iter()
            .filter(|k| self.local(*k) != "annotation")
            .collect();
        let ok = content_kids.len() == 1
            && matches!(
                content_kids
                    .first()
                    .map(|c| self.local(*c))
                    .unwrap_or_default()
                    .as_str(),
                "restriction" | "list" | "union"
            );
        if !ok {
            self.add(
                "scc-simpleType",
                "xs:simpleType must contain exactly one of restriction, list or union",
            );
            for child in content_kids {
                match self.local(child).as_str() {
                    "restriction" | "list" | "union" => self.check_simple_type_body(child),
                    cname => self.add(
                        "scc-simpleType",
                        format!("xs:{cname} is not allowed in xs:simpleType"),
                    ),
                }
            }
        } else {
            self.check_simple_type_body(content_kids[0]);
        }
        if global {
            self.register_global("simpleType", node, None);
        } else {
            self.register_decl(DeclKind::SimpleTypeLocal, node);
        }
    }

    fn check_simple_type_body(&mut self, node: NodeRef) {
        let name = self.local(node);
        match name.as_str() {
            "restriction" => {
                self.check_allowed_attributes(node, &["base"]);
                self.check_annotation_position(node, true);
                let kids: Vec<NodeRef> = self
                    .xs_children(node)
                    .into_iter()
                    .filter(|k| self.local(*k) != "annotation")
                    .collect();
                let has_base = self.attr_present(node, "base")
                    && !self.plain_attr(node, "base").unwrap_or_default().is_empty();
                let inline_bases: Vec<NodeRef> = kids
                    .iter()
                    .copied()
                    .filter(|k| self.local(*k) == "simpleType")
                    .collect();
                if has_base && !inline_bases.is_empty() {
                    self.add(
                        "scc-restriction",
                        "restriction cannot have both @base and an inline simpleType",
                    );
                } else if !has_base && inline_bases.is_empty() {
                    self.add(
                        "scc-restriction",
                        "restriction requires @base or an inline simpleType",
                    );
                } else if inline_bases.len() > 1 {
                    self.add(
                        "scc-restriction",
                        "restriction may carry only one inline base simpleType",
                    );
                }
                if has_base {
                    if let Some(Ok(q)) = self.check_qname_attr(node, "base") {
                        if q == format!("{{{XSD_NS}}}anySimpleType") {
                            self.add(
                                "cos-st-restricts",
                                "a simpleType restriction base must not be xs:anySimpleType",
                            );
                        }
                    }
                }
                for st in &inline_bases {
                    if self.attr_present(*st, "name") {
                        self.add(
                            "scc-restriction",
                            "an inline restriction base simpleType cannot carry @name",
                        );
                    }
                    self.check_declaration(*st, false);
                }
                for child in kids {
                    let cname = self.local(child);
                    if cname == "simpleType" {
                        continue;
                    }
                    if FACET_ELEMENTS.contains(&cname.as_str())
                        || ASSERTION_FACET_ELEMENTS.contains(&cname.as_str())
                    {
                        self.check_facet(child);
                    } else if cname == "annotation" {
                        continue;
                    } else {
                        self.add(
                            "scc-restriction",
                            format!("xs:{cname} is not allowed in a simpleType restriction"),
                        );
                    }
                }
            }
            "list" => {
                self.check_allowed_attributes(node, &["itemType"]);
                self.check_annotation_position(node, true);
                let kids: Vec<NodeRef> = self
                    .xs_children(node)
                    .into_iter()
                    .filter(|k| self.local(*k) != "annotation")
                    .collect();
                let has_item = self.attr_present(node, "itemType")
                    && !self
                        .plain_attr(node, "itemType")
                        .unwrap_or_default()
                        .is_empty();
                let inline: Vec<NodeRef> = kids
                    .iter()
                    .copied()
                    .filter(|k| self.local(*k) == "simpleType")
                    .collect();
                if has_item && !inline.is_empty() {
                    self.add(
                        "scc-list",
                        "list cannot have both @itemType and an inline simpleType",
                    );
                } else if !has_item && inline.is_empty() {
                    self.add(
                        "scc-list",
                        "list requires @itemType or an inline simpleType",
                    );
                } else if inline.len() > 1 {
                    self.add(
                        "scc-list",
                        "list may carry only one inline itemType simpleType",
                    );
                }
                if has_item {
                    self.check_qname_attr(node, "itemType");
                }
                for st in inline {
                    self.check_declaration(st, false);
                }
                for child in kids {
                    if self.local(child) == "simpleType" {
                        continue;
                    }
                    self.add(
                        "scc-list",
                        format!("xs:{} is not allowed in xs:list", self.local(child)),
                    );
                }
            }
            "union" => {
                self.check_allowed_attributes(node, &["memberTypes"]);
                self.check_annotation_position(node, true);
                let kids: Vec<NodeRef> = self
                    .xs_children(node)
                    .into_iter()
                    .filter(|k| self.local(*k) != "annotation")
                    .collect();
                let members = self.qname_list(node, "memberTypes");
                let inline: Vec<NodeRef> = kids
                    .iter()
                    .copied()
                    .filter(|k| self.local(*k) == "simpleType")
                    .collect();
                if members.as_ref().is_none_or(|m| m.is_empty()) && inline.is_empty() {
                    self.add(
                        "scc-union",
                        "union requires @memberTypes or inline simpleTypes",
                    );
                }
                for st in inline {
                    self.check_declaration(st, false);
                }
                for child in kids {
                    if self.local(child) == "simpleType" {
                        continue;
                    }
                    self.add(
                        "scc-union",
                        format!("xs:{} is not allowed in xs:union", self.local(child)),
                    );
                }
            }
            _ => {}
        }
    }

    // --- group / attributeGroup / notation ---------------------------------

    fn check_group(&mut self, node: NodeRef, global: bool) {
        self.check_allowed_attributes(node, allowed_attributes("group"));
        self.check_name_attr(node, global);
        let kids = self.xs_children(node);
        self.check_annotation_position(node, true);
        let content_kids: Vec<NodeRef> = kids
            .into_iter()
            .filter(|k| self.local(*k) != "annotation")
            .collect();
        if global {
            for forbidden in ["minOccurs", "maxOccurs"] {
                if self.attr_present(node, forbidden) {
                    self.add(
                        "scc-group",
                        format!("a named group definition cannot carry @{forbidden}"),
                    );
                }
            }
            let ok = content_kids.len() == 1
                && matches!(
                    content_kids
                        .first()
                        .map(|c| self.local(*c))
                        .unwrap_or_default()
                        .as_str(),
                    "sequence" | "choice" | "all"
                );
            if !ok {
                self.add(
                    "scc-group",
                    "a named group must contain exactly one model group",
                );
            }
            for child in content_kids {
                let cname = self.local(child);
                if matches!(cname.as_str(), "sequence" | "choice" | "all") {
                    self.check_particle(child);
                } else {
                    self.add(
                        "scc-group",
                        format!("xs:{cname} is not allowed in xs:group"),
                    );
                }
            }
            self.register_global("group", node, None);
        } else {
            if self.plain_attr(node, "ref").unwrap_or_default().is_empty() {
                self.add("scc-group", "a group reference requires @ref");
            }
            for child in content_kids {
                self.add(
                    "scc-group",
                    format!("a group reference cannot contain xs:{}", self.local(child)),
                );
            }
            self.check_occurrence(node);
            self.register_decl(DeclKind::GroupRef, node);
        }
    }

    fn check_attribute_group(&mut self, node: NodeRef, global: bool) {
        self.check_allowed_attributes(node, allowed_attributes("attributeGroup"));
        self.check_name_attr(node, global);
        let kids = self.xs_children(node);
        self.check_annotation_position(node, true);
        let content_kids: Vec<NodeRef> = kids
            .into_iter()
            .filter(|k| self.local(*k) != "annotation")
            .collect();
        if global {
            let mut any_seen = false;
            for child in content_kids {
                let cname = self.local(child);
                match cname.as_str() {
                    "attribute" => {
                        if any_seen {
                            self.add("scc-attributeGroup", "attributes must precede anyAttribute");
                        }
                        self.check_attribute(child, false);
                    }
                    "attributeGroup" => {
                        if any_seen {
                            self.add(
                                "scc-attributeGroup",
                                "attributeGroup refs must precede anyAttribute",
                            );
                        }
                        self.check_attribute_group(child, false);
                    }
                    "anyAttribute" => {
                        if any_seen {
                            self.add("scc-attributeGroup", "only one xs:anyAttribute is allowed");
                        }
                        any_seen = true;
                        self.check_any_attribute(child);
                    }
                    _ => {
                        self.add(
                            "scc-attributeGroup",
                            format!("xs:{cname} is not allowed in xs:attributeGroup"),
                        );
                    }
                }
            }
            self.register_global("attributeGroup", node, None);
        } else {
            if self.plain_attr(node, "ref").unwrap_or_default().is_empty() {
                self.add(
                    "scc-attributeGroup",
                    "an attributeGroup reference requires @ref",
                );
            }
            for child in content_kids {
                self.add(
                    "scc-attributeGroup",
                    format!(
                        "an attributeGroup reference cannot contain xs:{}",
                        self.local(child)
                    ),
                );
            }
            self.register_decl(DeclKind::AttributeGroupRef, node);
        }
    }

    fn check_notation(&mut self, node: NodeRef) {
        self.check_allowed_attributes(node, allowed_attributes("notation"));
        self.check_name_attr(node, true);
        let public = self.plain_attr(node, "public").unwrap_or_default();
        let system = self.plain_attr(node, "system").unwrap_or_default();
        if public.is_empty() && system.is_empty() {
            self.add("scc-notation", "xs:notation requires @public or @system");
        }
        let kids = self.xs_children(node);
        self.check_annotation_position(node, true);
        for child in kids {
            if self.local(child) == "annotation" {
                continue;
            }
            self.add(
                "scc-notation",
                format!("xs:{} is not allowed in xs:notation", self.local(child)),
            );
        }
        let d = self.dn(node);
        for c in child_elements(&d, node.id) {
            if !is_xs(&d, c) {
                self.add(
                    "scc-notation",
                    format!("notation may not contain foreign element {}", local(&d, c)),
                );
            }
        }
        self.register_global("notation", node, None);
    }

    // --- particles ---------------------------------------------------------

    fn check_particle(&mut self, node: NodeRef) {
        match self.local(node).as_str() {
            "sequence" | "choice" | "all" => self.check_model_group(node),
            "group" => self.check_group(node, false),
            "element" => self.check_element(node, false),
            "any" => self.check_any(node),
            other => self.add("scc-particle", format!("xs:{other} is not a particle")),
        }
    }

    fn check_model_group(&mut self, node: NodeRef) {
        let gname = self.local(node);
        let allowed = allowed_attributes(&gname);
        self.check_allowed_attributes(node, allowed);
        self.check_occurrence(node);
        let kids = self.xs_children(node);
        self.check_annotation_position(node, true);
        let d = self.dn(node);
        for c in child_elements(&d, node.id) {
            if !is_xs(&d, c) {
                self.add(
                    "scc-model-group",
                    format!("{gname} may not contain foreign element {}", local(&d, c)),
                );
            }
        }
        let content_kids: Vec<NodeRef> = kids
            .into_iter()
            .filter(|k| self.local(*k) != "annotation")
            .collect();
        if gname == "all" {
            let min = self.plain_attr(node, "minOccurs");
            let max = self.plain_attr(node, "maxOccurs");
            if let Some(m) = &min {
                if !is_nonnegative_integer(m) {
                    self.add(
                        "scc-occurrence",
                        format!("xs:all @minOccurs '{m}' is not a nonNegativeInteger"),
                    );
                }
            }
            if let Some(m) = &max {
                if !is_nonnegative_integer(m) {
                    self.add(
                        "scc-occurrence",
                        format!("xs:all @maxOccurs '{m}' is not a nonNegativeInteger"),
                    );
                }
            }
            if let Some(m) = &min {
                if is_nonnegative_integer(m) && m.parse::<u64>().unwrap_or(0) > 1 {
                    self.add("scc-all", "xs:all minOccurs must be 0 or 1");
                }
            }
            if let Some(m) = &max {
                if is_nonnegative_integer(m) && m.parse::<u64>().unwrap_or(1) != 1 {
                    self.add("scc-all", "xs:all maxOccurs must be 1");
                }
            }
            let mut all_names: HashSet<String> = HashSet::new();
            for child in content_kids {
                if self.local(child) != "element" {
                    self.add(
                        "scc-all",
                        format!(
                            "xs:all may contain only element declarations, got xs:{}",
                            self.local(child)
                        ),
                    );
                    continue;
                }
                self.check_element(child, false);
                let ename = self
                    .plain_attr(child, "ref")
                    .or_else(|| self.plain_attr(child, "name"));
                if let Some(ename) = &ename {
                    if !all_names.insert(ename.clone()) {
                        self.add(
                            "scc-all",
                            format!("xs:all contains duplicate element '{ename}'"),
                        );
                    }
                }
                let cmin = self.plain_attr(child, "minOccurs");
                let cmax = self.plain_attr(child, "maxOccurs");
                if let Some(m) = &cmin {
                    if !is_nonnegative_integer(m) {
                        self.add(
                            "scc-occurrence",
                            format!("element @minOccurs '{m}' is not a nonNegativeInteger"),
                        );
                    } else if m.parse::<u64>().unwrap_or(0) > 1 {
                        self.add("scc-all", "xs:all element minOccurs must be 0 or 1");
                    }
                }
                if let Some(m) = &cmax {
                    if !is_nonnegative_integer(m) {
                        self.add(
                            "scc-occurrence",
                            format!("element @maxOccurs '{m}' is not a nonNegativeInteger"),
                        );
                    } else if m.parse::<u64>().unwrap_or(0) > 1 {
                        self.add("scc-all", "xs:all element maxOccurs must be 0 or 1");
                    }
                }
            }
        } else {
            for child in content_kids {
                let cname = self.local(child);
                if !matches!(
                    cname.as_str(),
                    "element" | "group" | "choice" | "sequence" | "any"
                ) {
                    self.add(
                        &format!("scc-{gname}"),
                        format!("xs:{cname} is not allowed in xs:{gname}"),
                    );
                    continue;
                }
                self.check_particle(child);
            }
        }
    }

    fn check_occurrence(&mut self, node: NodeRef) {
        let min = self.plain_attr(node, "minOccurs");
        let max = self.plain_attr(node, "maxOccurs");
        let mut min_value: u64 = 1;
        if let Some(m) = &min {
            if !is_nonnegative_integer(m) {
                self.add(
                    "scc-occurrence",
                    format!("@minOccurs '{m}' is not a nonNegativeInteger"),
                );
                return;
            }
            min_value = m.parse().unwrap_or(0);
        }
        if let Some(m) = &max {
            if m != "unbounded" {
                if !is_nonnegative_integer(m) {
                    self.add(
                        "scc-occurrence",
                        format!("@maxOccurs '{m}' is not a nonNegativeInteger or unbounded"),
                    );
                    return;
                }
                let max_value: u64 = m.parse().unwrap_or(0);
                if min_value > max_value {
                    self.add(
                        "scc-occurrence",
                        format!("@minOccurs {min_value} exceeds @maxOccurs {max_value}"),
                    );
                }
            }
        } else if min_value > 1 {
            self.add(
                "scc-occurrence",
                format!("@minOccurs {min_value} exceeds the default @maxOccurs 1"),
            );
        }
    }

    // --- wildcards ---------------------------------------------------------

    fn check_any(&mut self, node: NodeRef) {
        self.check_allowed_attributes(node, allowed_attributes("any"));
        self.check_occurrence(node);
        self.check_annotation_position(node, true);
        for child in self.xs_children(node) {
            if self.local(child) == "annotation" {
                continue;
            }
            self.add(
                "scc-any",
                format!("xs:{} is not allowed in xs:any", self.local(child)),
            );
        }
        self.check_wildcard_namespace(node, "namespace");
        self.check_process_contents(node);
    }

    fn check_any_attribute(&mut self, node: NodeRef) {
        self.check_allowed_attributes(node, allowed_attributes("anyAttribute"));
        self.check_annotation_position(node, true);
        for child in self.xs_children(node) {
            if self.local(child) == "annotation" {
                continue;
            }
            self.add(
                "scc-anyAttribute",
                format!("xs:{} is not allowed in xs:anyAttribute", self.local(child)),
            );
        }
        self.check_wildcard_namespace(node, "namespace");
        self.check_process_contents(node);
    }

    fn check_wildcard_namespace(&mut self, node: NodeRef, name: &str) {
        let Some(value) = self.plain_attr(node, name) else {
            return;
        };
        let toks = tokens(&value);
        if toks.is_empty() {
            return;
        }
        if toks.iter().any(|t| t == "##any") {
            if toks.len() > 1 || toks[0] != "##any" {
                self.add(
                    "scc-wildcard",
                    format!("@{name} '##any' cannot combine with other namespace tokens"),
                );
            }
            return;
        }
        if toks.iter().any(|t| t == "##other") {
            if toks.len() > 1 {
                self.add(
                    "scc-wildcard",
                    format!("@{name} '##other' cannot combine with other namespace tokens"),
                );
            }
            return;
        }
        for token in toks {
            if token == "##targetNamespace" || token == "##local" {
                continue;
            }
            if token.starts_with("##") {
                self.add(
                    "scc-wildcard",
                    format!("@{name} lists unknown namespace token '{token}'"),
                );
            }
        }
    }

    fn check_process_contents(&mut self, node: NodeRef) {
        let Some(value) = self.plain_attr(node, "processContents") else {
            return;
        };
        if !PROCESS_CONTENTS.contains(&value.as_str()) {
            self.add(
                "scc-wildcard",
                format!("@processContents must be strict|lax|skip, got '{value}'"),
            );
        }
    }

    fn check_alternative(&mut self, node: NodeRef) {
        self.check_allowed_attributes(node, allowed_attributes("alternative"));
        if self.attr_present(node, "type") {
            self.check_type_reference(node, "type", false);
        }
        if self.attr_present(node, "test")
            && self
                .plain_attr(node, "test")
                .unwrap_or_default()
                .trim()
                .is_empty()
        {
            self.add("scc-alternative", "xs:alternative @test must not be empty");
        }
        let kids = self.xs_children(node);
        self.check_annotation_position(node, true);
        for child in kids {
            if self.local(child) == "annotation" {
                continue;
            }
            self.add(
                "scc-alternative",
                format!("xs:{} is not allowed in xs:alternative", self.local(child)),
            );
        }
    }

    // --- identity constraints ----------------------------------------------

    fn check_identity_constraint(&mut self, node: NodeRef) {
        let name = self.local(node);
        let allowed = allowed_attributes(&name);
        self.check_allowed_attributes(node, allowed);
        let cname = self.plain_attr(node, "name");
        match &cname {
            None => self.add("scc-ic", format!("xs:{name} requires @name")),
            Some(n) if n.is_empty() => self.add("scc-ic", format!("xs:{name} requires @name")),
            Some(n) if !is_ncname(n) => {
                self.add("scc-ic", format!("xs:{name} @name '{n}' is not an NCName"));
            }
            _ => {}
        }
        if name == "keyref" {
            match self.plain_attr(node, "refer") {
                None => self.add("scc-ic", "xs:keyref requires @refer"),
                Some(r) if r.is_empty() => self.add("scc-ic", "xs:keyref requires @refer"),
                Some(r) if !is_qname(&r) => {
                    self.add("scc-ic", format!("xs:keyref @refer '{r}' is not a QName"));
                }
                _ => {}
            }
        }
        let kids = self.xs_children(node);
        self.check_annotation_position(node, true);
        let content_kids: Vec<NodeRef> = kids
            .into_iter()
            .filter(|k| self.local(*k) != "annotation")
            .collect();
        let selectors = content_kids
            .iter()
            .filter(|k| self.local(**k) == "selector")
            .count();
        let fields = content_kids
            .iter()
            .filter(|k| self.local(**k) == "field")
            .count();
        if selectors != 1 {
            self.add(
                "scc-ic",
                format!("xs:{name} requires exactly one xs:selector"),
            );
        }
        if fields == 0 {
            self.add(
                "scc-ic",
                format!("xs:{name} requires at least one xs:field"),
            );
        }
        let mut seen_field = false;
        for child in content_kids {
            match self.local(child).as_str() {
                "selector" => {
                    if seen_field {
                        self.add("scc-ic", "xs:selector must precede the xs:field elements");
                    }
                    self.check_selector_or_field(child, true);
                }
                "field" => {
                    seen_field = true;
                    self.check_selector_or_field(child, false);
                }
                other => {
                    self.add("scc-ic", format!("xs:{other} is not allowed in xs:{name}"));
                }
            }
        }
        let constraint_qname = cname
            .clone()
            .filter(|n| !n.is_empty())
            .map(|n| format!("{{{}}}{}", self.units[node.unit].tns, collapse(&n)));
        self.declarations.push(Decl {
            kind: DeclKind::IdentityConstraint,
            node,
            qname: constraint_qname,
            ic_type: Some(name),
            name: cname,
            redefine: false,
        });
    }

    fn check_selector_or_field(&mut self, node: NodeRef, is_selector: bool) {
        let name = self.local(node);
        let allowed = allowed_attributes(&name);
        self.check_allowed_attributes(node, allowed);
        let xpath = self.plain_attr(node, "xpath");
        if xpath.as_deref().is_none_or(|x| x.is_empty()) {
            self.add("scc-ic", format!("xs:{name} requires @xpath"));
        } else if let Some(xpath) = &xpath {
            let valid = self.validate_subset_xpath(xpath, node, !is_selector);
            if !valid {
                self.add(
                    "c-selector-xpath",
                    format!("the {name} xpath '{xpath}' is not in the XSD XPath subset"),
                );
            }
        }
        let kids = self.xs_children(node);
        self.check_annotation_position(node, true);
        for child in kids {
            if self.local(child) == "annotation" {
                continue;
            }
            self.add(
                "scc-ic",
                format!("xs:{} is not allowed in xs:{name}", self.local(child)),
            );
        }
    }

    fn validate_subset_xpath(&self, value: &str, node: NodeRef, field: bool) -> bool {
        let Some(toks) = xpath_tokens(value) else {
            return false;
        };
        if toks.is_empty() {
            return false;
        }
        let Some(segments) = split_xpath_union(&toks) else {
            return false;
        };
        segments
            .iter()
            .all(|seg| self.valid_xpath_segment(seg, node, field))
    }

    fn valid_xpath_segment(&self, toks: &[String], node: NodeRef, field: bool) -> bool {
        let mut idx = 0usize;
        if toks.get(idx).map(String::as_str) == Some(".") {
            idx += 1;
            if matches!(toks.get(idx).map(String::as_str), Some("//") | Some("/")) {
                idx += 1;
            }
        } else if toks.get(idx).map(String::as_str) == Some("//") {
            idx += 1;
        }
        if idx >= toks.len() {
            return toks.len() == 1 && toks[0] == ".";
        }
        loop {
            let Some(next) = self.xpath_step(toks, idx, node, field) else {
                return false;
            };
            idx = next;
            if idx >= toks.len() {
                break;
            }
            if toks[idx] != "/" {
                return false;
            }
            idx += 1;
            if idx >= toks.len() {
                return false;
            }
        }
        true
    }

    fn xpath_step(&self, toks: &[String], idx: usize, node: NodeRef, field: bool) -> Option<usize> {
        let tok = toks.get(idx)?.as_str();
        if tok == "@" {
            if !field {
                return None;
            }
            let nxt = toks.get(idx + 1)?;
            if !self.valid_name_test(nxt, node) {
                return None;
            }
            return Some(idx + 2);
        }
        if tok == "." {
            return Some(idx + 1);
        }
        if tok == "child" && toks.get(idx + 1).map(String::as_str) == Some("::") {
            let nxt = toks.get(idx + 2)?;
            if !self.valid_name_test(nxt, node) {
                return None;
            }
            return Some(idx + 3);
        }
        if tok == "attribute" && toks.get(idx + 1).map(String::as_str) == Some("::") {
            if !field {
                return None;
            }
            let nxt = toks.get(idx + 2)?;
            if !self.valid_name_test(nxt, node) {
                return None;
            }
            return Some(idx + 3);
        }
        if matches!(
            tok,
            "self" | "descendant" | "descendant-or-self" | "attribute"
        ) {
            return None;
        }
        if !self.valid_name_test(tok, node) {
            return None;
        }
        Some(idx + 1)
    }

    fn valid_name_test(&self, text: &str, node: NodeRef) -> bool {
        if text.is_empty() {
            return false;
        }
        if text == "*" {
            return true;
        }
        if let Some((prefix, local)) = text.split_once(':') {
            if prefix.is_empty() || local.is_empty() {
                return false;
            }
            if !is_ncname(prefix) {
                return false;
            }
            if local != "*" && !is_ncname(local) {
                return false;
            }
            if prefix == "xml" {
                return true;
            }
            let d = self.dn(node);
            in_scope(&d, node.id).contains_key(prefix)
        } else {
            is_ncname(text)
        }
    }

    // --- facets / assert / openContent -------------------------------------

    fn check_facet(&mut self, node: NodeRef) {
        let name = self.local(node);
        let base_allowed = allowed_attributes(&name);
        let mut allowed: Vec<&str> = FACET_ATTRIBUTES.to_vec();
        allowed.extend_from_slice(base_allowed);
        self.check_allowed_attributes(node, &allowed);
        if name == "assertion" {
            if !self.attr_present(node, "test") {
                self.add("scc-facet", "xs:assertion requires @test");
            }
        } else if !self.attr_present(node, "value") {
            self.add("scc-facet", format!("xs:{name} requires @value"));
        }
        if let Some(fixed) = self.plain_attr(node, "fixed") {
            if !BOOLEAN_VALUES.contains(&fixed.as_str()) {
                self.add(
                    "scc-facet",
                    format!("xs:{name} @fixed must be boolean, got '{fixed}'"),
                );
            }
        }
        let kids = self.xs_children(node);
        self.check_annotation_position(node, true);
        for child in kids {
            if self.local(child) == "annotation" {
                continue;
            }
            self.add(
                "scc-facet",
                format!("xs:{} is not allowed in xs:{name}", self.local(child)),
            );
        }
        let d = self.dn(node);
        for c in child_elements(&d, node.id) {
            if !is_xs(&d, c) {
                self.add(
                    "scc-facet",
                    format!("facet may not contain foreign element {}", local(&d, c)),
                );
            }
        }
        self.declarations.push(Decl {
            kind: DeclKind::Facet,
            node,
            qname: None,
            ic_type: None,
            name: None,
            redefine: false,
        });
    }

    fn check_assert(&mut self, node: NodeRef) {
        self.check_allowed_attributes(node, allowed_attributes("assert"));
        if !self.attr_present(node, "test") {
            self.add("scc-assert", "xs:assert requires @test");
        }
        let kids = self.xs_children(node);
        self.check_annotation_position(node, true);
        for child in kids {
            if self.local(child) == "annotation" {
                continue;
            }
            self.add(
                "scc-assert",
                format!("xs:{} is not allowed in xs:assert", self.local(child)),
            );
        }
    }

    fn check_open_content(&mut self, node: NodeRef) {
        self.check_allowed_attributes(node, allowed_attributes("openContent"));
        if let Some(mode) = self.plain_attr(node, "mode") {
            if !matches!(mode.as_str(), "interleave" | "suffix" | "none") {
                self.add("scc-openContent", "@mode must be interleave|suffix|none");
            }
        }
        for child in self.xs_children(node) {
            let cname = self.local(child);
            if cname == "any" {
                self.check_any(child);
            } else if cname != "annotation" {
                self.add(
                    "scc-openContent",
                    format!("xs:{cname} is not allowed in xs:openContent"),
                );
            }
        }
        self.check_annotation_position(node, true);
    }

    fn check_default_open_content(&mut self, node: NodeRef) {
        self.check_allowed_attributes(node, allowed_attributes("defaultOpenContent"));
        if let Some(mode) = self.plain_attr(node, "mode") {
            if !matches!(mode.as_str(), "interleave" | "suffix") {
                self.add("scc-defaultOpenContent", "@mode must be interleave|suffix");
            }
        }
        for child in self.xs_children(node) {
            let cname = self.local(child);
            if cname == "any" {
                self.check_any(child);
            } else if cname != "annotation" {
                self.add(
                    "scc-defaultOpenContent",
                    format!("xs:{cname} is not allowed in xs:defaultOpenContent"),
                );
            }
        }
        self.check_annotation_position(node, true);
    }

    // --- reference checking ------------------------------------------------

    fn check_references(&mut self) {
        self.collect_global_components();
        let decls: Vec<(DeclKind, NodeRef)> =
            self.declarations.iter().map(|d| (d.kind, d.node)).collect();
        for (kind, node) in decls {
            match kind {
                DeclKind::Element | DeclKind::ElementLocal => {
                    self.check_element_references(node, kind == DeclKind::Element);
                }
                DeclKind::Attribute | DeclKind::AttributeLocal => {
                    self.check_attribute_references(node, kind == DeclKind::Attribute);
                }
                DeclKind::ComplexType | DeclKind::ComplexTypeLocal => {
                    self.check_complex_type_references(node);
                }
                DeclKind::SimpleType | DeclKind::SimpleTypeLocal => {
                    self.check_simple_type_references(node);
                }
                DeclKind::Group
                | DeclKind::GroupRef
                | DeclKind::AttributeGroup
                | DeclKind::AttributeGroupRef => {
                    self.check_group_references(node);
                }
                DeclKind::Facet => self.check_facet_semantics(node),
                DeclKind::IdentityConstraint => {
                    self.check_identity_constraint_references(node);
                }
                _ => {}
            }
        }
        self.check_substitution_groups();
        self.check_identity_constraint_integrity();
        self.check_element_consistency();
        self.check_attribute_integrity();
    }

    fn collect_global_components(&mut self) {
        let decls = std::mem::take(&mut self.declarations);
        let mut first_redefine: HashMap<(DeclKind, String), bool> = HashMap::new();
        for decl in &decls {
            let Some(qname) = decl.qname.clone() else {
                continue;
            };
            let kind = decl.kind;
            match kind {
                DeclKind::SimpleType | DeclKind::ComplexType => {
                    let other = if kind == DeclKind::SimpleType {
                        DeclKind::ComplexType
                    } else {
                        DeclKind::SimpleType
                    };
                    let other_map = match other {
                        DeclKind::SimpleType => &self.globals.simple_type,
                        _ => &self.globals.complex_type,
                    };
                    if other_map.contains_key(&qname) {
                        self.add(
                            "ct-props-correct",
                            format!(
                                "type name '{}' is declared as both a simpleType and a complexType",
                                decl.name.clone().unwrap_or_default()
                            ),
                        );
                    }
                }
                _ => {}
            }
            let map: &mut HashMap<String, NodeRef> = match kind {
                DeclKind::Element => &mut self.globals.element,
                DeclKind::Attribute => &mut self.globals.attribute,
                DeclKind::ComplexType => &mut self.globals.complex_type,
                DeclKind::SimpleType => &mut self.globals.simple_type,
                DeclKind::Group => &mut self.globals.group,
                DeclKind::AttributeGroup => &mut self.globals.attribute_group,
                DeclKind::Notation => &mut self.globals.notation,
                _ => continue,
            };
            let duplicate = match map.entry(qname.clone()) {
                Entry::Occupied(_) => true,
                Entry::Vacant(slot) => {
                    first_redefine.insert((kind, qname.clone()), decl.redefine);
                    slot.insert(decl.node);
                    false
                }
            };
            if duplicate {
                let existing_redefine =
                    first_redefine.get(&(kind, qname)).copied().unwrap_or(false);
                if !(decl.redefine || existing_redefine) {
                    let kind_name = match kind {
                        DeclKind::Element => "element",
                        DeclKind::Attribute => "attribute",
                        DeclKind::ComplexType => "complexType",
                        DeclKind::SimpleType => "simpleType",
                        DeclKind::Group => "group",
                        DeclKind::AttributeGroup => "attributeGroup",
                        DeclKind::Notation => "notation",
                        _ => "component",
                    };
                    self.add(
                        "scc-duplicate",
                        format!(
                            "duplicate global {kind_name} declaration '{}'",
                            decl.name.clone().unwrap_or_default()
                        ),
                    );
                }
            }
        }
        self.declarations = decls;
    }

    fn builtin(&self, qname: &str) -> bool {
        namespace_of(qname) == XSD_NS && BUILTIN_TYPES.contains(&local_of(qname).as_str())
    }

    fn check_type_reference(
        &mut self,
        node: NodeRef,
        attr_name: &str,
        simple_only: bool,
    ) -> Option<String> {
        let value = self.plain_attr(node, attr_name)?;
        if value.is_empty() {
            return None;
        }
        let resolved = self.check_qname_attr(node, attr_name)?;
        let Ok(qname) = resolved else {
            return None;
        };
        if simple_only && self.globals.complex_type.contains_key(&qname) {
            self.add(
                "scc-type-ref",
                format!("@{attr_name} '{value}' refers to a complexType where a simple type is required"),
            );
            return None;
        }
        if self.globals.simple_type.contains_key(&qname)
            || self.globals.complex_type.contains_key(&qname)
            || self.builtin(&qname)
        {
            return Some(qname);
        }
        self.add(
            "scc-type-ref",
            format!("@{attr_name} '{value}' does not resolve to a type definition"),
        );
        None
    }

    fn check_element_references(&mut self, node: NodeRef, _global: bool) {
        let ref_attr = self.plain_attr(node, "ref");
        if ref_attr.as_deref().is_some_and(|r| !r.is_empty()) {
            if let Some(Ok(qname)) = self.check_qname_attr(node, "ref") {
                if !self.globals.element.contains_key(&qname) {
                    self.add(
                        "scc-element-ref",
                        format!(
                            "@ref '{}' does not resolve to a global element declaration",
                            ref_attr.unwrap_or_default()
                        ),
                    );
                }
            }
            self.check_occurrence(node);
            return;
        }
        if self.attr_present(node, "type") {
            if let Some(type_qname) = self.check_type_reference(node, "type", false) {
                let constraint =
                    self.attr_present(node, "default") || self.attr_present(node, "fixed");
                if self.derives_from_id(&type_qname, 0) && constraint {
                    self.add(
                        "e-props-correct",
                        "an element of type xs:ID cannot carry a value constraint",
                    );
                }
                self.check_value_constraint(node, &type_qname);
                if constraint {
                    let base = if type_qname.starts_with(&format!("{{{XSD_NS}}}")) {
                        None
                    } else {
                        self.globals.complex_type.get(&type_qname).copied()
                    };
                    if let Some(base) = base {
                        let mixed = matches!(
                            self.plain_attr(base, "mixed").as_deref(),
                            Some("true") | Some("1")
                        );
                        if !self.complex_has_simple_content(base) && !mixed {
                            self.add(
                                "e-props-correct",
                                "element with element-only complex type cannot carry a value constraint",
                            );
                        }
                    }
                }
            }
        }
        self.check_occurrence(node);
        if let Some(sub) = self.plain_attr(node, "substitutionGroup") {
            if !sub.is_empty() {
                if let Some(Ok(qname)) = self.check_qname_attr(node, "substitutionGroup") {
                    if !self.globals.element.contains_key(&qname) {
                        self.add(
                            "scc-element-ref",
                            format!(
                                "@substitutionGroup '{sub}' does not resolve to a global element"
                            ),
                        );
                    }
                }
            }
        }
        let inline = self
            .xs_children(node)
            .into_iter()
            .find(|c| matches!(self.local(*c).as_str(), "simpleType" | "complexType"));
        if let Some(inline) = inline {
            if self.attr_present(node, "type") {
                self.add(
                    "scc-element",
                    "element cannot have both @type and an inline type",
                );
            }
            if self.local(inline) == "complexType"
                && (self.attr_present(node, "default") || self.attr_present(node, "fixed"))
            {
                let mixed = matches!(
                    self.plain_attr(inline, "mixed").as_deref(),
                    Some("true") | Some("1")
                );
                if !self.complex_has_simple_content(inline) && !mixed {
                    self.add(
                        "e-props-correct",
                        "element with element-only complex type cannot carry a value constraint",
                    );
                }
            }
        }
    }

    fn complex_has_simple_content(&self, type_node: NodeRef) -> bool {
        self.xs_children(type_node)
            .iter()
            .any(|c| self.local(*c) == "simpleContent")
    }

    fn check_attribute_references(&mut self, node: NodeRef, global: bool) {
        let ref_attr = self.plain_attr(node, "ref");
        if ref_attr.as_deref().is_some_and(|r| !r.is_empty()) {
            if let Some(Ok(qname)) = self.check_qname_attr(node, "ref") {
                if namespace_of(&qname) != XML_NS && !self.globals.attribute.contains_key(&qname) {
                    self.add(
                        "scc-attribute-ref",
                        format!(
                            "@ref '{}' does not resolve to a global attribute declaration",
                            ref_attr.unwrap_or_default()
                        ),
                    );
                }
            }
            return;
        }
        let inline_types: Vec<NodeRef> = self
            .xs_children(node)
            .into_iter()
            .filter(|c| self.local(*c) == "simpleType")
            .collect();
        if inline_types.len() > 1 {
            self.add("scc-attribute", "attribute may declare only one simpleType");
        }
        if !inline_types.is_empty() && self.attr_present(node, "type") {
            self.add(
                "scc-attribute",
                "attribute cannot have both @type and an inline simpleType",
            );
        }
        if self.attr_present(node, "type") {
            if let Some(type_qname) = self.check_type_reference(node, "type", true) {
                self.check_attribute_value_constraint(node, &type_qname);
            }
        }
        let attr_tns = if global {
            self.units[node.unit].tns.clone()
        } else {
            let form = self.plain_attr(node, "form");
            let qualified = form.as_deref() == Some("qualified")
                || (form.is_none() && {
                    let d = self.dn(node);
                    let root = self.units[node.unit].root;
                    plain_attr(&d, root, "attributeFormDefault").as_deref() == Some("qualified")
                });
            if qualified {
                self.units[node.unit].tns.clone()
            } else {
                String::new()
            }
        };
        if attr_tns == XSI_NS {
            self.add(
                "scc-no-xsi",
                "an attribute declaration must not target the XMLSchema-instance namespace",
            );
        }
    }

    fn check_value_constraint(&mut self, node: NodeRef, type_qname: &str) {
        let Some(value) = self
            .plain_attr(node, "default")
            .or_else(|| self.plain_attr(node, "fixed"))
        else {
            return;
        };
        if !type_qname.starts_with(&format!("{{{XSD_NS}}}")) {
            return;
        }
        let builtin = local_of(type_qname);
        if !lex_known(&builtin) {
            return;
        }
        let normalized = normalize_for_type(&builtin, &value);
        if lex_valid(&builtin, &normalized) == Some(false) {
            self.add(
                "scc-value-constraint",
                format!("value constraint '{value}' is not a valid lexical of xs:{builtin}"),
            );
        }
    }

    fn check_attribute_value_constraint(&mut self, node: NodeRef, type_qname: &str) {
        let has_constraint = self.attr_present(node, "default") || self.attr_present(node, "fixed");
        if self.derives_from_id(type_qname, 0) && has_constraint {
            self.add(
                "a-props-correct",
                "an attribute of type xs:ID cannot carry a value constraint",
            );
        }
        self.check_value_constraint(node, type_qname);
    }

    fn derives_from_id(&self, qname: &str, depth: usize) -> bool {
        if depth > 16 {
            return false;
        }
        if qname.starts_with(&format!("{{{XSD_NS}}}")) {
            return local_of(qname) == "ID";
        }
        let Some(node) = self.globals.simple_type.get(qname).copied() else {
            return false;
        };
        let body = self
            .xs_children(node)
            .into_iter()
            .find(|c| matches!(self.local(*c).as_str(), "restriction" | "list" | "union"));
        let Some(body) = body else { return false };
        if self.local(body) != "restriction" {
            return false;
        }
        let Some(base) = self.plain_attr(body, "base") else {
            return false;
        };
        if base.is_empty() {
            return false;
        }
        match self.resolve_qname(&base, body) {
            Some(Ok(base_qname)) => self.derives_from_id(&base_qname, depth + 1),
            _ => false,
        }
    }

    fn check_complex_type_references(&mut self, node: NodeRef) {
        let kids = self.xs_children(node);
        let content = kids
            .into_iter()
            .find(|c| matches!(self.local(*c).as_str(), "simpleContent" | "complexContent"));
        let Some(content) = content else { return };
        let inner = self
            .xs_children(content)
            .into_iter()
            .find(|c| matches!(self.local(*c).as_str(), "restriction" | "extension"));
        let Some(inner) = inner else { return };
        if !self.attr_present(inner, "base") {
            return;
        }
        let Some(Ok(base)) = self.check_qname_attr(inner, "base") else {
            return;
        };
        let wrapper = self.local(content);
        self.check_derivation_base(node, inner, &base, &wrapper);
    }

    fn check_derivation_base(
        &mut self,
        type_node: NodeRef,
        deriv: NodeRef,
        base: &str,
        wrapper: &str,
    ) {
        if !self.inside_redefine(type_node) {
            if let Some(enclosing_name) = self.plain_attr(type_node, "name") {
                if !enclosing_name.is_empty() {
                    let own_qname =
                        format!("{{{}}}{}", self.units[type_node.unit].tns, enclosing_name);
                    if base == own_qname {
                        self.add(
                            "derivation-circular",
                            format!(
                                "type '{enclosing_name}' cannot derive from itself outside a redefine"
                            ),
                        );
                    }
                }
            }
        }
        let base_kind = if self.builtin(base) {
            if base == format!("{{{XSD_NS}}}anyType") {
                "complex"
            } else {
                "simple"
            }
        } else if self.globals.complex_type.contains_key(base) {
            "complex"
        } else if self.globals.simple_type.contains_key(base) {
            "simple"
        } else {
            self.add(
                "scc-type-ref",
                "@base does not resolve to a type definition",
            );
            return;
        };
        let deriv_name = self.local(deriv);
        match wrapper {
            "complexContent" => {
                if base_kind == "simple" {
                    self.add(
                        "scc-complexContent",
                        "complexContent base must be a complex type",
                    );
                }
                let is_builtin_base = base.starts_with(&format!("{{{XSD_NS}}}"));
                if base_kind == "complex" && !is_builtin_base {
                    if let Some(base_node) = self.globals.complex_type.get(base).copied() {
                        if self.complex_has_simple_content(base_node) {
                            let has_particle = self.xs_children(deriv).iter().any(|c| {
                                matches!(
                                    self.local(*c).as_str(),
                                    "group" | "all" | "choice" | "sequence"
                                )
                            });
                            if has_particle {
                                self.add(
                                    "scc-complexContent",
                                    "complexContent cannot add element content to a simpleContent base",
                                );
                            }
                        }
                    }
                    if deriv_name == "extension" {
                        self.check_final_blocks(base, "extension");
                    }
                    if deriv_name == "restriction" {
                        self.check_final_blocks(base, "restriction");
                    }
                }
                self.check_mixed_consistency(type_node, deriv, base);
            }
            "simpleContent" => {
                if base_kind == "complex" {
                    let has_simple = self
                        .globals
                        .complex_type
                        .get(base)
                        .copied()
                        .map(|bn| self.complex_has_simple_content(bn))
                        .unwrap_or(false);
                    if !has_simple {
                        self.add(
                            "scc-simpleContent",
                            "simpleContent base must be a simple type or a complexType with simple content",
                        );
                    }
                } else if deriv_name == "restriction" && self.version_of(type_node) != "1.1" {
                    self.add(
                        "scc-simpleContent",
                        "simpleContent restriction base must be a complexType with simple content",
                    );
                }
                if deriv_name == "extension" {
                    if self.globals.simple_type.contains_key(base) {
                        self.check_simple_final_blocks(base, "extension");
                    }
                } else if self.globals.simple_type.contains_key(base) {
                    self.check_simple_final_blocks(base, "restriction");
                }
            }
            _ => {}
        }
    }

    fn effective_final(&self, node: NodeRef, attr_name: &str, default_attr: &str) -> Vec<String> {
        let mut value = self.plain_attr(node, attr_name);
        if value.is_none() {
            let d = self.dn(node);
            let root = self.units[node.unit].root;
            value = plain_attr(&d, root, default_attr);
        }
        tokens(&value.unwrap_or_default())
    }

    fn check_final_blocks(&mut self, base_qname: &str, derivation: &str) {
        let Some(base_node) = self.globals.complex_type.get(base_qname).copied() else {
            return;
        };
        let final_tokens = self.effective_final(base_node, "final", "finalDefault");
        if final_tokens.iter().any(|t| t == "#all" || t == derivation) {
            self.add(
                "derivation-final",
                format!(
                    "cannot derive by {derivation} from type with final='{}'",
                    final_tokens.join(" ")
                ),
            );
        }
    }

    fn check_simple_final_blocks(&mut self, base_qname: &str, derivation: &str) {
        let Some(node) = self.globals.simple_type.get(base_qname).copied() else {
            return;
        };
        let final_tokens = self.effective_final(node, "final", "finalDefault");
        if final_tokens.iter().any(|t| t == "#all" || t == derivation) {
            self.add(
                "derivation-final",
                format!(
                    "cannot derive by {derivation} from a simpleType with final '{derivation}'"
                ),
            );
        }
    }

    /// The content type's effective mixed flag (XSD 1.0 §3.4.2.3.3,
    /// XSD 1.1 §3.4.2.3.3): complexContent/@mixed overrides the
    /// complexType @mixed.
    fn effective_mixed(&self, type_node: NodeRef) -> bool {
        let mixed = |n: NodeRef| {
            matches!(
                self.plain_attr(n, "mixed").as_deref(),
                Some("true") | Some("1")
            )
        };
        if let Some(cc) = self
            .xs_children(type_node)
            .into_iter()
            .find(|c| self.local(*c) == "complexContent")
        {
            if self.attr_present(cc, "mixed") {
                return matches!(
                    self.plain_attr(cc, "mixed").as_deref(),
                    Some("true") | Some("1")
                );
            }
        }
        mixed(type_node)
    }

    /// Whether the content model declared by +holder+ (the
    /// extension/restriction element, or a complexType) yields no
    /// effective content: no particle, an empty all/sequence, or an
    /// empty choice with minOccurs="0" (XSD 1.0 §3.4.2.3.3 cl. 2.1;
    /// XSD 1.1 adds maxOccurs="0").
    fn effective_content_empty(&self, holder: NodeRef, version: &str) -> bool {
        let particle = self.xs_children(holder).into_iter().find(|c| {
            matches!(
                self.local(*c).as_str(),
                "group" | "all" | "choice" | "sequence"
            )
        });
        let Some(particle) = particle else {
            return true;
        };
        if version == "1.1" && self.plain_attr(particle, "maxOccurs").as_deref() == Some("0") {
            return true;
        }
        let name = self.local(particle);
        if !matches!(name.as_str(), "all" | "sequence" | "choice") {
            return false;
        }
        let kids: Vec<NodeRef> = self
            .xs_children(particle)
            .into_iter()
            .filter(|c| self.local(*c) != "annotation")
            .collect();
        if !kids.is_empty() {
            return false;
        }
        name != "choice" || self.plain_attr(particle, "minOccurs").as_deref() == Some("0")
    }

    /// The content variety of a complexType for the derivation
    /// constraints: "simple" (simpleContent), "empty", "mixed" or
    /// "element_only". With no effective content a mixed type still
    /// specifies the synthesized empty sequence particle, while a
    /// non-mixed one is empty.
    fn content_variety(&self, type_node: NodeRef, version: &str) -> &'static str {
        let kids = self.xs_children(type_node);
        if kids.iter().any(|c| self.local(*c) == "simpleContent") {
            return "simple";
        }
        let holder = if let Some(cc) = kids
            .iter()
            .copied()
            .find(|c| self.local(*c) == "complexContent")
        {
            self.xs_children(cc)
                .into_iter()
                .find(|c| matches!(self.local(*c).as_str(), "extension" | "restriction"))
                .unwrap_or(cc)
        } else {
            type_node
        };
        let m = self.effective_mixed(type_node);
        let empty = self.effective_content_empty(holder, version);
        if !m && empty {
            return "empty";
        }
        if m {
            "mixed"
        } else {
            "element_only"
        }
    }

    fn check_mixed_consistency(&mut self, type_node: NodeRef, deriv: NodeRef, base: &str) {
        if base.starts_with(&format!("{{{XSD_NS}}}")) {
            return;
        }
        let Some(base_node) = self.globals.complex_type.get(base).copied() else {
            return;
        };
        let version = self.version_of(type_node);
        let base_variety = self.content_variety(base_node, &version);
        let base_mixed = base_variety == "mixed";
        let derived_mixed = self.effective_mixed(type_node);
        let deriv_name = self.local(deriv);
        if deriv_name == "extension" {
            // Extension with no effective content inherits the base's
            // content type (XSD 1.0 §3.4.2.3.3 cl. 3.2.1); an empty or
            // simple base has no element-only/mixed content to clash
            // with (cl. 1.4.3.2.1).
            let inherited = !derived_mixed && self.effective_content_empty(deriv, &version);
            let comparable = base_variety == "mixed" || base_variety == "element_only";
            if !inherited && comparable && base_mixed != derived_mixed {
                self.add(
                    "derivation-ok",
                    "the content type of both the type and its base type must be mixed or element-only",
                );
            }
        }
        if deriv_name == "restriction" && derived_mixed && !base_mixed {
            self.add(
                "derivation-ok",
                "a restriction cannot make an element-only content type mixed",
            );
        }
        if deriv_name == "extension" {
            let derived_particle = self.xs_children(deriv).into_iter().find(|c| {
                matches!(
                    self.local(*c).as_str(),
                    "group" | "all" | "choice" | "sequence"
                )
            });
            let base_particle = self.xs_children(base_node).into_iter().find(|c| {
                matches!(
                    self.local(*c).as_str(),
                    "group" | "all" | "choice" | "sequence"
                )
            });
            if let (Some(dp), Some(bp)) = (derived_particle, base_particle) {
                let derived_kind = self.particle_kind(dp, None);
                let base_kind_p = self.particle_kind(bp, Some(base_node));
                if derived_kind == Some("all")
                    && base_kind_p.is_some()
                    && base_kind_p != Some("all")
                {
                    self.add(
                        "cos-ct-extends",
                        "an xs:all particle cannot extend a non-all base content model",
                    );
                }
                if base_kind_p == Some("all")
                    && self.particle_has_element_content(bp, &mut HashSet::new())
                {
                    self.add(
                        "cos-ct-extends",
                        "a type with xs:all content cannot be extended in XSD 1.0",
                    );
                }
            }
        }
    }

    fn particle_has_element_content(&self, particle: NodeRef, seen: &mut HashSet<NodeRef>) -> bool {
        if !seen.insert(particle) {
            return false;
        }
        for child in self.xs_children(particle) {
            match self.local(child).as_str() {
                "element" | "any" => return true,
                "group" => {
                    let Some(ref_attr) = self.plain_attr(child, "ref") else {
                        continue;
                    };
                    let qname = match self.resolve_qname(&ref_attr, particle) {
                        Some(Ok(q)) => q,
                        _ => continue,
                    };
                    let Some(node) = self.globals.group.get(&qname).copied() else {
                        continue;
                    };
                    let inner = self
                        .xs_children(node)
                        .into_iter()
                        .find(|c| matches!(self.local(*c).as_str(), "all" | "choice" | "sequence"));
                    if let Some(inner) = inner {
                        if self.particle_has_element_content(inner, seen) {
                            return true;
                        }
                    }
                }
                "choice" | "sequence" | "all" if self.particle_has_element_content(child, seen) => {
                    return true;
                }
                _ => {}
            }
        }
        false
    }

    fn particle_kind(&self, particle: NodeRef, type_node: Option<NodeRef>) -> Option<&'static str> {
        match self.local(particle).as_str() {
            "all" => Some("all"),
            "sequence" => Some("sequence"),
            "choice" => Some("choice"),
            "group" => {
                let ref_attr = self.plain_attr(particle, "ref")?;
                let _ = type_node?;
                let qname = match self.resolve_qname(&ref_attr, particle) {
                    Some(Ok(q)) => q,
                    _ => return None,
                };
                let node = self.globals.group.get(&qname).copied()?;
                let child = self
                    .xs_children(node)
                    .into_iter()
                    .find(|c| matches!(self.local(*c).as_str(), "all" | "choice" | "sequence"))?;
                self.particle_kind(child, None)
            }
            _ => None,
        }
    }

    fn check_group_references(&mut self, node: NodeRef) {
        let name = self.local(node);
        if name != "group" && name != "attributeGroup" {
            return;
        }
        let Some(ref_attr) = self.plain_attr(node, "ref") else {
            return;
        };
        if ref_attr.is_empty() {
            return;
        }
        let Some(Ok(qname)) = self.check_qname_attr(node, "ref") else {
            return;
        };
        let exists = if name == "group" {
            self.globals.group.contains_key(&qname)
        } else {
            self.globals.attribute_group.contains_key(&qname)
        };
        if !exists {
            self.add(
                &format!("scc-{name}-ref"),
                format!("@ref '{ref_attr}' does not resolve to a global {name}"),
            );
        }
    }

    fn owner_simple_type_name(&self, node: NodeRef) -> Option<String> {
        let name = self.plain_attr(node, "name")?;
        if name.is_empty() {
            return None;
        }
        Some(format!(
            "{{{}}}{}",
            self.units[node.unit].tns,
            collapse(&name)
        ))
    }

    fn check_simple_type_references(&mut self, node: NodeRef) {
        let body = self
            .xs_children(node)
            .into_iter()
            .find(|k| matches!(self.local(*k).as_str(), "restriction" | "list" | "union"));
        let Some(body) = body else { return };
        let bname = self.local(body);
        match bname.as_str() {
            "restriction" => {
                if let Some(base) = self.plain_attr(body, "base") {
                    if !base.is_empty() {
                        if let Some(Ok(qname)) = self.check_qname_attr(body, "base") {
                            if let Some(owner) = self.owner_simple_type_name(node) {
                                if qname == owner && !self.inside_redefine(node) {
                                    self.add(
                                        "derivation-circular",
                                        format!(
                                            "simpleType '{}' cannot restrict itself outside a redefine",
                                            local_of(&owner)
                                        ),
                                    );
                                }
                            }
                            if self.simple_type_qname(&qname) {
                                self.check_simple_final_blocks(&qname, "restriction");
                            } else {
                                self.add(
                                    "scc-type-ref",
                                    format!("@base '{base}' does not resolve to a simple type"),
                                );
                            }
                        }
                    }
                }
            }
            "list" => {
                if let Some(item) = self.plain_attr(body, "itemType") {
                    if !item.is_empty() {
                        if let Some(Ok(qname)) = self.check_qname_attr(body, "itemType") {
                            if !self.simple_type_qname(&qname) {
                                self.add(
                                    "scc-type-ref",
                                    format!("@itemType '{item}' does not resolve to a simple type"),
                                );
                            } else {
                                self.check_simple_final_blocks(&qname, "list");
                                if self.simple_type_variety(&qname, 0).as_deref() == Some("list") {
                                    self.add(
                                        "scc-list",
                                        "the item type of a list must not itself be a list type",
                                    );
                                }
                            }
                        }
                    }
                }
            }
            "union" => {
                if let Some(members) = self.qname_list(body, "memberTypes") {
                    for (token, resolved) in members {
                        if let Ok(qname) = resolved {
                            if self.simple_type_qname(&qname) {
                                self.check_simple_final_blocks(&qname, "union");
                            } else {
                                self.add(
                                    "scc-type-ref",
                                    format!("union memberType '{token}' does not resolve to a simple type"),
                                );
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn simple_type_qname(&self, qname: &str) -> bool {
        if self.globals.simple_type.contains_key(qname) {
            return true;
        }
        self.builtin(qname) && local_of(qname) != "anyType"
    }

    fn simple_type_variety(&self, qname: &str, depth: usize) -> Option<String> {
        if qname.starts_with(&format!("{{{XSD_NS}}}")) {
            let name = local_of(qname);
            if LIST_BUILTINS.contains(&name.as_str()) {
                return Some("list".into());
            }
            if name == "anySimpleType" {
                return Some("union".into());
            }
            return Some("atomic".into());
        }
        if depth > 16 {
            return None;
        }
        let node = self.globals.simple_type.get(qname).copied()?;
        let body = self
            .xs_children(node)
            .into_iter()
            .find(|c| matches!(self.local(*c).as_str(), "restriction" | "list" | "union"))?;
        match self.local(body).as_str() {
            "list" => Some("list".into()),
            "union" => Some("union".into()),
            "restriction" => {
                if let Some(base) = self.plain_attr(body, "base") {
                    if !base.is_empty() {
                        if let Some(Ok(bq)) = self.resolve_qname(&base, body) {
                            return self.simple_type_variety(&bq, depth + 1);
                        }
                        return None;
                    }
                }
                let inline = self
                    .xs_children(body)
                    .into_iter()
                    .find(|c| self.local(*c) == "simpleType")?;
                self.inline_variety(inline, depth + 1)
            }
            _ => None,
        }
    }

    fn inline_variety(&self, simple_type: NodeRef, depth: usize) -> Option<String> {
        if depth > 16 {
            return None;
        }
        let body = self
            .xs_children(simple_type)
            .into_iter()
            .find(|c| matches!(self.local(*c).as_str(), "restriction" | "list" | "union"))?;
        match self.local(body).as_str() {
            "list" => Some("list".into()),
            "union" => Some("union".into()),
            "restriction" => {
                if let Some(base) = self.plain_attr(body, "base") {
                    if !base.is_empty() {
                        if let Some(Ok(bq)) = self.resolve_qname(&base, body) {
                            return self.simple_type_variety(&bq, depth + 1);
                        }
                        return None;
                    }
                }
                let inline = self
                    .xs_children(body)
                    .into_iter()
                    .find(|c| self.local(*c) == "simpleType")?;
                self.inline_variety(inline, depth + 1)
            }
            _ => None,
        }
    }

    fn check_identity_constraint_references(&mut self, node: NodeRef) {
        if self.local(node) != "keyref" {
            return;
        }
        let Some(refer) = self.plain_attr(node, "refer") else {
            return;
        };
        if refer.is_empty() {
            return;
        }
        let Some(Ok(qname)) = self.check_qname_attr(node, "refer") else {
            return;
        };
        for decl in &self.declarations {
            if decl.kind != DeclKind::IdentityConstraint {
                continue;
            }
            if !matches!(decl.ic_type.as_deref(), Some("key") | Some("unique")) {
                continue;
            }
            if decl.qname.as_deref() == Some(qname.as_str()) {
                return;
            }
        }
        self.add(
            "scc-keyref",
            format!("@refer '{refer}' does not resolve to a key or unique constraint"),
        );
    }

    fn check_identity_constraint_integrity(&mut self) {
        let decls: Vec<(NodeRef, String, String, Option<String>)> = self
            .declarations
            .iter()
            .filter(|d| d.kind == DeclKind::IdentityConstraint)
            .filter_map(|d| {
                d.qname.clone().map(|q| {
                    (
                        d.node,
                        q,
                        d.ic_type.clone().unwrap_or_default(),
                        d.name.clone(),
                    )
                })
            })
            .collect();
        let mut by_qname: HashMap<String, (NodeRef, String)> = HashMap::new();
        for (node, qname, ic_type, name) in &decls {
            if by_qname.contains_key(qname) {
                let n = self
                    .plain_attr(*node, "name")
                    .or_else(|| name.clone())
                    .unwrap_or_default();
                self.add(
                    "src-identity-constraint-definition",
                    format!("duplicate identity constraint name '{n}'"),
                );
            } else {
                by_qname.insert(qname.clone(), (*node, ic_type.clone()));
            }
        }
        for (node, _qname, _ic_type, _name) in &decls {
            if self.local(*node) != "keyref" {
                continue;
            }
            let Some(refer) = self.plain_attr(*node, "refer") else {
                continue;
            };
            if refer.is_empty() {
                continue;
            }
            let ref_qname = match self.resolve_qname(&refer, *node) {
                Some(Ok(q)) => q,
                _ => continue,
            };
            let Some((target_node, target_type)) = by_qname.get(&ref_qname).cloned() else {
                continue;
            };
            if !matches!(target_type.as_str(), "key" | "unique") {
                continue;
            }
            let ours = self
                .xs_children(*node)
                .iter()
                .filter(|c| self.local(**c) == "field")
                .count();
            let theirs = self
                .xs_children(target_node)
                .iter()
                .filter(|c| self.local(**c) == "field")
                .count();
            if ours != theirs {
                self.add(
                    "c-props-correct",
                    format!(
                        "keyref '{}' has {ours} fields but refers to a constraint with {theirs}",
                        self.plain_attr(*node, "name").unwrap_or_default()
                    ),
                );
            }
        }
    }

    // --- element consistency -----------------------------------------------

    fn content_particles(&self, type_node: NodeRef) -> Vec<NodeRef> {
        let kids = self.xs_children(type_node);
        let direct: Vec<NodeRef> = kids
            .iter()
            .copied()
            .filter(|c| {
                matches!(
                    self.local(*c).as_str(),
                    "group" | "all" | "choice" | "sequence"
                )
            })
            .collect();
        if !direct.is_empty() {
            return direct;
        }
        let Some(inner) = kids
            .into_iter()
            .find(|c| self.local(*c) == "complexContent")
        else {
            return Vec::new();
        };
        let Some(deriv) = self
            .xs_children(inner)
            .into_iter()
            .find(|c| matches!(self.local(*c).as_str(), "restriction" | "extension"))
        else {
            return Vec::new();
        };
        self.xs_children(deriv)
            .into_iter()
            .filter(|c| {
                matches!(
                    self.local(*c).as_str(),
                    "group" | "all" | "choice" | "sequence"
                )
            })
            .collect()
    }

    fn check_element_consistency(&mut self) {
        let decls = std::mem::take(&mut self.declarations);
        for decl in &decls {
            if !matches!(
                decl.kind,
                DeclKind::ComplexType | DeclKind::ComplexTypeLocal
            ) {
                continue;
            }
            let particles = self.content_particles(decl.node);
            if particles.is_empty() {
                continue;
            }
            let mut seen: HashMap<String, Vec<String>> = HashMap::new();
            self.collect_content_elements(&particles, &mut seen, &mut HashSet::new());
            for (qname, types) in seen {
                let mut unique: Vec<String> = Vec::new();
                for t in &types {
                    if !unique.contains(t) {
                        unique.push(t.clone());
                    }
                }
                if unique.len() > 1 {
                    self.add(
                        "cos-element-consistent",
                        format!(
                            "element '{}' is declared with inconsistent types in one content model",
                            local_of(&qname)
                        ),
                    );
                }
            }
        }
        self.declarations = decls;
    }

    fn collect_content_elements(
        &self,
        particles: &[NodeRef],
        seen: &mut HashMap<String, Vec<String>>,
        visited_groups: &mut HashSet<NodeRef>,
    ) {
        for particle in particles {
            match self.local(*particle).as_str() {
                "element" => {
                    if let Some(qname) = self.element_particle_qname(*particle) {
                        let t = self.element_particle_type(*particle);
                        seen.entry(qname).or_default().push(t);
                    }
                }
                "group" => {
                    let Some(ref_attr) = self.plain_attr(*particle, "ref") else {
                        continue;
                    };
                    let qname = match self.resolve_qname(&ref_attr, *particle) {
                        Some(Ok(q)) => q,
                        _ => continue,
                    };
                    let Some(group_node) = self.globals.group.get(&qname).copied() else {
                        continue;
                    };
                    if !visited_groups.insert(group_node) {
                        continue;
                    }
                    let inner = self
                        .xs_children(group_node)
                        .into_iter()
                        .find(|c| matches!(self.local(*c).as_str(), "all" | "choice" | "sequence"));
                    if let Some(inner) = inner {
                        self.collect_content_elements(&[inner], seen, visited_groups);
                    }
                }
                "sequence" | "choice" | "all" => {
                    let kids = self.xs_children(*particle);
                    self.collect_content_elements(&kids, seen, visited_groups);
                }
                _ => {}
            }
        }
    }

    fn element_particle_qname(&self, particle: NodeRef) -> Option<String> {
        if let Some(ref_attr) = self.plain_attr(particle, "ref") {
            if !ref_attr.is_empty() {
                return match self.resolve_qname(&ref_attr, particle) {
                    Some(Ok(q)) => Some(q),
                    _ => None,
                };
            }
        }
        let name = self.plain_attr(particle, "name")?;
        if name.is_empty() {
            return None;
        }
        let name = collapse(&name);
        let form = self.plain_attr(particle, "form");
        let qualified = if let Some(f) = form {
            f == "qualified"
        } else {
            let d = self.dn(particle);
            let root = self.units[particle.unit].root;
            plain_attr(&d, root, "elementFormDefault").as_deref() == Some("qualified")
        };
        let tns = if qualified {
            self.units[particle.unit].tns.clone()
        } else {
            String::new()
        };
        Some(format!("{{{tns}}}{name}"))
    }

    fn element_particle_type(&self, particle: NodeRef) -> String {
        if let Some(ref_attr) = self.plain_attr(particle, "ref") {
            if !ref_attr.is_empty() {
                return match self.resolve_qname(&ref_attr, particle) {
                    Some(Ok(q)) => match self.globals.element.get(&q).copied() {
                        Some(node) => self.element_decl_type_key(node),
                        None => ":unknown".into(),
                    },
                    _ => ":unknown".into(),
                };
            }
        }
        self.element_decl_type_key(particle)
    }

    fn element_decl_type_key(&self, decl: NodeRef) -> String {
        if let Some(type_attr) = self.plain_attr(decl, "type") {
            if !type_attr.is_empty() {
                return match self.resolve_qname(&type_attr, decl) {
                    Some(Ok(q)) => q,
                    _ => ":unknown".into(),
                };
            }
        }
        let inline = self
            .xs_children(decl)
            .into_iter()
            .find(|c| matches!(self.local(*c).as_str(), "simpleType" | "complexType"));
        match inline {
            Some(n) => format!("inline:{}:{}", n.unit, n.id.0),
            None => ":any".into(),
        }
    }

    // --- attribute integrity -----------------------------------------------

    fn check_attribute_integrity(&mut self) {
        let decls = std::mem::take(&mut self.declarations);
        for decl in &decls {
            if decl.kind == DeclKind::AttributeGroup {
                let mut seen = HashSet::new();
                self.check_attribute_group_duplicates(decl.node, &mut seen);
            }
        }
        for decl in &decls {
            if matches!(
                decl.kind,
                DeclKind::ComplexType | DeclKind::ComplexTypeLocal
            ) {
                self.check_type_attribute_duplicates(decl.node);
            }
        }
        self.declarations = decls;
    }

    fn attribute_decl_qname(&self, node: NodeRef) -> Option<String> {
        if let Some(ref_attr) = self.plain_attr(node, "ref") {
            if !ref_attr.is_empty() {
                return match self.resolve_qname(&ref_attr, node) {
                    Some(Ok(q)) => Some(q),
                    _ => None,
                };
            }
        }
        let name = self.plain_attr(node, "name")?;
        if name.is_empty() {
            return None;
        }
        let name = collapse(&name);
        let form = self.plain_attr(node, "form");
        let qualified = if let Some(f) = form {
            f == "qualified"
        } else {
            let d = self.dn(node);
            let root = self.units[node.unit].root;
            plain_attr(&d, root, "attributeFormDefault").as_deref() == Some("qualified")
        };
        let d = self.dn(node);
        let parent_is_schema = d
            .parent(node.id)
            .ok()
            .flatten()
            .map(|p| local(&d, p) == "schema")
            .unwrap_or(false);
        let tns = if qualified || parent_is_schema {
            self.units[node.unit].tns.clone()
        } else {
            String::new()
        };
        Some(format!("{{{tns}}}{name}"))
    }

    fn collect_group_attributes(
        &mut self,
        group_node: NodeRef,
        seen: &mut HashSet<NodeRef>,
        into: &mut HashMap<String, NodeRef>,
    ) {
        if !seen.insert(group_node) {
            return;
        }
        for child in self.xs_children(group_node) {
            match self.local(child).as_str() {
                "attribute" => {
                    if let Some(q) = self.attribute_decl_qname(child) {
                        let duplicate = match into.entry(q.clone()) {
                            Entry::Occupied(_) => true,
                            Entry::Vacant(slot) => {
                                slot.insert(child);
                                false
                            }
                        };
                        if duplicate {
                            self.add(
                                "ct-props-correct",
                                format!("attribute '{}' is declared more than once", local_of(&q)),
                            );
                        }
                    }
                }
                "attributeGroup" => {
                    let Some(ref_attr) = self.plain_attr(child, "ref") else {
                        continue;
                    };
                    let ref_q = match self.resolve_qname(&ref_attr, child) {
                        Some(Ok(q)) => q,
                        _ => continue,
                    };
                    let Some(target) = self.globals.attribute_group.get(&ref_q).copied() else {
                        continue;
                    };
                    if seen.contains(&target) && target == group_node {
                        if !self.inside_redefine(group_node) && !self.inside_redefine(child) {
                            self.add(
                                "ct-props-correct",
                                format!(
                                    "circular attributeGroup reference '{}'",
                                    self.plain_attr(group_node, "name").unwrap_or_default()
                                ),
                            );
                        }
                        continue;
                    }
                    self.collect_group_attributes(target, seen, into);
                }
                _ => {}
            }
        }
    }

    fn check_attribute_group_duplicates(
        &mut self,
        group_node: NodeRef,
        seen: &mut HashSet<NodeRef>,
    ) {
        let mut into = HashMap::new();
        self.collect_group_attributes(group_node, seen, &mut into);
    }

    fn type_direct_attributes(&self, type_node: NodeRef) -> Vec<NodeRef> {
        let kids = self.xs_children(type_node);
        let complex = kids
            .iter()
            .copied()
            .find(|c| self.local(*c) == "complexContent");
        if let Some(complex) = complex {
            if let Some(deriv) = self
                .xs_children(complex)
                .into_iter()
                .find(|c| matches!(self.local(*c).as_str(), "restriction" | "extension"))
            {
                return self.xs_children(deriv);
            }
            return Vec::new();
        }
        self.xs_children(type_node)
    }

    fn collect_type_attributes(
        &mut self,
        type_node: NodeRef,
        seen_groups: &mut HashSet<NodeRef>,
    ) -> HashMap<String, NodeRef> {
        let mut result: HashMap<String, NodeRef> = HashMap::new();
        for child in self.type_direct_attributes(type_node) {
            match self.local(child).as_str() {
                "attribute" => {
                    if let Some(q) = self.attribute_decl_qname(child) {
                        let duplicate = match result.entry(q.clone()) {
                            Entry::Occupied(_) => true,
                            Entry::Vacant(slot) => {
                                slot.insert(child);
                                false
                            }
                        };
                        if duplicate {
                            self.add(
                                "ct-props-correct",
                                format!("attribute '{}' is declared more than once", local_of(&q)),
                            );
                        }
                    }
                }
                "attributeGroup" => {
                    let Some(ref_attr) = self.plain_attr(child, "ref") else {
                        continue;
                    };
                    let ref_q = match self.resolve_qname(&ref_attr, child) {
                        Some(Ok(q)) => q,
                        _ => continue,
                    };
                    let Some(target) = self.globals.attribute_group.get(&ref_q).copied() else {
                        continue;
                    };
                    if !seen_groups.insert(target) {
                        continue;
                    }
                    self.expand_attribute_group(target, &mut result, seen_groups);
                }
                _ => {}
            }
        }
        result
    }

    fn expand_attribute_group(
        &mut self,
        group_node: NodeRef,
        result: &mut HashMap<String, NodeRef>,
        seen_groups: &mut HashSet<NodeRef>,
    ) {
        for child in self.xs_children(group_node) {
            match self.local(child).as_str() {
                "attribute" => {
                    if let Some(q) = self.attribute_decl_qname(child) {
                        let duplicate = match result.entry(q.clone()) {
                            Entry::Occupied(_) => true,
                            Entry::Vacant(slot) => {
                                slot.insert(child);
                                false
                            }
                        };
                        if duplicate {
                            self.add(
                                "ct-props-correct",
                                format!("attribute '{}' is declared more than once", local_of(&q)),
                            );
                        }
                    }
                }
                "attributeGroup" => {
                    let Some(ref_attr) = self.plain_attr(child, "ref") else {
                        continue;
                    };
                    let ref_q = match self.resolve_qname(&ref_attr, child) {
                        Some(Ok(q)) => q,
                        _ => continue,
                    };
                    let Some(target) = self.globals.attribute_group.get(&ref_q).copied() else {
                        continue;
                    };
                    if !seen_groups.insert(target) {
                        continue;
                    }
                    self.expand_attribute_group(target, result, seen_groups);
                }
                _ => {}
            }
        }
    }

    fn check_type_attribute_duplicates(&mut self, type_node: NodeRef) {
        let mut own = self.collect_type_attributes(type_node, &mut HashSet::new());
        let complex = self
            .xs_children(type_node)
            .into_iter()
            .find(|c| self.local(*c) == "complexContent");
        let Some(complex) = complex else { return };
        let deriv = self
            .xs_children(complex)
            .into_iter()
            .find(|c| matches!(self.local(*c).as_str(), "restriction" | "extension"));
        let Some(deriv) = deriv else { return };
        let Some(base_ref) = self.plain_attr(deriv, "base") else {
            return;
        };
        if base_ref.is_empty() {
            return;
        }
        let base_q = match self.resolve_qname(&base_ref, deriv) {
            Some(Ok(q)) => q,
            _ => return,
        };
        let Some(base_node) = self.globals.complex_type.get(&base_q).copied() else {
            return;
        };
        if self.local(deriv) == "extension" && !self.inside_redefine(type_node) {
            let base_attrs = self.collect_type_attributes(base_node, &mut HashSet::new());
            for (q, base_attr_node) in &base_attrs {
                let Some(own_attr) = own.get(q).copied() else {
                    continue;
                };
                if self.plain_attr(*base_attr_node, "use").as_deref() == Some("prohibited") {
                    continue;
                }
                let _ = own_attr;
                self.add(
                    "ct-props-correct",
                    format!(
                        "extension re-declares attribute '{}' from its base type",
                        local_of(q)
                    ),
                );
            }
        }
        let base_attrs = self.collect_type_attributes(base_node, &mut HashSet::new());
        let own_keys: Vec<String> = own.keys().cloned().collect();
        for q in own_keys {
            let Some(own_attr) = own.remove(&q) else {
                continue;
            };
            let Some(base_attr) = base_attrs.get(&q).copied() else {
                continue;
            };
            let base_fixed = self.plain_attr(base_attr, "fixed");
            let own_fixed = self.plain_attr(own_attr, "fixed");
            let own_default = self.plain_attr(own_attr, "default");
            if let (Some(bf), Some(of)) = (&base_fixed, &own_fixed) {
                if self.normalize_constraint_value(own_attr, of)
                    != self.normalize_constraint_value(base_attr, bf)
                {
                    self.add(
                        "derivation-ok-restriction",
                        format!(
                            "attribute '{}' fixed value differs from its base attribute",
                            local_of(&q)
                        ),
                    );
                }
            }
            if let (Some(bf), Some(od)) = (&base_fixed, &own_default) {
                if self.normalize_constraint_value(own_attr, od)
                    != self.normalize_constraint_value(base_attr, bf)
                {
                    self.add(
                        "derivation-ok-restriction",
                        format!(
                            "attribute '{}' default value differs from its base fixed value",
                            local_of(&q)
                        ),
                    );
                }
            }
        }
    }

    fn normalize_constraint_value(&self, attr_node: NodeRef, value: &str) -> String {
        let Some(type_attr) = self.plain_attr(attr_node, "type") else {
            return collapse(value);
        };
        if type_attr.is_empty() {
            return collapse(value);
        }
        if self.resolve_qname(&type_attr, attr_node) == Some(Ok(format!("{{{XSD_NS}}}string"))) {
            return value.to_string();
        }
        collapse(value)
    }

    fn check_substitution_groups(&mut self) {
        self.check_attribute_reference_consistency();
        let decls = std::mem::take(&mut self.declarations);
        for decl in &decls {
            if decl.kind != DeclKind::Element {
                continue;
            }
            let node = decl.node;
            let head = self.plain_attr(node, "substitutionGroup");
            let Some(head) = head else { continue };
            if head.is_empty() {
                continue;
            }
            let mut seen: HashSet<NodeRef> = HashSet::new();
            seen.insert(node);
            let mut current = node;
            while let Some(h) = self.plain_attr(current, "substitutionGroup") {
                if h.is_empty() {
                    break;
                }
                let hq = match self.resolve_qname(&h, current) {
                    Some(Ok(q)) => q,
                    _ => break,
                };
                let Some(head_node) = self.globals.element.get(&hq).copied() else {
                    break;
                };
                if !seen.insert(head_node) {
                    self.add(
                        "st-props-correct",
                        format!(
                            "circular substitutionGroup at element '{}'",
                            self.plain_attr(node, "name").unwrap_or_default()
                        ),
                    );
                    break;
                }
                current = head_node;
            }
        }
        self.declarations = decls;
    }

    fn check_attribute_reference_consistency(&mut self) {
        let decls = std::mem::take(&mut self.declarations);
        for decl in &decls {
            if !matches!(decl.kind, DeclKind::Attribute | DeclKind::AttributeLocal) {
                continue;
            }
            let node = decl.node;
            let Some(ref_attr) = self.plain_attr(node, "ref") else {
                continue;
            };
            if ref_attr.is_empty() || !self.attr_present(node, "fixed") {
                continue;
            }
            let ref_q = match self.resolve_qname(&ref_attr, node) {
                Some(Ok(q)) => q,
                _ => continue,
            };
            let Some(target) = self.globals.attribute.get(&ref_q).copied() else {
                continue;
            };
            let Some(global_fixed) = self.plain_attr(target, "fixed") else {
                continue;
            };
            if self.plain_attr(node, "fixed").as_deref() != Some(global_fixed.as_str()) {
                self.add(
                    "a-props-correct",
                    "attribute ref fixed value differs from the global attribute's fixed value",
                );
            }
        }
        self.declarations = decls;
    }

    // --- facet semantics ---------------------------------------------------

    fn check_facet_semantics(&mut self, node: NodeRef) {
        let d = self.dn(node);
        let name = local(&d, node.id);
        let value = plain_attr(&d, node.id, "value");
        if name == "assertion" {
            if let Ok(Some(parent)) = d.parent(node.id) {
                let parent_n = NodeRef {
                    unit: node.unit,
                    id: parent,
                };
                self.compute_restriction_facets(parent_n);
            }
            return;
        }
        let Some(value) = value else { return };
        if name == "explicitTimezone" {
            if !matches!(value.as_str(), "required" | "prohibited" | "optional") {
                self.add(
                    "facet-value",
                    format!("explicitTimezone must be required|prohibited|optional, got '{value}'"),
                );
            }
            if let Ok(Some(parent)) = d.parent(node.id) {
                let parent_n = NodeRef {
                    unit: node.unit,
                    id: parent,
                };
                if self.local(parent_n) == "restriction" {
                    if let Some(base_info) = self.resolve_simple_base(parent_n) {
                        if !base_info.union
                            && !matches!(
                                base_info.primitive.as_str(),
                                "dateTime"
                                    | "dateTimeStamp"
                                    | "time"
                                    | "date"
                                    | "gYearMonth"
                                    | "gYear"
                                    | "gMonthDay"
                                    | "gDay"
                                    | "gMonth"
                            )
                        {
                            self.add(
                                "facet-applicability",
                                "the explicitTimezone facet is not applicable to its base type",
                            );
                        }
                    }
                }
            }
            return;
        }
        match name.as_str() {
            "length" | "minLength" | "maxLength" | "fractionDigits" => {
                if !is_nonnegative_integer(&value) {
                    self.add(
                        "facet-value",
                        format!("'{value}' is not a nonNegativeInteger for the {name} facet"),
                    );
                }
            }
            "totalDigits" => {
                if !is_positive_integer(&value) {
                    self.add(
                        "facet-value",
                        format!("'{value}' is not a positiveInteger for the totalDigits facet"),
                    );
                }
            }
            "whiteSpace" => {
                if !matches!(value.as_str(), "preserve" | "replace" | "collapse") {
                    self.add(
                        "facet-value",
                        format!(
                            "'{value}' is not preserve|replace|collapse for the whiteSpace facet"
                        ),
                    );
                }
            }
            "pattern" if !RegexParser::valid(&value) => {
                self.add(
                    "pattern facet is not a valid XSD regular expression",
                    format!("'{value}'"),
                );
            }
            _ => {}
        }
        if let Ok(Some(parent)) = d.parent(node.id) {
            let parent_n = NodeRef {
                unit: node.unit,
                id: parent,
            };
            if self.local(parent_n) == "restriction"
                && !self.checked_restrictions.contains(&parent_n)
            {
                self.compute_restriction_facets(parent_n);
            }
        }
    }

    fn compute_restriction_facets(&mut self, restriction: NodeRef) {
        if !self.checked_restrictions.insert(restriction) {
            return;
        }
        let Some(base_info) = self.resolve_simple_base(restriction) else {
            return;
        };
        let facets: Vec<NodeRef> = self
            .xs_children(restriction)
            .into_iter()
            .filter(|c| FACET_ELEMENTS.contains(&self.local(*c).as_str()))
            .collect();
        let mut by_name: HashMap<String, Vec<NodeRef>> = HashMap::new();
        for facet in &facets {
            by_name.entry(self.local(*facet)).or_default().push(*facet);
        }
        let names: Vec<String> = by_name.keys().cloned().collect();
        for fname in &names {
            let list = &by_name[fname];
            if fname != "pattern" && fname != "enumeration" && list.len() > 1 {
                self.add(
                    "scc-facet-duplicate",
                    format!("facet {fname} is specified more than once"),
                );
            }
        }
        for fname in &names {
            let list = by_name[fname].clone();
            for facet in list {
                self.check_facet_applicability(fname, &base_info);
                self.check_facet_lexical(facet, fname, &base_info);
            }
        }
        self.check_cross_facet(&by_name, &base_info);
        self.check_length_conflict(&by_name, base_info.list);
        self.check_digits_conflict(&by_name, &base_info);
        self.check_enumeration_values(&by_name, &base_info);
        self.check_white_space_refinement(&by_name, &base_info);
        self.check_base_facet_refinement(&by_name, &base_info);
    }

    fn resolve_simple_base(&self, restriction: NodeRef) -> Option<BaseInfo> {
        self.restriction_base_descriptor(restriction, 0)
    }

    fn restriction_base_descriptor(&self, body: NodeRef, depth: usize) -> Option<BaseInfo> {
        if let Some(base_qname) = self.plain_attr(body, "base") {
            if !base_qname.is_empty() {
                return match self.resolve_qname(&base_qname, body) {
                    Some(Ok(qname)) => self.base_descriptor(&qname, depth + 1),
                    _ => None,
                };
            }
        }
        let inline = self
            .xs_children(body)
            .into_iter()
            .find(|c| self.local(*c) == "simpleType")?;
        self.simple_type_descriptor(inline, depth + 1)
    }

    fn simple_type_descriptor(&self, simple_type: NodeRef, depth: usize) -> Option<BaseInfo> {
        if depth > 32 {
            return None;
        }
        let body = self
            .xs_children(simple_type)
            .into_iter()
            .find(|c| matches!(self.local(*c).as_str(), "restriction" | "list" | "union"))?;
        match self.local(body).as_str() {
            "restriction" => {
                let mut desc = self.restriction_base_descriptor(body, depth)?;
                for facet in self.xs_children(body) {
                    let fname = self.local(facet);
                    if FACET_ELEMENTS.contains(&fname.as_str()) {
                        desc.facets.entry(fname).or_insert(facet);
                    }
                }
                Some(desc)
            }
            "list" => Some(BaseInfo {
                primitive: "list".into(),
                builtin: None,
                list: true,
                union: false,
                facets: HashMap::new(),
            }),
            "union" => Some(BaseInfo {
                primitive: "union".into(),
                builtin: None,
                list: false,
                union: true,
                facets: HashMap::new(),
            }),
            _ => None,
        }
    }

    fn base_descriptor(&self, qname: &str, depth: usize) -> Option<BaseInfo> {
        if depth > 32 {
            return None;
        }
        if qname.starts_with(&format!("{{{XSD_NS}}}")) {
            let name = local_of(qname);
            if !BUILTIN_TYPES.contains(&name.as_str()) || name == "anyType" {
                return None;
            }
            return Some(BaseInfo {
                primitive: primitive_of(&name),
                builtin: Some(name.clone()),
                list: LIST_BUILTINS.contains(&name.as_str()),
                union: name == "anySimpleType",
                facets: HashMap::new(),
            });
        }
        let node = self.globals.simple_type.get(qname).copied()?;
        self.simple_type_descriptor(node, depth + 1)
    }

    fn check_facet_applicability(&mut self, fname: &str, base_info: &BaseInfo) {
        if base_info.union {
            if matches!(fname, "pattern" | "enumeration" | "whiteSpace") {
                return;
            }
            self.add(
                "facet-applicability",
                format!("facet {fname} is not applicable to a union type"),
            );
            return;
        }
        let builtin = base_info.builtin.clone().unwrap_or_default();
        let applicable = match fname {
            "length" | "minLength" | "maxLength" => {
                base_info.list || LENGTH_FACET_TYPES.contains(&builtin.as_str())
            }
            "minExclusive" | "minInclusive" | "maxExclusive" | "maxInclusive" => {
                !base_info.list && ORDERED_TYPES.contains(&builtin.as_str())
            }
            "totalDigits" | "fractionDigits" => {
                !base_info.list && DIGITS_TYPES.contains(&builtin.as_str())
            }
            _ => true,
        };
        if !applicable {
            self.add(
                "facet-applicability",
                format!("the {fname} facet is not applicable to its xs:{builtin} base"),
            );
        }
    }

    fn check_facet_lexical(&mut self, facet: NodeRef, fname: &str, base_info: &BaseInfo) {
        let Some(value) = self.plain_attr(facet, "value") else {
            return;
        };
        if !matches!(
            fname,
            "minExclusive" | "minInclusive" | "maxExclusive" | "maxInclusive" | "enumeration"
        ) {
            return;
        }
        let Some(builtin) = base_info.builtin.clone() else {
            return;
        };
        if base_info.list || base_info.union {
            return;
        }
        if !lex_known(&builtin) {
            return;
        }
        let normalized = normalize_for_type(&builtin, &value);
        if lex_valid(&builtin, &normalized) == Some(false) {
            self.add(
                "facet-value",
                format!("'{value}' is not a valid lexical of xs:{builtin} for the {fname} facet"),
            );
        }
    }

    fn comparable_value(&self, facet: NodeRef, base_info: &BaseInfo) -> Option<f64> {
        let value = self.plain_attr(facet, "value")?;
        let builtin = base_info.builtin.clone()?;
        let normalized = normalize_for_type(&builtin, &value);
        match base_info.primitive.as_str() {
            "decimal" => parse_decimal(&normalized),
            "float" | "double" => parse_float(&normalized),
            "dateTime" | "dateTimeStamp" | "date" | "time" | "gYear" | "gYearMonth" | "gMonth"
            | "gMonthDay" | "gDay" => parse_calendar(&normalized),
            _ => None,
        }
    }

    fn check_cross_facet(&mut self, by_name: &HashMap<String, Vec<NodeRef>>, base_info: &BaseInfo) {
        let mut mins: Vec<(f64, bool)> = Vec::new();
        let mut maxs: Vec<(f64, bool)> = Vec::new();
        for f in ["minInclusive", "minExclusive"] {
            if let Some(list) = by_name.get(f) {
                for facet in list {
                    if let Some(v) = self.comparable_value(*facet, base_info) {
                        mins.push((v, f == "minExclusive"));
                    }
                }
            }
        }
        for f in ["maxInclusive", "maxExclusive"] {
            if let Some(list) = by_name.get(f) {
                for facet in list {
                    if let Some(v) = self.comparable_value(*facet, base_info) {
                        maxs.push((v, f == "maxExclusive"));
                    }
                }
            }
        }
        for (min_v, min_excl) in &mins {
            for (max_v, max_excl) in &maxs {
                if min_v > max_v || (min_v == max_v && (*min_excl || *max_excl)) {
                    self.add(
                        "cross-facet",
                        "the min/max facet values leave an empty value space",
                    );
                }
            }
        }
    }

    fn check_length_conflict(&mut self, by_name: &HashMap<String, Vec<NodeRef>>, list_type: bool) {
        let length = by_name.get("length").and_then(|l| l.first()).copied();
        let min = by_name.get("minLength").and_then(|l| l.first()).copied();
        let max = by_name.get("maxLength").and_then(|l| l.first()).copied();
        if length.is_some() && max.is_some() {
            self.add(
                "length-minmax-conflict",
                "length cannot be specified together with maxLength",
            );
        }
        if length.is_some() && min.is_some() && !list_type {
            self.add(
                "length-minmax-conflict",
                "length cannot be specified together with minLength",
            );
        }
        if let (Some(min), Some(max)) = (min, max) {
            let a = self.plain_attr(min, "value").unwrap_or_default();
            let b = self.plain_attr(max, "value").unwrap_or_default();
            if is_nonnegative_integer(&a) && is_nonnegative_integer(&b) {
                let av: u64 = a.parse().unwrap_or(0);
                let bv: u64 = b.parse().unwrap_or(0);
                if av > bv {
                    self.add(
                        "cross-facet",
                        format!("minLength {a} exceeds maxLength {b}"),
                    );
                }
            }
        }
        if let Some(length) = length {
            let lv = self.plain_attr(length, "value").unwrap_or_default();
            if let Some(min) = min {
                let mn = self.plain_attr(min, "value").unwrap_or_default();
                if is_nonnegative_integer(&lv)
                    && is_nonnegative_integer(&mn)
                    && lv.parse::<u64>().unwrap_or(0) < mn.parse::<u64>().unwrap_or(0)
                {
                    self.add("cross-facet", "length is less than minLength");
                }
            }
            if let Some(max) = max {
                let mx = self.plain_attr(max, "value").unwrap_or_default();
                if is_nonnegative_integer(&lv)
                    && is_nonnegative_integer(&mx)
                    && lv.parse::<u64>().unwrap_or(0) > mx.parse::<u64>().unwrap_or(0)
                {
                    self.add("cross-facet", "length exceeds maxLength");
                }
            }
        }
    }

    fn check_digits_conflict(
        &mut self,
        by_name: &HashMap<String, Vec<NodeRef>>,
        base_info: &BaseInfo,
    ) {
        let frac_only = by_name
            .get("fractionDigits")
            .and_then(|l| l.first())
            .copied();
        if let Some(frac_only) = frac_only {
            if let Some(builtin) = &base_info.builtin {
                if DIGITS_TYPES.contains(&builtin.as_str()) && builtin != "decimal" {
                    let value = self.plain_attr(frac_only, "value").unwrap_or_default();
                    if is_nonnegative_integer(&value) && value.parse::<u64>().unwrap_or(0) > 0 {
                        self.add(
                            "facet-valid-restriction",
                            format!(
                                "fractionDigits must be 0 for the integer-derived xs:{builtin}"
                            ),
                        );
                    }
                }
            }
        }
        let total = by_name.get("totalDigits").and_then(|l| l.first()).copied();
        let frac = by_name
            .get("fractionDigits")
            .and_then(|l| l.first())
            .copied();
        let (Some(total), Some(frac)) = (total, frac) else {
            return;
        };
        let t = self.plain_attr(total, "value").unwrap_or_default();
        let f = self.plain_attr(frac, "value").unwrap_or_default();
        if is_positive_integer(&t)
            && is_nonnegative_integer(&f)
            && f.parse::<u64>().unwrap_or(0) > t.parse::<u64>().unwrap_or(0)
        {
            self.add(
                "cross-facet",
                format!("fractionDigits {f} exceeds totalDigits {t}"),
            );
        }
    }

    fn check_enumeration_values(
        &mut self,
        by_name: &HashMap<String, Vec<NodeRef>>,
        base_info: &BaseInfo,
    ) {
        let Some(builtin) = base_info.builtin.clone() else {
            return;
        };
        if !lex_known(&builtin) || base_info.union {
            return;
        }
        let Some(list) = by_name.get("enumeration") else {
            return;
        };
        for facet in list {
            let Some(value) = self.plain_attr(*facet, "value") else {
                continue;
            };
            let normalized = if base_info.list || LIST_BUILTINS.contains(&builtin.as_str()) {
                value.clone()
            } else {
                normalize_for_type(&builtin, &value)
            };
            if lex_valid(&builtin, &normalized) == Some(false) {
                self.add(
                    "facet-value",
                    format!("enumeration value '{value}' is not a valid lexical of xs:{builtin}"),
                );
            }
        }
    }

    fn check_white_space_refinement(
        &mut self,
        by_name: &HashMap<String, Vec<NodeRef>>,
        base_info: &BaseInfo,
    ) {
        let Some(facet) = by_name.get("whiteSpace").and_then(|l| l.first()).copied() else {
            return;
        };
        let value = self.plain_attr(facet, "value").unwrap_or_default();
        let Some(value_order) = whitespace_order(&value) else {
            return;
        };
        let base_ws = if let Some(bf) = base_info.facets.get("whiteSpace") {
            self.plain_attr(*bf, "value").unwrap_or_default()
        } else {
            match base_info.builtin.as_deref().unwrap_or("") {
                "string" | "anySimpleType" => "preserve".to_string(),
                "normalizedString" => "replace".to_string(),
                _ => "collapse".to_string(),
            }
        };
        let Some(base_order) = whitespace_order(&base_ws) else {
            return;
        };
        if value_order < base_order {
            self.add(
                "whiteSpace-valid-restriction",
                format!("whiteSpace '{value}' is less restrictive than the base '{base_ws}'"),
            );
        }
    }

    fn check_base_facet_refinement(
        &mut self,
        by_name: &HashMap<String, Vec<NodeRef>>,
        base_info: &BaseInfo,
    ) {
        if base_info.facets.is_empty() {
            return;
        }
        for fname in [
            "minInclusive",
            "maxInclusive",
            "minExclusive",
            "maxExclusive",
        ] {
            let ours = by_name.get(fname).and_then(|l| l.first()).copied();
            let base = base_info.facets.get(fname).copied();
            let (Some(ours), Some(base)) = (ours, base) else {
                continue;
            };
            let (Some(o), Some(b)) = (
                self.comparable_value(ours, base_info),
                self.comparable_value(base, base_info),
            ) else {
                continue;
            };
            let narrow = if fname.starts_with("min") {
                o >= b
            } else {
                o <= b
            };
            if !narrow {
                self.add(
                    "facet-valid-restriction",
                    format!("{fname} is not a valid restriction of the base facet"),
                );
            }
        }
        for fname in [
            "length",
            "minLength",
            "maxLength",
            "totalDigits",
            "fractionDigits",
        ] {
            let ours = by_name.get(fname).and_then(|l| l.first()).copied();
            let base = base_info.facets.get(fname).copied();
            let (Some(ours), Some(base)) = (ours, base) else {
                continue;
            };
            let o = self
                .plain_attr(ours, "value")
                .and_then(|v| v.trim().parse::<i64>().ok());
            let b = self
                .plain_attr(base, "value")
                .and_then(|v| v.trim().parse::<i64>().ok());
            let (Some(o), Some(b)) = (o, b) else {
                continue;
            };
            let ok = match fname {
                "minLength" => o >= b,
                "maxLength" | "totalDigits" | "fractionDigits" => o <= b,
                "length" => o == b,
                _ => true,
            };
            if !ok {
                self.add(
                    "facet-valid-restriction",
                    format!("{fname} is not a valid restriction of the base facet"),
                );
            }
        }
    }
}

fn lex_known(builtin: &str) -> bool {
    lexical::valid(&format!("xs:{builtin}"), "0").is_ok()
}

fn lex_valid(builtin: &str, value: &str) -> Option<bool> {
    lexical::valid(&format!("xs:{builtin}"), value).ok()
}

fn normalize_for_type(builtin: &str, value: &str) -> String {
    match builtin {
        "string" | "normalizedString" | "anyURI" | "hexBinary" | "base64Binary" => {
            value.to_string()
        }
        _ => collapse(value),
    }
}

fn primitive_of(name: &str) -> String {
    if LIST_BUILTINS.contains(&name) {
        return "list".into();
    }
    if PRIMITIVE_TYPES.contains(&name) {
        return name.to_string();
    }
    let mut current = name.to_string();
    let mut seen: HashSet<String> = HashSet::new();
    while let Some((_, parent)) = BUILTIN_BASE.iter().find(|(child, _)| *child == current) {
        if PRIMITIVE_TYPES.contains(parent) {
            return parent.to_string();
        }
        if !seen.insert(current.clone()) {
            break;
        }
        current = parent.to_string();
    }
    current
}

fn whitespace_order(value: &str) -> Option<i32> {
    match value {
        "preserve" => Some(0),
        "replace" => Some(1),
        "collapse" => Some(2),
        _ => None,
    }
}

fn parse_decimal(value: &str) -> Option<f64> {
    let s = value.trim();
    let body = s.strip_prefix('+').unwrap_or(s);
    let (sign, body) = if let Some(rest) = body.strip_prefix('-') {
        ("-", rest)
    } else {
        ("", body)
    };
    if body.is_empty() {
        return None;
    }
    let (int_part, frac_part) = match body.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (body, None),
    };
    if int_part.is_empty() && frac_part.is_none_or(|f| f.is_empty()) {
        return None;
    }
    if !int_part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if let Some(f) = frac_part {
        if !f.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    let normalized = if let Some(f) = frac_part {
        if f.is_empty() {
            format!(
                "{sign}{}.0",
                if int_part.is_empty() { "0" } else { int_part }
            )
        } else {
            format!(
                "{sign}{}.{}",
                if int_part.is_empty() { "0" } else { int_part },
                f
            )
        }
    } else {
        format!("{sign}{}.0", int_part)
    };
    normalized.parse::<f64>().ok().filter(|v| v.is_finite())
}

fn parse_float(value: &str) -> Option<f64> {
    match value {
        "INF" => Some(f64::INFINITY),
        "-INF" => Some(f64::NEG_INFINITY),
        "NaN" => None,
        _ => value.parse::<f64>().ok().filter(|v| !v.is_nan()),
    }
}

fn read_two_digits(bytes: &[u8], i: usize) -> Option<i64> {
    if i + 1 >= bytes.len() || !bytes[i].is_ascii_digit() || !bytes[i + 1].is_ascii_digit() {
        return None;
    }
    Some(((bytes[i] - b'0') as i64) * 10 + (bytes[i + 1] - b'0') as i64)
}

fn parse_calendar(value: &str) -> Option<f64> {
    let bytes = value.as_bytes();
    let mut i = 0usize;
    let sign = if bytes.first() == Some(&b'-') {
        i = 1;
        -1i64
    } else {
        1i64
    };
    let year_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i - year_start < 4 {
        return None;
    }
    let year: i64 = value[year_start..i].parse().ok()?;
    let mut month = 1i64;
    let mut day = 1i64;
    if i < bytes.len() && bytes[i] == b'-' {
        month = read_two_digits(bytes, i + 1)?;
        i += 3;
        if i < bytes.len() && bytes[i] == b'-' {
            day = read_two_digits(bytes, i + 1)?;
            i += 3;
        }
    }
    let mut hour = 0i64;
    let mut minute = 0i64;
    let mut second = 0i64;
    let mut frac: f64 = 0.0;
    if i < bytes.len() && bytes[i] == b'T' {
        i += 1;
        hour = read_two_digits(bytes, i)?;
        i += 2;
        if i >= bytes.len() || bytes[i] != b':' {
            return None;
        }
        i += 1;
        minute = read_two_digits(bytes, i)?;
        i += 2;
        if i >= bytes.len() || bytes[i] != b':' {
            return None;
        }
        i += 1;
        second = read_two_digits(bytes, i)?;
        i += 2;
        if i < bytes.len() && bytes[i] == b'.' {
            let start = i + 1;
            let mut j = start;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j == start {
                return None;
            }
            let digits = &value[start..j];
            frac = format!("0.{digits}").parse::<f64>().ok()?;
            i = j;
        }
    }
    let mut offset: i64 = 0;
    if i < bytes.len() {
        if bytes[i] == b'Z' {
            i += 1;
        } else if bytes[i] == b'+' || bytes[i] == b'-' {
            let tz_sign = if bytes[i] == b'-' { -1i64 } else { 1i64 };
            let h = read_two_digits(bytes, i + 1)?;
            if i + 3 >= bytes.len() || bytes[i + 3] != b':' {
                return None;
            }
            let m = read_two_digits(bytes, i + 4)?;
            offset = tz_sign * (h * 3600 + m * 60);
            i += 6;
        }
    }
    if i != bytes.len() {
        return None;
    }
    let days = days_from_civil(sign * year, month, day);
    Some(
        (days as f64) * 86_400.0
            + (hour as f64) * 3600.0
            + (minute as f64) * 60.0
            + second as f64
            + frac
            - offset as f64,
    )
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

// --- XPath tokenizer for identity constraints ------------------------------

fn is_xpath_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || c == '_'
        || c == '.'
        || c == '-'
        || ('\u{C0}'..='\u{FFFF}').contains(&c)
}

fn is_xpath_name_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_' || ('\u{C0}'..='\u{FFFF}').contains(&c)
}

fn xpath_tokens(value: &str) -> Option<Vec<String>> {
    let s: Vec<char> = value.chars().collect();
    let mut toks = Vec::new();
    let mut i = 0usize;
    let len = s.len();
    while i < len {
        let ch = s[i];
        if matches!(ch, ' ' | '\t' | '\r' | '\n' | '\x0b' | '\x0c') {
            i += 1;
            continue;
        }
        match ch {
            '|' | '/' | '@' | '.' | '*' => {
                if ch == '.' && i + 1 < len && s[i + 1] == '.' {
                    return None;
                }
                if ch == '/' && i + 1 < len && s[i + 1] == '/' {
                    toks.push("//".to_string());
                    i += 2;
                } else if ch == '.' && i + 2 < len && s[i + 1] == '.' && s[i + 2] == '/' {
                    toks.push(".".to_string());
                    i += 1;
                } else {
                    toks.push(ch.to_string());
                    i += 1;
                }
            }
            ':' => {
                if i + 1 < len && s[i + 1] == ':' {
                    toks.push("::".to_string());
                    i += 2;
                } else {
                    return None;
                }
            }
            _ => {
                let start = i;
                while i < len && is_xpath_name_char(s[i]) {
                    i += 1;
                }
                let name: String = s[start..i].iter().collect();
                if name.is_empty() {
                    return None;
                }
                if i < len && s[i] == ':' && !(i + 1 < len && s[i + 1] == ':') {
                    let nxt = s.get(i + 1).copied();
                    if nxt == Some('*') {
                        toks.push(format!("{name}:*"));
                        i += 2;
                    } else if nxt.is_some_and(is_xpath_name_start) {
                        let mut j = i + 1;
                        j += 1;
                        while j < len && is_xpath_name_char(s[j]) {
                            j += 1;
                        }
                        let local: String = s[i + 1..j].iter().collect();
                        toks.push(format!("{name}:{local}"));
                        i = j;
                    } else {
                        return None;
                    }
                } else {
                    toks.push(name);
                }
            }
        }
    }
    Some(toks)
}

fn split_xpath_union(toks: &[String]) -> Option<Vec<Vec<String>>> {
    let mut segments: Vec<Vec<String>> = vec![Vec::new()];
    for tok in toks {
        if tok == "|" {
            if segments.last().is_none_or(|s| s.is_empty()) {
                return None;
            }
            segments.push(Vec::new());
        } else {
            segments.last_mut()?.push(tok.clone());
        }
    }
    if segments.last().is_none_or(|s| s.is_empty()) {
        return None;
    }
    Some(segments)
}
