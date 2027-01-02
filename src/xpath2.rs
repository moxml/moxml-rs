//! XPath 2.0 / 3.1 lane over the libleptris XPath 3.1 engine.
//!
//! The XPath 1.0 lane remains [`crate::xpath::evaluate`]. This module is
//! the opt-in XPath 2.0/3.1 lane mirroring moxml-ruby's
//! `Moxml::XPath2`: sequences, FLWOR (`for`/`let`), quantified and
//! conditional expressions, value/general/node comparisons, sequence
//! types and constructors, the 2.0 function library and the XPath 3.1
//! map/array/JSON expressions evaluated by the engine.
//!
//! ```
//! use moxml::document::Document;
//! use moxml::xpath2::{evaluate_sequence, XPath2Item};
//!
//! let doc = Document::parse(b"<r><a>1</a><a>2</a></r>").unwrap();
//! let items = evaluate_sequence(&doc, "for $a in //a return string($a)", &Default::default()).unwrap();
//! assert_eq!(items, vec![XPath2Item::String("1".into()), XPath2Item::String("2".into())]);
//! ```
//!
//! # Value model and engine boundary
//!
//! The engine evaluates the full XPath 3.1 grammar (including XPath 2.0
//! constructs). libleptris 1.10.44+ exposes a typed result view
//! (`leptris_xpath_result_item_*`) and function-item introspection
//! (`leptris_xpath_function_*`), which this lane binds directly:
//!
//! * Every item in a result (single scalar, top-level sequence member,
//!   map/array carrier or function item) is classified by the engine's
//!   item kind. Atomic members keep their type: `xs:boolean`,
//!   numeric types (`xs:integer`/`xs:decimal`/`xs:double`/`xs:float`,
//!   represented as [`XPath2Item::Number`]), string-class atoms
//!   (`xs:string`, `xs:untypedAtomic`, `xs:anyURI`) and typed atoms
//!   (`xs:date`, `xs:dateTime`, `xs:time`, durations, the Gregorian
//!   family, `xs:QName`, hex/base64 binary) as [`XPath2Item::TypedAtom`].
//! * A map is decoded from the engine's aggregate carrier (`\x03MAP`
//!   entries with `\x02key\x01value`, per-level `\x0E` escape/unescape
//!   for nested aggregates) into [`XPath2Item::Map`]; an array decodes
//!   from `\x03LST` into [`XPath2Item::Array`]. Map keys decode their
//!   typed key markers to the atomized lexical string. Sequence-valued
//!   entries and array members (the engine's `\x05` framing with
//!   `\x0B`/`\x0C` envelopes) decode into [`XPath2Item::Sequence`],
//!   including the empty sequence.
//! * Function items (`fn:name#arity`, inline functions, partial
//!   applications and builtin closures) decode into
//!   [`XPath2Item::Function`] from the engine's introspection API
//!   (kind, name, arity, parameter names/types, return type, bound
//!   positions/values), with the carrier decoder as fallback for
//!   function items nested inside sequences/maps/arrays.
//! * `XPathVersion::V20` / `V30` / `V31` enforce the same construct
//!   levels as moxml-ruby's reference parser (inline functions, simple
//!   map `!`, `||`, dynamic calls, named function references and mixed
//!   FLWOR clauses require 3.0; map/array constructors, lookup `?`,
//!   arrow `=>` and 4.0 string templates require 3.1) and are passed to
//!   the engine's versioned entry point (`LEPTRIS_XPATH_20` /
//!   `LEPTRIS_XPATH_30` / `LEPTRIS_XPATH_31`, libleptris 1.10.45 /
//!   leptris 1.10.48, `leptris#2767`). The lane's lexical scanner runs
//!   first, adding the construct-level diagnostics and covering the
//!   engine gate's gaps (mixed FLWOR clauses and `map:`/`array:` runtime
//!   calls); valid sequence-type `?` occurrences (e.g. `xs:integer?`)
//!   are evaluated under the full grammar because the engine's lexical
//!   gate rejects any `?` at 2.0.
//!
//! External variables use [`XPathVariable`] (`Boolean`, `Number`,
//! `String`) or sequence-valued bindings through
//! [`XPath2SequenceItem`] / [`XPath2Options::with_sequence_variable`]:
//! the items are appended to the engine's `LeptrisXPathSeq` builder
//! (`leptris_xpath_seq_*` / `leptris_xpath_variable_set_sequence`,
//! libleptris 1.10.45 / leptris 1.10.48, `leptris#2766`) and cover
//! strings, typed strings/atoms, booleans, integers, doubles, nodes
//! from the source document, raw engine carriers and mapped Rust
//! maps/arrays/function items/nested sequences.
//! [`XPath2Options::with_current_datetime`] injects the
//! `current-dateTime()` / `current-date()` / `current-time()` /
//! `implicit-timezone()` clock and timezone (engine
//! `leptris_xpath_eval_with_options`, leptris 1.10.47).

use std::collections::HashMap;
use std::fmt;

use crate::document::{Document, Error, NodeId, Result};
use crate::extension::ExtensionFunctions;
use crate::leptris_ffi as ffi;
use crate::xpath::{
    evaluate_raw_typed, XPathEngineAtomic, XPathEngineClock, XPathEngineFunctionInfo,
    XPathEngineTypedItem, XPathNode, XPathVariable,
};

/// The default XPath version of this lane (matching moxml-ruby's
/// `Moxml::XPath2::DEFAULT_VERSION`).
pub const DEFAULT_VERSION: XPathVersion = XPathVersion::V31;

/// The XPath language level requested by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum XPathVersion {
    /// XPath 2.0.
    V20,
    /// XPath 3.0.
    V30,
    /// XPath 3.1 (default).
    #[default]
    V31,
}

impl XPathVersion {
    /// Parses `2.0`, `3.0`, `3.1` (or `2`/`3`).
    pub fn parse(value: &str) -> Option<XPathVersion> {
        match value.trim() {
            "2" | "2.0" => Some(XPathVersion::V20),
            "3" | "3.0" | "3.1" => {
                if value.trim() == "3.0" || value.trim() == "3" {
                    Some(XPathVersion::V30)
                } else {
                    Some(XPathVersion::V31)
                }
            }
            _ => None,
        }
    }

    /// The numeric spelling (`2.0`, `3.0`, `3.1`).
    pub fn as_str(self) -> &'static str {
        match self {
            XPathVersion::V20 => "2.0",
            XPathVersion::V30 => "3.0",
            XPathVersion::V31 => "3.1",
        }
    }
}

/// The clock and implicit timezone injected into an XPath 2.0/3.1
/// evaluation (`XPath2Options::with_current_datetime`).
///
/// The engine reads `current-dateTime()`, `current-date()`,
/// `current-time()` and `fn:implicit-timezone()` from this value
/// instead of the system clock (libleptris 1.10.44 / #2764).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XPath2CurrentDateTime {
    unix_seconds: i64,
    timezone_offset_minutes: i32,
}

impl XPath2CurrentDateTime {
    /// A UTC instant: `unix_seconds` since 1970-01-01T00:00:00Z with
    /// implicit timezone `PT0S` (`Z` suffix).
    pub fn utc(unix_seconds: i64) -> XPath2CurrentDateTime {
        XPath2CurrentDateTime {
            unix_seconds,
            timezone_offset_minutes: 0,
        }
    }

    /// An instant with an explicit timezone offset: `unix_seconds`
    /// since the Unix epoch (UTC) and `timezone_offset_minutes` east of
    /// UTC (e.g. `120` for `+02:00`, `-300` for `-05:00`).
    pub fn from_unix_seconds(
        unix_seconds: i64,
        timezone_offset_minutes: i32,
    ) -> XPath2CurrentDateTime {
        XPath2CurrentDateTime {
            unix_seconds,
            timezone_offset_minutes,
        }
    }

    /// Converts a [`std::time::SystemTime`] to an injected instant.
    pub fn from_system_time(
        time: std::time::SystemTime,
        timezone_offset_minutes: i32,
    ) -> XPath2CurrentDateTime {
        let unix_seconds = match time.duration_since(std::time::UNIX_EPOCH) {
            Ok(duration) => duration.as_secs() as i64,
            Err(error) => {
                let duration = error.duration();
                -((duration.as_secs() as i64) + i64::from(duration.subsec_nanos() > 0))
            }
        };
        XPath2CurrentDateTime::from_unix_seconds(unix_seconds, timezone_offset_minutes)
    }

    /// The current system time as an injected instant (the engine
    /// ignores sub-second precision: `current-dateTime()` renders
    /// whole seconds).
    pub fn now(timezone_offset_minutes: i32) -> XPath2CurrentDateTime {
        XPath2CurrentDateTime::from_system_time(
            std::time::SystemTime::now(),
            timezone_offset_minutes,
        )
    }

    /// The instant in seconds since 1970-01-01T00:00:00Z.
    pub fn unix_seconds(&self) -> i64 {
        self.unix_seconds
    }

    /// The timezone offset east of UTC in minutes.
    pub fn timezone_offset_minutes(&self) -> i32 {
        self.timezone_offset_minutes
    }
}

/// The kind of an XPath 3.0 function item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XPath2FunctionKind {
    /// A named function reference (`name#arity`).
    Named,
    /// An inline function (`function($x) { ... }`).
    Inline,
    /// A partial application: either the engine's `?`-placeholder
    /// inline wrapper (`contains(?, 'x')`) or `fn:partial-apply`.
    Partial,
    /// A builtin closure carried in the engine's `\x03FB` form.
    Builtin,
}

/// An XPath 3.0 function item decoded from the engine.
///
/// The public view matching the metadata moxml-ruby's
/// `Moxml::XPath2::Function` exposes, populated from the engine's
/// `leptris_xpath_function_*` introspection API for top-level results
/// (carrier decoding as fallback for function items nested in
/// sequences/maps/arrays). Inline functions carry their parameter
/// names/types and return type; named references carry their lexical
/// name and arity; partial applications also report the 1-based
/// parameter positions and bound lexical values.
#[derive(Debug, Clone, Eq)]
pub struct XPath2Function {
    kind: XPath2FunctionKind,
    name: Option<String>,
    arity: usize,
    params: Vec<String>,
    parameter_types: Vec<Option<String>>,
    return_type: Option<String>,
    bound_positions: Vec<usize>,
    bound_values: Vec<String>,
    /// The engine carrier this function item decoded from
    /// (`\x03FR` named reference, `\x03FN` inline/partial wrapper,
    /// `\x03FP` partial application, `\x03FB` builtin closure). Kept
    /// so the item can be passed back as an external sequence variable
    /// (`XPath2SequenceItem::Function` / `Raw`). Named references are
    /// self-contained; inline closures encode their body in the carrier
    /// and are only safe to re-bind within the process/engine lifetime
    /// the engine documents.
    raw_carrier: Option<String>,
}

impl PartialEq for XPath2Function {
    fn eq(&self, other: &XPath2Function) -> bool {
        self.kind == other.kind
            && self.name == other.name
            && self.arity == other.arity
            && self.params == other.params
            && self.parameter_types == other.parameter_types
            && self.return_type == other.return_type
            && self.bound_positions == other.bound_positions
            && self.bound_values == other.bound_values
    }
}

impl XPath2Function {
    /// How the function item was written.
    pub fn kind(&self) -> XPath2FunctionKind {
        self.kind
    }

    /// The lexical function name of a named reference (for example
    /// `upper-case` or `fn:upper-case`).
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// The number of arguments the function expects.
    pub fn arity(&self) -> usize {
        self.arity
    }

    /// Inline parameter names (empty for named references and builtin
    /// closures).
    pub fn params(&self) -> &[String] {
        &self.params
    }

    /// Declared parameter sequence types, aligned with [`Self::params`].
    pub fn parameter_types(&self) -> &[Option<String>] {
        &self.parameter_types
    }

    /// The declared return sequence type, when present.
    pub fn return_type(&self) -> Option<&str> {
        self.return_type.as_deref()
    }

    /// The 1-based parameter positions bound by a partial application.
    pub fn bound_positions(&self) -> &[usize] {
        &self.bound_positions
    }

    /// The bound argument lexical forms of a partial application,
    /// aligned with [`Self::bound_positions`] (the engine's
    /// `leptris_xpath_function_bound_value` accessors).
    pub fn bound_values(&self) -> &[String] {
        &self.bound_values
    }

    /// True for a named function reference (`name#arity`).
    pub fn is_named(&self) -> bool {
        self.kind == XPath2FunctionKind::Named
    }

    /// True for an inline function.
    pub fn is_inline(&self) -> bool {
        self.kind == XPath2FunctionKind::Inline
    }

    /// True for a partial application.
    pub fn is_partial(&self) -> bool {
        self.kind == XPath2FunctionKind::Partial
    }

    /// True for a builtin closure.
    pub fn is_builtin(&self) -> bool {
        self.kind == XPath2FunctionKind::Builtin
    }

    /// The raw engine carrier bytes this function item decoded from,
    /// suitable for [`XPath2SequenceItem::Raw`] or the engine's
    /// `leptris_xpath_seq_add_raw`. Function items passed through
    /// [`XPath2SequenceItem::Function`] use this carrier.
    pub fn raw_carrier(&self) -> Option<&str> {
        self.raw_carrier.as_deref()
    }
}

impl fmt::Display for XPath2Function {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.kind == XPath2FunctionKind::Named || self.name.is_some() {
            if let Some(name) = &self.name {
                return write!(f, "{name}#{}", self.arity);
            }
        }
        write!(f, "function(")?;
        for (index, param) in self.params.iter().enumerate() {
            if index > 0 {
                write!(f, ", ")?;
            }
            write!(f, "{param}")?;
        }
        write!(f, ")")
    }
}

/// The XSD atomic type of an [`XPath2Atom`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XPath2AtomKind {
    /// `xs:date`.
    Date,
    /// `xs:dateTime`.
    DateTime,
    /// `xs:time`.
    Time,
    /// `xs:duration` (including the yearMonth/dayTime subtypes; the
    /// engine uses one marker for the whole family).
    Duration,
    /// `xs:gYear`.
    GYear,
    /// `xs:gYearMonth`.
    GYearMonth,
    /// `xs:gMonthDay`.
    GMonthDay,
    /// `xs:gDay`.
    GDay,
    /// `xs:gMonth`.
    GMonth,
    /// `xs:QName`.
    QName,
    /// `xs:hexBinary`.
    HexBinary,
    /// `xs:base64Binary`.
    Base64Binary,
}

impl XPath2AtomKind {
    /// The `xs:` type name.
    pub fn type_name(self) -> &'static str {
        match self {
            XPath2AtomKind::Date => "xs:date",
            XPath2AtomKind::DateTime => "xs:dateTime",
            XPath2AtomKind::Time => "xs:time",
            XPath2AtomKind::Duration => "xs:duration",
            XPath2AtomKind::GYear => "xs:gYear",
            XPath2AtomKind::GYearMonth => "xs:gYearMonth",
            XPath2AtomKind::GMonthDay => "xs:gMonthDay",
            XPath2AtomKind::GDay => "xs:gDay",
            XPath2AtomKind::GMonth => "xs:gMonth",
            XPath2AtomKind::QName => "xs:QName",
            XPath2AtomKind::HexBinary => "xs:hexBinary",
            XPath2AtomKind::Base64Binary => "xs:base64Binary",
        }
    }

    /// Resolves an engine atomic type name (`"xs:date"`,
    /// `"xs:yearMonthDuration"`, `"xs:QName"`, ...) to its kind.
    /// Returns `None` for untyped/string/numeric/boolean atoms, which
    /// are represented by [`XPath2Item::String`], [`XPath2Item::Number`]
    /// and [`XPath2Item::Boolean`].
    pub fn from_type_name(name: &str) -> Option<XPath2AtomKind> {
        let local = name.strip_prefix("xs:").unwrap_or(name);
        match local {
            "date" => Some(XPath2AtomKind::Date),
            "dateTime" => Some(XPath2AtomKind::DateTime),
            "time" => Some(XPath2AtomKind::Time),
            "duration" | "yearMonthDuration" | "dayTimeDuration" => Some(XPath2AtomKind::Duration),
            "gYear" => Some(XPath2AtomKind::GYear),
            "gYearMonth" => Some(XPath2AtomKind::GYearMonth),
            "gMonthDay" => Some(XPath2AtomKind::GMonthDay),
            "gDay" => Some(XPath2AtomKind::GDay),
            "gMonth" => Some(XPath2AtomKind::GMonth),
            "QName" => Some(XPath2AtomKind::QName),
            "hexBinary" => Some(XPath2AtomKind::HexBinary),
            "base64Binary" => Some(XPath2AtomKind::Base64Binary),
            _ => None,
        }
    }
}

/// A typed XSD atomic value (date/time/duration/Gregorian/QName/binary
/// family).
///
/// Every atomic item (single result, top-level sequence member or
/// carrier leaf) whose engine type is one of these families surfaces
/// as `TypedAtom`; numeric, boolean and string-class atoms surface as
/// [`XPath2Item::Number`], [`XPath2Item::Boolean`] and
/// [`XPath2Item::String`]. See `docs/xpath2.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XPath2Atom {
    kind: XPath2AtomKind,
    lexical: String,
}

impl XPath2Atom {
    /// Creates a typed atom from its kind and lexical form.
    pub fn new(kind: XPath2AtomKind, lexical: impl Into<String>) -> Self {
        XPath2Atom {
            kind,
            lexical: lexical.into(),
        }
    }

    /// The atomic type.
    pub fn kind(&self) -> XPath2AtomKind {
        self.kind
    }

    /// The `xs:` type name.
    pub fn type_name(&self) -> &'static str {
        self.kind.type_name()
    }

    /// The lexical form (`fn:string` value).
    pub fn lexical(&self) -> &str {
        &self.lexical
    }

    /// The lexical form (`fn:string` value).
    pub fn as_str(&self) -> &str {
        &self.lexical
    }
}

/// One item of an XPath 2.0/3.1 result sequence.
#[derive(Debug, Clone, PartialEq)]
pub enum XPath2Item {
    /// A real document node (element/text/comment/PI) or a synthetic
    /// attribute/namespace node (`XPathNode.kind == Attribute` /
    /// `Namespace`, with `owner` set).
    Node(XPathNode),
    /// An `xs:string` / `xs:untypedAtomic` / `xs:anyURI` value.
    String(String),
    /// An `xs:double` / `xs:float` / `xs:integer` / `xs:decimal`
    /// value.
    Number(f64),
    /// An `xs:boolean` value.
    Boolean(bool),
    /// An XPath 3.1 map (insertion order preserved). Keys are the
    /// engine's atomized lexical strings.
    Map(Vec<(String, XPath2Item)>),
    /// An XPath 3.1 array.
    Array(Vec<XPath2Item>),
    /// A sequence-valued map entry or array member: one item per
    /// member (a single-item sequence collapses to that item; the
    /// empty sequence is an empty vector).
    Sequence(Vec<XPath2Item>),
    /// A typed atomic value (`xs:date`, `xs:dateTime`, `xs:time`,
    /// `xs:duration`, `xs:QName`, the Gregorian and binary families).
    TypedAtom(XPath2Atom),
    /// An XPath 3.0 function item (named reference, inline function,
    /// partial application or builtin closure).
    Function(XPath2Function),
}

impl XPath2Item {
    /// The engine node, when this item is a node.
    pub fn node(&self) -> Option<&XPathNode> {
        match self {
            XPath2Item::Node(node) => Some(node),
            _ => None,
        }
    }

    /// The arena node handle, when this item is a real node.
    pub fn node_id(&self) -> Option<NodeId> {
        match self {
            XPath2Item::Node(node) => node.node,
            _ => None,
        }
    }

    /// The string value of a string item or the lexical form of a
    /// typed atom item.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            XPath2Item::String(value) => Some(value),
            XPath2Item::TypedAtom(atom) => Some(atom.lexical()),
            _ => None,
        }
    }

    /// The numeric value of a number item.
    pub fn as_number(&self) -> Option<f64> {
        match self {
            XPath2Item::Number(value) => Some(*value),
            _ => None,
        }
    }

    /// The boolean value of a boolean item.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            XPath2Item::Boolean(value) => Some(*value),
            _ => None,
        }
    }

    /// The entries of a map item.
    pub fn as_map(&self) -> Option<&[(String, XPath2Item)]> {
        match self {
            XPath2Item::Map(entries) => Some(entries),
            _ => None,
        }
    }

    /// The members of an array item.
    pub fn as_array(&self) -> Option<&[XPath2Item]> {
        match self {
            XPath2Item::Array(members) => Some(members),
            _ => None,
        }
    }

    /// The members of a sequence-valued map entry or array member.
    pub fn as_sequence(&self) -> Option<&[XPath2Item]> {
        match self {
            XPath2Item::Sequence(items) => Some(items),
            _ => None,
        }
    }

    /// The function item, when this item is a function.
    pub fn as_function(&self) -> Option<&XPath2Function> {
        match self {
            XPath2Item::Function(function) => Some(function),
            _ => None,
        }
    }

    /// The typed atom, when this item is a typed atomic value.
    pub fn as_atom(&self) -> Option<&XPath2Atom> {
        match self {
            XPath2Item::TypedAtom(atom) => Some(atom),
            _ => None,
        }
    }
}

/// The ergonomic XPath 2.0/3.1 result: nil/empty, a single item, or a
/// sequence (matching moxml-ruby's `XPath2.evaluate` shape, where an
/// empty sequence is `nil`, one item is the item, and several items are
/// an Array).
#[derive(Debug, Clone, PartialEq)]
pub enum XPath2Result {
    /// The empty sequence `()`.
    Empty,
    /// A one-item sequence.
    Item(XPath2Item),
    /// A sequence of two or more items.
    Sequence(Vec<XPath2Item>),
}

impl XPath2Result {
    /// The items as a vector (`[]` for empty, one element for `Item`).
    pub fn into_sequence(self) -> Vec<XPath2Item> {
        match self {
            XPath2Result::Empty => Vec::new(),
            XPath2Result::Item(item) => vec![item],
            XPath2Result::Sequence(items) => items,
        }
    }

    /// The number of items.
    pub fn len(&self) -> usize {
        match self {
            XPath2Result::Empty => 0,
            XPath2Result::Item(_) => 1,
            XPath2Result::Sequence(items) => items.len(),
        }
    }

    /// True for the empty sequence.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The single item, when the result has exactly one item.
    pub fn item(&self) -> Option<&XPath2Item> {
        match self {
            XPath2Result::Item(item) => Some(item),
            _ => None,
        }
    }
}

/// One item of an external sequence-valued XPath 2.0/3.1 variable.
///
/// A sequence variable is built through the engine's
/// `LeptrisXPathSeq` builder (`leptris_xpath_seq_*` /
/// `leptris_xpath_variable_set_sequence`, libleptris 1.10.45 /
/// leptris#2766). The variants cover the builder's `add_*` entries:
/// untyped strings (`String`), typed strings/typed atoms
/// (`TypedString` / `TypedAtom`), booleans (`Boolean`), 64-bit
/// integers (`Integer`), doubles (`Number`), source-document nodes
/// (`Node`), raw engine carrier bytes (`Raw`), decoded function items
/// (`Function`) and Rust-mapped structured values (`Map` / `Array` /
/// `Sequence`).
///
/// A top-level `Node` is bound as a real node reference through
/// `leptris_xpath_seq_add_node`, so it keeps its document identity when
/// the expression selects it back. A `Node` nested inside a `Map`,
/// `Array` or sequence-valued entry is encoded the way the engine's
/// own map/array constructors encode it (element markup for elements,
/// the node's string value otherwise). A nested `Sequence` inside a
/// `Map` entry or `Array` member uses the engine's `\x05` sequence
/// framing (the empty sequence and multi-item sequence round-trip);
/// a top-level nested `Sequence` is flattened into the outer sequence.
///
/// `Raw` accepts engine carrier bytes (`\x03MAP...`, `\x03LST...`,
/// function-item carriers `\x03FR...` / `\x03FN...` / `\x03FP...` /
/// `\x03FB...`, typed-atom markers and `\x05` sequence framing). Node
/// pointer carriers (`\x03P<16 hex>`) are rejected because they would
/// bypass Rust's memory safety; pass a [`NodeId`] through `Node`
/// instead.
#[derive(Debug, Clone, PartialEq)]
pub enum XPath2SequenceItem {
    /// An untyped `xs:string` item (`leptris_xpath_seq_add_string`).
    String(String),
    /// A typed atomic item with an XSD type name and lexical form
    /// (`leptris_xpath_seq_add_typed_string`), e.g. `xs:date`,
    /// `xs:decimal`, `xs:integer`, `xs:boolean`, `xs:QName`,
    /// `xs:untypedAtomic`, `xs:double`, `xs:float`, `xs:hexBinary`,
    /// `xs:base64Binary` or the Gregorian family.
    TypedString {
        /// The XSD type name (e.g. `"xs:date"` or `"date"`).
        type_name: String,
        /// The lexical form of the value.
        lexical: String,
    },
    /// A typed atomic item from the public [`XPath2Atom`] view (date,
    /// dateTime, time, duration, Gregorian, QName or binary family).
    TypedAtom(XPath2Atom),
    /// An `xs:boolean` item (`leptris_xpath_seq_add_boolean`).
    Boolean(bool),
    /// An `xs:integer` item (`leptris_xpath_seq_add_int`).
    Integer(i64),
    /// An `xs:double` item (`leptris_xpath_seq_add_number`).
    Number(f64),
    /// A reference to a node in the source document
    /// (`leptris_xpath_seq_add_node`, resolved against the evaluation
    /// document; the node must belong to the document passed to the
    /// evaluation).
    Node(NodeId),
    /// Raw engine carrier bytes, passed through
    /// `leptris_xpath_seq_add_raw` (maps, arrays, function items,
    /// typed atoms and nested sequence carriers). Node pointer carriers
    /// are rejected; use [`XPath2SequenceItem::Node`].
    Raw(String),
    /// A mapped [`XPath2Function`] value: its retained engine carrier
    /// (`XPath2Function::raw_carrier`) is bound through `add_raw`.
    /// Named references (`upper-case#1`) are self-contained; inline
    /// closures carry an engine body pointer and are only safe to
    /// re-bind while that engine evaluation state is alive.
    Function(XPath2Function),
    /// An XPath 3.1 map, encoded to the engine's `\x03MAP` carrier
    /// (`\x02key\x01value` entries, nested aggregates escaped with
    /// `\x0E`). Keys are string-class lexicals; keys and plain values
    /// containing the engine's structural delimiters (`\x01`, `\x02`,
    /// `\x0E`) or a leading `\x03` marker are rejected.
    Map(Vec<(String, XPath2SequenceItem)>),
    /// An XPath 3.1 array, encoded to the engine's `\x03LST` carrier
    /// with 1-based positional keys.
    Array(Vec<XPath2SequenceItem>),
    /// A nested sequence value: inside a `Map` entry or `Array` member
    /// it is encoded with the engine's `\x05` framing (empty sequence
    /// `\x05`, multi-item frames `\x0B<index>\x0C<item>`); at the top
    /// level its members are flattened into the variable's sequence.
    Sequence(Vec<XPath2SequenceItem>),
}

impl XPath2SequenceItem {
    /// Creates an untyped string item.
    pub fn string(value: impl Into<String>) -> XPath2SequenceItem {
        XPath2SequenceItem::String(value.into())
    }

    /// Creates a typed atomic item from an XSD type name and lexical
    /// form.
    pub fn typed(type_name: impl Into<String>, lexical: impl Into<String>) -> XPath2SequenceItem {
        XPath2SequenceItem::TypedString {
            type_name: type_name.into(),
            lexical: lexical.into(),
        }
    }

    /// Creates a typed atomic item from an [`XPath2AtomKind`] and
    /// lexical form.
    pub fn typed_atom(kind: XPath2AtomKind, lexical: impl Into<String>) -> XPath2SequenceItem {
        XPath2SequenceItem::TypedAtom(XPath2Atom::new(kind, lexical))
    }

    /// Creates an `xs:boolean` item.
    pub fn boolean(value: bool) -> XPath2SequenceItem {
        XPath2SequenceItem::Boolean(value)
    }

    /// Creates an `xs:integer` item.
    pub fn integer(value: i64) -> XPath2SequenceItem {
        XPath2SequenceItem::Integer(value)
    }

    /// Creates an `xs:double` item.
    pub fn number(value: f64) -> XPath2SequenceItem {
        XPath2SequenceItem::Number(value)
    }

    /// Creates a node item referencing the source document.
    pub fn node(node: NodeId) -> XPath2SequenceItem {
        XPath2SequenceItem::Node(node)
    }

    /// Creates a raw engine carrier item.
    pub fn raw(carrier: impl Into<String>) -> XPath2SequenceItem {
        XPath2SequenceItem::Raw(carrier.into())
    }

    /// Creates an XPath 3.1 map item.
    pub fn map(entries: Vec<(String, XPath2SequenceItem)>) -> XPath2SequenceItem {
        XPath2SequenceItem::Map(entries)
    }

    /// Creates an XPath 3.1 array item.
    pub fn array(items: Vec<XPath2SequenceItem>) -> XPath2SequenceItem {
        XPath2SequenceItem::Array(items)
    }

    /// Creates a nested sequence value.
    pub fn sequence(items: Vec<XPath2SequenceItem>) -> XPath2SequenceItem {
        XPath2SequenceItem::Sequence(items)
    }
}

impl From<&str> for XPath2SequenceItem {
    fn from(value: &str) -> XPath2SequenceItem {
        XPath2SequenceItem::String(value.to_string())
    }
}

impl From<String> for XPath2SequenceItem {
    fn from(value: String) -> XPath2SequenceItem {
        XPath2SequenceItem::String(value)
    }
}

impl From<bool> for XPath2SequenceItem {
    fn from(value: bool) -> XPath2SequenceItem {
        XPath2SequenceItem::Boolean(value)
    }
}

impl From<i32> for XPath2SequenceItem {
    fn from(value: i32) -> XPath2SequenceItem {
        XPath2SequenceItem::Integer(i64::from(value))
    }
}

impl From<i64> for XPath2SequenceItem {
    fn from(value: i64) -> XPath2SequenceItem {
        XPath2SequenceItem::Integer(value)
    }
}

impl From<f64> for XPath2SequenceItem {
    fn from(value: f64) -> XPath2SequenceItem {
        XPath2SequenceItem::Number(value)
    }
}

impl From<XPath2Atom> for XPath2SequenceItem {
    fn from(value: XPath2Atom) -> XPath2SequenceItem {
        XPath2SequenceItem::TypedAtom(value)
    }
}

impl From<XPath2Function> for XPath2SequenceItem {
    fn from(value: XPath2Function) -> XPath2SequenceItem {
        XPath2SequenceItem::Function(value)
    }
}

/// A sequence-valued external variable binding: zero or more items
/// (`XPath2Sequence::new()` is the empty sequence).
pub type XPath2Sequence = Vec<XPath2SequenceItem>;

/// Options for an XPath 2.0/3.1 evaluation.
#[derive(Debug, Clone, Default)]
pub struct XPath2Options {
    context: Option<NodeId>,
    variables: HashMap<String, XPathVariable>,
    sequence_variables: HashMap<String, XPath2Sequence>,
    functions: Option<ExtensionFunctions>,
    version: XPathVersion,
    current_datetime: Option<XPath2CurrentDateTime>,
}

impl XPath2Options {
    /// Default options: document root context, no variables, version 3.1
    /// and the engine's system UTC clock.
    pub fn new() -> XPath2Options {
        XPath2Options::default()
    }

    /// Sets the context node (default: the document node).
    pub fn with_context(mut self, node: NodeId) -> XPath2Options {
        self.context = Some(node);
        self
    }

    /// Binds an external variable. Replaces any earlier scalar or
    /// sequence-valued binding of the same name.
    pub fn with_variable(mut self, name: impl Into<String>, value: XPathVariable) -> XPath2Options {
        let name = name.into();
        self.sequence_variables.remove(&name);
        self.variables.insert(name, value);
        self
    }

    /// Sets all scalar external variables. Any sequence-valued binding
    /// with the same name is removed (the scalar binding wins).
    pub fn with_variables(mut self, variables: &HashMap<String, XPathVariable>) -> XPath2Options {
        self.variables = variables.clone();
        for name in variables.keys() {
            self.sequence_variables.remove(name);
        }
        self
    }

    /// Binds a sequence-valued external variable through the engine's
    /// item-sequence builder (`LeptrisXPathSeq`,
    /// `leptris_xpath_variable_set_sequence`). Replaces any earlier
    /// scalar or sequence-valued binding of the same name.
    ///
    /// The items become one XPath sequence; the empty iterator binds
    /// the empty sequence `()`.
    ///
    /// ```
    /// use moxml::document::Document;
    /// use moxml::xpath2::{evaluate_with_options, XPath2Item, XPath2Options, XPath2SequenceItem};
    ///
    /// let doc = Document::parse(b"<r/>").unwrap();
    /// let options = XPath2Options::new()
    ///     .with_sequence_variable("s", [XPath2SequenceItem::Integer(1), XPath2SequenceItem::Integer(2)]);
    /// let result = evaluate_with_options(&doc, "sum($s)", &Default::default(), &options).unwrap();
    /// assert_eq!(result.item(), Some(&XPath2Item::Number(3.0)));
    /// ```
    pub fn with_sequence_variable<I>(mut self, name: impl Into<String>, items: I) -> XPath2Options
    where
        I: IntoIterator<Item = XPath2SequenceItem>,
    {
        let name = name.into();
        self.variables.remove(&name);
        self.sequence_variables
            .insert(name, items.into_iter().collect());
        self
    }

    /// Sets all sequence-valued external variables. Any scalar binding
    /// with the same name is removed (the sequence binding wins).
    pub fn with_sequence_variables(
        mut self,
        variables: &HashMap<String, XPath2Sequence>,
    ) -> XPath2Options {
        self.sequence_variables = variables.clone();
        for name in variables.keys() {
            self.variables.remove(name);
        }
        self
    }

    /// Registers custom extension functions for this evaluation.
    pub fn with_functions(mut self, functions: ExtensionFunctions) -> XPath2Options {
        self.functions = Some(functions);
        self
    }

    /// Selects the language level (2.0 / 3.0 / 3.1).
    pub fn with_version(mut self, version: XPathVersion) -> XPath2Options {
        self.version = version;
        self
    }

    /// Injects the clock/timezone read by `current-dateTime()`,
    /// `current-date()`, `current-time()` and `implicit-timezone()`
    /// (moxml-ruby's `current_datetime:` option).
    pub fn with_current_datetime(
        mut self,
        current_datetime: XPath2CurrentDateTime,
    ) -> XPath2Options {
        self.current_datetime = Some(current_datetime);
        self
    }

    /// The selected language level.
    pub fn version(&self) -> XPathVersion {
        self.version
    }

    /// The injected clock, when set.
    pub fn current_datetime(&self) -> Option<XPath2CurrentDateTime> {
        self.current_datetime
    }

    /// The sequence-valued external variable bindings.
    pub fn sequence_variables(&self) -> &HashMap<String, XPath2Sequence> {
        &self.sequence_variables
    }
}

/// Evaluates an XPath 2.0/3.1 expression against the document root and
/// returns the ergonomic result (`Empty`, `Item` or `Sequence`).
pub fn evaluate(
    doc: &Document,
    expression: &str,
    namespaces: &HashMap<String, String>,
) -> Result<XPath2Result> {
    evaluate_with_options(doc, expression, namespaces, &XPath2Options::new())
}

/// Evaluates an XPath 2.0/3.1 expression with `node` as the context
/// item.
pub fn evaluate_from(
    doc: &Document,
    node: NodeId,
    expression: &str,
    namespaces: &HashMap<String, String>,
) -> Result<XPath2Result> {
    evaluate_with_options(
        doc,
        expression,
        namespaces,
        &XPath2Options::new().with_context(node),
    )
}

/// Evaluates an XPath 2.0/3.1 expression and always returns a sequence
/// (the `evaluate_sequence` form: `[]` for an empty sequence).
pub fn evaluate_sequence(
    doc: &Document,
    expression: &str,
    namespaces: &HashMap<String, String>,
) -> Result<Vec<XPath2Item>> {
    Ok(evaluate(doc, expression, namespaces)?.into_sequence())
}

/// Evaluates with an explicit context node and always returns a
/// sequence.
pub fn evaluate_from_sequence(
    doc: &Document,
    node: NodeId,
    expression: &str,
    namespaces: &HashMap<String, String>,
) -> Result<Vec<XPath2Item>> {
    Ok(evaluate_from(doc, node, expression, namespaces)?.into_sequence())
}

/// Evaluates an XPath 2.0/3.1 expression with explicit options.
pub fn evaluate_with_options(
    doc: &Document,
    expression: &str,
    namespaces: &HashMap<String, String>,
    options: &XPath2Options,
) -> Result<XPath2Result> {
    let gate = validate_version(expression, options.version)?;
    // The engine's lexical grammar gate would reject a valid occurrence
    // indicator `?` inside a sequence type at 2.0/3.0; the lane's own
    // scan accepted it above (and has already rejected every newer
    // construct, including 4.0 string templates), so evaluate those
    // expressions under the full grammar.
    let version = if options.version < XPathVersion::V31 && gate.type_question {
        ffi::LEPTRIS_XPATH_31
    } else {
        engine_version(options.version)
    };
    let items = evaluate_raw_typed(
        doc,
        options.context,
        expression,
        namespaces,
        &options.variables,
        &options.sequence_variables,
        options.functions.as_ref(),
        version,
        options.current_datetime.map(|datetime| XPathEngineClock {
            unix_seconds: datetime.unix_seconds(),
            timezone_offset_minutes: datetime.timezone_offset_minutes(),
        }),
    )?;
    typed_items_to_result(items)
}

/// Maps the public language level onto the engine's versioned grammar
/// selector (`LeptrisXPathVersion`, libleptris 1.10.45 / leptris#2767).
/// The engine's selector is a lexical grammar gate: `V20` rejects
/// 3.0+ surface, `V30` rejects 3.1+/4.0 surface, and `V31` is the full
/// grammar; the lane's own lexical gate runs first and adds the
/// construct-level diagnostics and the mixed-FLWOR check.
fn engine_version(version: XPathVersion) -> ffi::LeptrisXPathVersion {
    match version {
        XPathVersion::V20 => ffi::LEPTRIS_XPATH_20,
        XPathVersion::V30 => ffi::LEPTRIS_XPATH_30,
        XPathVersion::V31 => ffi::LEPTRIS_XPATH_31,
    }
}

/// The legacy free function form (`evaluate(doc, expr, ns)` with no
/// options) is [`evaluate`]; this helper exposes variable binding with
/// the same ergonomic result shape.
pub fn evaluate_with_variables(
    doc: &Document,
    expression: &str,
    namespaces: &HashMap<String, String>,
    variables: &HashMap<String, XPathVariable>,
) -> Result<XPath2Result> {
    evaluate_with_options(
        doc,
        expression,
        namespaces,
        &XPath2Options::new().with_variables(variables),
    )
}

/// Evaluates with sequence-valued external variables bound through the
/// engine's `LeptrisXPathSeq` builder.
pub fn evaluate_with_sequence_variables(
    doc: &Document,
    expression: &str,
    namespaces: &HashMap<String, String>,
    variables: &HashMap<String, XPath2Sequence>,
) -> Result<XPath2Result> {
    evaluate_with_options(
        doc,
        expression,
        namespaces,
        &XPath2Options::new().with_sequence_variables(variables),
    )
}

fn typed_items_to_result(items: Vec<XPathEngineTypedItem>) -> Result<XPath2Result> {
    let mut decoded = Vec::with_capacity(items.len());
    for item in items {
        decoded.push(typed_item_to_public(item)?);
    }
    Ok(match decoded.len() {
        0 => XPath2Result::Empty,
        1 => XPath2Result::Item(decoded.into_iter().next().expect("len 1")),
        _ => XPath2Result::Sequence(decoded),
    })
}

fn typed_item_to_public(item: XPathEngineTypedItem) -> Result<XPath2Item> {
    Ok(match item {
        XPathEngineTypedItem::Node(node) => XPath2Item::Node(node),
        XPathEngineTypedItem::Atomic(atomic) => decode_atomic(atomic),
        XPathEngineTypedItem::Map(raw) => {
            decode_carrier(&raw).unwrap_or_else(|| XPath2Item::Map(Vec::new()))
        }
        XPathEngineTypedItem::Array(raw) => {
            decode_carrier(&raw).unwrap_or_else(|| XPath2Item::Array(Vec::new()))
        }
        XPathEngineTypedItem::Function { carrier, info } => {
            let function = match info {
                Some(info) => function_from_engine(info, &carrier),
                None => decode_function_carrier(&carrier),
            }
            .ok_or_else(|| {
                Error::XPath(format!(
                    "unrecognised XPath function item carrier: {}",
                    carrier.escape_debug()
                ))
            })?;
            XPath2Item::Function(function)
        }
    })
}

fn decode_atomic(atomic: XPathEngineAtomic) -> XPath2Item {
    let type_name = atomic.type_name.as_deref().unwrap_or("");
    let lexical = atomic.lexical.clone().unwrap_or_else(|| {
        atomic
            .raw
            .as_deref()
            .map(strip_atomic_marker)
            .unwrap_or_default()
    });
    match type_name {
        "xs:boolean" => {
            let value = atomic
                .boolean_value
                .unwrap_or_else(|| lexical == "true" || lexical == "1" || lexical == "t");
            XPath2Item::Boolean(value)
        }
        "xs:integer" | "xs:decimal" | "xs:double" | "xs:float" => {
            let number = atomic
                .number_value
                .or_else(|| parse_xpath_number(&lexical))
                .or_else(|| atomic.is_int.then_some(atomic.int_value as f64))
                .unwrap_or(f64::NAN);
            XPath2Item::Number(number)
        }
        "xs:string" | "xs:untypedAtomic" | "xs:anyURI" | "" => XPath2Item::String(lexical),
        other => match XPath2AtomKind::from_type_name(other) {
            Some(kind) => XPath2Item::TypedAtom(XPath2Atom::new(kind, lexical)),
            None => XPath2Item::String(lexical),
        },
    }
}

/// Strips a leading two-byte typed atom marker from a raw carrier when
/// `item_string` was unavailable (fallback only).
fn strip_atomic_marker(raw: &str) -> String {
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0] == 0x03 {
        let rest = &raw[2..];
        if bytes[1] == b'Z' {
            return rest.split('\u{1a}').next().unwrap_or(rest).to_string();
        }
        if bytes[1] == b'B' {
            return if rest.starts_with('t') {
                "true".to_string()
            } else if rest.starts_with('f') {
                "false".to_string()
            } else {
                rest.to_string()
            };
        }
        return rest.to_string();
    }
    raw.to_string()
}

fn bound_value_lexical(raw: &str) -> String {
    let text = if raw.as_bytes().contains(&0x0e) {
        String::from_utf8_lossy(&unescape_aggregate(raw.as_bytes())).into_owned()
    } else {
        raw.to_string()
    };
    match decode_value(&text) {
        XPath2Item::String(value) => value,
        XPath2Item::Number(number) => format_xpath_number_lexical(number),
        XPath2Item::Boolean(boolean) => boolean.to_string(),
        XPath2Item::TypedAtom(atom) => atom.lexical().to_string(),
        XPath2Item::Node(node) => node.value.unwrap_or_default(),
        _ => text,
    }
}

fn format_xpath_number_lexical(number: f64) -> String {
    if number.is_nan() {
        return "NaN".into();
    }
    if number.is_infinite() {
        return if number.is_sign_positive() {
            "INF".into()
        } else {
            "-INF".into()
        };
    }
    if number.fract() == 0.0 && number.abs() < 1e15 {
        format!("{}", number as i64)
    } else {
        format!("{number}")
    }
}

/// Builds the public function-item view from the engine's
/// introspection APIs (`leptris_xpath_function_*`), with the carrier
/// decoder as fallback for partial-application base metadata the engine
/// does not expose (`partial-apply` keeps the base function's name).
fn function_from_engine(info: XPathEngineFunctionInfo, carrier: &str) -> Option<XPath2Function> {
    let parsed = decode_function_carrier(carrier);
    let kind = match info.kind {
        ffi::LEPTRIS_XPATH_FN_NAMED => XPath2FunctionKind::Named,
        ffi::LEPTRIS_XPATH_FN_INLINE => XPath2FunctionKind::Inline,
        ffi::LEPTRIS_XPATH_FN_PARTIAL => XPath2FunctionKind::Partial,
        ffi::LEPTRIS_XPATH_FN_BUILTIN => XPath2FunctionKind::Builtin,
        _ => return parsed,
    };
    let (parsed_name, parsed_params, parsed_types, parsed_return, parsed_bound_positions) =
        match parsed {
            Some(parsed) => (
                parsed.name,
                parsed.params,
                parsed.parameter_types,
                parsed.return_type,
                parsed.bound_positions,
            ),
            None => (None, Vec::new(), Vec::new(), None, Vec::new()),
        };
    let mut name = info.name;
    let mut params = Vec::new();
    let mut parameter_types = Vec::new();
    match kind {
        XPath2FunctionKind::Inline => {
            for param in &info.params {
                match &param.name {
                    Some(param_name) => {
                        params.push(param_name.clone());
                        parameter_types.push(param.type_name.clone());
                    }
                    None => {
                        // The implicit focus parameter of `fn { ... }`
                        // has no name; keep the public shape (no
                        // params, arity 1).
                        if param.type_name.is_some() {
                            params.push(String::new());
                            parameter_types.push(param.type_name.clone());
                        }
                    }
                }
            }
        }
        XPath2FunctionKind::Partial => {
            if name.is_none() {
                name = parsed_name;
            }
            params = parsed_params;
            parameter_types = parsed_types;
        }
        _ => {}
    }
    let return_type = match kind {
        XPath2FunctionKind::Inline | XPath2FunctionKind::Partial => {
            info.return_type.or(parsed_return)
        }
        _ => None,
    };
    let bound_positions = if kind == XPath2FunctionKind::Partial {
        if info.bound_positions.is_empty() {
            parsed_bound_positions
        } else {
            info.bound_positions
        }
    } else {
        Vec::new()
    };
    let bound_values = if kind == XPath2FunctionKind::Partial {
        info.bound_values
            .iter()
            .map(|raw| bound_value_lexical(raw))
            .collect()
    } else {
        Vec::new()
    };
    Some(XPath2Function {
        kind,
        name,
        arity: info.arity,
        params,
        parameter_types,
        return_type,
        bound_positions,
        bound_values,
        raw_carrier: Some(carrier.to_string()),
    })
}

/// Decodes one engine item carrier or raw value: an aggregate
/// (`\x03MAP` / `\x03LST`), a function item (`\x03FN` / `\x03FR` /
/// `\x03FP` / `\x03FB`), a typed atom marker (`\x03` + type letter), or
/// a plain string.
fn decode_item_content(text: &str) -> XPath2Item {
    if let Some(item) = decode_carrier(text) {
        return item;
    }
    if let Some(function) = decode_function_carrier(text) {
        return XPath2Item::Function(function);
    }
    if let Some(item) = decode_typed_marker(text) {
        return item;
    }
    XPath2Item::String(text.to_string())
}

/// Decodes a map-entry / array-member value: a `\x05`-framed sequence,
/// a nested carrier escaped one level with `\x0E`, or a plain item.
fn decode_value(raw: &str) -> XPath2Item {
    if let Some(rest) = raw.strip_prefix('\u{5}') {
        return decode_sequence(rest);
    }
    if raw.as_bytes().contains(&0x0e) {
        let unescaped = unescape_aggregate(raw.as_bytes());
        let text = String::from_utf8_lossy(&unescaped).into_owned();
        return decode_item_content(&text);
    }
    decode_item_content(raw)
}

/// Decodes a `\x05`-framed sequence body: `\x0B<index>\x0C<item>`
/// frames whose item bytes are escaped by `\x1E`/`\x1F`/`\x1C`/`\x1D`.
fn decode_sequence(body: &str) -> XPath2Item {
    if body.is_empty() {
        return XPath2Item::Sequence(Vec::new());
    }
    let bytes = body.as_bytes();
    let mut items = Vec::new();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] != 0x0b {
            break;
        }
        index += 1;
        while index < bytes.len() && bytes[index] != 0x0c {
            index += 1;
        }
        if index >= bytes.len() {
            break;
        }
        index += 1; // skip the \x0C envelope
        let value_start = index;
        while index < bytes.len() && bytes[index] != 0x0b {
            index += 1;
        }
        let unescaped = unescape_sequence_item(&bytes[value_start..index]);
        let text = String::from_utf8_lossy(&unescaped).into_owned();
        items.push(decode_item_content(&text));
    }
    XPath2Item::Sequence(items)
}

fn unescape_sequence_item(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    for &byte in raw {
        out.push(match byte {
            0x1e => 0x02,
            0x1f => 0x01,
            0x1c => 0x0b,
            0x1d => 0x0c,
            other => other,
        });
    }
    out
}

/// Decodes an engine aggregate carrier ("\x03MAP" / "\x03LST") into a
/// structured map/array item. Returns `None` when `value` is not one.
fn decode_carrier(value: &str) -> Option<XPath2Item> {
    let bytes = value.as_bytes();
    if bytes.len() < 4 || bytes[0] != 0x03 {
        return None;
    }
    let is_map = &bytes[1..4] == b"MAP";
    let is_array = &bytes[1..4] == b"LST";
    if !is_map && !is_array {
        return None;
    }
    let entries = parse_entries(&value[4..]);
    if is_array {
        Some(XPath2Item::Array(
            entries.into_iter().map(|(_, item)| item).collect(),
        ))
    } else {
        Some(XPath2Item::Map(entries))
    }
}

fn parse_entries(body: &str) -> Vec<(String, XPath2Item)> {
    let bytes = body.as_bytes();
    let mut entries = Vec::new();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] != 0x02 {
            break;
        }
        index += 1;
        let key_start = index;
        while index < bytes.len() && bytes[index] != 0x01 {
            index += 1;
        }
        if index >= bytes.len() {
            break;
        }
        let raw_key = String::from_utf8_lossy(&bytes[key_start..index]).into_owned();
        let key = decode_map_key(&raw_key);
        index += 1;
        let value_start = index;
        while index < bytes.len() && bytes[index] != 0x02 {
            index += 1;
        }
        let raw = String::from_utf8_lossy(&bytes[value_start..index]);
        entries.push((key, decode_value(&raw)));
    }
    entries
}

/// Decodes a map/array entry key: the engine stamps typed keys with
/// the same `\x03<mark>` atomic markers as sequence members (numeric,
/// boolean, temporal, QName, binary); string keys stay unmarked. The
/// public map key is the atomized lexical string.
fn decode_map_key(raw: &str) -> String {
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0] == 0x03 {
        let marker = bytes[1] as char;
        let rest = &raw[2..];
        return match marker {
            'B' => {
                if rest.starts_with('t') {
                    "true".to_string()
                } else if rest.starts_with('f') {
                    "false".to_string()
                } else {
                    rest.to_string()
                }
            }
            'Z' => rest.split('\u{1a}').next().unwrap_or(rest).to_string(),
            'N' | 'D' | 'O' | 'F' | 'U' | 'E' | 'T' | 't' | 'd' | 'Y' | 'J' | 'K' | 'Q' | 'H'
            | 'X' | 'W' => rest.to_string(),
            _ => raw.to_string(),
        };
    }
    if raw.as_bytes().contains(&0x0e) {
        let unescaped = unescape_aggregate(raw.as_bytes());
        return String::from_utf8_lossy(&unescaped).into_owned();
    }
    raw.to_string()
}

fn unescape_aggregate(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut index = 0usize;
    while index < raw.len() {
        if raw[index] == 0x0e && index + 1 < raw.len() {
            match raw[index + 1] {
                b'0' => {
                    out.push(0x02);
                    index += 2;
                    continue;
                }
                b'1' => {
                    out.push(0x01);
                    index += 2;
                    continue;
                }
                b'E' => {
                    out.push(0x0e);
                    index += 2;
                    continue;
                }
                _ => {
                    index += 1;
                    continue;
                }
            }
        }
        out.push(raw[index]);
        index += 1;
    }
    out
}

/// Decodes the engine's two-byte typed atom markers when they survived
/// inside a carrier (aggregate leaf values and sequence-valued
/// entries).
fn decode_typed_marker(text: &str) -> Option<XPath2Item> {
    let bytes = text.as_bytes();
    if bytes.len() < 2 || bytes[0] != 0x03 {
        return None;
    }
    let marker = bytes[1] as char;
    let rest = &text[2..];
    match marker {
        'B' => Some(XPath2Item::Boolean(rest.starts_with('t'))),
        'N' | 'D' | 'O' | 'F' => Some(match parse_xpath_number(rest) {
            Some(number) => XPath2Item::Number(number),
            None => XPath2Item::String(rest.to_string()),
        }),
        'E' => Some(XPath2Item::TypedAtom(XPath2Atom::new(
            XPath2AtomKind::Date,
            rest,
        ))),
        'T' => Some(XPath2Item::TypedAtom(XPath2Atom::new(
            XPath2AtomKind::DateTime,
            rest,
        ))),
        't' => Some(XPath2Item::TypedAtom(XPath2Atom::new(
            XPath2AtomKind::Time,
            rest,
        ))),
        'd' => Some(XPath2Item::TypedAtom(XPath2Atom::new(
            XPath2AtomKind::Duration,
            rest,
        ))),
        'Y' => Some(XPath2Item::TypedAtom(XPath2Atom::new(
            XPath2AtomKind::GYear,
            rest,
        ))),
        'J' => Some(XPath2Item::TypedAtom(XPath2Atom::new(
            XPath2AtomKind::GYearMonth,
            rest,
        ))),
        'K' => Some(XPath2Item::TypedAtom(XPath2Atom::new(
            XPath2AtomKind::GMonthDay,
            rest,
        ))),
        'Q' => Some(XPath2Item::TypedAtom(XPath2Atom::new(
            XPath2AtomKind::GDay,
            rest,
        ))),
        'H' => Some(XPath2Item::TypedAtom(XPath2Atom::new(
            XPath2AtomKind::GMonth,
            rest,
        ))),
        // libleptris 1.10.42+ sends the dual QName carrier
        // "\x03Z<lexical>\x1A<canonical>"; its string value, and what
        // the 1.10.40/41 engine sent alone, is the lexical part.
        'Z' => Some(XPath2Item::TypedAtom(XPath2Atom::new(
            XPath2AtomKind::QName,
            rest.split('\u{1a}').next().unwrap_or(rest),
        ))),
        'X' => Some(XPath2Item::TypedAtom(XPath2Atom::new(
            XPath2AtomKind::HexBinary,
            rest,
        ))),
        'W' => Some(XPath2Item::TypedAtom(XPath2Atom::new(
            XPath2AtomKind::Base64Binary,
            rest,
        ))),
        'U' => Some(XPath2Item::String(rest.to_string())),
        _ => Some(XPath2Item::String(rest.to_string())),
    }
}

fn parse_xpath_number(text: &str) -> Option<f64> {
    let trimmed = text.trim();
    match trimmed {
        "INF" | "+INF" | "Infinity" | "+Infinity" => Some(f64::INFINITY),
        "-INF" | "-Infinity" => Some(f64::NEG_INFINITY),
        "NaN" => Some(f64::NAN),
        _ => trimmed.parse::<f64>().ok(),
    }
}

/// Decodes an engine function-item carrier (`\x03FR` named reference,
/// `\x03FN` inline function / `?`-placeholder partial application,
/// `\x03FP` `fn:partial-apply` or `\x03FB` builtin closure).
fn decode_function_carrier(text: &str) -> Option<XPath2Function> {
    let bytes = text.as_bytes();
    if bytes.len() < 3 || bytes[0] != 0x03 || bytes[1] != b'F' {
        return None;
    }
    let mut function = match bytes[2] {
        b'R' => parse_named_function(text.get(3..)?)?,
        b'N' => parse_inline_function(text.get(3..)?)?,
        b'P' => parse_partial_function(text.get(3..)?)?,
        b'B' => parse_builtin_function(text.get(3..)?)?,
        _ => return None,
    };
    function.raw_carrier = Some(text.to_string());
    Some(function)
}

fn parse_named_function(rest: &str) -> Option<XPath2Function> {
    let (name, arity) = rest.rsplit_once('#')?;
    if name.is_empty() {
        return None;
    }
    let arity = arity.parse::<usize>().ok()?;
    Some(XPath2Function {
        kind: XPath2FunctionKind::Named,
        name: Some(name.to_string()),
        arity,
        params: Vec::new(),
        parameter_types: Vec::new(),
        return_type: None,
        bound_positions: Vec::new(),
        bound_values: Vec::new(),
        raw_carrier: None,
    })
}

fn parse_inline_function(rest: &str) -> Option<XPath2Function> {
    let body = rest.strip_prefix('\u{2}')?;
    let (params_part, _hex_body) = body.split_once('\u{2}')?;
    let (params_part, return_type) = match params_part.split_once('\u{d}') {
        Some((params, return_type)) => (params, Some(return_type.to_string())),
        None => (params_part, None),
    };
    // `function { body }` / `fn { body }` focus function: the engine
    // stamps one implicit `item()*` parameter.
    if params_part == "\u{4}" {
        return Some(XPath2Function {
            kind: XPath2FunctionKind::Inline,
            name: None,
            arity: 1,
            params: Vec::new(),
            parameter_types: Vec::new(),
            return_type,
            bound_positions: Vec::new(),
            bound_values: Vec::new(),
            raw_carrier: None,
        });
    }
    let mut params = Vec::new();
    let mut parameter_types = Vec::new();
    if !params_part.is_empty() {
        for part in params_part.split('\u{1}') {
            let (name, ty) = match part.split_once('\u{b}') {
                Some((name, ty)) => (name.to_string(), Some(ty.to_string())),
                None => (part.to_string(), None),
            };
            params.push(name);
            parameter_types.push(ty);
        }
    }
    let arity = params.len();
    let kind = if !params.is_empty() && params.iter().all(|param| param.starts_with('%')) {
        XPath2FunctionKind::Partial
    } else {
        XPath2FunctionKind::Inline
    };
    Some(XPath2Function {
        kind,
        name: None,
        arity,
        params,
        parameter_types,
        return_type,
        bound_positions: Vec::new(),
        bound_values: Vec::new(),
        raw_carrier: None,
    })
}

fn parse_builtin_function(rest: &str) -> Option<XPath2Function> {
    let (arity, _payload) = rest.split_once(':')?;
    let arity = arity.parse::<usize>().ok()?;
    Some(XPath2Function {
        kind: XPath2FunctionKind::Builtin,
        name: None,
        arity,
        params: Vec::new(),
        parameter_types: Vec::new(),
        return_type: None,
        bound_positions: Vec::new(),
        bound_values: Vec::new(),
        raw_carrier: None,
    })
}

fn parse_partial_function(rest: &str) -> Option<XPath2Function> {
    // \x03FP + "<base_len>:<base><nbind>:" + per binding
    // "<pos>:<vlen>:<vbytes>".
    let (base_len_str, after_len) = rest.split_once(':')?;
    let base_len = base_len_str.parse::<usize>().ok()?;
    let base = after_len.get(..base_len)?;
    let after_base = &after_len[base_len..];
    let (bind_count_str, mut bindings) = after_base.split_once(':')?;
    let bind_count = bind_count_str.parse::<usize>().ok()?;
    let mut bound_positions = Vec::new();
    let mut bound_values = Vec::new();
    for _ in 0..bind_count {
        let (pos_str, after_pos) = bindings.split_once(':')?;
        let pos = pos_str.parse::<usize>().ok()?;
        let (len_str, after_len_str) = after_pos.split_once(':')?;
        let len = len_str.parse::<usize>().ok()?;
        if after_len_str.len() < len || !after_len_str.is_char_boundary(len) {
            return None;
        }
        bound_positions.push(pos);
        bound_values.push(bound_value_lexical(&after_len_str[..len]));
        bindings = &after_len_str[len..];
    }
    let base_function = decode_function_carrier(base);
    let base_arity = base_function.as_ref().map(|f| f.arity).unwrap_or(0);
    let bound_in_range = bound_positions
        .iter()
        .filter(|&&pos| pos >= 1 && pos <= base_arity)
        .count();
    let arity = base_arity.saturating_sub(bound_in_range);
    let (name, params, parameter_types, return_type) = match base_function {
        Some(base) => (
            base.name,
            base.params,
            base.parameter_types,
            base.return_type,
        ),
        None => (None, Vec::new(), Vec::new(), None),
    };
    Some(XPath2Function {
        kind: XPath2FunctionKind::Partial,
        name,
        arity,
        params,
        parameter_types,
        return_type,
        bound_positions,
        bound_values,
        raw_carrier: None,
    })
}

// ============================================================================
// Version enforcement
// ============================================================================

/// Result of the lane's lexical version scan. `type_question` records
/// a `?` occurrence indicator inside a sequence type (e.g.
/// `xs:integer?`): the engine's own lexical grammar gate scans for `?`
/// without sequence-type context and would reject that valid 2.0/3.0
/// occurrence at `LEPTRIS_XPATH_20`/`LEPTRIS_XPATH_30`, so the lane
/// runs such expressions under the full grammar after its own scan
/// has accepted them.
#[derive(Debug, Default, Clone, Copy)]
struct VersionGate {
    type_question: bool,
}

/// Rejects constructs newer than the requested XPath version. The
/// construct levels mirror moxml-ruby's reference parser:
///
/// * 3.0: inline functions, simple map `!`, string concatenation `||`,
///   dynamic function calls, named function references (`name#arity`)
///   and mixed FLWOR clauses;
/// * 3.1: arrow `=>`, lookup `?`, map/array constructors, square
///   array constructors and 4.0 string templates (`` `...` ``).
///
/// The engine versioned entry point (`LEPTRIS_XPATH_20` /
/// `LEPTRIS_XPATH_30` / `LEPTRIS_XPATH_31`, libleptris 1.10.45 /
/// leptris#2767) enforces the same lexical levels; this scanner runs
/// first to produce the construct-level diagnostics and to cover the
/// engine's lexical-gate gaps (mixed FLWOR clauses, `map:`/`array:`
/// runtime calls and the sequence-type `?` occurrence).
fn validate_version(expression: &str, version: XPathVersion) -> Result<VersionGate> {
    if version >= XPathVersion::V31 {
        return Ok(VersionGate::default());
    }
    let tokens = tokenize_xpath(expression);
    let mut gate = VersionGate::default();
    let mut expect_primary = true;
    let mut in_type = false;
    let mut type_paren_depth = 0usize;
    let mut type_single = false;
    let mut grouping_depth = 0usize;
    let mut flwor_clauses: Vec<usize> = vec![0];

    for (index, token) in tokens.iter().enumerate() {
        let prev = index.checked_sub(1).map(|i| &tokens[i]);
        let next = tokens.get(index + 1);

        // 4.0 string templates: the engine rejects a backtick outside
        // literals/comments below the full grammar.
        if token.kind == TokenKind::OtherOp && token.text == "`" {
            return Err(Error::XPath(
                "String templates require XPath 3.1 (4.0 string templates are rejected below the full grammar)"
                    .into(),
            ));
        }

        match token.kind {
            TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => {
                grouping_depth += 1;
                flwor_clauses.resize(grouping_depth + 1, 0);
            }
            TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                grouping_depth = grouping_depth.saturating_sub(1);
            }
            _ => {}
        }

        let mut inside_type = in_type;
        if in_type {
            match token.kind {
                TokenKind::LParen => {
                    type_paren_depth += 1;
                    continue;
                }
                TokenKind::RParen if type_paren_depth > 0 => {
                    type_paren_depth -= 1;
                    continue;
                }
                TokenKind::RParen => {}
                TokenKind::LBrace => {}
                TokenKind::Comma if type_paren_depth > 0 => continue,
                TokenKind::Comma => {}
                TokenKind::Name
                    if type_paren_depth == 0 && is_type_boundary_keyword(token.text) => {}
                TokenKind::Name | TokenKind::QName => continue,
                TokenKind::Question => {
                    gate.type_question = true;
                    continue;
                }
                TokenKind::Plus | TokenKind::Star if !type_single => continue,
                _ => {}
            }
            in_type = false;
            inside_type = false;
            type_single = false;
            expect_primary = false;
        }

        if !inside_type {
            match token.kind {
                TokenKind::Arrow if version < XPathVersion::V31 => {
                    return Err(Error::XPath("The arrow operator requires XPath 3.1".into()));
                }
                TokenKind::Question if version < XPathVersion::V31 => {
                    return Err(Error::XPath("Lookup expressions require XPath 3.1".into()));
                }
                TokenKind::LBracket if expect_primary && version < XPathVersion::V31 => {
                    return Err(Error::XPath(
                        "Square array constructors require XPath 3.1".into(),
                    ));
                }
                TokenKind::Bang if version < XPathVersion::V30 => {
                    return Err(Error::XPath(
                        "The simple map operator requires XPath 3.0".into(),
                    ));
                }
                TokenKind::PipePipe if version < XPathVersion::V30 => {
                    return Err(Error::XPath("The '||' operator requires XPath 3.0".into()));
                }
                TokenKind::Hash if version < XPathVersion::V30 => {
                    return Err(Error::XPath(
                        "Named function references require XPath 3.0".into(),
                    ));
                }
                _ => {}
            }

            if version < XPathVersion::V31
                && token.kind == TokenKind::Name
                && (token.text == "map" || token.text == "array")
                && matches!(next.map(|token| token.kind), Some(TokenKind::LBrace))
                && !after_path_separator(prev)
            {
                let operator = if token.text == "map" {
                    "Map constructors"
                } else {
                    "Array constructors"
                };
                return Err(Error::XPath(format!("{operator} require XPath 3.1")));
            }

            if version < XPathVersion::V30
                && token.kind == TokenKind::Name
                && (token.text == "function" || token.text == "fn")
                && matches!(
                    next.map(|token| token.kind),
                    Some(TokenKind::LParen) | Some(TokenKind::LBrace)
                )
                && !after_path_separator(prev)
            {
                return Err(Error::XPath("Inline functions require XPath 3.0".into()));
            }

            if version < XPathVersion::V30
                && token.kind == TokenKind::LParen
                && !expect_primary
                && !matches!(
                    prev.map(|token| token.kind),
                    Some(TokenKind::Name) | Some(TokenKind::QName)
                )
            {
                return Err(Error::XPath(
                    "Dynamic function calls require XPath 3.0".into(),
                ));
            }

            if token.kind == TokenKind::Name
                && (token.text == "for" || token.text == "let")
                && matches!(next.map(|token| token.kind), Some(TokenKind::Variable))
            {
                if let Some(count) = flwor_clauses.get_mut(grouping_depth) {
                    *count += 1;
                    if *count > 1 && version < XPathVersion::V30 {
                        return Err(Error::XPath("Mixed FLWOR clauses require XPath 3.0".into()));
                    }
                }
            }
            if token.kind == TokenKind::Name && token.text == "return" {
                if let Some(count) = flwor_clauses.get_mut(grouping_depth) {
                    *count = 0;
                }
            }
        }

        // Enter a sequence-type context after `as` / `instance of`
        // (a type ends at the next operator, keyword, comma or closing
        // delimiter; `?`/`*`/`+` there are occurrence indicators, not
        // lookups or operators).
        if !inside_type && token.kind == TokenKind::Name {
            let enters_type = token.text == "as"
                && next.map(|token| token.kind) != Some(TokenKind::LParen)
                && matches!(
                    prev.map(|token| (token.kind, token.text)),
                    Some((TokenKind::Variable, _))
                        | Some((TokenKind::RParen, _))
                        | Some((TokenKind::Name, "cast" | "castable" | "treat"))
                );
            let enters_type_of = token.text == "of"
                && matches!(
                    prev.map(|token| (token.kind, token.text)),
                    Some((TokenKind::Name, "instance"))
                );
            if enters_type || enters_type_of {
                in_type = true;
                type_paren_depth = 0;
                type_single = token.text == "as"
                    && matches!(
                        prev.map(|token| token.text),
                        Some("cast") | Some("castable")
                    );
            }
        }

        if !inside_type {
            match token.kind {
                TokenKind::Name => {
                    if after_path_separator(prev)
                        || matches!(next.map(|token| token.kind), Some(TokenKind::ColonColon))
                    {
                        expect_primary = false;
                    } else if is_operator_keyword(token.text) {
                        // A keyword is an operator only in operator
                        // position, except for expression-leading
                        // keywords (`for $x`, `if (`) and the second
                        // word of `instance of` / `cast as`.
                        let prefix_keyword = match token.text {
                            "if" => {
                                matches!(next.map(|token| token.kind), Some(TokenKind::LParen))
                            }
                            "for" | "let" | "some" | "every" => {
                                matches!(next.map(|token| token.kind), Some(TokenKind::Variable))
                            }
                            _ => false,
                        };
                        let after_type_intro = matches!(
                            prev.map(|token| (token.kind, token.text)),
                            Some((TokenKind::Name, "instance" | "cast" | "castable" | "treat"))
                        );
                        expect_primary = !expect_primary || prefix_keyword || after_type_intro;
                    } else {
                        expect_primary = false;
                    }
                }
                TokenKind::QName
                | TokenKind::Variable
                | TokenKind::Number
                | TokenKind::String
                | TokenKind::RParen
                | TokenKind::RBracket
                | TokenKind::RBrace
                | TokenKind::Dot
                | TokenKind::DotDot => expect_primary = false,
                TokenKind::Star => expect_primary = !expect_primary,
                TokenKind::LParen
                | TokenKind::LBracket
                | TokenKind::LBrace
                | TokenKind::Comma
                | TokenKind::Colon
                | TokenKind::ColonColon
                | TokenKind::At
                | TokenKind::Question
                | TokenKind::Bang
                | TokenKind::PipePipe
                | TokenKind::Arrow
                | TokenKind::Hash
                | TokenKind::Slash
                | TokenKind::DoubleSlash
                | TokenKind::Plus
                | TokenKind::OtherOp => expect_primary = true,
            }
        }
    }
    Ok(gate)
}

fn after_path_separator(prev: Option<&Token<'_>>) -> bool {
    matches!(
        prev.map(|token| token.kind),
        Some(TokenKind::Slash | TokenKind::DoubleSlash | TokenKind::At | TokenKind::ColonColon)
    )
}

fn is_operator_keyword(name: &str) -> bool {
    matches!(
        name,
        "and"
            | "or"
            | "eq"
            | "ne"
            | "lt"
            | "le"
            | "gt"
            | "ge"
            | "is"
            | "to"
            | "div"
            | "idiv"
            | "mod"
            | "union"
            | "intersect"
            | "except"
            | "for"
            | "let"
            | "some"
            | "every"
            | "if"
            | "then"
            | "else"
            | "in"
            | "return"
            | "satisfies"
            | "as"
            | "of"
            | "cast"
            | "castable"
            | "treat"
            | "instance"
            | "at"
            | "case"
            | "when"
            | "default"
            | "where"
    )
}

fn is_type_boundary_keyword(name: &str) -> bool {
    matches!(
        name,
        "and"
            | "or"
            | "eq"
            | "ne"
            | "lt"
            | "le"
            | "gt"
            | "ge"
            | "is"
            | "to"
            | "div"
            | "idiv"
            | "mod"
            | "union"
            | "intersect"
            | "except"
            | "instance"
            | "cast"
            | "castable"
            | "treat"
            | "in"
            | "return"
            | "then"
            | "else"
            | "satisfies"
            | "when"
            | "case"
            | "where"
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenKind {
    Name,
    QName,
    Variable,
    Number,
    String,
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Colon,
    ColonColon,
    Comma,
    Question,
    Bang,
    PipePipe,
    Arrow,
    Hash,
    Star,
    Slash,
    DoubleSlash,
    Dot,
    DotDot,
    At,
    Plus,
    OtherOp,
}

#[derive(Debug, Clone)]
struct Token<'a> {
    kind: TokenKind,
    text: &'a str,
}

fn is_name_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_' || byte >= 0x80
}

fn is_name_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | 0xb7) || byte >= 0x80
}

fn tokenize_xpath(expression: &str) -> Vec<Token<'_>> {
    let bytes = expression.as_bytes();
    let mut tokens = Vec::new();
    let mut index = 0usize;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte.is_ascii_whitespace() {
            index += 1;
            continue;
        }
        // Nested XPath comment `(: ... :)`.
        if byte == b'(' && index + 1 < bytes.len() && bytes[index + 1] == b':' {
            let mut depth = 1usize;
            index += 2;
            while index < bytes.len() && depth > 0 {
                if bytes[index] == b'(' && index + 1 < bytes.len() && bytes[index + 1] == b':' {
                    depth += 1;
                    index += 2;
                } else if bytes[index] == b':'
                    && index + 1 < bytes.len()
                    && bytes[index + 1] == b')'
                {
                    depth -= 1;
                    index += 2;
                } else {
                    index += 1;
                }
            }
            continue;
        }
        if byte == b'\'' || byte == b'"' {
            let start = index;
            let quote = byte;
            index += 1;
            while index < bytes.len() {
                if bytes[index] == quote {
                    if index + 1 < bytes.len() && bytes[index + 1] == quote {
                        index += 2;
                        continue;
                    }
                    index += 1;
                    break;
                }
                index += 1;
            }
            tokens.push(Token {
                kind: TokenKind::String,
                text: &expression[start..index],
            });
            continue;
        }
        if byte == b'$' {
            let start = index;
            index += 1;
            while index < bytes.len() && is_name_char(bytes[index]) {
                index += 1;
            }
            if index + 1 < bytes.len()
                && bytes[index] == b':'
                && bytes[index + 1] != b':'
                && is_name_start(bytes[index + 1])
            {
                index += 1;
                while index < bytes.len() && is_name_char(bytes[index]) {
                    index += 1;
                }
            }
            tokens.push(Token {
                kind: TokenKind::Variable,
                text: &expression[start..index],
            });
            continue;
        }
        if byte.is_ascii_digit()
            || (byte == b'.' && index + 1 < bytes.len() && bytes[index + 1].is_ascii_digit())
        {
            let start = index;
            if byte == b'.' {
                index += 1;
            }
            while index < bytes.len() && bytes[index].is_ascii_digit() {
                index += 1;
            }
            if index < bytes.len()
                && bytes[index] == b'.'
                && !(index + 1 < bytes.len() && bytes[index + 1] == b'.')
            {
                index += 1;
                while index < bytes.len() && bytes[index].is_ascii_digit() {
                    index += 1;
                }
            }
            if index < bytes.len() && (bytes[index] == b'e' || bytes[index] == b'E') {
                let mut probe = index + 1;
                if probe < bytes.len() && (bytes[probe] == b'+' || bytes[probe] == b'-') {
                    probe += 1;
                }
                if probe < bytes.len() && bytes[probe].is_ascii_digit() {
                    while probe < bytes.len() && bytes[probe].is_ascii_digit() {
                        probe += 1;
                    }
                    index = probe;
                }
            }
            tokens.push(Token {
                kind: TokenKind::Number,
                text: &expression[start..index],
            });
            continue;
        }
        if byte == b'Q' && index + 1 < bytes.len() && bytes[index + 1] == b'{' {
            let start = index;
            index += 2;
            while index < bytes.len() && bytes[index] != b'}' {
                index += 1;
            }
            if index < bytes.len() {
                index += 1;
            }
            while index < bytes.len() && is_name_char(bytes[index]) {
                index += 1;
            }
            tokens.push(Token {
                kind: TokenKind::QName,
                text: &expression[start..index],
            });
            continue;
        }
        if is_name_start(byte) {
            let start = index;
            index += 1;
            while index < bytes.len() && is_name_char(bytes[index]) {
                index += 1;
            }
            let mut kind = TokenKind::Name;
            if index + 1 < bytes.len()
                && bytes[index] == b':'
                && bytes[index + 1] != b':'
                && is_name_start(bytes[index + 1])
            {
                kind = TokenKind::QName;
                index += 1;
                while index < bytes.len() && is_name_char(bytes[index]) {
                    index += 1;
                }
            }
            tokens.push(Token {
                kind,
                text: &expression[start..index],
            });
            continue;
        }
        let next = if index + 1 < bytes.len() {
            Some(bytes[index + 1])
        } else {
            None
        };
        let (kind, len) = match (byte, next) {
            (b'=', Some(b'>')) => (TokenKind::Arrow, 2),
            (b':', Some(b':')) => (TokenKind::ColonColon, 2),
            (b'|', Some(b'|')) => (TokenKind::PipePipe, 2),
            (b'/', Some(b'/')) => (TokenKind::DoubleSlash, 2),
            (b'.', Some(b'.')) => (TokenKind::DotDot, 2),
            (b'!', Some(b'='))
            | (b'<', Some(b'='))
            | (b'>', Some(b'='))
            | (b'<', Some(b'<'))
            | (b'>', Some(b'>'))
            | (b':', Some(b'=')) => (TokenKind::OtherOp, 2),
            _ => match byte {
                b'(' => (TokenKind::LParen, 1),
                b')' => (TokenKind::RParen, 1),
                b'[' => (TokenKind::LBracket, 1),
                b']' => (TokenKind::RBracket, 1),
                b'{' => (TokenKind::LBrace, 1),
                b'}' => (TokenKind::RBrace, 1),
                b',' => (TokenKind::Comma, 1),
                b'?' => (TokenKind::Question, 1),
                b'!' => (TokenKind::Bang, 1),
                b'#' => (TokenKind::Hash, 1),
                b'*' => (TokenKind::Star, 1),
                b'/' => (TokenKind::Slash, 1),
                b'.' => (TokenKind::Dot, 1),
                b'@' => (TokenKind::At, 1),
                b'+' => (TokenKind::Plus, 1),
                b':' => (TokenKind::Colon, 1),
                _ => (TokenKind::OtherOp, 1),
            },
        };
        tokens.push(Token {
            kind,
            text: &expression[index..index + len],
        });
        index += len;
    }
    tokens
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_parse_and_spelling() {
        assert_eq!(XPathVersion::parse("2.0"), Some(XPathVersion::V20));
        assert_eq!(XPathVersion::parse("3.0"), Some(XPathVersion::V30));
        assert_eq!(XPathVersion::parse("3.1"), Some(XPathVersion::V31));
        assert_eq!(XPathVersion::parse("4.0"), None);
        assert_eq!(XPathVersion::V20.as_str(), "2.0");
        assert_eq!(DEFAULT_VERSION.as_str(), "3.1");
    }

    #[test]
    fn decodes_flat_and_nested_carriers() {
        // map { 'a': 1, 'b': 'x' }
        let map = "\u{3}MAP\u{2}a\u{1}\u{3}N1\u{2}b\u{1}x";
        assert_eq!(
            decode_carrier(map),
            Some(XPath2Item::Map(vec![
                ("a".into(), XPath2Item::Number(1.0)),
                ("b".into(), XPath2Item::String("x".into())),
            ]))
        );
        // map { 'a': map { 'b': 'c' } }
        let nested = "\u{3}MAP\u{2}a\u{1}\u{3}MAP\u{e}0b\u{e}1c";
        assert_eq!(
            decode_carrier(nested),
            Some(XPath2Item::Map(vec![(
                "a".into(),
                XPath2Item::Map(vec![("b".into(), XPath2Item::String("c".into()))])
            )]))
        );
        // array { 1, 2 }
        let array = "\u{3}LST\u{2}1\u{1}\u{3}N1\u{2}2\u{1}\u{3}N2";
        assert_eq!(
            decode_carrier(array),
            Some(XPath2Item::Array(vec![
                XPath2Item::Number(1.0),
                XPath2Item::Number(2.0),
            ]))
        );
    }

    #[test]
    fn decodes_sequence_valued_entries_and_typed_markers() {
        // map { 'a': () }
        assert_eq!(
            decode_carrier("\u{3}MAP\u{2}a\u{1}\u{5}"),
            Some(XPath2Item::Map(vec![(
                "a".into(),
                XPath2Item::Sequence(vec![])
            )]))
        );
        // map { 'a': (1, 'x') }
        let seq = "\u{3}MAP\u{2}a\u{1}\u{5}\u{b}1\u{c}\u{3}N1\u{b}2\u{c}x";
        assert_eq!(
            decode_carrier(seq),
            Some(XPath2Item::Map(vec![(
                "a".into(),
                XPath2Item::Sequence(vec![
                    XPath2Item::Number(1.0),
                    XPath2Item::String("x".into()),
                ])
            )]))
        );
        // array member holding a sequence: [ (1, 2), 3 ]
        let array =
            "\u{3}LST\u{2}1\u{1}\u{5}\u{b}1\u{c}\u{3}N1\u{b}2\u{c}\u{3}N2\u{2}2\u{1}\u{3}N3";
        assert_eq!(
            decode_carrier(array),
            Some(XPath2Item::Array(vec![
                XPath2Item::Sequence(vec![XPath2Item::Number(1.0), XPath2Item::Number(2.0),]),
                XPath2Item::Number(3.0),
            ]))
        );
        assert_eq!(
            decode_typed_marker("\u{3}E2020-01-02"),
            Some(XPath2Item::TypedAtom(XPath2Atom::new(
                XPath2AtomKind::Date,
                "2020-01-02"
            )))
        );
        assert_eq!(
            decode_typed_marker("\u{3}dP1DT2H"),
            Some(XPath2Item::TypedAtom(XPath2Atom::new(
                XPath2AtomKind::Duration,
                "P1DT2H"
            )))
        );
        assert_eq!(
            decode_typed_marker("\u{3}Zx:y"),
            Some(XPath2Item::TypedAtom(XPath2Atom::new(
                XPath2AtomKind::QName,
                "x:y"
            )))
        );
        assert_eq!(
            decode_typed_marker("\u{3}OINF"),
            Some(XPath2Item::Number(f64::INFINITY))
        );
    }

    #[test]
    fn decodes_function_carriers() {
        let named = decode_function_carrier("\u{3}FRupper-case#1").unwrap();
        assert_eq!(named.kind(), XPath2FunctionKind::Named);
        assert_eq!(named.name(), Some("upper-case"));
        assert_eq!(named.arity(), 1);
        assert_eq!(named.to_string(), "upper-case#1");

        let inline = decode_function_carrier(
            "\u{3}FN\u{2}x\u{1}y\u{b}xs:integer\u{d}xs:integer\u{2}deadbeef",
        )
        .unwrap();
        assert_eq!(inline.kind(), XPath2FunctionKind::Inline);
        assert_eq!(inline.params(), ["x", "y"]);
        assert_eq!(
            inline.parameter_types(),
            [None, Some("xs:integer".to_string())]
        );
        assert_eq!(inline.return_type(), Some("xs:integer"));
        assert_eq!(inline.arity(), 2);
        assert_eq!(inline.to_string(), "function(x, y)");

        let partial = decode_function_carrier("\u{3}FN\u{2}%1\u{2}deadbeef").unwrap();
        assert_eq!(partial.kind(), XPath2FunctionKind::Partial);
        assert_eq!(partial.params(), ["%1"]);
        assert_eq!(partial.arity(), 1);

        let builtin = decode_function_carrier("\u{3}FB2:payload").unwrap();
        assert_eq!(builtin.kind(), XPath2FunctionKind::Builtin);
        assert_eq!(builtin.arity(), 2);
    }

    #[test]
    fn version_gate_accepts_xpath_2_constructs_at_v20() {
        for expression in [
            "1 to 3",
            "for $x in 1 to 2 return $x",
            "let $x := 1 return $x",
            "let $x := 1, $y := 2 return $x + $y",
            "if (count(//a) = 3) then 'yes' else 'no'",
            "every $a in //a satisfies exists($a/@id)",
            "count(//a[@n eq '20'])",
            "count(//a[@n = 20])",
            "(//a)[1] << (//a)[2]",
            "//a[1]",
            "//a instance of element()+",
            "//a instance of xs:integer?",
            "1 instance of xs:integer?",
            "'x' castable as xs:integer",
            "'42' cast as xs:integer?",
            "1 + 2 * 3",
            "5 idiv 2",
            "1 != 2",
            "//a != //b",
        ] {
            validate_version(expression, XPathVersion::V20)
                .unwrap_or_else(|e| panic!("{expression}: {e}"));
        }
    }

    #[test]
    fn version_gate_rejects_newer_constructs() {
        for (expression, version, needle) in [
            ("1 ! (. + 1)", XPathVersion::V20, "XPath 3.0"),
            ("'a' || 'b'", XPathVersion::V20, "XPath 3.0"),
            ("function($x) { $x }", XPathVersion::V20, "XPath 3.0"),
            (
                "let $f := function($x) { $x } return $f(1)",
                XPathVersion::V20,
                "XPath 3.0",
            ),
            ("$f(1)", XPathVersion::V20, "XPath 3.0"),
            (
                "for $x in (1, 2) for $y in (3, 4) return $x + $y",
                XPathVersion::V20,
                "XPath 3.0",
            ),
            (
                "let $x := 1 for $y in (2) return $x + $y",
                XPathVersion::V20,
                "XPath 3.0",
            ),
            ("upper-case#1", XPathVersion::V20, "XPath 3.0"),
            ("map { 'a': 1 }", XPathVersion::V20, "XPath 3.1"),
            ("map { 'a': 1 }", XPathVersion::V30, "XPath 3.1"),
            ("array { 1 }", XPathVersion::V30, "XPath 3.1"),
            ("[1, 2]", XPathVersion::V30, "XPath 3.1"),
            ("'a' => upper-case()", XPathVersion::V30, "XPath 3.1"),
            ("$x?y", XPathVersion::V30, "XPath 3.1"),
            ("map (: c :) { 'a': 1 }", XPathVersion::V30, "XPath 3.1"),
            ("for $x in [1] return $x", XPathVersion::V30, "XPath 3.1"),
        ] {
            let error = validate_version(expression, version)
                .expect_err(&format!("{expression} at {version:?}"));
            assert!(
                matches!(error, Error::XPath(ref message) if message.contains(needle)),
                "{expression} at {version:?}: {error:?}"
            );
        }
    }

    #[test]
    fn version_gate_ignores_strings_and_comments() {
        for expression in [
            "'a => b ! c || d map { e } ?f #1'",
            "\"map { 'a': ?b } => ! || #\"",
            "(: nested (: => ! || map { } ? # :) comment :) 1",
            "'it''s => fine'",
        ] {
            validate_version(expression, XPathVersion::V20)
                .unwrap_or_else(|e| panic!("{expression}: {e}"));
        }
    }

    #[test]
    fn version_gate_allows_xpath_3_constructs_at_v30() {
        for expression in [
            "1 ! (. + 1)",
            "'a' || 'b'",
            "function($x) { $x }",
            "function($x as xs:integer?) as xs:integer? { $x }",
            "let $f := function($x) { $x } return $f(1)",
            "for $x in (1, 2) for $y in (3, 4) return $x + $y",
            "upper-case#1",
            "1 instance of function(xs:integer) as xs:integer?",
            "//in[1]",
            "//map[1]",
            "in[1]",
            "for[1]",
            "if[1]",
            "return[1]",
            "in/a[1]",
        ] {
            validate_version(expression, XPathVersion::V30)
                .unwrap_or_else(|e| panic!("{expression}: {e}"));
        }
    }

    #[test]
    fn version_gate_catches_tricky_cases() {
        assert!(validate_version("(//a instance of element()+)[1]", XPathVersion::V30).is_ok());
        assert!(validate_version("x cast as xs:integer * [1]", XPathVersion::V30).is_err());
        assert!(validate_version("//a[1]", XPathVersion::V20).is_ok());
        assert!(validate_version("(1)[1]", XPathVersion::V20).is_ok());
        assert!(validate_version("if (1) then [2] else [3]", XPathVersion::V30).is_err());
        assert!(validate_version("map {'a': 'b'}", XPathVersion::V31).is_ok());
        for expression in [
            "in[1]",
            "for[1]",
            "if[1]",
            "return[1]",
            "for $x in in[1] return $x",
        ] {
            validate_version(expression, XPathVersion::V20)
                .unwrap_or_else(|e| panic!("{expression}: {e}"));
        }
    }

    #[test]
    fn version_gate_tracks_sequence_type_occurrence_and_string_templates() {
        // The engine's lexical gate rejects any `?` at V20; the lane
        // records the valid type occurrence so it can evaluate under
        // the full grammar after its own scan.
        let gate = validate_version("1 instance of xs:integer?", XPathVersion::V20).unwrap();
        assert!(gate.type_question);
        let gate = validate_version("1 instance of xs:integer", XPathVersion::V20).unwrap();
        assert!(!gate.type_question);
        let gate = validate_version("'a?b'", XPathVersion::V20).unwrap();
        assert!(!gate.type_question);

        // 4.0 string templates are rejected below the full grammar.
        for version in [XPathVersion::V20, XPathVersion::V30] {
            let error = validate_version("`hello`", version).expect_err("string template");
            assert!(
                matches!(error, Error::XPath(ref message) if message.contains("XPath 3.1")),
                "{error:?}"
            );
            // A backtick inside a literal or comment is not a template.
            validate_version("'`not a template`'", version).unwrap();
            validate_version("(: ` :) 1", version).unwrap();
        }
        validate_version("`hello`", XPathVersion::V31).unwrap();
    }

    #[test]
    fn version_selectors_map_to_the_engine_language_constants() {
        assert_eq!(engine_version(XPathVersion::V20), ffi::LEPTRIS_XPATH_20);
        assert_eq!(engine_version(XPathVersion::V30), ffi::LEPTRIS_XPATH_30);
        assert_eq!(engine_version(XPathVersion::V31), ffi::LEPTRIS_XPATH_31);
        assert_ne!(ffi::LEPTRIS_XPATH_20, ffi::LEPTRIS_XPATH_30);
        assert_eq!(ffi::LEPTRIS_XPATH_10, 1);
    }
}
