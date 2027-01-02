//! Custom XPath and XSLT extension functions.
//!
//! An [`ExtensionFunction`] is a named, string-valued callback the
//! engine can invoke from an XPath expression — in `xsl:value-of`,
//! `xsl:if/@test`, attribute value templates, predicates, or a plain
//! `Document::xpath_with_functions` query. Arguments arrive as strings
//! (XPath node-sets are flattened to their string value; numbers and
//! booleans are stringified) and the callback returns a string.
//!
//! [`TypedExtensionFunction`] wraps the engine's richer transform-scoped
//! `leptris_xslt_register_function_ex` face for XSLT transforms: typed
//! arguments ([`FunctionArgKind`], node handles via [`FunctionNode`],
//! sequence counts/items), focus and `current()` nodes, namespace URI
//! resolution, per-transform state, typed returns ([`FunctionValue`]:
//! string, number, boolean, node-set or empty) and `xsl:try`-catchable
//! errors ([`ExtensionError::with_code`], default `FOER0000`). Typed
//! functions are registered on the compiled stylesheet handle for one
//! transform and removed when it ends.
//!
//! Registrations are scoped to one evaluation or one transform: they
//! are installed on the engine document that backs that call and are
//! released when it is dropped, so a registration never outlives the
//! call that made it and never leaks into another transform or
//! document.
//!
//! ```
//! use moxml::extension::{Arity, ExtensionFunction, ExtensionFunctions};
//!
//! let functions = ExtensionFunctions::new().with(
//!     ExtensionFunction::new("shout", |args: &[String]| {
//!         Ok(args.first().map(|s| s.to_uppercase()).unwrap_or_default())
//!     })
//!     .with_arity(Arity::exact(1)),
//! );
//! assert_eq!(functions.len(), 1);
//! ```
//!
//! # Safety and error contract
//!
//! * **Panic containment.** A callback panic is caught at the FFI
//!   boundary; it surfaces as a transform/evaluation error naming the
//!   function and never unwinds into the C engine.
//! * **Arity validation.** The declared [`Arity`] is enforced before the
//!   callback runs; a mismatch is an error, not a silent empty string.
//! * **Error propagation.** An `Err` returned by the callback is kept
//!   and returned as the transform/evaluation error.
//! * **Deterministic names.** Names must be an XML NCName (or
//!   `prefix:local` QName), are unique within one registration set (a
//!   later insert of the same name replaces the earlier one), and may
//!   not shadow a standard XPath 1.0 function.
//!
//! The public surface of this module contains no `unsafe`.

#![cfg(not(target_arch = "wasm32"))]

use std::ffi::{CStr, CString};
use std::fmt;
use std::marker::PhantomData;
use std::os::raw::{c_char, c_int, c_void};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::sync::{Arc, Mutex};

use crate::leptris_ffi as ffi;

/// The largest argument count the engine passes to a custom function:
/// the C registration face fixes the engine-side arity range at 0-32.
pub const MAX_EXTENSION_FUNCTION_ARITY: usize = 32;

extern "C" {
    /// The engine frees the callback's returned `char*` with libc
    /// `free`, so the trampoline allocates it with the matching libc
    /// `malloc` (not Rust's global allocator).
    fn malloc(size: usize) -> *mut c_void;
}

/// A failure raised by an extension function declaration or callback.
///
/// A typed XSLT extension callback may attach an XPath/XSLT error code
/// (for example `FOER0000` or `XPTY0004`) with
/// [`ExtensionError::with_code`]; the engine records it on the XPath
/// error channel so `xsl:try`/`xsl:catch` can catch the failure. An
/// error without a code is reported as `FOER0000`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionError {
    message: String,
    code: Option<String>,
}

impl ExtensionError {
    /// Creates an error with the given message and no explicit code.
    pub fn new(message: impl Into<String>) -> Self {
        ExtensionError {
            message: message.into(),
            code: None,
        }
    }

    /// Creates an error carrying an XPath/XSLT error code (e.g.
    /// `FOER0000`) and a message. An empty code is treated as no code.
    pub fn with_code(code: impl Into<String>, message: impl Into<String>) -> Self {
        let code = code.into();
        ExtensionError {
            message: message.into(),
            code: if code.is_empty() { None } else { Some(code) },
        }
    }

    /// The error message.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// The explicit XPath/XSLT error code, if one was attached.
    pub fn code(&self) -> Option<&str> {
        self.code.as_deref()
    }

    fn into_message(self) -> String {
        self.message
    }
}

impl fmt::Display for ExtensionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ExtensionError {}

impl From<String> for ExtensionError {
    fn from(message: String) -> Self {
        ExtensionError::new(message)
    }
}

impl From<&str> for ExtensionError {
    fn from(message: &str) -> Self {
        ExtensionError::new(message)
    }
}

/// The number of arguments an extension function accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Arity {
    /// Exactly this many arguments.
    Exact(usize),
    /// Between `min` and `max` arguments, inclusive.
    Range {
        /// Smallest accepted argument count.
        min: usize,
        /// Largest accepted argument count.
        max: usize,
    },
    /// Any argument count the engine can pass (0 through
    /// [`MAX_EXTENSION_FUNCTION_ARITY`]).
    #[default]
    Any,
}

impl Arity {
    /// Exactly `n` arguments.
    pub fn exact(n: usize) -> Self {
        Arity::Exact(n)
    }

    /// Between `min` and `max` arguments, inclusive.
    pub fn range(min: usize, max: usize) -> Self {
        Arity::Range { min, max }
    }

    /// Any argument count (0-32).
    pub fn any() -> Self {
        Arity::Any
    }

    /// Whether `count` arguments satisfy this arity.
    pub fn accepts(&self, count: usize) -> bool {
        match *self {
            Arity::Exact(n) => count == n,
            Arity::Range { min, max } => count >= min && count <= max,
            Arity::Any => count <= MAX_EXTENSION_FUNCTION_ARITY,
        }
    }

    /// Checks the declaration itself: bounds must be ordered and within
    /// the engine's 0-32 argument range.
    pub fn validate(&self) -> Result<(), ExtensionError> {
        match *self {
            Arity::Exact(n) if n > MAX_EXTENSION_FUNCTION_ARITY => Err(ExtensionError::new(
                format!("arity {n} exceeds the engine maximum of {MAX_EXTENSION_FUNCTION_ARITY}"),
            )),
            Arity::Range { min, max } if min > max => Err(ExtensionError::new(format!(
                "arity range {min}..={max} is empty (min > max)"
            ))),
            Arity::Range { max, .. } if max > MAX_EXTENSION_FUNCTION_ARITY => {
                Err(ExtensionError::new(format!(
                    "arity {max} exceeds the engine maximum of {MAX_EXTENSION_FUNCTION_ARITY}"
                )))
            }
            _ => Ok(()),
        }
    }

    /// Human-readable description used in error messages.
    pub fn describe(&self) -> String {
        match *self {
            Arity::Exact(1) => "exactly 1 argument".to_string(),
            Arity::Exact(n) => format!("exactly {n} arguments"),
            Arity::Range { min: 1, max: 1 } => "exactly 1 argument".to_string(),
            Arity::Range { min, max } if min == max => format!("exactly {min} arguments"),
            Arity::Range { min, max } => format!("{min} to {max} arguments"),
            Arity::Any => format!("0 to {MAX_EXTENSION_FUNCTION_ARITY} arguments"),
        }
    }

    /// Validates a call: returns a message describing the mismatch when
    /// `count` arguments are not accepted.
    pub fn check(&self, count: usize) -> Result<(), ExtensionError> {
        if self.accepts(count) {
            return Ok(());
        }
        Err(ExtensionError::new(format!(
            "expects {}, got {count}",
            self.describe()
        )))
    }
}

impl fmt::Display for Arity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.describe())
    }
}

/// The callback type behind an [`ExtensionFunction`].
pub type ExtensionCallback =
    dyn Fn(&[String]) -> Result<String, ExtensionError> + Send + Sync + 'static;

/// A named custom XPath/XSLT extension function.
///
/// Clone is cheap: the callback is shared.
#[derive(Clone)]
pub struct ExtensionFunction {
    name: String,
    arity: Arity,
    callback: Arc<ExtensionCallback>,
}

impl ExtensionFunction {
    /// Declares a function with any arity (0-32). Use
    /// [`ExtensionFunction::with_arity`] to constrain the call.
    pub fn new<F>(name: impl Into<String>, callback: F) -> Self
    where
        F: Fn(&[String]) -> Result<String, ExtensionError> + Send + Sync + 'static,
    {
        ExtensionFunction {
            name: name.into(),
            arity: Arity::Any,
            callback: Arc::new(callback),
        }
    }

    /// Sets the accepted argument count.
    pub fn with_arity(mut self, arity: Arity) -> Self {
        self.arity = arity;
        self
    }

    /// The function name as written in XPath expressions.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The declared arity.
    pub fn arity(&self) -> Arity {
        self.arity
    }

    /// Validates the declaration (name syntax and arity bounds).
    pub fn validate(&self) -> Result<(), ExtensionError> {
        validate_function_name(&self.name)?;
        self.arity.validate()
    }

    /// Calls the function directly: validates arity, contains a panic
    /// as an [`ExtensionError`], and returns the callback result.
    pub fn invoke(&self, args: &[String]) -> Result<String, ExtensionError> {
        self.arity.check(args.len())?;
        let callback: &ExtensionCallback = self.callback.as_ref();
        match catch_unwind(AssertUnwindSafe(|| callback(args))) {
            Ok(result) => result,
            Err(payload) => Err(ExtensionError::new(format!(
                "panicked: {}",
                panic_message(payload.as_ref())
            ))),
        }
    }
}

impl fmt::Debug for ExtensionFunction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtensionFunction")
            .field("name", &self.name)
            .field("arity", &self.arity)
            .finish()
    }
}

/// A set of extension functions for one evaluation or transform.
///
/// Insertion order is preserved; inserting a function with the name of
/// an existing one replaces it in place (the later declaration wins).
#[derive(Debug, Clone, Default)]
pub struct ExtensionFunctions {
    functions: Vec<ExtensionFunction>,
}

impl ExtensionFunctions {
    /// An empty set.
    pub fn new() -> Self {
        ExtensionFunctions {
            functions: Vec::new(),
        }
    }

    /// Inserts `function`, replacing an existing function of the same
    /// name in place.
    pub fn insert(&mut self, function: ExtensionFunction) {
        if let Some(existing) = self
            .functions
            .iter_mut()
            .find(|existing| existing.name() == function.name())
        {
            *existing = function;
        } else {
            self.functions.push(function);
        }
    }

    /// Builder form of [`ExtensionFunctions::insert`].
    pub fn with(mut self, function: ExtensionFunction) -> Self {
        self.insert(function);
        self
    }

    /// The function registered under `name`.
    pub fn get(&self, name: &str) -> Option<&ExtensionFunction> {
        self.functions.iter().find(|f| f.name() == name)
    }

    /// Number of registered functions.
    pub fn len(&self) -> usize {
        self.functions.len()
    }

    /// Whether no functions are registered.
    pub fn is_empty(&self) -> bool {
        self.functions.is_empty()
    }

    /// Iterates in insertion order.
    pub fn iter(&self) -> std::slice::Iter<'_, ExtensionFunction> {
        self.functions.iter()
    }
}

impl FromIterator<ExtensionFunction> for ExtensionFunctions {
    fn from_iter<I: IntoIterator<Item = ExtensionFunction>>(iter: I) -> Self {
        let mut set = ExtensionFunctions::new();
        for function in iter {
            set.insert(function);
        }
        set
    }
}

impl IntoIterator for ExtensionFunctions {
    type Item = ExtensionFunction;
    type IntoIter = std::vec::IntoIter<ExtensionFunction>;

    fn into_iter(self) -> Self::IntoIter {
        self.functions.into_iter()
    }
}

impl<'a> IntoIterator for &'a ExtensionFunctions {
    type Item = &'a ExtensionFunction;
    type IntoIter = std::slice::Iter<'a, ExtensionFunction>;

    fn into_iter(self) -> Self::IntoIter {
        self.functions.iter()
    }
}

fn valid_ncname_start(c: char) -> bool {
    c == '_' || c.is_alphabetic()
}

fn valid_ncname_char(c: char) -> bool {
    c == '_' || c == '-' || c == '.' || c.is_alphanumeric()
}

fn valid_ncname(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if valid_ncname_start(first) => chars.all(valid_ncname_char),
        _ => false,
    }
}

fn validate_function_name(name: &str) -> Result<(), ExtensionError> {
    let valid = match name.split_once(':') {
        Some((prefix, local)) => {
            !local.contains(':') && valid_ncname(prefix) && valid_ncname(local)
        }
        None => valid_ncname(name),
    };
    if valid {
        Ok(())
    } else {
        Err(ExtensionError::new(format!(
            "invalid extension function name `{name}`: must be an XML NCName or `prefix:local` QName"
        )))
    }
}

// ---- Typed XSLT extension functions -----------------------------------
//
// `leptris_xslt_register_function_ex` exposes the richer transform-scoped
// extension surface: typed argument kinds, node-set/sequence arguments,
// focus and `current()` nodes, stylesheet namespace resolution, per-
// transform state, typed returns and `xsl:try`-catchable failures.
//
// These functions live on the compiled stylesheet handle for the duration
// of one transform; the registration guard below removes them when the
// transform returns (or fails).

/// The kind of a typed extension-function argument, as reported by the
/// engine's XPath value conversion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FunctionArgKind {
    /// String or untyped atomic value.
    String,
    /// XPath number (double).
    Number,
    /// XPath boolean.
    Boolean,
    /// XPath node-set.
    NodeSet,
    /// XPath 2.0+/3.1 sequence value.
    Sequence,
    /// Map, array or another opaque carrier.
    Other,
}

/// The kind of a node handle passed to a typed extension function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FunctionNodeKind {
    /// Element node.
    Element,
    /// Attribute node.
    Attribute,
    /// Text node.
    Text,
    /// CDATA section node.
    CData,
    /// Comment node.
    Comment,
    /// Processing-instruction node.
    ProcessingInstruction,
    /// Document node.
    Document,
    /// Document type node.
    DocType,
    /// Any other engine node kind.
    Other,
}

/// A borrowed node handle passed to a typed extension function.
///
/// A `FunctionNode` is created by [`FunctionCall::arg_nodes`],
/// [`FunctionCall::context_node`], [`FunctionCall::current_node`] or
/// [`FunctionCall::arg_node`], and is tied to the callback invocation:
/// it cannot outlive the call (the engine's node pointer is only valid
/// while the transform runs). Pass a node back as a node-set result
/// with [`FunctionValue::nodes`].
#[derive(Clone, Copy)]
pub struct FunctionNode<'a> {
    raw: ffi::LeptrisNodeRef,
    _life: PhantomData<&'a ()>,
}

impl PartialEq for FunctionNode<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl Eq for FunctionNode<'_> {}

impl fmt::Debug for FunctionNode<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FunctionNode")
            .field("kind", &self.kind())
            .field("name", &self.name())
            .finish()
    }
}

impl FunctionNode<'_> {
    fn wrap(raw: ffi::LeptrisNodeRef) -> Option<Self> {
        if raw.is_null() {
            None
        } else {
            Some(FunctionNode {
                raw,
                _life: PhantomData,
            })
        }
    }

    /// The node's kind.
    pub fn kind(&self) -> FunctionNodeKind {
        match unsafe { ffi::leptris_node_get_type(self.raw) } {
            ffi::LEPTRIS_NODE_TYPE_ELEMENT => FunctionNodeKind::Element,
            ffi::LEPTRIS_NODE_TYPE_ATTRIBUTE => FunctionNodeKind::Attribute,
            ffi::LEPTRIS_NODE_TYPE_TEXT => FunctionNodeKind::Text,
            ffi::LEPTRIS_NODE_TYPE_CDATA => FunctionNodeKind::CData,
            ffi::LEPTRIS_NODE_TYPE_COMMENT => FunctionNodeKind::Comment,
            ffi::LEPTRIS_NODE_TYPE_PI => FunctionNodeKind::ProcessingInstruction,
            ffi::LEPTRIS_NODE_TYPE_DOCUMENT => FunctionNodeKind::Document,
            ffi::LEPTRIS_NODE_TYPE_DOCTYPE => FunctionNodeKind::DocType,
            _ => FunctionNodeKind::Other,
        }
    }

    /// The element name, attribute name or processing-instruction
    /// target; `None` for other kinds.
    pub fn name(&self) -> Option<String> {
        let ptr = unsafe {
            match self.kind() {
                FunctionNodeKind::Element => {
                    ffi::leptris_element_name(self.raw as *mut ffi::LeptrisElement)
                }
                FunctionNodeKind::Attribute => {
                    ffi::leptris_attribute_get_name(self.raw as *mut ffi::LeptrisAttribute)
                }
                FunctionNodeKind::ProcessingInstruction => {
                    ffi::leptris_pi_node_get_target(self.raw)
                }
                _ => return None,
            }
        };
        unsafe { ffi::cstr_to_string(ptr) }
    }

    /// The node's string value: an element's text content, a text /
    /// CDATA / comment node's content, a processing instruction's
    /// data, or an attribute's value.
    pub fn text(&self) -> Option<String> {
        let ptr = unsafe {
            match self.kind() {
                FunctionNodeKind::Element => {
                    ffi::leptris_element_text(self.raw as *mut ffi::LeptrisElement)
                }
                FunctionNodeKind::Text => ffi::leptris_text_node_get_content(self.raw),
                FunctionNodeKind::Comment => ffi::leptris_comment_node_get_content(self.raw),
                FunctionNodeKind::CData => ffi::leptris_cdata_node_get_content(self.raw),
                FunctionNodeKind::ProcessingInstruction => ffi::leptris_pi_node_get_data(self.raw),
                FunctionNodeKind::Attribute => {
                    let parent = ffi::leptris_node_parent(self.raw);
                    if parent.is_null() {
                        return None;
                    }
                    ffi::leptris_attribute_get_value(parent, self.raw as *mut ffi::LeptrisAttribute)
                }
                _ => return None,
            }
        };
        unsafe { ffi::cstr_to_string(ptr) }
    }
}

unsafe fn borrowed_cstr<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    CStr::from_ptr(ptr).to_str().ok()
}

/// The per-invocation view handed to a typed extension callback.
///
/// It exposes typed arguments, node handles, the XPath focus, the XSLT
/// `current()` node, and the calling instruction's namespace bindings.
/// A `FunctionCall` is only valid for the duration of the callback; do
/// not retain it (or node handles derived from it) beyond the callback.
pub struct FunctionCall {
    raw: ffi::LeptrisXsltFnCall,
}

impl fmt::Debug for FunctionCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FunctionCall")
            .field("arg_count", &self.arg_count())
            .finish()
    }
}

impl FunctionCall {
    /// Number of arguments passed to the call.
    pub fn arg_count(&self) -> usize {
        unsafe { ffi::leptris_xslt_fn_arg_count(self.raw) }
    }

    /// The kind of argument `index` (`FunctionArgKind::Other` for an
    /// out-of-range index).
    pub fn arg_kind(&self, index: usize) -> FunctionArgKind {
        match unsafe { ffi::leptris_xslt_fn_arg_kind(self.raw, index) } {
            ffi::LEPTRIS_XSLT_FN_ARG_STRING => FunctionArgKind::String,
            ffi::LEPTRIS_XSLT_FN_ARG_NUMBER => FunctionArgKind::Number,
            ffi::LEPTRIS_XSLT_FN_ARG_BOOLEAN => FunctionArgKind::Boolean,
            ffi::LEPTRIS_XSLT_FN_ARG_NODESET => FunctionArgKind::NodeSet,
            ffi::LEPTRIS_XSLT_FN_ARG_SEQUENCE => FunctionArgKind::Sequence,
            _ => FunctionArgKind::Other,
        }
    }

    /// XPath string value of argument `index` (strings are returned
    /// directly; numbers, booleans and node-sets convert per XPath
    /// rules). `None` for an out-of-range index or non-UTF-8 content.
    pub fn arg_string(&self, index: usize) -> Option<&str> {
        unsafe { borrowed_cstr(ffi::leptris_xslt_fn_arg_string(self.raw, index)) }
    }

    /// XPath number value of argument `index`. `None` for an
    /// out-of-range index.
    pub fn arg_number(&self, index: usize) -> Option<f64> {
        let mut value: f64 = 0.0;
        let ok = unsafe { ffi::leptris_xslt_fn_arg_number(self.raw, index, &mut value) };
        if ok != 0 {
            Some(value)
        } else {
            None
        }
    }

    /// XPath boolean value of argument `index`. `None` for an
    /// out-of-range index.
    pub fn arg_boolean(&self, index: usize) -> Option<bool> {
        let mut value: c_int = 0;
        let ok = unsafe { ffi::leptris_xslt_fn_arg_boolean(self.raw, index, &mut value) };
        if ok != 0 {
            Some(value != 0)
        } else {
            None
        }
    }

    /// Atomic type name of argument `index` (e.g. `"xs:untypedAtomic"`,
    /// `"xs:date"`), or `None` when untyped / not applicable.
    pub fn arg_type_name(&self, index: usize) -> Option<&str> {
        unsafe { borrowed_cstr(ffi::leptris_xslt_fn_arg_type_name(self.raw, index)) }
    }

    /// Node count of a node-set argument (0 for any other kind).
    pub fn arg_node_count(&self, index: usize) -> usize {
        unsafe { ffi::leptris_xslt_fn_arg_node_count(self.raw, index) }
    }

    /// Node `node_index` of a node-set argument.
    pub fn arg_node(&self, index: usize, node_index: usize) -> Option<FunctionNode<'_>> {
        let raw = unsafe { ffi::leptris_xslt_fn_arg_node(self.raw, index, node_index) };
        FunctionNode::wrap(raw)
    }

    /// Every node of a node-set argument (empty for other kinds).
    pub fn arg_nodes(&self, index: usize) -> Vec<FunctionNode<'_>> {
        let count = self.arg_node_count(index);
        let mut nodes = Vec::with_capacity(count);
        for node_index in 0..count {
            if let Some(node) = self.arg_node(index, node_index) {
                nodes.push(node);
            }
        }
        nodes
    }

    /// Item count of argument `index`: 1 for an atomic scalar, the
    /// node count for a node-set, the member count for a sequence, 0
    /// for an empty value.
    pub fn arg_item_count(&self, index: usize) -> usize {
        unsafe { ffi::leptris_xslt_fn_arg_item_count(self.raw, index) }
    }

    /// String value of item `item_index` of argument `index`.
    pub fn arg_item_string(&self, index: usize, item_index: usize) -> Option<&str> {
        unsafe {
            borrowed_cstr(ffi::leptris_xslt_fn_arg_item_string(
                self.raw, index, item_index,
            ))
        }
    }

    /// The XPath focus's context item (a source or result node handle);
    /// `None` when the focus item is not a node or there is no context.
    pub fn context_node(&self) -> Option<FunctionNode<'_>> {
        FunctionNode::wrap(unsafe { ffi::leptris_xslt_fn_context_node(self.raw) })
    }

    /// The XSLT `current()` node of the template or `xsl:for-each` in
    /// flight (`None` outside one).
    pub fn current_node(&self) -> Option<FunctionNode<'_>> {
        FunctionNode::wrap(unsafe { ffi::leptris_xslt_fn_current_node(self.raw) })
    }

    /// XPath focus position (1-based) of the call site.
    pub fn context_position(&self) -> f64 {
        unsafe { ffi::leptris_xslt_fn_context_position(self.raw) }
    }

    /// XPath focus size at the call site.
    pub fn context_size(&self) -> f64 {
        unsafe { ffi::leptris_xslt_fn_context_size(self.raw) }
    }

    /// Resolve a namespace prefix in the calling instruction's in-scope
    /// stylesheet bindings (then the pre-bound `fn`/`xs`/`math`/`map`/
    /// `array`/`err` prefixes, then the context node's in-scope
    /// declarations). An empty prefix resolves the default namespace;
    /// `None` when unbound.
    pub fn namespace_uri(&self, prefix: &str) -> Option<&str> {
        let c_prefix = CString::new(prefix).ok()?;
        unsafe {
            borrowed_cstr(ffi::leptris_xslt_fn_namespace_uri(
                self.raw,
                c_prefix.as_ptr(),
            ))
        }
    }
}

/// The result of a typed XSLT extension function.
///
/// `Nodes` carries borrowed handles from the call (arguments, context
/// item or `current()` node); the engine copies the pointer array
/// before the callback returns. `Empty` yields the empty string.
#[derive(Debug, Clone, PartialEq)]
pub enum FunctionValue<'a> {
    /// No result set: the engine answers an empty string.
    Empty,
    /// String result.
    String(String),
    /// XPath number result.
    Number(f64),
    /// XPath boolean result.
    Boolean(bool),
    /// Node-set result.
    Nodes(Vec<FunctionNode<'a>>),
}

impl<'a> FunctionValue<'a> {
    /// A string result.
    pub fn string<S: Into<String>>(value: S) -> Self {
        FunctionValue::String(value.into())
    }

    /// A number result.
    pub fn number(value: f64) -> Self {
        FunctionValue::Number(value)
    }

    /// A boolean result.
    pub fn boolean(value: bool) -> Self {
        FunctionValue::Boolean(value)
    }

    /// A node-set result.
    pub fn nodes(nodes: Vec<FunctionNode<'a>>) -> Self {
        FunctionValue::Nodes(nodes)
    }

    /// The empty result (empty string).
    pub fn empty() -> Self {
        FunctionValue::Empty
    }
}

impl<'a> From<String> for FunctionValue<'a> {
    fn from(value: String) -> Self {
        FunctionValue::String(value)
    }
}

impl<'a> From<&'a str> for FunctionValue<'a> {
    fn from(value: &'a str) -> Self {
        FunctionValue::String(value.to_string())
    }
}

impl<'a> From<f64> for FunctionValue<'a> {
    fn from(value: f64) -> Self {
        FunctionValue::Number(value)
    }
}

impl<'a> From<bool> for FunctionValue<'a> {
    fn from(value: bool) -> Self {
        FunctionValue::Boolean(value)
    }
}

impl<'a> From<()> for FunctionValue<'a> {
    fn from(_: ()) -> Self {
        FunctionValue::Empty
    }
}

/// The callback behind a stateless [`TypedExtensionFunction`].
pub type TypedExtensionCallback = dyn for<'a> Fn(&'a FunctionCall) -> Result<FunctionValue<'a>, ExtensionError>
    + Send
    + Sync
    + 'static;

type StateInit = dyn Fn() -> *mut c_void + Send + Sync + 'static;
type StateFree = dyn Fn(*mut c_void) + Send + Sync + 'static;
type ErasedStatefulCallback = dyn for<'a> Fn(&'a FunctionCall, *mut c_void) -> Result<FunctionValue<'a>, ExtensionError>
    + Send
    + Sync
    + 'static;

struct StatefulAdapter<S, F> {
    callback: F,
    _state: PhantomData<fn() -> S>,
}

impl<S: 'static, F> StatefulAdapter<S, F>
where
    F: for<'a> Fn(&'a FunctionCall, &mut S) -> Result<FunctionValue<'a>, ExtensionError>
        + Send
        + Sync,
{
    fn call<'a>(
        &self,
        call: &'a FunctionCall,
        state: *mut c_void,
    ) -> Result<FunctionValue<'a>, ExtensionError> {
        if state.is_null() {
            return Err(ExtensionError::new("extension function state unavailable"));
        }
        let state = unsafe { &mut *(state as *mut S) };
        (self.callback)(call, state)
    }
}

fn erase_stateful_callback<S, F>(adapter: StatefulAdapter<S, F>) -> Arc<ErasedStatefulCallback>
where
    S: 'static,
    F: for<'a> Fn(&'a FunctionCall, &mut S) -> Result<FunctionValue<'a>, ExtensionError>
        + Send
        + Sync
        + 'static,
{
    Arc::new(move |call, state| adapter.call(call, state))
}

#[derive(Clone)]
enum TypedFunctionKind {
    Stateless(Arc<TypedExtensionCallback>),
    Stateful {
        init: Arc<StateInit>,
        free_state: Arc<StateFree>,
        callback: Arc<ErasedStatefulCallback>,
    },
}

/// A named, typed XSLT extension function (`leptris_xslt_register_function_ex`).
///
/// Resolution is by **namespace URI + local name**: a prefixed call
/// `prefix:local(...)` in the stylesheet resolves `prefix` through the
/// calling instruction's in-scope bindings and matches
/// `(namespace_uri, local_name)`; an unprefixed call matches a
/// registration with an empty namespace URI (use
/// [`TypedExtensionFunction::unqualified`]).
///
/// The callback receives a [`FunctionCall`] carrying typed arguments,
/// node handles, focus/`current()`, and namespace bindings, and returns
/// a [`FunctionValue`] (string, number, boolean, node-set or empty).
/// Returning `Err(ExtensionError)` fails the transform with a
/// `xsl:try`-catchable error (`FOER0000` unless
/// [`ExtensionError::with_code`] supplies a code). Callback panics are
/// contained and become errors; no unwind crosses the C ABI.
///
/// # Per-transform state
///
/// [`TypedExtensionFunction::with_state`] registers a state factory:
/// every transform of the stylesheet gets a fresh state value, the
/// callback mutates it, and the state is dropped when the transform
/// ends. Concurrent transforms of one stylesheet each get their own
/// state.
///
/// ```
/// use moxml::xslt::{FunctionValue, TypedExtensionFunction};
///
/// let double = TypedExtensionFunction::new("urn:my", "double", |call| {
///     let n = call.arg_number(0).unwrap_or(0.0);
///     Ok(FunctionValue::Number(n * 2.0))
/// });
/// assert_eq!(double.namespace_uri(), "urn:my");
/// assert_eq!(double.local_name(), "double");
/// ```
#[derive(Clone)]
pub struct TypedExtensionFunction {
    ns_uri: String,
    local_name: String,
    arity: Arity,
    kind: TypedFunctionKind,
}

impl TypedExtensionFunction {
    /// Declares a stateless typed extension function with any arity
    /// (0-32). Use [`TypedExtensionFunction::with_arity`] to constrain
    /// the call.
    pub fn new<F>(
        namespace_uri: impl Into<String>,
        local_name: impl Into<String>,
        callback: F,
    ) -> Self
    where
        F: for<'a> Fn(&'a FunctionCall) -> Result<FunctionValue<'a>, ExtensionError>
            + Send
            + Sync
            + 'static,
    {
        let callback: Arc<TypedExtensionCallback> = Arc::new(callback);
        TypedExtensionFunction {
            ns_uri: namespace_uri.into(),
            local_name: local_name.into(),
            arity: Arity::Any,
            kind: TypedFunctionKind::Stateless(callback),
        }
    }

    /// Declares an unqualified (empty namespace URI) typed extension
    /// function.
    pub fn unqualified<F>(local_name: impl Into<String>, callback: F) -> Self
    where
        F: for<'a> Fn(&'a FunctionCall) -> Result<FunctionValue<'a>, ExtensionError>
            + Send
            + Sync
            + 'static,
    {
        TypedExtensionFunction::new("", local_name, callback)
    }

    /// Declares a typed extension function with per-transform state:
    /// for every transform `init()` creates a fresh `S`, the callback
    /// receives `&mut S` on each call, and the state is dropped when the
    /// transform ends.
    pub fn with_state<S, I, F>(
        namespace_uri: impl Into<String>,
        local_name: impl Into<String>,
        init: I,
        callback: F,
    ) -> Self
    where
        S: 'static,
        I: Fn() -> S + Send + Sync + 'static,
        F: for<'a> Fn(&'a FunctionCall, &mut S) -> Result<FunctionValue<'a>, ExtensionError>
            + Send
            + Sync
            + 'static,
    {
        let init: Arc<StateInit> = Arc::new(move || Box::into_raw(Box::new(init())) as *mut c_void);
        let free_state: Arc<StateFree> = Arc::new(|ptr: *mut c_void| {
            if !ptr.is_null() {
                unsafe { drop(Box::from_raw(ptr as *mut S)) };
            }
        });
        let adapter = StatefulAdapter {
            callback,
            _state: PhantomData,
        };
        let callback = erase_stateful_callback(adapter);
        TypedExtensionFunction {
            ns_uri: namespace_uri.into(),
            local_name: local_name.into(),
            arity: Arity::Any,
            kind: TypedFunctionKind::Stateful {
                init,
                free_state,
                callback,
            },
        }
    }

    /// Declares an unqualified typed extension function with
    /// per-transform state.
    pub fn unqualified_with_state<S, I, F>(
        local_name: impl Into<String>,
        init: I,
        callback: F,
    ) -> Self
    where
        S: 'static,
        I: Fn() -> S + Send + Sync + 'static,
        F: for<'a> Fn(&'a FunctionCall, &mut S) -> Result<FunctionValue<'a>, ExtensionError>
            + Send
            + Sync
            + 'static,
    {
        TypedExtensionFunction::with_state("", local_name, init, callback)
    }

    /// Sets the accepted argument count.
    pub fn with_arity(mut self, arity: Arity) -> Self {
        self.arity = arity;
        self
    }

    /// The namespace URI the function is registered under (empty for
    /// an unqualified function).
    pub fn namespace_uri(&self) -> &str {
        &self.ns_uri
    }

    /// The function's local name as written in XPath expressions.
    pub fn local_name(&self) -> &str {
        &self.local_name
    }

    /// The expanded name (`{namespace}local`, or `local` when
    /// unqualified), used in diagnostics.
    pub fn qualified_name(&self) -> String {
        if self.ns_uri.is_empty() {
            self.local_name.clone()
        } else {
            format!("{{{}}}{}", self.ns_uri, self.local_name)
        }
    }

    /// The declared arity.
    pub fn arity(&self) -> Arity {
        self.arity
    }

    /// Validates the declaration (local name syntax, no NUL bytes, and
    /// arity bounds).
    pub fn validate(&self) -> Result<(), ExtensionError> {
        if !valid_ncname(&self.local_name) {
            return Err(ExtensionError::new(format!(
                "invalid extension function local name `{}`: must be an XML NCName",
                self.local_name
            )));
        }
        if self.ns_uri.as_bytes().contains(&0) {
            return Err(ExtensionError::new(
                "invalid extension function namespace URI: contains a NUL byte",
            ));
        }
        self.arity.validate()
    }

    fn invoke<'a>(&self, call: &'a FunctionCall) -> Result<FunctionValue<'a>, ExtensionError> {
        match &self.kind {
            TypedFunctionKind::Stateless(callback) => callback(call),
            TypedFunctionKind::Stateful { callback, .. } => {
                let state = unsafe { ffi::leptris_xslt_fn_state(call.raw) };
                callback(call, state)
            }
        }
    }
}

impl fmt::Debug for TypedExtensionFunction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TypedExtensionFunction")
            .field("namespace_uri", &self.ns_uri)
            .field("local_name", &self.local_name)
            .field("arity", &self.arity)
            .finish()
    }
}

/// A set of typed XSLT extension functions for one transform.
///
/// Insertion order is preserved; inserting a function with the same
/// `(namespace_uri, local_name)` replaces the earlier one in place.
#[derive(Debug, Clone, Default)]
pub struct TypedExtensionFunctions {
    functions: Vec<TypedExtensionFunction>,
}

impl TypedExtensionFunctions {
    /// An empty set.
    pub fn new() -> Self {
        TypedExtensionFunctions {
            functions: Vec::new(),
        }
    }

    /// Inserts `function`, replacing an existing function with the same
    /// namespace URI and local name in place.
    pub fn insert(&mut self, function: TypedExtensionFunction) {
        if let Some(existing) = self.functions.iter_mut().find(|existing| {
            existing.namespace_uri() == function.namespace_uri()
                && existing.local_name() == function.local_name()
        }) {
            *existing = function;
        } else {
            self.functions.push(function);
        }
    }

    /// Builder form of [`TypedExtensionFunctions::insert`].
    pub fn with(mut self, function: TypedExtensionFunction) -> Self {
        self.insert(function);
        self
    }

    /// The function registered under `(namespace_uri, local_name)`.
    pub fn get(&self, namespace_uri: &str, local_name: &str) -> Option<&TypedExtensionFunction> {
        self.functions.iter().find(|function| {
            function.namespace_uri() == namespace_uri && function.local_name() == local_name
        })
    }

    /// Number of registered functions.
    pub fn len(&self) -> usize {
        self.functions.len()
    }

    /// Whether no functions are registered.
    pub fn is_empty(&self) -> bool {
        self.functions.is_empty()
    }

    /// Iterates in insertion order.
    pub fn iter(&self) -> std::slice::Iter<'_, TypedExtensionFunction> {
        self.functions.iter()
    }
}

impl FromIterator<TypedExtensionFunction> for TypedExtensionFunctions {
    fn from_iter<I: IntoIterator<Item = TypedExtensionFunction>>(iter: I) -> Self {
        let mut set = TypedExtensionFunctions::new();
        for function in iter {
            set.insert(function);
        }
        set
    }
}

impl IntoIterator for TypedExtensionFunctions {
    type Item = TypedExtensionFunction;
    type IntoIter = std::vec::IntoIter<TypedExtensionFunction>;

    fn into_iter(self) -> Self::IntoIter {
        self.functions.into_iter()
    }
}

impl<'a> IntoIterator for &'a TypedExtensionFunctions {
    type Item = &'a TypedExtensionFunction;
    type IntoIter = std::slice::Iter<'a, TypedExtensionFunction>;

    fn into_iter(self) -> Self::IntoIter {
        self.functions.iter()
    }
}

const DEFAULT_FUNCTION_ERROR_CODE: &str = "FOER0000";
const ARITY_ERROR_CODE: &str = "XPTY0004";

struct TypedCallbackSlot {
    function: TypedExtensionFunction,
}

fn cstring_trunc(value: &str) -> CString {
    let bytes: Vec<u8> = value.bytes().take_while(|&byte| byte != 0).collect();
    CString::new(bytes).unwrap_or_default()
}

unsafe fn typed_fail(call: ffi::LeptrisXsltFnCall, code: &str, message: &str) {
    let c_code = cstring_trunc(code);
    let c_message = cstring_trunc(message);
    ffi::leptris_xslt_fn_fail(call, c_code.as_ptr(), c_message.as_ptr());
}

unsafe extern "C" fn typed_slot_free(user_data: *mut c_void) {
    if !user_data.is_null() {
        drop(Box::from_raw(user_data as *mut TypedCallbackSlot));
    }
}

unsafe extern "C" fn typed_state_init(user_data: *mut c_void) -> *mut c_void {
    if user_data.is_null() {
        return ptr::null_mut();
    }
    let slot = &*(user_data as *const TypedCallbackSlot);
    match &slot.function.kind {
        TypedFunctionKind::Stateful { init, .. } => init(),
        TypedFunctionKind::Stateless(_) => user_data,
    }
}

unsafe extern "C" fn typed_state_free(state: *mut c_void, user_data: *mut c_void) {
    if state.is_null() || user_data.is_null() {
        return;
    }
    let slot = &*(user_data as *const TypedCallbackSlot);
    if let TypedFunctionKind::Stateful { free_state, .. } = &slot.function.kind {
        free_state(state);
    }
}

unsafe fn apply_function_value(
    call: ffi::LeptrisXsltFnCall,
    value: FunctionValue<'_>,
) -> Result<(), ExtensionError> {
    match value {
        FunctionValue::Empty => {
            let empty = CString::new("").unwrap();
            ffi::leptris_xslt_fn_return_string(call, empty.as_ptr());
        }
        FunctionValue::String(value) => {
            let c_value = CString::new(value)
                .map_err(|_| ExtensionError::new("returned a string containing a NUL byte"))?;
            ffi::leptris_xslt_fn_return_string(call, c_value.as_ptr());
        }
        FunctionValue::Number(value) => {
            ffi::leptris_xslt_fn_return_number(call, value);
        }
        FunctionValue::Boolean(value) => {
            ffi::leptris_xslt_fn_return_boolean(call, if value { 1 } else { 0 });
        }
        FunctionValue::Nodes(nodes) => {
            let raws: Vec<ffi::LeptrisNodeRef> = nodes.iter().map(|node| node.raw).collect();
            let (ptr, count) = if raws.is_empty() {
                (ptr::null(), 0)
            } else {
                (raws.as_ptr(), raws.len())
            };
            ffi::leptris_xslt_fn_return_nodes(call, ptr, count);
        }
    }
    Ok(())
}

unsafe extern "C" fn typed_extension_trampoline(
    call: ffi::LeptrisXsltFnCall,
    user_data: *mut c_void,
) -> c_int {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        if call.is_null() || user_data.is_null() {
            return 1;
        }
        let slot = &*(user_data as *const TypedCallbackSlot);
        let view = FunctionCall { raw: call };
        let name = slot.function.qualified_name();
        if let Err(error) = slot.function.arity().check(view.arg_count()) {
            let message = format!("extension function `{name}`: {}", error.into_message());
            typed_fail(call, ARITY_ERROR_CODE, &message);
            return 1;
        }
        match slot.function.invoke(&view) {
            Ok(value) => match apply_function_value(call, value) {
                Ok(()) => 0,
                Err(error) => {
                    let code = error.code().unwrap_or(DEFAULT_FUNCTION_ERROR_CODE);
                    let message = format!("extension function `{name}`: {}", error.message());
                    typed_fail(call, code, &message);
                    1
                }
            },
            Err(error) => {
                let code = error.code().unwrap_or(DEFAULT_FUNCTION_ERROR_CODE);
                let message = format!("extension function `{name}`: {}", error.message());
                typed_fail(call, code, &message);
                1
            }
        }
    }));
    match outcome {
        Ok(code) => code,
        Err(payload) => {
            if !call.is_null() {
                let name = if user_data.is_null() {
                    String::new()
                } else {
                    let slot = &*(user_data as *const TypedCallbackSlot);
                    slot.function.qualified_name()
                };
                let message = format!(
                    "extension function `{name}`: panicked: {}",
                    panic_message(payload.as_ref())
                );
                typed_fail(call, DEFAULT_FUNCTION_ERROR_CODE, &message);
            }
            1
        }
    }
}

/// Holds the typed extension-function registrations installed on one
/// compiled stylesheet handle for a single transform. Drop unregisters
/// them (running the engine's `free_user_data` hooks).
pub(crate) struct TypedFunctionRegistration {
    xslt: *mut ffi::LeptrisXslt,
    entries: Vec<(String, String)>,
}

impl TypedFunctionRegistration {
    pub(crate) fn register(
        raw_xslt: *mut ffi::LeptrisXslt,
        functions: &TypedExtensionFunctions,
    ) -> Result<TypedFunctionRegistration, ExtensionError> {
        if raw_xslt.is_null() {
            return Err(ExtensionError::new(
                "internal error: cannot register extension functions on a null stylesheet",
            ));
        }
        // Validate every declaration before touching the engine so a
        // rejected declaration leaves no partial registration.
        for function in functions.iter() {
            function.validate()?;
            if function.namespace_uri().is_empty() {
                let c_local = CString::new(function.local_name()).map_err(|_| {
                    ExtensionError::new("invalid extension function name: contains a NUL byte")
                })?;
                let is_standard =
                    unsafe { ffi::leptris_xpath_function_supported(c_local.as_ptr()) };
                if is_standard != 0 {
                    return Err(ExtensionError::new(format!(
                        "extension function `{}` collides with a standard XPath 1.0 function",
                        function.local_name()
                    )));
                }
            }
        }
        let mut registration = TypedFunctionRegistration {
            xslt: raw_xslt,
            entries: Vec::new(),
        };
        for function in functions.iter() {
            let c_ns = CString::new(function.namespace_uri()).map_err(|_| {
                ExtensionError::new("invalid extension function namespace: contains a NUL byte")
            })?;
            let c_local = CString::new(function.local_name()).map_err(|_| {
                ExtensionError::new("invalid extension function name: contains a NUL byte")
            })?;
            let slot = Box::into_raw(Box::new(TypedCallbackSlot {
                function: function.clone(),
            }));
            let stateful = matches!(function.kind, TypedFunctionKind::Stateful { .. });
            let hooks = ffi::LeptrisXsltFnHooks {
                struct_size: std::mem::size_of::<ffi::LeptrisXsltFnHooks>(),
                free_user_data: Some(typed_slot_free),
                init_state: if stateful {
                    Some(typed_state_init)
                } else {
                    None
                },
                free_state: if stateful {
                    Some(typed_state_free)
                } else {
                    None
                },
                flags: 0,
            };
            let ns_ptr = if function.namespace_uri().is_empty() {
                ptr::null()
            } else {
                c_ns.as_ptr()
            };
            // The engine's arity range is set wide open: moxml enforces
            // the declared `Arity` in the trampoline so the diagnostic
            // names the function in the same shape as the string-valued
            // extension face (and stays `xsl:try`-catchable as XPTY0004).
            let status = unsafe {
                ffi::leptris_xslt_register_function_ex(
                    raw_xslt,
                    ns_ptr,
                    c_local.as_ptr(),
                    0,
                    -1,
                    Some(typed_extension_trampoline),
                    slot as *mut c_void,
                    &hooks,
                )
            };
            if status != ffi::LEPTRIS_OK {
                // The engine did not take ownership of the slot.
                unsafe { drop(Box::from_raw(slot)) };
                return Err(ExtensionError::new(format!(
                    "engine rejected extension function `{}` (status {status})",
                    function.qualified_name()
                )));
            }
            registration.entries.push((
                function.namespace_uri().to_string(),
                function.local_name().to_string(),
            ));
        }
        Ok(registration)
    }
}

impl Drop for TypedFunctionRegistration {
    fn drop(&mut self) {
        for (namespace_uri, local_name) in self.entries.drain(..).rev() {
            let Ok(c_ns) = CString::new(namespace_uri.as_str()) else {
                continue;
            };
            let Ok(c_local) = CString::new(local_name.as_str()) else {
                continue;
            };
            let ns_ptr = if namespace_uri.is_empty() {
                ptr::null()
            } else {
                c_ns.as_ptr()
            };
            unsafe {
                ffi::leptris_xslt_unregister_function(self.xslt, ns_ptr, c_local.as_ptr());
            }
        }
    }
}

pub(crate) fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(message) = payload.downcast_ref::<&str>() {
        (*message).to_string()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        "unknown panic payload".to_string()
    }
}

/// One registered function's live state on an engine document.
struct CallbackSlot {
    function: ExtensionFunction,
    error: Mutex<Option<String>>,
}

impl CallbackSlot {
    fn set_error(&self, message: String) {
        let full = format!("extension function `{}`: {message}", self.function.name());
        let mut guard = self
            .error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.is_none() {
            *guard = Some(full);
        }
    }

    fn invoke(&self, args: &[String]) -> Result<String, ExtensionError> {
        self.function.invoke(args)
    }
}

/// Copies `value` into a libc-allocated NUL-terminated buffer (the
/// engine frees callback results with `free`). Returns null on
/// allocation failure or an interior NUL.
unsafe fn to_engine_string(value: &str) -> *mut c_char {
    let Ok(cstring) = CString::new(value) else {
        return ptr::null_mut();
    };
    let bytes = cstring.as_bytes_with_nul();
    let raw = unsafe { malloc(bytes.len()) } as *mut u8;
    if raw.is_null() {
        return ptr::null_mut();
    }
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), raw, bytes.len());
    }
    raw as *mut c_char
}

/// The C callback registered with `leptris_xpath_register_function`.
///
/// It never unwinds across the FFI boundary: the callback invocation
/// is wrapped in `catch_unwind` inside [`ExtensionFunction::invoke`],
/// and the whole trampoline has a second `catch_unwind` guard for
/// argument decoding.
unsafe extern "C" fn extension_trampoline(
    args: *const *const c_char,
    argc: c_int,
    user_data: *mut c_void,
) -> *mut c_char {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if user_data.is_null() || argc < 0 {
            return ptr::null_mut();
        }
        let slot = unsafe { &*(user_data as *const CallbackSlot) };
        let count = argc as usize;
        let mut strings: Vec<String> = Vec::with_capacity(count);
        if count > 0 {
            if args.is_null() {
                slot.set_error(format!(
                    "engine passed a null arguments array for {count} argument(s)"
                ));
                return ptr::null_mut();
            }
            for index in 0..count {
                let pointer = unsafe { *args.add(index) };
                let text = if pointer.is_null() {
                    String::new()
                } else {
                    unsafe { CStr::from_ptr(pointer) }
                        .to_string_lossy()
                        .into_owned()
                };
                strings.push(text);
            }
        }
        match slot.invoke(&strings) {
            Ok(value) => {
                if value.as_bytes().contains(&0) {
                    slot.set_error("returned a string containing a NUL byte".to_string());
                    return ptr::null_mut();
                }
                to_engine_string(&value)
            }
            Err(error) => {
                slot.set_error(error.into_message());
                ptr::null_mut()
            }
        }
    }));
    result.unwrap_or(ptr::null_mut())
}

/// Holds the callback slots registered on one engine document.
///
/// The engine document owns the registration entries; this owner keeps
/// the `user_data` pointers live for the document's lifetime. Drop the
/// engine document before this registration.
pub(crate) struct FunctionRegistration {
    slots: Vec<CallbackSlot>,
}

impl FunctionRegistration {
    /// Registers every function in `functions` on `raw_doc`.
    pub(crate) fn register(
        raw_doc: *mut ffi::LeptrisDocument,
        functions: &ExtensionFunctions,
    ) -> Result<FunctionRegistration, ExtensionError> {
        if raw_doc.is_null() {
            return Err(ExtensionError::new(
                "internal error: cannot register functions on a null engine document",
            ));
        }
        // Validate every declaration before touching the engine so a
        // rejected declaration leaves no partial registration.
        for function in functions.iter() {
            function.validate()?;
            let cname = CString::new(function.name()).map_err(|_| {
                ExtensionError::new(format!(
                    "invalid extension function name `{}`: contains a NUL byte",
                    function.name()
                ))
            })?;
            let is_standard = unsafe { ffi::leptris_xpath_function_supported(cname.as_ptr()) };
            if is_standard != 0 {
                return Err(ExtensionError::new(format!(
                    "extension function `{}` collides with a standard XPath 1.0 function",
                    function.name()
                )));
            }
        }
        let slots: Vec<CallbackSlot> = functions
            .iter()
            .map(|function| CallbackSlot {
                function: function.clone(),
                error: Mutex::new(None),
            })
            .collect();
        for slot in &slots {
            let cname = CString::new(slot.function.name()).map_err(|_| {
                ExtensionError::new("invalid extension function name: contains a NUL byte")
            })?;
            let status = unsafe {
                ffi::leptris_xpath_register_function(
                    raw_doc,
                    cname.as_ptr(),
                    extension_trampoline,
                    (slot as *const CallbackSlot) as *mut c_void,
                )
            };
            if status != ffi::LEPTRIS_OK {
                return Err(ExtensionError::new(format!(
                    "engine rejected extension function `{}` (status {status})",
                    slot.function.name()
                )));
            }
        }
        Ok(FunctionRegistration { slots })
    }

    /// Clears any recorded callback failure (called before a new
    /// evaluation on a reused document/registration).
    pub(crate) fn clear_errors(&self) {
        for slot in &self.slots {
            *slot
                .error
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        }
    }

    /// Takes the first callback or arity failure recorded during the
    /// call, if any (the engine reports a failed expression as a null
    /// result).
    pub(crate) fn take_error(&self) -> Option<String> {
        for slot in &self.slots {
            let taken = slot
                .error
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take();
            if taken.is_some() {
                return taken;
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arity_accepts_and_validates() {
        assert!(Arity::exact(2).accepts(2));
        assert!(!Arity::exact(2).accepts(1));
        assert!(Arity::range(1, 3).accepts(1));
        assert!(Arity::range(1, 3).accepts(3));
        assert!(!Arity::range(1, 3).accepts(4));
        assert!(Arity::any().accepts(0));
        assert!(!Arity::any().accepts(33));

        assert!(Arity::exact(2).validate().is_ok());
        assert!(Arity::exact(33).validate().is_err());
        assert!(Arity::range(2, 1).validate().is_err());
        assert!(Arity::range(0, 33).validate().is_err());
        assert!(Arity::any().validate().is_ok());

        let err = Arity::exact(2).check(1).unwrap_err();
        assert_eq!(err.message(), "expects exactly 2 arguments, got 1");
        assert_eq!(Arity::exact(1).describe(), "exactly 1 argument");
        assert_eq!(Arity::range(1, 2).describe(), "1 to 2 arguments");
    }

    #[test]
    fn function_names_are_validated() {
        assert!(ExtensionFunction::new("upper", |_| Ok(String::new()))
            .validate()
            .is_ok());
        assert!(ExtensionFunction::new("my-fn_1.v2", |_| Ok(String::new()))
            .validate()
            .is_ok());
        assert!(
            ExtensionFunction::new("arrolio:format", |_| Ok(String::new()))
                .validate()
                .is_ok()
        );
        for bad in ["", "1fn", "a b", "a:b:c", "fn(", ":fn", "fn:", "a/b"] {
            let err = ExtensionFunction::new(bad, |_| Ok(String::new()))
                .validate()
                .unwrap_err();
            assert!(
                err.message().contains("invalid extension function name"),
                "{bad}: {err}"
            );
        }
    }

    #[test]
    fn invoke_validates_arity_and_contains_panics() {
        let function = ExtensionFunction::new("f", |args: &[String]| {
            if args[0] == "boom" {
                panic!("callback exploded");
            }
            Ok(args.join("+"))
        })
        .with_arity(Arity::exact(1));
        assert_eq!(function.invoke(&["a".to_string()]).unwrap(), "a");
        let arity = function.invoke(&[]).unwrap_err();
        assert!(arity
            .message()
            .contains("expects exactly 1 argument, got 0"));
        let panic = function.invoke(&["boom".to_string()]).unwrap_err();
        assert!(panic.message().contains("callback exploded"), "{panic}");
    }

    #[test]
    fn callback_error_is_returned() {
        let function =
            ExtensionFunction::new("fail", |_| Err(ExtensionError::new("custom failure")));
        let err = function.invoke(&[]).unwrap_err();
        assert_eq!(err.message(), "custom failure");
        assert_eq!(err.to_string(), "custom failure");
        let from_str: ExtensionError = "borrowed".into();
        assert_eq!(from_str.to_string(), "borrowed");
        let from_string: ExtensionError = String::from("owned").into();
        assert_eq!(from_string.to_string(), "owned");
    }

    #[test]
    fn insert_replaces_same_name_in_place() {
        let mut set = ExtensionFunctions::new();
        set.insert(ExtensionFunction::new("a", |_| Ok("first".into())));
        set.insert(ExtensionFunction::new("b", |_| Ok("b".into())));
        set.insert(ExtensionFunction::new("a", |_| Ok("second".into())));
        let names: Vec<&str> = set.iter().map(|f| f.name()).collect();
        assert_eq!(names, vec!["a", "b"]);
        assert_eq!(set.get("a").unwrap().invoke(&[]).unwrap(), "second");
        assert!(set.get("missing").is_none());
        assert_eq!(set.len(), 2);
        assert!(!set.is_empty());
        let collected: ExtensionFunctions =
            vec![ExtensionFunction::new("x", |_| Ok(String::new()))]
                .into_iter()
                .collect();
        assert_eq!(collected.len(), 1);
        let owned: Vec<ExtensionFunction> = set.clone().into_iter().collect();
        assert_eq!(owned.len(), 2);
    }

    #[test]
    fn extension_error_optional_code_is_preserved() {
        let coded = ExtensionError::with_code("FOER0000", "boom");
        assert_eq!(coded.code(), Some("FOER0000"));
        assert_eq!(coded.message(), "boom");
        assert_eq!(coded.to_string(), "boom");
        assert_eq!(ExtensionError::new("plain").code(), None);
        assert_eq!(ExtensionError::with_code("", "empty").code(), None);
        assert_eq!(coded, ExtensionError::with_code("FOER0000", "boom"));
    }

    #[test]
    fn typed_function_declarations_validate_and_keep_expanded_names() {
        let default_value =
            TypedExtensionFunction::new("urn:x", "f", |_| Ok(FunctionValue::empty()));
        assert!(default_value.validate().is_ok());
        assert_eq!(default_value.namespace_uri(), "urn:x");
        assert_eq!(default_value.local_name(), "f");
        assert_eq!(default_value.qualified_name(), "{urn:x}f");
        assert_eq!(default_value.arity(), Arity::Any);

        let plain = TypedExtensionFunction::unqualified("g", |_| Ok(FunctionValue::string("ok")));
        assert_eq!(plain.qualified_name(), "g");
        assert!(plain.validate().is_ok());

        let bad_name =
            TypedExtensionFunction::new("urn:x", "bad name", |_| Ok(FunctionValue::empty()));
        assert!(bad_name
            .validate()
            .unwrap_err()
            .message()
            .contains("invalid extension function local name"));
        let bad_ns = TypedExtensionFunction::new("urn\0x", "f", |_| Ok(FunctionValue::empty()));
        assert!(bad_ns
            .validate()
            .unwrap_err()
            .message()
            .contains("namespace URI"));
        let bad_arity = TypedExtensionFunction::unqualified("f", |_| Ok(FunctionValue::empty()))
            .with_arity(Arity::exact(33));
        assert!(bad_arity
            .validate()
            .unwrap_err()
            .message()
            .contains("exceeds the engine maximum"));
        let stateful = TypedExtensionFunction::with_state(
            "urn:x",
            "counter",
            || 0u32,
            |_call, state: &mut u32| {
                *state += 1;
                Ok(FunctionValue::number(*state as f64))
            },
        );
        assert!(stateful.validate().is_ok());
        assert_eq!(stateful.qualified_name(), "{urn:x}counter");
    }

    #[test]
    fn typed_function_sets_replace_by_expanded_name_only() {
        let mut set = TypedExtensionFunctions::new();
        set.insert(TypedExtensionFunction::new("urn:a", "f", |_| {
            Ok(FunctionValue::string("a"))
        }));
        set.insert(TypedExtensionFunction::new("urn:b", "f", |_| {
            Ok(FunctionValue::string("b"))
        }));
        set.insert(TypedExtensionFunction::unqualified("f", |_| {
            Ok(FunctionValue::string("plain"))
        }));
        set.insert(TypedExtensionFunction::new("urn:a", "f", |_| {
            Ok(FunctionValue::string("a2"))
        }));
        assert_eq!(set.len(), 3);
        assert_eq!(set.get("urn:a", "f").unwrap().namespace_uri(), "urn:a");
        assert_eq!(set.get("urn:b", "f").unwrap().namespace_uri(), "urn:b");
        assert_eq!(set.get("", "f").unwrap().namespace_uri(), "");
        assert!(set.get("urn:c", "f").is_none());
        let cloned: TypedExtensionFunctions = set.iter().cloned().collect();
        assert_eq!(cloned.len(), 3);
        assert_eq!(cloned.iter().count(), 3);
        let owned: Vec<TypedExtensionFunction> = set.into_iter().collect();
        assert_eq!(owned.len(), 3);
    }

    #[test]
    fn function_value_conversions_cover_all_return_kinds() {
        assert_eq!(
            FunctionValue::from("text"),
            FunctionValue::String("text".into())
        );
        assert_eq!(
            FunctionValue::from(String::from("owned")),
            FunctionValue::String("owned".into())
        );
        assert_eq!(FunctionValue::from(2.5), FunctionValue::Number(2.5));
        assert_eq!(FunctionValue::from(true), FunctionValue::Boolean(true));
        assert_eq!(FunctionValue::from(()), FunctionValue::Empty);
        assert_eq!(FunctionValue::empty(), FunctionValue::Empty);
        let nodes: Vec<FunctionNode<'_>> = Vec::new();
        assert_eq!(
            FunctionValue::nodes(nodes),
            FunctionValue::Nodes(Vec::new())
        );
    }
}
