//! Custom XPath and XSLT extension functions.
//!
//! An [`ExtensionFunction`] is a named, string-valued callback the
//! engine can invoke from an XPath expression — in `xsl:value-of`,
//! `xsl:if/@test`, attribute value templates, predicates, or a plain
//! `Document::xpath_with_functions` query. Arguments arrive as strings
//! (XPath node-sets are flattened to their string value; numbers and
//! booleans are stringified) and the callback returns a string.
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionError {
    message: String,
}

impl ExtensionError {
    /// Creates an error with the given message.
    pub fn new(message: impl Into<String>) -> Self {
        ExtensionError {
            message: message.into(),
        }
    }

    /// The error message.
    pub fn message(&self) -> &str {
        &self.message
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
        ExtensionError { message }
    }
}

impl From<&str> for ExtensionError {
    fn from(message: &str) -> Self {
        ExtensionError {
            message: message.to_string(),
        }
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

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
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
    slots: Vec<Box<CallbackSlot>>,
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
        let slots: Vec<Box<CallbackSlot>> = functions
            .iter()
            .map(|function| {
                Box::new(CallbackSlot {
                    function: function.clone(),
                    error: Mutex::new(None),
                })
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
                    (&**slot as *const CallbackSlot) as *mut c_void,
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
}
