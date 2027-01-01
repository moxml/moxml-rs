//! CBOR face over `yeptris`'s RFC 8949 codec (moxml-rs#108; engine CBOR
//! work: leptris/yeptris#2018).
//!
//! The engine owns the byte-level codec; this module exposes the CBOR
//! value model (`yeptris::Value` — the same data model as JSON/YAML),
//! decoder/encoder, the RFC 8949 §4.2 deterministic encoding mode,
//! semantic tag support and diagnostic notation:
//!
//! * **value model** — `Value::{Null, Bool, Number, String, Sequence,
//!   Mapping, Tagged}`. CBOR semantic tags ride `Value::Tagged` (the
//!   engine preserves tag chains as a decimal chain `"N N ..."`,
//!   outermost first; bignums 2/3 stay tag + bytes).
//! * **decode** — [`decode`] (engine default) and [`decode_with`] with
//!   [`DecodeOptions::strict`] (`YEPTRIS_CBOR_STRICT`: reject non-minimal
//!   length arguments and non-text-string map keys — the deterministic
//!   profile's input side). Indefinite-length items are accepted by the
//!   decoder (RFC 8949 §3.2.3: chunks concatenate into the value); maps
//!   and arrays of any length decode into the same DOM. Errors carry the
//!   engine's message with the byte offset (surfaced as
//!   [`CborError::offset`]) and status class.
//! * **encode** — [`encode`] is deterministic by default: RFC 8949
//!   §4.2.1 core deterministic profile (`YEPTRIS_CBOR_CANONICAL`:
//!   shortest-form integers and lengths, definite lengths, preferred
//!   float widths with canonical NaN `f9 7e00`, map keys sorted bytewise
//!   on their encoded items). [`encode_with`] with
//!   [`EncodeOptions::canonical(false)`](EncodeOptions::canonical) keeps
//!   insertion order. Indefinite lengths are never emitted (the encoder
//!   is definite-only, as §4.2.1 requires).
//! * **diagnostic notation** — [`diagnostic`] renders RFC 8949 §8
//!   diagnostic text (optionally ASCII-only) and [`from_diagnostic`]
//!   parses it back to a CBOR item.
//! * **limits** — the engine's nesting depth guard yields
//!   [`CborErrorKind::Depth`]; [`EncodeOptions`] / [`DecodeOptions`] are
//!   the policy hooks. [`cbor`] errors map onto the engine error
//!   taxonomy through [`crate::engine_registry`] when that module is
//!   available.
//!
//! The JSON-LD processor and RDF dataset faces (also moxml-rs#108) are
//! driven by the `reptirs` engine; see [`crate::rdf`] and
//! [`crate::jsonld`] for the model slices and the tracked blockers.

use std::fmt;
use std::os::raw::{c_char, c_int, c_void};

pub use yeptris::Value;

/// The engine's CBOR option bits (yeptris/cbor.h).
const YEPTRIS_CBOR_STRICT: u32 = 0x1;
const YEPTRIS_CBOR_CANONICAL: u32 = 0x2;
const YEPTRIS_CBOR_DIAG_ASCII: u32 = 0x4;

/// The scalar presentation styles (yeptris/dom.h).
const YEPTRIS_STYLE_PLAIN: u8 = 1;
const YEPTRIS_STYLE_DOUBLE_QUOTED: u8 = 3;

/// The bulk-build op codes (yeptris/dom.h).
const YEPTRIS_BUILD_SCALAR: u8 = 1;
const YEPTRIS_BUILD_SEQ: u8 = 2;
const YEPTRIS_BUILD_MAP: u8 = 3;
const YEPTRIS_BUILD_END: u8 = 4;
const YEPTRIS_BUILD_TAG: u8 = 5;

type YeptrisStatus = c_int;
type YeptrisDocument = *mut c_void;
type YeptrisNode = *mut c_void;
const YEPTRIS_OK: c_int = 0;
const YEPTRIS_TAG_FLOAT: c_int = 2;
const YEPTRIS_NODE_SEQUENCE: c_int = 1;
const YEPTRIS_NODE_MAPPING: c_int = 2;

/// The 12-byte ABI-pinned build entry (yeptris/dom.h).
#[repr(C)]
#[derive(Clone, Copy)]
struct BuildEntry {
    op: u8,
    style: u8,
    reserved: u16,
    off: u32,
    len: u32,
}

extern "C" {
    fn yeptris_document_new() -> YeptrisDocument;
    fn yeptris_document_build(
        doc: YeptrisDocument,
        entries: *const BuildEntry,
        count: usize,
        blob: *const c_char,
        blob_len: usize,
    ) -> YeptrisStatus;
    fn yeptris_document_free(doc: YeptrisDocument);
    fn yeptris_parse(buf: *const c_char, len: usize, status: *mut YeptrisStatus)
        -> YeptrisDocument;
    fn yeptris_serialize(doc: YeptrisDocument, len: *mut usize) -> *mut c_char;
    fn yeptris_free(p: *mut c_void);
    fn yeptris_last_error(line: *mut u32, col: *mut u32) -> *const c_char;
    fn yeptris_cbor_decode(
        buf: *const c_void,
        len: usize,
        opts: u32,
        status: *mut YeptrisStatus,
    ) -> YeptrisDocument;
    fn yeptris_cbor_encode_into(
        doc: YeptrisDocument,
        opts: u32,
        buf: *mut c_void,
        cap: usize,
    ) -> usize;
    fn yeptris_cbor_diag_into(
        buf: *const c_void,
        len: usize,
        opts: u32,
        out: *mut c_char,
        cap: usize,
        status: *mut YeptrisStatus,
    ) -> usize;
    fn yeptris_cbor_diag_parse(
        text: *const c_char,
        len: usize,
        opts: u32,
        out_len: *mut usize,
        status: *mut YeptrisStatus,
    ) -> *mut c_char;
    fn yeptris_document_count(doc: YeptrisDocument) -> usize;
    fn yeptris_document_root(doc: YeptrisDocument, index: usize) -> YeptrisNode;
    fn yeptris_node_kind(node: YeptrisNode) -> c_int;
    fn yeptris_node_tag_id(node: YeptrisNode) -> c_int;
    fn yeptris_node_tag(node: YeptrisNode, len: *mut usize) -> *const c_char;
    fn yeptris_node_set_tag(node: YeptrisNode, tag: *const c_char, len: usize) -> c_int;
    fn yeptris_node_seq_count(node: YeptrisNode) -> usize;
    fn yeptris_node_seq_at(node: YeptrisNode, index: usize) -> YeptrisNode;
    fn yeptris_node_map_count(node: YeptrisNode) -> usize;
    fn yeptris_node_map_at(
        node: YeptrisNode,
        index: usize,
        key: *mut YeptrisNode,
        value: *mut YeptrisNode,
    ) -> c_int;
}

/// The CBOR error taxonomy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CborErrorKind {
    /// Malformed or truncated CBOR (or trailing bytes).
    Parse,
    /// Ill-formed UTF-8 in a text string.
    Encoding,
    /// Nesting past the engine's depth guard (or tag chain past 64 links).
    Depth,
    /// The value has no CBOR spelling (aliases, non-decimal tags, ...).
    Unsupported,
    /// Allocation failure.
    Memory,
    /// Invalid argument.
    Argument,
    /// Any other engine failure.
    Other,
}

/// A CBOR codec failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CborError {
    /// The error class.
    pub kind: CborErrorKind,
    /// The engine's message (for decode errors it ends with
    /// `at byte <offset>`).
    pub message: String,
    /// 1-based line reported by the engine (0 when none — CBOR is a
    /// binary format; the byte offset is the position).
    pub line: u32,
    /// 1-based column reported by the engine (0 when none).
    pub column: u32,
    /// The byte offset of the failure, when the engine reported one.
    pub offset: Option<usize>,
}

impl CborError {
    /// Build a host-side error.
    pub fn new(kind: CborErrorKind, message: impl Into<String>) -> CborError {
        CborError {
            kind,
            message: message.into(),
            line: 0,
            column: 0,
            offset: None,
        }
    }

    /// Snapshot a `yeptris` crate error.
    pub fn from_engine(error: &yeptris::Error) -> CborError {
        let kind = match error.kind() {
            yeptris::ErrorKind::Parse => CborErrorKind::Parse,
            yeptris::ErrorKind::Encoding => CborErrorKind::Encoding,
            yeptris::ErrorKind::Depth => CborErrorKind::Depth,
            yeptris::ErrorKind::Unsupported | yeptris::ErrorKind::NotRepresentable => {
                CborErrorKind::Unsupported
            }
            yeptris::ErrorKind::Memory => CborErrorKind::Memory,
            yeptris::ErrorKind::Arg => CborErrorKind::Argument,
            _ => CborErrorKind::Other,
        };
        let message = error.message().unwrap_or("").to_string();
        CborError {
            kind,
            offset: parse_byte_offset(&message),
            message,
            line: error.line(),
            column: error.col(),
        }
    }
}

impl fmt::Display for CborError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)?;
        if let Some(offset) = self.offset {
            if !self.message.contains("byte") {
                write!(f, " at byte {offset}")?;
            }
        }
        Ok(())
    }
}

impl std::error::Error for CborError {}

/// Extract the `at byte <N>` position the engine appends to CBOR errors.
fn parse_byte_offset(message: &str) -> Option<usize> {
    let marker = "at byte ";
    let index = message.rfind(marker)?;
    let digits: String = message[index + marker.len()..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

fn last_error(status: i32) -> CborError {
    let mut line = 0u32;
    let mut column = 0u32;
    let message = unsafe {
        let ptr = yeptris_last_error(&mut line, &mut column);
        if ptr.is_null() {
            format!("CBOR operation failed (status {status})")
        } else {
            std::ffi::CStr::from_ptr(ptr).to_string_lossy().into_owned()
        }
    };
    // Size-only entries (`yeptris_cbor_encode_into`, `yeptris_cbor_diag_into`)
    // report no status directly; their error message carries
    // "cbor encode failed (status N)". Recover the status so the error
    // taxonomy stays exact.
    let status = if status == 0 {
        message
            .rfind("(status ")
            .and_then(|index| {
                let rest = &message[index + "(status ".len()..];
                let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                digits.parse().ok()
            })
            .unwrap_or(0)
    } else {
        status
    };
    let kind = match status {
        1 => CborErrorKind::Parse,
        2 => CborErrorKind::Memory,
        3 => CborErrorKind::Depth,
        4 => CborErrorKind::Encoding,
        5 => CborErrorKind::Other,
        6 => CborErrorKind::Argument,
        7 => CborErrorKind::Unsupported,
        8 => CborErrorKind::Other,
        _ => CborErrorKind::Other,
    };
    CborError {
        kind,
        offset: parse_byte_offset(&message),
        message,
        line,
        column,
    }
}

// ---------------------------------------------------------------------------
// Options
// ---------------------------------------------------------------------------

/// CBOR decode options.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DecodeOptions {
    /// Reject non-minimal length arguments and non-text-string map keys
    /// (`YEPTRIS_CBOR_STRICT`, the deterministic profile's input side).
    pub strict: bool,
}

impl DecodeOptions {
    /// Default (lenient) decode options.
    pub fn new() -> DecodeOptions {
        DecodeOptions::default()
    }

    /// Select the strict deterministic-input profile.
    pub fn strict(mut self, strict: bool) -> DecodeOptions {
        self.strict = strict;
        self
    }
}

/// CBOR encode options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodeOptions {
    /// Deterministic RFC 8949 §4.2.1 encoding (sorted map keys,
    /// shortest-form integers/lengths, preferred float widths, definite
    /// lengths). Default `true`.
    pub canonical: bool,
}

impl Default for EncodeOptions {
    fn default() -> EncodeOptions {
        EncodeOptions { canonical: true }
    }
}

impl EncodeOptions {
    /// The deterministic default.
    pub fn new() -> EncodeOptions {
        EncodeOptions::default()
    }

    /// Set the canonical (deterministic) mode.
    pub fn canonical(mut self, canonical: bool) -> EncodeOptions {
        self.canonical = canonical;
        self
    }
}

// ---------------------------------------------------------------------------
// Value -> engine document (bulk build)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Builder {
    entries: Vec<BuildEntry>,
    blob: Vec<u8>,
}

impl Builder {
    fn place(&mut self, op: u8, style: u8, bytes: &[u8]) -> Result<(), CborError> {
        let off = u32::try_from(self.blob.len())
            .map_err(|_| CborError::new(CborErrorKind::Argument, "CBOR input too large"))?;
        let len = u32::try_from(bytes.len())
            .map_err(|_| CborError::new(CborErrorKind::Argument, "CBOR value too large"))?;
        self.blob.extend_from_slice(bytes);
        self.entries.push(BuildEntry {
            op,
            style,
            reserved: 0,
            off,
            len,
        });
        Ok(())
    }

    fn simple(&mut self, op: u8) -> Result<(), CborError> {
        self.entries.push(BuildEntry {
            op,
            style: 0,
            reserved: 0,
            off: 0,
            len: 0,
        });
        Ok(())
    }

    fn scalar_plain(&mut self, text: &str) -> Result<(), CborError> {
        self.place(YEPTRIS_BUILD_SCALAR, YEPTRIS_STYLE_PLAIN, text.as_bytes())
    }

    fn push(&mut self, value: &Value) -> Result<(), CborError> {
        match value {
            Value::Null => self.scalar_plain("null"),
            Value::Bool(true) => self.scalar_plain("true"),
            Value::Bool(false) => self.scalar_plain("false"),
            Value::Number(yeptris::Number::I64(number)) => self.scalar_plain(&number.to_string()),
            Value::Number(yeptris::Number::U64(number)) => self.scalar_plain(&number.to_string()),
            Value::Number(yeptris::Number::F64(number)) => self.scalar_plain(&float_text(*number)),
            Value::String(text) => self.place(
                YEPTRIS_BUILD_SCALAR,
                YEPTRIS_STYLE_DOUBLE_QUOTED,
                text.as_bytes(),
            ),
            Value::Sequence(items) => {
                self.simple(YEPTRIS_BUILD_SEQ)?;
                for item in items {
                    self.push(item)?;
                }
                self.simple(YEPTRIS_BUILD_END)
            }
            Value::Mapping(mapping) => {
                self.simple(YEPTRIS_BUILD_MAP)?;
                for (key, item) in &mapping.0 {
                    self.push(key)?;
                    self.push(item)?;
                }
                self.simple(YEPTRIS_BUILD_END)
            }
            Value::Tagged(tagged) => {
                self.push(&tagged.value)?;
                self.place(YEPTRIS_BUILD_TAG, 0, tagged.tag.as_bytes())
            }
        }
    }
}

/// The engine's YAML float spelling (the resolver's typing input, byte
/// for byte the engine emitter's `float_text`): non-finite words, signed
/// zero, shortest round-trip digits with a fraction (`1.0e+300`, not
/// `1e300`, so the plain scalar always resolves to a float).
fn float_text(value: f64) -> String {
    if value.is_nan() {
        return ".nan".to_string();
    }
    if value.is_infinite() {
        return if value > 0.0 { ".inf" } else { "-.inf" }.to_string();
    }
    let mut out = String::with_capacity(32);
    if value.is_sign_negative() {
        out.push('-');
    }
    if value == 0.0 {
        out.push_str("0.0");
        return out;
    }
    let sci = format!("{:e}", value.abs());
    let (mantissa, exponent) = sci.split_once('e').expect("LowerExp writes an exponent");
    let exponent: i32 = exponent.parse().expect("LowerExp exponent is an integer");
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let len = digits.len() as i32;
    let k = exponent + 1;
    if (-3..=16).contains(&k) {
        if k <= 0 {
            out.push_str("0.");
            out.extend(std::iter::repeat_n('0', (-k) as usize));
            out.push_str(&digits);
        } else if k < len {
            out.push_str(&digits[..k as usize]);
            out.push('.');
            out.push_str(&digits[k as usize..]);
        } else {
            out.push_str(&digits);
            out.extend(std::iter::repeat_n('0', (k - len) as usize));
            out.push_str(".0");
        }
        return out;
    }
    out.push_str(&digits[..1]);
    out.push('.');
    if len == 1 {
        out.push('0');
    } else {
        out.push_str(&digits[1..]);
    }
    out.push('e');
    out.push(if exponent < 0 { '-' } else { '+' });
    out.push_str(&format!("{:02}", exponent.unsigned_abs()));
    out
}

/// The CBOR number-word spelling the engine's CBOR number kernel accepts
/// for non-finite floats (`NaN`, `Infinity`, `-Infinity`).
fn cbor_float_word(value: f64) -> &'static str {
    if value.is_nan() {
        "NaN"
    } else if value > 0.0 {
        "Infinity"
    } else {
        "-Infinity"
    }
}

/// Whether a value tree carries a non-finite float.
fn has_non_finite(value: &Value) -> bool {
    match value {
        Value::Number(yeptris::Number::F64(number)) => !number.is_finite(),
        Value::Sequence(items) => items.iter().any(has_non_finite),
        Value::Mapping(mapping) => mapping
            .0
            .iter()
            .any(|(key, item)| has_non_finite(key) || has_non_finite(item)),
        Value::Tagged(tagged) => has_non_finite(&tagged.value),
        _ => false,
    }
}

/// Rewrite non-finite floats as explicitly `xsd:float`-tagged YAML words
/// (`!!float NaN`), because the engine's DOM resolver types the CBOR
/// number words (`NaN`, `Infinity`, `-Infinity`) as strings; after the
/// YAML parse the explicit tag is cleared again (the node keeps
/// `tag_id = FLOAT`, which is what the CBOR encoder reads).
fn with_cbor_float_words(value: &Value) -> Value {
    match value {
        Value::Number(yeptris::Number::F64(number)) if !number.is_finite() => {
            Value::Tagged(Box::new(yeptris::Tagged {
                tag: "tag:yaml.org,2002:float".to_string(),
                value: Value::String(cbor_float_word(*number).to_string()),
            }))
        }
        Value::Sequence(items) => {
            Value::Sequence(items.iter().map(with_cbor_float_words).collect())
        }
        Value::Mapping(mapping) => Value::Mapping(yeptris::Mapping(
            mapping
                .0
                .iter()
                .map(|(key, item)| (with_cbor_float_words(key), with_cbor_float_words(item)))
                .collect(),
        )),
        Value::Tagged(tagged) => Value::Tagged(Box::new(yeptris::Tagged {
            tag: tagged.tag.clone(),
            value: with_cbor_float_words(&tagged.value),
        })),
        other => other.clone(),
    }
}

fn is_yaml_float_tag(tag: &[u8]) -> bool {
    tag == b"tag:yaml.org,2002:float" || tag == b"!!float" || tag == b"!<tag:yaml.org,2002:float>"
}

/// Clear the explicit YAML `!!float` tag from the nodes that carry it,
/// leaving the resolved `tag_id = FLOAT` the CBOR encoder reads.
fn clear_yaml_float_tags(document: YeptrisDocument) {
    unsafe fn walk(node: YeptrisNode) {
        if node.is_null() {
            return;
        }
        if yeptris_node_tag_id(node) == YEPTRIS_TAG_FLOAT {
            let mut len = 0usize;
            let ptr = yeptris_node_tag(node, &mut len);
            if !ptr.is_null()
                && len > 0
                && is_yaml_float_tag(std::slice::from_raw_parts(ptr as *const u8, len))
            {
                yeptris_node_set_tag(node, b"".as_ptr() as *const c_char, 0);
            }
        }
        match yeptris_node_kind(node) {
            YEPTRIS_NODE_SEQUENCE => {
                let count = yeptris_node_seq_count(node);
                for index in 0..count {
                    walk(yeptris_node_seq_at(node, index));
                }
            }
            YEPTRIS_NODE_MAPPING => {
                let count = yeptris_node_map_count(node);
                for index in 0..count {
                    let mut key: YeptrisNode = std::ptr::null_mut();
                    let mut value: YeptrisNode = std::ptr::null_mut();
                    if yeptris_node_map_at(node, index, &mut key, &mut value) == 0 {
                        walk(key);
                        walk(value);
                    }
                }
            }
            _ => {}
        }
    }
    unsafe {
        let count = yeptris_document_count(document);
        for index in 0..count {
            walk(yeptris_document_root(document, index));
        }
    }
}

/// A raw engine document handle with its value buffer kept alive while
/// the handle exists (the YAML emitter borrows its output).
struct RawDocument {
    handle: YeptrisDocument,
    /// Owned input for documents parsed from YAML text (the engine's
    /// scalar views borrow the parse buffer; it must outlive the handle).
    _input: Vec<u8>,
}

impl RawDocument {
    fn from_value(value: &Value) -> Result<RawDocument, CborError> {
        if has_non_finite(value) {
            // Non-finite floats: the engine's CBOR number kernel expects
            // the CBOR words (NaN / Infinity / -Infinity) in a FLOAT
            // node; build through the engine's YAML emitter/parser with
            // an explicit float tag, then clear the tag.
            let transformed = with_cbor_float_words(value);
            let yaml =
                yeptris::to_string(&transformed).map_err(|error| CborError::from_engine(&error))?;
            let document = RawDocument::from_yaml_text(yaml.as_bytes())?;
            clear_yaml_float_tags(document.handle);
            return Ok(document);
        }
        let mut builder = Builder::default();
        builder.push(value)?;
        let handle = unsafe { yeptris_document_new() };
        if handle.is_null() {
            return Err(CborError::new(
                CborErrorKind::Memory,
                "the engine could not allocate a document",
            ));
        }
        let status = unsafe {
            yeptris_document_build(
                handle,
                builder.entries.as_ptr(),
                builder.entries.len(),
                builder.blob.as_ptr() as *const c_char,
                builder.blob.len(),
            )
        };
        if status != YEPTRIS_OK {
            let error = last_error(status);
            unsafe { yeptris_document_free(handle) };
            return Err(error);
        }
        Ok(RawDocument {
            handle,
            _input: Vec::new(),
        })
    }

    fn from_bytes_cbor(input: &[u8], options: &DecodeOptions) -> Result<RawDocument, CborError> {
        let mut status: YeptrisStatus = YEPTRIS_OK;
        let opts = if options.strict {
            YEPTRIS_CBOR_STRICT
        } else {
            0
        };
        let handle = unsafe {
            yeptris_cbor_decode(
                input.as_ptr() as *const c_void,
                input.len(),
                opts,
                &mut status,
            )
        };
        if handle.is_null() {
            return Err(last_error(status));
        }
        Ok(RawDocument {
            handle,
            _input: Vec::new(),
        })
    }

    fn from_yaml_text(text: &[u8]) -> Result<RawDocument, CborError> {
        let mut status: YeptrisStatus = YEPTRIS_OK;
        // Keep an owned copy of the parse buffer: the engine's scalar
        // views borrow it for the document's lifetime.
        let owned = text.to_vec();
        let handle =
            unsafe { yeptris_parse(owned.as_ptr() as *const c_char, owned.len(), &mut status) };
        if handle.is_null() {
            return Err(last_error(status));
        }
        Ok(RawDocument {
            handle,
            _input: owned,
        })
    }

    /// Serialize the document to YAML bytes owned by the caller (used to
    /// materialize a `Value` through the engine's typing SSOT).
    fn to_yaml(&self) -> Result<Vec<u8>, CborError> {
        let mut len = 0usize;
        let ptr = unsafe { yeptris_serialize(self.handle, &mut len) };
        if ptr.is_null() {
            return Err(CborError::new(
                CborErrorKind::Other,
                "the engine could not emit the document",
            ));
        }
        let bytes = unsafe { std::slice::from_raw_parts(ptr as *const u8, len) }.to_vec();
        unsafe { yeptris_free(ptr as *mut c_void) };
        Ok(bytes)
    }
}

impl Drop for RawDocument {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { yeptris_document_free(self.handle) };
        }
    }
}

fn raw_to_value(document: &RawDocument) -> Result<Value, CborError> {
    let yaml = document.to_yaml()?;
    let doc = yeptris::Document::parse(&yaml).map_err(|error| CborError::from_engine(&error))?;
    Value::from_document(&doc).map_err(|error| CborError::from_engine(&error))
}

// ---------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------

/// Decode one CBOR data item into a [`Value`] (engine default decode).
pub fn decode(input: &[u8]) -> Result<Value, CborError> {
    decode_with(input, &DecodeOptions::default())
}

/// Decode one CBOR data item with explicit options.
pub fn decode_with(input: &[u8], options: &DecodeOptions) -> Result<Value, CborError> {
    if !options.strict {
        return yeptris::cbor::decode(input).map_err(|error| CborError::from_engine(&error));
    }
    let document = RawDocument::from_bytes_cbor(input, options)?;
    raw_to_value(&document)
}

/// Encode a [`Value`] as one deterministic CBOR data item (RFC 8949
/// §4.2.1 core deterministic profile).
pub fn encode(value: &Value) -> Result<Vec<u8>, CborError> {
    encode_with(value, &EncodeOptions::default())
}

/// Encode a [`Value`] as one CBOR data item with explicit options.
pub fn encode_with(value: &Value, options: &EncodeOptions) -> Result<Vec<u8>, CborError> {
    let document = RawDocument::from_value(value)?;
    let opts = if options.canonical {
        YEPTRIS_CBOR_CANONICAL
    } else {
        0
    };
    let needed =
        unsafe { yeptris_cbor_encode_into(document.handle, opts, std::ptr::null_mut(), 0) };
    if needed == 0 {
        return Err(last_error(YEPTRIS_OK));
    }
    let mut buffer = vec![0u8; needed];
    let written = unsafe {
        yeptris_cbor_encode_into(
            document.handle,
            opts,
            buffer.as_mut_ptr() as *mut c_void,
            buffer.len(),
        )
    };
    if written != needed {
        return Err(last_error(YEPTRIS_OK));
    }
    Ok(buffer)
}

/// Render a CBOR data item in RFC 8949 §8 diagnostic notation.
pub fn diagnostic(input: &[u8]) -> Result<String, CborError> {
    diagnostic_with(input, false)
}

/// Render a CBOR data item in diagnostic notation; `ascii_only` escapes
/// non-ASCII code points (`YEPTRIS_CBOR_DIAG_ASCII`).
pub fn diagnostic_with(input: &[u8], ascii_only: bool) -> Result<String, CborError> {
    let mut status: YeptrisStatus = YEPTRIS_OK;
    let opts = if ascii_only {
        YEPTRIS_CBOR_DIAG_ASCII
    } else {
        0
    };
    let needed = unsafe {
        yeptris_cbor_diag_into(
            input.as_ptr() as *const c_void,
            input.len(),
            opts,
            std::ptr::null_mut(),
            0,
            &mut status,
        )
    };
    if needed == 0 {
        return Err(last_error(status));
    }
    let mut buffer = vec![0u8; needed + 1];
    let written = unsafe {
        yeptris_cbor_diag_into(
            input.as_ptr() as *const c_void,
            input.len(),
            opts,
            buffer.as_mut_ptr() as *mut c_char,
            buffer.len(),
            &mut status,
        )
    };
    if written == 0 {
        return Err(last_error(status));
    }
    buffer.truncate(written);
    String::from_utf8(buffer)
        .map_err(|_| CborError::new(CborErrorKind::Encoding, "diagnostic text is not UTF-8"))
}

/// Parse RFC 8949 §8 diagnostic notation back into canonical CBOR bytes.
pub fn from_diagnostic(text: &str) -> Result<Vec<u8>, CborError> {
    let mut status: YeptrisStatus = YEPTRIS_OK;
    let mut len = 0usize;
    let ptr = unsafe {
        yeptris_cbor_diag_parse(
            text.as_ptr() as *const c_char,
            text.len(),
            0,
            &mut len,
            &mut status,
        )
    };
    if ptr.is_null() {
        return Err(last_error(status));
    }
    let bytes = unsafe { std::slice::from_raw_parts(ptr as *const u8, len) }.to_vec();
    unsafe { yeptris_free(ptr as *mut c_void) };
    Ok(bytes)
}

/// Encode a [`Value`] through the engine's YAML-typing round trip: used
/// internally by tests to check that the engine's DOM typing matches the
/// value model.
#[doc(hidden)]
pub fn round_trip_yaml(value: &Value) -> Result<Value, CborError> {
    let yaml = yeptris::to_string(value).map_err(|error| CborError::from_engine(&error))?;
    let document = RawDocument::from_yaml_text(yaml.as_bytes())?;
    raw_to_value(&document)
}
