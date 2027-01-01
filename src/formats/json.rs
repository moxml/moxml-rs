//! JSON face over `yeptris::json` (moxml-rs#107).
//!
//! The engine's strict JSON route (RFC 8259) is the parser; this module
//! adds the harmonized document semantics moxml commits to:
//!
//! * **strict mode** — duplicate object keys are rejected by default with
//!   the spans of *both* occurrences (the engine token tape carries the
//!   byte spans; the walk here enforces the policy);
//! * **raw tokens** — numbers and strings keep their exact source
//!   lexeme, span and JSON Pointer path;
//! * **non-finite policy** — RFC 8259 has no spelling for `NaN` /
//!   `Infinity`: the default rejects them (the engine's strict grammar);
//!   `NonFinitePolicy::Allow` delegates to the engine's JSON5 route
//!   (which accepts `NaN`/`Infinity` and the other JSON5 forms) and
//!   therefore cannot reject duplicate keys (`duplicate_keys` must be
//!   `LastWins`);
//! * **JSON Lines** — the line-delimited multi-document stream face
//!   (`lines`, `JsonLinesReader`, `parse_lines`/`parse_lines_with`),
//!   with per-line spans, blank-line policy and limits;
//! * **serializer primitives** — `serialize_checked` enforces the
//!   non-finite policy for serialization, `format_number` delegates to
//!   the engine's JSON number printer and `escape_string` to its JSON
//!   string writer. The JCS layer itself stays canon's contract.
//!
//! Existing helpers (`parse`, `serialize`, `serialize_with`, `Value`,
//! `SerializeOptions`, `Spacing`) are unchanged.

use std::collections::BTreeMap;
use std::fmt;
use std::os::raw::{c_char, c_void};
use std::result::Result as StdResult;

pub use yeptris::json::{SerializeOptions, Spacing};
pub use yeptris::{Error, ErrorKind, Result, Value};

/// Parse strict RFC 8259 JSON (the engine route; duplicate keys fold
/// last-value-wins). Use [`parse_document`] for strict policy options.
pub fn parse(input: &str) -> Result<Value> {
    yeptris::json::parse(input)
}

/// Serialize a value with the engine's default (compact) JSON writer.
pub fn serialize(value: &Value) -> Result<String> {
    yeptris::json::serialize(value)
}

/// Serialize a value with explicit separator options.
pub fn serialize_with(value: &Value, options: &SerializeOptions) -> Result<String> {
    yeptris::json::serialize_with(value, options)
}

// ---------------------------------------------------------------------------
// Spans and raw tokens
// ---------------------------------------------------------------------------

/// A source span in the parsed input: half-open byte range and 1-based
/// line/column positions (columns count Unicode scalar values).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    /// Byte offset of the first byte (inclusive).
    pub start: usize,
    /// Byte offset one past the last byte (exclusive).
    pub end: usize,
    /// 1-based line of `start`.
    pub line: usize,
    /// 1-based column of `start`.
    pub column: usize,
    /// 1-based line of `end`.
    pub end_line: usize,
    /// 1-based column of `end`.
    pub end_column: usize,
}

impl Span {
    /// The span's length in bytes.
    pub fn byte_len(&self) -> usize {
        self.end.saturating_sub(self.start)
    }
}

/// The kind of a raw JSON token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RawTokenKind {
    /// A string token (source lexeme includes the quotes and any escapes).
    String,
    /// A number token (its exact source lexeme).
    Number,
}

/// One raw number or text token: its exact source lexeme, span, JSON
/// Pointer path and whether it is an object key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawToken {
    /// String or number.
    pub kind: RawTokenKind,
    /// The exact source lexeme (string tokens include the quotes).
    pub raw: String,
    /// The lexeme's source span.
    pub span: Span,
    /// RFC 6901 JSON Pointer to the token.
    pub path: String,
    /// Whether the token is a string in object-key position.
    pub key: bool,
}

/// A line index for byte-offset to line/column conversion.
struct LineIndex<'a> {
    source: &'a str,
    starts: Vec<usize>,
}

impl<'a> LineIndex<'a> {
    fn new(source: &'a str) -> LineIndex<'a> {
        let mut starts = vec![0usize];
        for (offset, byte) in source.bytes().enumerate() {
            if byte == b'\n' {
                starts.push(offset + 1);
            }
        }
        LineIndex { source, starts }
    }

    fn position(&self, offset: usize) -> (usize, usize) {
        let clamped = offset.min(self.source.len());
        let line_index = self
            .starts
            .partition_point(|start| *start <= clamped)
            .saturating_sub(1);
        let line_start = self.starts[line_index];
        let column = self.source[line_start..clamped].chars().count() + 1;
        (line_index + 1, column)
    }

    fn span(&self, start: usize, end: usize) -> Span {
        let (line, column) = self.position(start);
        let (end_line, end_column) = self.position(end);
        Span {
            start,
            end,
            line,
            column,
            end_line,
            end_column,
        }
    }
}

// ---------------------------------------------------------------------------
// Policy options and error type
// ---------------------------------------------------------------------------

/// Duplicate object-key policy for [`parse_document`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum DuplicateKeys {
    /// Reject a duplicate key with the spans of both occurrences (default).
    #[default]
    Reject,
    /// Fold duplicates last-value-wins (the engine's mapping semantics).
    LastWins,
}

/// `NaN` / `Infinity` policy for parsing and serialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum NonFinitePolicy {
    /// Reject non-finite numbers (RFC 8259 has no spelling for them).
    #[default]
    Reject,
    /// Accept the engine's lenient JSON5 spellings on parse (`NaN`,
    /// `Infinity`, `-Infinity`, ...) and the engine's `.nan`/`.inf`
    /// string spelling on serialize.
    Allow,
}

/// JSON parse policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseOptions {
    /// Duplicate object-key policy. Applies to the strict route; the
    /// lenient JSON5 route (`non_finite = Allow`) folds last-wins and
    /// requires `LastWins` here.
    pub duplicate_keys: DuplicateKeys,
    /// `NaN` / `Infinity` policy.
    pub non_finite: NonFinitePolicy,
    /// Capture raw number/string tokens with their source spans.
    pub raw_tokens: bool,
    /// Maximum container nesting depth (the strict engine route caps at
    /// 256; a lower cap is enforced here).
    pub max_depth: Option<usize>,
}

impl Default for ParseOptions {
    fn default() -> ParseOptions {
        ParseOptions {
            duplicate_keys: DuplicateKeys::Reject,
            non_finite: NonFinitePolicy::Reject,
            raw_tokens: false,
            max_depth: None,
        }
    }
}

impl ParseOptions {
    /// Default strict options (reject duplicates, reject non-finite,
    /// no raw-token capture).
    pub fn new() -> ParseOptions {
        ParseOptions::default()
    }

    /// Set the duplicate-key policy.
    pub fn with_duplicate_keys(mut self, policy: DuplicateKeys) -> ParseOptions {
        self.duplicate_keys = policy;
        self
    }

    /// Set the non-finite policy.
    pub fn with_non_finite(mut self, policy: NonFinitePolicy) -> ParseOptions {
        self.non_finite = policy;
        self
    }

    /// Capture raw tokens.
    pub fn with_raw_tokens(mut self, capture: bool) -> ParseOptions {
        self.raw_tokens = capture;
        self
    }

    /// Set the maximum container nesting depth.
    pub fn with_max_depth(mut self, depth: usize) -> ParseOptions {
        self.max_depth = Some(depth);
        self
    }
}

/// The JSON error taxonomy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JsonErrorKind {
    /// Malformed JSON.
    Parse,
    /// A duplicate object key under [`DuplicateKeys::Reject`].
    DuplicateKey,
    /// A non-finite number under [`NonFinitePolicy::Reject`].
    NonFinite,
    /// Container nesting past the configured limit.
    DepthLimit,
    /// The requested policy combination is not supported.
    Unsupported,
    /// Ill-formed encoding.
    Encoding,
    /// Allocation failure.
    Memory,
    /// Engine I/O failure.
    Io,
    /// Any other engine failure.
    Other,
}

/// Both occurrences of a duplicate object key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateKey {
    /// The decoded key text.
    pub key: String,
    /// The span of the first occurrence's string lexeme.
    pub first: Span,
    /// The span of the duplicate occurrence's string lexeme.
    pub second: Span,
    /// JSON Pointer of the object containing the key.
    pub path: String,
}

/// A JSON parse or policy failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonError {
    /// The error class.
    pub kind: JsonErrorKind,
    /// Human-readable message.
    pub message: String,
    /// 1-based line (0 when the failure has no position).
    pub line: usize,
    /// 1-based column (0 when the failure has no position).
    pub column: usize,
    /// Byte offset into the input, when known.
    pub offset: Option<usize>,
    /// JSON Pointer path of the offending value, when known.
    pub path: Option<String>,
    /// The duplicate-key detail under [`JsonErrorKind::DuplicateKey`]
    /// (boxed: keeps the error type small for the hot `Result` paths).
    pub duplicate: Option<Box<DuplicateKey>>,
}

impl JsonError {
    /// Build an error without position details.
    pub fn new(kind: JsonErrorKind, message: impl Into<String>) -> JsonError {
        JsonError {
            kind,
            message: message.into(),
            line: 0,
            column: 0,
            offset: None,
            path: None,
            duplicate: None,
        }
    }

    /// Snapshot a `yeptris` engine failure.
    pub fn from_engine(error: &yeptris::Error) -> JsonError {
        let kind = match error.kind() {
            ErrorKind::Parse => JsonErrorKind::Parse,
            ErrorKind::Encoding => JsonErrorKind::Encoding,
            ErrorKind::Memory => JsonErrorKind::Memory,
            ErrorKind::Io => JsonErrorKind::Io,
            ErrorKind::Depth => JsonErrorKind::DepthLimit,
            _ => JsonErrorKind::Other,
        };
        let (line, column) = (error.line() as usize, error.col() as usize);
        JsonError {
            kind,
            message: error
                .message()
                .map(str::to_string)
                .unwrap_or_else(|| format!("{:?}", error.kind())),
            line,
            column,
            offset: None,
            path: None,
            duplicate: None,
        }
    }
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)?;
        if self.line > 0 {
            write!(f, " (line {}, column {})", self.line, self.column)?;
        }
        if let Some(path) = &self.path {
            if !path.is_empty() {
                write!(f, " at {path}")?;
            }
        }
        Ok(())
    }
}

impl std::error::Error for JsonError {}

/// A parsed JSON document: the value, and the raw tokens when requested.
#[derive(Debug, Clone, PartialEq)]
pub struct JsonDocument {
    /// The parsed value tree (engine `Value` model).
    pub value: Value,
    /// Raw number/string tokens in source order (empty unless
    /// `ParseOptions::raw_tokens` was set).
    pub tokens: Vec<RawToken>,
}

impl JsonDocument {
    /// The parsed value tree.
    pub fn value(&self) -> &Value {
        &self.value
    }

    /// The captured raw tokens in source order.
    pub fn tokens(&self) -> &[RawToken] {
        &self.tokens
    }

    /// Consume into the value tree.
    pub fn into_value(self) -> Value {
        self.value
    }
}

// ---------------------------------------------------------------------------
// Strict parse walk (duplicate keys, raw tokens, depth, spans)
// ---------------------------------------------------------------------------

/// Escape a JSON Pointer reference token (RFC 6901 §3).
fn escape_pointer(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

/// Decode the interior of a JSON string token (escapes resolved) using
/// the JSON parser itself.
fn decode_json_string(raw_interior: &str) -> String {
    let quoted = format!("\"{raw_interior}\"");
    serde_json::from_str::<String>(&quoted).unwrap_or_else(|_| raw_interior.to_string())
}

enum Frame {
    Sequence {
        path: String,
        index: usize,
    },
    Mapping {
        path: String,
        keys: BTreeMap<String, Span>,
        pending: Option<(String, String)>,
    },
}

fn value_path(stack: &mut [Frame]) -> String {
    match stack.last_mut() {
        None => String::new(),
        Some(Frame::Sequence { path, index }) => {
            let child = format!("{}/{}", path, index);
            *index += 1;
            child
        }
        Some(Frame::Mapping { path, pending, .. }) => {
            let (_, escaped) = pending
                .take()
                .unwrap_or_else(|| (String::new(), String::new()));
            format!("{}/{}", path, escaped)
        }
    }
}

fn strict_walk(
    source: &str,
    options: &ParseOptions,
    tape: &yeptris::json::Tape<'_>,
) -> StdResult<Vec<RawToken>, JsonError> {
    use yeptris::json::record;

    let columns = tape
        .columns()
        .map_err(|error| JsonError::from_engine(&error))?;
    let kinds = columns.kinds();
    let offs = columns.offs();
    let lens = columns.lens();
    let lines = LineIndex::new(source);
    let mut tokens: Vec<RawToken> = Vec::new();
    let mut stack: Vec<Frame> = Vec::new();
    let mut duplicate: Option<DuplicateKey> = None;

    for index in 1..columns.count() {
        let kind = kinds[index];
        let off = offs[index] as usize;
        let len = lens[index] as usize;
        match kind {
            record::SEQ_OPEN | record::MAP_OPEN => {
                if let Some(limit) = options.max_depth {
                    if stack.len() + 1 > limit {
                        let span = lines.span(off, off);
                        let mut error = JsonError::new(
                            JsonErrorKind::DepthLimit,
                            format!(
                                "JSON nesting depth {} exceeds the limit {}",
                                stack.len() + 1,
                                limit
                            ),
                        );
                        error.line = span.line;
                        error.column = span.column;
                        error.offset = Some(off);
                        return Err(error);
                    }
                }
                let path = value_path(&mut stack);
                if kind == record::SEQ_OPEN {
                    stack.push(Frame::Sequence { path, index: 0 });
                } else {
                    stack.push(Frame::Mapping {
                        path,
                        keys: BTreeMap::new(),
                        pending: None,
                    });
                }
            }
            record::CLOSE => {
                let _ = stack.pop();
            }
            _ => {
                let is_key = matches!(stack.last(), Some(Frame::Mapping { pending: None, .. }));
                if kind == record::STR {
                    let raw_end = off.saturating_add(len);
                    let lexeme_start = off.saturating_sub(1);
                    let lexeme_end = raw_end.saturating_add(1).min(source.len());
                    let raw = source
                        .get(lexeme_start..lexeme_end)
                        .unwrap_or_default()
                        .to_string();
                    let span = lines.span(lexeme_start, lexeme_end);
                    if is_key {
                        let interior = source.get(off..raw_end).unwrap_or_default();
                        let decoded = decode_json_string(interior);
                        let (object_path, escaped) = match stack.last_mut() {
                            Some(Frame::Mapping {
                                path,
                                keys,
                                pending,
                            }) => {
                                let escaped = escape_pointer(&decoded);
                                let object_path = path.clone();
                                if options.duplicate_keys == DuplicateKeys::Reject {
                                    if let Some(previous) = keys.get(&decoded) {
                                        let detail = DuplicateKey {
                                            key: decoded.clone(),
                                            first: *previous,
                                            second: span,
                                            path: object_path.clone(),
                                        };
                                        if duplicate.is_none() {
                                            duplicate = Some(detail);
                                        }
                                    }
                                }
                                keys.entry(decoded.clone()).or_insert(span);
                                *pending = Some((decoded.clone(), escaped.clone()));
                                (object_path, escaped)
                            }
                            _ => (String::new(), escape_pointer(&decoded)),
                        };
                        let token_path = if object_path.is_empty() {
                            format!("/{escaped}")
                        } else {
                            format!("{object_path}/{escaped}")
                        };
                        if options.raw_tokens && duplicate.is_none() {
                            tokens.push(RawToken {
                                kind: RawTokenKind::String,
                                raw,
                                span,
                                path: token_path,
                                key: true,
                            });
                        }
                    } else {
                        let path = value_path(&mut stack);
                        if options.raw_tokens && duplicate.is_none() {
                            tokens.push(RawToken {
                                kind: RawTokenKind::String,
                                raw,
                                span,
                                path,
                                key: false,
                            });
                        }
                    }
                } else if matches!(kind, record::INT | record::FLOAT) {
                    let span = lines.span(off, off + len);
                    let path = value_path(&mut stack);
                    if options.raw_tokens && duplicate.is_none() {
                        let raw = source.get(off..off + len).unwrap_or_default().to_string();
                        tokens.push(RawToken {
                            kind: RawTokenKind::Number,
                            raw,
                            span,
                            path,
                            key: false,
                        });
                    }
                } else {
                    // TRUE / FALSE / NULL carry no span; consume a map key.
                    let _ = value_path(&mut stack);
                }
            }
        }
        if let Some(detail) = duplicate.take() {
            let mut error = JsonError::new(
                JsonErrorKind::DuplicateKey,
                format!("duplicate object key {:?}", detail.key),
            );
            error.line = detail.second.line;
            error.column = detail.second.column;
            error.offset = Some(detail.second.start);
            error.path = Some(detail.path.clone());
            error.duplicate = Some(Box::new(detail));
            return Err(error);
        }
    }
    Ok(tokens)
}

/// Parse JSON with the full strict policy (duplicate-key rejection with
/// spans, raw-token capture, non-finite policy, depth limit).
pub fn parse_document(input: &str, options: &ParseOptions) -> StdResult<JsonDocument, JsonError> {
    if options.non_finite == NonFinitePolicy::Allow {
        if options.raw_tokens {
            return Err(JsonError::new(
                JsonErrorKind::Unsupported,
                "raw-token capture requires the strict JSON route (non_finite = reject)",
            ));
        }
        if options.duplicate_keys == DuplicateKeys::Reject {
            return Err(JsonError::new(
                JsonErrorKind::Unsupported,
                "non_finite = allow uses the engine's JSON5 route, which folds duplicate keys; \
                 set duplicate_keys = last_wins",
            ));
        }
        let value = parse_lenient(input).map_err(|mut error| {
            if let Some(limit) = options.max_depth {
                let _ = limit;
            }
            // Position the error at line 1, column 0 when the engine did
            // not report one.
            if error.line == 0 {
                error.line = 1;
            }
            error
        })?;
        if let Some(limit) = options.max_depth {
            if let Some(depth) = value_depth(&value) {
                if depth > limit {
                    return Err(JsonError::new(
                        JsonErrorKind::DepthLimit,
                        format!("JSON nesting depth {depth} exceeds the limit {limit}"),
                    ));
                }
            }
        }
        return Ok(JsonDocument {
            value,
            tokens: Vec::new(),
        });
    }

    let tape = yeptris::json::Tape::parse(input).map_err(|error| JsonError::from_engine(&error))?;
    let tokens = strict_walk(input, options, &tape)?;
    let value = yeptris::json::parse(input).map_err(|error| JsonError::from_engine(&error))?;
    if let Some(limit) = options.max_depth {
        if let Some(depth) = value_depth(&value) {
            if depth > limit {
                return Err(JsonError::new(
                    JsonErrorKind::DepthLimit,
                    format!("JSON nesting depth {depth} exceeds the limit {limit}"),
                ));
            }
        }
    }
    Ok(JsonDocument { value, tokens })
}

/// Parse with the default strict options.
pub fn parse_strict(input: &str) -> StdResult<JsonDocument, JsonError> {
    parse_document(input, &ParseOptions::default())
}

/// The container nesting depth of a value (`[]` = 1, `[{}]` = 2).
fn value_depth(value: &Value) -> Option<usize> {
    fn walk(value: &Value, depth: usize, best: &mut usize) {
        match value {
            Value::Sequence(items) => {
                let d = depth + 1;
                if d > *best {
                    *best = d;
                }
                for item in items {
                    walk(item, d, best);
                }
            }
            Value::Mapping(map) => {
                let d = depth + 1;
                if d > *best {
                    *best = d;
                }
                for (key, item) in &map.0 {
                    walk(key, d, best);
                    walk(item, d, best);
                }
            }
            Value::Tagged(tagged) => walk(&tagged.value, depth, best),
            _ => {}
        }
    }
    let mut best = 0usize;
    walk(value, 0, &mut best);
    Some(best)
}

// ---------------------------------------------------------------------------
// Lenient route (JSON5) for NonFinitePolicy::Allow
// ---------------------------------------------------------------------------

mod ffi {
    use std::os::raw::{c_char, c_int, c_void};

    pub type YeptrisStatus = c_int;
    pub type YeptrisDocument = *mut c_void;
    pub const YEPTRIS_OK: c_int = 0;

    extern "C" {
        pub fn yeptris_json5_parse(
            buf: *const c_char,
            len: usize,
            status: *mut YeptrisStatus,
        ) -> YeptrisDocument;
        pub fn yeptris_serialize(doc: YeptrisDocument, len: *mut usize) -> *mut c_char;
        pub fn yeptris_document_free(doc: YeptrisDocument);
        pub fn yeptris_free(p: *mut c_void);
        pub fn yeptris_last_error(line: *mut u32, col: *mut u32) -> *const c_char;
        pub fn yeptris_d2s_json(d: f64, buf: *mut c_char) -> c_int;
    }
}

fn engine_status_error(status: i32) -> JsonError {
    let mut line = 0u32;
    let mut col = 0u32;
    let message = unsafe {
        let ptr = ffi::yeptris_last_error(&mut line, &mut col);
        if ptr.is_null() {
            format!("yeptris JSON5 parse failed (status {status})")
        } else {
            std::ffi::CStr::from_ptr(ptr).to_string_lossy().into_owned()
        }
    };
    let kind = match status {
        1 => JsonErrorKind::Parse,
        2 => JsonErrorKind::Memory,
        3 => JsonErrorKind::DepthLimit,
        4 => JsonErrorKind::Encoding,
        5 => JsonErrorKind::Io,
        _ => JsonErrorKind::Other,
    };
    JsonError {
        kind,
        message,
        line: line as usize,
        column: col as usize,
        offset: None,
        path: None,
        duplicate: None,
    }
}

fn parse_lenient(input: &str) -> StdResult<Value, JsonError> {
    // The engine's JSON5 route handles NaN/Infinity and the JSON5
    // grammar extensions. The value is materialized through the engine's
    // own emitter and YAML parser (the engine's typing SSOT) so the
    // returned tree is the same `yeptris::Value` model as every other
    // face.
    let mut status: ffi::YeptrisStatus = ffi::YEPTRIS_OK;
    let document = unsafe {
        ffi::yeptris_json5_parse(input.as_ptr() as *const c_char, input.len(), &mut status)
    };
    if document.is_null() {
        return Err(engine_status_error(status));
    }
    let mut len = 0usize;
    let yaml_ptr = unsafe { ffi::yeptris_serialize(document, &mut len) };
    if yaml_ptr.is_null() {
        unsafe { ffi::yeptris_document_free(document) };
        return Err(JsonError::new(
            JsonErrorKind::Other,
            "JSON5 document could not be emitted",
        ));
    }
    let yaml_bytes = unsafe { std::slice::from_raw_parts(yaml_ptr as *const u8, len) };
    let parsed = (|| -> StdResult<Value, JsonError> {
        let doc =
            yeptris::Document::parse(yaml_bytes).map_err(|error| JsonError::from_engine(&error))?;
        Value::from_document(&doc).map_err(|error| JsonError::from_engine(&error))
    })();
    unsafe {
        ffi::yeptris_free(yaml_ptr as *mut c_void);
        ffi::yeptris_document_free(document);
    }
    parsed
}

// ---------------------------------------------------------------------------
// Serializer primitives
// ---------------------------------------------------------------------------

fn find_non_finite(value: &Value, path: &str) -> Option<(String, f64)> {
    match value {
        Value::Number(yeptris::Number::F64(number)) if !number.is_finite() => {
            Some((path.to_string(), *number))
        }
        Value::Sequence(items) => {
            for (index, item) in items.iter().enumerate() {
                if let Some(hit) = find_non_finite(item, &format!("{path}/{index}")) {
                    return Some(hit);
                }
            }
            None
        }
        Value::Mapping(map) => {
            for (key, item) in &map.0 {
                let key_text = match key {
                    Value::String(text) => text.clone(),
                    other => format!("{other:?}"),
                };
                let child = format!("{path}/{}", escape_pointer(&key_text));
                if let Some(hit) = find_non_finite(item, &child) {
                    return Some(hit);
                }
            }
            None
        }
        Value::Tagged(tagged) => find_non_finite(&tagged.value, path),
        _ => None,
    }
}

/// Serialize with an explicit non-finite policy.
///
/// `Reject` (RFC 8259) walks the value tree and fails with
/// [`JsonErrorKind::NonFinite`] naming the JSON Pointer path of a `NaN`
/// or `Infinity`; `Allow` delegates to the engine, which spells them as
/// the `".nan"` / `".inf"` strings.
pub fn serialize_checked(
    value: &Value,
    options: &SerializeOptions,
    non_finite: NonFinitePolicy,
) -> StdResult<String, JsonError> {
    if non_finite == NonFinitePolicy::Reject {
        if let Some((path, number)) = find_non_finite(value, "") {
            let mut error = JsonError::new(
                JsonErrorKind::NonFinite,
                format!("non-finite number {number} has no RFC 8259 JSON spelling"),
            );
            error.path = Some(path);
            return Err(error);
        }
    }
    yeptris::json::serialize_with(value, options).map_err(|error| JsonError::from_engine(&error))
}

/// Serialize with the default compact options and the strict non-finite
/// policy.
pub fn serialize_strict(value: &Value) -> StdResult<String, JsonError> {
    serialize_checked(value, &SerializeOptions::new(), NonFinitePolicy::Reject)
}

/// Format a finite `f64` with the engine's JSON number printer
/// (`yeptris_d2s_json`, the same printer the JSON emitter uses). Non-finite
/// values are rejected with [`JsonErrorKind::NonFinite`].
pub fn format_number(value: f64) -> StdResult<String, JsonError> {
    if !value.is_finite() {
        return Err(JsonError::new(
            JsonErrorKind::NonFinite,
            format!("non-finite number {value} has no RFC 8259 JSON spelling"),
        ));
    }
    // The C contract pins YEPTRIS_D2S_JSON_MAX = 32; one extra byte for
    // a NUL terminator.
    let mut buffer = [0u8; 33];
    let written = unsafe { ffi::yeptris_d2s_json(value, buffer.as_mut_ptr() as *mut c_char) };
    let written = usize::try_from(written).map_err(|_| {
        JsonError::new(
            JsonErrorKind::Other,
            "the engine's JSON number printer failed",
        )
    })?;
    String::from_utf8(buffer[..written].to_vec()).map_err(|_| {
        JsonError::new(
            JsonErrorKind::Other,
            "the engine's JSON number printer produced invalid UTF-8",
        )
    })
}

/// Escape a string with the engine's JSON string writer (returns the
/// escaped content without the surrounding quotes).
pub fn escape_string(text: &str) -> StdResult<String, JsonError> {
    let serialized = yeptris::json::serialize(&Value::String(text.to_string()))
        .map_err(|error| JsonError::from_engine(&error))?;
    let trimmed = serialized.trim_end_matches('\n');
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(trimmed);
    Ok(unquoted.to_string())
}

// ---------------------------------------------------------------------------
// JSON Lines (multi-document stream face)
// ---------------------------------------------------------------------------

/// Blank-line policy for [`JsonLinesOptions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum BlankLines {
    /// Skip blank lines (whitespace-only lines carry no document).
    #[default]
    Skip,
    /// Reject blank lines.
    Reject,
}

/// JSON Lines reader options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonLinesOptions {
    /// Per-line JSON parse policy.
    pub parse: ParseOptions,
    /// Blank-line policy.
    pub blank_lines: BlankLines,
    /// Maximum bytes per line (not counting the line terminator).
    pub max_line_bytes: Option<usize>,
    /// Maximum number of documents in the stream.
    pub max_documents: Option<usize>,
}

impl Default for JsonLinesOptions {
    fn default() -> JsonLinesOptions {
        JsonLinesOptions {
            parse: ParseOptions::default(),
            blank_lines: BlankLines::Skip,
            max_line_bytes: None,
            max_documents: None,
        }
    }
}

/// One document of a JSON Lines stream.
#[derive(Debug, Clone, PartialEq)]
pub struct JsonLine {
    /// 1-based line number in the stream.
    pub line: usize,
    /// The line's source span (excluding the line terminator).
    pub span: Span,
    /// The parsed value.
    pub value: Value,
    /// Raw tokens when requested (spans are absolute offsets in the stream).
    pub tokens: Vec<RawToken>,
}

/// A JSON Lines stream failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonLinesError {
    /// A line failed JSON parsing/policy (the error's line/offset are
    /// absolute stream positions).
    Json { line: usize, error: JsonError },
    /// A blank line under [`BlankLines::Reject`].
    BlankLine { line: usize, span: Span },
    /// A line exceeded `max_line_bytes`.
    LineTooLong { line: usize, limit: usize },
    /// The stream exceeded `max_documents`.
    DocumentLimit { limit: usize },
}

impl fmt::Display for JsonLinesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JsonLinesError::Json { line, error } => {
                write!(f, "JSON Lines document at line {line}: {error}")
            }
            JsonLinesError::BlankLine { line, .. } => {
                write!(
                    f,
                    "blank line {line} is not allowed in the JSON Lines stream"
                )
            }
            JsonLinesError::LineTooLong { line, limit } => {
                write!(f, "JSON Lines line {line} exceeds the {limit}-byte limit")
            }
            JsonLinesError::DocumentLimit { limit } => {
                write!(f, "JSON Lines stream exceeds the {limit}-document limit")
            }
        }
    }
}

impl std::error::Error for JsonLinesError {}

/// The lazy JSON Lines reader (a stream of documents, one per line).
pub struct JsonLinesReader<'a> {
    input: &'a str,
    position: usize,
    line_number: usize,
    options: JsonLinesOptions,
    documents: usize,
    done: bool,
}

impl<'a> JsonLinesReader<'a> {
    fn next_line(&mut self) -> Option<(usize, usize, usize)> {
        if self.done || self.position >= self.input.len() {
            self.done = true;
            return None;
        }
        let start = self.position;
        let rest = &self.input[start..];
        let (content_len, next) = match rest.find('\n') {
            Some(offset) => {
                let mut content_end = start + offset;
                if content_end > start && self.input.as_bytes()[content_end - 1] == b'\r' {
                    content_end -= 1;
                }
                (content_end, start + offset + 1)
            }
            None => {
                let mut content_end = self.input.len();
                if content_end > start && self.input.as_bytes()[content_end - 1] == b'\r' {
                    content_end -= 1;
                }
                (content_end, self.input.len())
            }
        };
        self.position = next;
        self.line_number += 1;
        Some((self.line_number, start, content_len))
    }
}

impl<'a> Iterator for JsonLinesReader<'a> {
    type Item = StdResult<JsonLine, JsonLinesError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let (line, start, content_end) = self.next_line()?;
            let content = &self.input[start..content_end];
            let span = Span {
                start,
                end: content_end,
                line,
                column: 1,
                end_line: line,
                end_column: content.chars().count() + 1,
            };
            if content.trim().is_empty() {
                match self.options.blank_lines {
                    BlankLines::Skip => continue,
                    BlankLines::Reject => {
                        return Some(Err(JsonLinesError::BlankLine { line, span }));
                    }
                }
            }
            if let Some(limit) = self.options.max_line_bytes {
                if content.len() > limit {
                    return Some(Err(JsonLinesError::LineTooLong { line, limit }));
                }
            }
            if let Some(limit) = self.options.max_documents {
                if self.documents >= limit {
                    return Some(Err(JsonLinesError::DocumentLimit { limit }));
                }
            }
            self.documents += 1;
            match parse_document(content, &self.options.parse) {
                Ok(document) => {
                    let mut tokens = document.tokens;
                    for token in &mut tokens {
                        token.span.start += start;
                        token.span.end += start;
                    }
                    return Some(Ok(JsonLine {
                        line,
                        span,
                        value: document.value,
                        tokens,
                    }));
                }
                Err(mut error) => {
                    let local_line = error.line.max(1);
                    error.line = line + local_line - 1;
                    if let Some(offset) = &mut error.offset {
                        *offset += start;
                    }
                    return Some(Err(JsonLinesError::Json { line, error }));
                }
            }
        }
    }
}

/// A lazy reader over the JSON Lines stream in `input`.
pub fn lines(input: &str, options: JsonLinesOptions) -> JsonLinesReader<'_> {
    JsonLinesReader {
        input,
        position: 0,
        line_number: 0,
        options,
        documents: 0,
        done: false,
    }
}

/// Parse every document of a JSON Lines stream with explicit options.
pub fn parse_lines_with(
    input: &str,
    options: &JsonLinesOptions,
) -> StdResult<Vec<JsonLine>, JsonLinesError> {
    lines(input, options.clone()).collect()
}

/// Parse every document of a JSON Lines stream with default options.
pub fn parse_lines(input: &str) -> StdResult<Vec<JsonLine>, JsonLinesError> {
    parse_lines_with(input, &JsonLinesOptions::default())
}
