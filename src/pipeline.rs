//! End-to-end streaming XML pipeline with bounded-memory guarantees.
//!
//! The pipeline is a sync, `std::io::Read`-driven event flow:
//!
//! ```text
//! Read ──▶ incremental XML scanner ──▶ EventSink stages ──▶ Write / digest / records
//!          (chunked, bounded)           (composable wrappers)
//! ```
//!
//! Unlike [`crate::reader::Reader`] and [`crate::sax::parse`], which
//! materialize the whole document (or whole `&[u8]`), this module scans
//! the source in fixed-size chunks and never holds the document. Every
//! buffer the pipeline owns is tracked against
//! [`PipelineConfig::max_buffer_bytes`]: exceeding the cap aborts the
//! run with [`PipelineError::BufferLimit`], and
//! [`PipelineStats::peak_buffered_bytes`] records the high-water mark.
//!
//! # Stages
//!
//! Stages implement [`EventSink`] and compose by wrapping one another
//! ([`FilterSink`] wraps a downstream sink; [`Pipeline::run`] drives any
//! sink from a reader):
//!
//! - **Streaming C14N** — [`C14nSink`] renders Inclusive Canonical XML
//!   1.0/1.1 per W3C xml-c14n §2 (namespace declaration and attribute
//!   sorting, empty-element expansion, §2.4 escaping) directly to an
//!   `impl Write` or into [`DigestWriter`] for a streaming SHA-256
//!   canonical digest. Memory is bounded by the element nesting depth
//!   and the current namespace scope; text streams without buffering.
//! - **Streaming records** — [`RecordSink`] emits
//!   [`MaterializedRecord`]s through the same post-order contract as
//!   [`crate::materializer::materialize`], one record at a time.
//!   Element frames (attributes/namespace declarations) are held until
//!   the closing tag; text nodes coalesce between markup events. Both
//!   are bounded by `max_buffer_bytes`.
//! - **Streaming selector filter** — [`Selector`] is a streaming path
//!   matcher (a documented subset of XPath: `/a/b`, `//item`,
//!   `/root//item`, `*`, prefixed or local name tests; no predicates,
//!   axes, functions or namespace-URI resolution). [`FilterSink`]
//!   forwards only the events of the outermost matched subtrees, so it
//!   composes with any downstream sink (for example
//!   `FilterSink<RecordSink>` via [`Pipeline::select_records`]).
//!
//! # Bounded vs. materializing stages
//!
//! | Stage | Memory | Bounded by |
//! |---|---|---|
//! | XML scanner / [`Pipeline::run`] | bounded | `chunk_size` + `max_buffer_bytes` (single token cap) |
//! | [`C14nSink`] / [`DigestWriter`] / [`Pipeline::digest`] | bounded | nesting depth + namespace scope + `max_buffer_bytes`; text is streamed |
//! | [`RecordSink`] / [`Pipeline::materialize`] | bounded (record-windowed) | open-element frames + current text node <= `max_buffer_bytes` |
//! | [`FilterSink`] / [`Pipeline::select_records`] | bounded | same as the wrapped sink + selector state |
//! | XML Signature verification, XSD validation | **not provided** | these require the whole document/DOM; drive them from materialized records or the DOM API |
//!
//! The streaming scanner rejects documents the default parser policy
//! rejects: DOCTYPE declarations ([`Error::DoctypeForbidden`]), external
//! entities, malformed UTF-8 ([`Error::Encoding`]), undefined entity
//! references, nesting deeper than [`PipelineConfig::max_depth`], and
//! XML 1.0 well-formedness errors. Predefined (`&amp;`, `&lt;`, `&gt;`,
//! `&quot;`, `&apos;`) and numeric character references are expanded;
//! line-end normalization and attribute-value normalization follow the
//! same rules as the DOM parser. A document that is valid and fully
//! materializable under the default parser produces the same canonical
//! bytes, canonical digest and materialized records as the DOM path.

#![cfg(not(target_arch = "wasm32"))]

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{Read, Write};

use sha2::{Digest, Sha256};

use crate::document::{is_name_char, is_name_start, is_xml_char, valid_name, Error, XML_NS};
use crate::materializer::{MaterializedAttribute, MaterializedKind, MaterializedRecord};
use crate::sax::NamespaceBinding;

/// Failure of a streaming pipeline run.
#[derive(Debug)]
pub enum PipelineError {
    /// The XML layer rejected the input (malformed, encoding, policy,
    /// entity, namespace or depth errors).
    Xml(Error),
    /// A pipeline-owned buffer exceeded `max_buffer_bytes`.
    BufferLimit { limit: usize, requested: usize },
    /// A selector pattern is not in the supported streaming subset.
    Selector(String),
    /// The source reader or destination writer failed.
    Io(std::io::Error),
}

impl fmt::Display for PipelineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PipelineError::Xml(err) => write!(f, "{err}"),
            PipelineError::BufferLimit { limit, requested } => write!(
                f,
                "pipeline buffer limit exceeded: requested {requested} bytes, limit {limit} bytes"
            ),
            PipelineError::Selector(message) => write!(f, "invalid selector: {message}"),
            PipelineError::Io(err) => write!(f, "pipeline I/O error: {err}"),
        }
    }
}

impl std::error::Error for PipelineError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            PipelineError::Xml(err) => Some(err),
            PipelineError::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<Error> for PipelineError {
    fn from(err: Error) -> Self {
        PipelineError::Xml(err)
    }
}

impl From<std::io::Error> for PipelineError {
    fn from(err: std::io::Error) -> Self {
        PipelineError::Io(err)
    }
}

/// Result alias for pipeline operations.
pub type Result<T> = std::result::Result<T, PipelineError>;

/// Pipeline configuration and buffer policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipelineConfig {
    /// Bytes requested from the reader per fill (default 64 KiB). The
    /// effective chunk is reduced when `max_buffer_bytes` is small.
    pub chunk_size: usize,
    /// Hard cap on the pipeline-owned buffered bytes (default 1 MiB).
    /// Exceeding it fails the run with [`PipelineError::BufferLimit`].
    pub max_buffer_bytes: usize,
    /// Maximum element nesting depth (default 256, matching the DOM
    /// parser policy's `max_depth`).
    pub max_depth: usize,
    /// Include comments in the canonical form (default `false`).
    pub with_comments: bool,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        PipelineConfig {
            chunk_size: 64 * 1024,
            max_buffer_bytes: 1024 * 1024,
            max_depth: 256,
            with_comments: false,
        }
    }
}

/// Instrumentation for one pipeline run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PipelineStats {
    /// Bytes read from the source reader.
    pub bytes_in: u64,
    /// Bytes emitted by the sink (canonical bytes for [`C14nSink`];
    /// zero for record-only sinks).
    pub bytes_out: u64,
    /// High-water mark of pipeline-owned buffered bytes: the chunk and
    /// read buffers, the current token/attribute/text staging buffers,
    /// open-element frames and namespace scopes, and the sink's own
    /// reported [`EventSink::buffered_bytes`].
    pub peak_buffered_bytes: usize,
    /// Records emitted by the sink ([`RecordSink`]).
    pub records: u64,
}

/// A read-only view of the in-scope namespace bindings at an element.
#[derive(Debug, Clone)]
pub struct NamespaceScope {
    bindings: HashMap<Option<String>, String>,
    bytes: usize,
}

fn binding_bytes(prefix: &Option<String>, uri: &str) -> usize {
    prefix.as_ref().map_or(0, String::len) + uri.len() + 48
}

impl NamespaceScope {
    fn new() -> Self {
        let mut bindings = HashMap::new();
        bindings.insert(Some("xml".to_string()), XML_NS.to_string());
        NamespaceScope {
            bindings,
            bytes: binding_bytes(&Some("xml".to_string()), XML_NS),
        }
    }

    /// Resolves `prefix` (`None` is the default namespace) to its bound
    /// namespace URI. Unbound prefixes and the empty default namespace
    /// (`xmlns=""`) resolve to `None`.
    pub fn resolve(&self, prefix: Option<&str>) -> Option<&str> {
        let key = prefix.map(str::to_string);
        match self.bindings.get(&key).map(String::as_str) {
            Some("") | None => None,
            Some(uri) => Some(uri),
        }
    }

    /// All current non-empty bindings as `(prefix, uri)` pairs.
    pub fn iter(&self) -> impl Iterator<Item = (Option<&str>, &str)> {
        self.bindings
            .iter()
            .filter(|(_, uri)| !uri.is_empty())
            .map(|(prefix, uri)| (prefix.as_deref(), uri.as_str()))
    }

    fn apply(&mut self, prefix: Option<String>, uri: String) -> Option<String> {
        let old = self.bindings.get(&prefix).cloned();
        let old_size = old
            .as_ref()
            .map_or(0, |old_uri| binding_bytes(&prefix, old_uri));
        self.bytes = self.bytes.saturating_sub(old_size) + binding_bytes(&prefix, &uri);
        self.bindings.insert(prefix, uri)
    }

    fn restore(&mut self, prefix: Option<String>, previous: Option<String>) {
        let removed_size = self
            .bindings
            .get(&prefix)
            .map(|uri| binding_bytes(&prefix, uri))
            .unwrap_or(0);
        self.bytes = self.bytes.saturating_sub(removed_size);
        match previous {
            Some(uri) => {
                self.bytes += binding_bytes(&prefix, &uri);
                self.bindings.insert(prefix, uri);
            }
            None => {
                self.bindings.remove(&prefix);
            }
        }
    }

    fn bytes(&self) -> usize {
        self.bytes
    }
}

/// A start-element event delivered to an [`EventSink`].
pub struct StartElement<'a> {
    /// Qualified name as written in the source.
    pub name: &'a str,
    /// Regular attributes (namespace declarations excluded) as
    /// `(qualified name, normalized value)` in source order.
    pub attributes: &'a [(String, String)],
    /// Namespace declarations on this element in source order.
    pub namespaces: &'a [NamespaceBinding],
    /// In-scope namespace bindings including inherited ones.
    pub scope: &'a NamespaceScope,
    /// Element depth (document element = 0).
    pub depth: usize,
    /// Qualified names of all open elements, ending with this element.
    pub path: &'a [String],
}

impl StartElement<'_> {
    /// The prefix part of the element name, if any.
    pub fn prefix(&self) -> Option<&str> {
        self.name.split_once(':').map(|(prefix, _)| prefix)
    }

    /// The local part of the element name.
    pub fn local_name(&self) -> &str {
        self.name
            .split_once(':')
            .map_or(self.name, |(_, local)| local)
    }

    /// The resolved namespace URI of the element, if any.
    pub fn namespace_uri(&self) -> Option<&str> {
        self.scope.resolve(self.prefix())
    }
}

/// Event destination for the streaming pipeline.
///
/// Every event method is fallible: a stage that detects a parse,
/// buffer-limit or I/O failure returns it immediately and aborts the
/// run. Methods default to no-ops so a sink only implements the events
/// it cares about.
pub trait EventSink {
    fn start_document(&mut self) -> Result<()> {
        Ok(())
    }
    fn end_document(&mut self) -> Result<()> {
        Ok(())
    }
    fn start_element(&mut self, _event: &StartElement<'_>) -> Result<()> {
        Ok(())
    }
    fn end_element(&mut self, _name: &str) -> Result<()> {
        Ok(())
    }
    fn characters(&mut self, _text: &str) -> Result<()> {
        Ok(())
    }
    fn cdata(&mut self, _text: &str) -> Result<()> {
        Ok(())
    }
    fn comment(&mut self, _text: &str) -> Result<()> {
        Ok(())
    }
    fn processing_instruction(&mut self, _target: &str, _data: &str) -> Result<()> {
        Ok(())
    }
    /// Bytes currently retained in this sink's own buffers, included in
    /// the pipeline's `max_buffer_bytes` accounting and peak statistic.
    fn buffered_bytes(&self) -> usize {
        0
    }
    /// Bytes written to the sink's output (canonical bytes for
    /// [`C14nSink`]).
    fn bytes_out(&self) -> u64 {
        0
    }
    /// Records emitted by this sink ([`RecordSink`]).
    fn records(&self) -> u64 {
        0
    }
}

// ---------------------------------------------------------------------------
// Selector: documented streaming subset of XPath
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum NameTest {
    Wildcard,
    Qualified(String),
    Local(String),
}

impl NameTest {
    fn matches(&self, qname: &str) -> bool {
        match self {
            NameTest::Wildcard => true,
            NameTest::Qualified(want) => qname == want,
            NameTest::Local(want) => {
                qname.split_once(':').map_or(qname, |(_, local)| local) == want
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SelectorStep {
    /// The gap before this step is `//` (any positive number of
    /// levels) rather than `/` (exactly one level).
    descendant: bool,
    test: NameTest,
}

/// A streaming element-path selector.
///
/// Supported grammar: an optional leading `/` or `//`, then steps
/// separated by `/` or `//`. Each step is `*`, `prefix:local` (matched
/// lexically against the qualified name as written), or `local`
/// (matched against the local part of any prefixed or unprefixed
/// element). Predicates, axes, functions, attribute steps and
/// namespace-URI resolution are rejected at parse time — full XPath
/// 1.0 evaluation requires a materialized document (see
/// [`crate::xpath`]).
///
/// # Examples
///
/// ```
/// use moxml::pipeline::Selector;
/// let selector = Selector::parse("//item").unwrap();
/// assert!(selector.matches(&["catalog", "item"]));
/// assert!(!selector.matches(&["catalog", "name"]));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selector {
    steps: Vec<SelectorStep>,
    pattern: String,
}

impl Selector {
    /// Parses a selector pattern.
    pub fn parse(pattern: &str) -> Result<Selector> {
        if pattern.is_empty() {
            return Err(PipelineError::Selector("empty selector".into()));
        }
        let mut steps = Vec::new();
        let (mut rest, mut descendant) = if let Some(rest) = pattern.strip_prefix("//") {
            (rest, true)
        } else if let Some(rest) = pattern.strip_prefix('/') {
            (rest, false)
        } else {
            (pattern, false)
        };
        if rest.is_empty() {
            return Err(PipelineError::Selector("selector has no steps".into()));
        }
        loop {
            let (step_text, tail) = match rest.find('/') {
                Some(index) => {
                    let after = &rest[index..];
                    let (desc, tail) = if let Some(t) = after.strip_prefix("//") {
                        (true, t)
                    } else if let Some(t) = after.strip_prefix('/') {
                        (false, t)
                    } else {
                        unreachable!("find('/') guarantees a slash prefix");
                    };
                    (&rest[..index], Some((tail, desc)))
                }
                None => (rest, None),
            };
            if step_text.is_empty() {
                return Err(PipelineError::Selector(
                    "empty path step (expected '/a', '//a' or a name)".into(),
                ));
            }
            let test = parse_name_test(step_text)?;
            steps.push(SelectorStep { descendant, test });
            match tail {
                Some((tail_text, next_descendant)) => {
                    if tail_text.is_empty() {
                        return Err(PipelineError::Selector(
                            "selector ends with a separator".into(),
                        ));
                    }
                    rest = tail_text;
                    descendant = next_descendant;
                }
                None => break,
            }
        }
        Ok(Selector {
            steps,
            pattern: pattern.to_string(),
        })
    }

    /// The original pattern text.
    pub fn as_str(&self) -> &str {
        &self.pattern
    }

    /// Whether the element at `path` (document element first, current
    /// element last, qualified names as written) is matched.
    pub fn matches<S: AsRef<str>>(&self, path: &[S]) -> bool {
        if self.steps.is_empty() || path.is_empty() {
            return false;
        }
        let last = path.len() - 1;
        let name_at = |index: usize| path[index].as_ref();
        let mut positions: Vec<usize> = Vec::new();
        for position in 0..=last {
            let first = &self.steps[0];
            if (first.descendant || position == 0) && first.test.matches(name_at(position)) {
                positions.push(position);
            }
        }
        for step in &self.steps[1..] {
            let mut next: Vec<usize> = Vec::new();
            for &position in &positions {
                let start = position + 1;
                if start > last {
                    continue;
                }
                if step.descendant {
                    for candidate in start..=last {
                        if step.test.matches(name_at(candidate)) {
                            next.push(candidate);
                        }
                    }
                } else if step.test.matches(name_at(start)) {
                    next.push(start);
                }
            }
            next.sort_unstable();
            next.dedup();
            positions = next;
            if positions.is_empty() {
                return false;
            }
        }
        positions.binary_search(&last).is_ok()
    }
}

fn parse_name_test(text: &str) -> Result<NameTest> {
    if text == "*" {
        return Ok(NameTest::Wildcard);
    }
    if let Some((prefix, local)) = text.split_once(':') {
        if valid_name(prefix) && valid_name(local) {
            return Ok(NameTest::Qualified(text.to_string()));
        }
    } else if valid_name(text) {
        return Ok(NameTest::Local(text.to_string()));
    }
    Err(PipelineError::Selector(format!(
        "unsupported step '{text}' (only '*', 'local' or 'prefix:local' name tests are streaming)"
    )))
}

// ---------------------------------------------------------------------------
// DigestWriter
// ---------------------------------------------------------------------------

/// `Write` adapter that hashes canonical bytes incrementally with
/// SHA-256 in constant memory.
#[derive(Clone)]
pub struct DigestWriter {
    hasher: Sha256,
    bytes: u64,
}

impl Default for DigestWriter {
    fn default() -> Self {
        DigestWriter::new()
    }
}

impl fmt::Debug for DigestWriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DigestWriter")
            .field("bytes", &self.bytes)
            .finish()
    }
}

impl DigestWriter {
    /// Creates a fresh SHA-256 writer.
    pub fn new() -> Self {
        DigestWriter {
            hasher: Sha256::new(),
            bytes: 0,
        }
    }

    /// Bytes written so far.
    pub fn bytes_written(&self) -> u64 {
        self.bytes
    }

    /// Finishes the digest and returns the lowercase hex SHA-256.
    pub fn finalize(self) -> String {
        let digest = self.hasher.finalize();
        let mut out = String::with_capacity(digest.len() * 2);
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for byte in digest {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
        out
    }
}

impl Write for DigestWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.hasher.update(buf);
        self.bytes += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// C14nSink
// ---------------------------------------------------------------------------

fn check_chars(s: &str, what: &str) -> std::result::Result<(), Error> {
    if s.chars().all(is_xml_char) {
        Ok(())
    } else {
        Err(Error::InvalidContent(format!(
            "{what} has a character illegal in XML 1.0"
        )))
    }
}

struct C14nFrame {
    undo: Vec<(Option<String>, Option<String>)>,
}

impl C14nFrame {
    fn bytes(&self) -> usize {
        32 + self
            .undo
            .iter()
            .map(|(prefix, previous)| {
                prefix.as_ref().map_or(0, String::len)
                    + previous.as_ref().map_or(0, String::len)
                    + 32
            })
            .sum::<usize>()
    }
}

/// Streaming Inclusive Canonical XML 1.0/1.1 writer.
///
/// Renders the same canonical form as [`crate::c14n::canonicalize`]:
/// namespace declarations that change the in-scope binding are emitted
/// on the element that declares them (default namespace first, then
/// prefixes in lexicographic order); attributes sort by (namespace URI,
/// local name); empty elements expand to start/end pairs; character
/// data and attribute values escape per C14N §2.4; comments are dropped
/// unless `with_comments`; document-level comments and processing
/// instructions render with single newline separators and the final
/// newline is not emitted.
///
/// Memory is bounded by the element nesting depth, the namespace scope
/// and a fixed output staging buffer (`with_output_buffer`); text and
/// attribute escaping writes through the staging buffer without
/// buffering the document.
pub struct C14nSink<W: Write> {
    writer: W,
    with_comments: bool,
    scope: HashMap<Option<String>, String>,
    scope_bytes: usize,
    frames: Vec<C14nFrame>,
    frames_bytes: usize,
    out_buf: Vec<u8>,
    out_cap: usize,
    pending_newline: bool,
    last_byte: Option<u8>,
    bytes_written: u64,
}

impl<W: Write> fmt::Debug for C14nSink<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("C14nSink")
            .field("with_comments", &self.with_comments)
            .field("depth", &self.frames.len())
            .field("bytes_written", &self.bytes_written)
            .finish()
    }
}

impl<W: Write> C14nSink<W> {
    /// Creates a canonicalizing sink over `writer`.
    pub fn new(writer: W, with_comments: bool) -> Self {
        let out_cap = 4096;
        let scope_bytes = binding_bytes(&Some("xml".to_string()), XML_NS);
        let mut scope = HashMap::new();
        scope.insert(Some("xml".to_string()), XML_NS.to_string());
        C14nSink {
            writer,
            with_comments,
            scope,
            scope_bytes,
            frames: Vec::new(),
            frames_bytes: 0,
            out_buf: Vec::with_capacity(out_cap),
            out_cap,
            pending_newline: false,
            last_byte: None,
            bytes_written: 0,
        }
    }

    /// Sets the capacity of the output staging buffer (counted toward
    /// the pipeline buffer cap).
    pub fn with_output_buffer(mut self, cap: usize) -> Self {
        let cap = cap.max(1);
        self.out_cap = cap;
        self.out_buf = Vec::with_capacity(cap);
        self
    }

    /// Returns the underlying writer. Successful runs flush the staging
    /// buffer in `end_document`; call it before `into_inner` when
    /// driving the sink directly outside [`Pipeline::run`].
    pub fn into_inner(self) -> W {
        self.writer
    }

    /// Canonical bytes produced so far.
    pub fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    fn depth(&self) -> usize {
        self.frames.len()
    }

    fn flush_buf(&mut self) -> Result<()> {
        if !self.out_buf.is_empty() {
            self.writer.write_all(&self.out_buf)?;
            self.out_buf.clear();
        }
        Ok(())
    }

    fn write_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        self.bytes_written += bytes.len() as u64;
        self.last_byte = bytes.last().copied();
        if self.out_buf.len() + bytes.len() > self.out_cap {
            self.flush_buf()?;
            if bytes.len() >= self.out_cap {
                self.writer.write_all(bytes)?;
                return Ok(());
            }
        }
        self.out_buf.extend_from_slice(bytes);
        if self.out_buf.len() >= self.out_cap {
            self.flush_buf()?;
        }
        Ok(())
    }

    fn write_str(&mut self, text: &str) -> Result<()> {
        self.write_bytes(text.as_bytes())
    }

    fn flush_pending_newline(&mut self) -> Result<()> {
        if self.pending_newline {
            self.pending_newline = false;
            self.write_bytes(b"\n")?;
        }
        Ok(())
    }

    /// Starts a document-level node: reproduces the DOM canonicalizer's
    /// `ensure_separator` + trailing-newline handling.
    fn before_document_node(&mut self) -> Result<()> {
        self.flush_pending_newline()?;
        if self.bytes_written > 0 && self.last_byte != Some(b'\n') {
            self.write_bytes(b"\n")?;
        }
        Ok(())
    }

    fn finish_document_node(&mut self) -> Result<()> {
        self.pending_newline = true;
        Ok(())
    }

    fn write_escaped(&mut self, text: &str, attribute: bool) -> Result<()> {
        let bytes = text.as_bytes();
        let mut run_start = 0usize;
        let mut index = 0usize;
        while index < bytes.len() {
            let escape: Option<&'static str> = match (attribute, bytes[index]) {
                (true, b'&') => Some("&amp;"),
                (true, b'<') => Some("&lt;"),
                (true, b'"') => Some("&quot;"),
                (true, b'\t') => Some("&#x9;"),
                (true, b'\n') => Some("&#xA;"),
                (true, b'\r') => Some("&#xD;"),
                (false, b'&') => Some("&amp;"),
                (false, b'<') => Some("&lt;"),
                (false, b'>') => Some("&gt;"),
                (false, b'\r') => Some("&#xD;"),
                _ => None,
            };
            if let Some(escape) = escape {
                if run_start < index {
                    self.write_str(&text[run_start..index])?;
                }
                self.write_bytes(escape.as_bytes())?;
                run_start = index + 1;
            }
            index += 1;
        }
        if run_start < bytes.len() {
            self.write_str(&text[run_start..])?;
        }
        Ok(())
    }

    fn write_pi(&mut self, target: &str, data: &str) -> Result<()> {
        let data = data.trim_start_matches([' ', '\t', '\r', '\n']);
        self.write_bytes(b"<?")?;
        self.write_str(target)?;
        if !data.is_empty() {
            self.write_bytes(b" ")?;
            self.write_str(data)?;
        }
        self.write_bytes(b"?>")
    }

    fn bind_declaration(
        &mut self,
        prefix: Option<String>,
        uri: String,
        undo: &mut Vec<(Option<String>, Option<String>)>,
        emitted: &mut Vec<(Option<String>, String)>,
    ) {
        let previous = self.scope.get(&prefix).cloned();
        if previous.as_deref() == Some(uri.as_str()) {
            return;
        }
        let old_size = previous
            .as_ref()
            .map_or(0, |old| binding_bytes(&prefix, old));
        let new_size = binding_bytes(&prefix, &uri);
        self.scope_bytes = self.scope_bytes.saturating_sub(old_size) + new_size;
        self.scope.insert(prefix.clone(), uri.clone());
        undo.push((prefix.clone(), previous));
        emitted.push((prefix, uri));
    }

    fn restore_binding(&mut self, prefix: Option<String>, previous: Option<String>) {
        let removed_size = self
            .scope
            .get(&prefix)
            .map(|uri| binding_bytes(&prefix, uri))
            .unwrap_or(0);
        self.scope_bytes = self.scope_bytes.saturating_sub(removed_size);
        match previous {
            Some(uri) => {
                self.scope_bytes += binding_bytes(&prefix, &uri);
                self.scope.insert(prefix, uri);
            }
            None => {
                self.scope.remove(&prefix);
            }
        }
    }

    fn validate_attr(&self, attr_name: &str, attr_value: &str) -> Result<()> {
        check_chars(attr_value, "attribute value")?;
        match attr_name.split_once(':') {
            Some((prefix, local)) => {
                if !valid_name(prefix) || !valid_name(local) {
                    return Err(Error::InvalidName(attr_name.to_string()).into());
                }
                if !self.scope.contains_key(&Some(prefix.to_string())) {
                    return Err(Error::UnboundPrefix(prefix.to_string()).into());
                }
            }
            None => {
                if !valid_name(attr_name) {
                    return Err(Error::InvalidName(attr_name.to_string()).into());
                }
            }
        }
        Ok(())
    }

    fn write_attribute(&mut self, attr_name: &str, attr_value: &str) -> Result<()> {
        self.write_bytes(b" ")?;
        self.write_str(attr_name)?;
        self.write_bytes(b"=\"")?;
        self.write_escaped(attr_value, true)?;
        self.write_bytes(b"\"")
    }

    fn attr_sort_key(&self, attr_name: &str) -> (String, String) {
        match attr_name.split_once(':') {
            Some((prefix, local)) => (
                self.scope
                    .get(&Some(prefix.to_string()))
                    .cloned()
                    .unwrap_or_default(),
                local.to_string(),
            ),
            None => (String::new(), attr_name.to_string()),
        }
    }
}

impl<W: Write> EventSink for C14nSink<W> {
    fn start_document(&mut self) -> Result<()> {
        Ok(())
    }

    fn end_document(&mut self) -> Result<()> {
        // The DOM canonicalizer appends `\n` after a trailing epilog node
        // and pops it; a deferred newline models the same output.
        self.pending_newline = false;
        self.flush_buf()
    }

    fn start_element(&mut self, event: &StartElement<'_>) -> Result<()> {
        if self.frames.is_empty() {
            // The root element follows any prolog nodes on the next line.
            self.flush_pending_newline()?;
        }
        let qname = event.name;
        if qname.is_empty() {
            return Err(Error::InvalidName(qname.to_string()).into());
        }
        match qname.split_once(':') {
            Some((prefix, local)) if valid_name(prefix) && valid_name(local) => {}
            None if valid_name(qname) => {}
            _ => return Err(Error::InvalidName(qname.to_string()).into()),
        }

        let mut declared_here: HashSet<Option<String>> = HashSet::new();
        let mut undo: Vec<(Option<String>, Option<String>)> = Vec::new();
        let mut emitted: Vec<(Option<String>, String)> = Vec::new();
        for binding in event.namespaces {
            if !declared_here.insert(binding.prefix.clone()) {
                return Err(Error::DuplicateAttribute(match &binding.prefix {
                    Some(prefix) => format!("xmlns:{prefix}"),
                    None => "xmlns".into(),
                })
                .into());
            }
            crate::document::check_decl(binding.prefix.as_deref(), &binding.uri)?;
            check_chars(&binding.uri, "namespace URI")?;
            self.bind_declaration(
                binding.prefix.clone(),
                binding.uri.clone(),
                &mut undo,
                &mut emitted,
            );
        }
        // A filtered subtree arrives with its root at depth > 0 and no
        // ancestor events; the C14N node-set form renders the inherited
        // in-scope bindings on the apex element.
        if self.frames.is_empty() && event.depth > 0 {
            let inherited: Vec<(Option<String>, String)> = event
                .scope
                .iter()
                .filter(|(prefix, _)| !declared_here.contains(&prefix.map(str::to_string)))
                .map(|(prefix, uri)| (prefix.map(str::to_string), uri.to_string()))
                .collect();
            for (prefix, uri) in inherited {
                self.bind_declaration(prefix, uri, &mut undo, &mut emitted);
            }
        }
        emitted.sort_by(|a, b| {
            a.0.as_deref()
                .unwrap_or("")
                .cmp(b.0.as_deref().unwrap_or(""))
        });

        // Validate every attribute; only sort when there is more than
        // one (the common single-attribute case avoids an allocation).
        let attr_len = event.attributes.len();
        let mut sorted_indices: Option<Vec<usize>> = None;
        if attr_len == 1 {
            let (name, value) = &event.attributes[0];
            self.validate_attr(name, value)?;
        } else if attr_len > 1 {
            let mut keyed: Vec<(String, String, usize)> = Vec::with_capacity(attr_len);
            for (index, (name, value)) in event.attributes.iter().enumerate() {
                self.validate_attr(name, value)?;
                let (namespace_key, local) = self.attr_sort_key(name);
                keyed.push((namespace_key, local, index));
            }
            keyed.sort_by(|a, b| (a.0.as_str(), a.1.as_str()).cmp(&(b.0.as_str(), b.1.as_str())));
            sorted_indices = Some(keyed.into_iter().map(|(_, _, index)| index).collect());
        }

        self.write_bytes(b"<")?;
        self.write_str(qname)?;
        for (prefix, uri) in &emitted {
            match prefix {
                Some(prefix) => {
                    self.write_bytes(b" xmlns:")?;
                    self.write_str(prefix)?;
                }
                None => self.write_bytes(b" xmlns")?,
            }
            self.write_bytes(b"=\"")?;
            self.write_escaped(uri, true)?;
            self.write_bytes(b"\"")?;
        }
        if let Some(indices) = &sorted_indices {
            for &index in indices {
                let (attr_name, attr_value) = &event.attributes[index];
                self.write_attribute(attr_name, attr_value)?;
            }
        } else if let Some((attr_name, attr_value)) = event.attributes.first() {
            self.write_attribute(attr_name, attr_value)?;
        }
        self.write_bytes(b">")?;
        let frame = C14nFrame { undo };
        self.frames_bytes += frame.bytes();
        self.frames.push(frame);
        Ok(())
    }

    fn end_element(&mut self, name: &str) -> Result<()> {
        let frame = match self.frames.pop() {
            Some(frame) => frame,
            None => return Err(Error::InvalidNode.into()),
        };
        self.frames_bytes = self.frames_bytes.saturating_sub(frame.bytes());
        self.write_bytes(b"</")?;
        self.write_str(name)?;
        self.write_bytes(b">")?;
        for (prefix, previous) in frame.undo.into_iter().rev() {
            self.restore_binding(prefix, previous);
        }
        Ok(())
    }

    fn characters(&mut self, text: &str) -> Result<()> {
        if self.depth() == 0 {
            return Ok(());
        }
        check_chars(text, "text")?;
        self.write_escaped(text, false)
    }

    fn cdata(&mut self, text: &str) -> Result<()> {
        if self.depth() == 0 {
            return Ok(());
        }
        check_chars(text, "CDATA")?;
        self.write_escaped(text, false)
    }

    fn comment(&mut self, text: &str) -> Result<()> {
        if !self.with_comments {
            return Ok(());
        }
        check_chars(text, "comment")?;
        if text.contains("--") || text.ends_with('-') {
            return Err(
                Error::InvalidContent("comment contains '--' or ends with '-'".into()).into(),
            );
        }
        let document_level = self.depth() == 0;
        if document_level {
            self.before_document_node()?;
        }
        self.write_bytes(b"<!--")?;
        self.write_str(text)?;
        self.write_bytes(b"-->")?;
        if document_level {
            self.finish_document_node()?;
        }
        Ok(())
    }

    fn processing_instruction(&mut self, target: &str, data: &str) -> Result<()> {
        if !valid_name(target) || target.eq_ignore_ascii_case("xml") || data.contains("?>") {
            return Err(Error::InvalidContent("invalid processing instruction".into()).into());
        }
        check_chars(data, "processing instruction")?;
        let document_level = self.depth() == 0;
        if document_level {
            self.before_document_node()?;
        }
        self.write_pi(target, data)?;
        if document_level {
            self.finish_document_node()?;
        }
        Ok(())
    }

    fn buffered_bytes(&self) -> usize {
        self.frames_bytes + self.scope_bytes + self.out_cap
    }

    fn bytes_out(&self) -> u64 {
        self.bytes_written
    }
}

// ---------------------------------------------------------------------------
// RecordSink
// ---------------------------------------------------------------------------

struct RecordFrame {
    qname: String,
    prefix: Option<String>,
    namespace_uri: Option<String>,
    namespaces: Vec<(Option<String>, String)>,
    attributes: Vec<MaterializedAttribute>,
    depth: usize,
    bytes: usize,
}

/// Streaming materializer emitting [`MaterializedRecord`]s.
///
/// Produces the same post-order record stream as
/// [`crate::materializer::materialize_node`] for the document root (or,
/// when wrapped in [`FilterSink`], for each outermost matched subtree
/// with depths relative to that subtree's root). Text nodes coalesce
/// across scanner chunks until the next markup event; a single text
/// node, CDATA section, comment or element attribute set larger than
/// `max_buffer_bytes` fails with [`PipelineError::BufferLimit`].
pub struct RecordSink<F> {
    callback: F,
    max_buffer_bytes: usize,
    frames: Vec<RecordFrame>,
    base_depth: Option<usize>,
    pending_text: String,
    records: u64,
}

impl<F: FnMut(&MaterializedRecord)> RecordSink<F> {
    /// Creates a record sink with the buffer cap governing one coalesced
    /// text node and the element-frame accounting.
    pub fn new(callback: F, max_buffer_bytes: usize) -> Self {
        RecordSink {
            callback,
            max_buffer_bytes,
            frames: Vec::new(),
            base_depth: None,
            pending_text: String::new(),
            records: 0,
        }
    }

    /// Records emitted so far.
    pub fn records(&self) -> u64 {
        self.records
    }

    /// Returns the callback.
    pub fn into_inner(self) -> F {
        self.callback
    }

    fn emit(&mut self, record: &MaterializedRecord) {
        (self.callback)(record);
        self.records += 1;
    }

    fn node_depth(&self) -> usize {
        self.frames.last().map_or(0, |frame| frame.depth + 1)
    }
}

impl<F: FnMut(&MaterializedRecord)> EventSink for RecordSink<F> {
    fn end_document(&mut self) -> Result<()> {
        self.flush_text();
        Ok(())
    }

    fn start_element(&mut self, event: &StartElement<'_>) -> Result<()> {
        self.flush_text();
        if self.frames.is_empty() {
            self.base_depth = Some(event.depth);
        }
        let base = self.base_depth.unwrap_or(event.depth);
        let (prefix, local) = match event.name.split_once(':') {
            Some((prefix, local)) => (Some(prefix.to_string()), local.to_string()),
            None => (None, event.name.to_string()),
        };
        let namespace_uri = event.scope.resolve(prefix.as_deref()).map(str::to_string);
        let attributes: Vec<MaterializedAttribute> = event
            .attributes
            .iter()
            .map(|(name, value)| {
                let (attr_prefix, attr_local) = match name.split_once(':') {
                    Some((prefix, local)) => (Some(prefix), local),
                    None => (None, name.as_str()),
                };
                let attr_ns = attr_prefix
                    .and_then(|prefix| event.scope.resolve(Some(prefix)))
                    .map(str::to_string);
                MaterializedAttribute {
                    name: attr_local.to_string(),
                    value: value.clone(),
                    namespace_uri: attr_ns,
                    prefix: attr_prefix.map(str::to_string),
                }
            })
            .collect();
        let namespaces: Vec<(Option<String>, String)> = event
            .namespaces
            .iter()
            .map(|binding| (binding.prefix.clone(), binding.uri.clone()))
            .collect();
        let bytes = local.len()
            + prefix.as_ref().map_or(0, String::len)
            + namespace_uri.as_ref().map_or(0, String::len)
            + attributes
                .iter()
                .map(|attr| {
                    attr.name.len()
                        + attr.value.len()
                        + attr.namespace_uri.as_ref().map_or(0, String::len)
                        + attr.prefix.as_ref().map_or(0, String::len)
                        + 64
                })
                .sum::<usize>()
            + namespaces
                .iter()
                .map(|(prefix, uri)| prefix.as_ref().map_or(0, String::len) + uri.len() + 64)
                .sum::<usize>()
            + 64;
        if bytes > self.max_buffer_bytes {
            return Err(PipelineError::BufferLimit {
                limit: self.max_buffer_bytes,
                requested: bytes,
            });
        }
        self.frames.push(RecordFrame {
            qname: local,
            prefix,
            namespace_uri,
            namespaces,
            attributes,
            depth: event.depth.saturating_sub(base),
            bytes,
        });
        Ok(())
    }

    fn end_element(&mut self, _name: &str) -> Result<()> {
        self.flush_text();
        let frame = match self.frames.pop() {
            Some(frame) => frame,
            None => return Ok(()),
        };
        let record = MaterializedRecord {
            kind: MaterializedKind::Element,
            qname: Some(frame.qname),
            prefix: frame.prefix,
            namespace_uri: frame.namespace_uri,
            namespaces: frame.namespaces,
            attributes: frame.attributes,
            text: None,
            depth: frame.depth,
        };
        self.emit(&record);
        Ok(())
    }

    fn characters(&mut self, text: &str) -> Result<()> {
        if self.frames.is_empty() || text.is_empty() {
            return Ok(());
        }
        let requested = self.pending_text.len().saturating_add(text.len());
        if requested > self.max_buffer_bytes {
            return Err(PipelineError::BufferLimit {
                limit: self.max_buffer_bytes,
                requested,
            });
        }
        // Reserve exactly so the buffer capacity tracks the text-node
        // length regardless of chunk splits (deterministic peak).
        let current_capacity = self.pending_text.capacity();
        if requested > current_capacity {
            self.pending_text
                .reserve_exact(requested - self.pending_text.len());
        }
        self.pending_text.push_str(text);
        Ok(())
    }

    fn cdata(&mut self, text: &str) -> Result<()> {
        self.flush_text();
        if self.frames.is_empty() {
            return Ok(());
        }
        if text.len() > self.max_buffer_bytes {
            return Err(PipelineError::BufferLimit {
                limit: self.max_buffer_bytes,
                requested: text.len(),
            });
        }
        let record = MaterializedRecord {
            kind: MaterializedKind::CData,
            qname: None,
            prefix: None,
            namespace_uri: None,
            namespaces: Vec::new(),
            attributes: Vec::new(),
            text: Some(text.to_string()),
            depth: self.node_depth(),
        };
        self.emit(&record);
        Ok(())
    }

    fn comment(&mut self, text: &str) -> Result<()> {
        self.flush_text();
        if self.frames.is_empty() {
            return Ok(());
        }
        if text.len() > self.max_buffer_bytes {
            return Err(PipelineError::BufferLimit {
                limit: self.max_buffer_bytes,
                requested: text.len(),
            });
        }
        let record = MaterializedRecord {
            kind: MaterializedKind::Comment,
            qname: None,
            prefix: None,
            namespace_uri: None,
            namespaces: Vec::new(),
            attributes: Vec::new(),
            text: Some(text.to_string()),
            depth: self.node_depth(),
        };
        self.emit(&record);
        Ok(())
    }

    fn processing_instruction(&mut self, target: &str, data: &str) -> Result<()> {
        self.flush_text();
        if self.frames.is_empty() {
            return Ok(());
        }
        let requested = target.len().saturating_add(data.len());
        if requested > self.max_buffer_bytes {
            return Err(PipelineError::BufferLimit {
                limit: self.max_buffer_bytes,
                requested,
            });
        }
        let record = MaterializedRecord {
            kind: MaterializedKind::ProcessingInstruction,
            qname: Some(target.to_string()),
            prefix: None,
            namespace_uri: None,
            namespaces: Vec::new(),
            attributes: Vec::new(),
            text: Some(data.to_string()),
            depth: self.node_depth(),
        };
        self.emit(&record);
        Ok(())
    }

    fn buffered_bytes(&self) -> usize {
        self.frames.iter().map(|frame| frame.bytes).sum::<usize>() + self.pending_text.len()
    }

    fn records(&self) -> u64 {
        self.records
    }
}

impl<F: FnMut(&MaterializedRecord)> RecordSink<F> {
    fn flush_text(&mut self) {
        if self.pending_text.is_empty() {
            return;
        }
        if self.frames.is_empty() {
            self.pending_text.clear();
            return;
        }
        let text = std::mem::take(&mut self.pending_text);
        let record = MaterializedRecord {
            kind: MaterializedKind::Text,
            qname: None,
            prefix: None,
            namespace_uri: None,
            namespaces: Vec::new(),
            attributes: Vec::new(),
            text: Some(text),
            depth: self.node_depth(),
        };
        self.emit(&record);
    }
}

// ---------------------------------------------------------------------------
// FilterSink
// ---------------------------------------------------------------------------

/// Stage wrapper that forwards only the events of outermost selected
/// subtrees to an inner sink.
///
/// An element is selected when its document path matches the
/// [`Selector`]. Once a match starts, nested matches are not begun
/// separately: the outer matched subtree covers them. Events outside
/// any match (other elements, text, comments, processing instructions)
/// are dropped; `start_document`/`end_document` always pass through.
///
/// The `StartElement` events keep the original path, depth and
/// in-scope namespace view, so a wrapped [`RecordSink`] resolves
/// inherited namespaces correctly and emits depths relative to each
/// matched subtree's root.
pub struct FilterSink<S> {
    selector: Selector,
    inner: S,
    active: bool,
    forward_depth: usize,
}

impl<S: EventSink> FilterSink<S> {
    /// Wraps `inner`, forwarding only matched subtrees.
    pub fn new(selector: Selector, inner: S) -> Self {
        FilterSink {
            selector,
            inner,
            active: false,
            forward_depth: 0,
        }
    }

    /// Returns the wrapped sink.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: EventSink> EventSink for FilterSink<S> {
    fn start_document(&mut self) -> Result<()> {
        self.inner.start_document()
    }

    fn end_document(&mut self) -> Result<()> {
        self.inner.end_document()
    }

    fn start_element(&mut self, event: &StartElement<'_>) -> Result<()> {
        if !self.active && self.selector.matches(event.path) {
            self.active = true;
            self.forward_depth = 0;
        }
        if self.active {
            self.forward_depth += 1;
            self.inner.start_element(event)?;
        }
        Ok(())
    }

    fn end_element(&mut self, name: &str) -> Result<()> {
        if self.active {
            self.inner.end_element(name)?;
            self.forward_depth = self.forward_depth.saturating_sub(1);
            if self.forward_depth == 0 {
                self.active = false;
            }
        }
        Ok(())
    }

    fn characters(&mut self, text: &str) -> Result<()> {
        if self.active {
            self.inner.characters(text)?;
        }
        Ok(())
    }

    fn cdata(&mut self, text: &str) -> Result<()> {
        if self.active {
            self.inner.cdata(text)?;
        }
        Ok(())
    }

    fn comment(&mut self, text: &str) -> Result<()> {
        if self.active {
            self.inner.comment(text)?;
        }
        Ok(())
    }

    fn processing_instruction(&mut self, target: &str, data: &str) -> Result<()> {
        if self.active {
            self.inner.processing_instruction(target, data)?;
        }
        Ok(())
    }

    fn buffered_bytes(&self) -> usize {
        self.inner.buffered_bytes()
    }

    fn bytes_out(&self) -> u64 {
        self.inner.bytes_out()
    }

    fn records(&self) -> u64 {
        self.inner.records()
    }
}

// ---------------------------------------------------------------------------
// Pipeline
// ---------------------------------------------------------------------------

/// High-level streaming pipeline entry point.
///
/// A `Pipeline` carries a [`PipelineConfig`] and drives a reader through
/// the incremental scanner into any [`EventSink`], or through the
/// built-in stages:
///
/// ```
/// use moxml::pipeline::Pipeline;
///
/// let xml = br#"<r b="2" a="1"><x/></r>"#;
/// let (digest, stats) = Pipeline::new().digest(&xml[..]).unwrap();
/// assert_eq!(stats.bytes_in, xml.len() as u64);
/// assert_eq!(digest.len(), 64);
/// ```
#[derive(Debug, Clone, Default)]
pub struct Pipeline {
    config: PipelineConfig,
}

impl Pipeline {
    /// Creates a pipeline with the default configuration.
    pub fn new() -> Self {
        Pipeline {
            config: PipelineConfig::default(),
        }
    }

    /// Sets the reader fill chunk size.
    pub fn with_chunk_size(mut self, bytes: usize) -> Self {
        self.config.chunk_size = bytes;
        self
    }

    /// Sets the hard cap on pipeline-owned buffered bytes.
    pub fn with_max_buffer_bytes(mut self, bytes: usize) -> Self {
        self.config.max_buffer_bytes = bytes;
        self
    }

    /// Sets the maximum element nesting depth.
    pub fn with_max_depth(mut self, depth: usize) -> Self {
        self.config.max_depth = depth;
        self
    }

    /// Controls whether comments are included in canonical output.
    pub fn with_comments(mut self, with_comments: bool) -> Self {
        self.config.with_comments = with_comments;
        self
    }

    /// The active configuration.
    pub fn config(&self) -> &PipelineConfig {
        &self.config
    }

    /// Runs `reader` through the scanner into `sink`, returning the sink
    /// and run statistics.
    pub fn run<R: Read, S: EventSink>(&self, reader: R, sink: S) -> Result<(S, PipelineStats)> {
        Runner::new(reader, sink, self.config.clone()).run()
    }

    fn c14n_sink<W: Write>(&self, writer: W) -> C14nSink<W> {
        let cap = (self.config.max_buffer_bytes / 8).clamp(1, 8192);
        C14nSink::new(writer, self.config.with_comments).with_output_buffer(cap)
    }

    /// Streams the canonical form of `reader` to `writer`.
    pub fn canonicalize<R: Read, W: Write + ?Sized>(
        &self,
        reader: R,
        writer: &mut W,
    ) -> Result<PipelineStats> {
        let sink = self.c14n_sink(writer);
        let (_, stats) = self.run(reader, sink)?;
        Ok(stats)
    }

    /// Streams the document through canonicalization into a SHA-256
    /// digest without materializing the document. Returns the lowercase
    /// hex digest and run statistics.
    pub fn digest<R: Read>(&self, reader: R) -> Result<(String, PipelineStats)> {
        let sink = self.c14n_sink(DigestWriter::new());
        let (sink, stats) = self.run(reader, sink)?;
        Ok((sink.into_inner().finalize(), stats))
    }

    /// Streams materialized records to `callback`.
    pub fn materialize<R: Read, F: FnMut(&MaterializedRecord)>(
        &self,
        reader: R,
        callback: F,
    ) -> Result<PipelineStats> {
        let sink = RecordSink::new(callback, self.config.max_buffer_bytes);
        let (_, stats) = self.run(reader, sink)?;
        Ok(stats)
    }

    /// Streams materialized records for selected subtrees to
    /// `callback`; depths are relative to each matched subtree root.
    pub fn select_records<R: Read, F: FnMut(&MaterializedRecord)>(
        &self,
        reader: R,
        selector: &Selector,
        callback: F,
    ) -> Result<PipelineStats> {
        let records = RecordSink::new(callback, self.config.max_buffer_bytes);
        let sink = FilterSink::new(selector.clone(), records);
        let (_, stats) = self.run(reader, sink)?;
        Ok(stats)
    }

    /// Runs the filter stage over `reader`, feeding only selected
    /// subtrees to `sink`.
    pub fn filter<R: Read, S: EventSink>(
        &self,
        reader: R,
        selector: &Selector,
        sink: S,
    ) -> Result<(S, PipelineStats)> {
        let filtered = FilterSink::new(selector.clone(), sink);
        let (filtered, stats) = self.run(reader, filtered)?;
        Ok((filtered.into_inner(), stats))
    }
}

// ---------------------------------------------------------------------------
// Incremental scanner / driver
// ---------------------------------------------------------------------------

const TEXT_FLUSH_TARGET: usize = 1024;

struct Runner<R: Read, S: EventSink> {
    reader: R,
    sink: S,
    config: PipelineConfig,
    effective_chunk: usize,
    base_charge: usize,
    // Validated UTF-8 input buffer: `buf[pos..]` is unconsumed input.
    buf: String,
    pos: usize,
    // Raw read staging buffer.
    raw: Vec<u8>,
    // Incomplete trailing UTF-8 sequence carried across fills.
    pending_utf8: Vec<u8>,
    eof: bool,
    bytes_in: u64,
    // Decoded text staging for normalized/reference-expanded runs.
    text_out: String,
    text_cap: usize,
    pending_cr: bool,
    bracket_run: u8,
    // Namespace scope and open-element stack.
    scope: NamespaceScope,
    path: Vec<String>,
    path_bytes: usize,
    undo_stack: Vec<Vec<(Option<String>, Option<String>)>>,
    undo_bytes: usize,
    peak: usize,
}

impl<R: Read, S: EventSink> Runner<R, S> {
    fn new(reader: R, sink: S, config: PipelineConfig) -> Self {
        let limit = config.max_buffer_bytes;
        let effective_chunk = config.chunk_size.max(1).min((limit / 8).max(1));
        let text_cap = TEXT_FLUSH_TARGET.min((limit / 16).max(1));
        let base_charge = (effective_chunk + 16) + (effective_chunk + 8) + 4 + text_cap;
        Runner {
            reader,
            sink,
            config,
            effective_chunk,
            base_charge,
            buf: String::with_capacity(effective_chunk + 16),
            pos: 0,
            raw: Vec::with_capacity(effective_chunk + 8),
            pending_utf8: Vec::with_capacity(4),
            eof: false,
            bytes_in: 0,
            text_out: String::with_capacity(text_cap),
            text_cap,
            pending_cr: false,
            bracket_run: 0,
            scope: NamespaceScope::new(),
            path: Vec::new(),
            path_bytes: 0,
            undo_stack: Vec::new(),
            undo_bytes: 0,
            peak: 0,
        }
    }

    fn offset(&self) -> usize {
        let unconsumed = self.buf.len().saturating_sub(self.pos) + self.pending_utf8.len();
        (self.bytes_in as usize).saturating_sub(unconsumed)
    }

    fn malformed(&self, message: impl Into<String>) -> PipelineError {
        PipelineError::Xml(Error::Malformed {
            at: self.offset(),
            message: message.into(),
        })
    }

    fn note_peak(&mut self, total: usize) {
        if total > self.peak {
            self.peak = total;
        }
    }

    fn fixed_used(&self) -> usize {
        self.base_charge
            + self.path_bytes
            + self.undo_bytes
            + self.scope.bytes()
            + self.sink.buffered_bytes()
    }

    /// Returns `(used, available)` for staging buffers, failing when the
    /// fixed state alone exceeds the cap.
    fn allowance(&mut self) -> Result<(usize, usize)> {
        let used = self.fixed_used();
        self.note_peak(used);
        if used > self.config.max_buffer_bytes {
            return Err(PipelineError::BufferLimit {
                limit: self.config.max_buffer_bytes,
                requested: used,
            });
        }
        Ok((used, self.config.max_buffer_bytes - used))
    }

    fn observe_extra(&mut self, extra: usize) -> Result<()> {
        let used = self.fixed_used().saturating_add(extra);
        self.note_peak(used);
        if used > self.config.max_buffer_bytes {
            return Err(PipelineError::BufferLimit {
                limit: self.config.max_buffer_bytes,
                requested: used,
            });
        }
        Ok(())
    }

    fn check_token(&self, used: usize, available: usize, other: usize, add: usize) -> Result<()> {
        let total = used.saturating_add(other).saturating_add(add);
        if other.saturating_add(add) > available {
            return Err(PipelineError::BufferLimit {
                limit: self.config.max_buffer_bytes,
                requested: total,
            });
        }
        Ok(())
    }

    // -- input buffer ---------------------------------------------------

    fn fill_more(&mut self) -> Result<bool> {
        if self.pos > 0 {
            if self.pos >= self.buf.len() {
                self.buf.clear();
            } else {
                self.buf.drain(..self.pos);
            }
            self.pos = 0;
        }
        if self.eof {
            return Ok(false);
        }
        let chunk = self.effective_chunk;
        let pending_len = self.pending_utf8.len();
        self.raw.clear();
        self.raw.extend_from_slice(&self.pending_utf8);
        self.pending_utf8.clear();
        self.raw.resize(pending_len + chunk, 0);
        let n = self
            .reader
            .read(&mut self.raw[pending_len..])
            .map_err(PipelineError::Io)?;
        self.bytes_in += n as u64;
        if n == 0 {
            self.eof = true;
        }
        self.raw.truncate(pending_len + n);
        if self.raw.is_empty() {
            return Ok(false);
        }
        let (valid_len, incomplete) = match std::str::from_utf8(&self.raw) {
            Ok(s) => (s.len(), false),
            Err(err) => {
                if err.error_len().is_some() {
                    return Err(PipelineError::Xml(Error::Encoding));
                }
                (err.valid_up_to(), true)
            }
        };
        if incomplete && self.eof {
            return Err(PipelineError::Xml(Error::Encoding));
        }
        if valid_len > 0 {
            let valid = std::str::from_utf8(&self.raw[..valid_len])
                .map_err(|_| PipelineError::Xml(Error::Encoding))?;
            self.buf.push_str(valid);
        }
        if incomplete {
            self.pending_utf8.extend_from_slice(&self.raw[valid_len..]);
        }
        Ok(n > 0)
    }

    fn ensure_char(&mut self) -> Result<bool> {
        while self.pos >= self.buf.len() {
            if !self.fill_more()? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn ensure_bytes(&mut self, count: usize) -> Result<()> {
        while self.buf.len() - self.pos < count {
            if !self.fill_more()? {
                break;
            }
        }
        Ok(())
    }

    fn peek_char(&mut self) -> Result<Option<char>> {
        if !self.ensure_char()? {
            return Ok(None);
        }
        Ok(self.buf[self.pos..].chars().next())
    }

    fn next_char(&mut self) -> Result<Option<char>> {
        let Some(c) = self.peek_char()? else {
            return Ok(None);
        };
        self.pos += c.len_utf8();
        Ok(Some(c))
    }

    fn starts_with(&mut self, pattern: &str) -> Result<bool> {
        self.ensure_bytes(pattern.len())?;
        Ok(self.buf.as_bytes()[self.pos..].starts_with(pattern.as_bytes()))
    }

    fn skip_ws(&mut self) -> Result<bool> {
        let mut skipped = false;
        while let Some(c) = self.peek_char()? {
            if matches!(c, ' ' | '\t' | '\r' | '\n') {
                self.next_char()?;
                skipped = true;
            } else {
                break;
            }
        }
        Ok(skipped)
    }

    // -- token scanners -------------------------------------------------

    fn read_name_into(
        &mut self,
        out: &mut String,
        used: usize,
        available: usize,
        other: usize,
    ) -> Result<()> {
        out.clear();
        let mut first = true;
        loop {
            if !self.ensure_char()? {
                break;
            }
            let start = self.pos;
            let end = {
                let bytes = self.buf.as_bytes();
                let mut i = start;
                let mut first_local = first;
                while i < bytes.len() {
                    let b = bytes[i];
                    if b >= 0x80 {
                        break;
                    }
                    let ch = b as char;
                    let ok = if first_local {
                        is_name_start(ch) || ch == ':'
                    } else {
                        is_name_char(ch) || ch == ':'
                    };
                    if !ok {
                        break;
                    }
                    first_local = false;
                    i += 1;
                }
                i
            };
            if end > start {
                let slice = &self.buf[start..end];
                self.check_token(used, available, other + out.len(), slice.len())?;
                out.push_str(slice);
                self.pos = end;
                first = false;
                continue;
            }
            let Some(c) = self.peek_char()? else {
                break;
            };
            let ok = if first {
                is_name_start(c) || c == ':'
            } else {
                is_name_char(c) || c == ':'
            };
            if !ok {
                break;
            }
            let add = c.len_utf8();
            self.check_token(used, available, other + out.len(), add)?;
            out.push(c);
            self.pos += add;
            first = false;
        }
        Ok(())
    }

    /// Reads an attribute value up to its closing quote, applying XML
    /// 1.0 §3.3.3 literal whitespace normalization and expanding
    /// character/entity references.
    fn read_attr_value_into(
        &mut self,
        out: &mut String,
        quote: u8,
        used: usize,
        available: usize,
        other: usize,
    ) -> Result<()> {
        out.clear();
        let mut after_cr = false;
        loop {
            if !self.ensure_char()? {
                return Err(self.malformed("unterminated attribute value"));
            }
            let start = self.pos;
            let end = {
                let bytes = self.buf.as_bytes();
                let mut i = start;
                while i < bytes.len() {
                    let b = bytes[i];
                    if b == quote
                        || b == b'&'
                        || b == b'<'
                        || b == b'\r'
                        || b == b'\n'
                        || b == b'\t'
                    {
                        break;
                    }
                    i += 1;
                }
                i
            };
            if end > start {
                let slice = &self.buf[start..end];
                if let Err(msg) = check_chars(slice, "attribute value") {
                    return Err(match msg {
                        Error::InvalidContent(_) => {
                            self.malformed("character not allowed in XML 1.0")
                        }
                        other => PipelineError::Xml(other),
                    });
                }
                self.check_token(used, available, other + out.len(), slice.len())?;
                out.push_str(slice);
                self.pos = end;
                after_cr = false;
                continue;
            }
            let b = self.buf.as_bytes()[self.pos];
            match b {
                x if x == quote => {
                    self.pos += 1;
                    return Ok(());
                }
                b'<' => return Err(self.malformed("'<' in attribute value")),
                b'&' => {
                    after_cr = false;
                    let reference_other = other + out.len();
                    let decoded = self.read_reference(used, available, reference_other)?;
                    let add = decoded.len_utf8();
                    self.check_token(used, available, reference_other, add)?;
                    out.push(decoded);
                }
                b'\r' => {
                    self.check_token(used, available, other + out.len(), 1)?;
                    out.push(' ');
                    after_cr = true;
                    self.pos += 1;
                }
                b'\n' => {
                    self.pos += 1;
                    if after_cr {
                        after_cr = false;
                    } else {
                        self.check_token(used, available, other + out.len(), 1)?;
                        out.push(' ');
                    }
                }
                b'\t' => {
                    after_cr = false;
                    self.check_token(used, available, other + out.len(), 1)?;
                    out.push(' ');
                    self.pos += 1;
                }
                _ => unreachable!("attribute scan stops on known specials"),
            }
        }
    }

    /// Reads `&...;` at the current position and returns the decoded
    /// character. `other` counts bytes already staged elsewhere.
    fn read_reference(&mut self, used: usize, available: usize, other: usize) -> Result<char> {
        // Caller is positioned at '&'.
        self.pos += 1;
        let mut body = String::new();
        loop {
            let Some(c) = self.peek_char()? else {
                return Err(self.malformed("unterminated reference"));
            };
            if c == ';' {
                self.next_char()?;
                break;
            }
            if c == '<' {
                return Err(self.malformed("unterminated reference"));
            }
            let add = c.len_utf8();
            self.check_token(used, available, other + body.len(), add)?;
            body.push(c);
            self.next_char()?;
        }
        if let Some(number) = body.strip_prefix('#') {
            let (digits, radix) = match number.strip_prefix('x') {
                Some(hex) => (hex, 16u32),
                None => (number, 10u32),
            };
            let value = u32::from_str_radix(digits, radix).ok();
            match value.and_then(char::from_u32).filter(|c| is_xml_char(*c)) {
                Some(c) => Ok(c),
                None => Err(self.malformed("invalid character reference")),
            }
        } else {
            match body.as_str() {
                "amp" => Ok('&'),
                "lt" => Ok('<'),
                "gt" => Ok('>'),
                "quot" => Ok('"'),
                "apos" => Ok('\''),
                _ => Err(PipelineError::Xml(Error::UndefinedEntity(body))),
            }
        }
    }

    fn read_comment_body(&mut self, out: &mut String, used: usize, available: usize) -> Result<()> {
        out.clear();
        loop {
            if self.starts_with("-->")? {
                self.pos += 3;
                return Ok(());
            }
            let Some(c) = self.next_char()? else {
                return Err(self.malformed("expected '-->'"));
            };
            if !is_xml_char(c) {
                return Err(self.malformed("character not allowed in XML 1.0"));
            }
            let add = c.len_utf8();
            self.check_token(used, available, out.len(), add)?;
            out.push(c);
        }
    }

    fn read_cdata_body(&mut self, out: &mut String, used: usize, available: usize) -> Result<()> {
        out.clear();
        loop {
            if self.starts_with("]]>")? {
                self.pos += 3;
                return Ok(());
            }
            let Some(c) = self.next_char()? else {
                return Err(self.malformed("expected ']]>'"));
            };
            let normalized = if c == '\r' {
                if self.peek_char()? == Some('\n') {
                    self.next_char()?;
                }
                '\n'
            } else {
                c
            };
            if !is_xml_char(normalized) {
                return Err(self.malformed("character not allowed in XML 1.0"));
            }
            let add = normalized.len_utf8();
            self.check_token(used, available, out.len(), add)?;
            out.push(normalized);
        }
    }

    // -- element helpers ------------------------------------------------

    fn pop_element(&mut self) -> Result<()> {
        let undo = self.undo_stack.pop().unwrap_or_default();
        self.undo_bytes = self.undo_bytes.saturating_sub(undo_entry_bytes(&undo) + 32);
        for (prefix, previous) in undo.into_iter().rev() {
            self.scope.restore(prefix, previous);
        }
        if let Some(name) = self.path.pop() {
            self.path_bytes = self.path_bytes.saturating_sub(name.len() + 32);
        }
        Ok(())
    }

    // -- event parsers --------------------------------------------------

    fn parse_start_tag(&mut self) -> Result<()> {
        // Caller is positioned at '<'.
        self.pos += 1;
        let (used, available) = self.allowance()?;
        let mut qname = String::new();
        self.read_name_into(&mut qname, used, available, 0)?;
        if qname.is_empty() {
            return Err(self.malformed("expected an element name"));
        }
        let mut transient = qname.len() + 32;
        self.check_token(used, available, 0, transient)?;

        let mut raw_attrs: Vec<(String, String)> = Vec::new();
        let empty;
        loop {
            let had_ws = self.skip_ws()?;
            if self.starts_with("/>")? {
                self.pos += 2;
                empty = true;
                break;
            }
            if self.starts_with(">")? {
                self.pos += 1;
                empty = false;
                break;
            }
            if self.peek_char()?.is_none() {
                return Err(self.malformed("unterminated start tag"));
            }
            if !had_ws {
                return Err(self.malformed("expected whitespace before attribute"));
            }
            let mut attr_name = String::new();
            self.read_name_into(&mut attr_name, used, available, transient)?;
            if attr_name.is_empty() {
                return Err(self.malformed("expected an attribute name"));
            }
            self.skip_ws()?;
            if !self.starts_with("=")? {
                return Err(self.malformed("expected '=' after attribute name"));
            }
            self.pos += 1;
            self.skip_ws()?;
            let quote = match self.peek_char()? {
                Some('"') => b'"',
                Some('\'') => b'\'',
                _ => return Err(self.malformed("expected a quoted attribute value")),
            };
            self.next_char()?;
            let mut attr_value = String::new();
            self.read_attr_value_into(
                &mut attr_value,
                quote,
                used,
                available,
                transient + attr_name.len() + 32,
            )?;
            transient += attr_name.len() + attr_value.len() + 64;
            self.check_token(used, available, 0, transient)?;
            raw_attrs.push((attr_name, attr_value));
        }

        if self.path.len() >= self.config.max_depth {
            return Err(PipelineError::Xml(Error::DepthLimit));
        }

        // Split namespace declarations from regular attributes,
        // mirroring the reference parser's declaration rules.
        let mut declarations: Vec<(Option<String>, String)> = Vec::new();
        let mut plain: Vec<(String, String)> = Vec::new();
        let mut declared_here: HashSet<Option<String>> = HashSet::new();
        for (name, value) in raw_attrs {
            if name == "xmlns" {
                if !declared_here.insert(None) {
                    return Err(Error::DuplicateAttribute(name).into());
                }
                if value == XML_NS || value == crate::document::XMLNS_NS {
                    return Err(
                        self.malformed("a reserved namespace cannot be the default namespace")
                    );
                }
                declarations.push((None, value));
            } else if let Some(prefix) = name.strip_prefix("xmlns:") {
                if !declared_here.insert(Some(prefix.to_string())) {
                    return Err(Error::DuplicateAttribute(name).into());
                }
                if !valid_name(prefix) || prefix == "xmlns" || value.is_empty() {
                    return Err(self.malformed("invalid namespace declaration"));
                }
                if (prefix == "xml") != (value == XML_NS) {
                    return Err(self.malformed("the xml prefix and namespace are reserved"));
                }
                if value == crate::document::XMLNS_NS {
                    return Err(self.malformed("the xmlns namespace cannot be declared"));
                }
                declarations.push((Some(prefix.to_string()), value));
            } else {
                plain.push((name, value));
            }
        }

        if split_qname(&qname).is_none() {
            return Err(self.malformed(format!("invalid qualified name '{qname}'")));
        }

        // Apply declarations and record the undo log.
        let mut undo: Vec<(Option<String>, Option<String>)> = Vec::new();
        for (prefix, uri) in &declarations {
            let previous = self.scope.apply(prefix.clone(), uri.clone());
            undo.push((prefix.clone(), previous));
        }

        // Element name resolution and validation.
        let element_prefix = split_qname(&qname).and_then(|(prefix, _)| prefix.map(str::to_string));
        let _element_uri = resolve_element(&self.scope, element_prefix.as_deref())?;

        // Attribute validation and event attribute list.
        let mut attributes: Vec<(String, String)> = Vec::with_capacity(plain.len());
        let mut seen: HashSet<(String, Option<String>)> = HashSet::new();
        for (name, value) in plain {
            let (attr_prefix, attr_local) = match split_qname(&name) {
                Some((prefix, local)) => (prefix.map(str::to_string), local),
                None => {
                    return Err(self.malformed(format!("invalid qualified name '{name}'")));
                }
            };
            let resolved = match attr_prefix.as_deref() {
                None => None,
                Some(prefix) => match self.scope.resolve(Some(prefix)) {
                    Some(uri) => Some(uri.to_string()),
                    None => {
                        return Err(Error::UnboundPrefix(prefix.to_string()).into());
                    }
                },
            };
            if !seen.insert((attr_local.to_string(), resolved)) {
                return Err(Error::DuplicateAttribute(name).into());
            }
            attributes.push((name, value));
        }

        let namespaces: Vec<NamespaceBinding> = declarations
            .iter()
            .map(|(prefix, uri)| NamespaceBinding {
                prefix: prefix.clone(),
                uri: uri.clone(),
            })
            .collect();

        let namespace_bytes: usize = namespaces
            .iter()
            .map(|binding| binding.prefix.as_ref().map_or(0, String::len) + binding.uri.len() + 48)
            .sum();
        let event_extra = transient + namespace_bytes + attributes.len() * 24;
        self.observe_extra(event_extra)?;

        self.path_bytes += qname.len() + 32;
        self.path.push(qname);
        self.undo_bytes += undo_entry_bytes(&undo) + 32;
        self.undo_stack.push(undo);
        let depth = self.path.len() - 1;

        let start_result = {
            let event = StartElement {
                name: self.path.last().expect("path was just pushed"),
                attributes: &attributes,
                namespaces: &namespaces,
                scope: &self.scope,
                depth,
                path: &self.path,
            };
            self.sink.start_element(&event)
        };
        start_result?;
        self.observe_extra(0)?;

        if empty {
            let end_name = self.path.last().cloned().unwrap_or_default();
            self.sink.end_element(&end_name)?;
            self.pop_element()?;
            self.observe_extra(0)?;
        }
        Ok(())
    }

    fn parse_end_tag(&mut self) -> Result<()> {
        // Caller is positioned at "</".
        self.pos += 2;
        let (used, available) = self.allowance()?;
        let mut name = String::new();
        self.read_name_into(&mut name, used, available, 0)?;
        if name.is_empty() {
            return Err(self.malformed("expected an end tag name"));
        }
        self.skip_ws()?;
        if !self.starts_with(">")? {
            return Err(self.malformed("expected '>'"));
        }
        self.pos += 1;
        let expected = match self.path.last() {
            Some(expected) => expected.clone(),
            None => return Err(self.malformed("unexpected end tag")),
        };
        if name != expected {
            return Err(self.malformed(format!("end tag '{name}' does not match '{expected}'")));
        }
        self.observe_extra(name.len())?;
        self.sink.end_element(&name)?;
        self.pop_element()?;
        self.observe_extra(0)?;
        Ok(())
    }

    fn parse_comment_event(&mut self) -> Result<()> {
        // Caller is positioned at "<!--".
        self.pos += 4;
        let (used, available) = self.allowance()?;
        let mut body = String::new();
        self.read_comment_body(&mut body, used, available)?;
        if body.contains("--") || body.ends_with('-') {
            return Err(self.malformed("'--' inside a comment"));
        }
        self.observe_extra(body.len())?;
        self.sink.comment(&body)?;
        self.observe_extra(0)?;
        Ok(())
    }

    fn parse_cdata_event(&mut self) -> Result<()> {
        // Caller is positioned at "<![CDATA[".
        self.pos += 9;
        let (used, available) = self.allowance()?;
        let mut body = String::new();
        self.read_cdata_body(&mut body, used, available)?;
        self.observe_extra(body.len())?;
        self.sink.cdata(&body)?;
        self.observe_extra(0)?;
        Ok(())
    }

    fn parse_pi_event(&mut self) -> Result<()> {
        // Caller is positioned at "<?".
        self.pos += 2;
        let (used, available) = self.allowance()?;
        let mut target = String::new();
        self.read_name_into(&mut target, used, available, 0)?;
        if target.is_empty() {
            return Err(self.malformed("expected a processing instruction target"));
        }
        if target.eq_ignore_ascii_case("xml") || target.contains(':') {
            return Err(self.malformed("reserved or invalid processing instruction target"));
        }
        let mut data = String::new();
        let had_ws = self.skip_ws()?;
        if !had_ws {
            if self.starts_with("?>")? {
                self.pos += 2;
            } else {
                // Match the reference parser: without whitespace after the
                // target, consume through "?>" and emit empty data.
                loop {
                    if self.starts_with("?>")? {
                        self.pos += 2;
                        break;
                    }
                    if self.next_char()?.is_none() {
                        return Err(self.malformed("unterminated processing instruction"));
                    }
                }
            }
        } else {
            loop {
                if self.starts_with("?>")? {
                    self.pos += 2;
                    break;
                }
                let Some(c) = self.next_char()? else {
                    return Err(self.malformed("unterminated processing instruction"));
                };
                if !is_xml_char(c) {
                    return Err(self.malformed("character not allowed in XML 1.0"));
                }
                let add = c.len_utf8();
                self.check_token(used, available, target.len() + data.len(), add)?;
                data.push(c);
            }
        }
        let transient = target.len() + data.len();
        self.observe_extra(transient)?;
        self.sink.processing_instruction(&target, &data)?;
        self.observe_extra(0)?;
        Ok(())
    }

    fn push_text_out(&mut self, c: char) -> Result<()> {
        if self.text_out.len() >= self.text_cap {
            self.flush_text_out()?;
        }
        self.text_out.push(c);
        Ok(())
    }

    fn flush_text_out(&mut self) -> Result<()> {
        if self.text_out.is_empty() {
            return Ok(());
        }
        let result = self.sink.characters(&self.text_out);
        self.text_out.clear();
        result?;
        self.observe_extra(0)?;
        Ok(())
    }

    fn parse_text(&mut self) -> Result<()> {
        loop {
            if self.pending_cr {
                if let Some('\n') = self.peek_char()? {
                    self.next_char()?;
                }
                self.pending_cr = false;
                self.push_text_out('\n')?;
            }
            if !self.ensure_char()? {
                self.flush_text_out()?;
                return Ok(());
            }
            if self.bracket_run > 0 {
                match self.peek_char()? {
                    Some('>') if self.bracket_run == 2 => {
                        return Err(self.malformed("']]>' in character data"));
                    }
                    Some(']') => {
                        self.next_char()?;
                        self.bracket_run = 2;
                        self.push_text_out(']')?;
                        continue;
                    }
                    _ => {
                        self.bracket_run = 0;
                    }
                }
            }
            if self.buf.as_bytes()[self.pos] == b'<' {
                self.bracket_run = 0;
                self.flush_text_out()?;
                return Ok(());
            }
            let start = self.pos;
            let end = {
                let bytes = self.buf.as_bytes();
                let mut i = start;
                while i < bytes.len() {
                    let b = bytes[i];
                    if b == b'<' || b == b'&' || b == b'\r' || b == b']' {
                        break;
                    }
                    if b < 0x20 && b != b'\t' && b != b'\n' {
                        return Err(self.malformed("character not allowed in XML 1.0"));
                    }
                    i += 1;
                }
                i
            };
            if end > start {
                {
                    let slice = &self.buf[start..end];
                    if check_chars(slice, "text").is_err() {
                        return Err(self.malformed("character not allowed in XML 1.0"));
                    }
                }
                self.flush_text_out()?;
                let result = {
                    let slice = &self.buf[start..end];
                    self.sink.characters(slice)
                };
                self.pos = end;
                result?;
                self.observe_extra(0)?;
                continue;
            }
            let b = self.buf.as_bytes()[self.pos];
            match b {
                b'<' => {
                    self.bracket_run = 0;
                    self.flush_text_out()?;
                    return Ok(());
                }
                b'&' => {
                    let (used, available) = self.allowance()?;
                    let other = self.text_out.len();
                    let decoded = self.read_reference(used, available, other)?;
                    self.push_text_out(decoded)?;
                }
                b'\r' => {
                    self.next_char()?;
                    self.pending_cr = true;
                }
                b']' => {
                    self.next_char()?;
                    self.bracket_run = (self.bracket_run + 1).min(2);
                    self.push_text_out(']')?;
                }
                _ => unreachable!("text scan stops on known specials"),
            }
        }
    }

    fn parse_xml_declaration(&mut self) -> Result<()> {
        // Caller is positioned at "<?xml" followed by whitespace.
        self.pos += 5;
        let (used, available) = self.allowance()?;
        let mut version = String::new();
        loop {
            self.skip_ws()?;
            if self.starts_with("?>")? {
                self.pos += 2;
                break;
            }
            if self.peek_char()?.is_none() {
                return Err(self.malformed("unterminated XML declaration"));
            }
            let mut name = String::new();
            self.read_name_into(&mut name, used, available, 0)?;
            if name.is_empty() {
                return Err(self.malformed("expected a name in XML declaration"));
            }
            self.skip_ws()?;
            if !self.starts_with("=")? {
                return Err(self.malformed("expected '=' in XML declaration"));
            }
            self.pos += 1;
            self.skip_ws()?;
            let quote = match self.peek_char()? {
                Some('"') => b'"',
                Some('\'') => b'\'',
                _ => return Err(self.malformed("expected a quoted literal")),
            };
            self.next_char()?;
            let mut value = String::new();
            loop {
                if !self.ensure_char()? {
                    return Err(self.malformed("unterminated XML declaration"));
                }
                let start = self.pos;
                let end = {
                    let bytes = self.buf.as_bytes();
                    let mut i = start;
                    while i < bytes.len() && bytes[i] != quote {
                        i += 1;
                    }
                    i
                };
                if end > start {
                    let slice = &self.buf[start..end];
                    self.check_token(used, available, name.len() + value.len(), slice.len())?;
                    value.push_str(slice);
                    self.pos = end;
                    continue;
                }
                if self.buf.as_bytes()[self.pos] == quote {
                    self.pos += 1;
                    break;
                }
                return Err(self.malformed("unterminated XML declaration"));
            }
            match name.as_str() {
                "version" => version = value,
                "encoding" | "standalone" => {}
                _ => return Err(self.malformed("unknown XML declaration attribute")),
            }
        }
        if version.is_empty() {
            return Err(self.malformed("XML declaration requires version"));
        }
        Ok(())
    }

    // -- document driver -------------------------------------------------

    fn parse_prolog(&mut self) -> Result<()> {
        loop {
            self.skip_ws()?;
            if self.peek_char()?.is_none() {
                return Ok(());
            }
            if self.starts_with("<!--")? {
                self.parse_comment_event()?;
            } else if self.starts_with("<?")? {
                self.parse_pi_event()?;
            } else if self.starts_with("<!DOCTYPE")? {
                return Err(PipelineError::Xml(Error::DoctypeForbidden));
            } else {
                return Ok(());
            }
        }
    }

    fn run(mut self) -> Result<(S, PipelineStats)> {
        if self.config.max_buffer_bytes == 0 {
            return Err(PipelineError::BufferLimit {
                limit: 0,
                requested: 1,
            });
        }
        self.sink.start_document()?;
        self.observe_extra(0)?;

        // Leading UTF-8 BOM.
        if self.peek_char()? == Some('\u{feff}') {
            self.next_char()?;
        }

        // XML declaration is only recognised at the very start.
        if self.starts_with("<?xml")? {
            self.ensure_bytes(6)?;
            let bytes = self.buf.as_bytes();
            let is_declaration = bytes[self.pos..].starts_with(b"<?xml")
                && matches!(bytes.get(self.pos + 5), Some(b' ' | b'\t' | b'\r' | b'\n'));
            if is_declaration {
                self.parse_xml_declaration()?;
            }
        }

        self.parse_prolog()?;

        let has_root = match self.peek_char()? {
            Some('<') => true,
            Some(_) => return Err(self.malformed("expected the document element")),
            None => return Err(self.malformed("expected the document element")),
        };
        if !has_root {
            return Err(self.malformed("expected the document element"));
        }
        if self.starts_with("</")? || self.starts_with("<!")? {
            return Err(self.malformed("expected the document element"));
        }
        self.parse_start_tag()?;

        while !self.path.is_empty() {
            if self.peek_char()?.is_none() {
                return Err(self.malformed("unclosed element"));
            }
            if self.starts_with("</")? {
                self.parse_end_tag()?;
            } else if self.starts_with("<!--")? {
                self.parse_comment_event()?;
            } else if self.starts_with("<![CDATA[")? {
                self.parse_cdata_event()?;
            } else if self.starts_with("<?")? {
                self.parse_pi_event()?;
            } else if self.starts_with("<!")? {
                return Err(self.malformed("unexpected markup declaration"));
            } else if self.starts_with("<")? {
                self.parse_start_tag()?;
            } else {
                self.parse_text()?;
            }
        }

        loop {
            self.skip_ws()?;
            if self.peek_char()?.is_none() {
                break;
            }
            if self.starts_with("<!--")? {
                self.parse_comment_event()?;
            } else if self.starts_with("<?")? {
                self.parse_pi_event()?;
            } else {
                return Err(self.malformed("content after the document element"));
            }
        }

        self.sink.end_document()?;
        self.observe_extra(0)?;
        let stats = PipelineStats {
            bytes_in: self.bytes_in,
            bytes_out: self.sink.bytes_out(),
            peak_buffered_bytes: self.peak,
            records: self.sink.records(),
        };
        Ok((self.sink, stats))
    }
}

fn undo_entry_bytes(undo: &[(Option<String>, Option<String>)]) -> usize {
    undo.iter()
        .map(|(prefix, previous)| {
            prefix.as_ref().map_or(0, String::len) + previous.as_ref().map_or(0, String::len) + 32
        })
        .sum()
}

fn split_qname(qname: &str) -> Option<(Option<&str>, &str)> {
    match qname.split_once(':') {
        None if valid_name(qname) => Some((None, qname)),
        Some((prefix, local)) if valid_name(prefix) && valid_name(local) => {
            Some((Some(prefix), local))
        }
        _ => None,
    }
}

fn resolve_element(scope: &NamespaceScope, prefix: Option<&str>) -> Result<Option<String>> {
    match prefix {
        None => Ok(scope.resolve(None).map(str::to_string)),
        Some(prefix) => match scope.resolve(Some(prefix)) {
            Some(uri) => Ok(Some(uri.to_string())),
            None => Err(Error::UnboundPrefix(prefix.to_string()).into()),
        },
    }
}
