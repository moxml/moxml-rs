//! Bounded-memory record-window streaming for XSLT transformations.
//!
//! Large XML feeds are usually sequences of records under one envelope
//! (`<feed><record>...</record>...</feed>`). [`RecordStreamer`] drives
//! moxml's incremental pipeline over any [`Read`], forwards the
//! outermost matched subtrees through a [`FilterSink`], rebuilds each
//! record element as a standalone XML fragment (injecting its in-scope
//! namespace bindings), transforms the fragment with a compiled
//! [`Stylesheet`] and writes the result to a [`Write`] sink. Memory is
//! bounded by the largest record plus output staging, not by the input
//! document size.
//!
//! This is record-window streaming, not the XSLT 3.0 `xsl:stream`
//! language feature: transforms must be decomposable per record
//! (template rules matching the record or its descendants, with no
//! whole-document lookahead such as `//` paths returning nodes outside
//! the record). Stylesheets using XSLT 3.0 streaming declarations are
//! not interpreted specially. The selector is the documented streaming
//! subset ([`crate::pipeline::Selector`]): element paths without
//! predicates or functions. This mirrors moxml-ruby's
//! `Moxml::XSLT::RecordStreamer`.

#![cfg(not(target_arch = "wasm32"))]

use std::collections::HashMap;
use std::fmt;
use std::io::{Read, Write};

use crate::document::{Document, Error};
use crate::extension::{
    ExtensionFunction, ExtensionFunctions, TypedExtensionFunction, TypedExtensionFunctions,
};
use crate::pipeline::{EventSink, FilterSink, Pipeline, PipelineError, Selector, StartElement};

use super::Stylesheet;

/// Default per-record byte bound (32 MiB), matching moxml-ruby's
/// `Moxml::XSLT::RecordStreamer::DEFAULT_MAX_RECORD_BYTES`.
pub const DEFAULT_MAX_RECORD_BYTES: usize = 32 * 1024 * 1024;

/// Failure of a record-window streaming transform.
#[derive(Debug)]
pub enum RecordStreamError {
    /// The source stream is malformed or failed the parser policy.
    Xml(Error),
    /// A record's stylesheet transform failed, including extension
    /// function errors.
    Xslt(Error),
    /// A record or pipeline-owned buffer exceeded the configured bound.
    BufferLimit {
        /// Configured limit in bytes.
        limit: usize,
        /// Requested size in bytes that crossed the limit.
        requested: usize,
    },
    /// The streaming selector was not valid for the streaming subset.
    Selector(String),
    /// The source reader or destination writer failed.
    Io(std::io::Error),
}

impl fmt::Display for RecordStreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RecordStreamError::Xml(err) => write!(f, "{err}"),
            RecordStreamError::Xslt(err) => write!(f, "{err}"),
            RecordStreamError::BufferLimit { limit, requested } => write!(
                f,
                "record exceeds max_record_bytes ({limit} bytes): needed at least {requested} bytes"
            ),
            RecordStreamError::Selector(message) => write!(f, "invalid selector: {message}"),
            RecordStreamError::Io(err) => write!(f, "record stream I/O error: {err}"),
        }
    }
}

impl std::error::Error for RecordStreamError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            RecordStreamError::Xml(err) | RecordStreamError::Xslt(err) => Some(err),
            RecordStreamError::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<PipelineError> for RecordStreamError {
    fn from(error: PipelineError) -> Self {
        match error {
            PipelineError::Xml(Error::Xslt(message)) => {
                RecordStreamError::Xslt(Error::Xslt(message))
            }
            PipelineError::Xml(err) => RecordStreamError::Xml(err),
            PipelineError::BufferLimit { limit, requested } => {
                RecordStreamError::BufferLimit { limit, requested }
            }
            PipelineError::Selector(message) => RecordStreamError::Selector(message),
            PipelineError::Io(err) => RecordStreamError::Io(err),
        }
    }
}

impl From<Error> for RecordStreamError {
    fn from(error: Error) -> Self {
        match error {
            Error::Xslt(_) => RecordStreamError::Xslt(error),
            other => RecordStreamError::Xml(other),
        }
    }
}

impl From<std::io::Error> for RecordStreamError {
    fn from(error: std::io::Error) -> Self {
        RecordStreamError::Io(error)
    }
}

/// Outcome of a record-window streaming transform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordStreamResult {
    /// Number of record elements transformed.
    pub records: u64,
    /// Bytes written to the output sink (prolog, transformed records,
    /// separators and epilog).
    pub bytes_written: u64,
    /// Size of the largest record fragment, in bytes.
    pub largest_record_bytes: usize,
    /// Bytes read from the input stream.
    pub bytes_in: u64,
    /// High-water mark of pipeline-owned buffered bytes.
    pub peak_buffered_bytes: usize,
}

/// Bounded-memory record-window XSLT transform.
///
/// See the module documentation for the streaming model and its
/// limitations.
pub struct RecordStreamer<'a> {
    stylesheet: &'a Stylesheet,
    selector: Selector,
    params: HashMap<String, String>,
    functions: ExtensionFunctions,
    typed_functions: TypedExtensionFunctions,
    prolog: Option<String>,
    epilog: Option<String>,
    separator: Option<String>,
    max_record_bytes: usize,
    omit_xml_declaration: bool,
}

impl<'a> RecordStreamer<'a> {
    /// Creates a streamer for `stylesheet` selecting the outermost
    /// elements matched by `selector`.
    pub fn new(stylesheet: &'a Stylesheet, selector: Selector) -> Self {
        RecordStreamer {
            stylesheet,
            selector,
            params: HashMap::new(),
            functions: ExtensionFunctions::new(),
            typed_functions: TypedExtensionFunctions::new(),
            prolog: None,
            epilog: None,
            separator: None,
            max_record_bytes: DEFAULT_MAX_RECORD_BYTES,
            omit_xml_declaration: true,
        }
    }

    /// Adds one top-level stylesheet parameter.
    pub fn with_param(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.params.insert(name.into(), value.into());
        self
    }

    /// Adds every entry of `params` as top-level stylesheet parameters.
    pub fn with_params(mut self, params: &HashMap<String, String>) -> Self {
        for (name, value) in params {
            self.params.insert(name.clone(), value.clone());
        }
        self
    }

    /// Adds one custom extension function (registered per record
    /// transform; a later insert of the same name wins).
    pub fn with_function(mut self, function: ExtensionFunction) -> Self {
        self.functions.insert(function);
        self
    }

    /// Adds all functions in `functions`.
    pub fn with_functions(mut self, functions: &ExtensionFunctions) -> Self {
        for function in functions {
            self.functions.insert(function.clone());
        }
        self
    }

    /// Adds one typed extension function (registered per record
    /// transform; a later insert of the same expanded name wins).
    pub fn with_typed_function(mut self, function: TypedExtensionFunction) -> Self {
        self.typed_functions.insert(function);
        self
    }

    /// Adds all typed extension functions in `functions`.
    pub fn with_typed_functions(mut self, functions: &TypedExtensionFunctions) -> Self {
        for function in functions {
            self.typed_functions.insert(function.clone());
        }
        self
    }

    /// Text written before the first record.
    pub fn with_prolog(mut self, prolog: impl Into<String>) -> Self {
        self.prolog = Some(prolog.into());
        self
    }

    /// Text written after the last record.
    pub fn with_epilog(mut self, epilog: impl Into<String>) -> Self {
        self.epilog = Some(epilog.into());
        self
    }

    /// Text written between transformed records (not before the first
    /// or after the last).
    pub fn with_separator(mut self, separator: impl Into<String>) -> Self {
        self.separator = Some(separator.into());
        self
    }

    /// Per-record memory bound in bytes (default
    /// [`DEFAULT_MAX_RECORD_BYTES`]); a larger record fails the run
    /// with [`RecordStreamError::BufferLimit`].
    pub fn with_max_record_bytes(mut self, bytes: usize) -> Self {
        self.max_record_bytes = bytes;
        self
    }

    /// Whether each transformed record's leading XML declaration is
    /// stripped (default `true`, so concatenated output stays a
    /// well-formed sequence).
    pub fn with_omit_xml_declaration(mut self, omit: bool) -> Self {
        self.omit_xml_declaration = omit;
        self
    }

    /// Runs the streaming transform from `reader` to `sink`.
    pub fn run<R: Read, W: Write>(
        &self,
        reader: R,
        sink: W,
    ) -> std::result::Result<RecordStreamResult, RecordStreamError> {
        let mut sink = sink;
        let mut bytes_written: u64 = 0;
        if let Some(prolog) = &self.prolog {
            write_chunk(&mut sink, prolog, &mut bytes_written)?;
        }
        let fragment_sink = FragmentSink {
            stylesheet: self.stylesheet,
            params: &self.params,
            functions: &self.functions,
            typed_functions: &self.typed_functions,
            separator: self.separator.as_deref(),
            max_record_bytes: self.max_record_bytes,
            omit_xml_declaration: self.omit_xml_declaration,
            writer: sink,
            buffer: String::new(),
            element_depth: 0,
            records: 0,
            bytes_written: 0,
            largest_record_bytes: 0,
        };
        let filtered = FilterSink::new(self.selector.clone(), fragment_sink);
        // The fragment buffer is accounted by the pipeline's buffer cap;
        // leave headroom for the scanner's own token/chunk buffers.
        let pipeline =
            Pipeline::new().with_max_buffer_bytes(self.max_record_bytes.saturating_add(64 * 1024));
        let (filtered, stats) = pipeline.run(reader, filtered)?;
        let inner = filtered.into_inner();
        let records = inner.records;
        let largest_record_bytes = inner.largest_record_bytes;
        bytes_written += inner.bytes_written;
        let mut sink = inner.writer;
        if let Some(epilog) = &self.epilog {
            write_chunk(&mut sink, epilog, &mut bytes_written)?;
        }
        sink.flush()?;
        Ok(RecordStreamResult {
            records,
            bytes_written,
            largest_record_bytes,
            bytes_in: stats.bytes_in,
            peak_buffered_bytes: stats.peak_buffered_bytes,
        })
    }
}

fn write_chunk<W: Write>(
    sink: &mut W,
    text: &str,
    bytes_written: &mut u64,
) -> std::result::Result<(), RecordStreamError> {
    if text.is_empty() {
        return Ok(());
    }
    sink.write_all(text.as_bytes())?;
    *bytes_written += text.len() as u64;
    Ok(())
}

struct FragmentSink<'a, W: Write> {
    stylesheet: &'a Stylesheet,
    params: &'a HashMap<String, String>,
    functions: &'a ExtensionFunctions,
    typed_functions: &'a TypedExtensionFunctions,
    separator: Option<&'a str>,
    max_record_bytes: usize,
    omit_xml_declaration: bool,
    writer: W,
    buffer: String,
    /// Depth inside the forwarded subtree; 0 means not capturing.
    element_depth: usize,
    records: u64,
    bytes_written: u64,
    largest_record_bytes: usize,
}

impl<W: Write> FragmentSink<'_, W> {
    fn check_record_limit(&self) -> std::result::Result<(), PipelineError> {
        if self.buffer.len() > self.max_record_bytes {
            return Err(PipelineError::BufferLimit {
                limit: self.max_record_bytes,
                requested: self.buffer.len(),
            });
        }
        Ok(())
    }

    fn emit_record(&mut self) -> std::result::Result<(), PipelineError> {
        let fragment = std::mem::take(&mut self.buffer);
        if fragment.len() > self.largest_record_bytes {
            self.largest_record_bytes = fragment.len();
        }
        let document = Document::parse(fragment.as_bytes()).map_err(PipelineError::Xml)?;
        let mut output = self
            .stylesheet
            .apply_to_string_inner(
                &document,
                self.params,
                self.functions,
                self.typed_functions,
                None,
            )
            .map_err(PipelineError::Xml)?;
        if self.omit_xml_declaration {
            output = strip_xml_declaration(output);
        }
        let separator = if self.records > 0 {
            self.separator
        } else {
            None
        };
        if let Some(separator) = separator {
            self.writer
                .write_all(separator.as_bytes())
                .map_err(PipelineError::Io)?;
            self.bytes_written += separator.len() as u64;
        }
        self.writer
            .write_all(output.as_bytes())
            .map_err(PipelineError::Io)?;
        self.bytes_written += output.len() as u64;
        self.records += 1;
        Ok(())
    }
}

impl<W: Write> EventSink for FragmentSink<'_, W> {
    fn start_element(
        &mut self,
        event: &StartElement<'_>,
    ) -> std::result::Result<(), PipelineError> {
        let root = self.element_depth == 0;
        if root {
            self.buffer.clear();
        }
        self.element_depth += 1;
        self.buffer.push('<');
        self.buffer.push_str(event.name);
        if root {
            // A record fragment is parsed without its ancestor elements:
            // inject every in-scope binding so prefixes and the default
            // namespace resolve identically.
            for (prefix, uri) in event.scope.iter() {
                let prefix = prefix.unwrap_or("");
                if prefix == "xml" || prefix == "xmlns" {
                    continue;
                }
                push_namespace(&mut self.buffer, prefix, uri);
            }
        } else {
            for binding in event.namespaces {
                let prefix = binding.prefix.as_deref().unwrap_or("");
                if prefix == "xml" || prefix == "xmlns" {
                    continue;
                }
                push_namespace(&mut self.buffer, prefix, &binding.uri);
            }
        }
        for (name, value) in event.attributes {
            self.buffer.push(' ');
            self.buffer.push_str(name);
            self.buffer.push_str("=\"");
            push_escaped_attribute(&mut self.buffer, value);
            self.buffer.push('"');
        }
        self.buffer.push('>');
        self.check_record_limit()
    }

    fn end_element(&mut self, name: &str) -> std::result::Result<(), PipelineError> {
        if self.element_depth == 0 {
            return Ok(());
        }
        self.buffer.push_str("</");
        self.buffer.push_str(name);
        self.buffer.push('>');
        self.element_depth -= 1;
        if self.element_depth == 0 {
            self.emit_record()?;
        } else {
            self.check_record_limit()?;
        }
        Ok(())
    }

    fn characters(&mut self, text: &str) -> std::result::Result<(), PipelineError> {
        if self.element_depth == 0 {
            return Ok(());
        }
        push_escaped_text(&mut self.buffer, text);
        self.check_record_limit()
    }

    fn cdata(&mut self, text: &str) -> std::result::Result<(), PipelineError> {
        if self.element_depth == 0 {
            return Ok(());
        }
        self.buffer.push_str("<![CDATA[");
        self.buffer
            .push_str(&text.replace("]]>", "]]]]><![CDATA[>"));
        self.buffer.push_str("]]>");
        self.check_record_limit()
    }

    fn comment(&mut self, text: &str) -> std::result::Result<(), PipelineError> {
        if self.element_depth == 0 {
            return Ok(());
        }
        self.buffer.push_str("<!--");
        self.buffer.push_str(text);
        self.buffer.push_str("-->");
        self.check_record_limit()
    }

    fn processing_instruction(
        &mut self,
        target: &str,
        data: &str,
    ) -> std::result::Result<(), PipelineError> {
        if self.element_depth == 0 {
            return Ok(());
        }
        self.buffer.push_str("<?");
        self.buffer.push_str(target);
        if !data.is_empty() {
            self.buffer.push(' ');
            self.buffer.push_str(data);
        }
        self.buffer.push_str("?>");
        self.check_record_limit()
    }

    fn buffered_bytes(&self) -> usize {
        self.buffer.len()
    }

    fn bytes_out(&self) -> u64 {
        self.bytes_written
    }

    fn records(&self) -> u64 {
        self.records
    }
}

fn push_namespace(out: &mut String, prefix: &str, uri: &str) {
    if prefix.is_empty() {
        out.push_str(" xmlns=\"");
    } else {
        out.push_str(" xmlns:");
        out.push_str(prefix);
        out.push_str("=\"");
    }
    push_escaped_attribute(out, uri);
    out.push('"');
}

fn push_escaped_text(out: &mut String, text: &str) {
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
}

fn push_escaped_attribute(out: &mut String, value: &str) {
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#9;"),
            '\n' => out.push_str("&#10;"),
            '\r' => out.push_str("&#13;"),
            _ => out.push(ch),
        }
    }
}

fn strip_xml_declaration(output: String) -> String {
    if let Some(rest) = output.strip_prefix("<?xml") {
        let is_declaration = rest
            .chars()
            .next()
            .map(|c| c.is_whitespace() || c == '?')
            .unwrap_or(false);
        if is_declaration {
            if let Some(end) = rest.find("?>") {
                let mut tail = &rest[end + 2..];
                if let Some(stripped) = tail.strip_prefix("\r\n") {
                    tail = stripped;
                } else if let Some(stripped) = tail.strip_prefix('\n') {
                    tail = stripped;
                }
                return tail.to_string();
            }
        }
    }
    output
}
