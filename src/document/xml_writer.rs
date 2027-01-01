//! Streaming push XML writer and byte-sink serialization (moxml-rs#129).
//!
//! The public event surface mirrors the engine family's streaming writer
//! (`leptris::XmlWriter` / libleptris `leptris_xml_writer_*`,
//! leptris-rs#215): [`XmlWriterOptions`], `start_document`, `declaration`,
//! `doctype`, `start_element` / `start_element_mixed` /
//! `start_element_flags`, `end_element`, `empty_element`, `ns_decl` /
//! `namespace_decl`, `attribute`, `text` / `text_bytes`, `cdata`, `comment`,
//! `pi`, `raw`, `flush`, `finish`, and the `with_buffer` / `into_bytes` /
//! `into_string` convenience.
//!
//! Output follows the moxml serialization contract: byte-identical to
//! [`Document::to_xml_with`] for the same [`SerializeOptions`] and document
//! content. The default pure-Rust backend (`ReferenceWriter`) implements
//! that contract. When moxml is built with the optional engine sink
//! (`MOXML_LEPTRIS_XML_WRITER=1`, requiring leptris crate >= 1.10.41 /
//! engine v1.10.38+) the compact Lf contract is routed through the engine's
//! `leptris::XmlWriter`; pretty/mixed/CRLF contracts stay on the pure-Rust
//! fallback because the engine's DOM serializer layout differs from the
//! committed moxml contract there.
//!
//! # Engine coordination (leptris-rs#215)
//!
//! - Engine C API: leptris/leptris#2719 (merged), engine v1.10.38.
//! - Engine Rust wrapper: leptris-rs#215, implemented in leptris-rs#220
//!   (merged with engine v1.10.38; released as leptris crate 1.10.41).
//! - Engine sink activation in moxml: build with
//!   `MOXML_LEPTRIS_XML_WRITER=1` against leptris >= 1.10.41 (verified
//!   against the crates.io 1.10.41 release). The default build keeps the
//!   pure-Rust fallback; fresh resolution of the `leptris = "1.10.6"` caret
//!   constraint selects 1.10.41, and no Cargo.toml constraint or MSRV change
//!   is needed. Cargo does not expose resolved dependency versions to build
//!   scripts, so automatic detection is not possible without a Cargo.toml
//!   change (dependency floor or feature); the env flag stays opt-in.

use std::fmt;
use std::io;

use super::error::{Error, Result};
use super::write::check_chars;
use super::{check_decl, valid_name, Document, LineEnding, Node, NodeId, SerializeOptions, XML_NS};

#[cfg(all(moxml_leptris_xml_writer, not(target_arch = "wasm32")))]
mod engine_sink;

/// Failure of a streaming write or byte-sink serialization.
#[derive(Debug)]
pub enum XmlWriteError {
    /// The serialization contract failed (invalid name/content, misuse,
    /// unclosed element, ...).
    Xml(Error),
    /// The destination sink failed.
    Io(io::Error),
}

/// Result alias for [`XmlWriter`] and the byte-sink serialization methods.
pub type XmlWriteResult<T> = std::result::Result<T, XmlWriteError>;

impl fmt::Display for XmlWriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            XmlWriteError::Xml(error) => write!(f, "{error}"),
            XmlWriteError::Io(error) => write!(f, "write failed: {error}"),
        }
    }
}

impl std::error::Error for XmlWriteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            XmlWriteError::Xml(error) => Some(error),
            XmlWriteError::Io(error) => Some(error),
        }
    }
}

impl From<Error> for XmlWriteError {
    fn from(error: Error) -> Self {
        XmlWriteError::Xml(error)
    }
}

impl From<io::Error> for XmlWriteError {
    fn from(error: io::Error) -> Self {
        XmlWriteError::Io(error)
    }
}

/// Options for [`XmlWriter`].
///
/// The shape mirrors the engine family's `leptris::XmlWriterOptions`:
/// `options` is the serializer option block, and the remaining fields carry
/// the declaration, layout and line-ending knobs the DOM serializer reads
/// from the document itself.
///
/// Defaults: compact (`indent: None`), no declaration (`xml_declaration:
/// false`), long-form empty elements (`expand_empty: true`, the committed
/// moxml contract), declaration encoding `UTF-8`, line ending from
/// `options.line_ending` (`\n`), no BOM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlWriterOptions {
    /// Serializer option block (`indent`, `indent_text`, `expand_empty`,
    /// declaration/prolog/epilog flags, `line_ending`).
    pub options: SerializeOptions,
    /// Encoding name written in the declaration (`None`/empty omits it).
    /// Default `Some("UTF-8")`.
    pub encoding: Option<String>,
    /// XML version in the declaration (`None` = `"1.0"`).
    pub xml_version: Option<String>,
    /// `standalone`: `None` omits it; `Some(true)` writes `"yes"`,
    /// `Some(false)` writes `"no"`.
    pub standalone: Option<bool>,
    /// One indentation copy per depth level (engine `indent_unit` semantics;
    /// replaces the `indent` spaces when set). Requires indentation.
    pub indent_unit: Option<String>,
    /// Formatter line ending; `None` uses `options.line_ending`. Accepts
    /// `Some("\n")` (Lf) or `Some("\r\n")` (CrLf) for the committed moxml
    /// contract.
    pub line_ending: Option<String>,
    /// Prefix the document with a UTF-8 BOM (`EF BB BF`) in
    /// [`XmlWriter::start_document`].
    pub bom: bool,
}

impl Default for XmlWriterOptions {
    fn default() -> Self {
        XmlWriterOptions {
            options: SerializeOptions::default(),
            encoding: Some("UTF-8".to_string()),
            xml_version: None,
            standalone: None,
            indent_unit: None,
            line_ending: None,
            bom: false,
        }
    }
}

impl XmlWriterOptions {
    /// Writer options from a [`SerializeOptions`] block (the other knobs at
    /// their defaults: `UTF-8` declaration encoding).
    pub fn new(options: SerializeOptions) -> XmlWriterOptions {
        XmlWriterOptions {
            options,
            ..XmlWriterOptions::default()
        }
    }
}

/// Effective line ending for writer options (engine override or the
/// serializer option). Only LF and CRLF are part of the committed moxml
/// contract.
pub(crate) fn effective_line_ending(options: &XmlWriterOptions) -> XmlWriteResult<LineEnding> {
    match options.line_ending.as_deref() {
        None | Some("") => Ok(options.options.line_ending),
        Some("\n") => Ok(LineEnding::Lf),
        Some("\r\n") => Ok(LineEnding::CrLf),
        Some(other) => Err(Error::InvalidContent(format!(
            "unsupported XML writer line ending {other:?} (only LF and CRLF)"
        ))
        .into()),
    }
}

/// Validates writer options in `XmlWriter::new` (mirrors the engine's
/// `leptris_xml_writer_new` argument checks where the moxml option model
/// permits).
pub(crate) fn validate_writer_options(options: &XmlWriterOptions) -> XmlWriteResult<()> {
    if options.xml_version.as_deref() == Some("") {
        return Err(Error::InvalidContent("xml_version must not be empty".into()).into());
    }
    if options
        .options
        .indent
        .is_some_and(|indent| i32::try_from(indent).is_err())
    {
        return Err(Error::InvalidContent("indent does not fit the engine range".into()).into());
    }
    effective_line_ending(options)?;
    Ok(())
}

/// Element layout hint derived from the engine's mixed-content flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ElementLayout {
    /// Classify from the first content event (engine default).
    Auto,
    /// Mixed content: all children inline (engine `LEPTRIS_XML_WRITER_MIXED`).
    Mixed,
}

fn check_comment(text: &str) -> XmlWriteResult<()> {
    check_chars(text, "comment")?;
    if text.contains("--") || text.ends_with('-') {
        return Err(Error::InvalidContent("comment contains '--' or ends with '-'".into()).into());
    }
    Ok(())
}

fn check_pi(target: &str, data: Option<&str>) -> XmlWriteResult<()> {
    if !valid_name(target) || target.eq_ignore_ascii_case("xml") {
        return Err(Error::InvalidContent("invalid processing instruction".into()).into());
    }
    if let Some(data) = data {
        if data.contains("?>") {
            return Err(Error::InvalidContent("invalid processing instruction".into()).into());
        }
        check_chars(data, "processing instruction")?;
    }
    Ok(())
}

fn validate_element_name(prefix: Option<&str>, local: &str) -> XmlWriteResult<()> {
    let local_ok = valid_name(local);
    let prefix_ok = match prefix {
        None => true,
        Some(prefix) => valid_name(prefix) && prefix != "xmlns",
    };
    if !local_ok || !prefix_ok {
        let name = match prefix {
            Some(prefix) => format!("{prefix}:{local}"),
            None => local.to_string(),
        };
        return Err(Error::InvalidName(name).into());
    }
    Ok(())
}

fn validate_attribute_name(name: &str) -> XmlWriteResult<()> {
    match name.split_once(':') {
        Some((prefix, local)) => {
            if !valid_name(prefix) || !valid_name(local) || prefix == "xmlns" {
                return Err(Error::InvalidName(name.to_string()).into());
            }
        }
        None => {
            if !valid_name(name) {
                return Err(Error::InvalidName(name.to_string()).into());
            }
        }
    }
    Ok(())
}

fn validate_ns_decl(prefix: Option<&str>, uri: &str) -> XmlWriteResult<()> {
    check_decl(prefix, uri)?;
    check_chars(uri, "namespace URI")?;
    Ok(())
}

/// Canonical DOCTYPE declaration spelling (matching `Doctype::new` plus a
/// verbatim internal subset), without the trailing newline.
pub(crate) fn doctype_raw(
    name: &str,
    public_id: Option<&str>,
    system_id: Option<&str>,
    internal_subset: Option<&str>,
) -> String {
    let mut raw = format!("<!DOCTYPE {name}");
    if let Some(public) = public_id {
        raw.push_str(&format!(" PUBLIC \"{public}\""));
        if let Some(system) = system_id {
            raw.push_str(&format!(" \"{system}\""));
        }
    } else if let Some(system) = system_id {
        raw.push_str(&format!(" SYSTEM \"{system}\""));
    }
    if let Some(subset) = internal_subset.filter(|subset| !subset.is_empty()) {
        raw.push_str(&format!(" [{subset}]"));
    }
    raw.push('>');
    raw
}

/// Whether the engine sink produces bytes identical to the committed moxml
/// Reference writer contract for these options.
///
/// The engine writer matches the moxml contract in compact LF mode (no
/// indentation layout, LF-only line endings, no trailing formatter newlines;
/// declaration/doctype/prolog/epilog spacing is bridged by the adapter).
/// Pretty layout (mixed-content whitespace rules and subtree propagation),
/// `indent: Some(0)` (newlines without indentation), CRLF whole-output
/// conversion and empty-encoding declaration spelling differ, so those stay
/// on the pure-Rust Reference fallback.
#[cfg(all(moxml_leptris_xml_writer, not(target_arch = "wasm32")))]
pub(crate) fn engine_contract_compatible(options: &XmlWriterOptions) -> bool {
    options.options.indent.is_none()
        && options.indent_unit.is_none()
        && options.encoding.as_deref() != Some("")
        && matches!(effective_line_ending(options), Ok(LineEnding::Lf))
}

const FLUSH_THRESHOLD: usize = 8 * 1024;
const SPACES: &str = "                                ";

/// Buffered byte sink with streaming line-ending conversion.
struct Sink<W: io::Write> {
    inner: W,
    buf: Vec<u8>,
    line_ending: LineEnding,
    pending_cr: bool,
}

impl<W: io::Write> Sink<W> {
    fn new(inner: W, line_ending: LineEnding) -> Sink<W> {
        Sink {
            inner,
            buf: Vec::new(),
            line_ending,
            pending_cr: false,
        }
    }

    fn push(&mut self, bytes: &[u8]) -> XmlWriteResult<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        self.buf.extend_from_slice(bytes);
        if self.buf.len() >= FLUSH_THRESHOLD {
            self.flush_buf()?;
        }
        Ok(())
    }

    fn write_str(&mut self, s: &str) -> XmlWriteResult<()> {
        self.write_bytes(s.as_bytes())
    }

    fn write_bytes(&mut self, bytes: &[u8]) -> XmlWriteResult<()> {
        match self.line_ending {
            LineEnding::Lf => self.push(bytes),
            LineEnding::CrLf => self.write_bytes_crlf(bytes),
        }
    }

    /// Applies the same conversion as `write::apply_line_ending`: LF not
    /// preceded by CR becomes CRLF, CRLF stays one CRLF, lone CR stays CR.
    fn write_bytes_crlf(&mut self, bytes: &[u8]) -> XmlWriteResult<()> {
        let mut segment_start = 0usize;
        let mut i = 0usize;
        while i < bytes.len() {
            let byte = bytes[i];
            if self.pending_cr {
                if byte == b'\n' {
                    self.push(&bytes[segment_start..i])?;
                    self.push(b"\r\n")?;
                    self.pending_cr = false;
                    i += 1;
                    segment_start = i;
                } else {
                    self.push(b"\r")?;
                    self.pending_cr = false;
                }
                continue;
            }
            match byte {
                b'\r' => {
                    self.push(&bytes[segment_start..i])?;
                    self.pending_cr = true;
                    i += 1;
                    segment_start = i;
                }
                b'\n' => {
                    self.push(&bytes[segment_start..i])?;
                    self.push(b"\r\n")?;
                    i += 1;
                    segment_start = i;
                }
                _ => i += 1,
            }
        }
        if segment_start < bytes.len() {
            self.push(&bytes[segment_start..])?;
        }
        Ok(())
    }

    /// Same escaping as `write::escape_text` (bytes form).
    fn write_escaped_text(&mut self, bytes: &[u8]) -> XmlWriteResult<()> {
        let mut start = 0usize;
        for (i, &byte) in bytes.iter().enumerate() {
            let replacement: &[u8] = match byte {
                b'&' => b"&amp;",
                b'<' => b"&lt;",
                b'>' => b"&gt;",
                b'\r' => b"&#13;",
                _ => continue,
            };
            self.write_bytes(&bytes[start..i])?;
            self.write_bytes(replacement)?;
            start = i + 1;
        }
        self.write_bytes(&bytes[start..])
    }

    /// Same escaping as `write::escape_attr`.
    fn write_escaped_attr(&mut self, value: &str) -> XmlWriteResult<()> {
        let bytes = value.as_bytes();
        let mut start = 0usize;
        for (i, &byte) in bytes.iter().enumerate() {
            let replacement: &[u8] = match byte {
                b'&' => b"&amp;",
                b'<' => b"&lt;",
                b'>' => b"&gt;",
                b'"' => b"&quot;",
                b'\n' => b"&#10;",
                b'\r' => b"&#13;",
                b'\t' => b"&#9;",
                _ => continue,
            };
            self.write_bytes(&bytes[start..i])?;
            self.write_bytes(replacement)?;
            start = i + 1;
        }
        self.write_bytes(&bytes[start..])
    }

    fn flush_buf(&mut self) -> XmlWriteResult<()> {
        if !self.buf.is_empty() {
            self.inner.write_all(&self.buf).map_err(XmlWriteError::Io)?;
            self.buf.clear();
        }
        Ok(())
    }

    fn flush(&mut self) -> XmlWriteResult<()> {
        self.flush_buf()?;
        self.inner.flush().map_err(XmlWriteError::Io)
    }

    fn finish(mut self) -> XmlWriteResult<W> {
        if self.pending_cr {
            self.pending_cr = false;
            self.push(b"\r")?;
        }
        self.flush_buf()?;
        self.inner.flush().map_err(XmlWriteError::Io)?;
        Ok(self.inner)
    }
}

#[derive(Debug)]
struct PendingNs {
    prefix_start: usize,
    prefix_len: usize,
    has_prefix: bool,
    uri_start: usize,
    uri_len: usize,
}

#[derive(Debug)]
struct PendingAttr {
    name_start: usize,
    name_len: usize,
    value_start: usize,
    value_len: usize,
}

#[derive(Debug)]
struct Frame {
    qname_start: usize,
    qname_len: usize,
    tag_pending: bool,
    depth: usize,
    indent: bool,
    layout: ElementLayout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChildKind {
    Text,
    CData,
    Markup,
    Raw,
}

/// Pure-Rust Reference-contract backend (byte-identical to
/// `Document::to_xml_with` for the same options/content).
struct ReferenceWriter<W: io::Write> {
    sink: Sink<W>,
    options: XmlWriterOptions,
    stack: Vec<Frame>,
    names: Vec<u8>,
    pending_ns: Vec<PendingNs>,
    pending_attrs: Vec<PendingAttr>,
    tag_arena: Vec<u8>,
}

impl<W: io::Write> ReferenceWriter<W> {
    fn new(sink: W, options: &XmlWriterOptions) -> XmlWriteResult<ReferenceWriter<W>> {
        let line_ending = effective_line_ending(options)?;
        Ok(ReferenceWriter {
            sink: Sink::new(sink, line_ending),
            options: options.clone(),
            stack: Vec::new(),
            names: Vec::new(),
            pending_ns: Vec::new(),
            pending_attrs: Vec::new(),
            tag_arena: Vec::new(),
        })
    }

    fn pretty(&self) -> bool {
        self.options.options.indent.is_some()
    }

    fn write_indent(&mut self, level: usize) -> XmlWriteResult<()> {
        if let Some(unit) = self.options.indent_unit.as_deref() {
            // Engine indent_unit semantics: one copy per depth level.
            for _ in 0..level {
                self.sink.write_str(unit)?;
            }
            return Ok(());
        }
        let n = self.options.options.indent.unwrap_or(0);
        let total = n.saturating_mul(level);
        match self.options.options.indent_text.as_deref() {
            Some(unit) => {
                for _ in 0..total {
                    self.sink.write_str(unit)?;
                }
            }
            None => {
                let mut remaining = total;
                while remaining >= SPACES.len() {
                    self.sink.write_str(SPACES)?;
                    remaining -= SPACES.len();
                }
                if remaining > 0 {
                    self.sink.write_str(&SPACES[..remaining])?;
                }
            }
        }
        Ok(())
    }

    fn emit_pending(&mut self) -> XmlWriteResult<()> {
        let ns = std::mem::take(&mut self.pending_ns);
        let attrs = std::mem::take(&mut self.pending_attrs);
        let arena = std::mem::take(&mut self.tag_arena);
        let mut ns = ns;
        let mut attrs = attrs;
        let mut arena = arena;
        let result = (|| -> XmlWriteResult<()> {
            let sink = &mut self.sink;
            for decl in &ns {
                match if decl.has_prefix {
                    let prefix = std::str::from_utf8(
                        &arena[decl.prefix_start..decl.prefix_start + decl.prefix_len],
                    )
                    .map_err(|_| Error::InvalidName("invalid namespace prefix".into()))?;
                    sink.write_str(" xmlns:")?;
                    sink.write_str(prefix)
                } else {
                    sink.write_str(" xmlns")
                } {
                    Ok(()) => {}
                    Err(error) => return Err(error),
                }
                let uri =
                    std::str::from_utf8(&arena[decl.uri_start..decl.uri_start + decl.uri_len])
                        .map_err(|_| Error::InvalidContent("invalid namespace URI".into()))?;
                sink.write_str("=\"")?;
                sink.write_escaped_attr(uri)?;
                sink.write_str("\"")?;
            }
            for attr in &attrs {
                let name =
                    std::str::from_utf8(&arena[attr.name_start..attr.name_start + attr.name_len])
                        .map_err(|_| Error::InvalidName("invalid attribute name".into()))?;
                let value = std::str::from_utf8(
                    &arena[attr.value_start..attr.value_start + attr.value_len],
                )
                .map_err(|_| Error::InvalidContent("invalid attribute value".into()))?;
                sink.write_str(" ")?;
                sink.write_str(name)?;
                sink.write_str("=\"")?;
                sink.write_escaped_attr(value)?;
                sink.write_str("\"")?;
            }
            Ok(())
        })();
        ns.clear();
        attrs.clear();
        arena.clear();
        self.pending_ns = ns;
        self.pending_attrs = attrs;
        self.tag_arena = arena;
        result
    }

    fn close_start_tag(&mut self) -> XmlWriteResult<()> {
        self.emit_pending()?;
        self.sink.write_str(">")?;
        Ok(())
    }

    fn begin_content(&mut self, kind: ChildKind) -> XmlWriteResult<()> {
        let Some(frame) = self.stack.last() else {
            return Ok(());
        };
        let tag_pending = frame.tag_pending;
        let frame_indent = frame.indent;
        let depth = frame.depth;
        let layout = frame.layout;
        let inline = matches!(kind, ChildKind::Text | ChildKind::CData | ChildKind::Raw);
        let mut indent = frame_indent;
        if tag_pending {
            self.close_start_tag()?;
            indent = match layout {
                ElementLayout::Mixed => false,
                ElementLayout::Auto => self.pretty() && !inline,
            };
        } else if inline && frame_indent {
            // Late text after indented markup: like the engine writer, the
            // already-emitted padding stays and the element switches to
            // inline layout from this point (no retroactive relayout).
            indent = false;
        }
        if indent {
            self.sink.write_str("\n")?;
            self.write_indent(depth + 1)?;
        }
        if let Some(frame) = self.stack.last_mut() {
            frame.tag_pending = false;
            frame.indent = indent;
        }
        Ok(())
    }

    fn start_element_flags(
        &mut self,
        prefix: Option<&str>,
        local: &str,
        mixed: u32,
    ) -> XmlWriteResult<()> {
        let layout = match mixed {
            0 => ElementLayout::Auto,
            1 => ElementLayout::Mixed,
            _ => return Err(Error::InvalidContent("element flags must be 0 or 1".into()).into()),
        };
        if !self.stack.is_empty() {
            self.begin_content(ChildKind::Markup)?;
        }
        let depth = self.stack.len();
        let qname_start = self.names.len();
        if let Some(prefix) = prefix {
            self.names.extend_from_slice(prefix.as_bytes());
            self.names.push(b':');
        }
        self.names.extend_from_slice(local.as_bytes());
        let qname_len = self.names.len() - qname_start;
        self.sink.write_str("<")?;
        if let Some(prefix) = prefix {
            self.sink.write_str(prefix)?;
            self.sink.write_str(":")?;
        }
        self.sink.write_str(local)?;
        self.stack.push(Frame {
            qname_start,
            qname_len,
            tag_pending: true,
            depth,
            indent: false,
            layout,
        });
        Ok(())
    }

    fn ns_decl(&mut self, prefix: Option<&str>, uri: &str) -> XmlWriteResult<()> {
        let prefix_start = self.tag_arena.len();
        let prefix_len = match prefix {
            Some(prefix) => {
                self.tag_arena.extend_from_slice(prefix.as_bytes());
                prefix.len()
            }
            None => 0,
        };
        let uri_start = self.tag_arena.len();
        self.tag_arena.extend_from_slice(uri.as_bytes());
        self.pending_ns.push(PendingNs {
            prefix_start,
            prefix_len,
            has_prefix: prefix.is_some(),
            uri_start,
            uri_len: uri.len(),
        });
        Ok(())
    }

    fn attribute(&mut self, name: &str, value: &str) -> XmlWriteResult<()> {
        let name_start = self.tag_arena.len();
        self.tag_arena.extend_from_slice(name.as_bytes());
        let value_start = self.tag_arena.len();
        self.tag_arena.extend_from_slice(value.as_bytes());
        self.pending_attrs.push(PendingAttr {
            name_start,
            name_len: name.len(),
            value_start,
            value_len: value.len(),
        });
        Ok(())
    }

    fn end_element(&mut self) -> XmlWriteResult<()> {
        let Some(frame) = self.stack.last() else {
            return Err(Error::InvalidContent(
                "end_element without a matching start_element".into(),
            )
            .into());
        };
        let tag_pending = frame.tag_pending;
        let indent = frame.indent;
        let depth = frame.depth;
        let qname_start = frame.qname_start;
        let qname_len = frame.qname_len;
        if tag_pending {
            self.emit_pending()?;
            if !self.options.options.expand_empty {
                self.sink.write_str("/>")?;
                self.stack.pop();
                self.names.truncate(qname_start);
                return Ok(());
            }
            self.sink.write_str(">")?;
        } else if indent {
            self.sink.write_str("\n")?;
            self.write_indent(depth)?;
        }
        let qname = std::str::from_utf8(&self.names[qname_start..qname_start + qname_len])
            .map_err(|_| Error::InvalidContent("invalid qualified name".into()))?;
        self.sink.write_str("</")?;
        self.sink.write_str(qname)?;
        self.sink.write_str(">")?;
        self.stack.pop();
        self.names.truncate(qname_start);
        Ok(())
    }

    fn empty_element(&mut self, prefix: Option<&str>, local: &str) -> XmlWriteResult<()> {
        self.start_element_flags(prefix, local, 0)?;
        self.end_element()
    }

    fn text_bytes(&mut self, bytes: &[u8]) -> XmlWriteResult<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        self.begin_content(ChildKind::Text)?;
        self.sink.write_escaped_text(bytes)
    }

    fn raw_bytes(&mut self, bytes: &[u8]) -> XmlWriteResult<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        self.begin_content(ChildKind::Raw)?;
        self.sink.write_bytes(bytes)
    }

    fn cdata(&mut self, text: &str) -> XmlWriteResult<()> {
        self.begin_content(ChildKind::CData)?;
        self.sink.write_str("<![CDATA[")?;
        let mut rest = text;
        while let Some(index) = rest.find("]]>") {
            self.sink.write_str(&rest[..index])?;
            self.sink.write_str("]]]]><![CDATA[>")?;
            rest = &rest[index + 3..];
        }
        self.sink.write_str(rest)?;
        self.sink.write_str("]]>")
    }

    fn comment(&mut self, text: &str) -> XmlWriteResult<()> {
        if self.stack.is_empty() {
            self.sink.write_str("<!--")?;
            self.sink.write_str(text)?;
            self.sink.write_str("-->")?;
            if self.pretty() {
                self.sink.write_str("\n")?;
            }
            return Ok(());
        }
        self.begin_content(ChildKind::Markup)?;
        self.sink.write_str("<!--")?;
        self.sink.write_str(text)?;
        self.sink.write_str("-->")
    }

    fn pi(&mut self, target: &str, data: Option<&str>) -> XmlWriteResult<()> {
        if self.stack.is_empty() {
            self.write_pi(target, data)?;
            if self.pretty() {
                self.sink.write_str("\n")?;
            }
            return Ok(());
        }
        self.begin_content(ChildKind::Markup)?;
        self.write_pi(target, data)
    }

    fn write_pi(&mut self, target: &str, data: Option<&str>) -> XmlWriteResult<()> {
        self.sink.write_str("<?")?;
        self.sink.write_str(target)?;
        if let Some(data) = data.filter(|data| !data.is_empty()) {
            self.sink.write_str(" ")?;
            self.sink.write_str(data)?;
        }
        self.sink.write_str("?>")
    }

    fn entity_reference(&mut self, name: &str) -> XmlWriteResult<()> {
        self.begin_content(ChildKind::Markup)?;
        self.sink.write_str("&")?;
        self.sink.write_str(name)?;
        self.sink.write_str(";")
    }

    fn empty_text(&mut self) -> XmlWriteResult<()> {
        self.begin_content(ChildKind::Text)
    }

    fn declaration(&mut self) -> XmlWriteResult<()> {
        let version = self.options.xml_version.as_deref().unwrap_or("1.0");
        self.sink.write_str("<?xml version=\"")?;
        self.sink.write_str(version)?;
        self.sink.write_str("\"")?;
        if let Some(encoding) = self.options.encoding.as_deref() {
            self.sink.write_str(" encoding=\"")?;
            self.sink.write_str(encoding)?;
            self.sink.write_str("\"")?;
        }
        if let Some(standalone) = self.options.standalone {
            self.sink.write_str(if standalone {
                " standalone=\"yes\""
            } else {
                " standalone=\"no\""
            })?;
        }
        self.sink.write_str("?>")?;
        self.sink.write_str("\n")
    }

    fn start_document(&mut self) -> XmlWriteResult<()> {
        if self.options.bom {
            self.sink.write_bytes(b"\xEF\xBB\xBF")?;
        }
        if self.options.options.xml_declaration {
            self.declaration()?;
        }
        Ok(())
    }

    fn doctype_raw(&mut self, raw: &str) -> XmlWriteResult<()> {
        self.sink.write_str(raw)?;
        self.sink.write_str("\n")
    }

    fn raw_verbatim(&mut self, bytes: &[u8]) -> XmlWriteResult<()> {
        self.sink.write_bytes(bytes)
    }

    fn flush(&mut self) -> XmlWriteResult<()> {
        self.sink.flush()
    }

    fn finish(self) -> XmlWriteResult<W> {
        self.sink.finish()
    }
}

#[cfg(all(moxml_leptris_xml_writer, not(target_arch = "wasm32")))]
use engine_sink::EngineWriter;

enum Backend<W: io::Write> {
    // Boxed to keep the reference and engine variants close in size
    // (clippy::large_enum_variant); one allocation per writer creation.
    Reference(Box<ReferenceWriter<W>>),
    #[cfg(all(moxml_leptris_xml_writer, not(target_arch = "wasm32")))]
    Engine(EngineWriter<W>),
}

/// Streaming push XML writer over any [`io::Write`] sink.
///
/// The event API mirrors `leptris::XmlWriter`: `start_element(prefix, local)`
/// opens a pending start tag, `ns_decl`/`attribute` add declarations and
/// attributes to it (namespace declarations are emitted before attributes
/// regardless of call order, matching the engine writer), and the tag is
/// closed by the first content event or `end_element`. Use
/// `start_element_mixed` for mixed content that does not start with text.
///
/// The default pure-Rust backend produces bytes identical to
/// [`Document::to_xml_with`] for the same options and content. When moxml is
/// built with `MOXML_LEPTRIS_XML_WRITER=1` against leptris >= 1.10.41,
/// compact LF writes are routed through `leptris::XmlWriter` (the exposed
/// [`XmlWriter::backend`] reports `"leptris"` vs `"reference"`).
pub struct XmlWriter<W: io::Write> {
    options: XmlWriterOptions,
    backend: Backend<W>,
    /// Wrapper-level structural state (mirrors engine misuse rules):
    /// one bool per open element (true while its start tag is still open).
    open: Vec<bool>,
    document_started: bool,
}

impl<W: io::Write> XmlWriter<W> {
    /// Creates a push writer over `sink`.
    ///
    /// Options validation matches the engine writer's argument contract
    /// (non-empty `xml_version`, LF/CRLF line ending, indentation range).
    pub fn new(sink: W, options: &XmlWriterOptions) -> XmlWriteResult<XmlWriter<W>> {
        validate_writer_options(options)?;
        #[cfg(all(moxml_leptris_xml_writer, not(target_arch = "wasm32")))]
        let backend = if engine_contract_compatible(options) {
            Backend::Engine(EngineWriter::new(sink, options)?)
        } else {
            Backend::Reference(Box::new(ReferenceWriter::new(sink, options)?))
        };
        #[cfg(not(all(moxml_leptris_xml_writer, not(target_arch = "wasm32"))))]
        let backend = Backend::Reference(Box::new(ReferenceWriter::new(sink, options)?));
        Ok(XmlWriter {
            options: options.clone(),
            backend,
            open: Vec::new(),
            document_started: false,
        })
    }

    /// Reference-only constructor used for document shapes the engine
    /// writer cannot represent byte-identically (an empty Text node with
    /// `expand_empty = false`).
    pub(crate) fn new_reference(
        sink: W,
        options: &XmlWriterOptions,
    ) -> XmlWriteResult<XmlWriter<W>> {
        validate_writer_options(options)?;
        Ok(XmlWriter {
            options: options.clone(),
            backend: Backend::Reference(Box::new(ReferenceWriter::new(sink, options)?)),
            open: Vec::new(),
            document_started: false,
        })
    }

    /// The options this writer was created with.
    pub fn options(&self) -> &XmlWriterOptions {
        &self.options
    }

    /// The active implementation: `"leptris"` (engine sink) or
    /// `"reference"` (pure-Rust fallback / committed contract).
    pub fn backend(&self) -> &'static str {
        match &self.backend {
            Backend::Reference(_) => "reference",
            #[cfg(all(moxml_leptris_xml_writer, not(target_arch = "wasm32")))]
            Backend::Engine(_) => "leptris",
        }
    }

    /// Whether an element is currently open.
    pub fn is_open(&self) -> bool {
        !self.open.is_empty()
    }

    /// Current open-element depth (0 at document level).
    pub fn depth(&self) -> usize {
        self.open.len()
    }

    /// Writes the prologue: a UTF-8 BOM when `bom` is set and the XML
    /// declaration when `xml_declaration` is set, followed by a newline
    /// (moxml contract; engine formatting bridged in the engine backend).
    /// Call once, before any other output.
    pub fn start_document(&mut self) -> XmlWriteResult<()> {
        if self.document_started {
            return Err(
                Error::InvalidContent("start_document called more than once".into()).into(),
            );
        }
        if !self.open.is_empty() {
            return Err(
                Error::InvalidContent("start_document inside an open element".into()).into(),
            );
        }
        match &mut self.backend {
            Backend::Reference(writer) => writer.start_document()?,
            #[cfg(all(moxml_leptris_xml_writer, not(target_arch = "wasm32")))]
            Backend::Engine(writer) => writer.start_document()?,
        }
        self.document_started = true;
        Ok(())
    }

    /// Writes the XML declaration and a newline from [`XmlWriterOptions`]
    /// (`xml_version`, `encoding`, `standalone`). For explicit prologue
    /// control; `start_document` also gates it on `xml_declaration`.
    pub fn declaration(&mut self) -> XmlWriteResult<()> {
        if !self.open.is_empty() {
            return Err(Error::InvalidContent("declaration inside an open element".into()).into());
        }
        match &mut self.backend {
            Backend::Reference(writer) => writer.declaration(),
            #[cfg(all(moxml_leptris_xml_writer, not(target_arch = "wasm32")))]
            Backend::Engine(writer) => writer.declaration(),
        }
    }

    /// Writes a DOCTYPE declaration (top level only) and a newline.
    /// `public_id` is the PUBLIC identifier; `system_id` is the SYSTEM
    /// identifier; `internal_subset` is written verbatim inside `[...]`.
    /// Honours `SerializeOptions::include_doctype`.
    pub fn doctype(
        &mut self,
        name: &str,
        public_id: Option<&str>,
        system_id: Option<&str>,
        internal_subset: Option<&str>,
    ) -> XmlWriteResult<()> {
        if !self.options.options.include_doctype {
            return Ok(());
        }
        if !valid_name(name) {
            return Err(Error::InvalidName(name.to_string()).into());
        }
        let raw = doctype_raw(name, public_id, system_id, internal_subset);
        self.write_doctype_raw(&raw)
    }

    /// Writes a complete raw DOCTYPE declaration (for example a parsed
    /// declaration with its original internal-subset spelling) and a
    /// newline. Honours `SerializeOptions::include_doctype`.
    pub fn doctype_raw(&mut self, raw: &str) -> XmlWriteResult<()> {
        if !self.options.options.include_doctype {
            return Ok(());
        }
        check_chars(raw, "DOCTYPE")?;
        self.write_doctype_raw(raw)
    }

    fn write_doctype_raw(&mut self, raw: &str) -> XmlWriteResult<()> {
        if !self.open.is_empty() {
            return Err(Error::InvalidContent("DOCTYPE inside an open element".into()).into());
        }
        match &mut self.backend {
            Backend::Reference(writer) => writer.doctype_raw(raw),
            #[cfg(all(moxml_leptris_xml_writer, not(target_arch = "wasm32")))]
            Backend::Engine(writer) => writer.doctype_raw(raw),
        }
    }

    /// Writes a document-level prolog comment followed by a newline
    /// (honours `SerializeOptions::include_prolog`).
    pub fn prolog_comment(&mut self, text: &str) -> XmlWriteResult<()> {
        if !self.options.options.include_prolog {
            return Ok(());
        }
        check_comment(text)?;
        self.write_prolog_parts(b"<!--", text.as_bytes(), b"-->\n")
    }

    /// Writes a document-level prolog processing instruction followed by a
    /// newline (honours `SerializeOptions::include_prolog`).
    pub fn prolog_processing_instruction(
        &mut self,
        target: &str,
        data: &str,
    ) -> XmlWriteResult<()> {
        if !self.options.options.include_prolog {
            return Ok(());
        }
        let data = (!data.is_empty()).then_some(data);
        check_pi(target, data)?;
        self.write_pi_parts(b"", target, data, b"\n")
    }

    /// Writes a newline then a document-level epilog comment (honours
    /// `SerializeOptions::include_epilog`).
    pub fn epilog_comment(&mut self, text: &str) -> XmlWriteResult<()> {
        if !self.options.options.include_epilog {
            return Ok(());
        }
        check_comment(text)?;
        self.write_prolog_parts(b"\n<!--", text.as_bytes(), b"-->")
    }

    /// Writes a newline then a document-level epilog processing instruction
    /// (honours `SerializeOptions::include_epilog`).
    pub fn epilog_processing_instruction(
        &mut self,
        target: &str,
        data: &str,
    ) -> XmlWriteResult<()> {
        if !self.options.options.include_epilog {
            return Ok(());
        }
        let data = (!data.is_empty()).then_some(data);
        check_pi(target, data)?;
        self.write_pi_parts(b"\n", target, data, b"")
    }

    fn write_prolog_parts(
        &mut self,
        prefix: &[u8],
        text: &[u8],
        suffix: &[u8],
    ) -> XmlWriteResult<()> {
        if !self.open.is_empty() {
            return Err(
                Error::InvalidContent("prolog/epilog node inside an open element".into()).into(),
            );
        }
        self.raw_bytes(prefix)?;
        self.raw_bytes(text)?;
        self.raw_bytes(suffix)
    }

    fn write_pi_parts(
        &mut self,
        prefix: &[u8],
        target: &str,
        data: Option<&str>,
        suffix: &[u8],
    ) -> XmlWriteResult<()> {
        if !self.open.is_empty() {
            return Err(
                Error::InvalidContent("prolog/epilog node inside an open element".into()).into(),
            );
        }
        self.raw_bytes(prefix)?;
        self.raw_bytes(b"<?")?;
        self.raw_bytes(target.as_bytes())?;
        if let Some(data) = data {
            self.raw_bytes(b" ")?;
            self.raw_bytes(data.as_bytes())?;
        }
        self.raw_bytes(b"?>")?;
        self.raw_bytes(suffix)
    }

    fn raw_bytes(&mut self, bytes: &[u8]) -> XmlWriteResult<()> {
        match &mut self.backend {
            Backend::Reference(writer) => writer.raw_verbatim(bytes),
            #[cfg(all(moxml_leptris_xml_writer, not(target_arch = "wasm32")))]
            Backend::Engine(writer) => writer.raw_bytes(bytes),
        }
    }

    /// Starts an element (pending start tag) with the engine writer's
    /// default layout (text-first inline, element-only indented).
    pub fn start_element(&mut self, prefix: Option<&str>, local: &str) -> XmlWriteResult<()> {
        self.start_element_flags(prefix, local, 0)
    }

    /// Starts an element whose content is mixed (non-whitespace text or
    /// CDATA). Only matters in pretty mode: all children stay inline
    /// through the subtree.
    pub fn start_element_mixed(&mut self, prefix: Option<&str>, local: &str) -> XmlWriteResult<()> {
        self.start_element_flags(prefix, local, 1)
    }

    /// Starts an element with explicit flags: `0` or `1` (same as
    /// [`XmlWriter::start_element_mixed`]).
    pub fn start_element_flags(
        &mut self,
        prefix: Option<&str>,
        local: &str,
        mixed: u32,
    ) -> XmlWriteResult<()> {
        if mixed > 1 {
            return Err(Error::InvalidContent("element flags must be 0 or 1".into()).into());
        }
        validate_element_name(prefix, local)?;
        match &mut self.backend {
            Backend::Reference(writer) => writer.start_element_flags(prefix, local, mixed)?,
            #[cfg(all(moxml_leptris_xml_writer, not(target_arch = "wasm32")))]
            Backend::Engine(writer) => writer.start_element_flags(prefix, local, mixed)?,
        }
        if let Some(top) = self.open.last_mut() {
            *top = false;
        }
        self.open.push(true);
        Ok(())
    }

    /// Writes a complete empty element (`<name/>` or `<name></name>` per
    /// `expand_empty`) at the current position.
    pub fn empty_element(&mut self, prefix: Option<&str>, local: &str) -> XmlWriteResult<()> {
        validate_element_name(prefix, local)?;
        match &mut self.backend {
            Backend::Reference(writer) => writer.empty_element(prefix, local)?,
            #[cfg(all(moxml_leptris_xml_writer, not(target_arch = "wasm32")))]
            Backend::Engine(writer) => writer.empty_element(prefix, local)?,
        }
        if let Some(top) = self.open.last_mut() {
            *top = false;
        }
        Ok(())
    }

    /// Closes the currently open element. An element with no content
    /// collapses according to `expand_empty`.
    pub fn end_element(&mut self) -> XmlWriteResult<()> {
        if self.open.is_empty() {
            return Err(Error::InvalidContent(
                "end_element without a matching start_element".into(),
            )
            .into());
        }
        match &mut self.backend {
            Backend::Reference(writer) => writer.end_element()?,
            #[cfg(all(moxml_leptris_xml_writer, not(target_arch = "wasm32")))]
            Backend::Engine(writer) => writer.end_element()?,
        }
        self.open.pop();
        Ok(())
    }

    /// Declares a namespace on the pending start tag: `xmlns="uri"`
    /// (`prefix` `None`) or `xmlns:prefix="uri"`. Declarations emit in call
    /// order, before the element's attributes.
    pub fn ns_decl(&mut self, prefix: Option<&str>, uri: &str) -> XmlWriteResult<()> {
        if !matches!(self.open.last(), Some(true)) {
            return Err(
                Error::InvalidContent("ns_decl requires an open element start tag".into()).into(),
            );
        }
        validate_ns_decl(prefix, uri)?;
        match &mut self.backend {
            Backend::Reference(writer) => writer.ns_decl(prefix, uri),
            #[cfg(all(moxml_leptris_xml_writer, not(target_arch = "wasm32")))]
            Backend::Engine(writer) => writer.ns_decl(prefix, uri),
        }
    }

    /// Alias of [`XmlWriter::ns_decl`].
    pub fn namespace_decl(&mut self, prefix: Option<&str>, uri: &str) -> XmlWriteResult<()> {
        self.ns_decl(prefix, uri)
    }

    /// Adds an attribute to the pending start tag: `name="value"`. `name`
    /// is the qualified spelling (`"id"`, `"xml:lang"`); the value is escaped
    /// like the document serializer.
    pub fn attribute(&mut self, name: &str, value: &str) -> XmlWriteResult<()> {
        if !matches!(self.open.last(), Some(true)) {
            return Err(Error::InvalidContent(
                "attribute requires an open element start tag".into(),
            )
            .into());
        }
        validate_attribute_name(name)?;
        check_chars(value, "attribute value")?;
        match &mut self.backend {
            Backend::Reference(writer) => writer.attribute(name, value),
            #[cfg(all(moxml_leptris_xml_writer, not(target_arch = "wasm32")))]
            Backend::Engine(writer) => writer.attribute(name, value),
        }
    }

    /// Writes escaped character data. An empty string is a no-op (engine
    /// writer semantics).
    pub fn text(&mut self, text: &str) -> XmlWriteResult<()> {
        check_chars(text, "text")?;
        self.text_bytes(text.as_bytes())
    }

    /// [`XmlWriter::text`] for raw UTF-8 bytes (no character validation, as
    /// in the engine writer).
    pub fn text_bytes(&mut self, bytes: &[u8]) -> XmlWriteResult<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        match &mut self.backend {
            Backend::Reference(writer) => writer.text_bytes(bytes)?,
            #[cfg(all(moxml_leptris_xml_writer, not(target_arch = "wasm32")))]
            Backend::Engine(writer) => writer.text_bytes(bytes)?,
        }
        if let Some(top) = self.open.last_mut() {
            *top = false;
        }
        Ok(())
    }

    /// Writes a raw fragment verbatim (no escaping; counts as text content
    /// for mixed-content layout, as in the engine writer). An empty slice
    /// is a no-op.
    pub fn raw<B: AsRef<[u8]>>(&mut self, bytes: B) -> XmlWriteResult<()> {
        let bytes = bytes.as_ref();
        if bytes.is_empty() {
            return Ok(());
        }
        match &mut self.backend {
            Backend::Reference(writer) => writer.raw_bytes(bytes)?,
            #[cfg(all(moxml_leptris_xml_writer, not(target_arch = "wasm32")))]
            Backend::Engine(writer) => writer.raw_bytes(bytes)?,
        }
        if let Some(top) = self.open.last_mut() {
            *top = false;
        }
        Ok(())
    }

    /// Writes a CDATA section node, splitting `]]>` into
    /// `]]]]><![CDATA[>` like the document serializer.
    pub fn cdata(&mut self, data: &str) -> XmlWriteResult<()> {
        check_chars(data, "CDATA")?;
        match &mut self.backend {
            Backend::Reference(writer) => writer.cdata(data)?,
            #[cfg(all(moxml_leptris_xml_writer, not(target_arch = "wasm32")))]
            Backend::Engine(writer) => writer.cdata(data)?,
        }
        if let Some(top) = self.open.last_mut() {
            *top = false;
        }
        Ok(())
    }

    /// Writes a comment node (`<!--data-->`; `--` inside or a trailing `-`
    /// is rejected). Non-mixed pretty parents put the comment on its own
    /// indented line.
    pub fn comment(&mut self, data: &str) -> XmlWriteResult<()> {
        check_comment(data)?;
        match &mut self.backend {
            Backend::Reference(writer) => writer.comment(data)?,
            #[cfg(all(moxml_leptris_xml_writer, not(target_arch = "wasm32")))]
            Backend::Engine(writer) => writer.comment(data)?,
        }
        if let Some(top) = self.open.last_mut() {
            *top = false;
        }
        Ok(())
    }

    /// Writes a processing instruction (`<?target data?>`, or `<?target?>`
    /// when `data` is `None`/empty).
    pub fn pi(&mut self, target: &str, data: Option<&str>) -> XmlWriteResult<()> {
        check_pi(target, data)?;
        let data = data.filter(|data| !data.is_empty());
        match &mut self.backend {
            Backend::Reference(writer) => writer.pi(target, data)?,
            #[cfg(all(moxml_leptris_xml_writer, not(target_arch = "wasm32")))]
            Backend::Engine(writer) => writer.pi(target, data)?,
        }
        if let Some(top) = self.open.last_mut() {
            *top = false;
        }
        Ok(())
    }

    /// String-data convenience for [`XmlWriter::pi`].
    pub fn processing_instruction(&mut self, target: &str, data: &str) -> XmlWriteResult<()> {
        self.pi(target, (!data.is_empty()).then_some(data))
    }

    /// Writes an entity reference node (`&name;`); the name must be a valid
    /// XML name. Resolution is the caller's responsibility.
    pub fn entity_reference(&mut self, name: &str) -> XmlWriteResult<()> {
        if !valid_name(name) {
            return Err(Error::InvalidName(name.to_string()).into());
        }
        match &mut self.backend {
            Backend::Reference(writer) => writer.entity_reference(name)?,
            #[cfg(all(moxml_leptris_xml_writer, not(target_arch = "wasm32")))]
            Backend::Engine(writer) => writer.entity_reference(name)?,
        }
        if let Some(top) = self.open.last_mut() {
            *top = false;
        }
        Ok(())
    }

    fn empty_text_node(&mut self) -> XmlWriteResult<()> {
        match &mut self.backend {
            Backend::Reference(writer) => writer.empty_text()?,
            #[cfg(all(moxml_leptris_xml_writer, not(target_arch = "wasm32")))]
            Backend::Engine(writer) => writer.text_bytes(b"")?,
        }
        if let Some(top) = self.open.last_mut() {
            *top = false;
        }
        Ok(())
    }

    /// Flushes buffered bytes to the destination sink. In `CrLf` mode a
    /// trailing CR is retained until the next byte or [`XmlWriter::finish`]
    /// so a split CRLF pair still converts identically.
    pub fn flush(&mut self) -> XmlWriteResult<()> {
        match &mut self.backend {
            Backend::Reference(writer) => writer.flush(),
            #[cfg(all(moxml_leptris_xml_writer, not(target_arch = "wasm32")))]
            Backend::Engine(writer) => writer.flush(),
        }
    }

    /// Finishes the stream: fails if an element is still open, flushes the
    /// buffered bytes and the destination sink, and returns the destination.
    pub fn finish(self) -> XmlWriteResult<W> {
        if !self.open.is_empty() {
            return Err(Error::InvalidContent("unclosed element".into()).into());
        }
        match self.backend {
            Backend::Reference(writer) => writer.finish(),
            #[cfg(all(moxml_leptris_xml_writer, not(target_arch = "wasm32")))]
            Backend::Engine(writer) => writer.finish(),
        }
    }
}

impl XmlWriter<Vec<u8>> {
    /// Create a writer that buffers output in memory.
    pub fn with_buffer(options: &XmlWriterOptions) -> XmlWriteResult<XmlWriter<Vec<u8>>> {
        XmlWriter::new(Vec::new(), options)
    }

    /// Flush and return the collected bytes.
    pub fn into_bytes(self) -> XmlWriteResult<Vec<u8>> {
        self.finish()
    }

    /// Flush and return the collected output as a `String`.
    pub fn into_string(self) -> XmlWriteResult<String> {
        let bytes = self.finish()?;
        String::from_utf8(bytes).map_err(|_| XmlWriteError::Xml(Error::Encoding))
    }
}

// ---- Document byte-sink serialization ----------------------------------

fn qualified_attr_name<'a>(prefix: Option<&str>, local: &'a str) -> std::borrow::Cow<'a, str> {
    match prefix {
        Some(prefix) => std::borrow::Cow::Owned(format!("{prefix}:{local}")),
        None => std::borrow::Cow::Borrowed(local),
    }
}

fn has_empty_text_node(doc: &Document) -> bool {
    doc.nodes
        .iter()
        .any(|node| matches!(node, Node::Text(text) if text.is_empty()))
}

fn write_leaf<W: io::Write>(writer: &mut XmlWriter<W>, node: &Node) -> XmlWriteResult<()> {
    match node {
        Node::Element(_) => Err(Error::InvalidNode.into()),
        Node::Text(text) if text.is_empty() => writer.empty_text_node(),
        Node::Text(text) => writer.text(text),
        Node::CData(text) => writer.cdata(text),
        Node::Comment(text) => writer.comment(text),
        Node::Pi { target, data } => writer.pi(target, (!data.is_empty()).then_some(data.as_str())),
        Node::EntityReference(name) => writer.entity_reference(name),
    }
}

/// Reference-compatible declaration fields for a Document.
fn document_writer_options(doc: &Document, options: &SerializeOptions) -> XmlWriterOptions {
    let declaration = doc.declaration();
    let encoding = match declaration {
        Some(declaration) => declaration.encoding.clone(),
        None if options.xml_declaration => Some("UTF-8".to_string()),
        None => None,
    };
    let xml_version = declaration.and_then(|declaration| {
        if declaration.version.is_empty() {
            None
        } else {
            Some(declaration.version.clone())
        }
    });
    let standalone = declaration.and_then(|declaration| match declaration.standalone.as_deref() {
        Some("yes") => Some(true),
        Some("no") => Some(false),
        _ => None,
    });
    XmlWriterOptions {
        options: options.clone(),
        encoding,
        xml_version,
        standalone,
        indent_unit: None,
        line_ending: None,
        bom: false,
    }
}

enum Task {
    Enter(NodeId),
    Close(usize),
}

/// Streams the document's serialization contract through `writer`.
fn write_document_into<W: io::Write>(
    doc: &Document,
    writer: &mut XmlWriter<W>,
    options: &SerializeOptions,
) -> XmlWriteResult<()> {
    // Declaration: identical gate/formatting to Document::to_xml_with.
    let emit_declaration = match doc.declaration() {
        Some(_) => options.xml_declaration || options.preserve_declaration,
        None => options.xml_declaration,
    };
    if emit_declaration {
        writer.declaration()?;
    }
    if let Some(doctype) = doc.doctype() {
        writer.doctype_raw(&doctype.raw)?;
    }
    for &id in &doc.prolog {
        match &doc.nodes[id.0] {
            Node::Comment(text) => writer.prolog_comment(text)?,
            Node::Pi { target, data } => writer.prolog_processing_instruction(target, data)?,
            _ => return Err(Error::InvalidNode.into()),
        }
    }

    let mut scope: Vec<(Option<String>, String)> = vec![(Some("xml".into()), XML_NS.into())];
    let mut tasks = vec![Task::Enter(doc.root)];
    while let Some(task) = tasks.pop() {
        match task {
            Task::Close(mark) => {
                writer.end_element()?;
                scope.truncate(mark);
            }
            Task::Enter(id) => match &doc.nodes[id.0] {
                Node::Element(element) => {
                    let mark = scope.len();
                    let mut decls: Vec<(Option<String>, String)> = element.namespaces.clone();
                    for (prefix, uri) in &decls {
                        scope.push((prefix.clone(), uri.clone()));
                    }
                    fn need(
                        scope: &mut Vec<(Option<String>, String)>,
                        decls: &mut Vec<(Option<String>, String)>,
                        prefix: Option<&str>,
                        uri: Option<&str>,
                    ) -> Result<()> {
                        let want = uri.unwrap_or("");
                        let have = scope
                            .iter()
                            .rev()
                            .find(|(p, _)| p.as_deref() == prefix)
                            .map(|(_, u)| u.as_str())
                            .unwrap_or("");
                        if have != want && !(prefix == Some("xml") && want == XML_NS) {
                            if decls.iter().any(|(p, _)| p.as_deref() == prefix) {
                                return Err(Error::InvalidContent(format!(
                                    "prefix '{}' is bound to two different namespaces on one element",
                                    prefix.unwrap_or("")
                                )));
                            }
                            check_decl(prefix, want)?;
                            let owned = (prefix.map(str::to_string), want.to_string());
                            scope.push(owned.clone());
                            decls.push(owned);
                        }
                        Ok(())
                    }
                    if let Some(prefix) = element.name.prefix.as_deref() {
                        if element.name.namespace.is_none() {
                            return Err(Error::InvalidName(element.name.qualified()).into());
                        }
                        need(
                            &mut scope,
                            &mut decls,
                            Some(prefix),
                            element.name.namespace.as_deref(),
                        )?;
                    } else {
                        need(
                            &mut scope,
                            &mut decls,
                            None,
                            element.name.namespace.as_deref(),
                        )?;
                    }
                    for attribute in &element.attributes {
                        match (&attribute.name.prefix, &attribute.name.namespace) {
                            (Some(prefix), Some(_)) => need(
                                &mut scope,
                                &mut decls,
                                Some(prefix),
                                attribute.name.namespace.as_deref(),
                            )?,
                            (None, None) => {}
                            _ => return Err(Error::InvalidName(attribute.name.qualified()).into()),
                        }
                    }
                    for (prefix, uri) in &decls {
                        check_decl(prefix.as_deref(), uri)?;
                    }
                    if !valid_name(&element.name.local) {
                        return Err(Error::InvalidName(element.name.qualified()).into());
                    }
                    for attribute in &element.attributes {
                        if !valid_name(&attribute.name.local) {
                            return Err(Error::InvalidName(attribute.name.qualified()).into());
                        }
                        check_chars(&attribute.value, "attribute value")?;
                    }
                    let mixed = element
                        .children
                        .iter()
                        .any(|child| matches!(doc.nodes[child.0], Node::Text(_) | Node::CData(_)));
                    if mixed {
                        writer.start_element_mixed(
                            element.name.prefix.as_deref(),
                            &element.name.local,
                        )?;
                    } else {
                        writer
                            .start_element(element.name.prefix.as_deref(), &element.name.local)?;
                    }
                    for (prefix, uri) in &decls {
                        writer.ns_decl(prefix.as_deref(), uri)?;
                    }
                    for attribute in &element.attributes {
                        let name = qualified_attr_name(
                            attribute.name.prefix.as_deref(),
                            &attribute.name.local,
                        );
                        writer.attribute(name.as_ref(), &attribute.value)?;
                    }
                    tasks.push(Task::Close(mark));
                    for child in element.children.iter().rev() {
                        tasks.push(Task::Enter(*child));
                    }
                }
                node => write_leaf(writer, node)?,
            },
        }
    }

    for &id in &doc.epilog {
        match &doc.nodes[id.0] {
            Node::Comment(text) => writer.epilog_comment(text)?,
            Node::Pi { target, data } => writer.epilog_processing_instruction(target, data)?,
            _ => return Err(Error::InvalidNode.into()),
        }
    }
    Ok(())
}

impl Document {
    /// Streams the document's serialization contract into `sink` without
    /// building a complete output `String`. Byte-identical to
    /// [`Document::to_xml_with`] for the same [`SerializeOptions`].
    pub fn write_xml_to<W: io::Write + ?Sized>(
        &self,
        sink: &mut W,
        options: &SerializeOptions,
    ) -> XmlWriteResult<()> {
        let writer_options = document_writer_options(self, options);
        let mut writer = if !options.expand_empty && has_empty_text_node(self) {
            XmlWriter::new_reference(sink, &writer_options)?
        } else {
            XmlWriter::new(sink, &writer_options)?
        };
        write_document_into(self, &mut writer, options)?;
        let _ = writer.finish()?;
        Ok(())
    }

    /// Byte-sink convenience: serializes the document into a `Vec<u8>`
    /// without the intermediate `String` of [`Document::to_xml_with`].
    pub fn to_xml_bytes(&self, options: &SerializeOptions) -> XmlWriteResult<Vec<u8>> {
        let writer_options = document_writer_options(self, options);
        let mut writer = if !options.expand_empty && has_empty_text_node(self) {
            XmlWriter::new_reference(Vec::new(), &writer_options)?
        } else {
            XmlWriter::new(Vec::new(), &writer_options)?
        };
        write_document_into(self, &mut writer, options)?;
        writer.finish()
    }
}

#[cfg(all(test, moxml_leptris_xml_writer, not(target_arch = "wasm32")))]
mod engine_backend_tests {
    use super::*;

    #[test]
    fn compact_lf_options_use_the_engine_sink() {
        let writer = XmlWriter::with_buffer(&XmlWriterOptions::default()).unwrap();
        assert_eq!(writer.backend(), "leptris");
        let pretty = XmlWriter::with_buffer(&XmlWriterOptions::new(SerializeOptions {
            indent: Some(2),
            ..SerializeOptions::default()
        }))
        .unwrap();
        assert_eq!(pretty.backend(), "reference");
        let crlf = XmlWriter::with_buffer(&XmlWriterOptions {
            options: SerializeOptions {
                line_ending: LineEnding::CrLf,
                ..SerializeOptions::default()
            },
            ..XmlWriterOptions::default()
        })
        .unwrap();
        assert_eq!(crlf.backend(), "reference");
    }
}
