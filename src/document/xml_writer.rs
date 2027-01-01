//! Streaming push XML writer and byte-sink serialization (moxml-rs#129).
//!
//! [`XmlWriter`] emits the same serialization contract as
//! [`Document::to_xml_with`] without materializing a document or an
//! intermediate owned output string: callers push elements, attributes,
//! namespace declarations and leaf content directly into any
//! [`std::io::Write`] sink (or the [`XmlWriter::buffer`] `Vec<u8>`
//! convenience).
//!
//! Output is byte-identical to `Document::to_xml_with` for the same
//! [`SerializeOptions`] and the same content. The model writer
//! (`ReferenceEngine`'s escaping, declaration, DOCTYPE, indentation,
//! empty-element and line-ending rules) is the committed contract; the
//! engine-family streaming sink is tracked in leptris/leptris-rs#215 and
//! can be wired behind this API when it lands.

use std::fmt;
use std::io;

use super::error::Error;
use super::write::check_chars;
use super::{
    check_decl, valid_name, Doctype, Document, LineEnding, Node, NodeId, SerializeOptions, XML_NS,
};

/// Failure of a streaming write or byte-sink serialization.
#[derive(Debug)]
pub enum XmlWriteError {
    /// The serialization contract failed (invalid name/content, unclosed
    /// element, mixed-content indentation conflict, ...).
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

/// A borrowed namespace-qualified element name for [`XmlWriter`].
///
/// Mirrors [`super::QName`] without owning its strings. `namespace` is the
/// resolved namespace URI (`None` = no namespace); declarations needed by
/// the name and the attributes are added on demand exactly as the document
/// serializer does, after any explicit `namespaces` list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct XmlName<'a> {
    /// Namespace prefix, when the name is prefixed.
    pub prefix: Option<&'a str>,
    /// Local name.
    pub local: &'a str,
    /// Resolved namespace URI, when the name is in a namespace.
    pub namespace: Option<&'a str>,
}

impl<'a> XmlName<'a> {
    /// A name in no namespace.
    pub fn local(local: &'a str) -> XmlName<'a> {
        XmlName {
            prefix: None,
            local,
            namespace: None,
        }
    }

    /// A namespace-qualified name (`prefix: None` is the default namespace).
    pub fn ns(prefix: Option<&'a str>, local: &'a str, namespace: &'a str) -> XmlName<'a> {
        XmlName {
            prefix,
            local,
            namespace: Some(namespace),
        }
    }
}

/// A borrowed attribute for [`XmlWriter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XmlAttr<'a> {
    /// Attribute name.
    pub name: XmlName<'a>,
    /// Decoded attribute value (escaped by the writer).
    pub value: &'a str,
}

impl<'a> XmlAttr<'a> {
    /// An attribute with an explicit name and value.
    pub fn new(name: XmlName<'a>, value: &'a str) -> XmlAttr<'a> {
        XmlAttr { name, value }
    }

    /// An unprefixed attribute in no namespace.
    pub fn local(local: &'a str, value: &'a str) -> XmlAttr<'a> {
        XmlAttr::new(XmlName::local(local), value)
    }

    /// A prefixed attribute in `namespace`.
    pub fn ns(prefix: &'a str, local: &'a str, namespace: &'a str, value: &'a str) -> XmlAttr<'a> {
        XmlAttr::new(XmlName::ns(Some(prefix), local, namespace), value)
    }
}

/// Indentation layout hint for a streaming element.
///
/// `Document::to_xml_with` suppresses indentation for an element that has
/// any Text or CDATA child and indents an element whose children are all
/// markup. A push writer cannot see future children, so it decides from the
/// first content event:
///
/// - [`ElementLayout::Auto`] (the default): a first Text/CDATA/raw event
///   makes the element inline (no indentation); a first element, comment,
///   PI or entity-reference event makes it element-only (indented when
///   `indent` is configured). A Text/CDATA/raw event *after* an indented
///   markup child returns [`Error::InvalidContent`] because the document
///   serializer would have suppressed indentation for the whole element.
/// - [`ElementLayout::Mixed`]: the element is always inline, whatever the
///   child order. Use this for elements with mixed content that starts with
///   markup; the output then matches `Document::to_xml_with`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ElementLayout {
    /// Classify from the first content event.
    #[default]
    Auto,
    /// Never indent this element's content (mixed content).
    Mixed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChildKind {
    Text,
    CData,
    /// Element, comment, PI or entity reference.
    Markup,
    /// Raw fragment (inline content).
    Raw,
}

const FLUSH_THRESHOLD: usize = 8 * 1024;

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

    /// Applies the same conversion as `write::apply_line_ending` on the
    /// whole output string: a LF not preceded by CR becomes CRLF, a CRLF
    /// pair stays one CRLF, and a lone CR stays CR. The conversion is
    /// stateful across chunks (`pending_cr`).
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

    /// Same escaping as `write::escape_text` (no allocation; ASCII bytes
    /// only, so slicing runs is UTF-8 safe).
    fn write_escaped_text(&mut self, text: &str) -> XmlWriteResult<()> {
        let bytes = text.as_bytes();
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

    /// Advances the destination sink without finalizing a trailing CR (a
    /// following LF still forms one CRLF in `CrLf` mode); `finish` flushes
    /// that final state.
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
struct Frame {
    qname_start: usize,
    qname_len: usize,
    tag_pending: bool,
    depth: usize,
    indent: bool,
    layout: ElementLayout,
    scope_mark: usize,
}

/// Streaming push XML writer over any [`io::Write`] sink.
///
/// The writer implements the same serialization contract as
/// [`Document::to_xml_with`]: fixed escaping, namespace declaration order
/// (explicit declarations first, then declarations required by the element
/// and attributes), long-form empty elements by default (`expand_empty`),
/// `indent`/`indent_text` formatting, `LineEnding`, declaration/prolog/
/// DOCTYPE/epilog conventions and the same validation errors.
///
/// ```no_run
/// use moxml::document::{SerializeOptions, XmlName, XmlWriter};
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mut writer = XmlWriter::buffer(SerializeOptions::default());
/// writer.start_element(XmlName::local("root"), &[], &[])?;
/// writer.text("hello <&>")?;
/// writer.end_element()?;
/// assert_eq!(writer.into_string()?, "<root>hello &lt;&amp;&gt;</root>");
/// # Ok(())
/// # }
/// ```
pub struct XmlWriter<W: io::Write> {
    sink: Sink<W>,
    options: SerializeOptions,
    scope: Vec<(Option<String>, String)>,
    stack: Vec<Frame>,
    names: Vec<u8>,
    decls: Vec<(Option<String>, String)>,
}

fn lookup_scope<'a>(
    scope: &'a [(Option<String>, String)],
    prefix: Option<&str>,
) -> Option<&'a str> {
    scope
        .iter()
        .rev()
        .find(|(p, _)| p.as_deref() == prefix)
        .map(|(_, uri)| uri.as_str())
}

fn qname_display(name: &XmlName<'_>) -> String {
    match name.prefix {
        Some(prefix) => format!("{prefix}:{}", name.local),
        None => name.local.to_string(),
    }
}

/// Adds the declaration required to bind `prefix` to `uri`, mirroring
/// `write::write_open` exactly (validation order and conflict rule).
fn need_decl(
    scope: &mut Vec<(Option<String>, String)>,
    decls: &mut Vec<(Option<String>, String)>,
    prefix: Option<&str>,
    uri: Option<&str>,
) -> XmlWriteResult<()> {
    let want = uri.unwrap_or("");
    let have = lookup_scope(scope, prefix).unwrap_or("");
    if have != want && !(prefix == Some("xml") && want == XML_NS) {
        if decls.iter().any(|(p, _)| p.as_deref() == prefix) {
            return Err(Error::InvalidContent(format!(
                "prefix '{}' is bound to two different namespaces on one element",
                prefix.unwrap_or("")
            ))
            .into());
        }
        check_decl(prefix, want)?;
        let owned = (prefix.map(str::to_string), want.to_string());
        scope.push(owned.clone());
        decls.push(owned);
    }
    Ok(())
}

fn check_comment(text: &str) -> XmlWriteResult<()> {
    check_chars(text, "comment")?;
    if text.contains("--") || text.ends_with('-') {
        return Err(Error::InvalidContent("comment contains '--' or ends with '-'".into()).into());
    }
    Ok(())
}

fn check_pi(target: &str, data: &str) -> XmlWriteResult<()> {
    if !valid_name(target) || target.eq_ignore_ascii_case("xml") || data.contains("?>") {
        return Err(Error::InvalidContent("invalid processing instruction".into()).into());
    }
    check_chars(data, "processing instruction")?;
    Ok(())
}

impl<W: io::Write> XmlWriter<W> {
    /// Creates a push writer over `sink` with the given serialization
    /// options. The writer buffers converted bytes internally (8 KiB flush
    /// threshold) and flushes the destination on [`XmlWriter::finish`].
    pub fn new(sink: W, options: SerializeOptions) -> XmlWriter<W> {
        XmlWriter {
            sink: Sink::new(sink, options.line_ending),
            options,
            scope: vec![(Some("xml".to_string()), XML_NS.to_string())],
            stack: Vec::new(),
            names: Vec::new(),
            decls: Vec::new(),
        }
    }

    /// The options this writer was created with.
    pub fn options(&self) -> &SerializeOptions {
        &self.options
    }

    /// Starts an element with [`ElementLayout::Auto`].
    ///
    /// `namespaces` are explicit declarations `(prefix, uri)` in emission
    /// order (`None` is the default `xmlns`). Additional declarations
    /// required by `name` and `attributes` are appended in document order,
    /// exactly as the document serializer does. The start tag is emitted
    /// immediately except for its closing `>`/`/>`, which is finalized by
    /// the next content/end event so an empty start/end pair matches the
    /// document serializer's `expand_empty` form.
    pub fn start_element(
        &mut self,
        name: XmlName<'_>,
        namespaces: &[(Option<&str>, &str)],
        attributes: &[XmlAttr<'_>],
    ) -> XmlWriteResult<()> {
        self.start_element_with_layout(name, namespaces, attributes, ElementLayout::Auto)
    }

    /// Starts an element with an explicit [`ElementLayout`] hint. See
    /// [`ElementLayout`] for the indentation contract.
    pub fn start_element_with_layout(
        &mut self,
        name: XmlName<'_>,
        namespaces: &[(Option<&str>, &str)],
        attributes: &[XmlAttr<'_>],
        layout: ElementLayout,
    ) -> XmlWriteResult<()> {
        self.start_element_iter(
            name,
            namespaces.iter().copied(),
            attributes.iter().copied(),
            layout,
        )
    }

    fn start_element_iter<'ns, 'at, NS, AT>(
        &mut self,
        name: XmlName<'_>,
        namespaces: NS,
        attributes: AT,
        layout: ElementLayout,
    ) -> XmlWriteResult<()>
    where
        NS: IntoIterator<Item = (Option<&'ns str>, &'ns str)> + Clone,
        AT: IntoIterator<Item = XmlAttr<'at>> + Clone,
    {
        let mark = self.scope.len();
        let names_mark = self.names.len();
        let mut decls = std::mem::take(&mut self.decls);
        decls.clear();
        let result = self.start_element_inner(
            &mut decls, name, namespaces, attributes, layout, mark, names_mark,
        );
        decls.clear();
        self.decls = decls;
        if result.is_err() {
            self.scope.truncate(mark);
            self.names.truncate(names_mark);
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn start_element_inner<'ns, 'at, NS, AT>(
        &mut self,
        decls: &mut Vec<(Option<String>, String)>,
        name: XmlName<'_>,
        namespaces: NS,
        attributes: AT,
        layout: ElementLayout,
        mark: usize,
        names_mark: usize,
    ) -> XmlWriteResult<()>
    where
        NS: IntoIterator<Item = (Option<&'ns str>, &'ns str)> + Clone,
        AT: IntoIterator<Item = XmlAttr<'at>> + Clone,
    {
        // Explicit declarations first, in caller order, pushed into scope
        // before the element/attribute requirements are computed.
        for (prefix, uri) in namespaces.clone() {
            let owned = (prefix.map(str::to_string), uri.to_string());
            self.scope.push(owned.clone());
            decls.push(owned);
        }
        if let Some(prefix) = name.prefix {
            if name.namespace.is_none() {
                return Err(Error::InvalidName(qname_display(&name)).into());
            }
            need_decl(&mut self.scope, decls, Some(prefix), name.namespace)?;
        } else {
            need_decl(&mut self.scope, decls, None, name.namespace)?;
        }
        for attribute in attributes.clone() {
            match (attribute.name.prefix, attribute.name.namespace) {
                (Some(prefix), Some(uri)) => {
                    need_decl(&mut self.scope, decls, Some(prefix), Some(uri))?;
                }
                (None, None) => {}
                _ => return Err(Error::InvalidName(qname_display(&attribute.name)).into()),
            }
        }
        for (prefix, uri) in decls.iter() {
            check_decl(prefix.as_deref(), uri)?;
        }
        if !valid_name(name.local) {
            return Err(Error::InvalidName(qname_display(&name)).into());
        }
        for attribute in attributes.clone() {
            if !valid_name(attribute.name.local) {
                return Err(Error::InvalidName(qname_display(&attribute.name)).into());
            }
            check_chars(attribute.value, "attribute value")?;
        }
        for (_, uri) in decls.iter() {
            check_chars(uri, "namespace URI")?;
        }

        // Finalize the parent's pending start tag and indentation padding,
        // then emit this element's start tag.
        self.begin_content(ChildKind::Markup)?;

        // Build the qualified name in the stack buffer before emitting.
        if let Some(prefix) = name.prefix {
            self.names.extend_from_slice(prefix.as_bytes());
            self.names.push(b':');
        }
        self.names.extend_from_slice(name.local.as_bytes());
        let qname_len = self.names.len() - names_mark;

        self.sink.write_str("<")?;
        if let Some(prefix) = name.prefix {
            self.sink.write_str(prefix)?;
            self.sink.write_str(":")?;
        }
        self.sink.write_str(name.local)?;
        for (prefix, uri) in decls.iter() {
            match prefix {
                Some(prefix) => {
                    if !valid_name(prefix) {
                        return Err(Error::InvalidName(prefix.clone()).into());
                    }
                    self.sink.write_str(" xmlns:")?;
                    self.sink.write_str(prefix)?;
                }
                None => self.sink.write_str(" xmlns")?,
            }
            self.sink.write_str("=\"")?;
            self.sink.write_escaped_attr(uri)?;
            self.sink.write_str("\"")?;
        }
        for attribute in attributes.clone() {
            self.sink.write_str(" ")?;
            if let Some(prefix) = attribute.name.prefix {
                self.sink.write_str(prefix)?;
                self.sink.write_str(":")?;
            }
            self.sink.write_str(attribute.name.local)?;
            self.sink.write_str("=\"")?;
            self.sink.write_escaped_attr(attribute.value)?;
            self.sink.write_str("\"")?;
        }
        let depth = self.stack.len();
        self.stack.push(Frame {
            qname_start: names_mark,
            qname_len,
            tag_pending: true,
            depth,
            indent: false,
            layout,
            scope_mark: mark,
        });
        Ok(())
    }

    /// Writes an element with no content using the serializer's empty-element
    /// form: `<a></a>` when `expand_empty` is true (the default), `<a/>`
    /// when it is false.
    pub fn empty_element(
        &mut self,
        name: XmlName<'_>,
        namespaces: &[(Option<&str>, &str)],
        attributes: &[XmlAttr<'_>],
    ) -> XmlWriteResult<()> {
        self.start_element(name, namespaces, attributes)?;
        self.end_element()
    }

    /// Closes the currently open element. For an element with no content the
    /// start tag is finalized according to `expand_empty`; for an indented
    /// element-only parent a newline plus the parent's indentation precedes
    /// the end tag, matching `Document::to_xml_with`.
    pub fn end_element(&mut self) -> XmlWriteResult<()> {
        let Some(frame) = self.stack.last() else {
            return Err(Error::InvalidContent(
                "end_element without a matching start_element".into(),
            )
            .into());
        };
        let tag_pending = frame.tag_pending;
        let indent = frame.indent;
        let depth = frame.depth;
        let scope_mark = frame.scope_mark;
        let qname_start = frame.qname_start;
        let qname_len = frame.qname_len;

        if tag_pending && !self.options.expand_empty {
            self.sink.write_str("/>")?;
            self.stack.pop();
            self.names.truncate(qname_start);
            self.scope.truncate(scope_mark);
            return Ok(());
        }
        if tag_pending {
            self.sink.write_str(">")?;
        } else if indent {
            self.sink.write_str("\n")?;
            self.write_indent(depth)?;
        }
        self.sink.write_str("</")?;
        let qname = std::str::from_utf8(&self.names[qname_start..qname_start + qname_len])
            .map_err(|_| Error::InvalidContent("invalid qualified name".into()))?;
        self.sink.write_str(qname)?;
        self.sink.write_str(">")?;
        self.stack.pop();
        self.names.truncate(qname_start);
        self.scope.truncate(scope_mark);
        Ok(())
    }

    /// Whether an element is currently open.
    pub fn is_open(&self) -> bool {
        !self.stack.is_empty()
    }

    /// Current open-element depth (0 at document level).
    pub fn depth(&self) -> usize {
        self.stack.len()
    }

    fn write_indent(&mut self, level: usize) -> XmlWriteResult<()> {
        let n = self.options.indent.unwrap_or(0);
        let total = n.saturating_mul(level);
        match self.options.indent_text.as_deref() {
            Some(unit) => {
                for _ in 0..total {
                    self.sink.write_str(unit)?;
                }
            }
            None => {
                const SPACES: &str = "                                ";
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

    /// Records a content event on the open element: finalizes the pending
    /// start tag, decides the element layout, and emits indentation padding
    /// for element-only content.
    fn begin_content(&mut self, kind: ChildKind) -> XmlWriteResult<()> {
        let (tag_pending, frame_indent, depth, layout) = match self.stack.last() {
            Some(frame) => (frame.tag_pending, frame.indent, frame.depth, frame.layout),
            None => return Ok(()),
        };
        let inline = matches!(kind, ChildKind::Text | ChildKind::CData | ChildKind::Raw);
        let mut indent = frame_indent;
        if tag_pending {
            indent = match layout {
                ElementLayout::Mixed => false,
                ElementLayout::Auto => self.options.indent.is_some() && !inline,
            };
            self.sink.write_str(">")?;
        } else if inline && frame_indent {
            return Err(Error::InvalidContent(
                "mixed content after indented children; declare the element as mixed with \
                 ElementLayout::Mixed"
                    .into(),
            )
            .into());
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

    /// Writes escaped character data (`&`, `<`, `>` and CR escaped, matching
    /// `Document::to_xml_with`).
    pub fn text(&mut self, text: &str) -> XmlWriteResult<()> {
        check_chars(text, "text")?;
        self.begin_content(ChildKind::Text)?;
        self.sink.write_escaped_text(text)
    }

    /// Writes a CDATA section, splitting any embedded `]]>` exactly like the
    /// document serializer.
    pub fn cdata(&mut self, text: &str) -> XmlWriteResult<()> {
        check_chars(text, "CDATA")?;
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

    /// Writes a comment (`--` inside or a trailing `-` is rejected).
    pub fn comment(&mut self, text: &str) -> XmlWriteResult<()> {
        check_comment(text)?;
        self.begin_content(ChildKind::Markup)?;
        self.write_comment_raw(text)
    }

    fn write_comment_raw(&mut self, text: &str) -> XmlWriteResult<()> {
        self.sink.write_str("<!--")?;
        self.sink.write_str(text)?;
        self.sink.write_str("-->")
    }

    /// Writes a processing instruction (`<?target data?>`; an empty data
    /// string omits the separating space, matching the document serializer).
    pub fn processing_instruction(&mut self, target: &str, data: &str) -> XmlWriteResult<()> {
        check_pi(target, data)?;
        self.begin_content(ChildKind::Markup)?;
        self.write_pi_raw(target, data)
    }

    fn write_pi_raw(&mut self, target: &str, data: &str) -> XmlWriteResult<()> {
        self.sink.write_str("<?")?;
        self.sink.write_str(target)?;
        if !data.is_empty() {
            self.sink.write_str(" ")?;
            self.sink.write_str(data)?;
        }
        self.sink.write_str("?>")
    }

    /// Writes an entity reference node (`&name;`), matching the serializer's
    /// EntityReference leaf (the name must be a valid XML name; resolution is
    /// the caller's responsibility).
    pub fn entity_reference(&mut self, name: &str) -> XmlWriteResult<()> {
        if !valid_name(name) {
            return Err(Error::InvalidName(name.to_string()).into());
        }
        self.begin_content(ChildKind::Markup)?;
        self.sink.write_str("&")?;
        self.sink.write_str(name)?;
        self.sink.write_str(";")
    }

    /// Writes a raw XML fragment verbatim (no escaping; line-ending
    /// conversion still applies). Raw content is treated as inline content
    /// for indentation layout.
    pub fn raw(&mut self, fragment: &str) -> XmlWriteResult<()> {
        check_chars(fragment, "raw fragment")?;
        self.begin_content(ChildKind::Raw)?;
        self.sink.write_str(fragment)
    }

    /// Writes the XML declaration and a newline, using the document
    /// serializer's gate and formatting.
    ///
    /// Emission follows [`SerializeOptions`]: when `xml_declaration` or
    /// `preserve_declaration` is set, `<?xml version="..." ...?>` is written
    /// with `version` (empty falls back to `1.0`), optional `encoding` and
    /// optional `standalone` exactly as `Document::to_xml_with` renders a
    /// document declaration. With both options false this is a no-op, like
    /// the document serializer.
    pub fn declaration(
        &mut self,
        version: &str,
        encoding: Option<&str>,
        standalone: Option<&str>,
    ) -> XmlWriteResult<()> {
        if !(self.options.xml_declaration || self.options.preserve_declaration) {
            return Ok(());
        }
        let version = if version.is_empty() { "1.0" } else { version };
        self.sink.write_str("<?xml version=\"")?;
        self.sink.write_str(version)?;
        self.sink.write_str("\"")?;
        if let Some(encoding) = encoding {
            self.sink.write_str(" encoding=\"")?;
            self.sink.write_str(encoding)?;
            self.sink.write_str("\"")?;
        }
        if let Some(standalone) = standalone {
            self.sink.write_str(" standalone=\"")?;
            self.sink.write_str(standalone)?;
            self.sink.write_str("\"")?;
        }
        self.sink.write_str("?>")?;
        self.sink.write_str("\n")
    }

    /// Writes a DOCTYPE declaration from its parts (`external_id` is the
    /// PUBLIC identifier; `system_id` is the SYSTEM identifier) and a
    /// newline, matching `Builder::doctype` / `Doctype::new`. Honours
    /// `SerializeOptions::include_doctype`.
    pub fn doctype(
        &mut self,
        name: &str,
        external_id: Option<&str>,
        system_id: Option<&str>,
    ) -> XmlWriteResult<()> {
        if !self.options.include_doctype {
            return Ok(());
        }
        if !valid_name(name) {
            return Err(Error::InvalidName(name.to_string()).into());
        }
        let raw = Doctype::new(name, external_id, system_id).raw;
        self.doctype_raw(&raw)
    }

    /// Writes a complete raw DOCTYPE declaration (for example a parsed
    /// declaration with an internal subset) and a newline. Honours
    /// `SerializeOptions::include_doctype`.
    pub fn doctype_raw(&mut self, raw: &str) -> XmlWriteResult<()> {
        if !self.options.include_doctype {
            return Ok(());
        }
        check_chars(raw, "DOCTYPE")?;
        self.sink.write_str(raw)?;
        self.sink.write_str("\n")
    }

    /// Writes a document-level prolog comment followed by a newline
    /// (honours `SerializeOptions::include_prolog`), matching the document
    /// serializer's prolog loop.
    pub fn prolog_comment(&mut self, text: &str) -> XmlWriteResult<()> {
        if !self.options.include_prolog {
            return Ok(());
        }
        check_comment(text)?;
        self.write_comment_raw(text)?;
        self.sink.write_str("\n")
    }

    /// Writes a document-level prolog processing instruction followed by a
    /// newline (honours `SerializeOptions::include_prolog`).
    pub fn prolog_processing_instruction(
        &mut self,
        target: &str,
        data: &str,
    ) -> XmlWriteResult<()> {
        if !self.options.include_prolog {
            return Ok(());
        }
        check_pi(target, data)?;
        self.write_pi_raw(target, data)?;
        self.sink.write_str("\n")
    }

    /// Writes a newline then a document-level epilog comment (honours
    /// `SerializeOptions::include_epilog`), matching the document
    /// serializer's epilog loop.
    pub fn epilog_comment(&mut self, text: &str) -> XmlWriteResult<()> {
        if !self.options.include_epilog {
            return Ok(());
        }
        check_comment(text)?;
        self.sink.write_str("\n")?;
        self.write_comment_raw(text)
    }

    /// Writes a newline then a document-level epilog processing instruction
    /// (honours `SerializeOptions::include_epilog`).
    pub fn epilog_processing_instruction(
        &mut self,
        target: &str,
        data: &str,
    ) -> XmlWriteResult<()> {
        if !self.options.include_epilog {
            return Ok(());
        }
        check_pi(target, data)?;
        self.sink.write_str("\n")?;
        self.write_pi_raw(target, data)
    }

    /// Flushes buffered bytes to the destination sink. In `CrLf` mode a
    /// trailing CR is retained until the next byte or [`XmlWriter::finish`]
    /// so a split CRLF pair still converts identically.
    pub fn flush(&mut self) -> XmlWriteResult<()> {
        self.sink.flush()
    }

    /// Finishes the stream: fails if an element is still open, flushes the
    /// buffered bytes (including a pending CR in `CrLf` mode) and the
    /// destination sink, and returns the destination.
    pub fn finish(self) -> XmlWriteResult<W> {
        if let Some(frame) = self.stack.last() {
            let qname = std::str::from_utf8(
                &self.names[frame.qname_start..frame.qname_start + frame.qname_len],
            )
            .unwrap_or("?");
            return Err(Error::InvalidContent(format!("unclosed element <{qname}>")).into());
        }
        self.sink.finish()
    }
}

impl XmlWriter<Vec<u8>> {
    /// Creates a writer that collects the serialized XML into a `Vec<u8>`
    /// in memory. Finish with [`XmlWriter::into_bytes`] or
    /// [`XmlWriter::into_string`].
    pub fn buffer(options: SerializeOptions) -> XmlWriter<Vec<u8>> {
        XmlWriter::new(Vec::new(), options)
    }

    /// Finishes the stream and returns the serialized bytes.
    pub fn into_bytes(self) -> XmlWriteResult<Vec<u8>> {
        self.finish()
    }

    /// Finishes the stream and returns the serialized XML as a `String`.
    pub fn into_string(self) -> XmlWriteResult<String> {
        let bytes = self.finish()?;
        String::from_utf8(bytes).map_err(|_| XmlWriteError::Xml(Error::Encoding))
    }
}

/// Writes the document's serialization contract into an existing writer
/// (shared by [`Document::write_xml_to`] and [`Document::to_xml_bytes`]).
fn write_document<W: io::Write>(writer: &mut XmlWriter<W>, doc: &Document) -> XmlWriteResult<()> {
    if let Some(declaration) = doc.declaration() {
        writer.declaration(
            &declaration.version,
            declaration.encoding.as_deref(),
            declaration.standalone.as_deref(),
        )?;
    } else if writer.options.xml_declaration {
        writer.declaration("1.0", Some("UTF-8"), None)?;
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
    enum Task {
        Enter(NodeId),
        Close,
    }
    let mut tasks = vec![Task::Enter(doc.root)];
    while let Some(task) = tasks.pop() {
        match task {
            Task::Close => writer.end_element()?,
            Task::Enter(id) => match &doc.nodes[id.0] {
                Node::Element(element) => {
                    let mixed = element
                        .children
                        .iter()
                        .any(|child| matches!(doc.nodes[child.0], Node::Text(_) | Node::CData(_)));
                    let layout = if mixed {
                        ElementLayout::Mixed
                    } else {
                        ElementLayout::Auto
                    };
                    let name = XmlName {
                        prefix: element.name.prefix.as_deref(),
                        local: element.name.local.as_str(),
                        namespace: element.name.namespace.as_deref(),
                    };
                    let namespaces = element
                        .namespaces
                        .iter()
                        .map(|(prefix, uri)| (prefix.as_deref(), uri.as_str()));
                    let attributes = element.attributes.iter().map(|attribute| XmlAttr {
                        name: XmlName {
                            prefix: attribute.name.prefix.as_deref(),
                            local: attribute.name.local.as_str(),
                            namespace: attribute.name.namespace.as_deref(),
                        },
                        value: attribute.value.as_str(),
                    });
                    writer.start_element_iter(name, namespaces, attributes, layout)?;
                    tasks.push(Task::Close);
                    for child in element.children.iter().rev() {
                        tasks.push(Task::Enter(*child));
                    }
                }
                Node::Text(text) => writer.text(text)?,
                Node::CData(text) => writer.cdata(text)?,
                Node::Comment(text) => writer.comment(text)?,
                Node::Pi { target, data } => writer.processing_instruction(target, data)?,
                Node::EntityReference(name) => writer.entity_reference(name)?,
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
    /// [`Document::to_xml_with`] for the same [`SerializeOptions`] under the
    /// model (reference) writer.
    pub fn write_xml_to<W: io::Write + ?Sized>(
        &self,
        sink: &mut W,
        options: &SerializeOptions,
    ) -> XmlWriteResult<()> {
        let mut writer = XmlWriter::new(sink, options.clone());
        write_document(&mut writer, self)?;
        writer.finish()?;
        Ok(())
    }

    /// Byte-sink convenience: serializes the document into a `Vec<u8>`
    /// without the intermediate `String` of [`Document::to_xml_with`].
    pub fn to_xml_bytes(&self, options: &SerializeOptions) -> XmlWriteResult<Vec<u8>> {
        let mut writer = XmlWriter::buffer(options.clone());
        write_document(&mut writer, self)?;
        writer.into_bytes()
    }
}
