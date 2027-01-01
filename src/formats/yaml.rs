//! YAML 1.2 face over `yeptris` (moxml-rs#107).
//!
//! The engine parses; this module owns the harmonized document model
//! moxml commits to:
//!
//! * [`parse_documents`] / [`parse_documents_with`] return the
//!   [`YamlDocument`] model built from the engine's event records:
//!   document boundaries with explicit `---` / `...` markers, tags
//!   (explicit tag text and the resolved implicit [`TagId`]), anchors
//!   and aliases (aliases are preserved as [`YamlNodeKind::Alias`], not
//!   expanded), merge keys (`<<` stays a mapping key; under the
//!   `Compat11` (libyaml/Psych) schema it carries [`TagId::Merge`]),
//!   scalar style, flow/block style and 1-based line/column spans;
//! * [`document_stream`] is the lazy multi-document reader (bounded
//!   memory: one document at a time) over the engine's stream iterator,
//!   with an optional document limit;
//! * [`write_documents`] is the multi-document writer (explicit `---`
//!   markers on every document);
//! * [`YamlStreamOptions`] carries the schema and the limits
//!   (`max_documents`, `max_depth`).
//!
//! Existing helpers (`parse`, `parse_stream`, `serialize`, `document`
//! and the `Value`/`Document`/`Node` re-exports) are unchanged.

use std::fmt;
use std::result::Result as StdResult;

pub use yeptris::event::TagId;
use yeptris::event::{Event, EventKind, Recorder};

pub use yeptris::{
    each_document, Document, EachDocument, EmitOptions, Error, ErrorKind, LineWidth,
    Mapping, Node, NodeKind, Number, Result, StreamDocError, Style, Tagged, Value,
};

/// Parse a YAML document into a [`Value`].
pub fn parse(input: &str) -> Result<Value> {
    let doc = Document::parse(input.as_bytes())?;
    Value::from_document(&doc)
}

/// Parse a multi-document YAML stream into values.
pub fn parse_stream(input: &str) -> Result<Vec<Value>> {
    yeptris::parse_stream(input.as_bytes())
}

/// Serialize a value as YAML.
pub fn serialize(value: &Value) -> Result<String> {
    yeptris::to_string(value)
}

/// Parse a YAML document (the engine DOM).
pub fn document(input: &[u8]) -> Result<Document<'_>> {
    Document::parse(input)
}

// ---------------------------------------------------------------------------
// Document model
// ---------------------------------------------------------------------------

/// A source span in a YAML document: 1-based start and end positions
/// (the end column is one past the node's last token, the engine's
/// libyaml mark law).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Span {
    /// 1-based start line.
    pub start_line: u32,
    /// 1-based start column.
    pub start_column: u32,
    /// 1-based end line.
    pub end_line: u32,
    /// 1-based end column (one past the last token).
    pub end_column: u32,
}

impl Span {
    /// A span between two event positions.
    pub fn new(start_line: u32, start_column: u32, end_line: u32, end_column: u32) -> Span {
        Span {
            start_line,
            start_column,
            end_line,
            end_column,
        }
    }
}

/// A YAML node in the document model.
#[derive(Debug, Clone, PartialEq)]
pub struct YamlNode {
    /// The node kind and content.
    pub kind: YamlNodeKind,
    /// The explicit tag text, when one was written (`!foo`, `!!str`, ...).
    pub tag: Option<String>,
    /// The resolved implicit tag (the engine's typing SSOT: `Str`, `Int`,
    /// `Float`, `Bool`, `Null`, `Timestamp`, `Merge`, ...).
    pub tag_id: Option<TagId>,
    /// The anchor name, when one was written (`&name`).
    pub anchor: Option<String>,
    /// The scalar presentation style.
    pub style: Style,
    /// Whether the node was written in flow style.
    pub flow: bool,
    /// The node's source span.
    pub span: Span,
}

/// The kind of a YAML node.
#[derive(Debug, Clone, PartialEq)]
pub enum YamlNodeKind {
    /// A scalar with its text content.
    Scalar(String),
    /// A sequence of nodes.
    Sequence(Vec<YamlNode>),
    /// A mapping's key/value pairs in source order (keys may be any node,
    /// including merge keys).
    Mapping(Vec<(YamlNode, YamlNode)>),
    /// An alias (`*name`) preserved as written (not expanded).
    Alias(String),
}

impl YamlNode {
    /// The scalar text, when this node is a scalar.
    pub fn scalar(&self) -> Option<&str> {
        match &self.kind {
            YamlNodeKind::Scalar(text) => Some(text),
            _ => None,
        }
    }

    /// The alias name, when this node is an alias.
    pub fn alias(&self) -> Option<&str> {
        match &self.kind {
            YamlNodeKind::Alias(name) => Some(name),
            _ => None,
        }
    }

    /// Whether this node is a merge key (`<<`, with the merge tag under
    /// the Compat11 schema or as the literal key under YAML 1.2 core).
    pub fn is_merge_key(&self) -> bool {
        self.tag_id == Some(TagId::Merge) || self.scalar() == Some("<<")
    }

    /// The mapping's value for the merge key `<<`, when present.
    pub fn merge_value(&self) -> Option<&YamlNode> {
        let YamlNodeKind::Mapping(pairs) = &self.kind else {
            return None;
        };
        pairs
            .iter()
            .find(|(key, _)| key.is_merge_key())
            .map(|(_, value)| value)
    }
}

/// One document of a YAML stream.
#[derive(Debug, Clone, PartialEq)]
pub struct YamlDocument {
    /// 0-based document index in the stream.
    pub index: usize,
    /// Whether the document carried an explicit `---` start marker.
    pub explicit_start: bool,
    /// Whether the document carried an explicit `...` end marker.
    pub explicit_end: bool,
    /// The document root (`None` for an empty document).
    pub root: Option<YamlNode>,
    /// The document's source span (start marker through end).
    pub span: Span,
}

/// The implicit-typing schema for the document model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum YamlSchema {
    /// YAML 1.2 core schema (the engine default; `<<` is a literal key and
    /// `on`/`yes` are strings).
    #[default]
    Core12,
    /// The libyaml/Psych (YAML 1.1 compatible) schema: `on`/`yes` are
    /// booleans and `<<` carries the merge tag.
    Compat11,
}

/// Limits and schema for reading a YAML document model.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct YamlStreamOptions {
    /// Implicit-typing schema.
    pub schema: YamlSchema,
    /// Maximum number of documents in the stream.
    pub max_documents: Option<usize>,
    /// Maximum container nesting depth.
    pub max_depth: Option<usize>,
}

impl YamlStreamOptions {
    /// The default options: core-12 schema, no host limits.
    pub fn new() -> YamlStreamOptions {
        YamlStreamOptions::default()
    }

    /// Select the implicit-typing schema.
    pub fn with_schema(mut self, schema: YamlSchema) -> YamlStreamOptions {
        self.schema = schema;
        self
    }

    /// Set the maximum number of documents.
    pub fn with_max_documents(mut self, limit: usize) -> YamlStreamOptions {
        self.max_documents = Some(limit);
        self
    }

    /// Set the maximum container nesting depth.
    pub fn with_max_depth(mut self, limit: usize) -> YamlStreamOptions {
        self.max_depth = Some(limit);
        self
    }
}

/// The YAML model error taxonomy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum YamlModelErrorKind {
    /// Malformed YAML.
    Parse,
    /// Nesting or expansion depth.
    Depth,
    /// Encoding failure.
    Encoding,
    /// Allocation failure.
    Memory,
    /// The host `max_depth` limit was exceeded.
    DepthLimit,
    /// The host `max_documents` limit was exceeded.
    DocumentLimit,
    /// Any other engine failure.
    Other,
}

/// A YAML document-model failure with its 1-based source position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YamlModelError {
    /// The error class.
    pub kind: YamlModelErrorKind,
    /// Human-readable message.
    pub message: String,
    /// 1-based line (0 when unknown).
    pub line: u32,
    /// 1-based column (0 when unknown).
    pub column: u32,
}

impl YamlModelError {
    fn new(kind: YamlModelErrorKind, message: impl Into<String>, line: u32, column: u32) -> Self {
        YamlModelError {
            kind,
            message: message.into(),
            line,
            column,
        }
    }

    fn from_engine(error: &Error) -> YamlModelError {
        let kind = match error.kind() {
            ErrorKind::Parse => YamlModelErrorKind::Parse,
            ErrorKind::Depth => YamlModelErrorKind::Depth,
            ErrorKind::Encoding => YamlModelErrorKind::Encoding,
            ErrorKind::Memory => YamlModelErrorKind::Memory,
            _ => YamlModelErrorKind::Other,
        };
        YamlModelError {
            kind,
            message: error
                .message()
                .map(str::to_string)
                .unwrap_or_else(|| format!("{:?}", error.kind())),
            line: error.line(),
            column: error.col(),
        }
    }
}

impl fmt::Display for YamlModelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)?;
        if self.line > 0 {
            write!(f, " (line {}, column {})", self.line, self.column)?;
        }
        Ok(())
    }
}

impl std::error::Error for YamlModelError {}

/// A copied engine event (the recorder's arena is invalidated by the
/// next feed, so the model copies before building).
#[derive(Debug, Clone)]
struct OwnedEvent {
    kind: EventKind,
    style: Style,
    flow: bool,
    explicit_marker: bool,
    value: Option<String>,
    tag: Option<String>,
    tag_id: Option<TagId>,
    anchor: Option<String>,
    line: u32,
    col: u32,
    end_line: u32,
    end_col: u32,
}

impl OwnedEvent {
    fn from_event(event: &Event<'_>) -> OwnedEvent {
        OwnedEvent {
            kind: event.kind(),
            style: event.style(),
            flow: event.flow(),
            explicit_marker: event.explicit_marker(),
            value: event
                .value()
                .map(|bytes| String::from_utf8_lossy(bytes).into_owned()),
            tag: event
                .tag()
                .map(|bytes| String::from_utf8_lossy(bytes).into_owned()),
            tag_id: event.tag_id(),
            anchor: event
                .anchor()
                .map(|bytes| String::from_utf8_lossy(bytes).into_owned()),
            line: event.line(),
            col: event.col(),
            end_line: event.end_line(),
            end_col: event.end_col(),
        }
    }

    fn span(&self) -> Span {
        Span::new(self.line, self.col, self.end_line, self.end_col)
    }
}

enum FrameKind {
    Sequence(Vec<YamlNode>),
    Mapping(Vec<(YamlNode, YamlNode)>, Option<YamlNode>),
}

struct Frame {
    kind: FrameKind,
    tag: Option<String>,
    tag_id: Option<TagId>,
    anchor: Option<String>,
    style: Style,
    flow: bool,
    span: Span,
}

struct DocumentBuilder {
    explicit_start: bool,
    explicit_end: bool,
    start: (u32, u32),
    root: Option<YamlNode>,
}

fn attach(frame_stack: &mut [Frame], doc_root: &mut Option<YamlNode>, node: YamlNode) {
    match frame_stack.last_mut() {
        None => {
            if doc_root.is_none() {
                *doc_root = Some(node);
            }
        }
        Some(frame) => match &mut frame.kind {
            FrameKind::Sequence(items) => items.push(node),
            FrameKind::Mapping(pairs, pending) => {
                if pending.is_none() {
                    *pending = Some(node);
                } else {
                    let key = pending.take().expect("pending key");
                    pairs.push((key, node));
                }
            }
        },
    }
}

fn build_documents(
    events: &[OwnedEvent],
    options: &YamlStreamOptions,
) -> StdResult<Vec<YamlDocument>, YamlModelError> {
    let mut documents: Vec<YamlDocument> = Vec::new();
    let mut current: Option<DocumentBuilder> = None;
    let mut stack: Vec<Frame> = Vec::new();

    for event in events {
        match event.kind {
            EventKind::StreamStart | EventKind::StreamEnd => {}
            EventKind::DocumentStart => {
                if let Some(limit) = options.max_documents {
                    if documents.len() >= limit {
                        return Err(YamlModelError::new(
                            YamlModelErrorKind::DocumentLimit,
                            format!("YAML stream exceeds the {limit}-document limit"),
                            event.line,
                            event.col,
                        ));
                    }
                }
                stack.clear();
                current = Some(DocumentBuilder {
                    explicit_start: event.explicit_marker,
                    explicit_end: false,
                    start: (event.line, event.col),
                    root: None,
                });
            }
            EventKind::DocumentEnd => {
                if let Some(builder) = current.take() {
                    let end = (event.end_line, event.end_col);
                    documents.push(YamlDocument {
                        index: documents.len(),
                        explicit_start: builder.explicit_start,
                        explicit_end: event.explicit_marker || builder.explicit_end,
                        root: builder.root,
                        span: Span::new(builder.start.0, builder.start.1, end.0, end.1),
                    });
                }
            }
            EventKind::Scalar => {
                let node = YamlNode {
                    kind: YamlNodeKind::Scalar(event.value.clone().unwrap_or_default()),
                    tag: event.tag.clone(),
                    tag_id: event.tag_id,
                    anchor: event.anchor.clone(),
                    style: event.style,
                    flow: event.flow,
                    span: event.span(),
                };
                let Some(builder) = current.as_mut() else {
                    return Err(YamlModelError::new(
                        YamlModelErrorKind::Other,
                        "scalar event outside a document",
                        event.line,
                        event.col,
                    ));
                };
                attach(&mut stack, &mut builder.root, node);
            }
            EventKind::Alias => {
                let node = YamlNode {
                    kind: YamlNodeKind::Alias(event.value.clone().unwrap_or_default()),
                    tag: event.tag.clone(),
                    tag_id: event.tag_id,
                    anchor: event.anchor.clone(),
                    style: event.style,
                    flow: event.flow,
                    span: event.span(),
                };
                let Some(builder) = current.as_mut() else {
                    return Err(YamlModelError::new(
                        YamlModelErrorKind::Other,
                        "alias event outside a document",
                        event.line,
                        event.col,
                    ));
                };
                attach(&mut stack, &mut builder.root, node);
            }
            EventKind::SequenceStart | EventKind::MappingStart => {
                if let Some(limit) = options.max_depth {
                    if stack.len() + 1 > limit {
                        return Err(YamlModelError::new(
                            YamlModelErrorKind::DepthLimit,
                            format!(
                                "YAML container nesting depth {} exceeds the limit {limit}",
                                stack.len() + 1
                            ),
                            event.line,
                            event.col,
                        ));
                    }
                }
                let kind = if event.kind == EventKind::SequenceStart {
                    FrameKind::Sequence(Vec::new())
                } else {
                    FrameKind::Mapping(Vec::new(), None)
                };
                stack.push(Frame {
                    kind,
                    tag: event.tag.clone(),
                    tag_id: event.tag_id,
                    anchor: event.anchor.clone(),
                    style: event.style,
                    flow: event.flow,
                    span: event.span(),
                });
            }
            EventKind::SequenceEnd | EventKind::MappingEnd => {
                let Some(frame) = stack.pop() else {
                    return Err(YamlModelError::new(
                        YamlModelErrorKind::Other,
                        "container end without a start",
                        event.line,
                        event.col,
                    ));
                };
                let span = Span::new(
                    frame.span.start_line,
                    frame.span.start_column,
                    event.end_line,
                    event.end_col,
                );
                let kind = match frame.kind {
                    FrameKind::Sequence(items) => YamlNodeKind::Sequence(items),
                    FrameKind::Mapping(pairs, _pending) => YamlNodeKind::Mapping(pairs),
                };
                let node = YamlNode {
                    kind,
                    tag: frame.tag,
                    tag_id: frame.tag_id,
                    anchor: frame.anchor,
                    style: frame.style,
                    flow: frame.flow,
                    span,
                };
                let Some(builder) = current.as_mut() else {
                    return Err(YamlModelError::new(
                        YamlModelErrorKind::Other,
                        "container event outside a document",
                        event.line,
                        event.col,
                    ));
                };
                attach(&mut stack, &mut builder.root, node);
            }
        }
    }
    Ok(documents)
}

/// Parse a YAML document stream into the document model with explicit
/// options.
pub fn parse_documents_with(
    input: &str,
    options: &YamlStreamOptions,
) -> StdResult<Vec<YamlDocument>, YamlModelError> {
    let mut recorder = match options.schema {
        YamlSchema::Core12 => Recorder::new(),
        YamlSchema::Compat11 => Recorder::compat_11(),
    }
    .map_err(|error| YamlModelError::from_engine(&error))?;
    let feed_result = recorder.feed(input.as_bytes(), true);
    let events: Vec<OwnedEvent> = recorder
        .records()
        .map(|event| OwnedEvent::from_event(&event))
        .collect();
    if let Err(error) = feed_result {
        return Err(YamlModelError::from_engine(&error));
    }
    build_documents(&events, options)
}

/// Parse a YAML document stream into the document model (core-12 schema,
/// no host limits).
pub fn parse_documents(input: &str) -> StdResult<Vec<YamlDocument>, YamlModelError> {
    parse_documents_with(input, &YamlStreamOptions::default())
}

// ---------------------------------------------------------------------------
// Multi-document streaming reader / writer
// ---------------------------------------------------------------------------

/// A lazy multi-document stream failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamError {
    /// The engine reported a failed document (`kind`, `line`, `column`,
    /// `index` in the stream).
    Engine(StreamDocError),
    /// The host `max_documents` limit was exceeded.
    DocumentLimit { limit: usize },
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StreamError::Engine(error) => write!(f, "{error}"),
            StreamError::DocumentLimit { limit } => {
                write!(f, "YAML stream exceeds the {limit}-document limit")
            }
        }
    }
}

impl std::error::Error for StreamError {}

/// A lazy multi-document reader: one document at a time (bounded
/// memory), yielding owned [`Value`] documents.
pub struct DocumentStream<'a> {
    inner: EachDocument<'a>,
    max_documents: Option<usize>,
    delivered: usize,
    done: bool,
}

impl<'a> Iterator for DocumentStream<'a> {
    type Item = StdResult<Value, StreamError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let next = self.inner.next()?;
        if let Some(limit) = self.max_documents {
            if self.delivered >= limit {
                self.done = true;
                return Some(Err(StreamError::DocumentLimit { limit }));
            }
        }
        match next {
            Ok(value) => {
                self.delivered += 1;
                Some(Ok(value))
            }
            Err(error) => Some(Err(StreamError::Engine(error))),
        }
    }
}

/// A lazy multi-document stream over `input` with an optional document
/// limit.
pub fn document_stream(input: &[u8], max_documents: Option<usize>) -> DocumentStream<'_> {
    DocumentStream {
        inner: yeptris::each_document(input),
        max_documents,
        delivered: 0,
        done: false,
    }
}

/// Serialize a sequence of values as a multi-document YAML stream.
///
/// Every document carries an explicit `---` start marker (from
/// `EmitOptions::explicit_document_start`); the documents are separated
/// by newlines and the stream ends with a newline.
pub fn write_documents(values: &[Value], options: &EmitOptions) -> Result<String> {
    let emit = options.explicit_document_start(true);
    let mut out = String::new();
    for value in values {
        let text = yeptris::to_string_with(value, &emit)?;
        out.push_str(text.trim_end_matches('\n'));
        out.push('\n');
    }
    Ok(out)
}
