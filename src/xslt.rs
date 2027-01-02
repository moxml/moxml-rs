//! XSLT stylesheet compilation and transformation, backed by
//! libleptris's XSLT processor.
//!
//! # Extension functions
//!
//! [`Stylesheet::apply_to_string_with_options`] /
//! [`Stylesheet::apply_to_with_options`] take a [`TransformOptions`]
//! carrying top-level parameters, custom string-valued
//! [`ExtensionFunction`]s and typed transform-scoped
//! [`TypedExtensionFunction`]s. Functions are registered for that one
//! transform and released with it, so a registration never leaks across
//! transforms or documents. See [`crate::extension`] for the callback
//! contracts (arity validation, panic containment, error propagation;
//! typed arguments/returns, node handles, focus/`current()`, namespace
//! resolution, per-transform state and `xsl:try`-catchable failures).
//!
//! # Result documents
//!
//! [`Stylesheet::apply_to_string_with_documents`] collects
//! `xsl:result-document` secondary outputs into a caller-supplied map
//! (`href => serialized`), mirroring moxml-ruby's
//! `Stylesheet#apply_to_string(documents:)`. See `docs/xslt.md` for the
//! supported output properties and the engine-backed limitations.
//!
//! # Streaming
//!
//! * **Result-tree streaming** is an engine decision: the
//!   `leptris_xslt_apply*` entry points enable it unconditionally for
//!   compiled stylesheets that qualify (`can_stream`), so the result
//!   bytes are emitted incrementally without a caller flag. There is no
//!   public C `allow_stream` option.
//! * **XSLT 3.0 streaming mode** (`xsl:mode streamable="yes"`) is
//!   exposed through [`Stylesheet::apply_stream`],
//!   [`Stylesheet::apply_stream_file`], [`Stylesheet::apply_to_writer`]
//!   and [`Stylesheet::check_streamable`] with [`StreamOptions`]
//!   (chunk flush threshold, capture limit, `require_streamable`).
//!   Grounded-expression violations are reported with the engine's
//!   `XTSE3430` diagnostic.
//! * **Record-window streaming** is [`RecordStreamer`]: it splits the
//!   source stream at record elements (using moxml's incremental
//!   pipeline), transforms each record fragment with bounded memory and
//!   writes the results to a sink. This mirrors moxml-ruby's
//!   `Moxml::XSLT::RecordStreamer`; it is a moxml-level facility, not a
//!   libleptris C API.
//!
//! # Schema-aware XSLT 3.0
//!
//! `libleptris` supports `xsl:import-schema` (inline and through a
//! schema resolver), schema-aware compilation and PSVI-lite source
//! validation. [`SchemaAwareStylesheet`] exposes that face:
//! [`SchemaAwareStylesheet::compile`] compiles an XSD schema plus a
//! stylesheet, [`Stylesheet::is_schema_aware`] reports the compiled
//! verdict and [`Stylesheet::validate_source`] validates a source
//! document against the imported schema(s). [`capabilities`] reports
//! `schema_aware: true` and `streaming_mode: true`.
//!
//! # WebAssembly
//!
//! This module is native-only (`#![cfg(not(target_arch = "wasm32"))]`);
//! the moxml-rs wasm bundle carries the pure-logic model faces only.
//! Wasm XSLT is served by the engine wasm bundle (leptris-rs wasmface,
//! bound by moxml-ts) — see `docs/xslt.md` for the lane split and
//! remaining gaps.

#![cfg(not(target_arch = "wasm32"))]

use std::collections::HashMap;
use std::ffi::CString;
use std::io::{Read, Write};
use std::os::raw::{c_char, c_int, c_uint, c_void};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::sync::{Arc, Mutex};

use crate::catalog::{Composition, Resolver};
use crate::document::{
    Document, Error, NodeId, NodeKind, ParserPolicy, QName, Result, SerializeOptions,
};
use crate::extension::{panic_message, FunctionRegistration, TypedFunctionRegistration};
use crate::leptris_ffi as ffi;
use crate::native_raw::RawDoc;

pub use crate::extension::{
    Arity, ExtensionError, ExtensionFunction, ExtensionFunctions, FunctionArgKind, FunctionCall,
    FunctionNode, FunctionNodeKind, FunctionValue, TypedExtensionCallback, TypedExtensionFunction,
    TypedExtensionFunctions,
};

pub mod stream;
pub use stream::{RecordStreamError, RecordStreamResult, RecordStreamer};

/// The XSLT namespace URI.
pub const XSLT_NAMESPACE: &str = "http://www.w3.org/1999/XSL/Transform";

/// Whether the XSLT engine is available.
pub fn supported() -> bool {
    true
}

/// The XSLT capabilities this build serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XsltCapabilities {
    /// Stylesheets can be compiled and applied (the engine is linked).
    pub transform: bool,
    /// Top-level `xsl:param` overrides are threaded into transforms.
    pub params: bool,
    /// Custom XPath/XSLT extension functions can be registered for one
    /// transform (or one XPath evaluation).
    pub extension_functions: bool,
    /// Typed transform-scoped extension functions (typed arguments and
    /// returns, node-set/sequence arguments, focus/`current()`,
    /// namespace resolution, per-transform state, `xsl:try`-catchable
    /// failures) through `leptris_xslt_register_function_ex`.
    pub typed_extension_functions: bool,
    /// Secondary outputs from `xsl:result-document` can be collected
    /// into a caller-supplied map by
    /// `Stylesheet::apply_to_string_with_documents`.
    pub result_documents: bool,
    /// Result-tree streaming: the engine emits result bytes
    /// incrementally for stylesheets that qualify. Enabled
    /// unconditionally inside `leptris_xslt_apply*`; there is no caller
    /// flag in the C ABI.
    pub result_streaming: bool,
    /// Record-window streaming through [`RecordStreamer`] (moxml-level,
    /// over the incremental pipeline; not a libleptris C API).
    pub record_window_streaming: bool,
    /// Schema-aware XSLT 3.0 (`xsl:import-schema`, schema-aware
    /// compilation and source validation).
    pub schema_aware: bool,
    /// XSLT 3.0 streaming mode (`xsl:mode streamable="yes"`) through the
    /// engine's pull-parser walker (`apply_stream*`).
    pub streaming_mode: bool,
}

/// Reports the XSLT capabilities served by this build.
pub fn capabilities() -> XsltCapabilities {
    XsltCapabilities {
        transform: true,
        params: true,
        extension_functions: true,
        typed_extension_functions: true,
        result_documents: true,
        result_streaming: true,
        record_window_streaming: true,
        schema_aware: true,
        streaming_mode: true,
    }
}

/// Whether the engine offers schema-aware XSLT. See
/// [`SchemaAwareStylesheet`].
pub fn schema_aware_supported() -> bool {
    capabilities().schema_aware
}

/// Schema resolver callback for `xsl:import-schema`: receives the
/// `schema-location` attribute value and the stylesheet base URI (`None`
/// when unknown) and returns the schema document bytes, or `None` to
/// fail resolution (the compile then fails with XTSE0215).
pub type SchemaResolver<'a> = dyn Fn(&str, Option<&str>) -> Option<Vec<u8>> + 'a;

/// Compile options for [`Stylesheet::compile_with_options`] and
/// [`Stylesheet::compile_file_with_options`] (schema-aware XSLT 3.0 and
/// catalog-driven `xsl:include` / `xsl:import` resolution).
#[derive(Default)]
pub struct CompileOptions<'a> {
    base_uri: Option<&'a str>,
    xsd11: bool,
    schema_resolver: Option<&'a SchemaResolver<'a>>,
    catalog: Option<&'a Resolver>,
}

impl<'a> CompileOptions<'a> {
    /// Default options: no base URI, no resolver, XSD 1.0 dialect.
    pub fn new() -> CompileOptions<'a> {
        CompileOptions::default()
    }

    /// Base URI (a filesystem path or `file://` URI) for relative
    /// `schema-location` resolution and catalog-style stylesheet module
    /// (`xsl:include` / `xsl:import`) resolution.
    ///
    /// This base URI does **not** resolve transform-time `document()`
    /// calls: libleptris passes `document()` hrefs literally to
    /// `leptris_parse_file` (relative to the process working directory;
    /// absolute paths work, `document('')` returns the stylesheet
    /// document). See `docs/xslt.md`.
    pub fn base_uri(mut self, base_uri: &'a str) -> CompileOptions<'a> {
        self.base_uri = Some(base_uri);
        self
    }

    /// Compile imported schemas with the XSD 1.1 dialect (flag bit0).
    pub fn xsd11(mut self, enabled: bool) -> CompileOptions<'a> {
        self.xsd11 = enabled;
        self
    }

    /// Supply a schema resolver callback for `xsl:import-schema`
    /// (consulted for every `schema-location`; without a resolver the
    /// engine reads `file:`/filesystem locations relative to the base
    /// URI).
    pub fn schema_resolver(mut self, resolver: &'a SchemaResolver<'a>) -> CompileOptions<'a> {
        self.schema_resolver = Some(resolver);
        self
    }

    /// Supply the OASIS XML Catalog resolver used to resolve
    /// `xsl:include` / `xsl:import` hrefs. When a catalog or a base URI
    /// is given, included/imported stylesheet modules are fetched
    /// through the resolver (or relative to the base URI) and inlined
    /// before compilation, mirroring moxml-ruby's
    /// `Context#xslt(..., catalog:)`. Transform-time `document()` calls
    /// are not routed through this catalog (engine limitation; see
    /// [`CompileOptions::base_uri`] and `docs/xslt.md`).
    pub fn catalog(mut self, catalog: &'a Resolver) -> CompileOptions<'a> {
        self.catalog = Some(catalog);
        self
    }
}

/// Validation mode for [`Stylesheet::validate_source_with_mode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum ValidationMode {
    /// Source must be valid against the imported schema(s) (mode 0).
    Strict = 0,
    /// Untyped nodes are allowed (mode 1).
    Lax = 1,
}

/// Options for XSLT 3.0 streaming transforms (`apply_stream*`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StreamOptions {
    require_streamable: bool,
    output_chunk: Option<usize>,
    capture_limit: Option<usize>,
}

impl StreamOptions {
    /// Default options (no streamable-mode requirement, engine defaults
    /// for chunking and capture).
    pub fn new() -> StreamOptions {
        StreamOptions::default()
    }

    /// Require a streamable mode declaration (`xsl:mode
    /// streamable="yes"`); without one the transform fails with the
    /// engine's `XTSE3430` diagnostic.
    pub fn with_require_streamable(mut self, require: bool) -> StreamOptions {
        self.require_streamable = require;
        self
    }

    /// Sink flush threshold in bytes (`None` = engine default 64 KiB).
    pub fn with_output_chunk(mut self, chunk: usize) -> StreamOptions {
        self.output_chunk = Some(chunk);
        self
    }

    /// Maximum materialized subtree bytes for a grounded expression on
    /// a streamed node (`None` = engine default 1 MiB).
    pub fn with_capture_limit(mut self, limit: usize) -> StreamOptions {
        self.capture_limit = Some(limit);
        self
    }

    fn to_ffi(&self) -> ffi::LeptrisXsltStreamOptions {
        ffi::LeptrisXsltStreamOptions {
            struct_size: std::mem::size_of::<ffi::LeptrisXsltStreamOptions>(),
            flags: if self.require_streamable { 1 } else { 0 },
            output_chunk: self.output_chunk.unwrap_or(0),
            capture_limit: self.capture_limit.unwrap_or(0),
        }
    }
}

struct SchemaResolverCtx<'a> {
    resolver: &'a SchemaResolver<'a>,
}

extern "C" fn schema_resolver_trampoline(
    user_data: *mut c_void,
    location: *const c_char,
    base_uri: *const c_char,
    out_bytes: *mut *mut c_char,
    out_len: *mut usize,
) -> c_int {
    if user_data.is_null() || out_bytes.is_null() || out_len.is_null() {
        return 0;
    }
    let context = unsafe { &*(user_data as *const SchemaResolverCtx<'_>) };
    let Some(location) = (unsafe { ffi::cstr_to_string(location) }) else {
        return 0;
    };
    let base_uri = if base_uri.is_null() {
        None
    } else {
        unsafe { ffi::cstr_to_string(base_uri) }
    };
    let bytes = match catch_unwind(AssertUnwindSafe(|| {
        (context.resolver)(&location, base_uri.as_deref())
    })) {
        Ok(Some(bytes)) if !bytes.is_empty() => bytes,
        _ => return 0,
    };
    let buffer = unsafe { ffi::leptris_alloc_buffer(bytes.len()) };
    if buffer.is_null() {
        return 0;
    }
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), buffer as *mut u8, bytes.len());
        *out_bytes = buffer;
        *out_len = bytes.len();
    }
    1
}

struct StreamSinkContext<'a, W: Write> {
    writer: &'a mut W,
    error: Option<std::io::Error>,
}

extern "C" fn stream_sink_write<W: Write>(
    user_data: *mut c_void,
    data: *const c_char,
    len: usize,
) -> usize {
    if user_data.is_null() || data.is_null() {
        return 0;
    }
    let context = unsafe { &mut *(user_data as *mut StreamSinkContext<'_, W>) };
    if len == 0 {
        return 0;
    }
    let slice = unsafe { std::slice::from_raw_parts(data as *const u8, len) };
    match catch_unwind(AssertUnwindSafe(|| context.writer.write_all(slice))) {
        Ok(Ok(())) => len,
        Ok(Err(err)) => {
            context.error = Some(err);
            0
        }
        Err(_) => {
            context.error = Some(std::io::Error::other("XSLT stream sink panicked"));
            0
        }
    }
}

/// A compiled schema-aware XSLT 3.0 stylesheet.
///
/// Wraps the engine's `xsl:import-schema` support: compilation attaches
/// the imported schema(s) to the stylesheet and
/// [`validate_source`](SchemaAwareStylesheet::validate_source) validates
/// a source document against them (PSVI-lite). The transform surface is
/// the same as [`Stylesheet`].
pub struct SchemaAwareStylesheet {
    inner: Stylesheet,
}

impl std::fmt::Debug for SchemaAwareStylesheet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SchemaAwareStylesheet")
            .field("schema_aware", &self.inner.is_schema_aware())
            .finish()
    }
}

impl SchemaAwareStylesheet {
    /// Compiles a schema-aware stylesheet from an XSD schema and a
    /// stylesheet.
    ///
    /// `stylesheet` may declare `xsl:import-schema` itself:
    ///
    /// * `schema-location="..."` — `schema` is served as the schema
    ///   document for every `schema-location` (no filesystem read).
    /// * inline `<xsl:import-schema><xs:schema>…` — the inline schema
    ///   is used; `schema` may be empty.
    ///
    /// When the stylesheet has no `xsl:import-schema` declaration, an
    /// inline `xsl:import-schema` carrying `schema` is inserted as the
    /// first top-level declaration.
    ///
    /// Compilation failures (malformed stylesheet/schema, XTSE0215
    /// resolution/compile failures) are `Error::Xslt` with the engine's
    /// diagnostic.
    pub fn compile(schema: &str, stylesheet: &str) -> Result<SchemaAwareStylesheet> {
        validate_stylesheet_xml(stylesheet)?;
        let mut style_doc = Document::parse_with(stylesheet.as_bytes(), &stylesheet_policy())
            .map_err(|err| Error::Xslt(format!("stylesheet is not well-formed XML: {err}")))?;
        let root = style_doc.root();
        let import_schema = top_level_xsl_child(&style_doc, root, "import-schema");
        let has_location = import_schema
            .and_then(|node| style_doc.attribute(node, "schema-location").ok().flatten())
            .is_some();
        if (import_schema.is_none() || has_location) && schema.trim().is_empty() {
            return Err(Error::Xslt(
                "schema-aware XSLT requires an XSD schema document".into(),
            ));
        }
        let sheet = if let Some(_import_schema) = import_schema {
            if has_location {
                let resolver = |_location: &str, _base: Option<&str>| -> Option<Vec<u8>> {
                    Some(schema.as_bytes().to_vec())
                };
                let options = CompileOptions::new().schema_resolver(&resolver);
                Stylesheet::compile_with_options(stylesheet, &options)?
            } else {
                Stylesheet::compile_with_options(stylesheet, &CompileOptions::new())?
            }
        } else {
            let schema_doc = Document::parse(schema.as_bytes())
                .map_err(|err| Error::Xslt(format!("schema is not well-formed XML: {err}")))?;
            let import = style_doc
                .create_element(QName::ns(Some("xsl"), "import-schema", XSLT_NAMESPACE))
                .map_err(|err| Error::Xslt(format!("cannot build xsl:import-schema: {err}")))?;
            style_doc
                .declare_namespace(import, Some("xsl"), XSLT_NAMESPACE)
                .map_err(|err| Error::Xslt(format!("cannot declare xsl namespace: {err}")))?;
            let imported = style_doc
                .import_node(&schema_doc, schema_doc.root())
                .map_err(|err| Error::Xslt(format!("cannot import schema document: {err}")))?;
            style_doc
                .append_child(import, imported)
                .map_err(|err| Error::Xslt(format!("cannot attach schema document: {err}")))?;
            let children = style_doc
                .child_ids(root)
                .map_err(|err| Error::Xslt(format!("cannot read stylesheet children: {err}")))?;
            if let Some(first) = children.first() {
                style_doc.insert_before(*first, import).map_err(|err| {
                    Error::Xslt(format!("cannot insert xsl:import-schema: {err}"))
                })?;
            } else {
                style_doc.append_child(root, import).map_err(|err| {
                    Error::Xslt(format!("cannot append xsl:import-schema: {err}"))
                })?;
            }
            let source = style_doc
                .to_xml()
                .map_err(|err| Error::Xslt(format!("cannot serialize stylesheet: {err}")))?;
            Stylesheet::compile_with_options(&source, &CompileOptions::new())?
        };
        SchemaAwareStylesheet::from_stylesheet(sheet)
    }

    /// Compiles a stylesheet that already declares `xsl:import-schema`
    /// with explicit compile options (base URI, schema resolver, XSD
    /// 1.1 dialect).
    pub fn compile_with_options(
        stylesheet: &str,
        options: &CompileOptions,
    ) -> Result<SchemaAwareStylesheet> {
        let sheet = Stylesheet::compile_with_options(stylesheet, options)?;
        SchemaAwareStylesheet::from_stylesheet(sheet)
    }

    /// Wraps a compiled stylesheet, refusing one that is not
    /// schema-aware (no `xsl:import-schema` and no `xsl:mode
    /// typed="yes"`).
    pub fn from_stylesheet(stylesheet: Stylesheet) -> Result<SchemaAwareStylesheet> {
        if !stylesheet.is_schema_aware() {
            return Err(Error::Xslt(
                "stylesheet is not schema-aware (no xsl:import-schema or xsl:mode typed=\"yes\")"
                    .into(),
            ));
        }
        Ok(SchemaAwareStylesheet { inner: stylesheet })
    }

    /// The underlying compiled stylesheet.
    pub fn as_stylesheet(&self) -> &Stylesheet {
        &self.inner
    }

    /// Always `true` for a `SchemaAwareStylesheet`.
    pub fn is_schema_aware(&self) -> bool {
        self.inner.is_schema_aware()
    }

    /// Validates `doc` against the imported schema(s) in strict mode.
    pub fn validate_source(&self, doc: &Document) -> Result<()> {
        self.inner.validate_source(doc)
    }

    /// Validates `doc` against the imported schema(s) with an explicit
    /// mode.
    pub fn validate_source_with_mode(&self, doc: &Document, mode: ValidationMode) -> Result<()> {
        self.inner.validate_source_with_mode(doc, mode)
    }

    /// Transforms `doc`, returning the serialized output.
    pub fn apply_to_string(&self, doc: &Document) -> Result<String> {
        self.inner.apply_to_string(doc)
    }

    /// Transforms `doc` with top-level stylesheet parameters.
    pub fn apply_to_string_with_params(
        &self,
        doc: &Document,
        params: &HashMap<String, String>,
    ) -> Result<String> {
        self.inner.apply_to_string_with_params(doc, params)
    }

    /// Transforms `doc` with top-level parameters and extension
    /// functions.
    pub fn apply_to_string_with_options(
        &self,
        doc: &Document,
        options: &TransformOptions,
    ) -> Result<String> {
        self.inner.apply_to_string_with_options(doc, options)
    }

    /// Transforms `doc` with custom extension functions.
    pub fn apply_to_string_with_functions(
        &self,
        doc: &Document,
        functions: &ExtensionFunctions,
    ) -> Result<String> {
        self.inner.apply_to_string_with_functions(doc, functions)
    }

    /// Transforms `doc` with typed extension functions.
    pub fn apply_to_string_with_typed_functions(
        &self,
        doc: &Document,
        functions: &TypedExtensionFunctions,
    ) -> Result<String> {
        self.inner
            .apply_to_string_with_typed_functions(doc, functions)
    }

    /// Transforms `doc` and collects `xsl:result-document` secondary
    /// outputs into `documents`.
    pub fn apply_to_string_with_documents(
        &self,
        doc: &Document,
        documents: &mut HashMap<String, String>,
    ) -> Result<String> {
        self.inner.apply_to_string_with_documents(doc, documents)
    }

    /// Transforms `doc` with options and collects `xsl:result-document`
    /// secondary outputs into `documents`.
    pub fn apply_to_string_with_options_and_documents(
        &self,
        doc: &Document,
        options: &TransformOptions,
        documents: &mut HashMap<String, String>,
    ) -> Result<String> {
        self.inner
            .apply_to_string_with_options_and_documents(doc, options, documents)
    }

    /// Transforms `doc` and parses the result into a Document.
    pub fn apply_to(&self, doc: &Document) -> Result<Document> {
        self.inner.apply_to(doc)
    }

    /// [`SchemaAwareStylesheet::apply_to`] alias.
    pub fn apply(&self, doc: &Document) -> Result<Document> {
        self.inner.apply(doc)
    }

    /// Transforms `doc` with top-level parameters and parses the result.
    pub fn apply_to_with_params(
        &self,
        doc: &Document,
        params: &HashMap<String, String>,
    ) -> Result<Document> {
        self.inner.apply_to_with_params(doc, params)
    }

    /// [`SchemaAwareStylesheet::apply_to_with_params`] alias.
    pub fn apply_with_params(
        &self,
        doc: &Document,
        params: &HashMap<String, String>,
    ) -> Result<Document> {
        self.inner.apply_with_params(doc, params)
    }

    /// Transforms `doc` with top-level parameters and extension
    /// functions and parses the result into a Document.
    pub fn apply_to_with_options(
        &self,
        doc: &Document,
        options: &TransformOptions,
    ) -> Result<Document> {
        self.inner.apply_to_with_options(doc, options)
    }

    /// Transforms `doc` with typed extension functions and parses the
    /// result into a Document.
    pub fn apply_with_typed_functions(
        &self,
        doc: &Document,
        functions: &TypedExtensionFunctions,
    ) -> Result<Document> {
        self.inner.apply_with_typed_functions(doc, functions)
    }

    /// Bounded-memory record-window streaming transform.
    pub fn stream_records<R: Read, W: Write>(
        &self,
        reader: R,
        selector: crate::pipeline::Selector,
        sink: W,
    ) -> std::result::Result<RecordStreamResult, RecordStreamError> {
        self.inner.stream_records(reader, selector, sink)
    }

    /// XSLT 3.0 streaming transform over in-memory XML.
    pub fn apply_stream<W: Write>(
        &self,
        xml: &str,
        writer: &mut W,
        options: &StreamOptions,
    ) -> Result<()> {
        self.inner.apply_stream(xml, writer, options)
    }

    /// XSLT 3.0 streaming transform over an XML file.
    pub fn apply_stream_file<W: Write>(
        &self,
        path: &str,
        writer: &mut W,
        options: &StreamOptions,
    ) -> Result<()> {
        self.inner.apply_stream_file(path, writer, options)
    }

    /// XSLT 3.0 streaming transform of a parsed document into `writer`.
    pub fn apply_to_writer<W: Write>(
        &self,
        doc: &Document,
        writer: &mut W,
        options: &StreamOptions,
    ) -> Result<()> {
        self.inner.apply_to_writer(doc, writer, options)
    }

    /// Checks the stylesheet's streaming grounded-expression rules.
    pub fn check_streamable(&self) -> Result<()> {
        self.inner.check_streamable()
    }
}

fn stylesheet_policy() -> ParserPolicy {
    ParserPolicy {
        allow_doctype: true,
        ..ParserPolicy::default()
    }
}

fn top_level_xsl_child(document: &Document, root: NodeId, local: &str) -> Option<NodeId> {
    document
        .child_elements(root)
        .unwrap_or_default()
        .into_iter()
        .find(|child| {
            document.namespace_uri(*child).ok().flatten().as_deref() == Some(XSLT_NAMESPACE)
                && document.local_name(*child).ok().as_deref() == Some(local)
        })
}

fn validate_stylesheet_xml(source: &str) -> Result<()> {
    if let Err(err) = Document::parse_with(source.as_bytes(), &stylesheet_policy()) {
        return Err(Error::Xslt(format!(
            "stylesheet is not well-formed XML: {err}"
        )));
    }
    Ok(())
}

/// Options for one XSLT transform: top-level parameters and custom
/// extension functions.
///
/// ```
/// use moxml::xslt::{Arity, ExtensionFunction, Stylesheet, TransformOptions};
///
/// let sheet = Stylesheet::compile(r#"<xsl:stylesheet version="1.0"
///   xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
///   <xsl:template match="/"><out><xsl:value-of select="upper(//item)"/></out></xsl:template>
/// </xsl:stylesheet>"#).unwrap();
/// let doc = moxml::document::Document::parse(b"<root><item>hi</item></root>").unwrap();
/// let options = TransformOptions::new().with_function(
///     ExtensionFunction::new("upper", |args: &[String]| {
///         Ok(args.first().map(|s| s.to_uppercase()).unwrap_or_default())
///     })
///     .with_arity(Arity::exact(1)),
/// );
/// assert!(sheet
///     .apply_to_string_with_options(&doc, &options)
///     .unwrap()
///     .contains("<out>HI</out>"));
/// ```
#[derive(Debug, Clone, Default)]
pub struct TransformOptions {
    params: HashMap<String, String>,
    functions: ExtensionFunctions,
    typed_functions: TypedExtensionFunctions,
}

impl TransformOptions {
    /// Empty options: no params, no extension functions.
    pub fn new() -> Self {
        TransformOptions::default()
    }

    /// Adds a top-level stylesheet parameter (string value).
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

    /// Adds one custom extension function (a later insert of the same
    /// name replaces the earlier one).
    pub fn with_function(mut self, function: ExtensionFunction) -> Self {
        self.functions.insert(function);
        self
    }

    /// Adds all functions in `functions` (a later insert of the same
    /// name replaces the earlier one).
    pub fn with_functions(mut self, functions: &ExtensionFunctions) -> Self {
        for function in functions {
            self.functions.insert(function.clone());
        }
        self
    }

    /// Adds one typed transform-scoped extension function (a later
    /// insert of the same namespace URI and local name replaces the
    /// earlier one).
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

    /// The top-level stylesheet parameters.
    pub fn params(&self) -> &HashMap<String, String> {
        &self.params
    }

    /// The custom extension functions.
    pub fn functions(&self) -> &ExtensionFunctions {
        &self.functions
    }

    /// The typed transform-scoped extension functions.
    pub fn typed_functions(&self) -> &TypedExtensionFunctions {
        &self.typed_functions
    }
}

// ---- xsl:result-document secondary outputs ---------------------------
//
// libleptris's `xsl:result-document` implementation writes a static href
// directly to the filesystem and exposes no capture/virtual-output hook.
// To provide `Stylesheet::apply_to_string(documents:)` parity with
// moxml-ruby, a stylesheet that contains `xsl:result-document` is
// compiled a second time with those instructions rewritten into an
// engine extension instruction in moxml's private namespace. During a
// documents-collecting transform, a handler registered for that
// extension instruction serializes the instruction's body (through the
// engine's own extension-instruction content view) and records
// `href => serialized` in the caller's map. Ordinary transforms keep
// using the original engine handle, so the engine's file-writing
// behaviour is unchanged unless collection is requested.

const RESULT_DOCUMENT_NS: &str = "urn:moxml:xslt:result-document";
const RESULT_DOCUMENT_LOCAL: &str = "result-document";
const RESULT_DOCUMENT_PAYLOAD_NS: &str = "urn:moxml:xslt:result-document:payload";

/// Effective output properties for an `xsl:result-document` (parsed
/// from `xsl:output` declarations and overridden by the instruction's
/// own attributes). Mirrors moxml-ruby's `OutputProperties` defaults.
#[derive(Debug, Clone, Default)]
struct OutputProperties {
    method: Option<String>,
    version: Option<String>,
    encoding: Option<String>,
    omit_xml_declaration: Option<bool>,
    standalone: Option<String>,
    indent: Option<bool>,
}

impl OutputProperties {
    fn from_output_element(doc: &Document, id: NodeId) -> Result<Self> {
        let mut props = OutputProperties::default();
        if let Some(value) = doc.attribute_value(id, "method")? {
            props.method = Some(value);
        }
        if let Some(value) = doc.attribute_value(id, "version")? {
            props.version = Some(value);
        }
        if let Some(value) = doc.attribute_value(id, "encoding")? {
            props.encoding = Some(value);
        }
        if let Some(value) = doc.attribute_value(id, "omit-xml-declaration")? {
            props.omit_xml_declaration = Some(value == "yes");
        }
        if let Some(value) = doc.attribute_value(id, "standalone")? {
            props.standalone = Some(value);
        }
        if let Some(value) = doc.attribute_value(id, "indent")? {
            props.indent = Some(value == "yes");
        }
        Ok(props)
    }

    fn merge(&mut self, other: &OutputProperties) {
        if other.method.is_some() {
            self.method = other.method.clone();
        }
        if other.version.is_some() {
            self.version = other.version.clone();
        }
        if other.encoding.is_some() {
            self.encoding = other.encoding.clone();
        }
        if other.omit_xml_declaration.is_some() {
            self.omit_xml_declaration = other.omit_xml_declaration;
        }
        if other.standalone.is_some() {
            self.standalone = other.standalone.clone();
        }
        if other.indent.is_some() {
            self.indent = other.indent;
        }
    }
}

fn parse_output_properties(
    doc: &Document,
    root: NodeId,
) -> Result<HashMap<String, OutputProperties>> {
    let mut outputs = HashMap::new();
    for child in doc.child_elements(root)? {
        if doc.namespace_uri_ref(child)? == Some(XSLT_NAMESPACE)
            && doc.local_name_ref(child)? == "output"
        {
            let name = doc.attribute_value(child, "name")?.unwrap_or_default();
            outputs.insert(name, OutputProperties::from_output_element(doc, child)?);
        }
    }
    Ok(outputs)
}

fn result_document_elements(doc: &Document, root: NodeId) -> Result<Vec<NodeId>> {
    let mut nodes = Vec::new();
    for id in doc.descendants(root)? {
        if doc.node_kind(id)? == NodeKind::Element
            && doc.namespace_uri_ref(id)? == Some(XSLT_NAMESPACE)
            && doc.local_name_ref(id)? == "result-document"
        {
            nodes.push(id);
        }
    }
    Ok(nodes)
}

fn choose_unbound_prefix(doc: &Document, root: NodeId, base: &str) -> Result<String> {
    let in_scope = doc.in_scope_namespaces(root)?;
    let declared_ext = doc
        .attribute_value(root, "extension-element-prefixes")?
        .unwrap_or_default();
    let mut counter = 0usize;
    loop {
        let candidate = if counter == 0 {
            base.to_string()
        } else {
            format!("{base}{counter}")
        };
        let bound = in_scope
            .iter()
            .any(|decl| decl.prefix.as_deref() == Some(candidate.as_str()))
            || declared_ext
                .split_whitespace()
                .any(|token| token == candidate);
        if !bound {
            return Ok(candidate);
        }
        counter += 1;
    }
}

/// The stylesheet-side pieces of the result-document capture layer:
/// a second compiled handle whose `xsl:result-document` instructions
/// are extension instructions, plus the declared `xsl:output` formats.
struct ResultDocumentCapture {
    ptr: *mut ffi::LeptrisXslt,
    outputs: Arc<HashMap<String, OutputProperties>>,
}

impl Drop for ResultDocumentCapture {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { ffi::leptris_xslt_free(self.ptr) };
        }
    }
}

fn build_result_document_capture(
    source: &str,
    options: Option<&CompileOptions>,
    default_base_uri: Option<&str>,
) -> Result<Option<ResultDocumentCapture>> {
    if !source.contains("result-document") {
        return Ok(None);
    }
    let mut sheet_doc = Document::parse_with(source.as_bytes(), &stylesheet_policy())
        .map_err(|err| Error::Xslt(format!("stylesheet is not well-formed XML: {err}")))?;
    let root = sheet_doc.root();
    if sheet_doc.namespace_uri_ref(root)? != Some(XSLT_NAMESPACE) {
        return Ok(None);
    }
    let result_nodes = result_document_elements(&sheet_doc, root)?;
    if result_nodes.is_empty() {
        return Ok(None);
    }
    let outputs = Arc::new(parse_output_properties(&sheet_doc, root)?);
    let prefix = choose_unbound_prefix(&sheet_doc, root, "moxml-result-document")?;
    let payload_prefix = choose_unbound_prefix(&sheet_doc, root, "moxml-rd-payload")?;
    sheet_doc
        .declare_namespace(root, Some(&prefix), RESULT_DOCUMENT_NS)
        .map_err(|err| Error::Xslt(format!("cannot declare result-document namespace: {err}")))?;
    sheet_doc
        .declare_namespace(root, Some(&payload_prefix), RESULT_DOCUMENT_PAYLOAD_NS)
        .map_err(|err| {
            Error::Xslt(format!(
                "cannot declare result-document payload namespace: {err}"
            ))
        })?;
    for (attribute, tokens) in [
        ("extension-element-prefixes", vec![prefix.as_str()]),
        (
            "exclude-result-prefixes",
            vec![prefix.as_str(), payload_prefix.as_str()],
        ),
    ] {
        let current = sheet_doc
            .attribute_value(root, attribute)?
            .unwrap_or_default();
        let mut updated = current.trim().to_string();
        for token in tokens {
            if !updated.split_whitespace().any(|existing| existing == token) {
                if !updated.is_empty() {
                    updated.push(' ');
                }
                updated.push_str(token);
            }
        }
        if updated != current {
            sheet_doc
                .set_attribute_str(root, attribute, &updated)
                .map_err(|err| {
                    Error::Xslt(format!(
                        "cannot extend {attribute} for result-document capture: {err}"
                    ))
                })?;
        }
    }
    let payload_name = QName::ns(Some(&payload_prefix), "payload", RESULT_DOCUMENT_PAYLOAD_NS);
    for id in result_nodes {
        // The extension-instruction content view serializes a scratch
        // result document; libleptris returns NULL for a rootless
        // document (text-only result-document bodies). Wrapping the
        // body in a private literal result element keeps the document
        // rooted; the capture layer unwraps it before recording.
        let payload = sheet_doc
            .create_element(payload_name.clone())
            .map_err(|err| Error::Xslt(format!("cannot build result-document payload: {err}")))?;
        let children = sheet_doc.child_ids(id)?;
        for child in children {
            sheet_doc.append_child(payload, child).map_err(|err| {
                Error::Xslt(format!("cannot move result-document content: {err}"))
            })?;
        }
        sheet_doc
            .append_child(id, payload)
            .map_err(|err| Error::Xslt(format!("cannot attach result-document payload: {err}")))?;
        sheet_doc
            .set_node_name(
                id,
                QName::ns(Some(&prefix), RESULT_DOCUMENT_LOCAL, RESULT_DOCUMENT_NS),
            )
            .map_err(|err| Error::Xslt(format!("cannot rewrite xsl:result-document: {err}")))?;
    }
    let rewritten = sheet_doc
        .to_xml()
        .map_err(|err| Error::Xslt(format!("cannot serialize rewritten stylesheet: {err}")))?;
    let ptr = compile_raw(&rewritten, options, default_base_uri)?;
    Ok(Some(ResultDocumentCapture { ptr, outputs }))
}

fn cstring_engine(value: &str) -> CString {
    let bytes: Vec<u8> = value.bytes().take_while(|&byte| byte != 0).collect();
    CString::new(bytes).unwrap_or_default()
}

fn capture_attribute(
    call: ffi::LeptrisXsltExtInstrCall,
    name: &str,
) -> std::result::Result<Option<String>, String> {
    let c_name = CString::new(name)
        .map_err(|_| format!("result-document attribute name `{name}` contains a NUL byte"))?;
    let raw = unsafe { ffi::leptris_xslt_ext_instr_attribute(call, c_name.as_ptr()) };
    if raw.is_null() {
        return Ok(None);
    }
    let expanded = unsafe { ffi::leptris_xslt_ext_instr_attribute_avt(call, c_name.as_ptr()) };
    if expanded.is_null() {
        return Err(format!(
            "result-document attribute `{name}` could not be evaluated"
        ));
    }
    Ok(Some(
        unsafe { ffi::cstr_to_string(expanded) }.unwrap_or_default(),
    ))
}

fn extract_text_content(content: &str) -> String {
    if content.is_empty() {
        return String::new();
    }
    match Document::parse(content.as_bytes()) {
        Ok(doc) => doc.descendant_text(doc.root()).unwrap_or_default(),
        Err(_) => content.to_string(),
    }
}

fn render_payload_xml(content: &str, indent: bool) -> String {
    if content.is_empty() {
        return String::new();
    }
    let Ok(doc) = Document::parse(content.as_bytes()) else {
        return content.to_string();
    };
    let root = doc.root();
    let Ok(children) = doc.child_ids(root) else {
        return content.to_string();
    };
    if children.is_empty() {
        return String::new();
    }
    let options = SerializeOptions {
        xml_declaration: false,
        preserve_declaration: false,
        indent: if indent { Some(2) } else { None },
        indent_text: None,
        expand_empty: false,
        ..SerializeOptions::default()
    };
    doc.to_xml_nodes_with(&children, &options)
        .unwrap_or_else(|_| content.to_string())
}

fn secondary_xml_declaration(props: &OutputProperties) -> String {
    let version = props.version.as_deref().unwrap_or("1.0");
    let mut declaration = format!("<?xml version=\"{version}\"");
    let encoding = props.encoding.as_deref().unwrap_or("UTF-8");
    if !encoding.is_empty() {
        declaration.push_str(&format!(" encoding=\"{encoding}\""));
    }
    if let Some(standalone) = props.standalone.as_deref() {
        if standalone == "yes" || standalone == "no" {
            declaration.push_str(&format!(" standalone=\"{standalone}\""));
        }
    }
    declaration.push_str("?>");
    declaration
}

fn join_declaration(declaration: String, body: String) -> String {
    if declaration.is_empty() {
        body
    } else {
        format!("{declaration}\n{body}")
    }
}

fn serialize_secondary_result(content: &str, props: &OutputProperties) -> String {
    let method = props.method.as_deref().unwrap_or("xml");
    match method {
        "text" => extract_text_content(content),
        "html" => {
            let body = render_payload_xml(content, props.indent.unwrap_or(false));
            let declaration = if props.omit_xml_declaration == Some(false) {
                secondary_xml_declaration(props)
            } else {
                String::new()
            };
            join_declaration(declaration, body)
        }
        _ => {
            let body = render_payload_xml(content, props.indent.unwrap_or(false));
            let declaration = if props.omit_xml_declaration.unwrap_or(false) {
                String::new()
            } else {
                secondary_xml_declaration(props)
            };
            join_declaration(declaration, body)
        }
    }
}

struct ResultDocumentSlot {
    documents: Arc<Mutex<HashMap<String, String>>>,
    outputs: Arc<HashMap<String, OutputProperties>>,
}

unsafe extern "C" fn result_document_slot_free(user_data: *mut c_void) {
    if !user_data.is_null() {
        drop(Box::from_raw(user_data as *mut ResultDocumentSlot));
    }
}

fn capture_result_document(
    call: ffi::LeptrisXsltExtInstrCall,
    slot: &ResultDocumentSlot,
) -> std::result::Result<(), String> {
    let mut props = OutputProperties::default();
    if let Some(unnamed) = slot.outputs.get("") {
        props.merge(unnamed);
    }
    let format = capture_attribute(call, "format")?.unwrap_or_default();
    if !format.is_empty() {
        if let Some(named) = slot.outputs.get(&format) {
            props.merge(named);
        }
    }
    if let Some(value) = capture_attribute(call, "method")? {
        props.method = Some(value);
    }
    if let Some(value) = capture_attribute(call, "version")? {
        props.version = Some(value);
    }
    if let Some(value) = capture_attribute(call, "encoding")? {
        props.encoding = Some(value);
    }
    if let Some(value) = capture_attribute(call, "omit-xml-declaration")? {
        props.omit_xml_declaration = Some(value == "yes");
    }
    if let Some(value) = capture_attribute(call, "indent")? {
        props.indent = Some(value == "yes");
    }
    if let Some(value) = capture_attribute(call, "standalone")? {
        props.standalone = Some(value);
    }
    let href = capture_attribute(call, "href")?.unwrap_or_default();
    let content_ptr = unsafe { ffi::leptris_xslt_ext_instr_content(call) };
    if content_ptr.is_null() {
        return Err("result-document body could not be serialized".to_string());
    }
    let content = unsafe { ffi::cstr_to_string(content_ptr) }.unwrap_or_default();
    let serialized = serialize_secondary_result(&content, &props);
    let mut documents = slot
        .documents
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    documents.insert(href, serialized);
    Ok(())
}

unsafe fn result_document_fail(call: ffi::LeptrisXsltExtInstrCall, code: &str, message: &str) {
    if call.is_null() {
        return;
    }
    let c_code = cstring_engine(code);
    let c_message = cstring_engine(message);
    ffi::leptris_xslt_ext_instr_fail(call, c_code.as_ptr(), c_message.as_ptr());
}

unsafe extern "C" fn result_document_ext_instr_trampoline(
    call: ffi::LeptrisXsltExtInstrCall,
    user_data: *mut c_void,
) -> c_int {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        if call.is_null() || user_data.is_null() {
            return Err("result-document handler received a null argument".to_string());
        }
        let slot = &*(user_data as *const ResultDocumentSlot);
        capture_result_document(call, slot)
    }));
    match outcome {
        Ok(Ok(())) => 0,
        Ok(Err(message)) => {
            result_document_fail(call, "FOER0000", &message);
            1
        }
        Err(payload) => {
            let message = format!(
                "result-document capture panicked: {}",
                panic_message(payload.as_ref())
            );
            result_document_fail(call, "FOER0000", &message);
            1
        }
    }
}

/// Registers the result-document extension-instruction handler on the
/// capture handle for one transform; Drop unregisters it and releases
/// the slot.
struct ResultDocumentRegistration {
    xslt: *mut ffi::LeptrisXslt,
    documents: Arc<Mutex<HashMap<String, String>>>,
}

impl ResultDocumentRegistration {
    fn register(
        xslt: *mut ffi::LeptrisXslt,
        outputs: &Arc<HashMap<String, OutputProperties>>,
    ) -> std::result::Result<Self, String> {
        let documents = Arc::new(Mutex::new(HashMap::new()));
        let slot = Box::into_raw(Box::new(ResultDocumentSlot {
            documents: Arc::clone(&documents),
            outputs: Arc::clone(outputs),
        }));
        let hooks = ffi::LeptrisXsltExtInstrHooks {
            struct_size: std::mem::size_of::<ffi::LeptrisXsltExtInstrHooks>(),
            free_user_data: Some(result_document_slot_free),
            flags: 0,
        };
        let c_ns = CString::new(RESULT_DOCUMENT_NS).unwrap();
        let c_local = CString::new(RESULT_DOCUMENT_LOCAL).unwrap();
        let status = unsafe {
            ffi::leptris_xslt_register_extension_instruction_ex(
                xslt,
                c_ns.as_ptr(),
                c_local.as_ptr(),
                Some(result_document_ext_instr_trampoline),
                slot as *mut c_void,
                &hooks,
            )
        };
        if status != ffi::LEPTRIS_OK {
            unsafe { drop(Box::from_raw(slot)) };
            return Err(format!(
                "engine rejected result-document capture registration (status {status})"
            ));
        }
        Ok(ResultDocumentRegistration { xslt, documents })
    }

    fn documents(&self) -> HashMap<String, String> {
        self.documents
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

impl Drop for ResultDocumentRegistration {
    fn drop(&mut self) {
        let c_ns = CString::new(RESULT_DOCUMENT_NS).unwrap();
        let c_local = CString::new(RESULT_DOCUMENT_LOCAL).unwrap();
        unsafe {
            ffi::leptris_xslt_unregister_extension_instruction(
                self.xslt,
                c_ns.as_ptr(),
                c_local.as_ptr(),
            );
        }
    }
}

/// A compiled XSLT stylesheet.
pub struct Stylesheet {
    ptr: *mut ffi::LeptrisXslt,
    result_documents: Option<ResultDocumentCapture>,
}

impl std::fmt::Debug for Stylesheet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Stylesheet")
    }
}

impl Drop for Stylesheet {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { ffi::leptris_xslt_free(self.ptr) };
        }
    }
}

fn compile_raw(
    source: &str,
    options: Option<&CompileOptions>,
    default_base_uri: Option<&str>,
) -> Result<*mut ffi::LeptrisXslt> {
    let cs = CString::new(source).map_err(|_| Error::Xslt("NUL in stylesheet source".into()))?;
    let ptr = if let Some(options) = options {
        let base_uri = options.base_uri.or(default_base_uri);
        let base_uri_c = base_uri
            .map(CString::new)
            .transpose()
            .map_err(|_| Error::Xslt("NUL in stylesheet base URI".into()))?;
        let resolver_ctx = options
            .schema_resolver
            .map(|resolver| SchemaResolverCtx { resolver });
        let mut c_options = ffi::LeptrisXsltCompileOptions {
            struct_size: std::mem::size_of::<ffi::LeptrisXsltCompileOptions>(),
            base_uri: base_uri_c
                .as_ref()
                .map_or(ptr::null(), |base| base.as_ptr()),
            resolve_schema: None,
            schema_user_data: ptr::null_mut(),
            flags: if options.xsd11 {
                ffi::LEPTRIS_XSLT_COMPILE_XSD11
            } else {
                0
            },
        };
        if let Some(context) = resolver_ctx.as_ref() {
            c_options.resolve_schema = Some(schema_resolver_trampoline);
            c_options.schema_user_data = (context as *const SchemaResolverCtx<'_>) as *mut c_void;
        }
        unsafe { ffi::leptris_xslt_parse_ex(cs.as_ptr(), cs.as_bytes().len(), &c_options) }
    } else {
        unsafe { ffi::leptris_xslt_parse(cs.as_ptr(), cs.as_bytes().len()) }
    };
    if ptr.is_null() {
        let message = unsafe { ffi::last_error() };
        return Err(Error::Xslt(message));
    }
    Ok(ptr)
}

/// Quotes top-level stylesheet parameter values as XPath string
/// literals (libxslt convention), returning flat `(name, expression)` pairs.
pub fn quote_params(params: &HashMap<String, String>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (name, value) in params {
        let escaped = value.replace('\'', "'\\''");
        out.push((name.clone(), format!("'{escaped}'")));
    }
    out
}

impl Stylesheet {
    /// Compiles an XSLT stylesheet from XML source.
    ///
    /// The stylesheet is first parsed with moxml's XML reader: a
    /// stylesheet is an XML document, and the engine's lenient parser
    /// can fault on malformed or namespace-ill-formed markup (found by
    /// the `xslt` fuzzer target). Only well-formed XML reaches the
    /// engine.
    pub fn compile(source: &str) -> Result<Stylesheet> {
        validate_stylesheet_xml(source)?;
        let ptr = compile_raw(source, None, None)?;
        let result_documents = build_result_document_capture(source, None, None)?;
        Ok(Stylesheet {
            ptr,
            result_documents,
        })
    }

    /// Compiles a stylesheet from a file path. The file's path is the
    /// base URI, so relative `xsl:include` / `xsl:import` hrefs resolve
    /// against the stylesheet's directory (mirroring moxml-ruby's
    /// `Context#xslt_file`). Transform-time `document()` calls do not
    /// use this base URI (engine limitation; see
    /// [`CompileOptions::base_uri`]).
    pub fn compile_file(path: &str) -> Result<Stylesheet> {
        let source = std::fs::read_to_string(path)
            .map_err(|e| Error::Xslt(format!("cannot read stylesheet {path}: {e}")))?;
        Stylesheet::compile_source_with_options(&source, &CompileOptions::new(), Some(path))
    }

    /// Compiles a stylesheet with compile options: `xsl:import-schema`
    /// support (inline schemas or a [`SchemaResolver`]), a base URI for
    /// relative `schema-location` resolution and `xsl:include` /
    /// `xsl:import` composition, the XSD 1.1 dialect flag, and an OASIS
    /// XML Catalog resolver for stylesheet module hrefs.
    pub fn compile_with_options(source: &str, options: &CompileOptions) -> Result<Stylesheet> {
        Stylesheet::compile_source_with_options(source, options, None)
    }

    /// Compiles a stylesheet from a file path with compile options. The
    /// file's path is the default base URI when `options.base_uri` is
    /// unset.
    pub fn compile_file_with_options(path: &str, options: &CompileOptions) -> Result<Stylesheet> {
        let source = std::fs::read_to_string(path)
            .map_err(|e| Error::Xslt(format!("cannot read stylesheet {path}: {e}")))?;
        Stylesheet::compile_source_with_options(&source, options, Some(path))
    }

    fn compile_source_with_options(
        source: &str,
        options: &CompileOptions,
        default_base_uri: Option<&str>,
    ) -> Result<Stylesheet> {
        let effective_base = options.base_uri.or(default_base_uri);
        let prepared_owned: Option<String>;
        let source_to_compile = if options.catalog.is_some() || effective_base.is_some() {
            let resolver = options
                .catalog
                .cloned()
                .unwrap_or_else(|| Resolver::with_catalogs(Vec::<String>::new()));
            let composition = Composition::new(resolver);
            let prepared = composition.prepare_xslt(source, effective_base)?;
            if prepared != source {
                prepared_owned = Some(prepared);
                prepared_owned.as_deref().unwrap_or(source)
            } else {
                source
            }
        } else {
            source
        };
        validate_stylesheet_xml(source_to_compile)?;
        Stylesheet::compile_with_options_inner(source_to_compile, options, default_base_uri)
    }

    fn compile_with_options_inner(
        source: &str,
        options: &CompileOptions,
        default_base_uri: Option<&str>,
    ) -> Result<Stylesheet> {
        let ptr = compile_raw(source, Some(options), default_base_uri)?;
        let result_documents =
            build_result_document_capture(source, Some(options), default_base_uri)?;
        Ok(Stylesheet {
            ptr,
            result_documents,
        })
    }

    /// True when the compiled stylesheet is schema-aware: it imported
    /// at least one schema with `xsl:import-schema` or declared
    /// `xsl:mode typed="yes"`.
    pub fn is_schema_aware(&self) -> bool {
        unsafe { ffi::leptris_xslt_is_schema_aware(self.ptr) != 0 }
    }

    /// Validates `doc` against the imported schema(s) in strict mode.
    pub fn validate_source(&self, doc: &Document) -> Result<()> {
        self.validate_source_with_mode(doc, ValidationMode::Strict)
    }

    /// Validates `doc` against the imported schema(s) with an explicit
    /// mode. Failures are `Error::Xslt` carrying the engine diagnostic.
    pub fn validate_source_with_mode(&self, doc: &Document, mode: ValidationMode) -> Result<()> {
        let raw = RawDoc::from_document(doc)?;
        let mut errbuf = [0 as c_char; 512];
        let status = unsafe {
            ffi::leptris_xslt_validate_source(
                self.ptr,
                raw.ptr,
                mode as c_uint,
                errbuf.as_mut_ptr(),
                errbuf.len(),
            )
        };
        if status == ffi::LEPTRIS_OK {
            return Ok(());
        }
        let message = unsafe { ffi::cstr_to_string(errbuf.as_ptr()) }
            .filter(|message| !message.is_empty())
            .unwrap_or_else(|| unsafe { ffi::last_error() });
        Err(Error::Xslt(format!("schema validation failed: {message}")))
    }

    /// Wraps the compiled stylesheet as a
    /// [`SchemaAwareStylesheet`], refusing one that is not schema-aware.
    pub fn into_schema_aware(self) -> Result<SchemaAwareStylesheet> {
        SchemaAwareStylesheet::from_stylesheet(self)
    }

    /// Checks the stylesheet's XSLT 3.0 streaming grounded-expression
    /// rules; a violation is `Error::Xslt` with the `XTSE3430`
    /// diagnostic.
    pub fn check_streamable(&self) -> Result<()> {
        let mut errbuf = [0 as c_char; 512];
        let status = unsafe {
            ffi::leptris_xslt_check_streamable(self.ptr, errbuf.as_mut_ptr(), errbuf.len())
        };
        if status == ffi::LEPTRIS_OK {
            return Ok(());
        }
        let message = unsafe { ffi::cstr_to_string(errbuf.as_ptr()) }
            .filter(|message| !message.is_empty())
            .unwrap_or_else(|| unsafe { ffi::last_error() });
        Err(Error::Xslt(message))
    }

    /// XSLT 3.0 streaming transform: `xml` is consumed as a pull-parser
    /// event stream and serialized output is written to `writer` in
    /// chunks (bounded memory). The streamable instruction subset
    /// applies; grounded-expression violations fail with `XTSE3430`.
    pub fn apply_stream<W: Write>(
        &self,
        xml: &str,
        writer: &mut W,
        options: &StreamOptions,
    ) -> Result<()> {
        let cs = CString::new(xml).map_err(|_| Error::Xslt("NUL in XML source".into()))?;
        let ffi_options = options.to_ffi();
        let mut errbuf = [0 as c_char; 512];
        let mut context = StreamSinkContext {
            writer,
            error: None,
        };
        let output = ffi::LeptrisXsltOutputStream {
            write: Some(stream_sink_write::<W>),
            user_data: (&mut context as *mut StreamSinkContext<'_, W>) as *mut c_void,
        };
        let status = unsafe {
            ffi::leptris_xslt_apply_stream(
                self.ptr,
                cs.as_ptr(),
                cs.as_bytes().len(),
                &output,
                &ffi_options,
                errbuf.as_mut_ptr(),
                errbuf.len(),
            )
        };
        finish_stream(status, &mut context, &errbuf)
    }

    /// XSLT 3.0 streaming transform over a source XML file.
    pub fn apply_stream_file<W: Write>(
        &self,
        path: &str,
        writer: &mut W,
        options: &StreamOptions,
    ) -> Result<()> {
        let c_path = CString::new(path).map_err(|_| Error::Xslt("NUL in source path".into()))?;
        let ffi_options = options.to_ffi();
        let mut errbuf = [0 as c_char; 512];
        let mut context = StreamSinkContext {
            writer,
            error: None,
        };
        let output = ffi::LeptrisXsltOutputStream {
            write: Some(stream_sink_write::<W>),
            user_data: (&mut context as *mut StreamSinkContext<'_, W>) as *mut c_void,
        };
        let status = unsafe {
            ffi::leptris_xslt_apply_stream_file(
                self.ptr,
                c_path.as_ptr(),
                &output,
                &ffi_options,
                errbuf.as_mut_ptr(),
                errbuf.len(),
            )
        };
        finish_stream(status, &mut context, &errbuf)
    }

    /// XSLT 3.0 streaming transform of a parsed document into `writer`
    /// (the document is serialized as the stream source).
    pub fn apply_to_writer<W: Write>(
        &self,
        doc: &Document,
        writer: &mut W,
        options: &StreamOptions,
    ) -> Result<()> {
        let xml = doc.to_xml()?;
        self.apply_stream(&xml, writer, options)
    }

    /// Transforms `doc`, returning the engine-serialized output
    /// (preserving fragments and text output).
    pub fn apply_to_string(&self, doc: &Document) -> Result<String> {
        self.apply_to_string_with_options(doc, &TransformOptions::default())
    }

    /// Transforms `doc` with top-level stylesheet parameters.
    pub fn apply_to_string_with_params(
        &self,
        doc: &Document,
        params: &HashMap<String, String>,
    ) -> Result<String> {
        self.apply_to_string_inner(
            doc,
            params,
            &ExtensionFunctions::default(),
            &TypedExtensionFunctions::default(),
            None,
        )
    }

    /// Transforms `doc` with top-level parameters and custom extension
    /// functions (registered for this transform only).
    pub fn apply_to_string_with_options(
        &self,
        doc: &Document,
        options: &TransformOptions,
    ) -> Result<String> {
        self.apply_to_string_inner(
            doc,
            options.params(),
            options.functions(),
            options.typed_functions(),
            None,
        )
    }

    /// Transforms `doc` with custom extension functions (no top-level
    /// parameters). The functions are registered for this transform
    /// only.
    pub fn apply_to_string_with_functions(
        &self,
        doc: &Document,
        functions: &ExtensionFunctions,
    ) -> Result<String> {
        self.apply_to_string_inner(
            doc,
            &HashMap::new(),
            functions,
            &TypedExtensionFunctions::default(),
            None,
        )
    }

    /// Transforms `doc` with typed transform-scoped extension functions
    /// (no top-level parameters).
    pub fn apply_to_string_with_typed_functions(
        &self,
        doc: &Document,
        functions: &TypedExtensionFunctions,
    ) -> Result<String> {
        self.apply_to_string_inner(
            doc,
            &HashMap::new(),
            &ExtensionFunctions::default(),
            functions,
            None,
        )
    }

    /// Transforms `doc` and collects `xsl:result-document` secondary
    /// outputs into `documents` as `href => serialized` entries
    /// (moxml-ruby's `apply_to_string(documents:)` parity).
    ///
    /// The principal result is returned as usual. Only literal
    /// `xsl:result-document` instructions in the compiled stylesheet
    /// source are captured; imported/included modules keep the engine's
    /// native behaviour. See `docs/xslt.md` for the supported output
    /// properties.
    pub fn apply_to_string_with_documents(
        &self,
        doc: &Document,
        documents: &mut HashMap<String, String>,
    ) -> Result<String> {
        self.apply_to_string_inner(
            doc,
            &HashMap::new(),
            &ExtensionFunctions::default(),
            &TypedExtensionFunctions::default(),
            Some(documents),
        )
    }

    /// [`Stylesheet::apply_to_string_with_options`] with
    /// `xsl:result-document` secondary-output collection.
    pub fn apply_to_string_with_options_and_documents(
        &self,
        doc: &Document,
        options: &TransformOptions,
        documents: &mut HashMap<String, String>,
    ) -> Result<String> {
        self.apply_to_string_inner(
            doc,
            options.params(),
            options.functions(),
            options.typed_functions(),
            Some(documents),
        )
    }

    /// Transforms `doc` and parses the result into a Document.
    /// Non-XML output methods raise `Error::Xslt`.
    pub fn apply_to(&self, doc: &Document) -> Result<Document> {
        self.apply_to_with_options(doc, &TransformOptions::default())
    }

    /// Alias of [`Stylesheet::apply_to`] — the public apply face of a
    /// compiled stylesheet (moxml-ruby parity).
    pub fn apply(&self, doc: &Document) -> Result<Document> {
        self.apply_to(doc)
    }

    /// Transforms `doc` with top-level stylesheet parameters and parses
    /// the result into a Document.
    pub fn apply_to_with_params(
        &self,
        doc: &Document,
        params: &HashMap<String, String>,
    ) -> Result<Document> {
        let output = self.apply_to_string_with_params(doc, params)?;
        parse_result_document(output)
    }

    /// Alias of [`Stylesheet::apply_to_with_params`].
    pub fn apply_with_params(
        &self,
        doc: &Document,
        params: &HashMap<String, String>,
    ) -> Result<Document> {
        self.apply_to_with_params(doc, params)
    }

    /// Transforms `doc` with top-level parameters and custom extension
    /// functions and parses the result into a Document.
    pub fn apply_to_with_options(
        &self,
        doc: &Document,
        options: &TransformOptions,
    ) -> Result<Document> {
        let output = self.apply_to_string_with_options(doc, options)?;
        parse_result_document(output)
    }

    /// Transforms `doc` with custom extension functions and parses the
    /// result into a Document.
    pub fn apply_with_functions(
        &self,
        doc: &Document,
        functions: &ExtensionFunctions,
    ) -> Result<Document> {
        let output = self.apply_to_string_with_functions(doc, functions)?;
        parse_result_document(output)
    }

    /// Transforms `doc` with typed extension functions and parses the
    /// result into a Document.
    pub fn apply_with_typed_functions(
        &self,
        doc: &Document,
        functions: &TypedExtensionFunctions,
    ) -> Result<Document> {
        let output = self.apply_to_string_with_typed_functions(doc, functions)?;
        parse_result_document(output)
    }

    /// Record-window streaming transform with default options: splits
    /// the source stream at `selector`-matched elements and transforms
    /// each record fragment in bounded memory. See [`RecordStreamer`]
    /// for the configurable form.
    pub fn stream_records<R: Read, W: Write>(
        &self,
        reader: R,
        selector: crate::pipeline::Selector,
        sink: W,
    ) -> std::result::Result<RecordStreamResult, RecordStreamError> {
        RecordStreamer::new(self, selector).run(reader, sink)
    }

    fn apply_to_string_inner(
        &self,
        doc: &Document,
        params: &HashMap<String, String>,
        functions: &ExtensionFunctions,
        typed_functions: &TypedExtensionFunctions,
        documents: Option<&mut HashMap<String, String>>,
    ) -> Result<String> {
        // Prepare parameter strings before touching the engine document
        // so an early error leaves no registration behind.
        let pairs = quote_params(params);
        let c_names: Vec<CString> = pairs
            .iter()
            .map(|(name, _)| {
                CString::new(name.as_str()).map_err(|_| Error::Xslt("NUL in parameter name".into()))
            })
            .collect::<Result<Vec<_>>>()?;
        let c_values: Vec<CString> = pairs
            .iter()
            .map(|(_, value)| {
                CString::new(value.as_str())
                    .map_err(|_| Error::Xslt("NUL in parameter value".into()))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut flat: Vec<*const c_char> = Vec::new();
        for (name, value) in c_names.iter().zip(c_values.iter()) {
            flat.push(name.as_ptr());
            flat.push(value.as_ptr());
        }

        let use_capture = documents.is_some() && self.result_documents.is_some();
        let handle = if use_capture {
            self.result_documents
                .as_ref()
                .map_or(self.ptr, |capture| capture.ptr)
        } else {
            self.ptr
        };

        let raw = RawDoc::from_document(doc)?;
        let registration = if functions.is_empty() {
            None
        } else {
            match FunctionRegistration::register(raw.ptr, functions) {
                Ok(registration) => Some(registration),
                Err(error) => {
                    drop(raw);
                    return Err(Error::Xslt(error.to_string()));
                }
            }
        };
        let typed_registration = if typed_functions.is_empty() {
            None
        } else {
            match TypedFunctionRegistration::register(handle, typed_functions) {
                Ok(registration) => Some(registration),
                Err(error) => {
                    drop(raw);
                    drop(registration);
                    return Err(Error::Xslt(error.to_string()));
                }
            }
        };
        let result_document_registration = if use_capture {
            match self.result_documents.as_ref() {
                Some(capture) => {
                    match ResultDocumentRegistration::register(handle, &capture.outputs) {
                        Ok(registration) => Some(registration),
                        Err(message) => {
                            drop(raw);
                            drop(registration);
                            drop(typed_registration);
                            return Err(Error::Xslt(message));
                        }
                    }
                }
                None => None,
            }
        } else {
            None
        };

        let output = if params.is_empty() {
            unsafe { ffi::leptris_xslt_apply_string(handle, raw.ptr) }
        } else {
            unsafe {
                ffi::leptris_xslt_apply_string_params(handle, raw.ptr, flat.as_ptr(), params.len())
            }
        };
        let callback_error = if output.is_null() {
            registration
                .as_ref()
                .and_then(|registration| registration.take_error())
        } else {
            None
        };
        let engine_error = if output.is_null() && callback_error.is_none() {
            unsafe { ffi::doc_error_opt(raw.ptr) }
        } else {
            None
        };
        let collected = result_document_registration
            .as_ref()
            .map(ResultDocumentRegistration::documents);
        // The engine document owns the extension-function entries that
        // point at the callback slots: release the document first.
        drop(raw);
        drop(registration);
        drop(typed_registration);
        drop(result_document_registration);
        if output.is_null() {
            let message = callback_error
                .or(engine_error)
                .unwrap_or_else(|| unsafe { ffi::last_error() });
            return Err(Error::Xslt(message));
        }
        let result = unsafe { ffi::cstr_to_string(output) }.unwrap_or_default();
        unsafe { ffi::leptris_free_string(output) };
        if let Some(target) = documents {
            if let Some(collected) = collected {
                target.extend(collected);
            }
        }
        Ok(result)
    }
}

fn parse_result_document(output: String) -> Result<Document> {
    Document::parse(output.as_bytes()).map_err(|_| {
        Error::Xslt("transform output is not XML (output method text?); use apply_to_string".into())
    })
}

fn finish_stream<W: Write>(
    status: ffi::LeptrisStatus,
    context: &mut StreamSinkContext<'_, W>,
    errbuf: &[c_char; 512],
) -> Result<()> {
    if status == ffi::LEPTRIS_OK {
        return Ok(());
    }
    if let Some(err) = context.error.take() {
        return Err(Error::Xslt(format!(
            "XSLT streaming output write failed: {err}"
        )));
    }
    let message = unsafe { ffi::cstr_to_string(errbuf.as_ptr()) }
        .filter(|message| !message.is_empty())
        .unwrap_or_else(|| unsafe { ffi::last_error() });
    Err(Error::Xslt(message))
}

impl Document {
    /// Compiles an XSLT stylesheet.
    pub fn xslt(stylesheet: &str) -> Result<Stylesheet> {
        Stylesheet::compile(stylesheet)
    }

    /// Compiles a RELAX NG schema.
    pub fn relaxng(schema: &str) -> Result<crate::relaxng::Schema> {
        crate::relaxng::Schema::compile(schema)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:template match="/"><out/></xsl:template>
</xsl:stylesheet>"#;

    #[test]
    fn valid_stylesheet_compiles() {
        let sheet = Stylesheet::compile(VALID).unwrap();
        let doc = Document::parse(b"<root/>").unwrap();
        assert_eq!(
            sheet.apply_to_string(&doc).unwrap(),
            "<?xml version=\"1.0\"?>\n<out/>"
        );
    }

    #[test]
    fn malformed_or_namespace_ill_formed_stylesheet_is_rejected() {
        // Unbound xsl prefix: the mutated stylesheet from the xslt fuzz
        // target that reached the engine and crashed there under Linux ASan.
        let unbound = r#"<xsl:stylesheet version="1.0" xmlls:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template match="/"/></xsl:stylesheet>"#;
        let err = Stylesheet::compile(unbound).unwrap_err();
        assert!(matches!(err, Error::Xslt(_)), "{err}");
        assert!(err.to_string().contains("not well-formed XML"));

        let truncated =
            "<xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\">";
        let err = Stylesheet::compile(truncated).unwrap_err();
        assert!(err.to_string().contains("not well-formed XML"));

        // An internal-subset DOCTYPE is still accepted by the policy.
        let with_doctype = r#"<!DOCTYPE xsl:stylesheet [<!ENTITY e "x">]><xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template match="/"><out>&e;</out></xsl:template></xsl:stylesheet>"#;
        assert!(Stylesheet::compile(with_doctype).is_ok());
    }

    #[test]
    fn capabilities_report_the_served_faces() {
        let caps = capabilities();
        assert!(caps.transform);
        assert!(caps.params);
        assert!(caps.extension_functions);
        assert!(caps.result_streaming);
        assert!(caps.record_window_streaming);
        assert!(caps.schema_aware);
        assert!(caps.streaming_mode);
        assert!(schema_aware_supported());
    }

    #[test]
    fn schema_aware_compile_requires_schema() {
        let err = SchemaAwareStylesheet::compile("", VALID).unwrap_err();
        assert!(matches!(err, Error::Xslt(_)), "{err}");
        assert!(err.to_string().contains("schema-aware XSLT"), "{err}");
    }

    #[test]
    fn schema_aware_inline_schema_compiles_and_validates() {
        let schema = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:element name="r" type="xs:integer"/></xs:schema>"#;
        let stylesheet = r#"<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template match="/"><out><xsl:value-of select="count(/r)"/></out></xsl:template></xsl:stylesheet>"#;
        let sheet = SchemaAwareStylesheet::compile(schema, stylesheet).unwrap();
        assert!(sheet.is_schema_aware());
        let valid = Document::parse(b"<r>7</r>").unwrap();
        sheet.validate_source(&valid).unwrap();
        sheet
            .validate_source_with_mode(&valid, ValidationMode::Lax)
            .unwrap();
        assert!(sheet
            .apply_to_string(&valid)
            .unwrap()
            .contains("<out>1</out>"));
        let invalid = Document::parse(b"<r>not-an-integer</r>").unwrap();
        assert!(sheet.validate_source(&invalid).is_err());
    }

    #[test]
    fn transform_options_build_params_and_functions() {
        let mut params = HashMap::new();
        params.insert("label".to_string(), "x".to_string());
        let options = TransformOptions::new()
            .with_param("a", "1")
            .with_params(&params)
            .with_function(ExtensionFunction::new("f", |_| Ok(String::new())))
            .with_function(ExtensionFunction::new("f", |_| Ok("second".into())))
            .with_functions(
                &ExtensionFunctions::new().with(ExtensionFunction::new("g", |_| Ok(String::new()))),
            );
        assert_eq!(options.params().get("a").map(String::as_str), Some("1"));
        assert_eq!(options.params().get("label").map(String::as_str), Some("x"));
        assert_eq!(options.functions().len(), 2);
        assert_eq!(
            options.functions().get("f").unwrap().invoke(&[]).unwrap(),
            "second"
        );
        assert!(options.functions().get("g").is_some());
    }
}
