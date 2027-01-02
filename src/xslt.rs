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
//! `Stylesheet#apply_to_string(documents:)`. Capture uses the engine's
//! native output-sink registry (catch-all scheme, libleptris 1.10.44 /
//! #2760): the engine evaluates AVT hrefs and merged output properties,
//! serializes each secondary document and routes it to the sink without
//! touching the filesystem, including results in imported/included
//! modules. See `docs/xslt.md`.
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
use crate::document::{Document, Error, NodeId, ParserPolicy, QName, Result};
use crate::extension::{FunctionRegistration, TypedFunctionRegistration};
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
    /// `schema-location` resolution, catalog-style stylesheet module
    /// (`xsl:include` / `xsl:import`) resolution, and transform-time
    /// `document()` resolution (libleptris 1.10.44 / #2762 resolves
    /// relative `document()` hrefs against this base URI and decodes
    /// `file://` URIs).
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
    /// `xsl:include` / `xsl:import` hrefs. When a catalog is given,
    /// included/imported stylesheet modules are fetched through the
    /// resolver and inlined before compilation, mirroring moxml-ruby's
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
// libleptris 1.10.44 (#2760 / #2693) routes `xsl:result-document` (and
// `redirect:write`) through a registered output-sink registry: a sink
// registered for scheme "" is a catch-all that receives the
// AVT-evaluated href, the engine-serialized bytes (merged output
// properties, method xml/text/html, indentation, declaration
// version/encoding/standalone, cdata-section-elements, item-separator
// and character maps) and a close_destination callback, with no file
// I/O. Modules resolved by the engine are included. moxml registers
// the sink for the duration of one documents-collecting transform and
// collects `href => serialized` into the caller's map.

struct ResultDocumentSlot {
    documents: Arc<Mutex<HashMap<String, String>>>,
    pending: Mutex<HashMap<String, Vec<u8>>>,
}

unsafe extern "C" fn result_document_slot_free(user_data: *mut c_void) {
    if !user_data.is_null() {
        drop(Box::from_raw(user_data as *mut ResultDocumentSlot));
    }
}

extern "C" fn result_document_sink_write(
    user_data: *mut c_void,
    destination: *const c_char,
    data: *const c_char,
    len: usize,
) -> usize {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        if user_data.is_null() || destination.is_null() || (len > 0 && data.is_null()) {
            return None;
        }
        let slot = unsafe { &*(user_data as *const ResultDocumentSlot) };
        let destination = unsafe { ffi::cstr_to_string(destination) }?;
        let bytes = if len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(data as *const u8, len) }
        };
        let mut pending = slot
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        pending
            .entry(destination)
            .or_default()
            .extend_from_slice(bytes);
        Some(())
    }));
    if matches!(outcome, Ok(Some(()))) {
        len
    } else {
        0
    }
}

extern "C" fn result_document_sink_close(user_data: *mut c_void, destination: *const c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if user_data.is_null() || destination.is_null() {
            return;
        }
        let slot = unsafe { &*(user_data as *const ResultDocumentSlot) };
        let Some(destination) = (unsafe { ffi::cstr_to_string(destination) }) else {
            return;
        };
        let bytes = slot
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&destination)
            .unwrap_or_default();
        let serialized = decode_result_document_bytes(&bytes);
        slot.documents
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(destination, serialized);
    }));
}

/// Decodes serialized result-document bytes into the `String` stored in
/// the documents map. The engine transcodes to the declared output
/// encoding; UTF-8 bytes pass through, otherwise the XML declaration's
/// `encoding` label drives a decode (falling back to lossy UTF-8 for
/// undeclared encodings).
fn decode_result_document_bytes(bytes: &[u8]) -> String {
    if let Ok(text) = std::str::from_utf8(bytes) {
        return text.to_string();
    }
    if let Some(label) = declared_encoding(bytes) {
        if let Some(encoding) = encoding_rs::Encoding::for_label(label.as_bytes()) {
            let (decoded, _, _) = encoding.decode(bytes);
            return decoded.into_owned();
        }
    }
    String::from_utf8_lossy(bytes).into_owned()
}

fn declared_encoding(bytes: &[u8]) -> Option<String> {
    if !bytes.starts_with(b"<?xml") {
        return None;
    }
    let end = bytes
        .windows(2)
        .position(|window| window == b"?>")
        .unwrap_or(bytes.len().min(256));
    let declaration = String::from_utf8_lossy(&bytes[..end]);
    let start = declaration.find("encoding")?;
    let rest = declaration[start + "encoding".len()..].trim_start();
    let rest = rest.strip_prefix('=')?.trim_start();
    let quote = rest.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let rest = &rest[quote.len_utf8()..];
    let close = rest.find(quote)?;
    Some(rest[..close].to_string())
}

/// A catch-all output sink registered on a compiled stylesheet for one
/// documents-collecting transform; Drop unregisters it and releases the
/// slot.
struct OutputSinkRegistration {
    xslt: *mut ffi::LeptrisXslt,
    slot: *mut ResultDocumentSlot,
    documents: Arc<Mutex<HashMap<String, String>>>,
    registered: bool,
}

impl OutputSinkRegistration {
    fn register(xslt: *mut ffi::LeptrisXslt) -> std::result::Result<Self, String> {
        let documents = Arc::new(Mutex::new(HashMap::new()));
        let slot = Box::into_raw(Box::new(ResultDocumentSlot {
            documents: Arc::clone(&documents),
            pending: Mutex::new(HashMap::new()),
        }));
        let hooks = ffi::LeptrisXsltOutputSinkHooks {
            struct_size: std::mem::size_of::<ffi::LeptrisXsltOutputSinkHooks>(),
            free_user_data: Some(result_document_slot_free),
            close_destination: Some(result_document_sink_close),
            flags: 0,
        };
        let scheme = CString::new("").expect("empty scheme");
        let status = unsafe {
            ffi::leptris_xslt_register_output_sink_ex(
                xslt,
                scheme.as_ptr(),
                Some(result_document_sink_write),
                slot as *mut c_void,
                &hooks,
            )
        };
        if status != ffi::LEPTRIS_OK {
            unsafe { drop(Box::from_raw(slot)) };
            return Err(format!(
                "engine rejected result-document output-sink registration (status {status})"
            ));
        }
        Ok(OutputSinkRegistration {
            xslt,
            slot,
            documents,
            registered: true,
        })
    }

    fn documents(&self) -> HashMap<String, String> {
        self.documents
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

impl Drop for OutputSinkRegistration {
    fn drop(&mut self) {
        if !self.registered {
            return;
        }
        self.registered = false;
        let scheme = CString::new("").expect("empty scheme");
        let status =
            unsafe { ffi::leptris_xslt_unregister_output_sink(self.xslt, scheme.as_ptr()) };
        if status != ffi::LEPTRIS_OK && !self.slot.is_null() {
            // NOT_FOUND: the engine did not run free_user_data.
            unsafe { drop(Box::from_raw(self.slot)) };
        }
        self.slot = ptr::null_mut();
    }
}

/// A compiled XSLT stylesheet.
pub struct Stylesheet {
    ptr: *mut ffi::LeptrisXslt,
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
        Ok(Stylesheet { ptr })
    }

    /// Compiles a stylesheet from a file path. The file's path is the
    /// default base URI: relative `xsl:include` / `xsl:import` hrefs and
    /// transform-time `document()` calls resolve against the
    /// stylesheet's directory (mirroring moxml-ruby's
    /// `Context#xslt_file`).
    pub fn compile_file(path: &str) -> Result<Stylesheet> {
        let source = std::fs::read_to_string(path)
            .map_err(|e| Error::Xslt(format!("cannot read stylesheet {path}: {e}")))?;
        Stylesheet::compile_source_with_options(&source, &CompileOptions::new(), Some(path))
    }

    /// Compiles a stylesheet with compile options: `xsl:import-schema`
    /// support (inline schemas or a [`SchemaResolver`]), a base URI for
    /// relative `schema-location`, `xsl:include` / `xsl:import` and
    /// `document()` resolution, the XSD 1.1 dialect flag, and an OASIS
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
        Ok(Stylesheet { ptr })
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
    /// The principal result is returned as usual. Capture uses the
    /// engine's native output-sink registry: the engine evaluates AVT
    /// hrefs, merges output properties (unnamed/named `xsl:output`,
    /// instruction attributes), serializes each secondary document
    /// (method xml/text/html, indentation, declaration, cdata sections,
    /// item separator, character maps) and routes it to the sink with no
    /// file writes, including results in imported/included modules. See
    /// `docs/xslt.md`.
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

        let handle = self.ptr;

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
        let result_document_registration = if documents.is_some() {
            match OutputSinkRegistration::register(handle) {
                Ok(registration) => Some(registration),
                Err(message) => {
                    drop(raw);
                    drop(registration);
                    drop(typed_registration);
                    return Err(Error::Xslt(message));
                }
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
            .map(OutputSinkRegistration::documents);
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
