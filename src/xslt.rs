//! XSLT stylesheet compilation and transformation, backed by
//! libleptris's XSLT processor.
//!
//! # Extension functions
//!
//! [`Stylesheet::apply_to_string_with_options`] /
//! [`Stylesheet::apply_to_with_options`] take a [`TransformOptions`]
//! carrying top-level parameters and custom
//! [`ExtensionFunction`]s. Functions are registered on the engine
//! document prepared for that one transform and released with it, so a
//! registration never leaks across transforms or documents. See
//! [`crate::extension`] for the callback contract (arity validation,
//! panic containment, error propagation).
//!
//! # Streaming
//!
//! * **Result-tree streaming** is an engine decision: the
//!   `leptris_xslt_apply*` entry points enable it unconditionally for
//!   compiled stylesheets that qualify (`can_stream`), so the result
//!   bytes are emitted incrementally without a caller flag. There is no
//!   public C `allow_stream` option.
//! * **Record-window streaming** is [`RecordStreamer`]: it splits the
//!   source stream at record elements (using moxml's incremental
//!   pipeline), transforms each record fragment with bounded memory and
//!   writes the results to a sink. This mirrors moxml-ruby's
//!   `Moxml::XSLT::RecordStreamer`; it is a moxml-level facility, not a
//!   libleptris C API.
//!
//! # Schema-aware XSLT
//!
//! The current libleptris engine exposes no schema-aware XSLT API.
//! [`capabilities`] reports `schema_aware: false` and
//! [`SchemaAwareStylesheet`] is the typed placeholder: its constructors
//! report unsupported with `Error::Xslt` instead of faking a transform.
//! The contract for when the engine lands the face is documented on
//! [`SchemaAwareStylesheet`].
//!
//! # WebAssembly
//!
//! This module is native-only (`#![cfg(not(target_arch = "wasm32"))]`).
//! The wasm bundle does not export XSLT; `moxml-ts` exposes the API
//! surface and reports the capability as unsupported (see
//! `docs/xslt.md`).

#![cfg(not(target_arch = "wasm32"))]

use std::collections::HashMap;
use std::ffi::CString;
use std::io::{Read, Write};

use crate::document::{Document, Error, Result};
use crate::extension::FunctionRegistration;
use crate::leptris_ffi as ffi;
use crate::native_raw::RawDoc;

pub use crate::extension::{Arity, ExtensionError, ExtensionFunction, ExtensionFunctions};

pub mod stream;
pub use stream::{RecordStreamError, RecordStreamResult, RecordStreamer};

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
    /// Result-tree streaming: the engine emits result bytes
    /// incrementally for stylesheets that qualify. Enabled
    /// unconditionally inside `leptris_xslt_apply*`; there is no caller
    /// flag in the C ABI.
    pub result_streaming: bool,
    /// Record-window streaming through [`RecordStreamer`] (moxml-level,
    /// over the incremental pipeline; not a libleptris C API).
    pub record_window_streaming: bool,
    /// Schema-aware XSLT (XSLT 2.0/3.0 with schema-validated typing).
    /// Not supported by the current engine.
    pub schema_aware: bool,
}

/// Reports the XSLT capabilities served by this build.
pub fn capabilities() -> XsltCapabilities {
    XsltCapabilities {
        transform: true,
        params: true,
        extension_functions: true,
        result_streaming: true,
        record_window_streaming: true,
        schema_aware: false,
    }
}

/// Whether the engine offers schema-aware XSLT. Always `false` until
/// the engine gains the API; see [`SchemaAwareStylesheet`].
pub fn schema_aware_supported() -> bool {
    capabilities().schema_aware
}

/// Typed placeholder for schema-aware XSLT (XSLT 2.0/3.0 with
/// schema-validated input and output).
///
/// libleptris exposes no schema-aware XSLT API today, so every
/// constructor returns `Error::Xslt` declaring the capability
/// unsupported — it never pretends to run a transform or silently
/// drops the schema.
///
/// # Contract once the engine lands schema-aware XSLT
///
/// * [`SchemaAwareStylesheet::compile`] takes an XSD schema (1.0/1.1)
///   plus a stylesheet and returns a compiled handle that serves the
///   same operations as [`Stylesheet`]: apply to string/document,
///   top-level params, extension functions, and record-window
///   streaming.
/// * Schema-validation failures surface as typed `Error`s (never a
///   partially-applied result).
/// * [`capabilities`] flips `schema_aware` to `true` only when that API
///   is present and tested; callers detect the capability through
///   `capabilities().schema_aware` (or [`schema_aware_supported`]).
/// * Until then the error message is stable and names the capability.
#[derive(Debug, Clone)]
pub struct SchemaAwareStylesheet {
    _private: (),
}

impl SchemaAwareStylesheet {
    /// Compiles a schema-aware stylesheet from an XSD schema and a
    /// stylesheet. Reports unsupported with `Error::Xslt` while the
    /// engine has no schema-aware XSLT API.
    pub fn compile(_schema: &str, _stylesheet: &str) -> Result<SchemaAwareStylesheet> {
        Err(schema_aware_unsupported())
    }
}

fn schema_aware_unsupported() -> Error {
    Error::Xslt(
        "schema-aware XSLT is not supported by the current engine \
         (xslt::capabilities().schema_aware is false)"
            .into(),
    )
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

    /// The top-level stylesheet parameters.
    pub fn params(&self) -> &HashMap<String, String> {
        &self.params
    }

    /// The custom extension functions.
    pub fn functions(&self) -> &ExtensionFunctions {
        &self.functions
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
        let policy = crate::document::ParserPolicy {
            allow_doctype: true,
            ..crate::document::ParserPolicy::default()
        };
        if let Err(err) = Document::parse_with(source.as_bytes(), &policy) {
            return Err(Error::Xslt(format!(
                "stylesheet is not well-formed XML: {err}"
            )));
        }
        let cs =
            CString::new(source).map_err(|_| Error::Xslt("NUL in stylesheet source".into()))?;
        let ptr = unsafe { ffi::leptris_xslt_parse(cs.as_ptr(), cs.as_bytes().len()) };
        if ptr.is_null() {
            let message = unsafe { ffi::last_error() };
            return Err(Error::Xslt(message));
        }
        Ok(Stylesheet { ptr })
    }

    /// Compiles a stylesheet from a file path.
    pub fn compile_file(path: &str) -> Result<Stylesheet> {
        let source = std::fs::read_to_string(path)
            .map_err(|e| Error::Xslt(format!("cannot read stylesheet {path}: {e}")))?;
        Stylesheet::compile(&source)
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
        self.apply_to_string_inner(doc, params, &ExtensionFunctions::default())
    }

    /// Transforms `doc` with top-level parameters and custom extension
    /// functions (registered for this transform only).
    pub fn apply_to_string_with_options(
        &self,
        doc: &Document,
        options: &TransformOptions,
    ) -> Result<String> {
        self.apply_to_string_inner(doc, options.params(), options.functions())
    }

    /// Transforms `doc` with custom extension functions (no top-level
    /// parameters). The functions are registered for this transform
    /// only.
    pub fn apply_to_string_with_functions(
        &self,
        doc: &Document,
        functions: &ExtensionFunctions,
    ) -> Result<String> {
        self.apply_to_string_inner(doc, &HashMap::new(), functions)
    }

    /// Transforms `doc` and parses the result into a Document.
    /// Non-XML output methods raise `Error::Xslt`.
    pub fn apply_to(&self, doc: &Document) -> Result<Document> {
        self.apply_to_with_options(doc, &TransformOptions::default())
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
    ) -> Result<String> {
        let raw = RawDoc::from_document(doc)?;
        let registration = if functions.is_empty() {
            None
        } else {
            Some(
                FunctionRegistration::register(raw.ptr, functions)
                    .map_err(|err| Error::Xslt(err.to_string()))?,
            )
        };
        let output = if params.is_empty() {
            unsafe { ffi::leptris_xslt_apply_string(self.ptr, raw.ptr) }
        } else {
            let pairs = quote_params(params);
            let c_names: Vec<CString> = pairs
                .iter()
                .map(|(n, _)| {
                    CString::new(n.as_str())
                        .map_err(|_| Error::Xslt("NUL in parameter name".into()))
                })
                .collect::<Result<Vec<_>>>()?;
            let c_values: Vec<CString> = pairs
                .iter()
                .map(|(_, v)| {
                    CString::new(v.as_str())
                        .map_err(|_| Error::Xslt("NUL in parameter value".into()))
                })
                .collect::<Result<Vec<_>>>()?;
            let mut flat: Vec<*const std::os::raw::c_char> = Vec::new();
            for (n, v) in c_names.iter().zip(c_values.iter()) {
                flat.push(n.as_ptr());
                flat.push(v.as_ptr());
            }
            unsafe {
                ffi::leptris_xslt_apply_string_params(
                    self.ptr,
                    raw.ptr,
                    flat.as_ptr(),
                    params.len(),
                )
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
        // The engine document owns the extension-function entries that
        // point at the callback slots: release the document first.
        drop(raw);
        drop(registration);
        if output.is_null() {
            let message = callback_error
                .or(engine_error)
                .unwrap_or_else(|| unsafe { ffi::last_error() });
            return Err(Error::Xslt(message));
        }
        let result = unsafe { ffi::cstr_to_string(output) }.unwrap_or_default();
        unsafe { ffi::leptris_free_string(output) };
        Ok(result)
    }
}

fn parse_result_document(output: String) -> Result<Document> {
    Document::parse(output.as_bytes()).map_err(|_| {
        Error::Xslt("transform output is not XML (output method text?); use apply_to_string".into())
    })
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
        assert!(!caps.schema_aware);
        assert!(!schema_aware_supported());
    }

    #[test]
    fn schema_aware_placeholder_reports_unsupported() {
        let err = SchemaAwareStylesheet::compile("<xs:schema/>", VALID).unwrap_err();
        assert!(matches!(err, Error::Xslt(_)), "{err}");
        let text = err.to_string();
        assert!(text.contains("schema-aware XSLT"), "{text}");
        assert!(text.contains("not supported"), "{text}");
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
