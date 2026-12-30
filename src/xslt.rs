//! XSLT stylesheet compilation and transformation, backed by
//! libleptris's XSLT processor.

#![cfg(not(target_arch = "wasm32"))]

use std::collections::HashMap;
use std::ffi::CString;

use crate::document::{Document, Error, Result};
use crate::leptris_ffi as ffi;
use crate::native_raw::RawDoc;

/// Whether the XSLT engine is available.
pub fn supported() -> bool {
    true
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
        self.apply_to_string_with_params(doc, &HashMap::new())
    }

    /// Transforms `doc` with top-level stylesheet parameters.
    pub fn apply_to_string_with_params(
        &self,
        doc: &Document,
        params: &HashMap<String, String>,
    ) -> Result<String> {
        let raw = RawDoc::from_document(doc)?;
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
        if output.is_null() {
            let message = unsafe { ffi::last_error() };
            return Err(Error::Xslt(message));
        }
        let result = unsafe { ffi::cstr_to_string(output) }.unwrap_or_default();
        unsafe { ffi::leptris_free_string(output) };
        Ok(result)
    }

    /// Transforms `doc` and parses the result into a Document.
    /// Non-XML output methods raise `Error::Xslt`.
    pub fn apply_to(&self, doc: &Document) -> Result<Document> {
        self.apply_to_with_params(doc, &HashMap::new())
    }

    pub fn apply_to_with_params(
        &self,
        doc: &Document,
        params: &HashMap<String, String>,
    ) -> Result<Document> {
        let output = self.apply_to_string_with_params(doc, params)?;
        Document::parse(output.as_bytes()).map_err(|_| {
            Error::Xslt(
                "transform output is not XML (output method text?); use apply_to_string".into(),
            )
        })
    }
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
}
