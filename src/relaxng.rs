//! RELAX NG validation, backed by libleptris's RNG engine.

#![cfg(not(target_arch = "wasm32"))]

use std::ffi::CString;

use crate::document::{Document, Error, Result};
use crate::leptris_ffi as ffi;
use crate::native_raw::RawDoc;

/// Whether the RELAX NG engine is available.
pub fn supported() -> bool {
    true
}

/// One RELAX NG validation error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelaxNgError {
    pub line: i32,
    pub column: i32,
    pub message: String,
}

impl RelaxNgError {
    /// Nokogiri-shaped `line:column: error: message`.
    pub fn formatted(&self) -> String {
        if self.line > 0 {
            format!("{}:{}: error: {}", self.line, self.column, self.message)
        } else {
            self.message.clone()
        }
    }
}

/// A compiled RELAX NG schema.
pub struct Schema {
    ptr: *mut ffi::LeptrisRelaxNg,
}

impl std::fmt::Debug for Schema {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RelaxNgSchema")
    }
}

impl Drop for Schema {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { ffi::leptris_rng_free(self.ptr) };
        }
    }
}

impl Schema {
    /// Compiles a RELAX NG schema (XML syntax).
    pub fn compile(schema: &str) -> Result<Schema> {
        let cs = CString::new(schema).map_err(|_| Error::RelaxNg("NUL in schema source".into()))?;
        let mut status: ffi::LeptrisStatus = 0;
        let ptr = unsafe { ffi::leptris_rng_parse(cs.as_ptr(), cs.as_bytes().len(), &mut status) };
        if ptr.is_null() || status != ffi::LEPTRIS_OK {
            let message = if ptr.is_null() {
                unsafe { ffi::last_error() }
            } else {
                unsafe { ffi::cstr_to_string(ffi::leptris_rng_error(ptr)) }
                    .unwrap_or_else(|| "RELAX NG schema compile failed".into())
            };
            if !ptr.is_null() {
                unsafe { ffi::leptris_rng_free(ptr) };
            }
            return Err(Error::RelaxNg(message));
        }
        Ok(Schema { ptr })
    }

    /// Compiles a RELAX NG schema from a file path (relative includes
    /// resolve against the file's directory).
    pub fn compile_file(path: &str) -> Result<Schema> {
        let cs = CString::new(path).map_err(|_| Error::RelaxNg("NUL in schema path".into()))?;
        let mut status: ffi::LeptrisStatus = 0;
        let ptr = unsafe { ffi::leptris_rng_parse_file(cs.as_ptr(), &mut status) };
        if ptr.is_null() || status != ffi::LEPTRIS_OK {
            let message = if ptr.is_null() {
                unsafe { ffi::last_error() }
            } else {
                let message = unsafe { ffi::cstr_to_string(ffi::leptris_rng_error(ptr)) }
                    .unwrap_or_else(|| "RELAX NG schema compile failed".into());
                unsafe { ffi::leptris_rng_free(ptr) };
                message
            };
            return Err(Error::RelaxNg(message));
        }
        Ok(Schema { ptr })
    }

    /// Validates a document and returns structured errors (empty =
    /// valid).
    pub fn validate_errors(&self, doc: &Document) -> Result<Vec<RelaxNgError>> {
        let raw = RawDoc::from_document(doc)?;
        let result = unsafe { ffi::leptris_rng_validate(self.ptr, raw.ptr) };
        if result == 1 {
            return Ok(Vec::new());
        }
        let count = unsafe { ffi::leptris_rng_error_count(self.ptr) };
        let mut errors = Vec::new();
        for i in 0..count {
            let message =
                unsafe { ffi::cstr_to_string(ffi::leptris_rng_error_message(self.ptr, i)) }
                    .unwrap_or_default();
            let line = unsafe { ffi::leptris_rng_error_line(self.ptr, i) };
            let column = unsafe { ffi::leptris_rng_error_column(self.ptr, i) };
            errors.push(RelaxNgError {
                line,
                column,
                message,
            });
        }
        if errors.is_empty() {
            let message = unsafe { ffi::cstr_to_string(ffi::leptris_rng_error(self.ptr)) }
                .unwrap_or_else(|| "RELAX NG validation failed".into());
            errors.push(RelaxNgError {
                line: 0,
                column: 0,
                message,
            });
        }
        Ok(errors)
    }

    /// Whether `doc` is valid against this schema.
    pub fn valid(&self, doc: &Document) -> Result<bool> {
        Ok(self.validate_errors(doc)?.is_empty())
    }

    /// Nokogiri-shaped validation error strings.
    pub fn validate(&self, doc: &Document) -> Result<Vec<String>> {
        Ok(self
            .validate_errors(doc)?
            .into_iter()
            .map(|e| e.formatted())
            .collect())
    }

    /// Parses XML and validates it.
    pub fn validate_xml(&self, xml: &[u8]) -> Result<Vec<RelaxNgError>> {
        let doc = Document::parse(xml)?;
        self.validate_errors(&doc)
    }

    /// Parses XML and answers whether it is valid.
    pub fn valid_xml(&self, xml: &[u8]) -> Result<bool> {
        self.validate_xml(xml).map(|e| e.is_empty())
    }
}
