//! Bridge from the moxml arena to a raw libleptris document for
//! engine faces reached through the C API (XSLT, RELAX NG).

#![cfg(not(target_arch = "wasm32"))]

use std::ffi::CString;

use crate::document::{Document, Error, Result, SerializeOptions};
use crate::leptris_ffi as ffi;

pub struct RawDoc {
    pub ptr: *mut ffi::LeptrisDocument,
    _xml: CString,
}

impl Drop for RawDoc {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { ffi::leptris_document_free(self.ptr) };
        }
    }
}

impl RawDoc {
    pub fn from_xml(xml: &str) -> Result<RawDoc> {
        let xml = CString::new(xml).map_err(|_| Error::InvalidContent("NUL in XML".into()))?;
        let mut status: ffi::LeptrisStatus = 0;
        let ptr =
            unsafe { ffi::leptris_parse_string(xml.as_ptr(), xml.as_bytes().len(), &mut status) };
        if ptr.is_null() || status != ffi::LEPTRIS_OK {
            let message = unsafe { ffi::last_error() };
            return Err(Error::Malformed {
                at: 0,
                message: format!("engine parse failed: {message}"),
            });
        }
        Ok(RawDoc { ptr, _xml: xml })
    }

    pub fn from_document(doc: &Document) -> Result<RawDoc> {
        let opts = SerializeOptions {
            xml_declaration: false,
            ..SerializeOptions::default()
        };
        let xml = doc.to_xml_with(&opts)?;
        let raw = RawDoc::from_xml(&xml)?;
        // Carry the arena document's base URI onto the engine document so
        // XML Base / fn:base-uri() / fn:document-uri() (and relative
        // result-document paths) resolve against it.
        if let Some(uri) = doc.base_uri() {
            if let Ok(c_uri) = CString::new(uri) {
                unsafe { ffi::leptris_document_set_uri(raw.ptr, c_uri.as_ptr()) };
            }
        }
        Ok(raw)
    }
}
