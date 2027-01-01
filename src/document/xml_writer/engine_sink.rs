//! Engine-backed streaming XML writer (leptris crate 1.10.41+ /
//! leptris-rs#215 `leptris::XmlWriter`).
//!
//! Compiled only when `MOXML_LEPTRIS_XML_WRITER=1` is set at build time
//! (build.rs emits `cfg(moxml_leptris_xml_writer)`) and the resolved
//! `leptris` dependency exposes `leptris::XmlWriter` (crate >= 1.10.41,
//! engine v1.10.38+). The pure-Rust Reference backend remains the default
//! and the fallback for every other option combination.

use std::io;

use leptris::{XmlWriter as LeptrisXmlWriter, XmlWriterOptions as LeptrisXmlWriterOptions};

use super::{effective_line_ending, XmlWriteError, XmlWriteResult, XmlWriterOptions};
use crate::document::{Error, LineEnding};

fn map_error(error: leptris::Error) -> XmlWriteError {
    match error {
        leptris::Error::Io => XmlWriteError::Io(io::Error::other("leptris XML writer sink failed")),
        other => XmlWriteError::Xml(Error::Engine(format!("leptris XML writer: {other}"))),
    }
}

fn engine_options(options: &XmlWriterOptions) -> XmlWriteResult<LeptrisXmlWriterOptions> {
    let indent = match options.options.indent {
        None => 0,
        Some(indent) => i32::try_from(indent)
            .map_err(|_| Error::InvalidContent("indent does not fit the engine range".into()))?,
    };
    let indent_unit = match &options.indent_unit {
        Some(unit) => Some(unit.clone()),
        None => options
            .options
            .indent_text
            .as_deref()
            .map(|unit| unit.repeat(options.options.indent.unwrap_or(0))),
    };
    let line_ending = match effective_line_ending(options)? {
        LineEnding::Lf => None,
        LineEnding::CrLf => Some("\r\n".to_string()),
    };
    Ok(LeptrisXmlWriterOptions {
        options: leptris::SerializeOptions {
            indent,
            xml_declaration: options.options.xml_declaration,
            expand_empty: options.options.expand_empty,
            html_method: leptris::HtmlMethod::DocumentDefault,
            indent_html: false,
        },
        encoding: options.encoding.clone(),
        xml_version: options.xml_version.clone(),
        standalone: options.standalone,
        indent_unit,
        line_ending,
        bom: options.bom,
    })
}

pub(super) struct EngineWriter<W: io::Write> {
    inner: LeptrisXmlWriter<W>,
    pretty: bool,
    xml_declaration: bool,
}

impl<W: io::Write> EngineWriter<W> {
    pub(super) fn new(sink: W, options: &XmlWriterOptions) -> XmlWriteResult<EngineWriter<W>> {
        let engine_options = engine_options(options)?;
        let pretty = options.options.indent.is_some_and(|indent| indent > 0);
        let xml_declaration = options.options.xml_declaration;
        let inner = LeptrisXmlWriter::new(sink, &engine_options).map_err(map_error)?;
        Ok(EngineWriter {
            inner,
            pretty,
            xml_declaration,
        })
    }

    pub(super) fn start_document(&mut self) -> XmlWriteResult<()> {
        self.inner.start_document().map_err(map_error)?;
        // The engine only appends a newline after the declaration in
        // pretty mode; the committed moxml contract always emits one.
        if self.xml_declaration && !self.pretty {
            self.inner.raw(b"\n").map_err(map_error)?;
        }
        Ok(())
    }

    pub(super) fn declaration(&mut self) -> XmlWriteResult<()> {
        self.inner.declaration().map_err(map_error)?;
        if !self.pretty {
            self.inner.raw(b"\n").map_err(map_error)?;
        }
        Ok(())
    }

    pub(super) fn doctype_raw(&mut self, raw: &str) -> XmlWriteResult<()> {
        self.inner.raw(raw.as_bytes()).map_err(map_error)?;
        self.inner.raw(b"\n").map_err(map_error)
    }

    pub(super) fn raw_bytes(&mut self, bytes: &[u8]) -> XmlWriteResult<()> {
        self.inner.raw(bytes).map_err(map_error)
    }

    pub(super) fn start_element_flags(
        &mut self,
        prefix: Option<&str>,
        local: &str,
        mixed: u32,
    ) -> XmlWriteResult<()> {
        self.inner
            .start_element_flags(prefix, local, mixed)
            .map_err(map_error)
    }

    pub(super) fn empty_element(
        &mut self,
        prefix: Option<&str>,
        local: &str,
    ) -> XmlWriteResult<()> {
        self.inner.empty_element(prefix, local).map_err(map_error)
    }

    pub(super) fn end_element(&mut self) -> XmlWriteResult<()> {
        self.inner.end_element().map_err(map_error)
    }

    pub(super) fn ns_decl(&mut self, prefix: Option<&str>, uri: &str) -> XmlWriteResult<()> {
        self.inner.ns_decl(prefix, uri).map_err(map_error)
    }

    pub(super) fn attribute(&mut self, name: &str, value: &str) -> XmlWriteResult<()> {
        self.inner.attribute(name, value).map_err(map_error)
    }

    pub(super) fn text_bytes(&mut self, bytes: &[u8]) -> XmlWriteResult<()> {
        self.inner.text_bytes(bytes).map_err(map_error)
    }

    pub(super) fn cdata(&mut self, data: &str) -> XmlWriteResult<()> {
        self.inner.cdata(data).map_err(map_error)
    }

    pub(super) fn comment(&mut self, data: &str) -> XmlWriteResult<()> {
        self.inner.comment(data).map_err(map_error)
    }

    pub(super) fn pi(&mut self, target: &str, data: Option<&str>) -> XmlWriteResult<()> {
        self.inner.pi(target, data).map_err(map_error)
    }

    pub(super) fn entity_reference(&mut self, name: &str) -> XmlWriteResult<()> {
        self.inner.raw(b"&").map_err(map_error)?;
        self.inner.raw(name.as_bytes()).map_err(map_error)?;
        self.inner.raw(b";").map_err(map_error)
    }

    pub(super) fn flush(&mut self) -> XmlWriteResult<()> {
        self.inner.flush().map_err(map_error)
    }

    pub(super) fn finish(self) -> XmlWriteResult<W> {
        let mut sink = self.inner.finish().map_err(map_error)?;
        // The engine writer pushes its buffer to the sink but does not call
        // `io::Write::flush`; do it here so `finish` has the same guarantee
        // as the Reference backend.
        sink.flush().map_err(XmlWriteError::Io)?;
        Ok(sink)
    }
}
