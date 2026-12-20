//! HTML processing-model face (moxml-rs#37).
//!
//! Backed by leptris-rs's HTML lanes: [`Document::parse_html`] is the
//! WHATWG-conformant engine and [`Document::parse_html4`] the
//! libxml2/Nokogiri compatibility lane. The parsed tree is the same
//! harmonized moxml arena as XML — `element_rows`, node handles and
//! canonicalization work unchanged — and [`Document::to_html`]
//! serializes any arena document through the leptris HTML method (void
//! elements unclosed, raw `script`/`style` text, no XML declaration).
//!
//! Available with the `leptris-engine` feature (requires libleptris at
//! link time).

use super::leptris_engine;
use super::{Document, Result};

/// The HTML parse lane.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum HtmlParseMode {
    /// The WHATWG-conformant HTML engine (`leptris::Document::parse_html`).
    #[default]
    Whatwg,
    /// The libxml2/Nokogiri compatibility lane (`leptris::Document::parse_html4`).
    Html4,
}

/// Options for [`Document::parse_html_with`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HtmlParseOptions {
    /// The parse lane; defaults to [`HtmlParseMode::Whatwg`].
    pub mode: HtmlParseMode,
}

/// Options for [`Document::to_html_with`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HtmlSerializeOptions {
    /// Indent block layout by this many spaces per level; `None` uses
    /// the engine's default layout.
    pub indent: Option<usize>,
}

impl Document {
    /// Parses HTML through the WHATWG-conformant leptris lane.
    ///
    /// Malformed input degrades to text instead of failing (the HTML
    /// tolerant-parse contract); the document always carries the
    /// `<html><head/><body>` shape.
    pub fn parse_html(html: &[u8]) -> Result<Document> {
        Document::parse_html_with(html, &HtmlParseOptions::default())
    }

    /// Parses HTML through the libxml2/Nokogiri compatibility lane.
    pub fn parse_html4(html: &[u8]) -> Result<Document> {
        Document::parse_html_with(
            html,
            &HtmlParseOptions {
                mode: HtmlParseMode::Html4,
            },
        )
    }

    /// Parses HTML under explicit options.
    pub fn parse_html_with(html: &[u8], opts: &HtmlParseOptions) -> Result<Document> {
        leptris_engine::parse_html(html, opts)
    }

    /// Serializes with the HTML method: void elements unclosed
    /// (`<br>`), raw text (`script`/`style`) verbatim, no XML
    /// declaration.
    pub fn to_html(&self) -> Result<String> {
        self.to_html_with(&HtmlSerializeOptions::default())
    }

    /// HTML-method serialization with explicit options.
    pub fn to_html_with(&self, opts: &HtmlSerializeOptions) -> Result<String> {
        leptris_engine::serialize_html(self, opts)
    }
}
