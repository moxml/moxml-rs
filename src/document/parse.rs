//! Reference XML 1.0 reader with namespace resolution and the parser
//! policy. Iterative (no recursion on nesting) so depth is a policy
//! number, not a stack-overflow risk.

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::rc::Rc;
use std::sync::Arc;

use super::dtd::{self, DtdFailure, DtdState};
use super::error::{Error, Result};
use super::{
    is_name_char, is_name_start, is_xml_11_char, is_xml_11_literal_char, is_xml_char, valid_name,
    Attribute, AttributeWhitespace, Declaration, Doctype, Document, ElementData, ElementSource,
    EntityMode, Node, NodeId, ParseConfig, ParseDiagnostic, ParserPolicy, QName,
    ReferenceDecodingOptions, SourceSpan, TextReferenceRecovery, XMLNS_NS, XML_NS,
};
use crate::catalog::{Preprocessor, Resolver};

const MAX_ENTITY_NESTING: usize = 16;

pub(super) fn parse(xml: &[u8], policy: &ParserPolicy) -> Result<Document> {
    parse_with_text_recovery(xml, policy, TextReferenceRecovery::Strict)
}

pub(super) fn parse_with_text_recovery(
    xml: &[u8],
    policy: &ParserPolicy,
    recovery: TextReferenceRecovery,
) -> Result<Document> {
    parse_with_decoding_options(
        xml,
        policy,
        ReferenceDecodingOptions {
            text_references: recovery,
            ..ReferenceDecodingOptions::default()
        },
    )
}

pub(super) fn parse_with_decoding_options(
    xml: &[u8],
    policy: &ParserPolicy,
    decoding: ReferenceDecodingOptions,
) -> Result<Document> {
    let config = ParseConfig::from_policy(policy);
    parse_inner(xml, policy, decoding, &config)
}

/// Parses with the full parse configuration (base URI, recovery,
/// entity mode, custom entities, huge mode).
pub(super) fn parse_with_config(xml: &[u8], config: &ParseConfig) -> Result<Document> {
    parse_with_config_at_depth(xml, config, 0, Rc::new(Cell::new(0)))
}

fn parse_with_config_at_depth(
    xml: &[u8],
    config: &ParseConfig,
    fragment_depth: usize,
    expansion_budget: Rc<Cell<usize>>,
) -> Result<Document> {
    let policy = config.to_policy();
    // Catalog-driven external DTD/entity resolution runs before the
    // parser only on the top-level document, only when DOCTYPE is
    // allowed, and never under the untrusted-document profile. The safe
    // default (`allow_doctype = false`) therefore rejects a DOCTYPE
    // before anything could be fetched.
    let preprocessed: Option<Vec<u8>> =
        if fragment_depth == 0 && config.allow_doctype && config.resolve_external_requested() {
            let resolver = config
                .catalog
                .clone()
                .unwrap_or_else(|| Resolver::with_catalogs(Vec::<String>::new()));
            // A resolver built under a parse policy (the untrusted-document
            // posture) keeps catalogs and external resolution inert.
            if resolver.disabled() {
                None
            } else {
                let decoded = decode_xml_bytes(xml)?;
                let processed = Preprocessor::new(resolver)
                    .process(decoded.as_ref(), config.base_uri.as_deref())?;
                if processed != decoded.as_ref() {
                    let source = rewrite_declared_encoding_utf8(&processed);
                    Some(source.into_bytes())
                } else {
                    None
                }
            }
        } else {
            None
        };
    let input = preprocessed.as_deref().unwrap_or(xml);
    #[cfg_attr(target_arch = "wasm32", allow(unused_mut))]
    let mut doc = parse_inner_with_context(
        input,
        &policy,
        ReferenceDecodingOptions::default(),
        config,
        fragment_depth,
        expansion_budget,
    )?;
    if fragment_depth == 0 && config.xinclude && !config.untrusted_profile {
        #[cfg(not(target_arch = "wasm32"))]
        {
            use crate::xinclude::{self, XIncludeOptions};
            let mut options = XIncludeOptions::new();
            if let Some(resolver) = &config.catalog {
                options = options.with_resolver(resolver.clone());
            }
            if let Some(base_uri) = &config.base_uri {
                options = options.with_base_uri(base_uri.clone());
            }
            xinclude::process_with_options(&mut doc, &options)
                .map_err(|error| Error::XInclude(error.to_string()))?;
        }
    }
    Ok(doc)
}

/// Rewrites the XML declaration's `encoding` to UTF-8 when the
/// preprocessor has produced new text from a decoded source: the
/// preprocessed bytes are UTF-8 even when the input declared another
/// encoding.
fn rewrite_declared_encoding_utf8(source: &str) -> String {
    let bom_len = if source.starts_with('\u{feff}') {
        '\u{feff}'.len_utf8()
    } else {
        0
    };
    let rest = &source[bom_len..];
    if !rest.starts_with("<?xml") {
        return source.to_string();
    }
    let Some(end_index) = rest.find("?>") else {
        return source.to_string();
    };
    let declaration = &rest[..end_index];
    let Some(encoding_index) = declaration.find("encoding") else {
        return source.to_string();
    };
    let mut cursor = encoding_index + "encoding".len();
    let bytes = declaration.as_bytes();
    while cursor < bytes.len() && matches!(bytes[cursor], b' ' | b'\t' | b'\r' | b'\n') {
        cursor += 1;
    }
    if bytes.get(cursor) != Some(&b'=') {
        return source.to_string();
    }
    cursor += 1;
    while cursor < bytes.len() && matches!(bytes[cursor], b' ' | b'\t' | b'\r' | b'\n') {
        cursor += 1;
    }
    let Some(&quote) = bytes.get(cursor) else {
        return source.to_string();
    };
    if quote != b'"' && quote != b'\'' {
        return source.to_string();
    }
    let value_start = cursor + 1;
    let Some(close_rel) = declaration[value_start..].find(quote as char) else {
        return source.to_string();
    };
    let value_end = value_start + close_rel;
    if &declaration[value_start..value_end] == "UTF-8" {
        return source.to_string();
    }
    let mut rewritten = String::with_capacity(source.len());
    rewritten.push_str(&source[..bom_len]);
    rewritten.push_str(&rest[..value_start]);
    rewritten.push_str("UTF-8");
    rewritten.push_str(&rest[value_end..]);
    rewritten
}

/// Decodes an XML entity byte stream to UTF-8: BOM/sniffed UTF-16,
/// declared ISO-8859-1 / Windows-1252 / US-ASCII, and plain UTF-8.
/// Unknown or unavailable encodings stay `Error::Encoding`.
fn decode_xml_bytes(xml: &[u8]) -> Result<Cow<'_, str>> {
    if xml.starts_with(&[0xFF, 0xFE]) {
        return decode_utf16(&xml[2..], true).map(Cow::Owned);
    }
    if xml.starts_with(&[0xFE, 0xFF]) {
        return decode_utf16(&xml[2..], false).map(Cow::Owned);
    }
    if xml.starts_with(&[0x3C, 0x00, 0x3F, 0x00]) {
        return decode_utf16(xml, true).map(Cow::Owned);
    }
    if xml.starts_with(&[0x00, 0x3C, 0x00, 0x3F]) {
        return decode_utf16(xml, false).map(Cow::Owned);
    }
    let encoding = sniff_declared_encoding(xml)
        .unwrap_or_default()
        .to_ascii_lowercase();
    // Stateful/ASCII-range encodings must be decoded before the UTF-8
    // fast path: an ISO-2022-JP stream is valid UTF-8 bytes containing
    // ESC designators that XML would otherwise reject.
    match encoding.as_str() {
        "iso-8859-1" | "latin1" | "latin-1" => return Ok(Cow::Owned(decode_latin1(xml))),
        "windows-1252" | "cp1252" => return Ok(Cow::Owned(decode_windows_1252(xml))),
        "us-ascii" | "ascii" => {
            return if !xml.is_ascii() {
                Err(Error::Encoding)
            } else {
                std::str::from_utf8(xml)
                    .map(Cow::Borrowed)
                    .map_err(|_| Error::Encoding)
            };
        }
        "shift_jis" | "shift-jis" | "sjis" | "x-sjis" | "ms_kanji" | "windows-31j" => {
            return decode_with_encoding(xml, encoding_rs::SHIFT_JIS);
        }
        "euc-jp" | "euc_jp" | "x-euc-jp" => {
            return decode_with_encoding(xml, encoding_rs::EUC_JP);
        }
        "iso-2022-jp" | "csiso2022jp" => {
            return decode_with_encoding(xml, encoding_rs::ISO_2022_JP);
        }
        "" | "utf-8" | "utf8" => {}
        _ => return Err(Error::Encoding),
    }
    if let Ok(text) = std::str::from_utf8(xml) {
        return Ok(Cow::Borrowed(text));
    }
    Err(Error::Encoding)
}

fn decode_with_encoding(
    xml: &[u8],
    encoding: &'static encoding_rs::Encoding,
) -> Result<Cow<'static, str>> {
    let (text, _, had_errors) = encoding.decode(xml);
    if had_errors {
        return Err(Error::Encoding);
    }
    Ok(Cow::Owned(text.into_owned()))
}

/// Finds the `encoding` pseudo-attribute value in an ASCII-compatible
/// XML declaration at the start of the entity.
fn sniff_declared_encoding(xml: &[u8]) -> Option<String> {
    let mut pos = 0;
    if xml.starts_with(&[0xEF, 0xBB, 0xBF]) {
        pos = 3;
    }
    let head = xml.get(pos..xml.len().min(pos + 256))?;
    if !head.starts_with(b"<?xml") {
        return None;
    }
    let lower: Vec<u8> = head.iter().map(|b| b.to_ascii_lowercase()).collect();
    let end = lower.windows(2).position(|w| w == b"?>")?;
    let decl = &lower[..end];
    let mut i = 0;
    while i + 8 <= decl.len() {
        if &decl[i..i + 8] == b"encoding" {
            let mut j = i + 8;
            while j < decl.len() && decl[j].is_ascii_whitespace() {
                j += 1;
            }
            if j >= decl.len() || decl[j] != b'=' {
                i += 8;
                continue;
            }
            j += 1;
            while j < decl.len() && decl[j].is_ascii_whitespace() {
                j += 1;
            }
            let quote = *decl.get(j)?;
            if quote != b'"' && quote != b'\'' {
                return None;
            }
            j += 1;
            let start = j;
            while j < decl.len() && decl[j] != quote {
                j += 1;
            }
            if j >= decl.len() {
                return None;
            }
            return String::from_utf8(head.get(start..j)?.to_vec()).ok();
        }
        i += 1;
    }
    None
}

fn decode_utf16(bytes: &[u8], little_endian: bool) -> Result<String> {
    if bytes.is_empty() {
        return Err(Error::Encoding);
    }
    if !bytes.len().is_multiple_of(2) {
        return Err(Error::Encoding);
    }
    let units = bytes.chunks_exact(2).map(|pair| {
        if little_endian {
            u16::from_le_bytes([pair[0], pair[1]])
        } else {
            u16::from_be_bytes([pair[0], pair[1]])
        }
    });
    let mut out = String::with_capacity(bytes.len() / 2);
    let mut iter = units;
    while let Some(unit) = iter.next() {
        if (0xD800..=0xDBFF).contains(&unit) {
            let Some(low) = iter.next() else {
                return Err(Error::Encoding);
            };
            if !(0xDC00..=0xDFFF).contains(&low) {
                return Err(Error::Encoding);
            }
            let scalar = 0x10000 + (((unit as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
            let Some(ch) = char::from_u32(scalar) else {
                return Err(Error::Encoding);
            };
            out.push(ch);
        } else if (0xDC00..=0xDFFF).contains(&unit) {
            return Err(Error::Encoding);
        } else {
            let Some(ch) = char::from_u32(unit as u32) else {
                return Err(Error::Encoding);
            };
            out.push(ch);
        }
    }
    Ok(out)
}

fn decode_latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| char::from(b)).collect()
}

fn decode_windows_1252(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| match b {
            0x80 => '\u{20AC}',
            0x82 => '\u{201A}',
            0x83 => '\u{0192}',
            0x84 => '\u{201E}',
            0x85 => '\u{2026}',
            0x86 => '\u{2020}',
            0x87 => '\u{2021}',
            0x88 => '\u{02C6}',
            0x89 => '\u{2030}',
            0x8A => '\u{0160}',
            0x8B => '\u{2039}',
            0x8C => '\u{0152}',
            0x8E => '\u{017D}',
            0x91 => '\u{2018}',
            0x92 => '\u{2019}',
            0x93 => '\u{201C}',
            0x94 => '\u{201D}',
            0x95 => '\u{2022}',
            0x96 => '\u{2013}',
            0x97 => '\u{2014}',
            0x98 => '\u{02DC}',
            0x99 => '\u{2122}',
            0x9A => '\u{0161}',
            0x9B => '\u{203A}',
            0x9C => '\u{0153}',
            0x9E => '\u{017E}',
            0x9F => '\u{0178}',
            other => char::from(other),
        })
        .collect()
}

fn valid_encoding_name(s: &str) -> bool {
    let mut it = s.chars();
    match it.next() {
        Some(c) if c.is_ascii_alphabetic() => {}
        _ => return false,
    }
    it.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn parse_inner(
    xml: &[u8],
    policy: &ParserPolicy,
    decoding: ReferenceDecodingOptions,
    config: &ParseConfig,
) -> Result<Document> {
    parse_inner_with_context(xml, policy, decoding, config, 0, Rc::new(Cell::new(0)))
}

fn parse_inner_with_context(
    xml: &[u8],
    policy: &ParserPolicy,
    decoding: ReferenceDecodingOptions,
    config: &ParseConfig,
    fragment_depth: usize,
    expansion_budget: Rc<Cell<usize>>,
) -> Result<Document> {
    let decoded = decode_xml_bytes(xml)?;
    let (src, base) = match decoded.strip_prefix('\u{feff}') {
        Some(rest) => (rest, '\u{feff}'.len_utf8()),
        None => (decoded.as_ref(), 0),
    };
    let mut p = Parser {
        src,
        base,
        pos: 0,
        policy,
        decoding,
        config,
        entities: config.entities.clone(),
        external_entities: HashSet::new(),
        unparsed_entities: HashSet::new(),
        external_parameter_entity_declared: false,
        attr_types: HashMap::new(),
        version_11: false,
        expanded: expansion_budget,
        fragment_depth,
        nodes: Vec::new(),
        scope: HashMap::new(),
        declaration: None,
        doctype: None,
        diagnostics: Vec::new(),
    };
    match p.document() {
        Ok(mut doc) => {
            doc.sync_parents();
            Ok(doc)
        }
        Err(err) => {
            if config.strict {
                return Err(err);
            }
            let mut doc = Document::with_root(QName::local("document"))?;
            doc.base_uri = config.base_uri.clone();
            let at = match &err {
                Error::Malformed { at, .. } => Some(*at),
                _ => None,
            };
            let (line, column) = match at {
                Some(at) => {
                    let (line, column) = super::line_column(xml, at);
                    (Some(line), Some(column))
                }
                None => (None, None),
            };
            doc.diagnostics.push(ParseDiagnostic {
                kind: "error".into(),
                message: err.to_string(),
                at: at.unwrap_or(0),
                line,
                column,
            });
            Ok(doc)
        }
    }
}

struct Parser<'a> {
    src: &'a str,
    /// Byte offset of `src` in the original input (3 when a BOM was stripped).
    base: usize,
    pos: usize,
    policy: &'a ParserPolicy,
    decoding: ReferenceDecodingOptions,
    config: &'a ParseConfig,
    entities: HashMap<String, String>,
    external_entities: HashSet<String>,
    unparsed_entities: HashSet<String>,
    external_parameter_entity_declared: bool,
    attr_types: HashMap<String, HashMap<String, bool>>,
    version_11: bool,
    /// Entity-expansion byte budget shared by nested markup-fragment
    /// parses (entity replacement text containing markup).
    expanded: Rc<Cell<usize>>,
    /// Nesting depth of markup-fragment parses; bounded by
    /// [`MAX_ENTITY_NESTING`] so recursive entities fail with
    /// [`Error::EntityLimit`] instead of overflowing the stack.
    fragment_depth: usize,
    nodes: Vec<Node>,
    /// In-scope namespace bindings: prefix -> stack of URIs (innermost last).
    scope: HashMap<Option<String>, Vec<Arc<str>>>,
    declaration: Option<Declaration>,
    doctype: Option<Doctype>,
    diagnostics: Vec<ParseDiagnostic>,
}

impl<'a> Parser<'a> {
    fn err<T>(&self, message: &str) -> Result<T> {
        Err(Error::Malformed {
            at: self.pos + self.base,
            message: message.into(),
        })
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    /// Charges `bytes` against the entity-expansion budget shared by
    /// nested markup-fragment parses (entity replacement text that
    /// contains markup is parsed by a nested `parse_inner`).
    fn charge_expansion(&self, bytes: usize) -> Result<()> {
        let next = self.expanded.get().saturating_add(bytes);
        self.expanded.set(next);
        if next > self.policy.max_entity_expansion {
            return Err(Error::EntityLimit);
        }
        Ok(())
    }

    fn starts(&self, s: &str) -> bool {
        self.rest().starts_with(s)
    }

    fn eat(&mut self, s: &str) -> bool {
        if self.starts(s) {
            self.pos += s.len();
            true
        } else {
            false
        }
    }

    fn skip_ws(&mut self) -> bool {
        let before = self.pos;
        while let Some(c) = self.rest().chars().next() {
            let xml_ws = matches!(c, ' ' | '\t' | '\r' | '\n');
            let xml11_ws = self.version_11 && matches!(c, '\u{85}' | '\u{2028}');
            if xml_ws || xml11_ws {
                self.pos += c.len_utf8();
            } else {
                break;
            }
        }
        self.pos > before
    }

    fn take_until(&mut self, end: &str) -> Result<&'a str> {
        match self.rest().find(end) {
            Some(i) => {
                let s = &self.rest()[..i];
                self.pos += i + end.len();
                Ok(s)
            }
            None => self.err(&format!("expected '{end}'")),
        }
    }

    fn name(&mut self) -> Result<&'a str> {
        let rest = self.rest();
        let mut it = rest.char_indices();
        match it.next() {
            Some((_, c)) if is_name_start(c) || c == ':' => {}
            _ => return self.err("expected a name"),
        }
        let end = it
            .find(|(_, c)| !(is_name_char(*c) || *c == ':'))
            .map_or(rest.len(), |(i, _)| i);
        self.pos += end;
        Ok(&rest[..end])
    }

    fn document(&mut self) -> Result<Document> {
        if self.starts("<?xml") && self.rest()[5..].starts_with(|c: char| c.is_whitespace()) {
            let decl = self.declaration()?;
            self.declaration = Some(decl);
        }
        let prolog = self.misc(true)?;
        let root = self.element_tree()?;
        let epilog = self.misc(false)?;
        if self.pos != self.src.len() {
            return self.err("content after the document element");
        }
        Ok(Document {
            nodes: std::mem::take(&mut self.nodes),
            root,
            prolog,
            epilog,
            declaration: self.declaration.take(),
            doctype: self.doctype.take(),
            base_uri: self.config.base_uri.clone(),
            diagnostics: std::mem::take(&mut self.diagnostics),
            entities: std::mem::take(&mut self.entities),
            entity_expansion_limit: self.policy.max_entity_expansion,
            parents: Vec::new(),
        })
    }

    fn declaration(&mut self) -> Result<Declaration> {
        let start = self.pos;
        self.pos += "<?xml".len();
        let mut version = String::new();
        let mut encoding: Option<String> = None;
        let mut standalone: Option<String> = None;
        loop {
            let had_ws = self.skip_ws();
            if self.starts("?>") {
                self.pos += 2;
                break;
            }
            if self.pos >= self.src.len() {
                return self.err("unterminated XML declaration");
            }
            if !had_ws {
                return self.err("expected whitespace in XML declaration");
            }
            let name = self.name()?.to_string();
            self.skip_ws();
            if !self.eat("=") {
                return self.err("expected '=' in XML declaration");
            }
            self.skip_ws();
            let value = self.quoted()?.to_string();
            match name.as_str() {
                "version" => {
                    if !version.is_empty() || encoding.is_some() || standalone.is_some() {
                        return self.err("misplaced or duplicate version in XML declaration");
                    }
                    let valid_version = value.split_once('.').is_some_and(|(major, minor)| {
                        !major.is_empty()
                            && !minor.is_empty()
                            && major.bytes().all(|b| b.is_ascii_digit())
                            && minor.bytes().all(|b| b.is_ascii_digit())
                    });
                    if !valid_version {
                        return self.err("invalid version number in XML declaration");
                    }
                    self.version_11 = value == "1.1";
                    version = value;
                }
                "encoding" => {
                    if version.is_empty() || encoding.is_some() || standalone.is_some() {
                        return self.err("misplaced or duplicate encoding in XML declaration");
                    }
                    if !valid_encoding_name(&value) {
                        return self.err("invalid encoding name in XML declaration");
                    }
                    encoding = Some(value);
                }
                "standalone" => {
                    if version.is_empty() || standalone.is_some() {
                        return self.err("misplaced or duplicate standalone in XML declaration");
                    }
                    if value != "yes" && value != "no" {
                        return self.err("standalone must be yes or no");
                    }
                    standalone = Some(value);
                }
                _ => return self.err("unknown XML declaration attribute"),
            }
        }
        let raw = self.src[start..self.pos].to_string();
        if version.is_empty() {
            return self.err("XML declaration requires version");
        }
        self.version_11 = version == "1.1";
        Ok(Declaration {
            version,
            encoding,
            standalone,
            raw: Some(raw),
        })
    }

    /// Prolog (`doctype` allowed) or epilog: whitespace, comments, PIs.
    fn misc(&mut self, prolog: bool) -> Result<Vec<NodeId>> {
        let mut nodes = Vec::new();
        loop {
            self.skip_ws();
            if self.starts("<!--") {
                let body = self.comment()?;
                let id = NodeId(self.nodes.len());
                self.nodes.push(Node::Comment(body));
                nodes.push(id);
            } else if self.starts("<?") {
                let (target, data) = self.pi()?;
                let id = NodeId(self.nodes.len());
                self.nodes.push(Node::Pi { target, data });
                nodes.push(id);
            } else if prolog && self.starts("<!DOCTYPE") {
                if !self.policy.allow_doctype {
                    return Err(Error::DoctypeForbidden);
                }
                let doctype = self.doctype()?;
                self.doctype = Some(doctype);
            } else {
                return Ok(nodes);
            }
        }
    }

    fn comment(&mut self) -> Result<String> {
        self.pos += 4;
        let body = self.take_until("-->")?;
        if body.contains("--") || body.ends_with('-') {
            return self.err("'--' inside a comment");
        }
        self.check_chars(body)?;
        Ok(body.to_string())
    }

    fn pi(&mut self) -> Result<(String, String)> {
        self.pos += 2;
        let target = self.name()?;
        if target.eq_ignore_ascii_case("xml") || target.contains(':') {
            return self.err("reserved or invalid processing instruction target");
        }
        let data = if self.starts("?>") {
            self.pos += 2;
            ""
        } else if self.skip_ws() {
            self.take_until("?>")?
        } else {
            return self.err("expected whitespace between processing instruction target and data");
        };
        self.check_chars(data)?;
        Ok((target.to_string(), data.to_string()))
    }

    fn check_chars(&self, s: &str) -> Result<()> {
        let ok = if self.version_11 {
            s.chars().all(is_xml_11_literal_char)
        } else {
            s.chars().all(is_xml_char)
        };
        if ok {
            Ok(())
        } else if self.version_11 {
            self.err("character not allowed literally in XML 1.1")
        } else {
            self.err("character not allowed in XML 1.0")
        }
    }

    // -- DOCTYPE (only reached when the policy allows it) ----------------

    fn quoted(&mut self) -> Result<&'a str> {
        let q = match self.rest().chars().next() {
            Some(c @ ('"' | '\'')) => c,
            _ => return self.err("expected a quoted literal"),
        };
        self.pos += 1;
        self.take_until(&q.to_string())
    }

    fn external_id(&mut self) -> Result<(Option<String>, Option<String>)> {
        if self.starts("SYSTEM") {
            self.pos += "SYSTEM".len();
            if !self.skip_ws() {
                return self.err("expected whitespace after SYSTEM");
            }
            Ok((None, Some(self.quoted()?.to_string())))
        } else if self.starts("PUBLIC") {
            self.pos += "PUBLIC".len();
            if !self.skip_ws() {
                return self.err("expected whitespace after PUBLIC");
            }
            let public = self.quoted()?.to_string();
            if !self.skip_ws() {
                return self.err("expected whitespace after public identifier");
            }
            Ok((Some(public), Some(self.quoted()?.to_string())))
        } else {
            self.err("expected SYSTEM or PUBLIC")
        }
    }

    fn doctype(&mut self) -> Result<Doctype> {
        let start = self.pos;
        self.pos += "<!DOCTYPE".len();
        self.skip_ws();
        let name = self.name()?.to_string();
        self.skip_ws();
        let (public_id, system_id) = if self.starts("SYSTEM") || self.starts("PUBLIC") {
            if !self.config.allow_external_references {
                return Err(Error::ExternalEntity);
            }
            let (pub_id, sys_id) = self.external_id()?;
            self.skip_ws();
            (pub_id, sys_id)
        } else {
            (None, None)
        };
        let mut internal_subset = None;
        if self.eat("[") {
            let subset_start = self.pos;
            let mut state = DtdState::new(self.config.allow_external_references, self.version_11);
            let consumed = match dtd::parse_internal_subset(&self.src[subset_start..], &mut state) {
                Ok(n) => n,
                Err(DtdFailure::ExternalEntity) => return Err(Error::ExternalEntity),
                Err(DtdFailure::Malformed { at, message }) => {
                    return Err(Error::Malformed {
                        at: self.base + subset_start + at,
                        message,
                    })
                }
            };
            self.pos = subset_start + consumed;
            for (name, value) in state.entities {
                self.entities.entry(name).or_insert(value);
            }
            self.unparsed_entities.extend(state.unparsed_entities);
            self.attr_types.extend(state.attr_types);
            if !state.external_parameter_entities.is_empty() {
                self.external_parameter_entity_declared = true;
            }
            self.external_entities.extend(state.external_entities);
            if !self.eat("]") {
                return self.err("expected ']' to close internal DTD subset");
            }
            internal_subset = Some(self.src[subset_start..self.pos - 1].to_string());
            self.skip_ws();
        }
        if !self.eat(">") {
            return self.err("expected '>' to close DOCTYPE");
        }
        let raw = self.src[start..self.pos].to_string();
        let doctype = Doctype {
            name,
            external_id: public_id,
            system_id,
            internal_subset,
            raw,
        };
        self.doctype = Some(doctype.clone());
        Ok(doctype)
    }

    /// Whether the parser may leave `name` as an opaque external
    /// (unread) entity reference. Only available in non-validating
    /// external-reference mode.
    fn opaque_external_entity(&self, name: &str) -> bool {
        self.config.allow_external_references
            && (self.external_entities.contains(name)
                || (self
                    .doctype
                    .as_ref()
                    .is_some_and(|d| d.external_id.is_some() || d.system_id.is_some())
                    && !self.entities.contains_key(name))
                || (self.external_parameter_entity_declared && !self.entities.contains_key(name)))
    }

    // -- character data ----------------------------------------------------

    fn char_ref(&self, body: &str) -> Result<char> {
        let n = if let Some(h) = body.strip_prefix("x") {
            u32::from_str_radix(h, 16)
        } else {
            body.parse::<u32>()
        };
        let allowed = |c: &char| {
            if self.version_11 {
                is_xml_11_char(*c)
            } else {
                is_xml_char(*c)
            }
        };
        match n.ok().and_then(char::from_u32).filter(allowed) {
            Some(c) => Ok(c),
            None => self.err("invalid character reference"),
        }
    }

    // `after_amp` is in the original UTF-8 source, not just the current
    // character-data slice. Ox can look through following closing tags while
    // deciding whether a bare ampersand is an unterminated reference.
    fn ox_text_reference(&self, after_amp: usize) -> Result<Option<usize>> {
        let tail = &self.src.as_bytes()[after_amp..];
        for index in 0..31 {
            match tail.get(index) {
                None | Some(0) => return self.err("unterminated reference"),
                Some(b';') => {
                    // A semicolon is ASCII, so this ends on a UTF-8 boundary.
                    let body = std::str::from_utf8(&tail[..index]).map_err(|_| Error::Encoding)?;
                    if let Some(number) = body.strip_prefix('#') {
                        let (digits, radix) = if let Some(hex) = number
                            .strip_prefix('x')
                            .or_else(|| number.strip_prefix('X'))
                        {
                            (hex, 16)
                        } else {
                            (number, 10)
                        };
                        // Ox preserves malformed digit sequences as literal
                        // text. Empty/all-digit sequences go through the
                        // ordinary scalar checker instead of emulating NUL
                        // truncation or integer overflow.
                        return Ok(digits.chars().all(|c| c.is_digit(radix)).then_some(index));
                    }
                    return Ok((matches!(body, "amp" | "lt" | "gt" | "quot" | "apos")
                        || self.entities.contains_key(body)
                        || self.opaque_external_entity(body))
                    .then_some(index));
                }
                _ => {}
            }
        }
        Ok(None)
    }

    /// Expands references in `raw`; `attr` normalizes literal whitespace.
    fn expand(&mut self, raw: &str, attr: bool, depth: usize, out: &mut String) -> Result<()> {
        let mut rest = raw;
        loop {
            let (lit, tail) = match rest.find('&') {
                Some(i) => (&rest[..i], Some(&rest[i + 1..])),
                None => (rest, None),
            };
            self.check_chars(lit)?;
            if attr {
                if self.decoding.attribute_whitespace == AttributeWhitespace::Preserve {
                    out.push_str(lit);
                } else {
                    out.push_str(&lit.replace("\r\n", " ").replace(['\n', '\r', '\t'], " "));
                }
            } else {
                out.push_str(&lit.replace("\r\n", "\n").replace('\r', "\n"));
            }
            let Some(tail) = tail else { return Ok(()) };
            let recover_text = self.decoding.text_references
                == TextReferenceRecovery::OxLookahead31
                && !attr
                && depth == 0;
            let semi = if recover_text {
                let after_amp = self.pos + raw.len() - rest.len() + lit.len() + 1;
                match self.ox_text_reference(after_amp)? {
                    Some(semi) if semi < tail.len() => semi,
                    Some(_) => return self.err("reference crosses character-data boundary"),
                    None => {
                        out.push('&');
                        rest = tail;
                        continue;
                    }
                }
            } else {
                let Some(semi) = tail.find(';') else {
                    return self.err("unterminated reference");
                };
                semi
            };
            let body = &tail[..semi];
            rest = &tail[semi + 1..];
            if let Some(num) = body.strip_prefix('#') {
                if recover_text && num.starts_with('X') {
                    out.push(self.char_ref(&format!("x{}", &num[1..]))?);
                } else {
                    out.push(self.char_ref(num)?);
                }
                continue;
            }
            match body {
                "amp" => out.push('&'),
                "lt" => out.push('<'),
                "gt" => out.push('>'),
                "quot" => out.push('"'),
                "apos" => out.push('\''),
                _ => {
                    if self.config.entity_mode == EntityMode::Disabled {
                        return Err(Error::UndefinedEntity(body.to_string()));
                    }
                    if self.unparsed_entities.contains(body) {
                        return self.err("reference to an unparsed entity");
                    }
                    if self.opaque_external_entity(body) {
                        if attr {
                            if self.external_entities.contains(body) {
                                return self.err("external entity reference in attribute value");
                            }
                            out.push_str(&format!("&{body};"));
                        }
                        continue;
                    }
                    let Some(value) = self.entities.get(body).cloned() else {
                        return Err(Error::UndefinedEntity(body.to_string()));
                    };
                    if depth >= MAX_ENTITY_NESTING {
                        return Err(Error::EntityLimit);
                    }
                    if value.contains('<') {
                        return self.err("markup inside an entity value is not supported");
                    }
                    self.charge_expansion(value.len())?;
                    self.expand(&value, attr, depth + 1, out)?;
                }
            }
        }
    }

    /// Splits character data into text and entity-reference nodes
    /// (EntityMode::Keep). Numeric character references stay text.
    fn expand_keep_text(&mut self, raw: &str) -> Result<Vec<Node>> {
        let mut nodes = Vec::new();
        let mut text = String::new();
        let mut rest = raw;
        let flush = |text: &mut String, nodes: &mut Vec<Node>| {
            if !text.is_empty() {
                nodes.push(Node::Text(std::mem::take(text)));
            }
        };
        loop {
            let (lit, tail) = match rest.find('&') {
                Some(i) => (&rest[..i], Some(&rest[i + 1..])),
                None => (rest, None),
            };
            self.check_chars(lit)?;
            text.push_str(&lit.replace("\r\n", "\n").replace('\r', "\n"));
            let Some(tail) = tail else {
                flush(&mut text, &mut nodes);
                return Ok(nodes);
            };
            let Some(semi) = tail.find(';') else {
                return self.err("unterminated reference");
            };
            let body = &tail[..semi];
            rest = &tail[semi + 1..];
            if let Some(num) = body.strip_prefix('#') {
                text.push(self.char_ref(num)?);
                continue;
            }
            match body {
                "amp" | "lt" | "gt" | "quot" | "apos" => {
                    flush(&mut text, &mut nodes);
                    nodes.push(Node::EntityReference(body.to_string()));
                }
                _ => {
                    if self.config.entity_mode == EntityMode::Disabled {
                        return Err(Error::UndefinedEntity(body.to_string()));
                    }
                    if self.entities.contains_key(body) || self.opaque_external_entity(body) {
                        flush(&mut text, &mut nodes);
                        nodes.push(Node::EntityReference(body.to_string()));
                    } else {
                        return Err(Error::UndefinedEntity(body.to_string()));
                    }
                }
            }
        }
    }

    // -- elements ------------------------------------------------------------

    fn add(&mut self, parent: NodeId, node: Node) -> NodeId {
        let id = NodeId(self.nodes.len());
        self.nodes.push(node);
        if let Some(Node::Element(e)) = self.nodes.get_mut(parent.0) {
            e.children.push(id);
        }
        id
    }

    /// Appends character-data content with entity expansion. Internal
    /// entities whose replacement text contains markup are parsed as a
    /// self-contained fragment in the current namespace scope and
    /// imported as nodes.
    fn append_text_content(&mut self, parent: NodeId, raw: &str) -> Result<()> {
        let mut text = String::new();
        let mut rest = raw;
        while let Some(amp) = rest.find('&') {
            let lit = &rest[..amp];
            self.check_chars(lit)?;
            text.push_str(&lit.replace("\r\n", "\n").replace('\r', "\n"));
            let tail = &rest[amp..];
            let Some(semi) = tail.find(';') else {
                return self.err("unterminated reference");
            };
            let body = &tail[1..semi];
            rest = &tail[semi + 1..];
            if let Some(num) = body.strip_prefix('#') {
                let ch = self.char_ref(num)?;
                text.push(ch);
                continue;
            }
            match body {
                "amp" => text.push('&'),
                "lt" => text.push('<'),
                "gt" => text.push('>'),
                "quot" => text.push('"'),
                "apos" => text.push('\''),
                _ => {
                    if self.config.entity_mode == EntityMode::Disabled {
                        return Err(Error::UndefinedEntity(body.to_string()));
                    }
                    if self.unparsed_entities.contains(body) {
                        return self.err("reference to an unparsed entity");
                    }
                    if self.opaque_external_entity(body) {
                        continue;
                    }
                    let Some(value) = self.entities.get(body).cloned() else {
                        return Err(Error::UndefinedEntity(body.to_string()));
                    };
                    self.charge_expansion(value.len())?;
                    let needs_fragment = value.contains('<')
                        || (self.version_11 && value.chars().any(|c| !is_xml_11_literal_char(c)));
                    if needs_fragment {
                        if self.fragment_depth >= MAX_ENTITY_NESTING {
                            return Err(Error::EntityLimit);
                        }
                        if !text.is_empty() {
                            self.add(parent, Node::Text(std::mem::take(&mut text)));
                        }
                        self.append_entity_fragment(parent, &value)?;
                    } else {
                        self.expand(&value, false, 1, &mut text)?;
                    }
                }
            }
        }
        if !rest.is_empty() {
            self.check_chars(rest)?;
            text.push_str(&rest.replace("\r\n", "\n").replace('\r', "\n"));
        }
        if !text.is_empty() {
            self.add(parent, Node::Text(text));
        }
        Ok(())
    }

    fn append_entity_fragment(&mut self, parent: NodeId, replacement: &str) -> Result<()> {
        let mut ns = String::new();
        for (prefix, stack) in &self.scope {
            let Some(uri) = stack.last() else { continue };
            if uri.is_empty() {
                continue;
            }
            let escaped = uri
                .replace('&', "&amp;")
                .replace('"', "&quot;")
                .replace('<', "&lt;");
            match prefix {
                Some(p) if !p.is_empty() => {
                    ns.push_str(&format!(" xmlns:{p}=\"{escaped}\""));
                }
                None => ns.push_str(&format!(" xmlns=\"{escaped}\"")),
                _ => {}
            }
        }
        let safe_replacement: String = replacement
            .chars()
            .map(|c| {
                if self.version_11 && !is_xml_11_literal_char(c) {
                    format!("&#x{:X};", c as u32)
                } else {
                    c.to_string()
                }
            })
            .collect();
        let decl = if self.version_11 {
            "<?xml version=\"1.1\"?>"
        } else {
            ""
        };
        let wrapper = format!(
            "{decl}<__moxml_entity_fragment__{ns}>{safe_replacement}</__moxml_entity_fragment__>"
        );
        let mut config = self.config.clone();
        config.entities = self.entities.clone();
        config.allow_doctype = false;
        config.base_uri = None;
        config.strict = true;
        let doc = parse_with_config_at_depth(
            wrapper.as_bytes(),
            &config,
            self.fragment_depth + 1,
            Rc::clone(&self.expanded),
        )?;
        self.import_children(parent, &doc, doc.root)?;
        Ok(())
    }

    fn import_children(
        &mut self,
        parent: NodeId,
        doc: &Document,
        source_parent: NodeId,
    ) -> Result<()> {
        let children = match doc.nodes.get(source_parent.0) {
            Some(Node::Element(e)) => e.children.clone(),
            _ => return Ok(()),
        };
        for child in children {
            self.import_node(parent, doc, child)?;
        }
        Ok(())
    }

    fn import_node(&mut self, parent: NodeId, doc: &Document, source: NodeId) -> Result<()> {
        let node = match doc.nodes.get(source.0) {
            Some(node) => node.clone(),
            None => return Ok(()),
        };
        match node {
            Node::Element(mut element) => {
                let children = std::mem::take(&mut element.children);
                element.parent = Some(parent);
                element.source = None;
                element.attr_index = None;
                let id = self.add(parent, Node::Element(element));
                for child in children {
                    self.import_node(id, doc, child)?;
                }
            }
            Node::Text(text) => {
                self.add(parent, Node::Text(text));
            }
            Node::CData(text) => {
                self.add(parent, Node::CData(text));
            }
            Node::Comment(text) => {
                self.add(parent, Node::Comment(text));
            }
            Node::Pi { target, data } => {
                self.add(parent, Node::Pi { target, data });
            }
            Node::EntityReference(name) => {
                self.add(parent, Node::EntityReference(name));
            }
        }
        Ok(())
    }

    fn element_tree(&mut self) -> Result<NodeId> {
        if !self.starts("<") || self.starts("</") {
            return self.err("expected the document element");
        }
        // open elements: (id, raw qualified name, scope frame count)
        let mut open: Vec<(NodeId, String)> = Vec::new();
        // prefixes each open element declared, to unwind `self.scope` on close
        let mut frames: Vec<Vec<Option<String>>> = Vec::new();
        let mut root: Option<NodeId> = None;
        loop {
            if self.starts("</") {
                let Some((id, raw)) = open.last().map(|(id, raw)| (*id, raw.clone())) else {
                    return self.err("unexpected end tag");
                };
                let end_tag_start = self.pos;
                self.pos += 2;
                let n = self.name()?;
                if n != raw {
                    return self.err(&format!("end tag '{n}' does not match '{raw}'"));
                }
                self.skip_ws();
                if !self.eat(">") {
                    return self.err("expected '>'");
                }
                let end_tag_end = self.pos + self.base;
                if let Some(Node::Element(e)) = self.nodes.get_mut(id.0) {
                    if let Some(src) = e.source.as_mut() {
                        src.span.end_tag = Some((end_tag_start + self.base)..end_tag_end);
                        src.span.full = src.span.start_tag.start..end_tag_end;
                    }
                }
                open.pop();
                if let Some(f) = frames.pop() {
                    self.leave_scope(f);
                }
                if open.is_empty() {
                    return Ok(root.expect("root set with first element"));
                }
            } else if self.starts("<!--") {
                let Some((parent, _)) = open.last().cloned() else {
                    return self.err("comment before root inside tree");
                };
                let c = self.comment()?;
                self.add(parent, Node::Comment(c));
            } else if self.starts("<![CDATA[") {
                let Some((parent, _)) = open.last().cloned() else {
                    return self.err("CDATA outside the document element");
                };
                self.pos += 9;
                let body = self.take_until("]]>")?;
                self.check_chars(body)?;
                let body = body.replace("\r\n", "\n").replace('\r', "\n");
                self.add(parent, Node::CData(body));
            } else if self.starts("<?") {
                let Some((parent, _)) = open.last().cloned() else {
                    return self.err("PI outside the document element");
                };
                let (target, data) = self.pi()?;
                self.add(parent, Node::Pi { target, data });
            } else if self.starts("<") {
                if open.len() >= self.policy.max_depth {
                    return Err(Error::DepthLimit);
                }
                let (id, raw, empty, frame) = self.start_tag(open.last().map(|o| o.0))?;
                if root.is_none() {
                    root = Some(id);
                }
                if empty {
                    self.leave_scope(frame);
                    if open.is_empty() {
                        return Ok(id);
                    }
                } else {
                    open.push((id, raw));
                    frames.push(frame);
                }
            } else {
                let Some((parent, _)) = open.last().cloned() else {
                    return self.err("text outside the document element");
                };
                let end = self.rest().find('<').unwrap_or(self.rest().len());
                let raw = &self.rest()[..end];
                if raw.contains("]]>") {
                    return self.err("']]>' in character data");
                }
                if end == self.rest().len() {
                    return self.err("unclosed element");
                }
                if self.config.entity_mode == EntityMode::Keep {
                    for node in self.expand_keep_text(raw)? {
                        self.add(parent, node);
                    }
                } else if self.decoding.text_references == TextReferenceRecovery::OxLookahead31 {
                    let mut text = String::new();
                    self.expand(raw, false, 0, &mut text)?;
                    if !text.is_empty() {
                        self.add(parent, Node::Text(text));
                    }
                } else {
                    self.append_text_content(parent, raw)?;
                }
                self.pos += end;
            }
        }
    }

    /// Parses `<name attrs>` / `<name attrs/>`, resolves namespaces,
    /// appends the element and enters its namespace scope. Returns (id, raw
    /// name, empty?, prefixes declared, which the caller must `leave_scope`).
    #[allow(clippy::type_complexity)]
    fn start_tag(
        &mut self,
        parent: Option<NodeId>,
    ) -> Result<(NodeId, String, bool, Vec<Option<String>>)> {
        let base = self.base;
        let tag_start = self.pos;
        self.pos += 1;
        let raw = self.name()?.to_string();
        let mut raw_attrs: Vec<(&'a str, String, Range<usize>)> = Vec::new();
        let empty;
        loop {
            let had_ws = self.skip_ws();
            if self.eat("/>") {
                empty = true;
                break;
            }
            if self.eat(">") {
                empty = false;
                break;
            }
            if !had_ws {
                return self.err("expected whitespace before attribute");
            }
            let an = self.name()?;
            self.skip_ws();
            if !self.eat("=") {
                return self.err("expected '=' after attribute name");
            }
            self.skip_ws();
            let quote_start = self.pos;
            let lit = self.quoted()?;
            let value_span = (base + quote_start + 1)..(base + self.pos - 1);
            if lit.contains('<') {
                return self.err("'<' in attribute value");
            }
            let mut value = String::new();
            self.expand(lit, true, 0, &mut value)?;
            if self
                .attr_types
                .get(&raw)
                .and_then(|m| m.get(an))
                .copied()
                .unwrap_or(false)
            {
                value = value.split_whitespace().collect::<Vec<_>>().join(" ");
            }
            raw_attrs.push((an, value, value_span));
        }
        let start_tag = (base + tag_start)..(base + self.pos);

        let mut frame: Vec<(Option<String>, String)> = Vec::new();
        let mut plain: Vec<(&str, String, Range<usize>)> = Vec::new();
        let mut declared_here: HashSet<Option<&str>> = HashSet::new();
        for (n, v, value_span) in raw_attrs {
            if (n == "xmlns" || n.starts_with("xmlns:"))
                && !declared_here.insert(n.strip_prefix("xmlns:"))
            {
                return Err(Error::DuplicateAttribute(n.to_string()));
            }
            if n == "xmlns" {
                if v == XML_NS || v == XMLNS_NS {
                    return self.err("a reserved namespace cannot be the default namespace");
                }
                frame.push((None, v));
            } else if let Some(p) = n.strip_prefix("xmlns:") {
                if !valid_name(p) || p == "xmlns" || (v.is_empty() && !self.version_11) {
                    return self.err("invalid namespace declaration");
                }
                if (p == "xml") != (v == XML_NS) {
                    return self.err("the xml prefix and namespace are reserved");
                }
                if v == XMLNS_NS {
                    return self.err("the xmlns namespace cannot be declared");
                }
                frame.push((Some(p.to_string()), v));
            } else {
                plain.push((n, v, value_span));
            }
        }
        for (p, u) in &frame {
            self.scope
                .entry(p.clone())
                .or_default()
                .push(Arc::from(u.as_str()));
        }
        let declared: Vec<Option<String>> = frame.iter().map(|(p, _)| p.clone()).collect();
        let scope = &self.scope;
        let resolve = |prefix: Option<&str>| -> Option<Arc<str>> {
            let hit = scope
                .get(&prefix.map(String::from))
                .and_then(|stack| stack.last());
            match (hit, prefix) {
                (Some(u), _) if u.is_empty() => None,
                (Some(u), _) => Some(Arc::clone(u)),
                (None, Some("xml")) => Some(Arc::from(XML_NS)),
                _ => None,
            }
        };
        let split = |this: &Self, q: &str| -> Result<(Option<String>, String)> {
            match q.split_once(':') {
                None => Ok((None, q.to_string())),
                Some((p, l)) if valid_name(p) && valid_name(l) => {
                    Ok((Some(p.to_string()), l.to_string()))
                }
                _ => this.err(&format!("invalid qualified name '{q}'")),
            }
        };
        let (prefix, local) = split(self, &raw)?;
        let namespace = resolve(prefix.as_deref());
        if prefix.is_some() && namespace.is_none() {
            return Err(Error::UnboundPrefix(prefix.unwrap_or_default()));
        }
        let mut attributes: Vec<Attribute> = Vec::new();
        let mut attribute_value_spans: Vec<Option<Range<usize>>> = Vec::new();
        let mut seen: HashSet<(String, Option<Arc<str>>)> = HashSet::new();
        for (n, value, value_span) in plain {
            let (ap, al) = split(self, n)?;
            let ans = match ap.as_deref() {
                None => None,
                Some(_) => {
                    let u = resolve(ap.as_deref());
                    if u.is_none() {
                        return Err(Error::UnboundPrefix(ap.unwrap_or_default()));
                    }
                    u
                }
            };
            if !seen.insert((al.clone(), ans.clone())) {
                return Err(Error::DuplicateAttribute(n.to_string()));
            }
            attributes.push(Attribute {
                name: QName {
                    prefix: ap,
                    local: al,
                    namespace: ans,
                },
                value,
            });
            attribute_value_spans.push(Some(value_span));
        }
        let span = SourceSpan {
            full: start_tag.clone(),
            start_tag,
            end_tag: None,
            self_closing: empty,
        };
        let id = NodeId(self.nodes.len());
        self.nodes.push(Node::Element(ElementData {
            name: QName {
                prefix,
                local,
                namespace,
            },
            namespaces: frame,
            attributes,
            children: Vec::new(),
            parent,
            attr_index: None,
            source: Some(Box::new(ElementSource {
                span,
                attribute_value_spans,
            })),
        }));
        if let Some(p) = parent {
            if let Some(Node::Element(e)) = self.nodes.get_mut(p.0) {
                e.children.push(id);
            }
        }
        Ok((id, raw, empty, declared))
    }

    /// Unwinds the bindings an element declared when it closes.
    fn leave_scope(&mut self, declared: Vec<Option<String>>) {
        for p in declared.into_iter().rev() {
            if let Some(stack) = self.scope.get_mut(&p) {
                stack.pop();
                if stack.is_empty() {
                    self.scope.remove(&p);
                }
            }
        }
    }
}
