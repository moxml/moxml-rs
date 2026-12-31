//! Standalone WHATWG HTML tokenizer reference surface.
//!
//! Mirrors the Ruby `Moxml::HtmlTokenizer` (moxml-ruby#988): a pure
//! tokenizer event stream for the html5lib `tokenizer/*.test` vectors,
//! independent of the engine's fused tree builder. Emits the neutral
//! html5lib token shapes:
//!
//! * `Character(data)`
//! * `StartTag { name, attrs, self_closing }`
//! * `EndTag(name)`
//! * `Comment(data)`
//! * `Doctype { name, public_id, system_id, correctness }`
//!
//! Adjacent character tokens are coalesced. `xml_coercion` applies the
//! spec's optional XML infoset tweaks used by `xmlViolation.test`.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use serde_json::{json, Value};

/// A single html5lib-shaped tokenizer token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HtmlToken {
    Character(String),
    StartTag {
        name: String,
        attrs: Vec<(String, String)>,
        self_closing: bool,
    },
    EndTag(String),
    Comment(String),
    Doctype {
        name: Option<String>,
        public_id: Option<String>,
        system_id: Option<String>,
        /// HTML5 "correctness" flag: `true` when force-quirks was NOT set.
        correctness: bool,
    },
}

impl HtmlToken {
    /// Converts the token to the exact JSON array shape used by
    /// html5lib tokenizer tests.
    pub fn to_json(&self) -> Value {
        match self {
            HtmlToken::Character(data) => json!(["Character", data]),
            HtmlToken::StartTag {
                name,
                attrs,
                self_closing,
            } => {
                let mut map = serde_json::Map::new();
                for (key, value) in attrs {
                    map.insert(key.clone(), Value::String(value.clone()));
                }
                let mut token = vec![
                    Value::String("StartTag".to_string()),
                    Value::String(name.clone()),
                    Value::Object(map),
                ];
                if *self_closing {
                    token.push(Value::Bool(true));
                }
                Value::Array(token)
            }
            HtmlToken::EndTag(name) => json!(["EndTag", name]),
            HtmlToken::Comment(data) => json!(["Comment", data]),
            HtmlToken::Doctype {
                name,
                public_id,
                system_id,
                correctness,
            } => json!(["DOCTYPE", name, public_id, system_id, correctness]),
        }
    }
}

/// Errors from standalone tokenization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenizerError {
    UnknownState(String),
}

impl std::fmt::Display for TokenizerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TokenizerError::UnknownState(state) => {
                write!(f, "unknown tokenizer state {state:?}")
            }
        }
    }
}

impl std::error::Error for TokenizerError {}

/// Tokenizes `input` from `state` with an optional `last_start_tag`.
pub fn tokenize(
    input: &str,
    state: &str,
    last_start_tag: Option<&str>,
    xml_coercion: bool,
) -> Result<Vec<HtmlToken>, TokenizerError> {
    let mut tokenizer = Tokenizer::new(input, state, last_start_tag, xml_coercion)?;
    tokenizer.run();
    Ok(tokenizer.tokens)
}

/// Convenience wrapper returning the exact html5lib JSON token arrays.
pub fn tokenize_json(
    input: &str,
    state: &str,
    last_start_tag: Option<&str>,
    xml_coercion: bool,
) -> Result<Vec<Value>, TokenizerError> {
    Ok(tokenize(input, state, last_start_tag, xml_coercion)?
        .iter()
        .map(HtmlToken::to_json)
        .collect())
}

struct EntityTables {
    map: HashMap<String, String>,
    max: usize,
}

fn entity_tables() -> &'static EntityTables {
    static TABLES: OnceLock<EntityTables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let raw: Value = serde_json::from_str(include_str!("../data/w3c_entities.json"))
            .expect("embedded w3c entity table is valid JSON");
        let chars = raw
            .get("characters")
            .and_then(Value::as_object)
            .expect("characters object");
        let optional = raw
            .get("optional-;")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut map: HashMap<String, String> = HashMap::new();
        let mut max = 0usize;
        let normalize = |value: &str| -> String {
            if value.starts_with(' ') && value.chars().count() > 1 {
                value.chars().skip(1).collect()
            } else {
                value.to_string()
            }
        };
        for (name, value) in chars {
            let value = value.as_str().expect("entity value is a string");
            let key = format!("{name};");
            let len = key.chars().count();
            if len > max {
                max = len;
            }
            map.insert(key, normalize(value));
        }
        for name in optional.iter().filter_map(Value::as_str) {
            if let Some(value) = chars.get(name).and_then(Value::as_str) {
                let key = name.to_string();
                let len = key.chars().count();
                if len > max {
                    max = len;
                }
                map.insert(key, normalize(value));
            }
        }
        for name in ["brvbar", "cent"] {
            if let Some(value) = chars.get(name).and_then(Value::as_str) {
                let key = name.to_string();
                let len = key.chars().count();
                if len > max {
                    max = len;
                }
                map.insert(key, normalize(value));
            }
        }
        EntityTables { map, max }
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Data,
    Rcdata,
    Rawtext,
    ScriptData,
    Plaintext,
    CdataSection,
    CdataSectionBracket,
    CdataSectionEnd,
    TagOpen,
    EndTagOpen,
    TagName,
    BeforeAttributeName,
    AttributeName,
    AfterAttributeName,
    BeforeAttributeValue,
    AttributeValueDoubleQuoted,
    AttributeValueSingleQuoted,
    AttributeValueUnquoted,
    AfterAttributeValueQuoted,
    SelfClosingStartTag,
    BogusComment,
    MarkupDeclarationOpen,
    CommentStart,
    CommentStartDash,
    Comment,
    CommentLessThanSign,
    CommentLessThanSignBang,
    CommentLessThanSignBangDash,
    CommentLessThanSignBangDashDash,
    CommentEndDash,
    CommentEnd,
    CommentEndBang,
    Doctype,
    BeforeDoctypeName,
    DoctypeName,
    AfterDoctypeName,
    AfterDoctypePublicKeyword,
    BeforeDoctypePublicIdentifier,
    DoctypePublicIdentifierDoubleQuoted,
    DoctypePublicIdentifierSingleQuoted,
    AfterDoctypePublicIdentifier,
    BetweenDoctypePublicAndSystemIdentifiers,
    AfterDoctypeSystemKeyword,
    BeforeDoctypeSystemIdentifier,
    DoctypeSystemIdentifierDoubleQuoted,
    DoctypeSystemIdentifierSingleQuoted,
    AfterDoctypeSystemIdentifier,
    BogusDoctype,
    RcdataLessThanSign,
    RcdataEndTagOpen,
    RcdataEndTagName,
    RawtextLessThanSign,
    RawtextEndTagOpen,
    RawtextEndTagName,
    ScriptDataLessThanSign,
    ScriptDataEndTagOpen,
    ScriptDataEndTagName,
    ScriptDataEscapeStart,
    ScriptDataEscapeStartDash,
    ScriptDataEscaped,
    ScriptDataEscapedDash,
    ScriptDataEscapedDashDash,
    ScriptDataEscapedLessThanSign,
    ScriptDataEscapedEndTagOpen,
    ScriptDataEscapedEndTagName,
    ScriptDataDoubleEscapeStart,
    ScriptDataDoubleEscaped,
    ScriptDataDoubleEscapedDash,
    ScriptDataDoubleEscapedDashDash,
    ScriptDataDoubleEscapedLessThanSign,
    ScriptDataDoubleEscapeEnd,
}

impl State {
    fn parse(state: &str) -> Result<Self, TokenizerError> {
        Ok(match state {
            "data" | "Data state" => State::Data,
            "RCDATA state" | "rcdata" => State::Rcdata,
            "RAWTEXT state" | "rawtext" => State::Rawtext,
            "Script data state" | "script_data" => State::ScriptData,
            "PLAINTEXT state" | "plaintext" => State::Plaintext,
            "CDATA section state" | "cdata_section" => State::CdataSection,
            other => return Err(TokenizerError::UnknownState(other.to_string())),
        })
    }
}

struct Tokenizer {
    xml_coercion: bool,
    chars: Vec<char>,
    len: usize,
    pos: usize,
    state: State,
    last_start_tag: Option<String>,
    tokens: Vec<HtmlToken>,

    entity_map: &'static HashMap<String, String>,
    entity_max: usize,

    tag_name: String,
    is_end_tag: bool,
    self_closing: bool,
    attrs: Vec<(String, String)>,
    attr_seen: HashSet<String>,
    cur_attr_name: String,
    cur_attr_value: String,
    attr_active: bool,

    comment: Option<String>,
    doctype_name: Option<String>,
    doctype_public_id: Option<String>,
    doctype_system_id: Option<String>,
    doctype_force_quirks: bool,
    temp: String,
}

fn is_ws(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\u{000C}' | ' ')
}

fn is_alpha(c: char) -> bool {
    c.is_ascii_alphabetic()
}

fn is_upper(c: char) -> bool {
    c.is_ascii_uppercase()
}

fn is_alnum(c: char) -> bool {
    c.is_ascii_alphanumeric()
}

impl Tokenizer {
    fn new(
        input: &str,
        state: &str,
        last_start_tag: Option<&str>,
        xml_coercion: bool,
    ) -> Result<Self, TokenizerError> {
        let raw: Vec<char> = input.chars().collect();
        let mut chars = Vec::with_capacity(raw.len());
        let mut idx = 0usize;
        while idx < raw.len() {
            let ch = raw[idx];
            if ch == '\r' {
                if raw.get(idx + 1) == Some(&'\n') {
                    idx += 1;
                }
                chars.push('\n');
            } else if xml_coercion && ch == '\u{000C}' {
                chars.push(' ');
            } else if xml_coercion && matches!(ch, '\u{FFFE}' | '\u{FFFF}') {
                chars.push('\u{FFFD}');
            } else {
                chars.push(ch);
            }
            idx += 1;
        }
        let len = chars.len();
        let tables = entity_tables();
        let mut tokenizer = Tokenizer {
            xml_coercion,
            chars,
            len,
            pos: 0,
            state: State::parse(state)?,
            last_start_tag: last_start_tag.map(|t| t.to_lowercase()),
            tokens: Vec::new(),
            entity_map: &tables.map,
            entity_max: tables.max,
            tag_name: String::new(),
            is_end_tag: false,
            self_closing: false,
            attrs: Vec::new(),
            attr_seen: HashSet::new(),
            cur_attr_name: String::new(),
            cur_attr_value: String::new(),
            attr_active: false,
            comment: None,
            doctype_name: None,
            doctype_public_id: None,
            doctype_system_id: None,
            doctype_force_quirks: false,
            temp: String::new(),
        };
        tokenizer.reset_tag();
        tokenizer.reset_comment();
        tokenizer.reset_doctype();
        tokenizer.reset_attr();
        Ok(tokenizer)
    }

    fn run(&mut self) {
        while self.pos < self.len {
            let c = self.chars[self.pos];
            self.step(c);
        }
        self.finish_eof();
    }

    fn step(&mut self, c: char) {
        match self.state {
            State::Data
            | State::Rcdata
            | State::Rawtext
            | State::ScriptData
            | State::Plaintext
            | State::CdataSection
            | State::CdataSectionBracket
            | State::CdataSectionEnd => self.step_core(c),
            State::TagOpen
            | State::EndTagOpen
            | State::TagName
            | State::BeforeAttributeName
            | State::AttributeName
            | State::AfterAttributeName
            | State::BeforeAttributeValue
            | State::AttributeValueDoubleQuoted
            | State::AttributeValueSingleQuoted
            | State::AttributeValueUnquoted
            | State::AfterAttributeValueQuoted
            | State::SelfClosingStartTag => self.step_tag(c),
            State::BogusComment
            | State::MarkupDeclarationOpen
            | State::CommentStart
            | State::CommentStartDash
            | State::Comment
            | State::CommentLessThanSign
            | State::CommentLessThanSignBang
            | State::CommentLessThanSignBangDash
            | State::CommentLessThanSignBangDashDash
            | State::CommentEndDash
            | State::CommentEnd
            | State::CommentEndBang => self.step_comment(c),
            State::Doctype
            | State::BeforeDoctypeName
            | State::DoctypeName
            | State::AfterDoctypeName => self.step_doctype_basic(c),
            State::AfterDoctypePublicKeyword
            | State::BeforeDoctypePublicIdentifier
            | State::DoctypePublicIdentifierDoubleQuoted
            | State::DoctypePublicIdentifierSingleQuoted
            | State::AfterDoctypePublicIdentifier
            | State::BetweenDoctypePublicAndSystemIdentifiers
            | State::AfterDoctypeSystemKeyword
            | State::BeforeDoctypeSystemIdentifier
            | State::DoctypeSystemIdentifierDoubleQuoted
            | State::DoctypeSystemIdentifierSingleQuoted
            | State::AfterDoctypeSystemIdentifier
            | State::BogusDoctype => self.step_doctype_ids(c),
            State::RcdataLessThanSign
            | State::RcdataEndTagOpen
            | State::RcdataEndTagName
            | State::RawtextLessThanSign
            | State::RawtextEndTagOpen
            | State::RawtextEndTagName => self.step_script_raw(c),
            _ => self.step_script(c),
        }
    }

    fn current(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn starts_with(&self, text: &str) -> bool {
        let needle: Vec<char> = text.chars().collect();
        if self.pos + needle.len() > self.len {
            return false;
        }
        self.chars[self.pos..self.pos + needle.len()] == needle[..]
    }

    fn starts_with_ci(&self, text: &str) -> bool {
        let needle: Vec<char> = text.chars().collect();
        if self.pos + needle.len() > self.len {
            return false;
        }
        self.chars[self.pos..self.pos + needle.len()]
            .iter()
            .copied()
            .eq(needle.iter().copied().map(|c| c.to_ascii_lowercase()))
            || self.chars[self.pos..self.pos + needle.len()]
                .iter()
                .map(|c| c.to_ascii_lowercase())
                .eq(needle.iter().copied().map(|c| c.to_ascii_lowercase()))
    }

    fn step_core(&mut self, c: char) {
        match self.state {
            State::Data => {
                self.pos += 1;
                if c == '&' {
                    let s = self.consume_char_reference(false);
                    self.emit_raw(&s);
                } else if c == '<' {
                    self.state = State::TagOpen;
                } else {
                    self.emit_char(c);
                }
            }
            State::Rcdata => {
                self.pos += 1;
                match c {
                    '&' => {
                        let s = self.consume_char_reference(false);
                        self.emit_raw(&s);
                    }
                    '<' => self.state = State::RcdataLessThanSign,
                    '\0' => self.emit_char('\u{FFFD}'),
                    _ => self.emit_char(c),
                }
            }
            State::Rawtext => {
                self.pos += 1;
                match c {
                    '<' => self.state = State::RawtextLessThanSign,
                    '\0' => self.emit_char('\u{FFFD}'),
                    _ => self.emit_char(c),
                }
            }
            State::ScriptData => {
                self.pos += 1;
                match c {
                    '<' => self.state = State::ScriptDataLessThanSign,
                    '\0' => self.emit_char('\u{FFFD}'),
                    _ => self.emit_char(c),
                }
            }
            State::Plaintext => {
                self.pos += 1;
                self.emit_char(if c == '\0' { '\u{FFFD}' } else { c });
            }
            State::CdataSection => {
                self.pos += 1;
                if c == ']' {
                    self.state = State::CdataSectionBracket;
                } else {
                    self.emit_char(c);
                }
            }
            State::CdataSectionBracket => {
                if c == ']' {
                    self.pos += 1;
                    self.state = State::CdataSectionEnd;
                } else {
                    self.emit_char(']');
                    self.state = State::CdataSection;
                }
            }
            State::CdataSectionEnd => {
                if c == ']' {
                    self.pos += 1;
                    self.emit_char(']');
                } else if c == '>' {
                    self.pos += 1;
                    self.state = State::Data;
                } else {
                    self.emit_char(']');
                    self.emit_char(']');
                    self.state = State::CdataSection;
                }
            }
            _ => unreachable!(),
        }
    }

    fn step_tag(&mut self, c: char) {
        match self.state {
            State::TagOpen => {
                if c == '!' {
                    self.pos += 1;
                    self.state = State::MarkupDeclarationOpen;
                } else if c == '/' {
                    self.pos += 1;
                    self.state = State::EndTagOpen;
                } else if is_alpha(c) {
                    self.start_tag(false);
                    self.state = State::TagName;
                } else if c == '?' {
                    self.start_comment();
                    self.state = State::BogusComment;
                } else {
                    self.emit_char('<');
                    self.state = State::Data;
                }
            }
            State::EndTagOpen => {
                if is_alpha(c) {
                    self.start_tag(true);
                    self.state = State::TagName;
                } else if c == '>' {
                    self.pos += 1;
                    self.state = State::Data;
                } else {
                    self.start_comment();
                    self.state = State::BogusComment;
                }
            }
            State::TagName => {
                if is_ws(c) {
                    self.pos += 1;
                    self.state = State::BeforeAttributeName;
                } else if c == '/' {
                    self.pos += 1;
                    self.state = State::SelfClosingStartTag;
                } else if c == '>' {
                    self.pos += 1;
                    self.emit_current_tag();
                } else if c == '\0' {
                    self.pos += 1;
                    self.tag_name.push('\u{FFFD}');
                } else {
                    self.pos += 1;
                    self.tag_name.push(if is_upper(c) {
                        c.to_ascii_lowercase()
                    } else {
                        c
                    });
                }
            }
            State::BeforeAttributeName => {
                if is_ws(c) {
                    self.pos += 1;
                } else if c == '/' || c == '>' {
                    self.state = State::AfterAttributeName;
                } else if c == '=' {
                    self.pos += 1;
                    self.commit_attr();
                    self.start_attr("=");
                    self.state = State::AttributeName;
                } else {
                    self.commit_attr();
                    self.start_attr("");
                    self.state = State::AttributeName;
                }
            }
            State::AttributeName => {
                if is_ws(c) || c == '/' || c == '>' {
                    self.state = State::AfterAttributeName;
                } else if c == '=' {
                    self.pos += 1;
                    self.state = State::BeforeAttributeValue;
                } else if c == '\0' {
                    self.pos += 1;
                    self.cur_attr_name.push('\u{FFFD}');
                } else {
                    self.pos += 1;
                    self.cur_attr_name.push(if is_upper(c) {
                        c.to_ascii_lowercase()
                    } else {
                        c
                    });
                }
            }
            State::AfterAttributeName => {
                if is_ws(c) {
                    self.pos += 1;
                } else if c == '/' {
                    self.pos += 1;
                    self.state = State::SelfClosingStartTag;
                } else if c == '=' {
                    self.pos += 1;
                    self.state = State::BeforeAttributeValue;
                } else if c == '>' {
                    self.pos += 1;
                    self.emit_current_tag();
                } else {
                    self.commit_attr();
                    self.start_attr("");
                    self.state = State::AttributeName;
                }
            }
            State::BeforeAttributeValue => {
                if is_ws(c) {
                    self.pos += 1;
                } else if c == '"' {
                    self.pos += 1;
                    self.state = State::AttributeValueDoubleQuoted;
                } else if c == '\'' {
                    self.pos += 1;
                    self.state = State::AttributeValueSingleQuoted;
                } else if c == '>' {
                    self.pos += 1;
                    self.emit_current_tag();
                } else {
                    self.state = State::AttributeValueUnquoted;
                }
            }
            State::AttributeValueDoubleQuoted => {
                if c == '"' {
                    self.pos += 1;
                    self.state = State::AfterAttributeValueQuoted;
                } else if c == '&' {
                    self.pos += 1;
                    let s = self.consume_char_reference(true);
                    self.cur_attr_value.push_str(&s);
                } else if c == '\0' {
                    self.pos += 1;
                    self.cur_attr_value.push('\u{FFFD}');
                } else {
                    self.pos += 1;
                    self.cur_attr_value.push(c);
                }
            }
            State::AttributeValueSingleQuoted => {
                if c == '\'' {
                    self.pos += 1;
                    self.state = State::AfterAttributeValueQuoted;
                } else if c == '&' {
                    self.pos += 1;
                    let s = self.consume_char_reference(true);
                    self.cur_attr_value.push_str(&s);
                } else if c == '\0' {
                    self.pos += 1;
                    self.cur_attr_value.push('\u{FFFD}');
                } else {
                    self.pos += 1;
                    self.cur_attr_value.push(c);
                }
            }
            State::AttributeValueUnquoted => {
                if is_ws(c) {
                    self.pos += 1;
                    self.commit_attr();
                    self.state = State::BeforeAttributeName;
                } else if c == '&' {
                    self.pos += 1;
                    let s = self.consume_char_reference(true);
                    self.cur_attr_value.push_str(&s);
                } else if c == '>' {
                    self.pos += 1;
                    self.commit_attr();
                    self.emit_current_tag();
                } else if c == '\0' {
                    self.pos += 1;
                    self.cur_attr_value.push('\u{FFFD}');
                } else {
                    self.pos += 1;
                    self.cur_attr_value.push(c);
                }
            }
            State::AfterAttributeValueQuoted => {
                if is_ws(c) {
                    self.pos += 1;
                    self.state = State::BeforeAttributeName;
                } else if c == '/' {
                    self.pos += 1;
                    self.state = State::SelfClosingStartTag;
                } else if c == '>' {
                    self.pos += 1;
                    self.emit_current_tag();
                } else {
                    self.state = State::BeforeAttributeName;
                }
            }
            State::SelfClosingStartTag => {
                if c == '>' {
                    self.pos += 1;
                    self.self_closing = true;
                    self.emit_current_tag();
                } else {
                    self.state = State::BeforeAttributeName;
                }
            }
            _ => unreachable!(),
        }
    }

    fn step_comment(&mut self, c: char) {
        match self.state {
            State::BogusComment => {
                if c == '>' {
                    self.pos += 1;
                    self.emit_current_comment();
                    self.state = State::Data;
                } else if c == '\0' {
                    self.pos += 1;
                    if let Some(comment) = self.comment.as_mut() {
                        comment.push('\u{FFFD}');
                    }
                } else {
                    self.pos += 1;
                    if let Some(comment) = self.comment.as_mut() {
                        comment.push(c);
                    }
                }
            }
            State::MarkupDeclarationOpen => {
                if self.starts_with("--") {
                    self.pos += 2;
                    self.start_comment();
                    self.state = State::CommentStart;
                } else if self.starts_with_ci("DOCTYPE") {
                    self.pos += 7;
                    self.reset_doctype();
                    self.state = State::Doctype;
                } else if self.starts_with("[CDATA[") {
                    self.pos += 7;
                    self.start_comment();
                    if let Some(comment) = self.comment.as_mut() {
                        comment.push_str("[CDATA[");
                    }
                    self.state = State::BogusComment;
                } else {
                    self.start_comment();
                    self.state = State::BogusComment;
                }
            }
            State::CommentStart => {
                if c == '-' {
                    self.pos += 1;
                    self.state = State::CommentStartDash;
                } else if c == '>' {
                    self.pos += 1;
                    self.emit_current_comment();
                    self.state = State::Data;
                } else {
                    self.state = State::Comment;
                }
            }
            State::CommentStartDash => {
                if c == '-' {
                    self.pos += 1;
                    self.state = State::CommentEnd;
                } else if c == '>' {
                    self.pos += 1;
                    self.emit_current_comment();
                    self.state = State::Data;
                } else {
                    if let Some(comment) = self.comment.as_mut() {
                        comment.push('-');
                    }
                    self.state = State::Comment;
                }
            }
            State::Comment => {
                if c == '<' {
                    self.pos += 1;
                    if let Some(comment) = self.comment.as_mut() {
                        comment.push('<');
                    }
                    self.state = State::CommentLessThanSign;
                } else if c == '-' {
                    self.pos += 1;
                    self.state = State::CommentEndDash;
                } else if c == '\0' {
                    self.pos += 1;
                    if let Some(comment) = self.comment.as_mut() {
                        comment.push('\u{FFFD}');
                    }
                } else {
                    self.pos += 1;
                    if let Some(comment) = self.comment.as_mut() {
                        comment.push(c);
                    }
                }
            }
            State::CommentLessThanSign => {
                if c == '!' {
                    self.pos += 1;
                    if let Some(comment) = self.comment.as_mut() {
                        comment.push('!');
                    }
                    self.state = State::CommentLessThanSignBang;
                } else if c == '<' {
                    self.pos += 1;
                    if let Some(comment) = self.comment.as_mut() {
                        comment.push('<');
                    }
                } else {
                    self.state = State::Comment;
                }
            }
            State::CommentLessThanSignBang => {
                if c == '-' {
                    self.pos += 1;
                    self.state = State::CommentLessThanSignBangDash;
                } else {
                    self.state = State::Comment;
                }
            }
            State::CommentLessThanSignBangDash => {
                if c == '-' {
                    self.pos += 1;
                    self.state = State::CommentLessThanSignBangDashDash;
                } else {
                    self.state = State::CommentEndDash;
                }
            }
            State::CommentLessThanSignBangDashDash => {
                self.state = State::CommentEnd;
            }
            State::CommentEndDash => {
                if c == '-' {
                    self.pos += 1;
                    self.state = State::CommentEnd;
                } else {
                    if let Some(comment) = self.comment.as_mut() {
                        comment.push('-');
                    }
                    self.state = State::Comment;
                }
            }
            State::CommentEnd => {
                if c == '>' {
                    self.pos += 1;
                    self.emit_current_comment();
                    self.state = State::Data;
                } else if c == '!' {
                    self.pos += 1;
                    self.state = State::CommentEndBang;
                } else if c == '-' {
                    self.pos += 1;
                    if let Some(comment) = self.comment.as_mut() {
                        comment.push('-');
                    }
                } else {
                    if let Some(comment) = self.comment.as_mut() {
                        comment.push_str("--");
                    }
                    self.state = State::Comment;
                }
            }
            State::CommentEndBang => {
                if c == '-' {
                    self.pos += 1;
                    if let Some(comment) = self.comment.as_mut() {
                        comment.push_str("--!");
                    }
                    self.state = State::CommentEndDash;
                } else if c == '>' {
                    self.pos += 1;
                    self.emit_current_comment();
                    self.state = State::Data;
                } else {
                    if let Some(comment) = self.comment.as_mut() {
                        comment.push_str("--!");
                    }
                    self.state = State::Comment;
                }
            }
            _ => unreachable!(),
        }
    }

    fn step_doctype_basic(&mut self, c: char) {
        match self.state {
            State::Doctype => {
                if is_ws(c) {
                    self.pos += 1;
                    self.state = State::BeforeDoctypeName;
                } else {
                    self.state = State::BeforeDoctypeName;
                }
            }
            State::BeforeDoctypeName => {
                if is_ws(c) {
                    self.pos += 1;
                } else if c == '\0' {
                    self.pos += 1;
                    self.doctype_name = Some("\u{FFFD}".to_string());
                    self.state = State::DoctypeName;
                } else if c == '>' {
                    self.pos += 1;
                    self.doctype_force_quirks = true;
                    self.emit_current_doctype();
                    self.state = State::Data;
                } else {
                    self.pos += 1;
                    self.doctype_name = Some(
                        if is_upper(c) {
                            c.to_ascii_lowercase()
                        } else {
                            c
                        }
                        .to_string(),
                    );
                    self.state = State::DoctypeName;
                }
            }
            State::DoctypeName => {
                if is_ws(c) {
                    self.pos += 1;
                    self.state = State::AfterDoctypeName;
                } else if c == '>' {
                    self.pos += 1;
                    self.emit_current_doctype();
                    self.state = State::Data;
                } else if c == '\0' {
                    self.pos += 1;
                    if let Some(name) = self.doctype_name.as_mut() {
                        name.push('\u{FFFD}');
                    }
                } else {
                    self.pos += 1;
                    if let Some(name) = self.doctype_name.as_mut() {
                        name.push(if is_upper(c) {
                            c.to_ascii_lowercase()
                        } else {
                            c
                        });
                    }
                }
            }
            State::AfterDoctypeName => {
                if is_ws(c) {
                    self.pos += 1;
                } else if c == '>' {
                    self.pos += 1;
                    self.emit_current_doctype();
                    self.state = State::Data;
                } else if self.starts_with_ci("PUBLIC") {
                    self.pos += 6;
                    self.state = State::AfterDoctypePublicKeyword;
                } else if self.starts_with_ci("SYSTEM") {
                    self.pos += 6;
                    self.state = State::AfterDoctypeSystemKeyword;
                } else {
                    self.doctype_force_quirks = true;
                    self.state = State::BogusDoctype;
                }
            }
            _ => unreachable!(),
        }
    }

    fn step_doctype_ids(&mut self, c: char) {
        match self.state {
            State::AfterDoctypePublicKeyword => {
                if is_ws(c) {
                    self.pos += 1;
                    self.state = State::BeforeDoctypePublicIdentifier;
                } else if c == '"' {
                    self.pos += 1;
                    self.doctype_public_id = Some(String::new());
                    self.state = State::DoctypePublicIdentifierDoubleQuoted;
                } else if c == '\'' {
                    self.pos += 1;
                    self.doctype_public_id = Some(String::new());
                    self.state = State::DoctypePublicIdentifierSingleQuoted;
                } else if c == '>' {
                    self.pos += 1;
                    self.doctype_force_quirks = true;
                    self.emit_current_doctype();
                    self.state = State::Data;
                } else {
                    self.doctype_force_quirks = true;
                    self.state = State::BogusDoctype;
                }
            }
            State::BeforeDoctypePublicIdentifier => {
                if is_ws(c) {
                    self.pos += 1;
                } else if c == '"' {
                    self.pos += 1;
                    self.doctype_public_id = Some(String::new());
                    self.state = State::DoctypePublicIdentifierDoubleQuoted;
                } else if c == '\'' {
                    self.pos += 1;
                    self.doctype_public_id = Some(String::new());
                    self.state = State::DoctypePublicIdentifierSingleQuoted;
                } else if c == '>' {
                    self.pos += 1;
                    self.doctype_force_quirks = true;
                    self.emit_current_doctype();
                    self.state = State::Data;
                } else {
                    self.doctype_force_quirks = true;
                    self.state = State::BogusDoctype;
                }
            }
            State::DoctypePublicIdentifierDoubleQuoted => {
                if c == '"' {
                    self.pos += 1;
                    self.state = State::AfterDoctypePublicIdentifier;
                } else if c == '\0' {
                    self.pos += 1;
                    if let Some(id) = self.doctype_public_id.as_mut() {
                        id.push('\u{FFFD}');
                    }
                } else if c == '>' {
                    self.pos += 1;
                    self.doctype_force_quirks = true;
                    self.emit_current_doctype();
                    self.state = State::Data;
                } else {
                    self.pos += 1;
                    if let Some(id) = self.doctype_public_id.as_mut() {
                        id.push(c);
                    }
                }
            }
            State::DoctypePublicIdentifierSingleQuoted => {
                if c == '\'' {
                    self.pos += 1;
                    self.state = State::AfterDoctypePublicIdentifier;
                } else if c == '\0' {
                    self.pos += 1;
                    if let Some(id) = self.doctype_public_id.as_mut() {
                        id.push('\u{FFFD}');
                    }
                } else if c == '>' {
                    self.pos += 1;
                    self.doctype_force_quirks = true;
                    self.emit_current_doctype();
                    self.state = State::Data;
                } else {
                    self.pos += 1;
                    if let Some(id) = self.doctype_public_id.as_mut() {
                        id.push(c);
                    }
                }
            }
            State::AfterDoctypePublicIdentifier => {
                if is_ws(c) {
                    self.pos += 1;
                    self.state = State::BetweenDoctypePublicAndSystemIdentifiers;
                } else if c == '>' {
                    self.pos += 1;
                    self.emit_current_doctype();
                    self.state = State::Data;
                } else if c == '"' {
                    self.pos += 1;
                    self.doctype_system_id = Some(String::new());
                    self.state = State::DoctypeSystemIdentifierDoubleQuoted;
                } else if c == '\'' {
                    self.pos += 1;
                    self.doctype_system_id = Some(String::new());
                    self.state = State::DoctypeSystemIdentifierSingleQuoted;
                } else {
                    self.doctype_force_quirks = true;
                    self.state = State::BogusDoctype;
                }
            }
            State::BetweenDoctypePublicAndSystemIdentifiers => {
                if is_ws(c) {
                    self.pos += 1;
                } else if c == '>' {
                    self.pos += 1;
                    self.emit_current_doctype();
                    self.state = State::Data;
                } else if c == '"' {
                    self.pos += 1;
                    self.doctype_system_id = Some(String::new());
                    self.state = State::DoctypeSystemIdentifierDoubleQuoted;
                } else if c == '\'' {
                    self.pos += 1;
                    self.doctype_system_id = Some(String::new());
                    self.state = State::DoctypeSystemIdentifierSingleQuoted;
                } else {
                    self.doctype_force_quirks = true;
                    self.state = State::BogusDoctype;
                }
            }
            State::AfterDoctypeSystemKeyword => {
                if is_ws(c) {
                    self.pos += 1;
                    self.state = State::BeforeDoctypeSystemIdentifier;
                } else if c == '"' {
                    self.pos += 1;
                    self.doctype_system_id = Some(String::new());
                    self.state = State::DoctypeSystemIdentifierDoubleQuoted;
                } else if c == '\'' {
                    self.pos += 1;
                    self.doctype_system_id = Some(String::new());
                    self.state = State::DoctypeSystemIdentifierSingleQuoted;
                } else if c == '>' {
                    self.pos += 1;
                    self.doctype_force_quirks = true;
                    self.emit_current_doctype();
                    self.state = State::Data;
                } else {
                    self.doctype_force_quirks = true;
                    self.state = State::BogusDoctype;
                }
            }
            State::BeforeDoctypeSystemIdentifier => {
                if is_ws(c) {
                    self.pos += 1;
                } else if c == '"' {
                    self.pos += 1;
                    self.doctype_system_id = Some(String::new());
                    self.state = State::DoctypeSystemIdentifierDoubleQuoted;
                } else if c == '\'' {
                    self.pos += 1;
                    self.doctype_system_id = Some(String::new());
                    self.state = State::DoctypeSystemIdentifierSingleQuoted;
                } else if c == '>' {
                    self.pos += 1;
                    self.doctype_force_quirks = true;
                    self.emit_current_doctype();
                    self.state = State::Data;
                } else {
                    self.doctype_force_quirks = true;
                    self.state = State::BogusDoctype;
                }
            }
            State::DoctypeSystemIdentifierDoubleQuoted => {
                if c == '"' {
                    self.pos += 1;
                    self.state = State::AfterDoctypeSystemIdentifier;
                } else if c == '\0' {
                    self.pos += 1;
                    if let Some(id) = self.doctype_system_id.as_mut() {
                        id.push('\u{FFFD}');
                    }
                } else if c == '>' {
                    self.pos += 1;
                    self.doctype_force_quirks = true;
                    self.emit_current_doctype();
                    self.state = State::Data;
                } else {
                    self.pos += 1;
                    if let Some(id) = self.doctype_system_id.as_mut() {
                        id.push(c);
                    }
                }
            }
            State::DoctypeSystemIdentifierSingleQuoted => {
                if c == '\'' {
                    self.pos += 1;
                    self.state = State::AfterDoctypeSystemIdentifier;
                } else if c == '\0' {
                    self.pos += 1;
                    if let Some(id) = self.doctype_system_id.as_mut() {
                        id.push('\u{FFFD}');
                    }
                } else if c == '>' {
                    self.pos += 1;
                    self.doctype_force_quirks = true;
                    self.emit_current_doctype();
                    self.state = State::Data;
                } else {
                    self.pos += 1;
                    if let Some(id) = self.doctype_system_id.as_mut() {
                        id.push(c);
                    }
                }
            }
            State::AfterDoctypeSystemIdentifier => {
                if is_ws(c) {
                    self.pos += 1;
                } else if c == '>' {
                    self.pos += 1;
                    self.emit_current_doctype();
                    self.state = State::Data;
                } else {
                    self.state = State::BogusDoctype;
                }
            }
            State::BogusDoctype => {
                if c == '>' {
                    self.pos += 1;
                    self.emit_current_doctype();
                    self.state = State::Data;
                } else {
                    self.pos += 1;
                }
            }
            _ => unreachable!(),
        }
    }

    fn step_script_raw(&mut self, c: char) {
        match self.state {
            State::RcdataLessThanSign => {
                if c == '/' {
                    self.pos += 1;
                    self.temp.clear();
                    self.state = State::RcdataEndTagOpen;
                } else {
                    self.emit_char('<');
                    self.state = State::Rcdata;
                }
            }
            State::RcdataEndTagOpen => {
                if is_alpha(c) {
                    self.start_tag(true);
                    self.state = State::RcdataEndTagName;
                } else {
                    self.emit_char('<');
                    self.emit_char('/');
                    self.state = State::Rcdata;
                }
            }
            State::RcdataEndTagName => {
                if is_ws(c) && self.appropriate_end_tag() {
                    self.pos += 1;
                    self.state = State::BeforeAttributeName;
                } else if c == '/' && self.appropriate_end_tag() {
                    self.pos += 1;
                    self.state = State::SelfClosingStartTag;
                } else if c == '>' && self.appropriate_end_tag() {
                    self.pos += 1;
                    self.emit_current_tag();
                } else if is_alpha(c) {
                    self.pos += 1;
                    let lower = c.to_ascii_lowercase();
                    self.tag_name.push(lower);
                    self.temp.push(lower);
                } else {
                    self.emit_char('<');
                    self.emit_char('/');
                    let temp = self.temp.clone();
                    self.emit_raw(&temp);
                    self.state = State::Rcdata;
                }
            }
            State::RawtextLessThanSign => {
                if c == '/' {
                    self.pos += 1;
                    self.temp.clear();
                    self.state = State::RawtextEndTagOpen;
                } else {
                    self.emit_char('<');
                    self.state = State::Rawtext;
                }
            }
            State::RawtextEndTagOpen => {
                if is_alpha(c) {
                    self.start_tag(true);
                    self.state = State::RawtextEndTagName;
                } else {
                    self.emit_char('<');
                    self.emit_char('/');
                    self.state = State::Rawtext;
                }
            }
            State::RawtextEndTagName => {
                if is_ws(c) && self.appropriate_end_tag() {
                    self.pos += 1;
                    self.state = State::BeforeAttributeName;
                } else if c == '/' && self.appropriate_end_tag() {
                    self.pos += 1;
                    self.state = State::SelfClosingStartTag;
                } else if c == '>' && self.appropriate_end_tag() {
                    self.pos += 1;
                    self.emit_current_tag();
                } else if is_alpha(c) {
                    self.pos += 1;
                    let lower = c.to_ascii_lowercase();
                    self.tag_name.push(lower);
                    self.temp.push(lower);
                } else {
                    self.emit_char('<');
                    self.emit_char('/');
                    let temp = self.temp.clone();
                    self.emit_raw(&temp);
                    self.state = State::Rawtext;
                }
            }
            _ => unreachable!(),
        }
    }

    fn step_script(&mut self, c: char) {
        match self.state {
            State::ScriptDataLessThanSign => {
                if c == '/' {
                    self.pos += 1;
                    self.temp.clear();
                    self.state = State::ScriptDataEndTagOpen;
                } else if c == '!' {
                    self.pos += 1;
                    self.emit_char('<');
                    self.emit_char('!');
                    self.state = State::ScriptDataEscapeStart;
                } else {
                    self.emit_char('<');
                    self.state = State::ScriptData;
                }
            }
            State::ScriptDataEndTagOpen => {
                if is_alpha(c) {
                    self.start_tag(true);
                    self.state = State::ScriptDataEndTagName;
                } else {
                    self.emit_char('<');
                    self.emit_char('/');
                    self.state = State::ScriptData;
                }
            }
            State::ScriptDataEndTagName => {
                if is_ws(c) && self.appropriate_end_tag() {
                    self.pos += 1;
                    self.state = State::BeforeAttributeName;
                } else if c == '/' && self.appropriate_end_tag() {
                    self.pos += 1;
                    self.state = State::SelfClosingStartTag;
                } else if c == '>' && self.appropriate_end_tag() {
                    self.pos += 1;
                    self.emit_current_tag();
                } else if is_alpha(c) {
                    self.pos += 1;
                    let lower = c.to_ascii_lowercase();
                    self.tag_name.push(lower);
                    self.temp.push(lower);
                } else {
                    self.emit_char('<');
                    self.emit_char('/');
                    let temp = self.temp.clone();
                    self.emit_raw(&temp);
                    self.state = State::ScriptData;
                }
            }
            State::ScriptDataEscapeStart => {
                if c == '-' {
                    self.pos += 1;
                    self.emit_char('-');
                    self.state = State::ScriptDataEscapeStartDash;
                } else {
                    self.state = State::ScriptData;
                }
            }
            State::ScriptDataEscapeStartDash => {
                if c == '-' {
                    self.pos += 1;
                    self.emit_char('-');
                    self.state = State::ScriptDataEscapedDashDash;
                } else {
                    self.state = State::ScriptData;
                }
            }
            State::ScriptDataEscaped => {
                self.pos += 1;
                match c {
                    '-' => {
                        self.emit_char('-');
                        self.state = State::ScriptDataEscapedDash;
                    }
                    '<' => self.state = State::ScriptDataEscapedLessThanSign,
                    '\0' => self.emit_char('\u{FFFD}'),
                    _ => self.emit_char(c),
                }
            }
            State::ScriptDataEscapedDash => {
                self.pos += 1;
                match c {
                    '-' => {
                        self.emit_char('-');
                        self.state = State::ScriptDataEscapedDashDash;
                    }
                    '<' => self.state = State::ScriptDataEscapedLessThanSign,
                    '\0' => {
                        self.emit_char('\u{FFFD}');
                        self.state = State::ScriptDataEscaped;
                    }
                    _ => {
                        self.emit_char(c);
                        self.state = State::ScriptDataEscaped;
                    }
                }
            }
            State::ScriptDataEscapedDashDash => {
                self.pos += 1;
                match c {
                    '-' => self.emit_char('-'),
                    '<' => self.state = State::ScriptDataEscapedLessThanSign,
                    '>' => {
                        self.emit_char('>');
                        self.state = State::ScriptData;
                    }
                    '\0' => {
                        self.emit_char('\u{FFFD}');
                        self.state = State::ScriptDataEscaped;
                    }
                    _ => {
                        self.emit_char(c);
                        self.state = State::ScriptDataEscaped;
                    }
                }
            }
            State::ScriptDataEscapedLessThanSign => {
                if c == '/' {
                    self.pos += 1;
                    self.temp.clear();
                    self.state = State::ScriptDataEscapedEndTagOpen;
                } else if is_alpha(c) {
                    self.temp.clear();
                    self.emit_char('<');
                    self.state = State::ScriptDataDoubleEscapeStart;
                } else {
                    self.emit_char('<');
                    self.state = State::ScriptDataEscaped;
                }
            }
            State::ScriptDataEscapedEndTagOpen => {
                if is_alpha(c) {
                    self.start_tag(true);
                    self.state = State::ScriptDataEscapedEndTagName;
                } else {
                    self.emit_char('<');
                    self.emit_char('/');
                    self.state = State::ScriptDataEscaped;
                }
            }
            State::ScriptDataEscapedEndTagName => {
                if is_ws(c) && self.appropriate_end_tag() {
                    self.pos += 1;
                    self.state = State::BeforeAttributeName;
                } else if c == '/' && self.appropriate_end_tag() {
                    self.pos += 1;
                    self.state = State::SelfClosingStartTag;
                } else if c == '>' && self.appropriate_end_tag() {
                    self.pos += 1;
                    self.emit_current_tag();
                } else if is_alpha(c) {
                    self.pos += 1;
                    let lower = c.to_ascii_lowercase();
                    self.tag_name.push(lower);
                    self.temp.push(lower);
                } else {
                    self.emit_char('<');
                    self.emit_char('/');
                    let temp = self.temp.clone();
                    self.emit_raw(&temp);
                    self.state = State::ScriptDataEscaped;
                }
            }
            State::ScriptDataDoubleEscapeStart => {
                if is_ws(c) || c == '/' || c == '>' {
                    self.pos += 1;
                    self.emit_char(c);
                    self.state = if self.temp == "script" {
                        State::ScriptDataDoubleEscaped
                    } else {
                        State::ScriptDataEscaped
                    };
                } else if is_alpha(c) {
                    self.pos += 1;
                    self.temp.push(c.to_ascii_lowercase());
                    self.emit_char(c);
                } else {
                    self.state = State::ScriptDataEscaped;
                }
            }
            State::ScriptDataDoubleEscaped => {
                self.pos += 1;
                match c {
                    '-' => {
                        self.emit_char('-');
                        self.state = State::ScriptDataDoubleEscapedDash;
                    }
                    '<' => {
                        self.emit_char('<');
                        self.state = State::ScriptDataDoubleEscapedLessThanSign;
                    }
                    '\0' => self.emit_char('\u{FFFD}'),
                    _ => self.emit_char(c),
                }
            }
            State::ScriptDataDoubleEscapedDash => {
                self.pos += 1;
                match c {
                    '-' => {
                        self.emit_char('-');
                        self.state = State::ScriptDataDoubleEscapedDashDash;
                    }
                    '<' => {
                        self.emit_char('<');
                        self.state = State::ScriptDataDoubleEscapedLessThanSign;
                    }
                    '\0' => {
                        self.emit_char('\u{FFFD}');
                        self.state = State::ScriptDataDoubleEscaped;
                    }
                    _ => {
                        self.emit_char(c);
                        self.state = State::ScriptDataDoubleEscaped;
                    }
                }
            }
            State::ScriptDataDoubleEscapedDashDash => {
                self.pos += 1;
                match c {
                    '-' => self.emit_char('-'),
                    '<' => {
                        self.emit_char('<');
                        self.state = State::ScriptDataDoubleEscapedLessThanSign;
                    }
                    '>' => {
                        self.emit_char('>');
                        self.state = State::ScriptData;
                    }
                    '\0' => {
                        self.emit_char('\u{FFFD}');
                        self.state = State::ScriptDataDoubleEscaped;
                    }
                    _ => {
                        self.emit_char(c);
                        self.state = State::ScriptDataDoubleEscaped;
                    }
                }
            }
            State::ScriptDataDoubleEscapedLessThanSign => {
                if c == '/' {
                    self.pos += 1;
                    self.emit_char('/');
                    self.temp.clear();
                    self.state = State::ScriptDataDoubleEscapeEnd;
                } else {
                    self.state = State::ScriptDataDoubleEscaped;
                }
            }
            State::ScriptDataDoubleEscapeEnd => {
                if is_ws(c) || c == '/' || c == '>' {
                    self.pos += 1;
                    self.emit_char(c);
                    self.state = if self.temp == "script" {
                        State::ScriptDataEscaped
                    } else {
                        State::ScriptDataDoubleEscaped
                    };
                } else if is_alpha(c) {
                    self.pos += 1;
                    self.temp.push(c.to_ascii_lowercase());
                    self.emit_char(c);
                } else {
                    self.state = State::ScriptDataDoubleEscaped;
                }
            }
            _ => unreachable!(),
        }
    }

    fn finish_eof(&mut self) {
        match self.state {
            State::TagOpen
            | State::RcdataLessThanSign
            | State::RawtextLessThanSign
            | State::ScriptDataLessThanSign => self.emit_char('<'),
            State::ScriptDataEscapeStart => {}
            State::CdataSectionBracket => self.emit_char(']'),
            State::CdataSectionEnd => {
                self.emit_char(']');
                self.emit_char(']');
            }
            State::MarkupDeclarationOpen => {
                self.start_comment();
                self.emit_current_comment();
            }
            State::EndTagOpen
            | State::RcdataEndTagOpen
            | State::RawtextEndTagOpen
            | State::ScriptDataEndTagOpen
            | State::ScriptDataEscapedEndTagOpen => {
                self.emit_char('<');
                self.emit_char('/');
            }
            State::RcdataEndTagName
            | State::RawtextEndTagName
            | State::ScriptDataEndTagName
            | State::ScriptDataEscapedEndTagName => {
                self.emit_char('<');
                self.emit_char('/');
                let temp = self.temp.clone();
                self.emit_raw(&temp);
            }
            State::CommentStart
            | State::CommentStartDash
            | State::Comment
            | State::CommentLessThanSign
            | State::CommentLessThanSignBang
            | State::CommentLessThanSignBangDash
            | State::CommentLessThanSignBangDashDash
            | State::CommentEndDash
            | State::CommentEnd
            | State::CommentEndBang
            | State::BogusComment => {
                if self.comment.is_some() {
                    self.emit_current_comment();
                }
            }
            State::Doctype
            | State::BeforeDoctypeName
            | State::DoctypeName
            | State::AfterDoctypeName
            | State::AfterDoctypePublicKeyword
            | State::BeforeDoctypePublicIdentifier
            | State::DoctypePublicIdentifierDoubleQuoted
            | State::DoctypePublicIdentifierSingleQuoted
            | State::AfterDoctypePublicIdentifier
            | State::BetweenDoctypePublicAndSystemIdentifiers
            | State::AfterDoctypeSystemKeyword
            | State::BeforeDoctypeSystemIdentifier
            | State::DoctypeSystemIdentifierDoubleQuoted
            | State::DoctypeSystemIdentifierSingleQuoted
            | State::AfterDoctypeSystemIdentifier => {
                self.doctype_force_quirks = true;
                self.emit_current_doctype();
            }
            State::BogusDoctype => self.emit_current_doctype(),
            State::TagName
            | State::BeforeAttributeName
            | State::AttributeName
            | State::AfterAttributeName
            | State::BeforeAttributeValue
            | State::AttributeValueDoubleQuoted
            | State::AttributeValueSingleQuoted
            | State::AttributeValueUnquoted
            | State::AfterAttributeValueQuoted
            | State::SelfClosingStartTag => {}
            _ => {}
        }
    }

    fn reset_tag(&mut self) {
        self.tag_name.clear();
        self.is_end_tag = false;
        self.self_closing = false;
        self.attrs.clear();
        self.attr_seen.clear();
    }

    fn reset_attr(&mut self) {
        self.cur_attr_name.clear();
        self.cur_attr_value.clear();
        self.attr_active = false;
    }

    fn reset_comment(&mut self) {
        self.comment = None;
    }

    fn reset_doctype(&mut self) {
        self.doctype_name = None;
        self.doctype_public_id = None;
        self.doctype_system_id = None;
        self.doctype_force_quirks = false;
    }

    fn start_tag(&mut self, is_end: bool) {
        self.reset_tag();
        self.is_end_tag = is_end;
        self.reset_attr();
    }

    fn start_attr(&mut self, initial: &str) {
        self.reset_attr();
        self.attr_active = true;
        self.cur_attr_name.push_str(initial);
    }

    fn commit_attr(&mut self) {
        if !self.attr_active {
            return;
        }
        let name = std::mem::take(&mut self.cur_attr_name);
        let value = std::mem::take(&mut self.cur_attr_value);
        if name.is_empty() {
            self.attr_active = false;
            return;
        }
        if self.attr_seen.insert(name.clone()) {
            self.attrs.push((name, value));
        }
        self.attr_active = false;
    }

    fn emit_current_tag(&mut self) {
        self.commit_attr();
        if self.is_end_tag {
            self.tokens.push(HtmlToken::EndTag(self.tag_name.clone()));
        } else {
            self.last_start_tag = Some(self.tag_name.clone());
            let attrs = self.attrs.clone();
            self.tokens.push(HtmlToken::StartTag {
                name: self.tag_name.clone(),
                attrs,
                self_closing: self.self_closing,
            });
        }
        self.state = State::Data;
        self.reset_tag();
    }

    fn start_comment(&mut self) {
        self.comment = Some(String::new());
    }

    fn emit_current_comment(&mut self) {
        let mut data = self.comment.take().unwrap_or_default();
        if self.xml_coercion {
            data = data.replace("--", "- -");
        }
        self.tokens.push(HtmlToken::Comment(data));
    }

    fn emit_current_doctype(&mut self) {
        self.tokens.push(HtmlToken::Doctype {
            name: self.doctype_name.take(),
            public_id: self.doctype_public_id.take(),
            system_id: self.doctype_system_id.take(),
            correctness: !self.doctype_force_quirks,
        });
        self.doctype_name = None;
        self.doctype_public_id = None;
        self.doctype_system_id = None;
        self.doctype_force_quirks = false;
        self.state = State::Data;
    }

    fn emit_char(&mut self, c: char) {
        let mut buf = [0u8; 4];
        self.emit_str(c.encode_utf8(&mut buf));
    }

    fn emit_raw(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        self.emit_str(text);
    }

    fn emit_str(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        if let Some(HtmlToken::Character(last)) = self.tokens.last_mut() {
            last.push_str(text);
        } else {
            self.tokens.push(HtmlToken::Character(text.to_string()));
        }
    }

    fn appropriate_end_tag(&self) -> bool {
        self.last_start_tag.as_deref() == Some(self.tag_name.as_str())
    }

    fn consume_char_reference(&mut self, in_attr: bool) -> String {
        let start = self.pos;
        if self.current() == Some('#') {
            self.pos += 1;
            return self.numeric_character_reference(start);
        }
        let mut matched_key: Option<String> = None;
        let mut matched_value = String::new();
        let maxlen = self.entity_max.min(self.len - self.pos);
        for length in 1..=maxlen {
            let key: String = self.chars[self.pos..self.pos + length].iter().collect();
            if let Some(value) = self.entity_map.get(&key) {
                matched_key = Some(key);
                matched_value = value.clone();
            }
        }
        if let Some(key) = matched_key {
            let key_len = key.chars().count();
            let next = self.chars.get(self.pos + key_len).copied();
            if in_attr && !key.ends_with(';') && next.is_some_and(|n| n == '=' || is_alnum(n)) {
                self.pos = start;
                return "&".to_string();
            }
            self.pos += key_len;
            return matched_value;
        }
        self.pos = start;
        "&".to_string()
    }

    fn numeric_character_reference(&mut self, start: usize) -> String {
        let mut hex = false;
        if matches!(self.current(), Some('x') | Some('X')) {
            hex = true;
            self.pos += 1;
        }
        let digits_start = self.pos;
        let mut value: u64 = 0;
        let mut overflow = false;
        while let Some(c) = self.current() {
            let digit = if hex {
                c.to_digit(16)
            } else if c.is_ascii_digit() {
                c.to_digit(10)
            } else {
                None
            };
            let Some(digit) = digit else { break };
            self.pos += 1;
            if value > 0x110000 {
                overflow = true;
            } else {
                value = value * if hex { 16 } else { 10 } + digit as u64;
            }
        }
        if self.pos == digits_start {
            self.pos = start;
            return "&".to_string();
        }
        if self.current() == Some(';') {
            self.pos += 1;
        }
        let mut cp: u32 = if overflow { 0xFFFD } else { value as u32 };
        if cp == 0 || cp > 0x10FFFF || (0xD800..=0xDFFF).contains(&cp) {
            cp = 0xFFFD;
        }
        let mapped = match cp {
            0x80 => 0x20AC,
            0x82 => 0x201A,
            0x83 => 0x0192,
            0x84 => 0x201E,
            0x85 => 0x2026,
            0x86 => 0x2020,
            0x87 => 0x2021,
            0x88 => 0x02C6,
            0x89 => 0x2030,
            0x8A => 0x0160,
            0x8B => 0x2039,
            0x8C => 0x0152,
            0x8E => 0x017D,
            0x91 => 0x2018,
            0x92 => 0x2019,
            0x93 => 0x201C,
            0x94 => 0x201D,
            0x95 => 0x2022,
            0x96 => 0x2013,
            0x97 => 0x2014,
            0x98 => 0x02DC,
            0x99 => 0x2122,
            0x9A => 0x0161,
            0x9B => 0x203A,
            0x9C => 0x0153,
            0x9E => 0x017E,
            0x9F => 0x0178,
            other => other,
        };
        char::from_u32(mapped).unwrap_or('\u{FFFD}').to_string()
    }
}
