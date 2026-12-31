//! HTML token-stream serializer (html5lib serializer semantics).
//!
//! Mirrors the Ruby `Moxml::HtmlSerializer` (moxml-ruby#988). Accepts
//! the neutral html5lib token-stream shape as `serde_json::Value`:
//!
//! * `["StartTag", namespace, name, attrs]`
//! * `["EmptyTag", name, attrs]`
//! * `["EndTag", namespace, name]`
//! * `["Characters", text]` / `["SpaceCharacters", text]`
//! * `["Comment", text]` / `["Entity", text]`
//! * `["Doctype", name, public_id, system_id]`
//!
//! `attrs` is an array of `{namespace, name, value}` objects or a map
//! from attribute name to value (an empty object is allowed).

use serde_json::Value;

/// Attribute quoting policy (`quote_attr_values` option).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuoteAttrValues {
    Legacy,
    Spec,
    Always,
}

/// Serializer options matching html5lib's serializer defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerializerOptions {
    pub quote_attr_values: QuoteAttrValues,
    pub quote_char: String,
    pub use_best_quote_char: bool,
    pub omit_optional_tags: bool,
    pub minimize_boolean_attributes: bool,
    pub use_trailing_solidus: bool,
    pub space_before_trailing_solidus: bool,
    pub escape_lt_in_attrs: bool,
    pub escape_rcdata: bool,
    pub alphabetical_attributes: bool,
    pub inject_meta_charset: bool,
    pub strip_whitespace: bool,
    pub encoding: Option<String>,
}

impl Default for SerializerOptions {
    fn default() -> Self {
        SerializerOptions {
            quote_attr_values: QuoteAttrValues::Legacy,
            quote_char: "\"".to_string(),
            use_best_quote_char: true,
            omit_optional_tags: true,
            minimize_boolean_attributes: true,
            use_trailing_solidus: false,
            space_before_trailing_solidus: true,
            escape_lt_in_attrs: false,
            escape_rcdata: false,
            alphabetical_attributes: true,
            inject_meta_charset: true,
            strip_whitespace: false,
            encoding: None,
        }
    }
}

impl SerializerOptions {
    /// Parses serializer options from a JSON object (html5lib test shape).
    pub fn from_json(options: &Value) -> Result<Self, SerializerError> {
        let mut out = SerializerOptions::default();
        if options.is_null() {
            return Ok(out);
        }
        let obj = options
            .as_object()
            .ok_or_else(|| SerializerError::InvalidOption("options must be an object".into()))?;
        let mut quote_char_explicit = false;
        for (key, value) in obj {
            match key.as_str() {
                "quote_attr_values" => {
                    out.quote_attr_values = match value {
                        Value::String(s) => match s.as_str() {
                            "legacy" => QuoteAttrValues::Legacy,
                            "spec" => QuoteAttrValues::Spec,
                            "always" => QuoteAttrValues::Always,
                            other => {
                                return Err(SerializerError::UnknownQuoteAttrValues(
                                    other.to_string(),
                                ))
                            }
                        },
                        Value::Bool(true) => QuoteAttrValues::Always,
                        Value::Bool(false) => QuoteAttrValues::Legacy,
                        _ => {
                            return Err(SerializerError::InvalidOption(
                                "quote_attr_values must be always, spec or legacy".into(),
                            ))
                        }
                    };
                }
                "quote_char" => {
                    let s = value.as_str().ok_or_else(|| {
                        SerializerError::InvalidOption("quote_char must be a string".into())
                    })?;
                    out.quote_char = s.to_string();
                    quote_char_explicit = true;
                }
                "use_best_quote_char" => {
                    out.use_best_quote_char = bool_option(key, value)?;
                }
                "omit_optional_tags" => out.omit_optional_tags = bool_option(key, value)?,
                "minimize_boolean_attributes" => {
                    out.minimize_boolean_attributes = bool_option(key, value)?;
                }
                "use_trailing_solidus" => out.use_trailing_solidus = bool_option(key, value)?,
                "space_before_trailing_solidus" => {
                    out.space_before_trailing_solidus = bool_option(key, value)?;
                }
                "escape_lt_in_attrs" => out.escape_lt_in_attrs = bool_option(key, value)?,
                "escape_rcdata" => out.escape_rcdata = bool_option(key, value)?,
                "alphabetical_attributes" => {
                    out.alphabetical_attributes = bool_option(key, value)?;
                }
                "inject_meta_charset" => out.inject_meta_charset = bool_option(key, value)?,
                "strip_whitespace" => out.strip_whitespace = bool_option(key, value)?,
                "encoding" => {
                    out.encoding = match value {
                        Value::Null => None,
                        Value::String(s) => Some(s.clone()),
                        _ => {
                            return Err(SerializerError::InvalidOption(
                                "encoding must be a string".into(),
                            ))
                        }
                    };
                }
                other => return Err(SerializerError::UnknownOption(other.to_string())),
            }
        }
        if quote_char_explicit {
            out.use_best_quote_char = false;
        }
        Ok(out)
    }
}

/// Serializer errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SerializerError {
    UnknownOption(String),
    InvalidOption(String),
    UnknownQuoteAttrValues(String),
    InvalidToken(String),
}

impl std::fmt::Display for SerializerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SerializerError::UnknownOption(option) => {
                write!(f, "unknown serializer option: {option}")
            }
            SerializerError::InvalidOption(message) => write!(f, "{message}"),
            SerializerError::UnknownQuoteAttrValues(value) => write!(
                f,
                "quote_attr_values must be always, spec or legacy (got {value:?})"
            ),
            SerializerError::InvalidToken(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for SerializerError {}

fn bool_option(key: &str, value: &Value) -> Result<bool, SerializerError> {
    value
        .as_bool()
        .ok_or_else(|| SerializerError::InvalidOption(format!("{key} must be a boolean")))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Attr {
    namespace: Option<String>,
    name: String,
    value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Token {
    kind: String,
    name: String,
    data: String,
    attrs: Vec<Attr>,
    public_id: Option<String>,
    system_id: Option<String>,
}

impl Token {
    fn empty_tag(name: &str, attrs: Vec<Attr>) -> Self {
        Token {
            kind: "EmptyTag".to_string(),
            name: name.to_string(),
            data: String::new(),
            attrs,
            public_id: None,
            system_id: None,
        }
    }

    fn end_tag(name: &str) -> Self {
        Token {
            kind: "EndTag".to_string(),
            name: name.to_string(),
            data: String::new(),
            attrs: Vec::new(),
            public_id: None,
            system_id: None,
        }
    }
}

/// Serializes html5lib token-stream `tokens` with default options.
pub fn serialize(tokens: &[Value]) -> Result<String, SerializerError> {
    serialize_impl(tokens, &SerializerOptions::default())
}

/// Serializes html5lib token-stream `tokens` with explicit options.
pub fn serialize_with_options(
    tokens: &[Value],
    options: &SerializerOptions,
) -> Result<String, SerializerError> {
    serialize_impl(tokens, options)
}

/// Serializes html5lib token-stream `tokens` with JSON-shaped options
/// (as read from html5lib-tests `serializer/*.test`).
pub fn serialize_with_json_options(
    tokens: &[Value],
    options: &Value,
) -> Result<String, SerializerError> {
    let opts = SerializerOptions::from_json(options)?;
    serialize_impl(tokens, &opts)
}

fn serialize_impl(tokens: &[Value], opts: &SerializerOptions) -> Result<String, SerializerError> {
    let mut normalized: Vec<Token> = tokens.iter().map(normalize_token).collect();
    if let (Some(encoding), true) = (opts.encoding.as_deref(), opts.inject_meta_charset) {
        normalized = inject_meta_charset(normalized, encoding);
    }
    if opts.alphabetical_attributes {
        normalized = alphabetical_attributes(normalized);
    }
    if opts.strip_whitespace {
        normalized = strip_whitespace(normalized);
    }
    if opts.omit_optional_tags {
        normalized = omit_optional_tags(normalized);
    }
    Ok(render(&normalized, opts))
}

fn value_to_string(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Number(n)) => n.to_string(),
        Some(other) => other.to_string(),
    }
}

fn normalize_attrs(attrs: Option<&Value>) -> Vec<Attr> {
    match attrs {
        Some(Value::Array(items)) => items
            .iter()
            .map(|attr| {
                let namespace = match attr.get("namespace") {
                    Some(Value::String(s)) => Some(s.clone()),
                    Some(Value::Null) | None => None,
                    Some(other) => Some(other.to_string()),
                };
                Attr {
                    namespace,
                    name: value_to_string(attr.get("name")),
                    value: value_to_string(attr.get("value")),
                }
            })
            .collect(),
        Some(Value::Object(map)) => map
            .iter()
            .map(|(name, value)| Attr {
                namespace: None,
                name: name.clone(),
                value: value_to_string(Some(value)),
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn token_item(token: &Value, index: usize) -> Option<&Value> {
    token.as_array().and_then(|items| items.get(index))
}

fn normalize_token(token: &Value) -> Token {
    let kind = value_to_string(token_item(token, 0));
    match kind.as_str() {
        "StartTag" => Token {
            kind,
            name: value_to_string(token_item(token, 2)),
            data: String::new(),
            attrs: normalize_attrs(token_item(token, 3)),
            public_id: None,
            system_id: None,
        },
        "EmptyTag" => Token {
            kind,
            name: value_to_string(token_item(token, 1)),
            data: String::new(),
            attrs: normalize_attrs(token_item(token, 2)),
            public_id: None,
            system_id: None,
        },
        "EndTag" => {
            let name = match token_item(token, 2) {
                Some(Value::Null) | None => value_to_string(token_item(token, 1)),
                Some(value) => value_to_string(Some(value)),
            };
            Token {
                kind,
                name,
                data: String::new(),
                attrs: Vec::new(),
                public_id: None,
                system_id: None,
            }
        }
        "Characters" => {
            let data = value_to_string(token_item(token, 1));
            let normalized = if !data.is_empty()
                && data
                    .chars()
                    .all(|c| matches!(c, '\t' | '\n' | '\x0c' | '\r' | ' '))
            {
                "SpaceCharacters"
            } else {
                "Characters"
            };
            Token {
                kind: normalized.to_string(),
                name: data.clone(),
                data,
                attrs: Vec::new(),
                public_id: None,
                system_id: None,
            }
        }
        "SpaceCharacters" | "Comment" | "Entity" => {
            let data = value_to_string(token_item(token, 1));
            Token {
                kind,
                name: data.clone(),
                data,
                attrs: Vec::new(),
                public_id: None,
                system_id: None,
            }
        }
        "Doctype" => {
            let public_id = match token_item(token, 2) {
                Some(Value::Null) | None => None,
                Some(value) => Some(value_to_string(Some(value))),
            };
            let system_id = match token_item(token, 3) {
                Some(Value::Null) | None => None,
                Some(value) => Some(value_to_string(Some(value))),
            };
            Token {
                kind,
                name: value_to_string(token_item(token, 1)),
                data: String::new(),
                attrs: Vec::new(),
                public_id,
                system_id,
            }
        }
        _ => Token {
            kind,
            name: String::new(),
            data: value_to_string(token_item(token, 1)),
            attrs: Vec::new(),
            public_id: None,
            system_id: None,
        },
    }
}

// --- filters ---------------------------------------------------------

fn inject_meta_charset(tokens: Vec<Token>, encoding: &str) -> Vec<Token> {
    let mut out: Vec<Token> = Vec::new();
    let mut state = "pre_head";
    let mut meta_found = false;
    let mut pending: Vec<Token> = Vec::new();
    let meta_token = || {
        Token::empty_tag(
            "meta",
            vec![Attr {
                namespace: None,
                name: "charset".to_string(),
                value: encoding.to_string(),
            }],
        )
    };
    for mut token in tokens {
        match token.kind.as_str() {
            "StartTag" => {
                if token.name.eq_ignore_ascii_case("head") {
                    state = "in_head";
                }
            }
            "EmptyTag" => {
                if token.name.eq_ignore_ascii_case("meta") {
                    let mut has_http_equiv_content_type = false;
                    let mut charset_found = false;
                    for attr in &mut token.attrs {
                        if attr.namespace.is_some() {
                            continue;
                        }
                        let lname = attr.name.to_ascii_lowercase();
                        if lname == "charset" {
                            attr.value = encoding.to_string();
                            meta_found = true;
                            charset_found = true;
                            break;
                        } else if attr.name == "http-equiv"
                            && attr.value.eq_ignore_ascii_case("content-type")
                        {
                            has_http_equiv_content_type = true;
                        }
                    }
                    if !charset_found && has_http_equiv_content_type {
                        if let Some(content) = token
                            .attrs
                            .iter_mut()
                            .find(|a| a.namespace.is_none() && a.name == "content")
                        {
                            content.value = format!("text/html; charset={encoding}");
                            meta_found = true;
                        }
                    }
                } else if token.name.eq_ignore_ascii_case("head") && !meta_found {
                    out.push(token);
                    out.push(meta_token());
                    out.push(Token::end_tag("head"));
                    meta_found = true;
                    continue;
                }
            }
            "EndTag" => {
                if token.name.eq_ignore_ascii_case("head") && !pending.is_empty() {
                    out.push(pending.remove(0));
                    if !meta_found {
                        out.push(meta_token());
                    }
                    out.extend(pending.drain(..));
                    meta_found = true;
                    state = "post_head";
                }
            }
            _ => {}
        }
        if state == "in_head" {
            pending.push(token);
        } else {
            out.push(token);
        }
    }
    out
}

fn alphabetical_attributes(tokens: Vec<Token>) -> Vec<Token> {
    tokens
        .into_iter()
        .map(|mut token| {
            if matches!(token.kind.as_str(), "StartTag" | "EmptyTag") {
                token.attrs.sort_by(|a, b| a.name.cmp(&b.name));
            }
            token
        })
        .collect()
}

fn strip_whitespace(tokens: Vec<Token>) -> Vec<Token> {
    let mut preserve = 0usize;
    tokens
        .into_iter()
        .map(|mut token| {
            match token.kind.as_str() {
                "StartTag"
                    if preserve > 0
                        || token.name == "pre"
                        || token.name == "textarea"
                        || RCDATA_ELEMENTS.contains(&token.name.as_str()) =>
                {
                    preserve += 1;
                }
                "EndTag" if preserve > 0 => preserve -= 1,
                "SpaceCharacters" if preserve == 0 && !token.data.is_empty() => {
                    token.data = " ".to_string();
                }
                "Characters" if preserve == 0 => {
                    token.data = collapse_space_runs(&token.data);
                }
                _ => {}
            }
            token
        })
        .collect()
}

fn collapse_space_runs(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_run = false;
    for ch in text.chars() {
        if matches!(ch, '\t' | '\n' | '\x0c' | '\r' | ' ') {
            if !in_run {
                out.push(' ');
                in_run = true;
            }
        } else {
            out.push(ch);
            in_run = false;
        }
    }
    out
}

fn omit_optional_tags(tokens: Vec<Token>) -> Vec<Token> {
    let mut keep = Vec::new();
    for (index, token) in tokens.iter().enumerate() {
        let previous = if index > 0 {
            tokens.get(index - 1)
        } else {
            None
        };
        let following = tokens.get(index + 1);
        match token.kind.as_str() {
            "StartTag" => {
                if !token.attrs.is_empty() || !optional_start(&token.name, previous, following) {
                    keep.push(token.clone());
                }
            }
            "EndTag" => {
                if !optional_end(&token.name, following) {
                    keep.push(token.clone());
                }
            }
            _ => keep.push(token.clone()),
        }
    }
    keep
}

fn space_like(token: Option<&Token>) -> bool {
    match token {
        Some(t) => {
            t.kind == "SpaceCharacters"
                || (t.kind == "Characters"
                    && t.data
                        .chars()
                        .next()
                        .is_some_and(|c| matches!(c, '\t' | '\n' | '\x0c' | '\r' | ' ')))
        }
        None => false,
    }
}

fn comment_like(token: Option<&Token>) -> bool {
    token.is_some_and(|t| t.kind == "Comment")
}

fn kind_of(token: Option<&Token>) -> Option<&str> {
    token.map(|t| t.kind.as_str())
}

fn optional_start(tagname: &str, previous: Option<&Token>, following: Option<&Token>) -> bool {
    let next_type = kind_of(following);
    match tagname {
        "html" => !comment_like(following) && !space_like(following),
        "head" => match next_type {
            Some("StartTag") | Some("EmptyTag") => true,
            Some("EndTag") => following.is_some_and(|t| t.name == "head"),
            _ => false,
        },
        "body" => {
            if comment_like(following) || space_like(following) {
                return false;
            }
            if next_type == Some("StartTag") {
                return !following.is_some_and(|t| matches!(t.name.as_str(), "script" | "style"));
            }
            true
        }
        "colgroup" => match next_type {
            Some("StartTag") | Some("EmptyTag") => following.is_some_and(|t| t.name == "col"),
            _ => false,
        },
        "tbody" => {
            if next_type != Some("StartTag") {
                return false;
            }
            if previous.is_some_and(|t| {
                t.kind == "EndTag" && matches!(t.name.as_str(), "tbody" | "thead" | "tfoot")
            }) {
                return false;
            }
            following.is_some_and(|t| t.name == "tr")
        }
        _ => false,
    }
}

fn optional_end(tagname: &str, following: Option<&Token>) -> bool {
    let next_type = kind_of(following);
    let following_name = following.map(|t| t.name.as_str());
    match tagname {
        "html" | "head" | "body" => {
            following.is_none() || (!comment_like(following) && !space_like(following))
        }
        "li" | "optgroup" | "tr" => {
            if next_type == Some("StartTag") {
                following_name == Some(tagname)
            } else {
                next_type == Some("EndTag") || next_type.is_none()
            }
        }
        "dt" | "dd" => {
            if next_type == Some("StartTag") {
                matches!(following_name, Some("dt") | Some("dd"))
            } else if tagname == "dd" {
                next_type == Some("EndTag") || next_type.is_none()
            } else {
                false
            }
        }
        "p" => {
            if matches!(next_type, Some("StartTag") | Some("EmptyTag")) {
                matches!(
                    following_name,
                    Some(
                        "address"
                            | "article"
                            | "aside"
                            | "blockquote"
                            | "datagrid"
                            | "dialog"
                            | "dir"
                            | "div"
                            | "dl"
                            | "fieldset"
                            | "footer"
                            | "form"
                            | "h1"
                            | "h2"
                            | "h3"
                            | "h4"
                            | "h5"
                            | "h6"
                            | "header"
                            | "hr"
                            | "menu"
                            | "nav"
                            | "ol"
                            | "p"
                            | "pre"
                            | "section"
                            | "table"
                            | "ul"
                    )
                )
            } else {
                next_type == Some("EndTag") || next_type.is_none()
            }
        }
        "option" => {
            if next_type == Some("StartTag") {
                matches!(following_name, Some("option") | Some("optgroup"))
            } else {
                next_type == Some("EndTag") || next_type.is_none()
            }
        }
        "rt" | "rp" => {
            if next_type == Some("StartTag") {
                matches!(following_name, Some("rt") | Some("rp"))
            } else {
                next_type == Some("EndTag") || next_type.is_none()
            }
        }
        "colgroup" => {
            if comment_like(following) || space_like(following) {
                false
            } else if next_type == Some("StartTag") {
                following_name != Some("colgroup")
            } else {
                true
            }
        }
        "thead" | "tbody" => {
            if next_type == Some("StartTag") {
                matches!(following_name, Some("tbody") | Some("tfoot"))
            } else if tagname == "tbody" {
                next_type == Some("EndTag") || next_type.is_none()
            } else {
                false
            }
        }
        "tfoot" => {
            if next_type == Some("StartTag") {
                following_name == Some("tbody")
            } else {
                next_type == Some("EndTag") || next_type.is_none()
            }
        }
        "td" | "th" => {
            if next_type == Some("StartTag") {
                matches!(following_name, Some("td") | Some("th"))
            } else {
                next_type == Some("EndTag") || next_type.is_none()
            }
        }
        _ => false,
    }
}

// --- rendering -------------------------------------------------------

const VOID_ELEMENTS: [&str; 14] = [
    "area",
    "base",
    "br",
    "col",
    "command",
    "embed",
    "event-source",
    "hr",
    "img",
    "input",
    "link",
    "meta",
    "param",
    "source",
];

const RCDATA_ELEMENTS: [&str; 7] = [
    "iframe", "noembed", "noframes", "noscript", "script", "style", "xmp",
];

fn is_rdata_element(name: &str) -> bool {
    RCDATA_ELEMENTS.contains(&name)
}

fn is_void_element(name: &str) -> bool {
    VOID_ELEMENTS.contains(&name)
}

fn boolean_attributes(name: &str) -> Option<&'static [&'static str]> {
    match name {
        "" => Some(&["irrelevant", "itemscope"]),
        "style" => Some(&["scoped"]),
        "img" => Some(&["ismap"]),
        "audio" => Some(&["autoplay", "controls"]),
        "video" => Some(&["autoplay", "controls"]),
        "script" => Some(&["async", "defer"]),
        "details" => Some(&["open"]),
        "datagrid" => Some(&["disabled", "multiple"]),
        "command" => Some(&["checked", "default", "disabled", "hidden"]),
        "hr" => Some(&["noshade"]),
        "menu" => Some(&["autosubmit"]),
        "fieldset" => Some(&["disabled", "readonly"]),
        "option" => Some(&["disabled", "readonly", "selected"]),
        "optgroup" => Some(&["disabled", "readonly"]),
        "button" => Some(&["autofocus", "disabled"]),
        "input" => Some(&[
            "autofocus",
            "checked",
            "disabled",
            "ismap",
            "readonly",
            "required",
        ]),
        "select" => Some(&["autofocus", "disabled", "multiple", "readonly"]),
        "output" => Some(&["disabled", "readonly"]),
        "iframe" => Some(&["seamless"]),
        _ => None,
    }
}

fn is_boolean_attribute(tagname: &str, attrname: &str) -> bool {
    boolean_attributes("").unwrap_or(&[]).contains(&attrname)
        || boolean_attributes(tagname)
            .unwrap_or(&[])
            .contains(&attrname)
}

fn render(tokens: &[Token], options: &SerializerOptions) -> String {
    let mut out = String::new();
    let mut in_cdata = false;
    for token in tokens {
        match token.kind.as_str() {
            "Doctype" => out.push_str(&render_doctype(token)),
            "Characters" | "SpaceCharacters" => {
                if token.kind == "SpaceCharacters" || in_cdata {
                    out.push_str(&token.data);
                } else {
                    out.push_str(&escape_text(&token.data));
                }
            }
            "StartTag" | "EmptyTag" => {
                let name = token.name.as_str();
                out.push('<');
                out.push_str(name);
                if is_rdata_element(name) && !options.escape_rcdata {
                    in_cdata = true;
                }
                for attr in &token.attrs {
                    out.push(' ');
                    out.push_str(&attr.name);
                    if options.minimize_boolean_attributes && is_boolean_attribute(name, &attr.name)
                    {
                        continue;
                    }
                    out.push('=');
                    out.push_str(&render_attr_value(&attr.value, options));
                }
                if is_void_element(name) && options.use_trailing_solidus {
                    out.push_str(if options.space_before_trailing_solidus {
                        " /"
                    } else {
                        "/"
                    });
                }
                out.push('>');
            }
            "EndTag" => {
                let name = token.name.as_str();
                if is_rdata_element(name) {
                    in_cdata = false;
                }
                out.push_str("</");
                out.push_str(name);
                out.push('>');
            }
            "Comment" => {
                out.push_str("<!--");
                out.push_str(&token.data);
                out.push_str("-->");
            }
            "Entity" => {
                out.push('&');
                out.push_str(&token.name);
                out.push(';');
            }
            _ => {}
        }
    }
    out
}

fn render_doctype(token: &Token) -> String {
    let mut doctype = format!("<!DOCTYPE {}", token.name);
    let public_id = token.public_id.as_deref().filter(|s| !s.is_empty());
    let system_id = token.system_id.as_deref().filter(|s| !s.is_empty());
    if let Some(public_id) = public_id {
        doctype.push_str(&format!(" PUBLIC \"{public_id}\""));
    } else if system_id.is_some() {
        doctype.push_str(" SYSTEM");
    }
    if let Some(system_id) = system_id {
        let quote = if system_id.contains('"') && !system_id.contains('\'') {
            '\''
        } else {
            '"'
        };
        doctype.push_str(&format!(" {quote}{system_id}{quote}"));
    }
    doctype.push('>');
    doctype
}

fn render_attr_value(value: &str, options: &SerializerOptions) -> String {
    let quote = match options.quote_attr_values {
        QuoteAttrValues::Always => true,
        QuoteAttrValues::Spec => {
            value.is_empty()
                || value.chars().any(|c| {
                    matches!(
                        c,
                        '\t' | '\n' | '\x0c' | '\r' | ' ' | '"' | '\'' | '=' | '<' | '>' | '`'
                    )
                })
        }
        QuoteAttrValues::Legacy => {
            value.is_empty()
                || value.chars().any(|c| {
                    let n = c as u32;
                    (n <= 0x0A)
                        || (0x0C..=0x20).contains(&n)
                        || matches!(c, '"' | '\'' | '=' | '`' | '>')
                })
        }
    };
    let mut escaped = value.replace('&', "&amp;").replace('<', "&lt;");
    if quote {
        escaped = escaped.replace('>', "&gt;");
    }
    if !quote {
        return escaped;
    }
    let mut quote_char = options.quote_char.as_str();
    if options.use_best_quote_char {
        if escaped.contains('\'') && !escaped.contains('"') {
            quote_char = "\"";
        }
        if escaped.contains('"') && !escaped.contains('\'') {
            quote_char = "'";
        }
    }
    escaped = if quote_char == "'" {
        escaped.replace('\'', "&#39;")
    } else {
        escaped.replace('"', "&quot;")
    };
    format!("{quote_char}{escaped}{quote_char}")
}

fn escape_text(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn serializes_start_end_tags_attributes_and_escaping() {
        let tokens = vec![
            json!(["StartTag", "http://www.w3.org/1999/xhtml", "span", [{"namespace": null, "name": "title", "value": "test \"with\" &quot;"}]]),
            json!(["Characters", "a<b>&c"]),
            json!(["EndTag", "http://www.w3.org/1999/xhtml", "span"]),
        ];
        assert_eq!(
            serialize(&tokens).unwrap(),
            "<span title='test \"with\" &amp;quot;'>a&lt;b&gt;&amp;c</span>"
        );
    }

    #[test]
    fn serializes_void_doctype_comment_and_rcdata_tokens() {
        let tokens = vec![
            json!(["Doctype", "HTML"]),
            json!(["EmptyTag", "img", {}]),
            json!(["Comment", "note"]),
            json!(["StartTag", "http://www.w3.org/1999/xhtml", "script", {}]),
            json!(["Characters", "a<b>"]),
        ];
        assert_eq!(
            serialize(&tokens).unwrap(),
            "<!DOCTYPE HTML><img><!--note--><script>a<b>"
        );
    }

    #[test]
    fn omits_optional_tags_by_default() {
        let tokens = vec![
            json!(["StartTag", "http://www.w3.org/1999/xhtml", "html", {}]),
            json!(["StartTag", "http://www.w3.org/1999/xhtml", "body", {}]),
            json!(["StartTag", "http://www.w3.org/1999/xhtml", "p", {}]),
            json!(["Characters", "hi"]),
            json!(["EndTag", "http://www.w3.org/1999/xhtml", "p"]),
            json!(["EndTag", "http://www.w3.org/1999/xhtml", "body"]),
            json!(["EndTag", "http://www.w3.org/1999/xhtml", "html"]),
        ];
        assert_eq!(serialize(&tokens).unwrap(), "<p>hi");
        let opts = SerializerOptions::from_json(&json!({"omit_optional_tags": false})).unwrap();
        assert_eq!(
            serialize_with_options(&tokens, &opts).unwrap(),
            "<html><body><p>hi</p></body></html>"
        );
    }

    #[test]
    fn supports_whitespace_collapsing_and_meta_charset_injection() {
        let tokens = vec![json!(["Characters", " a \t b "])];
        let opts = SerializerOptions::from_json(&json!({"strip_whitespace": true})).unwrap();
        assert_eq!(serialize_with_options(&tokens, &opts).unwrap(), " a b ");
        let head = vec![
            json!(["StartTag", "http://www.w3.org/1999/xhtml", "head", {}]),
            json!(["EndTag", "http://www.w3.org/1999/xhtml", "head"]),
        ];
        let opts = SerializerOptions::from_json(
            &json!({"encoding": "utf-8", "inject_meta_charset": true}),
        )
        .unwrap();
        assert_eq!(
            serialize_with_options(&head, &opts).unwrap(),
            "<meta charset=utf-8>"
        );
    }

    #[test]
    fn escapes_attribute_values_and_chooses_quote_characters() {
        let tokens = vec![
            json!(["EmptyTag", "img", [{"namespace": null, "name": "title", "value": "foo<bar"}]] ),
        ];
        assert_eq!(serialize(&tokens).unwrap(), "<img title=foo&lt;bar>");
        let tokens = vec![
            json!(["EmptyTag", "img", [{"namespace": null, "name": "title", "value": "foo\"bar"}]] ),
        ];
        assert_eq!(serialize(&tokens).unwrap(), "<img title='foo\"bar'>");
    }
}
