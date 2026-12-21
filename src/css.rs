//! CSS selector -> XPath 1.0 translation, shared by `css`/`at_css`.
//!
//! Supported: type/universal, #id, .class, attribute predicates
//! (`[a]`, `[a=v]`, `^=`, `$=`, `*=`, `~=`, `|=`), the descendant,
//! child, adjacent-sibling and following-sibling combinators,
//! `:first-child`, `:last-child`, `:nth-child(n|odd|even)`, `:not(simple)`
//! and comma groups.

#![cfg(not(target_arch = "wasm32"))]

use std::collections::HashMap;

use crate::document::{Document, Error, NodeId, NodeKind, Result};
use crate::xpath::{evaluate, evaluate_from, XPathValue};

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Simple(String),
    Comb(char),
    Comma,
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '-'
}

fn split_top_level(selector: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut current = String::new();
    for c in selector.chars() {
        if let Some(q) = quote {
            current.push(c);
            if c == q {
                quote = None;
            }
        } else if c == '\'' || c == '"' {
            quote = Some(c);
            current.push(c);
        } else if c == '[' {
            depth += 1;
            current.push(c);
        } else if c == ']' {
            depth -= 1;
            if depth < 0 {
                return Err(Error::Css("unbalanced ]".into()));
            }
            current.push(c);
        } else if c == ',' && depth == 0 {
            out.push(current);
            current = String::new();
        } else {
            current.push(c);
        }
    }
    if depth > 0 {
        return Err(Error::Css("unbalanced [".into()));
    }
    out.push(current);
    Ok(out
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect())
}

fn tokenize(selector: &str) -> Vec<Token> {
    let mut tokens: Vec<Token> = Vec::new();
    let mut current = String::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let flush = |current: &mut String, tokens: &mut Vec<Token>| {
        if !current.is_empty() {
            tokens.push(Token::Simple(std::mem::take(current)));
        }
    };
    for c in selector.chars() {
        if quote.is_some() {
            current.push(c);
            if quote == Some(c) {
                quote = None;
            }
        } else if c == '\'' || c == '"' {
            quote = Some(c);
            current.push(c);
        } else if c == '[' || c == ']' || depth > 0 {
            if c == '[' {
                depth += 1;
            }
            if c == ']' {
                depth -= 1;
            }
            current.push(c);
        } else if c.is_whitespace() || c == '>' || c == '+' || c == '~' {
            flush(&mut current, &mut tokens);
            if let Some(Token::Comb(_)) = tokens.last() {
                if c == '>' || c == '+' || c == '~' {
                    *tokens.last_mut().unwrap() = Token::Comb(c);
                }
                continue;
            }
            tokens.push(Token::Comb(if c.is_whitespace() { ' ' } else { c }));
        } else if c == ',' {
            flush(&mut current, &mut tokens);
            tokens.push(Token::Comma);
        } else {
            current.push(c);
        }
    }
    flush(&mut current, &mut tokens);
    tokens
}

/// Translates a CSS selector to an XPath 1.0 union expression.
///
/// `absolute` selects the document-node anchor (`//` from the root);
/// `false` scopes to the subtree of an element context (`.//`).
pub fn to_xpath(selector: &str, absolute: bool) -> Result<String> {
    let selectors = split_top_level(selector)?;
    if selectors.is_empty() {
        return Err(Error::Css("empty selector".into()));
    }
    let anchor = if absolute { "" } else { "." };
    let mut parts = Vec::new();
    for s in selectors {
        let part = format!("{anchor}{}", to_xpath_one(s.trim())?);
        if !parts.contains(&part) {
            parts.push(part);
        }
    }
    Ok(parts.join(" | "))
}

fn to_xpath_one(selector: &str) -> Result<String> {
    let mut xpath = String::new();
    let mut seen_step = false;
    let mut pending = "descendant";
    for token in tokenize(selector) {
        match token {
            Token::Comb(c) => {
                if !seen_step {
                    return Err(Error::Css("selector starts with a combinator".into()));
                }
                pending = match c {
                    '>' => "child",
                    '+' => "adjacent",
                    '~' => "sibling",
                    _ => "descendant",
                };
            }
            Token::Comma => return Err(Error::Css("trailing comma".into())),
            Token::Simple(value) => {
                let step = simple_selector_to_xpath(&value, pending)?;
                let sep = if !seen_step {
                    if pending == "descendant" {
                        "//"
                    } else {
                        "/"
                    }
                } else if pending == "descendant" {
                    "//"
                } else {
                    "/"
                };
                xpath.push_str(sep);
                xpath.push_str(&step);
                seen_step = true;
                pending = "descendant";
            }
        }
    }
    if !seen_step {
        return Err(Error::Css("empty selector".into()));
    }
    if pending != "descendant" {
        return Err(Error::Css("selector ends with a combinator".into()));
    }
    Ok(xpath)
}

fn simple_selector_to_xpath(simple: &str, combinator: &str) -> Result<String> {
    let (tag, preds) = parse_simple(simple)?;
    let predicate = if preds.is_empty() {
        String::new()
    } else {
        format!("[{}]", preds.join(" and "))
    };
    Ok(match combinator {
        "adjacent" => {
            let mut combined = vec!["position() = 1".to_string(), format!("name() = '{tag}'")];
            if !preds.is_empty() {
                combined.push(preds.join(" and "));
            }
            format!("following-sibling::*[{}]", combined.join(" and "))
        }
        "sibling" => format!("following-sibling::{tag}{predicate}"),
        _ => format!("{tag}{predicate}"),
    })
}

fn scan_word(s: &str, mut index: usize) -> usize {
    while index < s.len() {
        let c = s[index..].chars().next().unwrap();
        if is_word_char(c) {
            index += c.len_utf8();
        } else {
            break;
        }
    }
    index
}

fn parse_simple(simple: &str) -> Result<(String, Vec<String>)> {
    let mut tag = "*".to_string();
    let mut preds = Vec::new();
    let chars: Vec<char> = simple.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if i == 0 && (c.is_ascii_alphabetic() || c == '*') {
            let start = i;
            if c == '*' {
                i += 1;
            } else {
                i += 1;
                while i < chars.len() && is_word_char(chars[i]) {
                    i += 1;
                }
            }
            tag = chars[start..i].iter().collect();
            continue;
        }
        match c {
            '.' | '#' => {
                let start = i + 1;
                let mut j = start;
                while j < chars.len() && is_word_char(chars[j]) {
                    j += 1;
                }
                let name: String = chars[start..j].iter().collect();
                if name.is_empty() {
                    return Err(Error::Css(format!("empty selector part at index {i}")));
                }
                if c == '.' {
                    preds.push(format!(
                        "contains(concat(' ', normalize-space(@class), ' '), ' {name} ')"
                    ));
                } else {
                    preds.push(format!("@id = '{name}'"));
                }
                i = j;
            }
            ':' => {
                let start = i + 1;
                let mut j = start;
                while j < chars.len() && is_word_char(chars[j]) {
                    j += 1;
                }
                if j < chars.len() && chars[j] == '(' {
                    let mut depth = 1;
                    j += 1;
                    while j < chars.len() && depth > 0 {
                        if chars[j] == '(' {
                            depth += 1;
                        } else if chars[j] == ')' {
                            depth -= 1;
                        }
                        j += 1;
                    }
                    if depth != 0 {
                        return Err(Error::Css("unterminated pseudo-class".into()));
                    }
                }
                let pseudo: String = chars[start..j].iter().collect();
                preds.push(pseudo_predicate(&pseudo)?);
                i = j;
            }
            '[' => {
                let start = i + 1;
                let Some(rel) = chars[start..].iter().position(|&x| x == ']') else {
                    return Err(Error::Css("unterminated attribute selector".into()));
                };
                let end = start + rel;
                let expr: String = chars[start..end].iter().collect();
                preds.push(attr_predicate(&expr)?);
                i = end + 1;
            }
            _ => {
                // Ruby's regex scan skips unmatched characters.
                i += 1;
            }
        }
    }
    let _ = scan_word;
    Ok((tag, preds))
}

fn pseudo_predicate(pseudo: &str) -> Result<String> {
    match pseudo {
        "first-child" => Ok("count(preceding-sibling::*) = 0".into()),
        "last-child" => Ok("count(following-sibling::*) = 0".into()),
        p if p.starts_with("nth-child(") && p.ends_with(')') => {
            let arg = &p["nth-child(".len()..p.len() - 1];
            if let Ok(n) = arg.parse::<usize>() {
                Ok(format!(
                    "count(preceding-sibling::*) = {}",
                    n.saturating_sub(1)
                ))
            } else if arg.eq_ignore_ascii_case("odd") {
                Ok("count(preceding-sibling::*) mod 2 = 0".into())
            } else if arg.eq_ignore_ascii_case("even") {
                Ok("count(preceding-sibling::*) mod 2 = 1".into())
            } else {
                Err(Error::Css(format!("unsupported pseudo :{pseudo}")))
            }
        }
        p if p.starts_with("not(") && p.ends_with(')') => {
            let inner = p["not(".len()..p.len() - 1].trim();
            negate(inner)
        }
        _ => Err(Error::Css(format!("unsupported pseudo :{pseudo}"))),
    }
}

fn negate(inner: &str) -> Result<String> {
    if inner
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '>' | '+' | '~' | ','))
    {
        return Err(Error::Css(":not supports a single simple selector".into()));
    }
    let (tag, preds) = parse_simple(inner)?;
    if tag == "*" && preds.is_empty() {
        return Ok("false()".into());
    }
    let mut checks = Vec::new();
    if tag != "*" {
        checks.push(format!("not(self::{tag})"));
    }
    for p in preds {
        checks.push(format!("not({p})"));
    }
    Ok(format!("({})", checks.join(" and ")))
}

fn attr_predicate(expr: &str) -> Result<String> {
    let expr = expr.trim();
    let mut name_end = 0usize;
    for (idx, c) in expr.char_indices() {
        if is_word_char(c) || c == ':' {
            name_end = idx + c.len_utf8();
        } else {
            break;
        }
    }
    let name = &expr[..name_end];
    if name.is_empty() {
        return Err(Error::Css(format!("bad attribute selector: [{expr}]")));
    }
    let rest = expr[name_end..].trim();
    let (op, value_part) = if let Some(op) = ["~=", "^=", "$=", "*=", "|=", "="]
        .iter()
        .find(|op| rest.starts_with(**op))
    {
        (*op, &rest[op.len()..])
    } else {
        ("", rest)
    };
    let mut value = value_part.trim().to_string();
    if value.len() > 1 {
        let bytes = value.as_bytes();
        if (bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\'')
            || (bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"')
        {
            value = value[1..value.len() - 1].to_string();
        }
    }
    let literal = xpath_string_literal(&value);
    Ok(match op {
        "" => format!("@{name}"),
        "=" => format!("@{name} = {literal}"),
        "^=" => format!("starts-with(@{name}, {literal})"),
        "$=" => format!(
            "substring(@{name}, string-length(@{name}) - string-length({literal}) + 1) = {literal}"
        ),
        "*=" => format!("contains(@{name}, {literal})"),
        "~=" => format!(
            "contains(concat(' ', normalize-space(@{name}), ' '), concat(' ', {literal}, ' '))"
        ),
        "|=" => format!("@{name} = {literal} or starts-with(@{name}, concat({literal}, '-'))"),
        other => {
            return Err(Error::Css(format!(
                "unsupported attribute operator {other}"
            )))
        }
    })
}

fn xpath_string_literal(value: &str) -> String {
    if !value.contains('\'') {
        return format!("'{value}'");
    }
    let parts: Vec<String> = value.split('\'').map(|seg| format!("'{seg}'")).collect();
    format!("concat({})", parts.join(", \"'\", "))
}

impl Document {
    /// Evaluates a CSS selector from the document node (returns all
    /// matching nodes, in document order).
    pub fn css_value(&self, selector: &str) -> Result<XPathValue> {
        let xpath = to_xpath(selector, true)?;
        evaluate(self, &xpath, &HashMap::new())
    }

    /// All element handles matching a CSS selector.
    pub fn css(&self, selector: &str) -> Result<Vec<NodeId>> {
        Ok(self
            .css_value(selector)?
            .into_nodes()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|n| n.node)
            .filter(|id| self.node_kind(*id).ok() == Some(NodeKind::Element))
            .collect())
    }

    /// First element matching a CSS selector.
    pub fn at_css(&self, selector: &str) -> Result<Option<NodeId>> {
        Ok(self.css(selector)?.into_iter().next())
    }

    /// Evaluates a CSS selector scoped to an element subtree.
    pub fn css_from(&self, node: NodeId, selector: &str) -> Result<Vec<NodeId>> {
        let xpath = to_xpath(selector, false)?;
        let value = evaluate_from(self, node, &xpath, &HashMap::new())?;
        Ok(value
            .into_nodes()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|n| n.node)
            .filter(|id| self.node_kind(*id).ok() == Some(NodeKind::Element))
            .collect())
    }

    /// First element under `node` matching a CSS selector.
    pub fn at_css_from(&self, node: NodeId, selector: &str) -> Result<Option<NodeId>> {
        Ok(self.css_from(node, selector)?.into_iter().next())
    }
}
