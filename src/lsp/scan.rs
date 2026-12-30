//! A tolerant, byte-oriented XML markup scanner for editor features.
//!
//! Editor requests arrive while the document is mid-edit (unclosed
//! tags, unterminated attribute values), so completion and hover cannot
//! rely on a parsed document. This module lexes just enough markup to
//! answer "what is under the cursor" and "which elements are open".

use crate::document::is_name_char;

/// One attribute inside a start tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAttr {
    pub name: String,
    pub name_start: usize,
    pub name_end: usize,
    pub eq_pos: Option<usize>,
    pub value: Option<ValueSpan>,
}

/// The value of an attribute as found in the source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueSpan {
    /// `Some('"')` / `Some('\'')` for a quoted value, `None` while the
    /// opening quote is missing (e.g. the cursor sits right after `=`).
    pub quote: Option<char>,
    /// Byte offset where the value content starts (after the opening
    /// quote when quoted).
    pub start: usize,
    /// Byte offset where the value content ends: the closing quote
    /// index when quoted and closed, otherwise the end of the token.
    pub end: usize,
    pub closed: bool,
}

/// A start tag parsed tolerantly: an unterminated tag runs to the end
/// of the text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTag {
    pub name: String,
    pub name_start: usize,
    pub name_end: usize,
    pub attrs: Vec<ParsedAttr>,
    /// Byte offset just past `>`, or the text length when unterminated.
    pub end: usize,
    pub closed: bool,
    pub self_closing: bool,
}

/// What a cursor position is editing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CursorContext {
    /// Inside a start tag's element-name position (or right after `<`);
    /// `parent` is the innermost element open around the tag.
    ElementName { parent: Option<String> },
    /// Inside a start tag's attribute-name position.
    AttributeName {
        element: String,
        existing: Vec<String>,
    },
    /// Inside an attribute value (including right after `=`).
    AttributeValue { element: String, attribute: String },
    /// Outside any tag; `parent` is the innermost open element.
    Content { parent: Option<String> },
    /// Inside a comment, CDATA section, processing instruction, end
    /// tag or declaration.
    Other,
}

/// The markup token under a cursor position, with its source range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Token {
    ElementName {
        start: usize,
        end: usize,
        name: String,
    },
    AttributeName {
        start: usize,
        end: usize,
        element: String,
        name: String,
    },
    AttributeValue {
        start: usize,
        end: usize,
        element: String,
        attribute: String,
        value: String,
    },
}

enum Construct {
    StartTag(usize, ParsedTag),
    EndTag {
        start: usize,
        end: usize,
        name: String,
        name_start: usize,
        name_end: usize,
    },
    Other {
        start: usize,
        end: usize,
    },
    Text {
        end: usize,
    },
}

fn char_at(text: &str, index: usize) -> Option<char> {
    text[index..].chars().next()
}

fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

/// Parses a start tag beginning at `lt` (the index of `<`).
pub fn parse_start_tag(text: &str, lt: usize) -> ParsedTag {
    let len = text.len();
    let mut index = lt + 1;
    let name_start = index;
    while index < len {
        let Some(ch) = char_at(text, index) else {
            break;
        };
        if is_name_char(ch) {
            index += ch.len_utf8();
        } else {
            break;
        }
    }
    let name_end = index;
    let name = text[name_start..name_end].to_string();
    let mut attrs = Vec::new();
    let mut closed = false;
    let mut self_closing = false;
    while index < len {
        let Some(ch) = char_at(text, index) else {
            break;
        };
        if is_space(ch) {
            index += ch.len_utf8();
            continue;
        }
        if ch == '>' {
            index += 1;
            closed = true;
            break;
        }
        if ch == '/' && text.as_bytes().get(index + 1) == Some(&b'>') {
            index += 2;
            closed = true;
            self_closing = true;
            break;
        }
        if ch == '/' || ch == '=' {
            index += 1;
            continue;
        }
        let attr_start = index;
        while index < len {
            let Some(c) = char_at(text, index) else {
                break;
            };
            if is_space(c) || matches!(c, '>' | '/' | '=') {
                break;
            }
            index += c.len_utf8();
        }
        if index == attr_start {
            index += ch.len_utf8();
            continue;
        }
        let attr_end = index;
        let attr_name = text[attr_start..attr_end].to_string();
        let mut probe = index;
        while probe < len {
            let Some(c) = char_at(text, probe) else {
                break;
            };
            if is_space(c) {
                probe += c.len_utf8();
            } else {
                break;
            }
        }
        let mut eq_pos = None;
        let mut value = None;
        if text.as_bytes().get(probe) == Some(&b'=') {
            eq_pos = Some(probe);
            let mut value_start = probe + 1;
            while value_start < len {
                let Some(c) = char_at(text, value_start) else {
                    break;
                };
                if is_space(c) {
                    value_start += c.len_utf8();
                } else {
                    break;
                }
            }
            if value_start < len {
                if let Some(quote) = char_at(text, value_start).filter(|c| *c == '"' || *c == '\'')
                {
                    let content_start = value_start + 1;
                    let mut content_end = content_start;
                    while content_end < len && char_at(text, content_end) != Some(quote) {
                        content_end += char_at(text, content_end).map(char::len_utf8).unwrap_or(1);
                    }
                    if content_end < len {
                        value = Some(ValueSpan {
                            quote: Some(quote),
                            start: content_start,
                            end: content_end,
                            closed: true,
                        });
                        index = content_end + 1;
                    } else {
                        value = Some(ValueSpan {
                            quote: Some(quote),
                            start: content_start,
                            end: len,
                            closed: false,
                        });
                        index = len;
                    }
                } else {
                    let content_start = value_start;
                    let mut content_end = value_start;
                    while content_end < len {
                        let Some(c) = char_at(text, content_end) else {
                            break;
                        };
                        if is_space(c) || matches!(c, '>' | '/') {
                            break;
                        }
                        content_end += c.len_utf8();
                    }
                    value = Some(ValueSpan {
                        quote: None,
                        start: content_start,
                        end: content_end,
                        closed: true,
                    });
                    index = content_end;
                }
            } else {
                // `=` at end of input: the value has not been typed yet.
                value = Some(ValueSpan {
                    quote: None,
                    start: len,
                    end: len,
                    closed: false,
                });
                index = len;
            }
        }
        attrs.push(ParsedAttr {
            name: attr_name,
            name_start: attr_start,
            name_end: attr_end,
            eq_pos,
            value,
        });
    }
    ParsedTag {
        name,
        name_start,
        name_end,
        attrs,
        end: index,
        closed,
        self_closing,
    }
}

fn find_terminator(text: &str, from: usize, terminator: &str) -> usize {
    text[from..]
        .find(terminator)
        .map(|offset| from + offset + terminator.len())
        .unwrap_or(text.len())
}

fn find_declaration_end(text: &str, start: usize) -> usize {
    let bytes = text.as_bytes();
    let mut index = start + 2;
    let mut quote: Option<u8> = None;
    let mut bracket_depth = 0usize;
    while index < bytes.len() {
        let byte = bytes[index];
        match quote {
            Some(q) => {
                if byte == q {
                    quote = None;
                }
            }
            None => match byte {
                b'"' | b'\'' => quote = Some(byte),
                b'[' => bracket_depth += 1,
                b']' => bracket_depth = bracket_depth.saturating_sub(1),
                b'>' if bracket_depth == 0 => return index + 1,
                _ => {}
            },
        }
        index += 1;
    }
    bytes.len()
}

fn step_construct(text: &str, index: usize) -> (Construct, usize) {
    let len = text.len();
    let rest = &text[index..];
    if rest.starts_with("<!--") {
        let end = find_terminator(text, index + 4, "-->");
        return (Construct::Other { start: index, end }, end);
    }
    if rest.starts_with("<![CDATA[") {
        let end = find_terminator(text, index + 9, "]]>");
        return (Construct::Other { start: index, end }, end);
    }
    if rest.starts_with("<?") {
        let end = find_terminator(text, index + 2, "?>");
        return (Construct::Other { start: index, end }, end);
    }
    if rest.starts_with("<!") {
        let end = find_declaration_end(text, index);
        return (Construct::Other { start: index, end }, end);
    }
    if rest.starts_with("</") {
        let name_start = index + 2;
        let mut name_end = name_start;
        while name_end < len {
            let Some(ch) = char_at(text, name_end) else {
                break;
            };
            if is_name_char(ch) {
                name_end += ch.len_utf8();
            } else {
                break;
            }
        }
        let end = text[name_end..]
            .find('>')
            .map(|offset| name_end + offset + 1)
            .unwrap_or(len);
        return (
            Construct::EndTag {
                start: index,
                end,
                name: text[name_start..name_end].to_string(),
                name_start,
                name_end,
            },
            end,
        );
    }
    if rest.starts_with('<') {
        let tag = parse_start_tag(text, index);
        let next = tag.end.max(index + 1);
        return (Construct::StartTag(index, tag), next);
    }
    let next = rest.find('<').map(|offset| index + offset).unwrap_or(len);
    let end = if next == index { index + 1 } else { next };
    (Construct::Text { end }, end)
}

/// Classifies the cursor position `offset` in `text`.
pub fn cursor_context(text: &str, offset: usize) -> CursorContext {
    let offset = offset.min(text.len());
    let len = text.len();
    let mut stack: Vec<String> = Vec::new();
    let mut index = 0;
    while index < len {
        let (construct, next) = step_construct(text, index);
        match construct {
            Construct::Other { start, end } => {
                if offset <= start {
                    return CursorContext::Content {
                        parent: stack.last().cloned(),
                    };
                }
                if offset > start && offset < end {
                    return CursorContext::Other;
                }
            }
            Construct::EndTag { start, end, .. } => {
                if offset <= start {
                    return CursorContext::Content {
                        parent: stack.last().cloned(),
                    };
                }
                if offset > start && offset < end {
                    return CursorContext::Other;
                }
                stack.pop();
            }
            Construct::StartTag(lt, tag) => {
                if offset <= lt {
                    return CursorContext::Content {
                        parent: stack.last().cloned(),
                    };
                }
                let inside = if tag.closed {
                    offset > lt && offset < tag.end
                } else {
                    offset > lt && offset <= tag.end
                };
                if inside {
                    return classify_in_tag(&tag, offset, len, stack.last().map(String::as_str));
                }
                if tag.closed && !tag.self_closing && !tag.name.is_empty() {
                    stack.push(tag.name);
                }
            }
            Construct::Text { end } => {
                if offset <= end {
                    return CursorContext::Content {
                        parent: stack.last().cloned(),
                    };
                }
            }
        }
        if next <= index {
            break;
        }
        index = next;
    }
    CursorContext::Content {
        parent: stack.last().cloned(),
    }
}

fn value_contains(value: &ValueSpan, eq_pos: Option<usize>, offset: usize, len: usize) -> bool {
    let region_start = match value.quote {
        Some(_) => value.start.saturating_sub(1),
        None => eq_pos.map(|position| position + 1).unwrap_or(value.start),
    };
    if offset < region_start {
        return false;
    }
    if value.closed {
        offset <= value.end
    } else {
        offset <= len
    }
}

fn classify_in_tag(
    tag: &ParsedTag,
    offset: usize,
    len: usize,
    parent: Option<&str>,
) -> CursorContext {
    if offset <= tag.name_end {
        return CursorContext::ElementName {
            parent: parent.map(str::to_string),
        };
    }
    let all_names: Vec<String> = tag.attrs.iter().map(|attr| attr.name.clone()).collect();
    for (index, attr) in tag.attrs.iter().enumerate() {
        if let Some(value) = &attr.value {
            if value_contains(value, attr.eq_pos, offset, len) {
                return CursorContext::AttributeValue {
                    element: tag.name.clone(),
                    attribute: attr.name.clone(),
                };
            }
        }
        if offset >= attr.name_start && offset <= attr.name_end {
            let existing = tag
                .attrs
                .iter()
                .enumerate()
                .filter(|(other, _)| *other != index)
                .map(|(_, attr)| attr.name.clone())
                .collect();
            return CursorContext::AttributeName {
                element: tag.name.clone(),
                existing,
            };
        }
        if let Some(eq) = attr.eq_pos {
            if offset == eq || offset == eq + 1 {
                return CursorContext::AttributeValue {
                    element: tag.name.clone(),
                    attribute: attr.name.clone(),
                };
            }
        }
    }
    CursorContext::AttributeName {
        element: tag.name.clone(),
        existing: all_names,
    }
}

/// Returns the markup token under `offset`, when there is one.
pub fn token_at(text: &str, offset: usize) -> Option<Token> {
    let offset = offset.min(text.len());
    let len = text.len();
    let mut index = 0;
    while index < len {
        let (construct, next) = step_construct(text, index);
        match construct {
            Construct::Other { start, end } => {
                if offset > start && offset < end {
                    return None;
                }
            }
            Construct::EndTag {
                start,
                end,
                name,
                name_start,
                name_end,
            } => {
                if offset > start && offset < end {
                    if offset >= name_start && offset <= name_end {
                        return Some(Token::ElementName {
                            start: name_start,
                            end: name_end,
                            name,
                        });
                    }
                    return None;
                }
            }
            Construct::StartTag(lt, tag) => {
                let inside = if tag.closed {
                    offset > lt && offset < tag.end
                } else {
                    offset > lt && offset <= tag.end
                };
                if inside {
                    return token_in_start_tag(text, &tag, offset, len);
                }
            }
            Construct::Text { end } => {
                if offset <= end {
                    return None;
                }
            }
        }
        if next <= index {
            break;
        }
        index = next;
    }
    None
}

fn token_in_start_tag(text: &str, tag: &ParsedTag, offset: usize, len: usize) -> Option<Token> {
    if offset <= tag.name_end {
        return Some(Token::ElementName {
            start: tag.name_start,
            end: tag.name_end,
            name: tag.name.clone(),
        });
    }
    for attr in &tag.attrs {
        if let Some(value) = &attr.value {
            if value_contains(value, attr.eq_pos, offset, len) {
                return Some(Token::AttributeValue {
                    start: value.start,
                    end: value.end,
                    element: tag.name.clone(),
                    attribute: attr.name.clone(),
                    value: text[value.start..value.end].to_string(),
                });
            }
        }
        if offset >= attr.name_start && offset <= attr.name_end {
            return Some(Token::AttributeName {
                start: attr.name_start,
                end: attr.name_end,
                element: tag.name.clone(),
                name: attr.name.clone(),
            });
        }
    }
    None
}

/// Extracts `xsi:schemaLocation` / `xsi:noNamespaceSchemaLocation`
/// values from raw text without requiring a well-formed document.
///
/// Attribute names are matched by local name so any prefix bound to the
/// XML Schema instance namespace works; the values are taken verbatim.
pub fn schema_locations_from_text(text: &str) -> (Vec<String>, Vec<(Option<String>, String)>) {
    let mut no_namespace: Vec<String> = Vec::new();
    let mut layered: Vec<(Option<String>, String)> = Vec::new();
    let len = text.len();
    let mut index = 0;
    while index < len {
        let (construct, next) = step_construct(text, index);
        if let Construct::StartTag(_, tag) = construct {
            for attr in &tag.attrs {
                let local = attr
                    .name
                    .rsplit_once(':')
                    .map(|(_, local)| local)
                    .unwrap_or(attr.name.as_str());
                let Some(value) = &attr.value else {
                    continue;
                };
                if value.end > len || value.start > value.end {
                    continue;
                }
                let value = text[value.start..value.end].trim();
                match local {
                    "noNamespaceSchemaLocation" => {
                        if !value.is_empty() {
                            no_namespace.push(value.to_string());
                        }
                    }
                    "schemaLocation" => {
                        let tokens: Vec<&str> = value.split_whitespace().collect();
                        for pair in tokens.chunks_exact(2) {
                            layered.push((Some(pair[0].to_string()), pair[1].to_string()));
                        }
                    }
                    _ => {}
                }
            }
        }
        if next <= index {
            break;
        }
        index = next;
    }
    (no_namespace, layered)
}

/// Names of elements that are still open at the end of `text`, from the
/// outermost to the innermost. Tolerant of incomplete markup.
pub fn open_element_stack(text: &str) -> Vec<String> {
    let len = text.len();
    let mut stack: Vec<String> = Vec::new();
    let mut index = 0;
    while index < len {
        let (construct, next) = step_construct(text, index);
        match construct {
            Construct::EndTag { name, .. } => {
                if stack.last() == Some(&name) {
                    stack.pop();
                } else if let Some(position) = stack.iter().rposition(|open| *open == name) {
                    stack.truncate(position);
                }
            }
            Construct::StartTag(_, tag) => {
                if tag.closed && !tag.self_closing && !tag.name.is_empty() {
                    stack.push(tag.name);
                }
            }
            Construct::Other { .. } | Construct::Text { .. } => {}
        }
        if next <= index {
            break;
        }
        index = next;
    }
    stack
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_cursor_positions() {
        let text = "<root><item id=\"a\">text</item></root>";
        // `<ro|ot`
        assert_eq!(
            cursor_context(text, 3),
            CursorContext::ElementName { parent: None }
        );
        // right after `<`
        assert_eq!(
            cursor_context(text, 1),
            CursorContext::ElementName { parent: None }
        );
        // at the start of `id` -> attribute name position
        assert_eq!(
            cursor_context(text, 12),
            CursorContext::AttributeName {
                element: "item".to_string(),
                existing: vec![]
            }
        );
        // inside `id`
        assert_eq!(
            cursor_context(text, 13),
            CursorContext::AttributeName {
                element: "item".to_string(),
                existing: vec![]
            }
        );
        // on the closing quote of the value
        assert_eq!(
            cursor_context(text, 17),
            CursorContext::AttributeValue {
                element: "item".to_string(),
                attribute: "id".to_string()
            }
        );
        // right after `=`
        let open = "<item id=";
        assert_eq!(
            cursor_context(open, open.len()),
            CursorContext::AttributeValue {
                element: "item".to_string(),
                attribute: "id".to_string()
            }
        );
        // inside element content
        assert_eq!(
            cursor_context(text, 21),
            CursorContext::Content {
                parent: Some("item".to_string())
            }
        );
    }

    #[test]
    fn handles_incomplete_markup_for_completion() {
        let typing = "<root><no";
        assert_eq!(
            cursor_context(typing, typing.len()),
            CursorContext::ElementName {
                parent: Some("root".to_string())
            }
        );
        let typing_attr = "<root><note ";
        assert_eq!(
            cursor_context(typing_attr, typing_attr.len()),
            CursorContext::AttributeName {
                element: "note".to_string(),
                existing: vec![]
            }
        );
        let typing_value = "<root><note id=\"a";
        assert_eq!(
            cursor_context(typing_value, typing_value.len()),
            CursorContext::AttributeValue {
                element: "note".to_string(),
                attribute: "id".to_string()
            }
        );
        // A cursor right before an end tag is inside that element's content.
        let before_end = "<root><a>x</a></root>";
        let at_end_tag = before_end.find("</a>").unwrap();
        assert_eq!(
            cursor_context(before_end, at_end_tag),
            CursorContext::Content {
                parent: Some("a".to_string())
            }
        );
        // A cursor right before a start tag is in the parent's content.
        let before_start = "<root><a/></root>";
        let at_start_tag = before_start.find("<a/>").unwrap();
        assert_eq!(
            cursor_context(before_start, at_start_tag),
            CursorContext::Content {
                parent: Some("root".to_string())
            }
        );
        // A self-closing element does not stay open.
        let closed = "<root><a/><b";
        assert_eq!(
            cursor_context(closed, closed.len()),
            CursorContext::ElementName {
                parent: Some("root".to_string())
            }
        );
        let content = "<root><a/></root>";
        assert_eq!(
            cursor_context(content, content.len()),
            CursorContext::Content { parent: None }
        );
    }

    #[test]
    fn ignores_cdata_comments_and_pis() {
        let text = "<root><!-- <no --><![CDATA[<no]]><?pi <no ?></root>";
        assert_eq!(cursor_context(text, 10), CursorContext::Other);
        assert_eq!(cursor_context(text, 24), CursorContext::Other);
        assert_eq!(cursor_context(text, 42), CursorContext::Other);
    }

    #[test]
    fn reports_tokens_and_open_stack() {
        let text = "<root><item id=\"a\">x</item>";
        assert_eq!(
            token_at(text, 2),
            Some(Token::ElementName {
                start: 1,
                end: 5,
                name: "root".to_string()
            })
        );
        assert_eq!(
            token_at(text, 13),
            Some(Token::AttributeName {
                start: 12,
                end: 14,
                element: "item".to_string(),
                name: "id".to_string()
            })
        );
        assert_eq!(
            token_at(text, 17),
            Some(Token::AttributeValue {
                start: 16,
                end: 17,
                element: "item".to_string(),
                attribute: "id".to_string(),
                value: "a".to_string()
            })
        );
        assert_eq!(open_element_stack(text), vec!["root".to_string()]);
        assert_eq!(
            open_element_stack("<root><a><b>"),
            vec!["root".to_string(), "a".to_string(), "b".to_string()]
        );
        assert_eq!(
            open_element_stack("<root><a/></root>"),
            Vec::<String>::new()
        );
    }
}
