//! Scripting-flag emulation for the HTML lanes (moxml/moxml-ruby#915).
//!
//! The WHATWG scripting flag changes `noscript` elements: with
//! scripting enabled they are parsed as RAWTEXT in head and body.
//! [`transform`] rewrites HTML-namespace `noscript` start tags into a
//! `noframes` stand-in (same RAWTEXT tokenizer semantics in both
//! insertion modes) carrying an internal marker attribute, and
//! [`restore_element`] renames those stand-ins back to `noscript`.
//! Tokens inside comments, CDATA, attributes and raw-text elements
//! are left alone.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use super::{Document, Node, NodeId};

/// The internal marker attribute carried by a rewritten `noframes`
/// stand-in.
pub(crate) const MARKER_ATTR: &str = "data-moxml-scripting-noscript";

/// Elements whose character data is tokenized raw, so a `noscript`
/// token inside them is never rewritten. `noframes` is included for
/// the already-rewritten stand-in.
const SKIP_TAGS: &[&str] = &[
    "script",
    "style",
    "title",
    "textarea",
    "xmp",
    "iframe",
    "noembed",
    "noframes",
    "plaintext",
];

/// The marker token for a source: a deterministic hash of the input
/// (unique per input, never a substring chosen by the caller).
pub(crate) fn token_for(html: &str) -> String {
    let mut hasher = DefaultHasher::new();
    html.hash(&mut hasher);
    format!("moxml-{:x}", hasher.finish())
}

/// Rewrites `noscript` start tags (and their terminating end tags)
/// for an engine with no scripting flag.
///
/// Returns the transformed source and the marker token to restore on
/// the parsed tree (`None` when the source has no `noscript` token).
pub(crate) fn transform(html: &str) -> (String, Option<String>) {
    if find_ascii_ci(html, "<noscript", 0).is_none() {
        return (html.to_string(), None);
    }
    let token = token_for(html);
    let mut output = String::with_capacity(html.len() + 32);
    let mut pos = 0usize;
    let length = html.len();
    while pos < length {
        let Some(relative) = html[pos..].find('<') else {
            output.push_str(&html[pos..]);
            break;
        };
        let lt = pos + relative;
        if lt > pos {
            output.push_str(&html[pos..lt]);
        }
        let rest = &html[lt..];
        let next = if rest.starts_with("<!--") {
            copy_through(&mut output, html, lt, lt + 4, "-->")
        } else if rest.starts_with("<![CDATA[") {
            copy_through(&mut output, html, lt, lt + 9, "]]>")
        } else if rest.starts_with("<!") || rest.starts_with("<?") || rest.starts_with("</") {
            copy_tag(&mut output, html, lt)
        } else {
            handle_start_tag(&mut output, html, lt, &token)
        };
        match next {
            Some(next) => pos = next,
            None => break,
        }
    }
    (output, Some(token))
}

/// Renames a marker-carrying `noframes` stand-in back to `noscript`
/// and removes the marker attribute.
pub(crate) fn restore_element(doc: &mut Document, id: NodeId, token: &str) {
    let Some(Node::Element(element)) = doc.nodes.get(id.0) else {
        return;
    };
    if !element.name.local.eq_ignore_ascii_case("noframes") {
        return;
    }
    let marked = element
        .attributes
        .iter()
        .any(|attr| attr.name.local == MARKER_ATTR && attr.value == token);
    if !marked {
        return;
    }
    if let Some(Node::Element(element)) = doc.nodes.get_mut(id.0) {
        element
            .attributes
            .retain(|attr| !(attr.name.local == MARKER_ATTR && attr.value == token));
        element.attr_index = None;
        element.name.local = "noscript".to_string();
    }
}

fn copy_through(
    output: &mut String,
    html: &str,
    start: usize,
    from: usize,
    terminator: &str,
) -> Option<usize> {
    match html[from..].find(terminator) {
        None => {
            output.push_str(&html[start..]);
            None
        }
        Some(relative) => {
            let close = from + relative;
            let end = close + terminator.len();
            output.push_str(&html[start..end]);
            Some(end)
        }
    }
}

fn copy_tag(output: &mut String, html: &str, offset: usize) -> Option<usize> {
    match start_tag_end(html, offset) {
        None => {
            output.push_str(&html[offset..]);
            None
        }
        Some(finish) => {
            output.push_str(&html[offset..finish]);
            Some(finish)
        }
    }
}

fn handle_start_tag(output: &mut String, html: &str, offset: usize, token: &str) -> Option<usize> {
    let rest = &html[offset..];
    let Some(name) = start_tag_name(rest) else {
        output.push('<');
        return Some(offset + 1);
    };
    let Some(finish) = start_tag_end(html, offset) else {
        output.push_str(rest);
        return None;
    };
    let lower = name.to_ascii_lowercase();
    if lower == "noscript" {
        rewrite_noscript(output, html, offset, finish, token)
    } else {
        output.push_str(&html[offset..finish]);
        if SKIP_TAGS.contains(&lower.as_str()) {
            skip_raw_text(output, html, finish, &lower)
        } else {
            Some(finish)
        }
    }
}

fn rewrite_noscript(
    output: &mut String,
    html: &str,
    offset: usize,
    finish: usize,
    token: &str,
) -> Option<usize> {
    output.push_str(&rewrite_start_tag(&html[offset..finish], token));
    let Some(terminator) = find_ascii_ci_terminated(html, "</noscript", finish) else {
        output.push_str(&html[finish..]);
        return None;
    };
    output.push_str(&html[finish..terminator]);
    match start_tag_end(html, terminator) {
        None => {
            output.push_str(&replace_leading_ci(
                &html[terminator..],
                "</noscript",
                "</noframes",
            ));
            None
        }
        Some(end_finish) => {
            output.push_str(&replace_leading_ci(
                &html[terminator..end_finish],
                "</noscript",
                "</noframes",
            ));
            Some(end_finish)
        }
    }
}

fn rewrite_start_tag(tag_text: &str, token: &str) -> String {
    let rewritten = replace_leading_ci(tag_text, "<noscript", "<noframes");
    let marker = format!("{MARKER_ATTR}=\"{token}\"");
    if let Some(head) = rewritten.strip_suffix("/>") {
        format!("{head} {marker}/>")
    } else if let Some(head) = rewritten.strip_suffix('>') {
        format!("{head} {marker}>")
    } else {
        rewritten
    }
}

fn skip_raw_text(output: &mut String, html: &str, pos: usize, name: &str) -> Option<usize> {
    let needle = format!("</{name}");
    let Some(terminator) = find_ascii_ci_terminated(html, &needle, pos) else {
        output.push_str(&html[pos..]);
        return None;
    };
    output.push_str(&html[pos..terminator]);
    match start_tag_end(html, terminator) {
        None => {
            output.push_str(&html[terminator..]);
            None
        }
        Some(end_finish) => {
            output.push_str(&html[terminator..end_finish]);
            Some(end_finish)
        }
    }
}

/// Byte index just past the `>` closing the tag starting at `offset`,
/// honouring quoted attribute values.
fn start_tag_end(html: &str, offset: usize) -> Option<usize> {
    let bytes = html.as_bytes();
    let mut quote: Option<u8> = None;
    let mut index = offset + 1;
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
                b'>' => return Some(index + 1),
                _ => {}
            },
        }
        index += 1;
    }
    None
}

/// The tag name right after `<`, matched case-sensitively as
/// `[A-Za-z][A-Za-z0-9-]*`.
fn start_tag_name(rest: &str) -> Option<&str> {
    let bytes = rest.as_bytes();
    if bytes.first() != Some(&b'<') {
        return None;
    }
    let first = *bytes.get(1)?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    let mut end = 2;
    while let Some(&byte) = bytes.get(end) {
        if byte.is_ascii_alphanumeric() || byte == b'-' {
            end += 1;
        } else {
            break;
        }
    }
    Some(&rest[1..end])
}

fn find_ascii_ci(haystack: &str, needle: &str, from: usize) -> Option<usize> {
    let hay = haystack.as_bytes();
    let pat = needle.as_bytes();
    if pat.is_empty() || from > hay.len() {
        return None;
    }
    let last = hay.len().checked_sub(pat.len())?;
    for start in from..=last {
        if hay[start..start + pat.len()].eq_ignore_ascii_case(pat) {
            return Some(start);
        }
    }
    None
}

/// Finds `needle` case-insensitively, followed by an HTML tag-name
/// boundary (`\t`, `\n`, `\f`, `\r`, space, `/` or `>`).
fn find_ascii_ci_terminated(haystack: &str, needle: &str, from: usize) -> Option<usize> {
    let hay = haystack.as_bytes();
    let pat = needle.as_bytes();
    if pat.is_empty() || from > hay.len() {
        return None;
    }
    let mut search = from;
    while let Some(start) = find_ascii_ci(haystack, needle, search) {
        if let Some(&next) = hay.get(start + pat.len()) {
            if matches!(next, b'\t' | b'\n' | 0x0c | b'\r' | b' ' | b'/' | b'>') {
                return Some(start);
            }
        }
        search = start + 1;
    }
    None
}

fn replace_leading_ci(text: &str, needle: &str, replacement: &str) -> String {
    let bytes = text.as_bytes();
    let pat = needle.as_bytes();
    if bytes.len() >= pat.len() && bytes[..pat.len()].eq_ignore_ascii_case(pat) {
        format!("{replacement}{}", &text[pat.len()..])
    } else {
        text.to_string()
    }
}
