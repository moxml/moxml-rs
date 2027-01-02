// OASIS XML Catalogs 1.1 URI, file-path and identifier helpers (the
// Rust mirror of Moxml::Catalog::URIUtils).

use std::path::{Component, Path, PathBuf};

use crate::document::{Document, NodeId};

/// The catalog `prefer` setting (XML Catalogs 1.1 §4.4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Prefer {
    /// Public identifiers take precedence over system identifiers.
    #[default]
    Public,
    /// System identifiers take precedence over public identifiers.
    System,
}

impl Prefer {
    /// Parses `"public"` / `"system"` (case-sensitive, per spec).
    pub fn parse(value: &str) -> Option<Prefer> {
        match value.trim() {
            "public" => Some(Prefer::Public),
            "system" => Some(Prefer::System),
            _ => None,
        }
    }

    /// The attribute spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Prefer::Public => "public",
            Prefer::System => "system",
        }
    }
}

/// URI, file-path and identifier helpers shared by the XML Catalog
/// resolver and XInclude (mirroring `Moxml::Catalog::URIUtils`).
///
/// Normalization follows OASIS XML Catalogs 1.1 §6.2–§6.4: public
/// identifiers collapse whitespace and unwrap RFC 3151 `urn:publicid:`
/// URNs; system identifiers and URI references percent-escape the
/// disallowed US-ASCII and non-ASCII characters.
pub struct URIUtils;

/// Characters left unescaped inside a path by [`URIUtils::escape_path`].
fn path_safe(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'/'
                | b':'
                | b'@'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
        )
}

fn is_disallowed_uri_byte(byte: u8) -> bool {
    byte >= 0x80
        || byte <= 0x20
        || byte == 0x7F
        || matches!(
            byte,
            b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}'
        )
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Lexically normalizes an absolute path (resolves `.` and `..` without
/// touching the filesystem).
fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() && !path.is_absolute() {
                    out.push("..");
                }
            }
            Component::Normal(part) => out.push(part),
        }
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    out
}

/// Makes `path` absolute (relative paths resolve against the current
/// working directory) and lexically normalized.
pub(crate) fn expand_path(path: &str) -> PathBuf {
    let p = Path::new(path);
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(p))
            .unwrap_or_else(|_| p.to_path_buf())
    };
    lexical_normalize(&abs)
}

fn expand_path_string(path: &str) -> String {
    expand_path(path).to_string_lossy().into_owned()
}

impl URIUtils {
    /// True when `value` starts with a URI scheme (including `file:`).
    /// A Windows drive-letter path (`D:/...` / `D:\...`) is a filesystem
    /// path, not a URI scheme.
    pub fn has_scheme(value: &str) -> bool {
        if URIUtils::drive_path(value) {
            return false;
        }
        scheme(value).is_some()
    }

    /// True for a Windows drive-letter path (`D:/...` / `D:\...`).
    pub fn drive_path(value: &str) -> bool {
        let bytes = value.as_bytes();
        bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'/' || bytes[2] == b'\\')
    }

    /// True for a `file:` URI (case-insensitive scheme).
    pub fn file_uri(value: &str) -> bool {
        value.len() >= 5 && value[..5].eq_ignore_ascii_case("file:")
    }

    /// True for an http(s) URI.
    pub fn network_uri(value: &str) -> bool {
        if URIUtils::drive_path(value) {
            return false;
        }
        match scheme(value) {
            Some(s) => s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https"),
            None => false,
        }
    }

    /// True for an absolute URI reference (a scheme or network-path
    /// `//...` reference).
    pub fn absolute_reference(value: &str) -> bool {
        URIUtils::has_scheme(value) || value.starts_with("//")
    }

    /// XML Catalogs 1.1 §6.3: percent-escape the disallowed characters
    /// of a system identifier / URI reference. Existing `%` escapes are
    /// left alone.
    pub fn normalize_uri(value: &str) -> String {
        let bytes = value.as_bytes();
        if bytes.iter().all(|b| !is_disallowed_uri_byte(*b)) {
            return value.to_string();
        }
        let mut out = String::with_capacity(value.len() + 8);
        for &byte in bytes {
            if is_disallowed_uri_byte(byte) {
                out.push_str(&format!("%{byte:02X}"));
            } else {
                out.push(byte as char);
            }
        }
        out
    }

    /// XML Catalogs 1.1 §6.2: collapse whitespace runs to one space and
    /// trim.
    pub fn normalize_public_id(value: &str) -> String {
        let mut out = String::with_capacity(value.len());
        let mut pending_space = false;
        for ch in value.chars() {
            if matches!(ch, ' ' | '\t' | '\r' | '\n') {
                pending_space = !out.is_empty();
            } else {
                if pending_space {
                    out.push(' ');
                    pending_space = false;
                }
                out.push(ch);
            }
        }
        out
    }

    /// True when `value` is an RFC 3151 `urn:publicid:` URN.
    pub fn publicid_urn(value: &str) -> bool {
        value.len() >= 13 && value[..13].eq_ignore_ascii_case("urn:publicid:")
    }

    /// XML Catalogs 1.1 §6.4 / RFC 3151: decodes the `urn:publicid:`
    /// form back to the ISO 8879 public identifier.
    pub fn unwrap_publicid_urn(value: &str) -> String {
        if !URIUtils::publicid_urn(value) {
            return value.to_string();
        }
        let body = &value[13..];
        let bytes = body.as_bytes();
        let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
        let mut index = 0;
        while index < bytes.len() {
            match bytes[index] {
                b'+' => out.push(b' '),
                b':' => out.extend_from_slice(b"//"),
                b';' => out.extend_from_slice(b"::"),
                b'%' if index + 2 < bytes.len() => {
                    match (hex_value(bytes[index + 1]), hex_value(bytes[index + 2])) {
                        (Some(hi), Some(lo)) => {
                            out.push(hi * 16 + lo);
                            index += 2;
                        }
                        _ => out.push(b'%'),
                    }
                }
                byte => out.push(byte),
            }
            index += 1;
        }
        URIUtils::normalize_public_id(&String::from_utf8_lossy(&out))
    }

    /// Resolves `reference` against `base` (RFC 3986 / XML Catalogs
    /// §6.5). A base without a scheme is treated as a filesystem path
    /// (a directory if it ends with `/` or exists as one). Returns the
    /// reference unchanged when it is absolute or no base is available.
    pub fn resolve(reference: &str, base: Option<&str>) -> String {
        if reference.is_empty() || URIUtils::absolute_reference(reference) {
            return reference.to_string();
        }
        let Some(base) = base else {
            return reference.to_string();
        };
        if base.is_empty() {
            return reference.to_string();
        }
        let base_uri = URIUtils::normalize_base_uri(base);
        resolve_rfc3986(reference, &base_uri).unwrap_or_else(|| {
            if URIUtils::file_uri(&base_uri) {
                if let Some(base_path) = URIUtils::file_uri_to_path(&base_uri) {
                    let base_dir = if base_path.ends_with('/') {
                        base_path.clone()
                    } else {
                        Path::new(&base_path)
                            .parent()
                            .map(|p| p.to_string_lossy().into_owned())
                            .unwrap_or(base_path)
                    };
                    let joined = Path::new(&base_dir).join(reference);
                    return URIUtils::path_to_file_uri(&joined.to_string_lossy());
                }
            }
            reference.to_string()
        })
    }

    fn normalize_base_uri(base: &str) -> String {
        if URIUtils::has_scheme(base) {
            return base.to_string();
        }
        let trailing = base.ends_with('/');
        let expanded = expand_path_string(base);
        let mut uri = URIUtils::path_to_file_uri(&expanded);
        let is_dir = trailing || Path::new(&expanded).is_dir();
        if is_dir && !uri.ends_with('/') {
            uri.push('/');
        }
        uri
    }

    /// Absolute `file://` URI for a local filesystem path.
    pub fn path_to_file_uri(path: &str) -> String {
        let mut expanded = expand_path_string(path);
        if std::path::MAIN_SEPARATOR == '\\' {
            expanded = expanded.replace('\\', "/");
        }
        let escaped = URIUtils::escape_path(&expanded);
        if expanded.starts_with("//") {
            format!("file:{escaped}")
        } else if expanded.starts_with('/') {
            format!("file://{escaped}")
        } else {
            format!("file:///{escaped}")
        }
    }

    /// Percent-encodes a raw filesystem path (leaves `/` separators).
    pub fn escape_path(path: &str) -> String {
        let mut out = String::with_capacity(path.len());
        for &byte in path.as_bytes() {
            if path_safe(byte) {
                out.push(byte as char);
            } else {
                out.push_str(&format!("%{byte:02X}"));
            }
        }
        out
    }

    /// The decoded path of a `file:` URI using `/` separators on every
    /// platform (the URI path component, before any OS separator
    /// conversion).
    fn file_uri_slash_path(uri: &str) -> Option<String> {
        if !URIUtils::file_uri(uri) {
            return None;
        }
        let mut rest = &uri[5..];
        if let Some(at) = rest.find('#') {
            rest = &rest[..at];
        }
        if let Some(at) = rest.find('?') {
            rest = &rest[..at];
        }
        let decoded = if let Some(after) = rest.strip_prefix("//") {
            let (authority, path) = match after.find('/') {
                Some(index) => (&after[..index], format!("/{}", &after[index + 1..])),
                None => (after, "/".to_string()),
            };
            if !authority.is_empty()
                && authority != "localhost"
                && !is_windows_drive_authority(authority)
            {
                format!("//{authority}{}", decode_percent(&path))
            } else {
                decode_percent(&path)
            }
        } else {
            decode_percent(rest)
        };
        Some(decoded)
    }

    /// Local filesystem path for a `file:` URI (`None` for other
    /// schemes).
    pub fn file_uri_to_path(uri: &str) -> Option<String> {
        let decoded = URIUtils::file_uri_slash_path(uri)?;
        let mut decoded = decoded;
        if std::path::MAIN_SEPARATOR == '\\' {
            let bytes = decoded.as_bytes();
            if bytes.len() >= 3
                && bytes[0] == b'/'
                && bytes[1].is_ascii_alphabetic()
                && bytes[2] == b':'
            {
                decoded = decoded[1..].to_string();
            }
            decoded = decoded.replace('/', "\\");
        }
        Some(decoded)
    }

    /// Path for a `file:` URI or a plain path; `None` for remote schemes.
    pub fn to_path(location: &str) -> Option<String> {
        if URIUtils::file_uri(location) {
            URIUtils::file_uri_to_path(location)
        } else if !URIUtils::has_scheme(location) {
            Some(expand_path_string(location))
        } else {
            None
        }
    }

    /// A stable comparison key for loop detection and caching: file URIs
    /// canonicalize through `realpath` when the file exists.
    pub fn canonical_location(location: &str) -> String {
        let str = URIUtils::strip_fragment(location);
        if URIUtils::file_uri(str) {
            if let Some(path) = URIUtils::file_uri_to_path(str) {
                if let Ok(real) = std::fs::canonicalize(&path) {
                    return URIUtils::path_to_file_uri(&real.to_string_lossy());
                }
                return URIUtils::path_to_file_uri(&path);
            }
            str.to_string()
        } else if !URIUtils::has_scheme(str) {
            if let Ok(real) = std::fs::canonicalize(str) {
                URIUtils::path_to_file_uri(&real.to_string_lossy())
            } else {
                str.to_string()
            }
        } else {
            str.to_string()
        }
    }

    /// The URI without its fragment.
    pub fn strip_fragment(uri: &str) -> &str {
        match uri.find('#') {
            Some(index) => &uri[..index],
            None => uri,
        }
    }

    /// Normalizes a base/location to an absolute URI: URI-shaped strings
    /// pass through; filesystem paths become `file://` URIs.
    pub fn normalize_location(uri: Option<&str>) -> Option<String> {
        let uri = uri?;
        if uri.is_empty() || URIUtils::has_scheme(uri) {
            return Some(uri.to_string());
        }
        Some(URIUtils::path_to_file_uri(uri))
    }

    /// Base URI of an element in the XML Base sense: the document base
    /// with every ancestor `xml:base` (and the element's own) applied in
    /// order.
    pub fn base_uri_for(
        document: &Document,
        element: NodeId,
        document_base: Option<&str>,
    ) -> Option<String> {
        let mut chain = Vec::new();
        let mut node = Some(element);
        while let Some(current) = node {
            if document.node_kind(current).ok() != Some(crate::document::NodeKind::Element) {
                break;
            }
            chain.push(current);
            node = document.parent(current).ok().flatten();
        }
        let mut base = document_base.map(str::to_string);
        for id in chain.into_iter().rev() {
            if let Ok(Some(attr)) = document.attribute(id, "xml:base") {
                if !attr.value.is_empty() {
                    base = Some(URIUtils::resolve(&attr.value, base.as_deref()));
                }
            }
        }
        base
    }

    /// XML-escapes an attribute value for serialized markup.
    pub fn escape_attr(value: &str) -> String {
        value
            .replace('&', "&amp;")
            .replace('"', "&quot;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    }

    /// A URI reference for `target` relative to `base` when both are
    /// file URIs (the compact `xml:base` fixup form); otherwise
    /// `target` itself.
    pub fn relative_reference(target: &str, base: Option<&str>) -> String {
        let Some(base) = base else {
            return target.to_string();
        };
        if base.is_empty() || !URIUtils::file_uri(target) || !URIUtils::file_uri(base) {
            return target.to_string();
        }
        let (Some(target_path), Some(base_path)) = (
            URIUtils::file_uri_slash_path(target),
            URIUtils::file_uri_slash_path(base),
        ) else {
            return target.to_string();
        };
        let trailing = target_path.ends_with('/');
        let target_trimmed = target_path.trim_end_matches('/');
        let base_dir = if base_path.ends_with('/') {
            base_path.trim_end_matches('/').to_string()
        } else {
            match base_path.rfind('/') {
                Some(index) => base_path[..index].to_string(),
                None => String::new(),
            }
        };
        let target_parts: Vec<&str> = target_trimmed
            .split('/')
            .filter(|part| !part.is_empty())
            .collect();
        let base_parts: Vec<&str> = base_dir
            .split('/')
            .filter(|part| !part.is_empty())
            .collect();
        let mut common = 0;
        while common < target_parts.len()
            && common < base_parts.len()
            && target_parts[common] == base_parts[common]
        {
            common += 1;
        }
        let mut parts: Vec<String> = Vec::new();
        for _ in common..base_parts.len() {
            parts.push("..".to_string());
        }
        for part in &target_parts[common..] {
            parts.push((*part).to_string());
        }
        let mut rel = if parts.is_empty() {
            ".".to_string()
        } else {
            parts.join("/")
        };
        if trailing && !rel.ends_with('/') {
            rel.push('/');
        }
        URIUtils::escape_path(&rel)
    }

    /// True when `target` already names the same base URI as `base`
    /// (comparing canonical locations).
    pub fn same_location(target: Option<&str>, base: Option<&str>) -> bool {
        let (Some(target), Some(base)) = (target, base) else {
            return false;
        };
        URIUtils::canonical_location(target) == URIUtils::canonical_location(base)
    }
}

fn is_windows_drive_authority(authority: &str) -> bool {
    let bytes = authority.as_bytes();
    bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn decode_percent(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_value(bytes[index + 1]), hex_value(bytes[index + 2]))
            {
                out.push(hi * 16 + lo);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn scheme(value: &str) -> Option<&str> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_alphabetic() {
        return None;
    }
    let mut index = 1;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.') {
            index += 1;
        } else {
            break;
        }
    }
    if index < bytes.len() && bytes[index] == b':' {
        Some(&value[..index])
    } else {
        None
    }
}

/// A parsed RFC 3986 URI reference (owned parts).
struct ParsedRef {
    scheme: Option<String>,
    authority: Option<String>,
    path: String,
    query: Option<String>,
    fragment: Option<String>,
}

fn parse_ref(value: &str) -> ParsedRef {
    let mut rest = value;
    let scheme = scheme(value).map(|s| {
        let owned = s.to_string();
        rest = &value[s.len() + 1..];
        owned
    });
    let (before_fragment, fragment) = match rest.find('#') {
        Some(index) => (&rest[..index], Some(rest[index + 1..].to_string())),
        None => (rest, None),
    };
    let (before_query, query) = match before_fragment.find('?') {
        Some(index) => (
            &before_fragment[..index],
            Some(before_fragment[index + 1..].to_string()),
        ),
        None => (before_fragment, None),
    };
    let (authority, path) = if let Some(after) = before_query.strip_prefix("//") {
        match after.find('/') {
            Some(index) => (Some(after[..index].to_string()), after[index..].to_string()),
            None => (Some(after.to_string()), String::new()),
        }
    } else {
        (None, before_query.to_string())
    };
    ParsedRef {
        scheme,
        authority,
        path,
        query,
        fragment,
    }
}

/// RFC 3986 §5.2.4 dot-segment removal (preserves empty segments).
fn remove_dot_segments(path: &str) -> String {
    let mut input = path.to_string();
    let mut output = String::new();
    while !input.is_empty() {
        if let Some(rest) = input.strip_prefix("../") {
            input = rest.to_string();
        } else if let Some(rest) = input.strip_prefix("./") {
            input = rest.to_string();
        } else if let Some(rest) = input.strip_prefix("/./") {
            input = format!("/{rest}");
        } else if input == "/." {
            input = "/".to_string();
        } else if let Some(rest) = input.strip_prefix("/../") {
            input = format!("/{rest}");
            pop_last_segment(&mut output);
        } else if input == "/.." {
            input = "/".to_string();
            pop_last_segment(&mut output);
        } else if input == "." || input == ".." {
            input.clear();
        } else {
            // Move the first path segment (including any leading '/',
            // excluding the next '/') from input to output.
            let end = match input.find('/') {
                Some(0) => match input[1..].find('/') {
                    Some(index) => index + 1,
                    None => input.len(),
                },
                Some(index) => index,
                None => input.len(),
            };
            output.push_str(&input[..end]);
            input = input[end..].to_string();
        }
    }
    output
}

fn pop_last_segment(output: &mut String) {
    if let Some(index) = output.rfind('/') {
        output.truncate(index);
    } else {
        output.clear();
    }
}

fn resolve_rfc3986(reference: &str, base_uri: &str) -> Option<String> {
    let reference = parse_ref(reference);
    let base = parse_ref(base_uri);
    let base_scheme = base.scheme.clone()?;
    // A non-hierarchical base (e.g. urn:) cannot be merged meaningfully.
    if base.authority.is_none()
        && !base_scheme.eq_ignore_ascii_case("file")
        && !base.path.starts_with('/')
    {
        return None;
    }
    let (authority, path, query) = if reference.scheme.is_some() || reference.authority.is_some() {
        (
            reference.authority,
            remove_dot_segments(&reference.path),
            reference.query,
        )
    } else if reference.path.is_empty() {
        let query = reference.query.or(base.query);
        (base.authority, base.path, query)
    } else if reference.path.starts_with('/') {
        (
            base.authority,
            remove_dot_segments(&reference.path),
            reference.query,
        )
    } else {
        let merged = if base.authority.is_some() && base.path.is_empty() {
            format!("/{}", reference.path)
        } else {
            match base.path.rfind('/') {
                Some(index) => format!("{}{}", &base.path[..=index], reference.path),
                None => reference.path.clone(),
            }
        };
        (
            base.authority,
            remove_dot_segments(&merged),
            reference.query,
        )
    };
    let scheme = reference.scheme.unwrap_or(base_scheme);
    let mut out = String::new();
    out.push_str(&scheme);
    out.push(':');
    if let Some(authority) = authority {
        out.push_str("//");
        out.push_str(&authority);
    }
    out.push_str(&path);
    if let Some(query) = query {
        out.push('?');
        out.push_str(&query);
    }
    if let Some(fragment) = reference.fragment {
        out.push('#');
        out.push_str(&fragment);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_uri_escapes_disallowed_bytes_once() {
        assert_eq!(
            URIUtils::normalize_uri("urn:spaced:/a b.dtd"),
            "urn:spaced:/a%20b.dtd"
        );
        assert_eq!(URIUtils::normalize_uri("a%20b"), "a%20b");
        assert_eq!(URIUtils::normalize_uri("caf\u{e9}"), "caf%C3%A9");
    }

    #[test]
    fn publicid_urn_decoding() {
        assert_eq!(
            URIUtils::unwrap_publicid_urn("urn:publicid:-:OASIS:DTD+DocBook+XML+V4.1.2:EN"),
            "-//OASIS//DTD DocBook XML V4.1.2//EN"
        );
        assert!(URIUtils::publicid_urn("URN:PUBLICID:-:x"));
        assert_eq!(URIUtils::normalize_public_id("  a \t b\nc  "), "a b c");
    }

    #[test]
    fn file_uri_round_trip_and_relative() {
        let base_dir = std::env::temp_dir()
            .join("moxml-uri-unit")
            .join("dir with space");
        let doc_path = base_dir.join("doc.xml");
        let doc = doc_path.to_string_lossy().into_owned();
        let uri = URIUtils::path_to_file_uri(&doc);
        assert!(uri.starts_with("file:"), "{uri}");
        assert!(uri.ends_with("/dir%20with%20space/doc.xml"), "{uri}");
        assert_eq!(URIUtils::file_uri_to_path(&uri), Some(doc.clone()));
        assert_eq!(
            URIUtils::resolve("inc.xml", Some(&doc)),
            URIUtils::path_to_file_uri(&base_dir.join("inc.xml").to_string_lossy())
        );
        assert_eq!(
            URIUtils::resolve("inc.xml", Some("http://example.com/base/doc.xml")),
            "http://example.com/base/inc.xml"
        );
        let target =
            URIUtils::path_to_file_uri(&base_dir.join("sub").join("inc.xml").to_string_lossy());
        assert_eq!(
            URIUtils::relative_reference(&target, Some(&uri)),
            "sub/inc.xml"
        );
        let target_dir = {
            let sub = base_dir.join("sub");
            let mut s = URIUtils::path_to_file_uri(&sub.to_string_lossy());
            s.push('/');
            s
        };
        assert_eq!(
            URIUtils::relative_reference(&target_dir, Some(&uri)),
            "sub/"
        );
        // Windows-style drive-letter file URIs keep slash-separated
        // relative-reference math on every platform.
        assert_eq!(
            URIUtils::resolve("inc.xml", Some("file:///D:/tmp/dir/doc.xml")),
            "file:///D:/tmp/dir/inc.xml"
        );
        assert_eq!(
            URIUtils::relative_reference(
                "file:///D:/tmp/dir/sub/inc.xml",
                Some("file:///D:/tmp/dir/main.xml")
            ),
            "sub/inc.xml"
        );
        assert_eq!(
            URIUtils::relative_reference(
                "file:///D:/tmp/dir/sub/",
                Some("file:///D:/tmp/dir/main.xml")
            ),
            "sub/"
        );
    }
}
