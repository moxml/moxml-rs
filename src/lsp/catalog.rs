//! OASIS XML Catalog (subset) for schema discovery.
//!
//! Supports `<system>`, `<uri>`, `<rewriteSystem>`, `<rewriteURI>`,
//! `<nextCatalog>` and `<group>` entries. `xml:base` is not honoured;
//! entry URIs resolve against the catalog file's directory.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::document::{Child, Document};

/// A loaded XML catalog.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Catalog {
    systems: HashMap<String, PathBuf>,
    uris: HashMap<String, PathBuf>,
    rewrite_system: Vec<(String, PathBuf)>,
    rewrite_uri: Vec<(String, PathBuf)>,
    next: Vec<Catalog>,
}

impl Catalog {
    /// Loads a catalog file (following `nextCatalog` entries).
    pub fn load(path: &Path) -> Result<Catalog, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("cannot read catalog {}: {error}", path.display()))?;
        let base = path.parent().map(Path::to_path_buf).unwrap_or_default();
        Catalog::parse_str(&text, &base)
    }

    /// Parses a catalog document; relative `uri` values resolve against
    /// `base`.
    pub fn parse_str(xml: &str, base: &Path) -> Result<Catalog, String> {
        // OASIS catalogs commonly carry a DOCTYPE with an external
        // subset, which the document parser refuses to resolve. The
        // catalog's meaning does not depend on it, so drop it.
        let stripped = strip_doctype(xml);
        let doc = Document::parse(stripped.as_bytes())
            .map_err(|error| format!("cannot parse catalog: {error}"))?;
        let mut catalog = Catalog::default();
        walk(&doc, doc.root(), base, &mut catalog)?;
        Ok(catalog)
    }

    /// Resolves a system identifier (`systemId` or `rewriteSystem`).
    pub fn resolve_system(&self, system_id: &str) -> Option<PathBuf> {
        if let Some(path) = self.systems.get(system_id) {
            return Some(path.clone());
        }
        if let Some(path) = rewrite_lookup(&self.rewrite_system, system_id) {
            return Some(path);
        }
        self.next
            .iter()
            .find_map(|next| next.resolve_system(system_id))
    }

    /// Resolves a URI or namespace name (`uri` or `rewriteURI`).
    pub fn resolve_uri(&self, uri: &str) -> Option<PathBuf> {
        if let Some(path) = self.uris.get(uri) {
            return Some(path.clone());
        }
        if let Some(path) = rewrite_lookup(&self.rewrite_uri, uri) {
            return Some(path);
        }
        self.next.iter().find_map(|next| next.resolve_uri(uri))
    }
}

fn walk(
    doc: &Document,
    id: crate::document::NodeId,
    base: &Path,
    catalog: &mut Catalog,
) -> Result<(), String> {
    let children = doc
        .children(id)
        .map_err(|error| format!("cannot read catalog: {error}"))?;
    for child in children {
        let Child::Element(child_id) = child else {
            continue;
        };
        let name = doc
            .name(child_id)
            .map_err(|error| format!("cannot read catalog: {error}"))?;
        let local = name.local.clone();
        let attr = |attr_name: &str| -> Option<String> {
            doc.attributes(child_id).ok()?.iter().find_map(|attribute| {
                (attribute.name.namespace.is_none() && attribute.name.local == attr_name)
                    .then(|| attribute.value.clone())
            })
        };
        match local.as_str() {
            "system" => {
                if let (Some(system_id), Some(uri)) = (attr("systemId"), attr("uri")) {
                    catalog.systems.insert(system_id, resolve_href(&uri, base));
                }
            }
            "uri" => {
                if let (Some(name), Some(uri)) = (attr("name"), attr("uri")) {
                    catalog.uris.insert(name, resolve_href(&uri, base));
                }
            }
            "rewriteSystem" => {
                if let (Some(start), Some(prefix)) =
                    (attr("systemIdStartString"), attr("rewritePrefix"))
                {
                    catalog
                        .rewrite_system
                        .push((start, resolve_href(&prefix, base)));
                }
            }
            "rewriteURI" => {
                if let (Some(start), Some(prefix)) = (attr("uriStartString"), attr("rewritePrefix"))
                {
                    catalog
                        .rewrite_uri
                        .push((start, resolve_href(&prefix, base)));
                }
            }
            "nextCatalog" => {
                if let Some(next) = attr("catalog") {
                    let path = resolve_href(&next, base);
                    catalog.next.push(Catalog::load(&path)?);
                }
            }
            "group" => walk(doc, child_id, base, catalog)?,
            _ => {}
        }
    }
    Ok(())
}

fn rewrite_lookup(entries: &[(String, PathBuf)], value: &str) -> Option<PathBuf> {
    // Longest start-string wins, per the OASIS catalog spec.
    let (start, prefix) = entries
        .iter()
        .filter(|(start, _)| value.starts_with(start.as_str()))
        .max_by_key(|(start, _)| start.len())?;
    let suffix = &value[start.len()..];
    let mut resolved = prefix.to_string_lossy().into_owned();
    resolved.push_str(suffix);
    Some(PathBuf::from(resolved))
}

/// Resolves a catalog `uri`/`rewritePrefix` value against `base`.
fn resolve_href(uri: &str, base: &Path) -> PathBuf {
    if let Some(path) = file_uri_to_path(uri) {
        return path;
    }
    if uri.contains("://") {
        return PathBuf::from(uri);
    }
    let path = PathBuf::from(uri);
    if path.is_absolute() {
        path
    } else {
        base.join(path)
    }
}

/// Converts a `file://` URI into a local path (percent-decoding the
/// path component). Non-file URIs answer `None`.
pub fn file_uri_to_path(uri: &str) -> Option<PathBuf> {
    let rest = uri.strip_prefix("file://")?;
    // `file:///a/b` -> `/a/b`; `file://localhost/a/b` -> `/a/b`.
    let rest = match rest.strip_prefix("localhost/") {
        Some(path) => format!("/{path}"),
        None => rest.to_string(),
    };
    Some(PathBuf::from(percent_decode(&rest)))
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).ok();
            if let Some(value) = hex.and_then(|hex| u8::from_str_radix(hex, 16).ok()) {
                out.push(value);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Removes a `<!DOCTYPE ...>` declaration (including an internal
/// subset) so that a catalog carrying the OASIS DTD declaration parses
/// without resolving it.
pub fn strip_doctype(xml: &str) -> String {
    let Some(start) = xml.find("<!DOCTYPE") else {
        return xml.to_string();
    };
    let bytes = xml.as_bytes();
    let mut index = start + "<!DOCTYPE".len();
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
                b'>' if bracket_depth == 0 => {
                    index += 1;
                    break;
                }
                _ => {}
            },
        }
        index += 1;
    }
    let mut out = String::with_capacity(xml.len());
    out.push_str(&xml[..start]);
    out.push_str(&xml[index..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_system_uri_rewrite_and_next_catalog() {
        let base = Path::new("/schemas");
        let xml = r#"<?xml version="1.0"?>
<!DOCTYPE catalog PUBLIC "-//OASIS//DTD Entity Resolution XML Catalog V1.0//EN"
  "http://www.oasis-open.org/committees/entity/release/1.0/catalog.dtd">
<catalog xmlns="urn:oasis:names:tc:entity:xmlns:xml:catalog">
  <system systemId="urn:example:note" uri="note.xsd"/>
  <uri name="urn:example:ns" uri="note.xsd"/>
  <rewriteSystem systemIdStartString="urn:example:family:" rewritePrefix="family/"/>
  <rewriteURI uriStartString="http://example.com/schemas/" rewritePrefix="http/"/>
</catalog>"#;
        let catalog = Catalog::parse_str(xml, base).unwrap();
        assert_eq!(
            catalog.resolve_system("urn:example:note"),
            Some(PathBuf::from("/schemas/note.xsd"))
        );
        assert_eq!(
            catalog.resolve_uri("urn:example:ns"),
            Some(PathBuf::from("/schemas/note.xsd"))
        );
        assert_eq!(
            catalog.resolve_system("urn:example:family:core"),
            Some(PathBuf::from("/schemas/family/core"))
        );
        assert_eq!(
            catalog.resolve_uri("http://example.com/schemas/note.xsd"),
            Some(PathBuf::from("/schemas/http/note.xsd"))
        );
        assert_eq!(catalog.resolve_system("urn:other"), None);
    }

    #[test]
    fn file_uri_conversion_percent_decodes() {
        assert_eq!(
            file_uri_to_path("file:///Users/me/My%20Docs/note.xsd"),
            Some(PathBuf::from("/Users/me/My Docs/note.xsd"))
        );
        assert_eq!(
            file_uri_to_path("file://localhost/tmp/a.xml"),
            Some(PathBuf::from("/tmp/a.xml"))
        );
        assert_eq!(file_uri_to_path("untitled:Untitled-1"), None);
    }

    #[test]
    fn strip_doctype_handles_internal_subsets_and_quotes() {
        let xml = "<!DOCTYPE note [<!ENTITY a \"x>y\">]><note/>";
        assert_eq!(strip_doctype(xml), "<note/>");
        assert_eq!(strip_doctype("<note/>"), "<note/>");
    }
}
