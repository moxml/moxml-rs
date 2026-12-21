//! Single source of XML emission conventions (escaping, CDATA splitting,
//! declaration/DOCTYPE rendering).

pub fn escape_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(c),
        }
    }
    out
}

pub fn escape_attribute(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(c),
        }
    }
    out
}

pub fn cdata(content: &str) -> String {
    format!("<![CDATA[{}]]>", content.replace("]]>", "]]]]><![CDATA[>"))
}

pub fn declaration_xml(version: &str, encoding: Option<&str>, standalone: Option<&str>) -> String {
    let mut out = format!("<?xml version=\"{version}\"");
    if let Some(encoding) = encoding {
        if !encoding.is_empty() {
            out.push_str(&format!(" encoding=\"{encoding}\""));
        }
    }
    if let Some(standalone) = standalone {
        out.push_str(&format!(" standalone=\"{standalone}\""));
    }
    out.push_str("?>");
    out
}

pub fn doctype_xml(
    name: &str,
    public_id: Option<&str>,
    system_id: Option<&str>,
    internal_subset: Option<&str>,
) -> String {
    let mut out = format!("<!DOCTYPE {name}");
    if let Some(public) = public_id.filter(|p| !p.is_empty()) {
        out.push_str(&format!(" PUBLIC \"{public}\""));
        if let Some(system) = system_id {
            out.push_str(&format!(" \"{system}\""));
        }
    } else if let Some(system) = system_id.filter(|s| !s.is_empty()) {
        out.push_str(&format!(" SYSTEM \"{system}\""));
    }
    if let Some(subset) = internal_subset.filter(|s| !s.is_empty()) {
        out.push_str(&format!(" [{subset}]"));
    }
    out.push('>');
    out
}
