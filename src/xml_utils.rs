//! XML lexical validators and helpers mirroring `Moxml::XmlUtils`.

use crate::document::Error;
use crate::document::Result;

pub fn validate_declaration_version(version: &str) -> Result<()> {
    if version == "1.0" || version == "1.1" {
        Ok(())
    } else {
        Err(Error::InvalidContent(format!(
            "Invalid XML version: {version}"
        )))
    }
}

pub fn validate_declaration_encoding(encoding: Option<&str>) -> Result<()> {
    let Some(encoding) = encoding else {
        return Ok(());
    };
    if encoding
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && !encoding.is_empty()
    {
        Ok(())
    } else {
        Err(Error::InvalidContent(format!(
            "Invalid encoding: {encoding}"
        )))
    }
}

pub fn validate_declaration_standalone(standalone: Option<&str>) -> Result<()> {
    match standalone {
        None | Some("yes") | Some("no") => Ok(()),
        Some(other) => Err(Error::InvalidContent(format!(
            "Invalid standalone value: {other}"
        ))),
    }
}

pub fn validate_comment_content(text: &str) -> Result<()> {
    if text.starts_with('-') || text.ends_with('-') {
        return Err(Error::InvalidContent(
            "XML comment cannot start or end with a hyphen".into(),
        ));
    }
    if text.contains("--") {
        return Err(Error::InvalidContent(
            "XML comment cannot contain double hyphens (--)".into(),
        ));
    }
    Ok(())
}

fn is_name_start(c: char) -> bool {
    c == '_' || c.is_ascii_alphabetic() || (c as u32) >= 0x80
}

fn is_name_char_extra(c: char) -> bool {
    is_name_start(c) || c.is_ascii_digit() || matches!(c, '-' | '.' | ':')
}

pub fn validate_element_name(name: &str) -> Result<()> {
    let mut chars = name.chars();
    let ok = matches!(chars.next(), Some(c) if is_name_start(c)) && chars.all(is_name_char_extra);
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidContent(format!(
            "Invalid XML element name: {name}"
        )))
    }
}

pub fn validate_pi_target(target: &str) -> Result<()> {
    let mut chars = target.chars();
    let ok = matches!(chars.next(), Some(c) if is_name_start(c))
        && chars.all(|c| is_name_start(c) || c.is_ascii_digit() || matches!(c, '-' | '.'));
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidContent(format!(
            "Invalid XML processing instruction target: {target}"
        )))
    }
}

pub fn validate_prefix(prefix: &str) -> Result<()> {
    let mut chars = prefix.chars();
    let ok = matches!(chars.next(), Some(c) if is_name_start(c))
        && chars.all(|c| is_name_start(c) || c.is_ascii_digit() || matches!(c, '-' | '.'));
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidContent(format!(
            "Invalid namespace prefix: {prefix}"
        )))
    }
}

pub fn validate_entity_reference_name(name: &str) -> Result<()> {
    validate_element_name(name)
        .map_err(|_| Error::InvalidContent(format!("Invalid entity reference name: {name}")))
}

pub fn validate_uri(uri: &str, lenient: bool) -> Result<()> {
    if uri.is_empty() {
        return Ok(());
    }
    let invalid_control = uri
        .chars()
        .any(|c| matches!(c as u32, 0x00..=0x08 | 0x0B | 0x0C | 0x0E..=0x1F));
    if invalid_control {
        return Err(Error::InvalidContent(format!("Invalid URI: {uri}")));
    }
    if lenient {
        return Ok(());
    }
    if uri.chars().any(|c| c.is_whitespace()) {
        return Err(Error::InvalidContent(format!("Invalid URI: {uri}")));
    }
    Ok(())
}

pub fn normalize_xml_value(value: Option<&str>) -> String {
    value.unwrap_or("").to_string()
}

/// Entity-encodes text in one of the Ruby encoder modes (`none`,
/// `basic`, `quotes`, `full`); an unknown/absent mode behaves as `none`.
pub fn encode_entities(text: &str, mode: Option<&str>) -> String {
    let mode = mode.unwrap_or("none");
    match mode {
        "basic" => text
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;"),
        "quotes" => text.replace('\'', "&apos;").replace('"', "&quot;"),
        "full" => text
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('\'', "&apos;")
            .replace('"', "&quot;"),
        _ => text.to_string(),
    }
}
