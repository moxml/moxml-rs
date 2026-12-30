//! Language-server configuration (`initializationOptions` and
//! `workspace/didChangeConfiguration`).
//!
//! Settings are parsed from plain JSON (the crate has no `serde`
//! derive dependency): the `moxml` namespace key is honoured, with the
//! bare object accepted as a fallback.

use std::path::PathBuf;

use regex::Regex;
use serde_json::Value;

use super::schema::SchemaKind;

/// Formatting options the LSP applies on `textDocument/formatting`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormatSettings {
    pub indent: usize,
    pub attribute_wrap: bool,
    pub sort_attributes: bool,
    pub preserve_whitespace: bool,
}

impl Default for FormatSettings {
    fn default() -> Self {
        FormatSettings {
            indent: 2,
            attribute_wrap: false,
            sort_attributes: false,
            preserve_whitespace: false,
        }
    }
}

/// One explicit schema for an association.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaSpec {
    pub kind: Option<SchemaKind>,
    pub path: String,
}

/// A pattern-to-schema association for documents matching `pattern`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Association {
    pub pattern: String,
    pub schemas: Vec<SchemaSpec>,
}

/// Resolved server settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// Master switch for schema validation (well-formedness diagnostics
    /// are always published).
    pub validation: bool,
    pub validate_xsd: bool,
    pub validate_relaxng: bool,
    pub validate_schematron: bool,
    /// Schematron phase id (`#DEFAULT` / `#ALL` accepted by the
    /// Schematron engine).
    pub schematron_phase: Option<String>,
    /// XML catalog files consulted for schema location resolution.
    pub catalogs: Vec<PathBuf>,
    /// Pattern-based schema associations.
    pub associations: Vec<Association>,
    /// Formatter options.
    pub format: FormatSettings,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            validation: true,
            validate_xsd: true,
            validate_relaxng: true,
            validate_schematron: true,
            schematron_phase: None,
            catalogs: Vec::new(),
            associations: Vec::new(),
            format: FormatSettings::default(),
        }
    }
}

impl Settings {
    /// Parses settings from a JSON value. Unknown keys are ignored;
    /// wrong-typed values keep the default.
    pub fn from_value(value: &Value) -> Settings {
        let mut settings = Settings::default();
        let root = root_object(value);
        let Some(map) = root.as_object() else {
            return settings;
        };
        if let Some(validation) = map.get("validation") {
            match validation {
                Value::Bool(enabled) => settings.validation = *enabled,
                Value::Object(flags) => {
                    if let Some(enabled) = flags.get("enabled").and_then(Value::as_bool) {
                        settings.validation = enabled;
                    }
                    if let Some(xsd) = flags.get("xsd").and_then(Value::as_bool) {
                        settings.validate_xsd = xsd;
                    }
                    if let Some(relaxng) = flags.get("relaxng").and_then(Value::as_bool) {
                        settings.validate_relaxng = relaxng;
                    }
                    if let Some(schematron) = flags.get("schematron").and_then(Value::as_bool) {
                        settings.validate_schematron = schematron;
                    }
                    if let Some(phase) = flags.get("phase").and_then(Value::as_str) {
                        settings.schematron_phase = Some(phase.to_string());
                    }
                }
                _ => {}
            }
        }
        for key in ["catalog", "catalogs"] {
            if let Some(value) = map.get(key) {
                for path in string_or_array(value) {
                    settings.catalogs.push(PathBuf::from(path));
                }
            }
        }
        if let Some(schemas) = map.get("schemas") {
            settings.associations = parse_associations(schemas);
        }
        if let Some(format) = map.get("format").and_then(Value::as_object) {
            if let Some(indent) = format.get("indent").and_then(Value::as_u64) {
                settings.format.indent = (indent as usize).min(crate::formatter::MAX_INDENT);
            }
            settings.format.attribute_wrap = bool_key(format, "attributeWrap", "attribute_wrap")
                .unwrap_or(settings.format.attribute_wrap);
            settings.format.sort_attributes = bool_key(format, "sortAttributes", "sort_attributes")
                .unwrap_or(settings.format.sort_attributes);
            settings.format.preserve_whitespace =
                bool_key(format, "preserveWhitespace", "preserve_whitespace")
                    .unwrap_or(settings.format.preserve_whitespace);
        }
        settings
    }
}

fn root_object(value: &Value) -> &Value {
    if let Some(moxml) = value.get("moxml") {
        if moxml.is_object() {
            return moxml;
        }
    }
    if let Some(nested) = value.get("settings") {
        let known = ["validation", "catalog", "catalogs", "schemas", "format"];
        if value
            .as_object()
            .is_some_and(|map| !known.iter().any(|key| map.contains_key(*key)))
            && nested.is_object()
        {
            return nested;
        }
    }
    value
}

fn bool_key(map: &serde_json::Map<String, Value>, first: &str, second: &str) -> Option<bool> {
    map.get(first)
        .or_else(|| map.get(second))
        .and_then(Value::as_bool)
}

fn string_or_array(value: &Value) -> Vec<String> {
    match value {
        Value::String(text) => vec![text.clone()],
        Value::Array(items) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

fn parse_associations(value: &Value) -> Vec<Association> {
    let mut associations = Vec::new();
    match value {
        Value::Array(items) => {
            for item in items {
                let Some(map) = item.as_object() else {
                    continue;
                };
                let pattern = ["pattern", "glob", "fileMatch"]
                    .iter()
                    .find_map(|key| map.get(*key).and_then(Value::as_str));
                let Some(pattern) = pattern else {
                    continue;
                };
                let schemas = schemas_from_object(map);
                if !schemas.is_empty() {
                    associations.push(Association {
                        pattern: pattern.to_string(),
                        schemas,
                    });
                }
            }
        }
        Value::Object(map) => {
            for (pattern, spec) in map {
                let schemas = match spec {
                    Value::String(path) => vec![SchemaSpec {
                        kind: None,
                        path: path.clone(),
                    }],
                    Value::Array(items) => items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(|path| SchemaSpec {
                            kind: None,
                            path: path.to_string(),
                        })
                        .collect(),
                    Value::Object(object) => schemas_from_object(object),
                    _ => Vec::new(),
                };
                if !schemas.is_empty() {
                    associations.push(Association {
                        pattern: pattern.clone(),
                        schemas,
                    });
                }
            }
        }
        _ => {}
    }
    associations
}

fn schemas_from_object(map: &serde_json::Map<String, Value>) -> Vec<SchemaSpec> {
    let mut schemas = Vec::new();
    let typed = [
        ("xsd", SchemaKind::Xsd),
        ("relaxng", SchemaKind::RelaxNg),
        ("rng", SchemaKind::RelaxNg),
        ("schematron", SchemaKind::Schematron),
        ("sch", SchemaKind::Schematron),
    ];
    for (key, kind) in typed {
        if let Some(value) = map.get(key) {
            for path in string_or_array(value) {
                schemas.push(SchemaSpec {
                    kind: Some(kind),
                    path,
                });
            }
        }
    }
    for key in ["schema", "schemas"] {
        if let Some(value) = map.get(key) {
            for path in string_or_array(value) {
                schemas.push(SchemaSpec { kind: None, path });
            }
        }
    }
    schemas
}

/// Matches `candidate` against a glob pattern (`*` = any run of
/// non-slash characters, `**` = any run including slashes, `?` = one
/// non-slash character).
pub fn glob_matches(pattern: &str, candidate: &str) -> bool {
    glob_to_regex(pattern)
        .map(|regex| regex.is_match(candidate))
        .unwrap_or(false)
}

fn glob_to_regex(pattern: &str) -> Result<Regex, regex::Error> {
    let mut out = String::from("^");
    let chars: Vec<char> = pattern.chars().collect();
    let mut index = 0;
    while index < chars.len() {
        match chars[index] {
            '*' => {
                if index + 1 < chars.len() && chars[index + 1] == '*' {
                    if index + 2 < chars.len() && chars[index + 2] == '/' {
                        out.push_str("(?:.*/)?");
                        index += 3;
                    } else {
                        out.push_str(".*");
                        index += 2;
                        while index < chars.len() && chars[index] == '*' {
                            index += 1;
                        }
                    }
                } else {
                    out.push_str("[^/]*");
                    index += 1;
                }
            }
            '?' => {
                out.push_str("[^/]");
                index += 1;
            }
            c => {
                out.push_str(&regex::escape(&c.to_string()));
                index += 1;
            }
        }
    }
    out.push('$');
    Regex::new(&out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_moxml_namespaced_settings() {
        let settings = Settings::from_value(&json!({
            "moxml": {
                "validation": { "schematron": false, "phase": "ids-only" },
                "catalog": "catalog.xml",
                "catalogs": ["extra-catalog.xml"],
                "schemas": [
                    { "pattern": "**/*.xml", "xsd": "note.xsd", "schematron": "rules.sch" },
                    { "glob": "*.svg", "schema": "svg.xsd" }
                ],
                "format": { "indent": 4, "attributeWrap": true, "preserve_whitespace": true }
            }
        }));
        assert!(settings.validation);
        assert!(settings.validate_xsd);
        assert!(!settings.validate_schematron);
        assert_eq!(settings.schematron_phase.as_deref(), Some("ids-only"));
        assert_eq!(
            settings.catalogs,
            vec![
                PathBuf::from("catalog.xml"),
                PathBuf::from("extra-catalog.xml")
            ]
        );
        assert_eq!(settings.associations.len(), 2);
        assert_eq!(settings.associations[0].pattern, "**/*.xml");
        assert_eq!(
            settings.associations[0].schemas,
            vec![
                SchemaSpec {
                    kind: Some(SchemaKind::Xsd),
                    path: "note.xsd".to_string()
                },
                SchemaSpec {
                    kind: Some(SchemaKind::Schematron),
                    path: "rules.sch".to_string()
                }
            ]
        );
        assert_eq!(settings.format.indent, 4);
        assert!(settings.format.attribute_wrap);
        assert!(settings.format.preserve_whitespace);
        assert!(!settings.format.sort_attributes);
    }

    #[test]
    fn parses_map_shaped_associations_and_bare_settings() {
        let settings = Settings::from_value(&json!({
            "validation": false,
            "schemas": { "*.note.xml": "note.xsd" }
        }));
        assert!(!settings.validation);
        assert_eq!(settings.associations.len(), 1);
        assert_eq!(settings.associations[0].pattern, "*.note.xml");
        assert_eq!(settings.associations[0].schemas[0].path, "note.xsd");
        assert_eq!(settings.associations[0].schemas[0].kind, None);
    }

    #[test]
    fn globs_match_paths() {
        assert!(glob_matches("**/*.xml", "note.xml"));
        assert!(glob_matches("**/*.xml", "sub/dir/note.xml"));
        assert!(!glob_matches("**/*.xml", "note.xsd"));
        assert!(glob_matches("*.xml", "note.xml"));
        assert!(!glob_matches("*.xml", "sub/note.xml"));
        assert!(glob_matches("**/*.sch.?ml", "a/b/c.sch.xml"));
        assert!(glob_matches("**/*.xml", "/tmp/a b/note.xml"));
    }
}
