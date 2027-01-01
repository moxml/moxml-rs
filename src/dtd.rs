//! DTD validation and introspection (moxml-rs#110).
//!
//! * **Validation** — the validation engine is libleptris's DTD validator
//!   (`leptris/dtd.h`, through [`crate::leptris_ffi`]): [`Dtd::parse`]
//!   compiles DTD declarations, [`Dtd::validate`] validates a document
//!   against them (required attributes, declared content models,
//!   attribute types), [`Dtd::validate_xml`] is the XML-text shorthand
//!   and [`validate_internal_subset`] validates a document against the
//!   DTD in its own `DOCTYPE` internal subset. Errors are structured
//!   [`DtdError`]s carrying the engine's message, element name and
//!   1-based line/column.
//! * **Introspection** — [`introspect_dtd`] parses DTD declarations into
//!   the unified introspection description
//!   (`crate::introspection::SchemaDescription`, format `dtd`):
//!   `<!ELEMENT>` content models as particle trees with cardinality
//!   (`sequence`/`choice`, `pcdata`, `any_content`, occurrence suffixes
//!   `?`/`*`/`+`), `<!ATTLIST>` declarations (type, `#REQUIRED`/
//!   `#IMPLIED`/`#FIXED`/default, enumeration facets), entity and
//!   notation declarations, with source locations.

use std::ffi::CString;
use std::fmt;

use crate::document::{line_column, Document, ParserPolicy};
use crate::introspection::{
    ContentParticle, ElementDescription, Facets, Occurrence, SchemaDescription,
    INTROSPECTION_SCHEMA,
};
use crate::leptris_ffi as ffi;
use crate::native_raw::RawDoc;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// A DTD compile/validation/introspection failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DtdError {
    /// The DTD text is malformed (or the engine rejected it).
    Malformed {
        /// The message.
        message: String,
        /// Byte offset, when known.
        offset: Option<usize>,
    },
    /// The document is invalid against the DTD.
    Validation {
        /// The engine's message.
        message: String,
        /// The element where the error occurred, when reported.
        element: Option<String>,
        /// 1-based line (0 when unknown).
        line: usize,
        /// 1-based column (0 when unknown).
        column: usize,
    },
    /// The XML document could not be parsed.
    Document(String),
}

impl fmt::Display for DtdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DtdError::Malformed { message, offset } => {
                write!(f, "malformed DTD: {message}")?;
                if let Some(offset) = offset {
                    write!(f, " at byte {offset}")?;
                }
                Ok(())
            }
            DtdError::Validation {
                message,
                element,
                line,
                column,
            } => {
                write!(f, "DTD validation failed: {message}")?;
                if let Some(element) = element {
                    write!(f, " (element {element})")?;
                }
                if *line > 0 {
                    write!(f, " at line {line}, column {column}")?;
                }
                Ok(())
            }
            DtdError::Document(message) => write!(f, "document parse failed: {message}"),
        }
    }
}

impl std::error::Error for DtdError {}

// ---------------------------------------------------------------------------
// Validation (engine-backed)
// ---------------------------------------------------------------------------

/// A compiled DTD (libleptris's DTD validator).
pub struct Dtd {
    raw: *mut ffi::LeptrisDtd,
}

impl fmt::Debug for Dtd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Dtd")
    }
}

// The handle is owned exclusively; the engine's DTD handles are
// read-only during validation.
unsafe impl Send for Dtd {}

impl Drop for Dtd {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { ffi::leptris_dtd_free(self.raw) };
        }
    }
}

fn last_error() -> String {
    unsafe { ffi::last_error() }
}

fn take_validation_error(error: &mut ffi::LeptrisDtdError) -> DtdError {
    let message = unsafe { ffi::cstr_to_string(error.message) }
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| "document does not conform to the DTD".to_string());
    let element = unsafe { ffi::cstr_to_string(error.element_name) };
    let line = usize::try_from(error.line.max(0)).unwrap_or(0);
    let column = usize::try_from(error.column.max(0)).unwrap_or(0);
    DtdError::Validation {
        message,
        element,
        line,
        column,
    }
}

impl Dtd {
    /// Parse DTD declarations (the content of a DOCTYPE internal subset:
    /// `<!ELEMENT ...>`, `<!ATTLIST ...>`, `<!ENTITY ...>`).
    pub fn parse(content: &str) -> Result<Dtd, DtdError> {
        let text = CString::new(content).map_err(|_| DtdError::Malformed {
            message: "NUL in DTD content".into(),
            offset: None,
        })?;
        let raw = unsafe { ffi::leptris_dtd_parse(text.as_ptr(), content.len()) };
        if raw.is_null() {
            return Err(DtdError::Malformed {
                message: last_error(),
                offset: None,
            });
        }
        Ok(Dtd { raw })
    }

    /// Validate a parsed document against this DTD.
    pub fn validate(&self, document: &Document) -> Result<(), DtdError> {
        let raw = RawDoc::from_document(document)
            .map_err(|error| DtdError::Document(error.to_string()))?;
        self.validate_raw(raw.ptr)
    }

    /// Validate XML text against this DTD (parsed with the DOCTYPE
    /// allowed; external entities are never resolved).
    pub fn validate_xml(&self, xml: &str) -> Result<(), DtdError> {
        let policy = ParserPolicy {
            allow_doctype: true,
            ..ParserPolicy::default()
        };
        let document = Document::parse_with(xml.as_bytes(), &policy)
            .map_err(|error| DtdError::Document(error.to_string()))?;
        self.validate(&document)
    }

    fn validate_raw(&self, raw_document: *mut ffi::LeptrisDocument) -> Result<(), DtdError> {
        let mut error: ffi::LeptrisDtdError = unsafe { std::mem::zeroed() };
        let verdict = unsafe { ffi::leptris_dtd_validate(raw_document, self.raw, &mut error) };
        let outcome = match verdict {
            1 => Ok(()),
            0 => Err(take_validation_error(&mut error)),
            _ => Err(DtdError::Validation {
                message: "the DTD engine reported an internal error".into(),
                element: None,
                line: 0,
                column: 0,
            }),
        };
        unsafe { ffi::leptris_dtd_error_free(&mut error) };
        outcome
    }
}

/// Validate a document against the DTD in its own `DOCTYPE` internal
/// subset.
///
/// The document is parsed with the DOCTYPE allowed (external entities
/// are still refused by the parser policy); the internal subset's DTD
/// is then validated against the parsed document.
pub fn validate_internal_subset(xml: &str) -> Result<(), DtdError> {
    let raw = RawDoc::from_xml(xml).map_err(|error| DtdError::Document(error.to_string()))?;
    let mut error: ffi::LeptrisDtdError = unsafe { std::mem::zeroed() };
    let dtd = unsafe { ffi::leptris_document_get_dtd(raw.ptr) };
    if dtd.is_null() {
        return Err(DtdError::Malformed {
            message: "the document carries no DTD".into(),
            offset: None,
        });
    }
    let verdict = unsafe { ffi::leptris_dtd_validate(raw.ptr, dtd, &mut error) };
    let outcome = match verdict {
        1 => Ok(()),
        0 => Err(take_validation_error(&mut error)),
        _ => Err(DtdError::Validation {
            message: "the DTD engine reported an internal error".into(),
            element: None,
            line: 0,
            column: 0,
        }),
    };
    unsafe { ffi::leptris_dtd_error_free(&mut error) };
    outcome
}

// ---------------------------------------------------------------------------
// Introspection (model)
// ---------------------------------------------------------------------------

/// Introspect DTD declarations into the unified schema description
/// (format `dtd`).
pub fn introspect_dtd(content: &str) -> Result<SchemaDescription, DtdError> {
    let parser = DtdIntrospector::new(content);
    let declarations = parser.parse_all()?;
    let mut elements: Vec<ElementDescription> = Vec::new();
    let mut attributes = Vec::new();
    for element in declarations.elements {
        let element_attributes: Vec<_> = declarations
            .attributes
            .iter()
            .filter(|attribute| attribute.element == element.name)
            .map(|attribute| attribute.description.clone())
            .collect();
        attributes.extend(element_attributes.iter().cloned());
        elements.push(ElementDescription {
            name: element.name,
            namespace: None,
            type_name: None,
            global: true,
            abstract_: false,
            nillable: false,
            default: None,
            fixed: None,
            substitution_group: None,
            occurrence: Occurrence::once(),
            facets: Facets::default(),
            attributes: element_attributes,
            content: element.content,
            any_attribute: None,
            mixed: false,
            documentation: None,
            source: element.source,
        });
    }
    Ok(SchemaDescription {
        schema_version: INTROSPECTION_SCHEMA.to_string(),
        format: "dtd".to_string(),
        spec_version: Some("XML 1.0 (DTD)".to_string()),
        source: None,
        target_namespace: None,
        elements,
        types: Vec::new(),
        attributes,
        keys: Vec::new(),
        json_schema: None,
        toml: None,
        schematron: None,
    })
}

/// The entity/notation declaration inventory from [`introspect_declarations`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtdInventory {
    /// General/parameter entity names in declaration order.
    pub entities: Vec<String>,
    /// Notation names in declaration order.
    pub notations: Vec<String>,
}

/// The declared entity and notation names of a DTD (model view).
pub fn introspect_inventory(content: &str) -> Result<DtdInventory, DtdError> {
    let declarations = DtdIntrospector::new(content).parse_all()?;
    Ok(DtdInventory {
        entities: declarations.entities,
        notations: declarations.notations,
    })
}

struct ElementDeclModel {
    name: String,
    content: Option<ContentParticle>,
    source: Option<crate::introspection::SourceLocation>,
}

struct AttributeDeclModel {
    element: String,
    description: crate::introspection::AttributeDescription,
}

struct Declarations {
    elements: Vec<ElementDeclModel>,
    attributes: Vec<AttributeDeclModel>,
    entities: Vec<String>,
    notations: Vec<String>,
}

struct DtdIntrospector<'a> {
    source: &'a str,
    position: usize,
}

impl<'a> DtdIntrospector<'a> {
    fn new(source: &'a str) -> DtdIntrospector<'a> {
        DtdIntrospector {
            source,
            position: 0,
        }
    }

    fn error<T>(&self, message: impl Into<String>) -> Result<T, DtdError> {
        Err(DtdError::Malformed {
            message: message.into(),
            offset: Some(self.position),
        })
    }

    fn location(&self, offset: usize) -> Option<crate::introspection::SourceLocation> {
        let (line, column) = line_column(self.source.as_bytes(), offset);
        Some(crate::introspection::SourceLocation {
            line,
            column,
            offset,
        })
    }

    fn rest(&self) -> &'a str {
        &self.source[self.position..]
    }

    fn skip_ws(&mut self) {
        while let Some(c) = self.rest().chars().next() {
            if c.is_whitespace() {
                self.position += c.len_utf8();
            } else {
                break;
            }
        }
    }

    fn skip_comments_and_pis(&mut self) {
        loop {
            self.skip_ws();
            if self.rest().starts_with("<!--") {
                if let Some(end) = self.rest().find("-->") {
                    self.position += end + 3;
                } else {
                    self.position = self.source.len();
                }
            } else if self.rest().starts_with("<?") {
                if let Some(end) = self.rest().find("?>") {
                    self.position += end + 2;
                } else {
                    self.position = self.source.len();
                }
            } else {
                break;
            }
        }
    }

    fn starts_with(&self, text: &str) -> bool {
        self.rest().starts_with(text)
    }

    fn expect(&mut self, text: &str) -> Result<(), DtdError> {
        if self.starts_with(text) {
            self.position += text.len();
            Ok(())
        } else {
            self.error(format!("expected {text:?}"))
        }
    }

    fn read_name(&mut self) -> Result<String, DtdError> {
        self.skip_ws();
        let start = self.position;
        let mut chars = self.rest().char_indices();
        let Some((_, first)) = chars.next() else {
            return self.error("expected a name");
        };
        if !(first.is_alphabetic() || first == '_' || first == ':') {
            return self.error("expected a name");
        }
        let mut end = start + first.len_utf8();
        for (offset, c) in chars {
            if c.is_alphanumeric() || matches!(c, '_' | ':' | '-' | '.') {
                end = start + offset + c.len_utf8();
            } else {
                break;
            }
        }
        self.position = end;
        Ok(self.source[start..end].to_string())
    }

    fn read_quoted(&mut self) -> Result<String, DtdError> {
        self.skip_ws();
        let Some(quote) = self.rest().chars().next() else {
            return self.error("expected a quoted literal");
        };
        if quote != '"' && quote != '\'' {
            return self.error("expected a quoted literal");
        }
        self.position += 1;
        let start = self.position;
        match self.rest().find(quote) {
            Some(end) => {
                self.position += end + 1;
                Ok(self.source[start..start + end].to_string())
            }
            None => self.error("unterminated literal"),
        }
    }

    fn try_keyword(&mut self, keyword: &str) -> bool {
        self.skip_ws();
        if self.starts_with(keyword) {
            let after = self.position + keyword.len();
            let next = self.source[after..].chars().next();
            if next
                .map(|c| !(c.is_alphanumeric() || c == '_'))
                .unwrap_or(true)
            {
                self.position = after;
                return true;
            }
        }
        false
    }

    fn parse_all(mut self) -> Result<Declarations, DtdError> {
        let mut declarations = Declarations {
            elements: Vec::new(),
            attributes: Vec::new(),
            entities: Vec::new(),
            notations: Vec::new(),
        };
        loop {
            self.skip_comments_and_pis();
            if self.rest().is_empty() {
                break;
            }
            let start_offset = self.position;
            if self.starts_with("<!ELEMENT") {
                self.position += "<!ELEMENT".len();
                let name = self.read_name()?;
                let content = self.parse_content_model()?;
                self.skip_ws();
                self.expect(">")?;
                declarations.elements.push(ElementDeclModel {
                    name,
                    content,
                    source: self.location(start_offset),
                });
            } else if self.starts_with("<!ATTLIST") {
                self.position += "<!ATTLIST".len();
                self.parse_attlist(&mut declarations)?;
            } else if self.starts_with("<!ENTITY") {
                self.position += "<!ENTITY".len();
                self.parse_entity(&mut declarations)?;
            } else if self.starts_with("<!NOTATION") {
                self.position += "<!NOTATION".len();
                self.parse_notation(&mut declarations)?;
            } else if self.starts_with("<!") {
                // An unknown declaration (conditional section etc.).
                if let Some(end) = self.rest().find('>') {
                    self.position += end + 1;
                } else {
                    return self.error("unterminated declaration");
                }
            } else if self.starts_with("%") {
                // A parameter-entity reference: `%name;`.
                if let Some(end) = self.rest().find(';') {
                    self.position += end + 1;
                } else {
                    return self.error("unterminated parameter-entity reference");
                }
            } else if self.starts_with("]") {
                // Closing of a conditional section / internal subset.
                self.position += 1;
            } else {
                return self.error("unexpected content outside a declaration");
            }
        }
        Ok(declarations)
    }

    fn parse_entity(&mut self, declarations: &mut Declarations) -> Result<(), DtdError> {
        self.skip_ws();
        if self.starts_with("%") {
            self.position += 1;
        }
        let name = self.read_name()?;
        self.skip_ws();
        if self.starts_with("\"") || self.starts_with("'") {
            let _value = self.read_quoted()?;
        } else if self.try_keyword("SYSTEM") {
            let _system = self.read_quoted()?;
            self.skip_ws();
            if self.try_keyword("NDATA") {
                let _notation = self.read_name()?;
            }
        } else if self.try_keyword("PUBLIC") {
            let _public = self.read_quoted()?;
            self.skip_ws();
            if self.starts_with("\"") || self.starts_with("'") {
                let _system = self.read_quoted()?;
            }
            self.skip_ws();
            if self.try_keyword("NDATA") {
                let _notation = self.read_name()?;
            }
        } else {
            return self.error("expected an entity value or SYSTEM/PUBLIC");
        }
        self.skip_ws();
        self.expect(">")?;
        declarations.entities.push(name);
        Ok(())
    }

    fn parse_notation(&mut self, declarations: &mut Declarations) -> Result<(), DtdError> {
        let name = self.read_name()?;
        self.skip_ws();
        if self.try_keyword("SYSTEM") {
            let _system = self.read_quoted()?;
        } else if self.try_keyword("PUBLIC") {
            let _public = self.read_quoted()?;
            self.skip_ws();
            if self.starts_with("\"") || self.starts_with("'") {
                let _system = self.read_quoted()?;
            }
        } else {
            return self.error("expected SYSTEM or PUBLIC in a notation declaration");
        }
        self.skip_ws();
        self.expect(">")?;
        declarations.notations.push(name);
        Ok(())
    }

    fn parse_attlist(&mut self, declarations: &mut Declarations) -> Result<(), DtdError> {
        let element = self.read_name()?;
        loop {
            self.skip_ws();
            if self.starts_with(">") {
                self.position += 1;
                break;
            }
            let start_offset = self.position;
            let name = self.read_name()?;
            let type_name = self.parse_attribute_type()?;
            self.skip_ws();
            let mut required = false;
            let mut default = None;
            let mut fixed = None;
            if self.starts_with("#REQUIRED") {
                self.position += "#REQUIRED".len();
                required = true;
            } else if self.starts_with("#IMPLIED") {
                self.position += "#IMPLIED".len();
            } else if self.starts_with("#FIXED") {
                self.position += "#FIXED".len();
                let value = self.read_quoted()?;
                fixed = Some(value);
            } else {
                let value = self.read_quoted()?;
                default = Some(value);
            }
            let mut facets = Facets::default();
            if let Some((_, values)) = type_name.split_once('(') {
                let trimmed = values.trim_end_matches(')');
                facets.enumerations = trimmed
                    .split('|')
                    .map(|value| value.trim().to_string())
                    .filter(|value| !value.is_empty())
                    .collect();
            }
            declarations.attributes.push(AttributeDeclModel {
                element: element.clone(),
                description: crate::introspection::AttributeDescription {
                    name,
                    namespace: None,
                    type_name: Some(type_name),
                    required,
                    default,
                    fixed,
                    facets,
                    documentation: None,
                    source: self.location(start_offset),
                },
            });
        }
        Ok(())
    }

    fn parse_attribute_type(&mut self) -> Result<String, DtdError> {
        self.skip_ws();
        if self.try_keyword("NOTATION") {
            let enumeration = self.parse_enumeration()?;
            return Ok(format!("NOTATION {enumeration}"));
        }
        if self.starts_with("(") {
            return self.parse_enumeration();
        }
        let name = self.read_name()?;
        match name.as_str() {
            "CDATA" | "ID" | "IDREF" | "IDREFS" | "ENTITY" | "ENTITIES" | "NMTOKEN"
            | "NMTOKENS" => Ok(name),
            _ => self.error(format!("unknown attribute type {name:?}")),
        }
    }

    fn parse_enumeration(&mut self) -> Result<String, DtdError> {
        self.expect("(")?;
        let mut values = Vec::new();
        loop {
            let token = self.read_name().or_else(|_| {
                // NMTOKEN enumerations may start with a digit/hyphen.
                self.skip_ws();
                let start = self.position;
                let end = self
                    .rest()
                    .find(|c: char| c.is_whitespace() || c == '|' || c == ')')
                    .map(|offset| start + offset)
                    .unwrap_or(self.source.len());
                if end == start {
                    return self.error("expected an enumeration token");
                }
                self.position = end;
                Ok(self.source[start..end].to_string())
            })?;
            values.push(token);
            self.skip_ws();
            if self.starts_with("|") {
                self.position += 1;
            } else {
                break;
            }
        }
        self.skip_ws();
        self.expect(")")?;
        Ok(format!("({})", values.join("|")))
    }

    fn parse_content_model(&mut self) -> Result<Option<ContentParticle>, DtdError> {
        self.skip_ws();
        if self.try_keyword("EMPTY") {
            return Ok(None);
        }
        if self.try_keyword("ANY") {
            return Ok(Some(ContentParticle {
                kind: "any_content".into(),
                name: None,
                namespace: None,
                type_name: None,
                occurrence: Occurrence::once(),
                children: Vec::new(),
                process_contents: None,
                namespace_constraint: None,
                documentation: None,
                source: None,
            }));
        }
        let start_offset = self.position;
        let particle = self.parse_group_or_mixed()?;
        let mut particle = particle;
        if particle.source.is_none() {
            particle.source = self.location(start_offset);
        }
        Ok(Some(particle))
    }

    fn parse_group_or_mixed(&mut self) -> Result<ContentParticle, DtdError> {
        let start_offset = self.position;
        self.expect("(")?;
        self.skip_ws();
        if self.starts_with("#PCDATA") {
            self.position += "#PCDATA".len();
            let mut names = Vec::new();
            loop {
                self.skip_ws();
                if self.starts_with("|") {
                    self.position += 1;
                    let name = self.read_name()?;
                    names.push(name);
                } else {
                    break;
                }
            }
            self.skip_ws();
            self.expect(")")?;
            let occurrence = self.read_occurrence();
            let source = self.location(start_offset);
            if names.is_empty() {
                return Ok(ContentParticle {
                    kind: "pcdata".into(),
                    name: None,
                    namespace: None,
                    type_name: None,
                    occurrence,
                    children: Vec::new(),
                    process_contents: None,
                    namespace_constraint: None,
                    documentation: None,
                    source,
                });
            }
            let mut children = vec![ContentParticle {
                kind: "pcdata".into(),
                name: None,
                namespace: None,
                type_name: None,
                occurrence: Occurrence::once(),
                children: Vec::new(),
                process_contents: None,
                namespace_constraint: None,
                documentation: None,
                source: None,
            }];
            for name in names {
                children.push(ContentParticle {
                    kind: "element".into(),
                    name: Some(name),
                    namespace: None,
                    type_name: None,
                    occurrence: Occurrence::once(),
                    children: Vec::new(),
                    process_contents: None,
                    namespace_constraint: None,
                    documentation: None,
                    source: None,
                });
            }
            return Ok(ContentParticle {
                kind: "choice".into(),
                name: None,
                namespace: None,
                type_name: None,
                occurrence: if occurrence.min == 1 && occurrence.max == Some(1) {
                    Occurrence { min: 0, max: None }
                } else {
                    occurrence
                },
                children,
                process_contents: None,
                namespace_constraint: None,
                documentation: None,
                source,
            });
        }
        let first = self.parse_particle()?;
        self.skip_ws();
        let separator = if self.starts_with(",") {
            Some(',')
        } else if self.starts_with("|") {
            Some('|')
        } else {
            None
        };
        if let Some(separator) = separator {
            let mut children = vec![first];
            while self.starts_with(&separator.to_string()) {
                self.position += 1;
                children.push(self.parse_particle()?);
                self.skip_ws();
            }
            self.skip_ws();
            self.expect(")")?;
            let occurrence = self.read_occurrence();
            return Ok(ContentParticle {
                kind: if separator == ',' {
                    "sequence"
                } else {
                    "choice"
                }
                .into(),
                name: None,
                namespace: None,
                type_name: None,
                occurrence,
                children,
                process_contents: None,
                namespace_constraint: None,
                documentation: None,
                source: self.location(start_offset),
            });
        }
        self.expect(")")?;
        // A parenthesised single particle keeps its own occurrence.
        let mut single = first;
        let occurrence = self.read_occurrence();
        if occurrence != Occurrence::once() {
            single.occurrence = occurrence;
        }
        Ok(single)
    }

    fn parse_particle(&mut self) -> Result<ContentParticle, DtdError> {
        self.skip_ws();
        let start_offset = self.position;
        if self.starts_with("(") {
            return self.parse_group_or_mixed();
        }
        let name = self.read_name()?;
        let occurrence = self.read_occurrence();
        Ok(ContentParticle {
            kind: "element".into(),
            name: Some(name),
            namespace: None,
            type_name: None,
            occurrence,
            children: Vec::new(),
            process_contents: None,
            namespace_constraint: None,
            documentation: None,
            source: self.location(start_offset),
        })
    }

    fn read_occurrence(&mut self) -> Occurrence {
        match self.rest().chars().next() {
            Some('?') => {
                self.position += 1;
                Occurrence {
                    min: 0,
                    max: Some(1),
                }
            }
            Some('*') => {
                self.position += 1;
                Occurrence { min: 0, max: None }
            }
            Some('+') => {
                self.position += 1;
                Occurrence { min: 1, max: None }
            }
            _ => Occurrence::once(),
        }
    }
}
