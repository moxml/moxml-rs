//! Error taxonomy for the native document faces. Every failure is loud
//! and typed; nothing degrades silently.

use std::fmt;

use crate::catalog::CatalogError;

/// Failure of a parse, build or serialize call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Not well-formed XML (byte offset of the problem).
    Malformed { at: usize, message: String },
    /// Input is not valid UTF-8.
    Encoding,
    /// A DOCTYPE was present but the policy forbids DOCTYPE (the default).
    DoctypeForbidden,
    /// An external entity or external DTD subset was declared. These are
    /// never resolved, whatever the policy (XXE defence).
    ExternalEntity,
    /// Entity expansion exceeded `max_entity_expansion` (or nested too deeply).
    EntityLimit,
    /// A reference to an entity that is not declared.
    UndefinedEntity(String),
    /// Element nesting exceeded `max_depth`.
    DepthLimit,
    /// A prefix is used but not bound to a namespace.
    UnboundPrefix(String),
    /// Two attributes with the same expanded name on one element.
    DuplicateAttribute(String),
    /// A built name is not a valid XML name (or breaks the namespace rules).
    InvalidName(String),
    /// A built value cannot be represented in XML (e.g. an illegal char).
    InvalidContent(String),
    /// A node handle does not belong to this document or is not an element.
    InvalidNode,
    /// XPath compilation or evaluation failed.
    XPath(String),
    /// CSS selector translation failed.
    Css(String),
    /// XSLT compilation or transformation failed.
    Xslt(String),
    /// RELAX NG compilation or validation failed.
    RelaxNg(String),
    /// Schematron schema compilation or validation failed.
    Schematron(String),
    /// Engine selection or an engine contract check failed (the engine
    /// registry, moxml-rs#106).
    Engine(String),
    /// OASIS XML Catalogs resolution or resource access failed (the
    /// catalog-aware parse, XSD or XSLT face).
    Catalog(CatalogError),
    /// XInclude processing requested during parse failed.
    XInclude(String),
}

impl Error {
    /// The byte offset of the problem for [`Error::Malformed`]; `None`
    /// for every other variant.
    pub fn offset(&self) -> Option<usize> {
        match self {
            Error::Malformed { at, .. } => Some(*at),
            _ => None,
        }
    }

    /// The 1-based line and column of this error in `source`, for
    /// [`Error::Malformed`] (see [`crate::document::line_column`]);
    /// `None` for errors without a byte offset.
    pub fn line_column(&self, source: &[u8]) -> Option<(usize, usize)> {
        self.offset()
            .map(|at| crate::document::line_column(source, at))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Malformed { at, message } => {
                write!(f, "malformed XML at byte {at}: {message}")
            }
            Error::Encoding => write!(f, "input is not valid UTF-8"),
            Error::DoctypeForbidden => write!(f, "DOCTYPE is forbidden by the parser policy"),
            Error::ExternalEntity => write!(f, "external entities are never resolved"),
            Error::EntityLimit => write!(f, "entity expansion limit exceeded"),
            Error::UndefinedEntity(n) => write!(f, "undefined entity &{n};"),
            Error::DepthLimit => write!(f, "element nesting depth limit exceeded"),
            Error::UnboundPrefix(p) => write!(f, "unbound namespace prefix '{p}'"),
            Error::DuplicateAttribute(n) => write!(f, "duplicate attribute '{n}'"),
            Error::InvalidName(n) => write!(f, "invalid XML name '{n}'"),
            Error::InvalidContent(m) => write!(f, "invalid content: {m}"),
            Error::InvalidNode => write!(f, "invalid node handle"),
            Error::XPath(m) => write!(f, "XPath error: {m}"),
            Error::Css(m) => write!(f, "CSS selector error: {m}"),
            Error::Xslt(m) => write!(f, "XSLT error: {m}"),
            Error::RelaxNg(m) => write!(f, "RELAX NG error: {m}"),
            Error::Schematron(m) => write!(f, "Schematron error: {m}"),
            Error::Engine(m) => write!(f, "engine error: {m}"),
            Error::Catalog(error) => write!(f, "catalog error: {error}"),
            Error::XInclude(m) => write!(f, "XInclude error: {m}"),
        }
    }
}

impl From<CatalogError> for Error {
    fn from(error: CatalogError) -> Error {
        Error::Catalog(error)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;
