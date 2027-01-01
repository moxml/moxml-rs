//! SHACL / ShEx shapes face (moxml-rs#110).
//!
//! The SHACL and ShEx parsers/validators are the `reptirs` engine's job
//! (leptris/reptirs#3: shape parsing, validation and introspection).
//! That engine is not built yet — `moxml::engine_registry::engines()`
//! reports `reptirs` as known but unavailable with the tracked blocker,
//! and [`validate`] returns [`ShaclError::EngineUnavailable`] with the
//! same blocker.
//!
//! What is implemented here is the RDF shape model canon's Schema IR
//! consumes:
//!
//! * [`PropertyPath`] — predicate, inverse, sequence, alternative and
//!   the `zeroOrMore` / `oneOrMore` / `zeroOrOne` operators;
//! * [`PropertyShape`] — path, cardinality (`minCount`/`maxCount`),
//!   datatype, class, node kind, `in` values, pattern/flags, severity and
//!   message;
//! * [`Shape`] — targets, nested property shapes, severity, `closed` /
//!   `ignoredProperties`, message and description;
//! * [`Shapes`] — an ordered shape collection with lookup by id.
//!
//! moxml never implements SHACL/ShEx validation itself.

use std::fmt;

/// The engine name registered for the SHACL/ShEx faces.
pub const ENGINE: &str = "reptirs";
/// The tracked blocker for the SHACL/ShEx engine work.
pub const BLOCKERS: &[&str] = &["leptris/reptirs#3"];

/// The SHACL result severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Severity {
    /// `sh:Violation` (the default).
    #[default]
    Violation,
    /// `sh:Warning`.
    Warning,
    /// `sh:Info`.
    Info,
}

impl Severity {
    /// The lowercase name.
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Violation => "violation",
            Severity::Warning => "warning",
            Severity::Info => "info",
        }
    }
}

/// A SHACL property path.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PropertyPath {
    /// A predicate IRI (the direct path).
    Predicate(String),
    /// `sh:inversePath`: the inverse of the inner path.
    Inverse(Box<PropertyPath>),
    /// `sh:alternativePath`: one of the inner paths.
    Alternative(Vec<PropertyPath>),
    /// `sh:zeroOrMorePath`.
    ZeroOrMore(Box<PropertyPath>),
    /// `sh:oneOrMorePath`.
    OneOrMore(Box<PropertyPath>),
    /// `sh:zeroOrOnePath`.
    ZeroOrOne(Box<PropertyPath>),
    /// A blank-node path sequence (`(p1 p2 ...)`).
    Sequence(Vec<PropertyPath>),
}

impl PropertyPath {
    /// A direct predicate path.
    pub fn predicate(iri: impl Into<String>) -> PropertyPath {
        PropertyPath::Predicate(iri.into())
    }
}

/// The SHACL node-kind constraint (`sh:nodeKind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NodeKind {
    /// `sh:IRI`.
    Iri,
    /// `sh:BlankNode`.
    BlankNode,
    /// `sh:Literal`.
    Literal,
    /// `sh:BlankNodeOrIRI`.
    BlankNodeOrIri,
    /// `sh:BlankNodeOrLiteral`.
    BlankNodeOrLiteral,
    /// `sh:IRIOrLiteral`.
    IriOrLiteral,
}

/// One SHACL property shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropertyShape {
    /// The property path.
    pub path: PropertyPath,
    /// `sh:minCount`.
    pub min_count: Option<u64>,
    /// `sh:maxCount`.
    pub max_count: Option<u64>,
    /// `sh:datatype` IRI.
    pub datatype: Option<String>,
    /// `sh:class` IRI.
    pub class: Option<String>,
    /// `sh:nodeKind`.
    pub node_kind: Option<NodeKind>,
    /// `sh:in` allowed values (lexical/IRI text).
    pub in_values: Vec<String>,
    /// `sh:pattern`.
    pub pattern: Option<String>,
    /// `sh:flags`.
    pub flags: Option<String>,
    /// `sh:severity`.
    pub severity: Severity,
    /// `sh:message`.
    pub message: Option<String>,
    /// Nested property shapes (`sh:property`) of a node shape.
    pub property_shapes: Vec<PropertyShape>,
}

impl PropertyShape {
    /// A property shape with just a path.
    pub fn new(path: PropertyPath) -> PropertyShape {
        PropertyShape {
            path,
            min_count: None,
            max_count: None,
            datatype: None,
            class: None,
            node_kind: None,
            in_values: Vec::new(),
            pattern: None,
            flags: None,
            severity: Severity::default(),
            message: None,
            property_shapes: Vec::new(),
        }
    }
}

/// One SHACL node shape (or a ShEx shape labeled by its id).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shape {
    /// Shape IRI/id.
    pub id: String,
    /// Target IRIs (`sh:targetClass`, `sh:targetNode`, ...).
    pub targets: Vec<String>,
    /// Property shapes of a node shape (`sh:property`).
    pub property_shapes: Vec<PropertyShape>,
    /// `sh:severity`.
    pub severity: Severity,
    /// `sh:message`.
    pub message: Option<String>,
    /// `sh:description`.
    pub description: Option<String>,
    /// `sh:closed`.
    pub closed: bool,
    /// `sh:ignoredProperties`.
    pub ignored_properties: Vec<String>,
}

impl Shape {
    /// A node shape with an id and targets.
    pub fn new(id: impl Into<String>, targets: Vec<String>) -> Shape {
        Shape {
            id: id.into(),
            targets,
            property_shapes: Vec::new(),
            severity: Severity::default(),
            message: None,
            description: None,
            closed: false,
            ignored_properties: Vec::new(),
        }
    }
}

/// An ordered collection of shapes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Shapes {
    shapes: Vec<Shape>,
}

impl Shapes {
    /// An empty shape collection.
    pub fn new() -> Shapes {
        Shapes::default()
    }

    /// Append a shape.
    pub fn insert(&mut self, shape: Shape) {
        self.shapes.push(shape);
    }

    /// The shapes in insertion order.
    pub fn shapes(&self) -> &[Shape] {
        &self.shapes
    }

    /// The number of shapes.
    pub fn len(&self) -> usize {
        self.shapes.len()
    }

    /// Whether there are no shapes.
    pub fn is_empty(&self) -> bool {
        self.shapes.is_empty()
    }

    /// A shape by id.
    pub fn by_id(&self, id: &str) -> Option<&Shape> {
        self.shapes.iter().find(|shape| shape.id == id)
    }
}

/// The capability status of the SHACL/ShEx face.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    /// The face name (`shacl` / `shex`).
    pub face: &'static str,
    /// The engine that will provide it (`reptirs`).
    pub engine: &'static str,
    /// Whether the face is served by this build.
    pub supported: bool,
    /// The tracked blockers while unsupported.
    pub blockers: &'static [&'static str],
}

/// The SHACL face capability status.
pub fn capability() -> Capability {
    Capability {
        face: "shacl",
        engine: ENGINE,
        supported: supported(),
        blockers: BLOCKERS,
    }
}

/// The ShEx face capability status.
pub fn shex_capability() -> Capability {
    Capability {
        face: "shex",
        engine: ENGINE,
        supported: supported(),
        blockers: BLOCKERS,
    }
}

/// Whether the SHACL/ShEx parser/validator face is served by this build.
///
/// `reptirs` (leptris/reptirs#3) is not implemented yet: always `false`.
pub fn supported() -> bool {
    false
}

/// A failure of a SHACL/ShEx face entry point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShaclError {
    /// The engine that serves the face is not available yet.
    EngineUnavailable(Capability),
}

impl fmt::Display for ShaclError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ShaclError::EngineUnavailable(capability) => write!(
                f,
                "the {} face requires the {} engine, which is not available yet ({})",
                capability.face,
                capability.engine,
                capability.blockers.join(", ")
            ),
        }
    }
}

impl std::error::Error for ShaclError {}

/// One validation result (SHACL validation report entry).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationResult {
    /// `sh:focusNode`.
    pub focus_node: String,
    /// The property path, when the violation is on a property shape.
    pub path: Option<String>,
    /// `sh:value`.
    pub value: Option<String>,
    /// The source shape id.
    pub source_shape: Option<String>,
    /// `sh:resultSeverity`.
    pub severity: Severity,
    /// `sh:resultMessage`.
    pub message: Option<String>,
}

/// Parse SHACL shapes from an RDF graph document.
///
/// Blocked on the `reptirs` engine (leptris/reptirs#3): always returns
/// [`ShaclError::EngineUnavailable`] in this build.
pub fn parse_shapes(_input: &[u8]) -> Result<Shapes, ShaclError> {
    Err(ShaclError::EngineUnavailable(capability()))
}

/// Validate an RDF dataset against a shapes model.
///
/// Blocked on the `reptirs` engine (leptris/reptirs#3): always returns
/// [`ShaclError::EngineUnavailable`] in this build.
pub fn validate(_shapes: &Shapes, _data: &[u8]) -> Result<Vec<ValidationResult>, ShaclError> {
    Err(ShaclError::EngineUnavailable(capability()))
}
