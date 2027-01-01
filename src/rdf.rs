//! RDF dataset face (moxml-rs#108).
//!
//! The RDF parsers/serializers are the `reptirs` engine's job
//! (leptris/reptirs#1 bootstraps the Rust-native RDF 1.2 engine over
//! Oxigraph; leptris/reptirs#2 owns the syntax parsers: N-Quads,
//! N-Triples, Turtle, TriG, RDF/XML, JSON-LD). That engine is not built
//! yet — `moxml::engine_registry::engines()` reports `reptirs` as known
//! but unavailable with the tracked blocker, and every parse/serialize
//! entry point here returns [`RdfError::EngineUnavailable`] carrying the
//! same blocker.
//!
//! What *is* implemented here is the RDF 1.2 dataset model the engine
//! and canon consume:
//!
//! * terms: IRIs, blank nodes, literals (datatype, language tag,
//!   RDF 1.2 base direction) and triple terms (RDF 1.2 reification
//!   terms);
//! * triples and quads, with named graphs (`graph: None` = default
//!   graph);
//! * a [`Dataset`] container with graph-scoped queries.
//!
//! moxml never parses RDF itself: the syntax logic stays in the engine.

use std::fmt;

/// The engine name registered for the RDF faces.
pub const ENGINE: &str = "reptirs";
/// The tracked blockers for the RDF parser/serializer faces.
pub const BLOCKERS: &[&str] = &["leptris/reptirs#1", "leptris/reptirs#2"];

/// A supported RDF concrete syntax.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RdfSyntax {
    /// N-Quads (RDF 1.1/1.2).
    NQuads,
    /// N-Triples (RDF 1.1/1.2).
    NTriples,
    /// Turtle.
    Turtle,
    /// TriG.
    TriG,
    /// RDF/XML.
    RdfXml,
}

impl RdfSyntax {
    /// The canonical lowercase syntax name.
    pub fn as_str(self) -> &'static str {
        match self {
            RdfSyntax::NQuads => "n-quads",
            RdfSyntax::NTriples => "n-triples",
            RdfSyntax::Turtle => "turtle",
            RdfSyntax::TriG => "trig",
            RdfSyntax::RdfXml => "rdf-xml",
        }
    }

    /// Parse a syntax name (`n-quads`, `n-triples`, `turtle`, `trig`,
    /// `rdf-xml`/`rdf/xml`; ASCII case-insensitive).
    pub fn parse(name: &str) -> Option<RdfSyntax> {
        match name.trim().to_ascii_lowercase().as_str() {
            "n-quads" | "nquads" | "nq" => Some(RdfSyntax::NQuads),
            "n-triples" | "ntriples" | "nt" => Some(RdfSyntax::NTriples),
            "turtle" | "ttl" => Some(RdfSyntax::Turtle),
            "trig" => Some(RdfSyntax::TriG),
            "rdf-xml" | "rdf/xml" | "rdfxml" | "rdf" => Some(RdfSyntax::RdfXml),
            _ => None,
        }
    }
}

impl fmt::Display for RdfSyntax {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The base direction of an RDF 1.2 directional language-tagged string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TextDirection {
    /// Left-to-right (`--ltr`).
    Ltr,
    /// Right-to-left (`--rtl`).
    Rtl,
}

impl TextDirection {
    /// The lowercase marker name.
    pub fn as_str(self) -> &'static str {
        match self {
            TextDirection::Ltr => "ltr",
            TextDirection::Rtl => "rtl",
        }
    }
}

/// An RDF literal term.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Literal {
    /// The lexical form.
    pub lexical: String,
    /// The datatype IRI, when not the default `xsd:string`.
    pub datatype: Option<String>,
    /// The language tag, when plain-literal language-tagged.
    pub language: Option<String>,
    /// The RDF 1.2 base direction, when a directional language-tagged
    /// string.
    pub direction: Option<TextDirection>,
}

impl Literal {
    /// A simple literal with the default datatype (`xsd:string`).
    pub fn new(lexical: impl Into<String>) -> Literal {
        Literal {
            lexical: lexical.into(),
            datatype: None,
            language: None,
            direction: None,
        }
    }

    /// A language-tagged string literal.
    pub fn with_language(lexical: impl Into<String>, language: impl Into<String>) -> Literal {
        Literal {
            lexical: lexical.into(),
            datatype: None,
            language: Some(language.into()),
            direction: None,
        }
    }

    /// A directional language-tagged string literal (RDF 1.2).
    pub fn with_direction(
        lexical: impl Into<String>,
        language: impl Into<String>,
        direction: TextDirection,
    ) -> Literal {
        Literal {
            lexical: lexical.into(),
            datatype: None,
            language: Some(language.into()),
            direction: Some(direction),
        }
    }

    /// A typed literal.
    pub fn with_datatype(lexical: impl Into<String>, datatype: impl Into<String>) -> Literal {
        Literal {
            lexical: lexical.into(),
            datatype: Some(datatype.into()),
            language: None,
            direction: None,
        }
    }
}

/// An RDF term.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Term {
    /// An IRI.
    Iri(String),
    /// A blank node (its label without `_:`).
    BlankNode(String),
    /// A literal.
    Literal(Literal),
    /// An RDF 1.2 triple term (the quoted triple of an RDF-star
    /// reification).
    Triple(Box<Triple>),
}

impl Term {
    /// An IRI term.
    pub fn iri(iri: impl Into<String>) -> Term {
        Term::Iri(iri.into())
    }

    /// A blank-node term.
    pub fn blank_node(label: impl Into<String>) -> Term {
        Term::BlankNode(label.into())
    }

    /// A simple literal term.
    pub fn literal(lexical: impl Into<String>) -> Term {
        Term::Literal(Literal::new(lexical))
    }

    /// An RDF 1.2 triple term.
    pub fn triple(triple: Triple) -> Term {
        Term::Triple(Box::new(triple))
    }

    /// Whether this term is an IRI.
    pub fn is_iri(&self) -> bool {
        matches!(self, Term::Iri(_))
    }

    /// Whether this term is a literal.
    pub fn is_literal(&self) -> bool {
        matches!(self, Term::Literal(_))
    }

    /// Whether this term is a triple term (RDF 1.2).
    pub fn is_triple_term(&self) -> bool {
        matches!(self, Term::Triple(_))
    }
}

/// An RDF triple.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Triple {
    /// The subject term.
    pub subject: Term,
    /// The predicate term.
    pub predicate: Term,
    /// The object term.
    pub object: Term,
}

impl Triple {
    /// Build a triple.
    pub fn new(subject: Term, predicate: Term, object: Term) -> Triple {
        Triple {
            subject,
            predicate,
            object,
        }
    }
}

/// An RDF quad: a triple plus its graph (`None` = the default graph).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Quad {
    /// The subject term.
    pub subject: Term,
    /// The predicate term.
    pub predicate: Term,
    /// The object term.
    pub object: Term,
    /// The named graph term (`None` = the default graph).
    pub graph: Option<Term>,
}

impl Quad {
    /// A quad in the default graph.
    pub fn triple(triple: Triple) -> Quad {
        Quad {
            subject: triple.subject,
            predicate: triple.predicate,
            object: triple.object,
            graph: None,
        }
    }

    /// A quad in a named graph.
    pub fn in_graph(triple: Triple, graph: Term) -> Quad {
        Quad {
            subject: triple.subject,
            predicate: triple.predicate,
            object: triple.object,
            graph: Some(graph),
        }
    }

    /// The triple part of this quad.
    pub fn as_triple(&self) -> Triple {
        Triple {
            subject: self.subject.clone(),
            predicate: self.predicate.clone(),
            object: self.object.clone(),
        }
    }
}

/// An RDF dataset: an ordered list of quads (default + named graphs).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Dataset {
    quads: Vec<Quad>,
}

impl Dataset {
    /// An empty dataset.
    pub fn new() -> Dataset {
        Dataset::default()
    }

    /// Build a dataset from quads.
    pub fn from_quads(quads: impl IntoIterator<Item = Quad>) -> Dataset {
        Dataset {
            quads: quads.into_iter().collect(),
        }
    }

    /// The number of quads.
    pub fn len(&self) -> usize {
        self.quads.len()
    }

    /// Whether the dataset has no quads.
    pub fn is_empty(&self) -> bool {
        self.quads.is_empty()
    }

    /// The quads in insertion order.
    pub fn quads(&self) -> &[Quad] {
        &self.quads
    }

    /// Append a quad.
    pub fn insert(&mut self, quad: Quad) {
        self.quads.push(quad);
    }

    /// The quads of the default graph.
    pub fn default_graph(&self) -> impl Iterator<Item = &Quad> {
        self.quads.iter().filter(|quad| quad.graph.is_none())
    }

    /// The quads of one named graph.
    pub fn graph<'a>(&'a self, graph: &'a Term) -> impl Iterator<Item = &'a Quad> + 'a {
        self.quads
            .iter()
            .filter(move |quad| quad.graph.as_ref() == Some(graph))
    }

    /// The distinct named-graph terms in first-appearance order.
    pub fn graph_names(&self) -> Vec<&Term> {
        let mut names: Vec<&Term> = Vec::new();
        for quad in &self.quads {
            if let Some(graph) = &quad.graph {
                if !names.contains(&graph) {
                    names.push(graph);
                }
            }
        }
        names
    }
}

/// The capability status of an engine-driven face.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    /// The face name (`rdf`).
    pub face: &'static str,
    /// The engine that will provide it (`reptirs`).
    pub engine: &'static str,
    /// Whether the face is served by this build.
    pub supported: bool,
    /// The tracked blockers while unsupported.
    pub blockers: &'static [&'static str],
}

/// The RDF face capability status.
pub fn capability() -> Capability {
    Capability {
        face: "rdf",
        engine: ENGINE,
        supported: supported(),
        blockers: BLOCKERS,
    }
}

/// Whether the RDF parser/serializer face is served by this build.
///
/// `reptirs` (leptris/reptirs#1/#2) is not implemented yet: always
/// `false` until the engine lands through the moxml-rs#106 registry.
pub fn supported() -> bool {
    false
}

/// A failure of an RDF face entry point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RdfError {
    /// The engine that serves the face is not available yet.
    EngineUnavailable(Capability),
    /// A syntax name is not one of the RDF concrete syntaxes.
    UnknownSyntax(String),
}

impl fmt::Display for RdfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RdfError::EngineUnavailable(capability) => write!(
                f,
                "the {} face requires the {} engine, which is not available yet ({})",
                capability.face,
                capability.engine,
                capability.blockers.join(", ")
            ),
            RdfError::UnknownSyntax(name) => write!(f, "unknown RDF syntax {name:?}"),
        }
    }
}

impl std::error::Error for RdfError {}

/// Parse an RDF document into a [`Dataset`].
///
/// Blocked on the `reptirs` engine (leptris/reptirs#1/#2): always
/// returns [`RdfError::EngineUnavailable`] with the tracked blockers in
/// this build.
pub fn parse(syntax: RdfSyntax, _input: &[u8]) -> Result<Dataset, RdfError> {
    let _ = syntax;
    Err(RdfError::EngineUnavailable(capability()))
}

/// Parse an RDF document selected by syntax name.
pub fn parse_named(syntax: &str, input: &[u8]) -> Result<Dataset, RdfError> {
    let syntax =
        RdfSyntax::parse(syntax).ok_or_else(|| RdfError::UnknownSyntax(syntax.to_string()))?;
    parse(syntax, input)
}

/// Serialize a [`Dataset`] in an RDF concrete syntax.
///
/// Blocked on the `reptirs` engine (leptris/reptirs#1/#2): always
/// returns [`RdfError::EngineUnavailable`] with the tracked blockers in
/// this build.
pub fn serialize(_dataset: &Dataset, syntax: RdfSyntax) -> Result<String, RdfError> {
    let _ = syntax;
    Err(RdfError::EngineUnavailable(capability()))
}
