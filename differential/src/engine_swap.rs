//! Engine-swap differential harness and benchmark gate (moxml-rs#106;
//! engine SPI: leptris/leptris#2687).
//!
//! A backend swap (a Rust engine replacing a C engine for a format)
//! ships only when two gates pass:
//!
//! 1. **Differential gate** — the incumbent and the candidate engine
//!    produce identical observable results over the bundled corpus
//!    (`differential/corpus`) plus the fuzz seeds
//!    (`fuzz/seeds/parse_document`) and any extra inputs: the same
//!    accept/reject verdict, the same error class when both reject, the
//!    same [`Document::element_rows`] and the same serialization bytes.
//!    Known, triaged divergences are recorded in
//!    `engine-dispositions.tsv`; any unexplained divergence fails the
//!    run.
//! 2. **Benchmark gate** — the candidate's throughput on the accepted
//!    corpus may not fall below `min_relative_throughput` of the
//!    incumbent's (default `0.95`: parity within 5%).
//!
//! [`SwapGate::evaluate`] runs both and returns a [`SwapDecision`] with
//! the failing reasons; [`evaluate_xml_swap`] is the XML entry point over
//! the two real engines (`leptris` C and `reference` Rust, or any two
//! [`moxml::document::Engine`] implementations). The
//! `moxml-engine-swap` binary wraps it for CI.
//!
//! Observable comparison is the committed processing-model surface:
//! parse verdict, typed error class, the data-plane rows
//! ([`Document::element_rows`]) and serialization. Source spans are not
//! compared (`element_rows` excludes them): the Rust reference engine
//! records spans the C engine's DOM does not carry, which is additional
//! information rather than a behavioural divergence.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Instant;

use moxml::document::{
    Document, ElementRow, Engine, Error as MoxmlError, LeptrisEngine, ParserPolicy,
    ReferenceEngine, SerializeOptions,
};
use sha2::{Digest, Sha256};

/// Directory of the bundled XML corpus.
pub const CORPUS_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/corpus");
/// Directory of the bundled parse fuzz seeds.
pub const FUZZ_SEEDS_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../fuzz/seeds/parse_document");
/// Default dispositions file shipped with the harness.
pub const ENGINE_DISPOSITIONS: &str =
    concat!(env!("CARGO_MANIFEST_DIR"), "/engine-dispositions.tsv");

/// The default minimum candidate/incumbent throughput ratio for a swap.
pub const DEFAULT_MIN_RELATIVE_THROUGHPUT: f64 = 0.95;

/// One differential input.
#[derive(Debug, Clone)]
pub struct SwapInput {
    /// Stable identifier (relative path).
    pub id: String,
    /// Raw input bytes.
    pub bytes: Vec<u8>,
}

impl SwapInput {
    /// The input's content key (`sha256:<hex>`).
    pub fn key(&self) -> String {
        sha256_key(&self.bytes)
    }
}

/// Lowercase hex of the SHA-256 of `bytes`, prefixed `sha256:`.
pub fn sha256_key(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::from("sha256:");
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Load every file of a directory (non-recursive, files only, sorted by
/// file name). `prefix` is folded into the input id.
pub fn load_dir(dir: &Path, prefix: &str) -> Result<Vec<SwapInput>, String> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("cannot read corpus directory {}: {e}", dir.display()))?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| path.is_file())
        .collect();
    paths.sort();
    let mut inputs = Vec::with_capacity(paths.len());
    for path in paths {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("non-UTF-8 file name in {}", dir.display()))?
            .to_string();
        let bytes = std::fs::read(&path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        inputs.push(SwapInput {
            id: format!("{prefix}/{name}"),
            bytes,
        });
    }
    Ok(inputs)
}

/// The bundled inputs: the XML corpus, then the parse fuzz seeds.
pub fn bundled_inputs() -> Result<Vec<SwapInput>, String> {
    let mut inputs = load_dir(Path::new(CORPUS_DIR), "corpus")?;
    inputs.extend(load_dir(Path::new(FUZZ_SEEDS_DIR), "fuzz-seeds")?);
    Ok(inputs)
}

/// A parser policy case run across every input.
#[derive(Debug, Clone)]
pub struct PolicyCase {
    /// Stage prefix for dispositions and reports.
    pub name: &'static str,
    /// The policy the engines parse under.
    pub policy: ParserPolicy,
}

/// The policy cases the XML swap gate evaluates: the default safe policy
/// (DOCTYPE rejected) and the permissive internal-DTD policy (DOCTYPE
/// allowed, external entities still refused).
pub fn default_policy_cases() -> Vec<PolicyCase> {
    vec![
        PolicyCase {
            name: "default",
            policy: ParserPolicy::default(),
        },
        PolicyCase {
            name: "permissive",
            policy: ParserPolicy {
                allow_doctype: true,
                ..ParserPolicy::default()
            },
        },
    ]
}

/// The normalised error class of a document-face failure (the observable
/// "kind of rejection").
pub fn error_class(error: &MoxmlError) -> &'static str {
    match error {
        MoxmlError::Malformed { .. } => "malformed",
        MoxmlError::Encoding => "encoding",
        MoxmlError::DoctypeForbidden => "doctype_forbidden",
        MoxmlError::ExternalEntity => "external_entity",
        MoxmlError::EntityLimit => "entity_limit",
        MoxmlError::UndefinedEntity(_) => "undefined_entity",
        MoxmlError::DepthLimit => "depth_limit",
        MoxmlError::UnboundPrefix(_) => "unbound_prefix",
        MoxmlError::DuplicateAttribute(_) => "duplicate_attribute",
        MoxmlError::InvalidName(_) => "invalid_name",
        MoxmlError::InvalidContent(_) => "invalid_content",
        MoxmlError::InvalidNode => "invalid_node",
        MoxmlError::XPath(_) => "xpath",
        MoxmlError::Css(_) => "css",
        MoxmlError::Xslt(_) => "xslt",
        MoxmlError::RelaxNg(_) => "relaxng",
        MoxmlError::Schematron(_) => "schematron",
        MoxmlError::Engine(_) => "engine",
        MoxmlError::Catalog(_) => "catalog",
        MoxmlError::XInclude(_) => "xinclude",
    }
}

/// The kind of observable divergence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DivergenceKind {
    /// One engine accepted, the other rejected.
    Verdict,
    /// Both accepted, the element rows differ.
    Rows,
    /// Both accepted, the serialized XML differs.
    Serialize,
    /// Both rejected, the error classes differ.
    ErrorClass,
}

impl DivergenceKind {
    /// The stage name used in dispositions and reports.
    pub fn stage(self) -> &'static str {
        match self {
            DivergenceKind::Verdict => "verdict",
            DivergenceKind::Rows => "rows",
            DivergenceKind::Serialize => "serialize",
            DivergenceKind::ErrorClass => "error-class",
        }
    }
}

impl fmt::Display for DivergenceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.stage())
    }
}

/// One observable divergence between the two engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Divergence {
    /// The policy case name (`default`, `permissive`).
    pub policy: String,
    /// The divergence kind.
    pub kind: DivergenceKind,
    /// The input id.
    pub input: String,
    /// The input's `sha256:` key.
    pub key: String,
    /// The incumbent's observable value.
    pub incumbent: String,
    /// The candidate's observable value.
    pub candidate: String,
    /// The recorded disposition, when triaged.
    pub disposition: Option<Disposition>,
}

impl Divergence {
    /// Whether a disposition record exists for this divergence.
    pub fn is_dispositioned(&self) -> bool {
        self.disposition.is_some()
    }

    /// Whether a disposition record accepts this divergence for a swap.
    pub fn is_accepted(&self) -> bool {
        self.disposition
            .as_ref()
            .map(|disposition| !disposition.blocking)
            .unwrap_or(false)
    }

    /// Whether this divergence is a recorded blocking parity gap.
    pub fn is_blocking(&self) -> bool {
        self.disposition
            .as_ref()
            .map(|disposition| disposition.blocking)
            .unwrap_or(false)
    }
}

/// One recorded disposition for an engine-swap divergence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disposition {
    /// Why this divergence is recorded.
    pub reason: String,
    /// `true` when the divergence is a known parity gap that blocks the
    /// swap; `false` when it is accepted for a swap.
    pub blocking: bool,
}

/// Recorded triage for engine-swap divergences (`engine-dispositions.tsv`).
///
/// Columns (tab-separated): `stage`, `key`, `decision`, `reason`.
/// `key` is the `sha256:<hex>` of the input, or `*` for every input of
/// that stage. `decision` is `accepted` (the divergence does not block a
/// swap) or `blocking` (a known parity gap that does block the swap
/// until fixed). Lines starting with `#` and blank lines are ignored.
#[derive(Debug, Clone, Default)]
pub struct EngineDispositions {
    entries: BTreeMap<(String, String), Disposition>,
}

impl EngineDispositions {
    /// An empty table (no divergence dispositioned).
    pub fn empty() -> EngineDispositions {
        EngineDispositions::default()
    }

    /// Parse a dispositions TSV.
    pub fn parse(text: &str) -> EngineDispositions {
        let mut dispositions = EngineDispositions::empty();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut columns = line.split('\t');
            let Some(stage) = columns.next() else { continue };
            let Some(key) = columns.next() else { continue };
            let decision = columns.next().unwrap_or("blocking");
            let reason = columns.collect::<Vec<_>>().join(" ");
            let stage = match stage.trim() {
                "xml-verdict" | "verdict" => "verdict",
                "xml-rows" | "rows" => "rows",
                "xml-serialize" | "serialize" => "serialize",
                "xml-error-class" | "error-class" => "error-class",
                other => other,
            };
            dispositions.entries.insert(
                (stage.to_string(), key.trim().to_string()),
                Disposition {
                    reason: reason.trim().to_string(),
                    blocking: !decision.trim().eq_ignore_ascii_case("accepted"),
                },
            );
        }
        dispositions
    }

    /// Load a dispositions TSV from a file.
    pub fn load(path: &Path) -> Result<EngineDispositions, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read dispositions {}: {e}", path.display()))?;
        Ok(EngineDispositions::parse(&text))
    }

    /// The disposition for `(kind, key)`, when recorded.
    pub fn lookup(&self, kind: DivergenceKind, key: &str) -> Option<&Disposition> {
        self.entries
            .get(&(kind.stage().to_string(), key.to_string()))
            .or_else(|| {
                self.entries
                    .get(&(kind.stage().to_string(), "*".to_string()))
            })
    }
}

/// One observable outcome of a single engine on one input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// `Ok` accepted or `Err` rejected.
    pub accepted: bool,
    /// The normalized error class when rejected.
    pub error_class: Option<String>,
    /// The serialized document when accepted.
    pub serialized: Option<String>,
    /// The data-plane element rows rendered as a comparable text when
    /// accepted.
    pub rows: Option<String>,
}

/// A canonical rendering of the element rows that ignores source spans
/// (`ElementRow`'s equality ignores source offsets; its `Debug` output
/// shows them, which would report a span-only difference as a divergence
/// between engine tiers).
fn rows_signature(rows: &[ElementRow]) -> String {
    let mut out = String::new();
    for row in rows {
        out.push_str(&format!(
            "{}|{:?}|{}|{:?}|{:?}|{:?}|{:?}\n",
            row.ordinal,
            row.parent,
            row.depth,
            row.name,
            row.namespaces,
            row.attributes,
            row.content
        ));
    }
    out
}

/// The observable result of one engine over the corpus.
pub fn observe<E: Engine>(
    engine: &E,
    input: &[u8],
    policy: &ParserPolicy,
) -> Outcome {
    match engine.parse(input, policy) {
        Ok(document) => {
            let rows = rows_signature(&document.element_rows());
            let serialized = engine
                .serialize(&document, &SerializeOptions::default())
                .ok();
            Outcome {
                accepted: true,
                error_class: None,
                serialized,
                rows: Some(rows),
            }
        }
        Err(error) => Outcome {
            accepted: false,
            error_class: Some(error_class(&error).to_string()),
            serialized: None,
            rows: None,
        },
    }
}

/// The differential-gate report.
#[derive(Debug, Clone, Default)]
pub struct DifferentialReport {
    /// The incumbent engine name.
    pub incumbent: String,
    /// The candidate engine name.
    pub candidate: String,
    /// Number of `(policy, input)` cases evaluated.
    pub cases: usize,
    /// Every divergence found (dispositioned and unexplained).
    pub divergences: Vec<Divergence>,
}

impl DifferentialReport {
    /// The divergences with no recorded disposition.
    pub fn unexplained(&self) -> Vec<&Divergence> {
        self.divergences
            .iter()
            .filter(|divergence| !divergence.is_dispositioned())
            .collect()
    }

    /// The recorded blocking parity gaps (dispositioned as `blocking`).
    pub fn blocking(&self) -> Vec<&Divergence> {
        self.divergences
            .iter()
            .filter(|divergence| divergence.is_blocking())
            .collect()
    }

    /// The accepted divergences (dispositioned as `accepted`).
    pub fn accepted(&self) -> Vec<&Divergence> {
        self.divergences
            .iter()
            .filter(|divergence| divergence.is_accepted())
            .collect()
    }

    /// Whether the differential gate passed: no unexplained divergence
    /// and no blocking parity gap.
    pub fn passed(&self) -> bool {
        self.unexplained().is_empty() && self.blocking().is_empty()
    }

    fn push(
        &mut self,
        policy: &str,
        kind: DivergenceKind,
        input: &SwapInput,
        incumbent: impl Into<String>,
        candidate: impl Into<String>,
        dispositions: &EngineDispositions,
    ) {
        let key = input.key();
        let disposition = dispositions.lookup(kind, &key).cloned();
        self.divergences.push(Divergence {
            policy: policy.to_string(),
            kind,
            input: input.id.clone(),
            key,
            incumbent: incumbent.into(),
            candidate: candidate.into(),
            disposition,
        });
    }
}

/// Run the differential gate for two engines over `inputs`.
pub fn compare_engines<E1: Engine, E2: Engine>(
    incumbent_name: &str,
    incumbent: &E1,
    candidate_name: &str,
    candidate: &E2,
    inputs: &[SwapInput],
    policies: &[PolicyCase],
    dispositions: &EngineDispositions,
) -> DifferentialReport {
    let mut report = DifferentialReport {
        incumbent: incumbent_name.to_string(),
        candidate: candidate_name.to_string(),
        cases: 0,
        divergences: Vec::new(),
    };
    for case in policies {
        for input in inputs {
            report.cases += 1;
            let a = observe(incumbent, &input.bytes, &case.policy);
            let b = observe(candidate, &input.bytes, &case.policy);
            match (a.accepted, b.accepted) {
                (true, false) | (false, true) => {
                    report.push(
                        case.name,
                        DivergenceKind::Verdict,
                        input,
                        format_outcome(&a),
                        format_outcome(&b),
                        dispositions,
                    );
                }
                (false, false) => {
                    if a.error_class != b.error_class {
                        report.push(
                            case.name,
                            DivergenceKind::ErrorClass,
                            input,
                            a.error_class.clone().unwrap_or_default(),
                            b.error_class.clone().unwrap_or_default(),
                            dispositions,
                        );
                    }
                }
                (true, true) => {
                    if a.rows != b.rows {
                        report.push(
                            case.name,
                            DivergenceKind::Rows,
                            input,
                            "rows".to_string(),
                            "rows differ".to_string(),
                            dispositions,
                        );
                    }
                    if a.serialized != b.serialized {
                        report.push(
                            case.name,
                            DivergenceKind::Serialize,
                            input,
                            a.serialized.clone().unwrap_or_default(),
                            b.serialized.clone().unwrap_or_default(),
                            dispositions,
                        );
                    }
                }
            }
        }
    }
    report
}

fn format_outcome(outcome: &Outcome) -> String {
    if outcome.accepted {
        "accepted".to_string()
    } else {
        format!(
            "rejected ({})",
            outcome.error_class.as_deref().unwrap_or("unknown")
        )
    }
}

/// One engine's benchmark measurement over a corpus.
#[derive(Debug, Clone, PartialEq)]
pub struct BenchMeasurement {
    /// The engine name.
    pub engine: String,
    /// Number of repetitions.
    pub iterations: usize,
    /// Documents parsed per repetition.
    pub documents: u64,
    /// Total input bytes per repetition.
    pub bytes: u64,
    /// Wall time for all repetitions, in nanoseconds.
    pub elapsed_ns: u128,
}

impl BenchMeasurement {
    /// Average nanoseconds per document.
    pub fn ns_per_doc(&self) -> f64 {
        if self.documents == 0 {
            return 0.0;
        }
        (self.elapsed_ns as f64) / (self.iterations as f64) / (self.documents as f64)
    }

    /// Effective throughput in MiB/s.
    pub fn mib_per_second(&self) -> f64 {
        if self.elapsed_ns == 0 {
            return 0.0;
        }
        let total_bytes = (self.bytes as f64) * (self.iterations as f64);
        total_bytes / (self.elapsed_ns as f64 / 1_000_000_000.0) / (1024.0 * 1024.0)
    }
}

/// The benchmark-gate configuration.
#[derive(Debug, Clone, Copy)]
pub struct BenchConfig {
    /// Repetitions over the accepted corpus.
    pub iterations: usize,
    /// Minimum candidate/incumbent throughput ratio for the gate to pass.
    pub min_relative_throughput: f64,
}

impl Default for BenchConfig {
    fn default() -> Self {
        BenchConfig {
            iterations: 5,
            min_relative_throughput: DEFAULT_MIN_RELATIVE_THROUGHPUT,
        }
    }
}

/// Measure one engine parsing + serializing its accepted inputs.
pub fn measure<E: Engine>(
    engine: &E,
    name: &str,
    inputs: &[SwapInput],
    policy: &ParserPolicy,
    iterations: usize,
) -> BenchMeasurement {
    // Warm-up pass (lazy engine tables, allocator caches).
    let mut accepted: Vec<&SwapInput> = Vec::new();
    for input in inputs {
        if engine.parse(&input.bytes, policy).is_ok() {
            accepted.push(input);
        }
    }
    let documents = accepted.len() as u64;
    let bytes: u64 = accepted.iter().map(|input| input.bytes.len() as u64).sum();
    let start = Instant::now();
    for _ in 0..iterations {
        for input in &accepted {
            if let Ok(document) = engine.parse(&input.bytes, policy) {
                let _ = engine.serialize(&document, &SerializeOptions::default());
            }
        }
    }
    let elapsed_ns = start.elapsed().as_nanos();
    BenchMeasurement {
        engine: name.to_string(),
        iterations: iterations.max(1),
        documents,
        bytes,
        elapsed_ns,
    }
}

/// The benchmark-gate result.
#[derive(Debug, Clone, PartialEq)]
pub struct BenchGateResult {
    /// The incumbent engine measurement.
    pub incumbent: BenchMeasurement,
    /// The candidate engine measurement.
    pub candidate: BenchMeasurement,
    /// Candidate throughput as a ratio of the incumbent's.
    pub relative_throughput: f64,
    /// The required minimum ratio.
    pub threshold: f64,
}

impl BenchGateResult {
    /// Whether the benchmark gate passed.
    pub fn passed(&self) -> bool {
        self.relative_throughput >= self.threshold
    }
}

/// Evaluate the benchmark gate from two measurements.
pub fn evaluate_bench(
    incumbent: BenchMeasurement,
    candidate: BenchMeasurement,
    threshold: f64,
) -> BenchGateResult {
    let base = incumbent.mib_per_second();
    let relative_throughput = if base > 0.0 {
        candidate.mib_per_second() / base
    } else {
        0.0
    };
    BenchGateResult {
        incumbent,
        candidate,
        relative_throughput,
        threshold,
    }
}

/// The swap-gate decision: the differential report plus the benchmark
/// gate result, and whether the swap is allowed.
#[derive(Debug, Clone)]
pub struct SwapDecision {
    /// Differential-gate report.
    pub differential: DifferentialReport,
    /// Benchmark-gate result.
    pub bench: BenchGateResult,
}

impl SwapDecision {
    /// Whether both gates passed (the swap is allowed).
    pub fn allowed(&self) -> bool {
        self.differential.passed() && self.bench.passed()
    }

    /// The reasons the swap is not allowed (empty when allowed).
    pub fn reasons(&self) -> Vec<String> {
        let mut reasons = Vec::new();
        for divergence in self.differential.unexplained() {
            reasons.push(format!(
                "unexplained {} divergence on {} [{}] ({})",
                divergence.kind, divergence.input, divergence.policy, divergence.key
            ));
        }
        for divergence in self.differential.blocking() {
            let reason = divergence
                .disposition
                .as_ref()
                .map(|disposition| disposition.reason.as_str())
                .unwrap_or("");
            reasons.push(format!(
                "blocking {} divergence on {} [{}] ({}): {reason}",
                divergence.kind, divergence.input, divergence.policy, divergence.key
            ));
        }
        if !self.bench.passed() {
            reasons.push(format!(
                "benchmark gate: candidate {} at {:.3}x of {} (threshold {:.3}x)",
                self.bench.candidate.engine,
                self.bench.relative_throughput,
                self.bench.incumbent.engine,
                self.bench.threshold
            ));
        }
        reasons
    }
}

/// The outcome of a swap-gate evaluation.
#[derive(Debug, Clone)]
pub struct SwapGate {
    /// Whether the swap is allowed.
    pub allowed: bool,
    /// Human-readable reasons when it is not.
    pub reasons: Vec<String>,
    /// The full differential report.
    pub differential: DifferentialReport,
    /// The benchmark-gate result.
    pub bench: BenchGateResult,
}

impl SwapGate {
    /// Evaluate both gates for a candidate replacing an incumbent over
    /// `inputs` under `policies`.
    pub fn evaluate<E1: Engine, E2: Engine>(
        incumbent_name: &str,
        incumbent: &E1,
        candidate_name: &str,
        candidate: &E2,
        inputs: &[SwapInput],
        policies: &[PolicyCase],
        dispositions: &EngineDispositions,
        bench: BenchConfig,
    ) -> SwapGate {
        let differential = compare_engines(
            incumbent_name,
            incumbent,
            candidate_name,
            candidate,
            inputs,
            policies,
            dispositions,
        );
        let bench_policy = ParserPolicy::default();
        let incumbent_measure =
            measure(incumbent, incumbent_name, inputs, &bench_policy, bench.iterations);
        let candidate_measure =
            measure(candidate, candidate_name, inputs, &bench_policy, bench.iterations);
        let bench_gate = evaluate_bench(
            incumbent_measure,
            candidate_measure,
            bench.min_relative_throughput,
        );
        let decision = SwapDecision {
            differential,
            bench: bench_gate,
        };
        SwapGate {
            allowed: decision.allowed(),
            reasons: decision.reasons(),
            differential: decision.differential,
            bench: decision.bench,
        }
    }
}

/// The XML engines this build can dispatch to, by registry name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XmlEngine {
    /// The C engine through `leptris-rs` (registry name `leptris`).
    Leptris,
    /// The dependency-free Rust engine (registry name `reference`).
    Reference,
}

impl XmlEngine {
    /// Resolve a registry engine name to an XML engine.
    pub fn from_name(name: &str) -> Option<XmlEngine> {
        match name {
            "leptris" => Some(XmlEngine::Leptris),
            "reference" | "rust" => Some(XmlEngine::Reference),
            _ => None,
        }
    }

    /// The registry engine name.
    pub fn name(self) -> &'static str {
        match self {
            XmlEngine::Leptris => "leptris",
            XmlEngine::Reference => "reference",
        }
    }

    /// Parse with this engine.
    fn parse_xml(self, xml: &[u8], policy: &ParserPolicy) -> Result<Document, MoxmlError> {
        match self {
            XmlEngine::Leptris => LeptrisEngine.parse(xml, policy),
            XmlEngine::Reference => ReferenceEngine.parse(xml, policy),
        }
    }

    /// Serialize with this engine.
    fn serialize_doc(
        self,
        doc: &Document,
        options: &SerializeOptions,
    ) -> Result<String, MoxmlError> {
        match self {
            XmlEngine::Leptris => LeptrisEngine.serialize(doc, options),
            XmlEngine::Reference => ReferenceEngine.serialize(doc, options),
        }
    }
}

impl Engine for XmlEngine {
    fn parse(&self, xml: &[u8], policy: &ParserPolicy) -> Result<Document, MoxmlError> {
        self.parse_xml(xml, policy)
    }

    fn serialize(
        &self,
        doc: &Document,
        options: &SerializeOptions,
    ) -> Result<String, MoxmlError> {
        self.serialize_doc(doc, options)
    }
}

/// Evaluate the XML swap gate: `candidate` replaces `incumbent` when the
/// differential and benchmark gates pass.
pub fn evaluate_xml_swap(
    incumbent: XmlEngine,
    candidate: XmlEngine,
    inputs: &[SwapInput],
    policies: &[PolicyCase],
    dispositions: &EngineDispositions,
    bench: BenchConfig,
) -> SwapGate {
    SwapGate::evaluate(
        incumbent.name(),
        &incumbent,
        candidate.name(),
        &candidate,
        inputs,
        policies,
        dispositions,
        bench,
    )
}

/// Group the unexplained divergence count per kind (for report text).
pub fn unexplained_by_kind(report: &DifferentialReport) -> HashMap<&'static str, usize> {
    let mut counts: HashMap<&'static str, usize> = HashMap::new();
    for divergence in report.unexplained() {
        *counts.entry(divergence.kind.stage()).or_insert(0) += 1;
    }
    counts
}
