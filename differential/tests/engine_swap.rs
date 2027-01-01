//! Engine-swap differential harness and benchmark gate (moxml-rs#106).
//!
//! The differential gate requires the C engine (`leptris`) and the Rust
//! reference engine (`reference`) to answer identically over the bundled
//! XML corpus and the parse fuzz seeds; triaged divergences are
//! dispositioned in `engine-dispositions.tsv`. The benchmark gate
//! requires a candidate to keep at least the configured share of the
//! incumbent's throughput.

use moxml::document::{Document, Engine, Error as MoxmlError, ParserPolicy, SerializeOptions};
use moxml::document::ReferenceEngine;
use moxml_differential::engine_swap::{
    bundled_inputs, compare_engines, default_policy_cases, evaluate_bench, evaluate_xml_swap,
    BenchConfig, BenchMeasurement, EngineDispositions, SwapDecision, SwapInput, XmlEngine,
    ENGINE_DISPOSITIONS,
};

fn bundled_dispositions() -> EngineDispositions {
    match std::fs::read_to_string(ENGINE_DISPOSITIONS) {
        Ok(text) => EngineDispositions::parse(&text),
        Err(_) => EngineDispositions::empty(),
    }
}

#[test]
fn bundled_corpus_and_fuzz_seeds_include_inputs() {
    let inputs = bundled_inputs().expect("bundled corpus is readable");
    assert!(
        inputs.len() >= 60,
        "expected the 60-file XML corpus plus fuzz seeds, got {}",
        inputs.len()
    );
    assert!(inputs.iter().any(|input| input.id.starts_with("corpus/")));
    assert!(inputs.iter().any(|input| input.id.starts_with("fuzz-seeds/")));
}

#[test]
fn c_and_rust_xml_engines_agree_on_the_bundled_corpus() {
    let inputs = bundled_inputs().expect("bundled corpus is readable");
    let dispositions = bundled_dispositions();
    let report = compare_engines(
        "reference",
        &XmlEngine::Reference,
        "leptris",
        &XmlEngine::Leptris,
        &inputs,
        &default_policy_cases(),
        &dispositions,
    );
    assert!(
        report.unexplained().is_empty(),
        "unexplained engine divergences:\n{}",
        report
            .unexplained()
            .iter()
            .map(|divergence| format!(
                "  {} {} [{}] ({}): incumbent={} candidate={}",
                divergence.policy,
                divergence.kind,
                divergence.input,
                divergence.key,
                divergence.incumbent,
                divergence.candidate
            ))
            .collect::<Vec<_>>()
            .join("\n")
    );
    // Known parity gaps are recorded as blocking dispositions (they deny a
    // swap until fixed); every one carries a reason.
    assert!(!report.blocking().is_empty(), "expected recorded parity gaps");
    for divergence in report.blocking() {
        let reason = &divergence.disposition.as_ref().unwrap().reason;
        assert!(!reason.is_empty(), "blocking disposition without a reason");
    }
    // The gate must actually have compared documents, not just rejected
    // everything.
    assert!(report.cases >= 2 * inputs.len());
}

#[test]
fn reverse_direction_agrees_on_the_bundled_corpus() {
    let inputs = bundled_inputs().expect("bundled corpus is readable");
    let dispositions = bundled_dispositions();
    let report = compare_engines(
        "leptris",
        &XmlEngine::Leptris,
        "reference",
        &XmlEngine::Reference,
        &inputs,
        &default_policy_cases(),
        &dispositions,
    );
    assert!(
        report.unexplained().is_empty(),
        "unexplained engine divergences (reverse direction):\n{}",
        report
            .unexplained()
            .iter()
            .map(|divergence| format!(
                "  {} {} [{}] ({}): incumbent={} candidate={}",
                divergence.policy,
                divergence.kind,
                divergence.input,
                divergence.key,
                divergence.incumbent,
                divergence.candidate
            ))
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert!(!report.blocking().is_empty(), "expected recorded parity gaps");
}

/// A deliberately disagreeing engine used to prove the differential gate
/// denies a swap on an unexplained divergence.
struct RejectsNonEmpty;

impl Engine for RejectsNonEmpty {
    fn parse(&self, xml: &[u8], policy: &ParserPolicy) -> Result<Document, MoxmlError> {
        if xml.is_empty() {
            ReferenceEngine.parse(xml, policy)
        } else {
            Err(MoxmlError::Malformed {
                at: 0,
                message: "candidate rejects non-empty input".into(),
            })
        }
    }

    fn serialize(&self, doc: &Document, opts: &SerializeOptions) -> Result<String, MoxmlError> {
        ReferenceEngine.serialize(doc, opts)
    }
}

#[test]
fn unexplained_divergence_denies_the_swap_and_disposition_accepts_it() {
    let inputs = vec![SwapInput {
        id: "unit/basic.xml".into(),
        bytes: b"<root><a>1</a></root>".to_vec(),
    }];
    let policies = default_policy_cases();
    let report = compare_engines(
        "reference",
        &XmlEngine::Reference,
        "rejects-non-empty",
        &RejectsNonEmpty,
        &inputs,
        &policies,
        &EngineDispositions::empty(),
    );
    // One divergence per policy case (default and permissive).
    assert_eq!(report.unexplained().len(), 2);
    let divergence = report.unexplained()[0];
    assert_eq!(divergence.kind.stage(), "verdict");
    assert_eq!(divergence.key, inputs[0].key());

    let decision = SwapDecision {
        differential: report.clone(),
        bench: evaluate_bench(
            synthetic_measurement("reference", 1000.0),
            synthetic_measurement("rejects-non-empty", 1000.0),
            BenchConfig::default().min_relative_throughput,
        ),
    };
    assert!(!decision.allowed());
    assert!(!decision.reasons().is_empty());

    // Once the divergence is dispositioned as accepted the differential
    // gate passes.
    let dispositions = EngineDispositions::parse(&format!(
        "verdict\t{}\taccepted\ttest: candidate intentionally rejects\n",
        inputs[0].key()
    ));
    let report = compare_engines(
        "reference",
        &XmlEngine::Reference,
        "rejects-non-empty",
        &RejectsNonEmpty,
        &inputs,
        &policies,
        &dispositions,
    );
    assert_eq!(report.unexplained().len(), 0);
    assert_eq!(report.accepted().len(), 2);
    assert!(report.blocking().is_empty());
    assert!(report.passed());

    // A blocking disposition denies the swap instead of accepting it.
    let blocking = EngineDispositions::parse(&format!(
        "verdict\t{}\tblocking\tknown gap\n",
        inputs[0].key()
    ));
    let report = compare_engines(
        "reference",
        &XmlEngine::Reference,
        "rejects-non-empty",
        &RejectsNonEmpty,
        &inputs,
        &policies,
        &blocking,
    );
    assert!(report.unexplained().is_empty());
    assert_eq!(report.blocking().len(), 2);
    assert!(!report.passed());
}

fn synthetic_measurement(engine: &str, mib_per_second: f64) -> BenchMeasurement {
    // One document of 1 MiB per iteration, one iteration: elapsed derives
    // from the requested throughput.
    let bytes = 1024 * 1024;
    let elapsed_ns = ((bytes as f64) / (mib_per_second.max(0.001) * 1024.0 * 1024.0)
        * 1_000_000_000.0) as u128;
    BenchMeasurement {
        engine: engine.to_string(),
        iterations: 1,
        documents: 1,
        bytes: bytes as u64,
        elapsed_ns: elapsed_ns.max(1),
    }
}

#[test]
fn bench_gate_requires_parity_within_the_threshold() {
    let incumbent = synthetic_measurement("c-engine", 100.0);
    let candidate = synthetic_measurement("rust-engine", 96.0);
    let passed = evaluate_bench(incumbent.clone(), candidate, 0.95);
    assert!(passed.passed(), "96% of incumbent should pass 0.95x");
    assert!((passed.relative_throughput - 0.96).abs() < 1e-6);

    let slow = synthetic_measurement("rust-engine", 40.0);
    let failed = evaluate_bench(incumbent.clone(), slow, 0.95);
    assert!(!failed.passed(), "40% of incumbent must fail 0.95x");
    assert!(failed.relative_throughput < 0.5);

    let decision = SwapDecision {
        differential: compare_engines(
            "reference",
            &XmlEngine::Reference,
            "leptris",
            &XmlEngine::Leptris,
            &[],
            &[],
            &EngineDispositions::empty(),
        ),
        bench: failed,
    };
    assert!(!decision.allowed());
    assert!(decision
        .reasons()
        .iter()
        .any(|reason| reason.contains("benchmark gate")));
}

#[test]
fn xml_swap_gate_smoke_over_the_bundled_corpus() {
    let inputs = bundled_inputs().expect("bundled corpus is readable");
    let dispositions = bundled_dispositions();
    // The real gate: the differential half requires no unexplained
    // divergence; recorded blocking parity gaps deny the swap. The
    // benchmark threshold is deliberately loose so the smoke test is not
    // a timing-sensitive CI gate — the default swap threshold (0.95x) is
    // what `moxml-engine-swap --bench` enforces.
    let gate = evaluate_xml_swap(
        XmlEngine::Reference,
        XmlEngine::Leptris,
        &inputs,
        &default_policy_cases(),
        &dispositions,
        BenchConfig {
            iterations: 2,
            min_relative_throughput: 0.01,
        },
    );
    assert!(gate.differential.unexplained().is_empty());
    assert!(!gate.differential.blocking().is_empty());
    assert!(gate.bench.relative_throughput > 0.0);
    assert!(gate.bench.passed(), "bench with the loose threshold");
    assert!(!gate.allowed, "blocking parity gaps must deny the swap");
    assert!(gate
        .reasons
        .iter()
        .any(|reason| reason.contains("blocking")));

    // An engine agrees with itself: the gate allows the swap when there
    // are no divergences and the benchmark is within the threshold.
    let small = vec![SwapInput {
        id: "unit/small.xml".into(),
        bytes: b"<root><a>1</a></root>".to_vec(),
    }];
    let same = evaluate_xml_swap(
        XmlEngine::Reference,
        XmlEngine::Reference,
        &small,
        &default_policy_cases(),
        &EngineDispositions::empty(),
        BenchConfig {
            iterations: 1,
            min_relative_throughput: 0.01,
        },
    );
    assert!(same.differential.passed());
    assert!(same.bench.passed());
    assert!(same.allowed, "reasons: {:?}", same.reasons);
}
