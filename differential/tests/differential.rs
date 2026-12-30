//! PR-lane differential test: the committed seeded corpus plus
//! deterministic mutations run through moxml and the oracle engines
//! (libxml2 via lxml, expat via pyexpat). Every divergence must be
//! explained by `dispositions.tsv`; anything else fails the test.
//!
//! The oracles need `python3` with `lxml` and `xmllint`
//! (libxml2-utils). When an oracle is unavailable the test prints a
//! notice and passes unless `MOXML_DIFF_REQUIRE_ORACLES=1` is set (the
//! CI lanes set it so a missing dependency is loud, never a silent skip).
//!
//! Overrides: `MOXML_DIFF_SEED` (default 1), `MOXML_DIFF_MUTANTS`
//! (default 4), `MOXML_DIFF_REPORT_DIR` (write repros on failure).

use moxml_differential::harness::{self, Config};

fn env_config() -> Config {
    let mut cfg = Config::defaults();
    if let Ok(seed) = std::env::var("MOXML_DIFF_SEED") {
        if let Ok(value) = seed.parse() {
            cfg.seed = value;
        }
    }
    if let Ok(mutants) = std::env::var("MOXML_DIFF_MUTANTS") {
        if let Ok(value) = mutants.parse() {
            cfg.mutants = value;
        }
    }
    if let Some(dir) = std::env::var_os("MOXML_DIFF_REPORT_DIR") {
        cfg.report_dir = Some(dir.into());
    }
    cfg
}

#[test]
fn seeded_corpus_against_oracles() {
    let cfg = env_config();
    let report = harness::run(&cfg).expect("differential harness run");
    if let Some(reason) = &report.skipped {
        eprintln!("differential harness skipped: oracle unavailable ({reason})");
        if cfg.require_oracles {
            panic!("MOXML_DIFF_REQUIRE_ORACLES is set but the oracle is unavailable: {reason}");
        }
        return;
    }
    if report.unexplained_total > 0 {
        if let Some(dir) = &cfg.report_dir {
            report
                .write_reports(dir)
                .expect("write differential report artifacts");
        }
        panic!(
            "{} unexplained differential divergence(s):\n{}\n{}",
            report.unexplained_total,
            report.summary,
            report.unexplained_lines.join("\n")
        );
    }
    // A deterministic seeded run expects every boolean surface to have
    // been exercised; a silent drop in coverage would hide regressions.
    let stages = &report.stages;
    for stage in ["strict", "recover", "c14n", "xpath"] {
        let checked = stages.get(stage).map(|s| s.checked).unwrap_or(0);
        assert!(
            checked > 0,
            "stage '{stage}' was not exercised in the differential run:\n{}",
            report.summary
        );
    }
}
