//! `moxml-engine-swap` — the engine-swap differential harness and
//! benchmark gate (moxml-rs#106; engine SPI: leptris/leptris#2687).
//!
//! Runs an incumbent engine and a candidate engine over the bundled XML
//! corpus plus the fuzz seeds (and any added inputs), compares their
//! observable results (verdict, error class, element rows, serialization
//! bytes), checks the benchmark gate, and exits non-zero when the swap
//! is not allowed.
//!
//! ```text
//! moxml-engine-swap [--incumbent ENGINE] [--candidate ENGINE]
//!     [--corpus DIR]... [--file FILE]... [--dispositions FILE]
//!     [--bench] [--iterations N] [--min-relative RATIO]
//!     [--verbose] [--json] [--help]
//! ```
//!
//! Exit codes: 0 = swap allowed (no unexplained divergence, bench gate
//! passed), 1 = swap denied, 2 = usage/harness error.

use std::path::PathBuf;
use std::process::ExitCode;

use moxml_differential::engine_swap::{
    bundled_inputs, default_policy_cases, evaluate_xml_swap, load_dir, BenchConfig,
    EngineDispositions, SwapInput, XmlEngine, ENGINE_DISPOSITIONS,
};

const USAGE: &str = "\
moxml-engine-swap — engine-swap differential harness and benchmark gate (moxml-rs#106)

USAGE:
  moxml-engine-swap [OPTIONS]

OPTIONS:
  --incumbent ENGINE   engine being replaced (default: reference)
  --candidate ENGINE   engine proposed as the replacement (default: leptris)
  --corpus DIR         add an input directory (repeatable; bundled corpus is kept)
  --file FILE          add a single input file (repeatable)
  --dispositions FILE  dispositions TSV (default differential/engine-dispositions.tsv)
  --bench              run the benchmark gate (default: differential gate only)
  --iterations N       benchmark repetitions (default 5)
  --min-relative R     minimum candidate/incumbent throughput ratio (default 0.95)
  --verbose            print dispositioned divergences too
  --json               print the report as JSON
  --help               show this help

ENGINES: leptris (C), reference (Rust)

Exit codes: 0 = swap allowed, 1 = swap denied, 2 = usage/harness error.
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut incumbent = XmlEngine::Reference;
    let mut candidate = XmlEngine::Leptris;
    let mut extra_dirs: Vec<PathBuf> = Vec::new();
    let mut extra_files: Vec<PathBuf> = Vec::new();
    let mut dispositions_path: Option<PathBuf> = None;
    let mut bench = false;
    let mut iterations = BenchConfig::default().iterations;
    let mut min_relative = BenchConfig::default().min_relative_throughput;
    let mut verbose = false;
    let mut json = false;
    let mut index = 0;
    let need = |args: &[String], index: &mut usize, flag: &str| -> String {
        *index += 1;
        match args.get(*index) {
            Some(value) => value.clone(),
            None => {
                eprintln!("moxml-engine-swap: {flag} requires a value\n\n{USAGE}");
                std::process::exit(2);
            }
        }
    };
    while index < args.len() {
        match args[index].as_str() {
            "--incumbent" => {
                let value = need(&args, &mut index, "--incumbent");
                match XmlEngine::from_name(&value) {
                    Some(engine) => incumbent = engine,
                    None => {
                        eprintln!("moxml-engine-swap: unknown engine {value:?}\n\n{USAGE}");
                        return ExitCode::from(2);
                    }
                }
            }
            "--candidate" => {
                let value = need(&args, &mut index, "--candidate");
                match XmlEngine::from_name(&value) {
                    Some(engine) => candidate = engine,
                    None => {
                        eprintln!("moxml-engine-swap: unknown engine {value:?}\n\n{USAGE}");
                        return ExitCode::from(2);
                    }
                }
            }
            "--corpus" => extra_dirs.push(PathBuf::from(need(&args, &mut index, "--corpus"))),
            "--file" => extra_files.push(PathBuf::from(need(&args, &mut index, "--file"))),
            "--dispositions" => {
                dispositions_path = Some(PathBuf::from(need(&args, &mut index, "--dispositions")))
            }
            "--bench" => bench = true,
            "--iterations" => {
                let value = need(&args, &mut index, "--iterations");
                match value.parse::<usize>() {
                    Ok(n) if n > 0 => iterations = n,
                    _ => {
                        eprintln!("moxml-engine-swap: invalid --iterations {value:?}");
                        return ExitCode::from(2);
                    }
                }
            }
            "--min-relative" => {
                let value = need(&args, &mut index, "--min-relative");
                match value.parse::<f64>() {
                    Ok(r) if r.is_finite() && r >= 0.0 => min_relative = r,
                    _ => {
                        eprintln!("moxml-engine-swap: invalid --min-relative {value:?}");
                        return ExitCode::from(2);
                    }
                }
            }
            "--verbose" => verbose = true,
            "--json" => json = true,
            "--help" | "-h" => {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("moxml-engine-swap: unknown argument {other:?}\n\n{USAGE}");
                return ExitCode::from(2);
            }
        }
        index += 1;
    }

    let mut inputs: Vec<SwapInput> = match bundled_inputs() {
        Ok(inputs) => inputs,
        Err(error) => {
            eprintln!("moxml-engine-swap: {error}");
            return ExitCode::from(2);
        }
    };
    for (position, dir) in extra_dirs.iter().enumerate() {
        match load_dir(dir, &format!("extra-{position}")) {
            Ok(more) => inputs.extend(more),
            Err(error) => {
                eprintln!("moxml-engine-swap: {error}");
                return ExitCode::from(2);
            }
        }
    }
    for (position, file) in extra_files.iter().enumerate() {
        match std::fs::read(file) {
            Ok(bytes) => inputs.push(SwapInput {
                id: format!("file-{position}/{}", file.display()),
                bytes,
            }),
            Err(error) => {
                eprintln!("moxml-engine-swap: cannot read {}: {error}", file.display());
                return ExitCode::from(2);
            }
        }
    }

    let dispositions = match &dispositions_path {
        Some(path) => match EngineDispositions::load(path) {
            Ok(table) => table,
            Err(error) => {
                eprintln!("moxml-engine-swap: {error}");
                return ExitCode::from(2);
            }
        },
        None => match std::fs::read_to_string(ENGINE_DISPOSITIONS) {
            Ok(text) => EngineDispositions::parse(&text),
            Err(_) => EngineDispositions::empty(),
        },
    };

    let policies = default_policy_cases();
    let gate = evaluate_xml_swap(
        incumbent,
        candidate,
        &inputs,
        &policies,
        &dispositions,
        BenchConfig {
            iterations,
            min_relative_throughput: min_relative,
        },
    );

    let allowed = if bench {
        gate.allowed
    } else {
        gate.differential.passed()
    };

    if json {
        let report = serde_json::json!({
            "incumbent": incumbent.name(),
            "candidate": candidate.name(),
            "inputs": inputs.len(),
            "cases": gate.differential.cases,
            "divergences": gate.differential.divergences.len(),
            "unexplained": gate.differential.unexplained().len(),
            "blocking": gate.differential.blocking().len(),
            "accepted": gate.differential.accepted().len(),
            "bench": {
                "ran": bench,
                "incumbent_mib_s": gate.bench.incumbent.mib_per_second(),
                "candidate_mib_s": gate.bench.candidate.mib_per_second(),
                "relative_throughput": gate.bench.relative_throughput,
                "threshold": gate.bench.threshold,
                "passed": gate.bench.passed(),
            },
            "allowed": allowed,
            "reasons": gate.reasons,
        });
        println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
    } else {
        println!(
            "engine swap gate: incumbent={} candidate={} inputs={} cases={}",
            incumbent.name(),
            candidate.name(),
            inputs.len(),
            gate.differential.cases
        );
        println!(
            "differential: {} divergence(s), {} unexplained, {} blocking, {} accepted",
            gate.differential.divergences.len(),
            gate.differential.unexplained().len(),
            gate.differential.blocking().len(),
            gate.differential.accepted().len()
        );
        for divergence in &gate.differential.divergences {
            if divergence.is_accepted() && !verbose {
                continue;
            }
            let marker = if divergence.is_accepted() {
                "accepted"
            } else if divergence.is_blocking() {
                "BLOCKING"
            } else {
                "UNEXPLAINED"
            };
            println!(
                "  [{marker}] {} {} on {} ({}): incumbent={} candidate={}{}",
                divergence.kind,
                divergence.policy,
                divergence.input,
                divergence.key,
                divergence.incumbent,
                divergence.candidate,
                divergence
                    .disposition
                    .as_ref()
                    .map(|disposition| format!(" — {}", disposition.reason))
                    .unwrap_or_default()
            );
        }
        println!(
            "benchmark: {} {:.1} MiB/s vs {} {:.1} MiB/s = {:.3}x (threshold {:.3}x) {}",
            gate.bench.incumbent.engine,
            gate.bench.incumbent.mib_per_second(),
            gate.bench.candidate.engine,
            gate.bench.candidate.mib_per_second(),
            gate.bench.relative_throughput,
            gate.bench.threshold,
            if gate.bench.passed() { "PASS" } else { "FAIL" }
        );
        if gate.allowed {
            println!("swap ALLOWED");
        } else {
            println!("swap DENIED");
            for reason in &gate.reasons {
                println!("  reason: {reason}");
            }
        }
    }

    if allowed {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
