//! `moxml-differential` — runs the differential oracle harness
//! (moxml/moxml-ruby#925) over the seeded corpus plus deterministic
//! mutations and exits non-zero on any unexplained divergence.
//!
//! ```text
//! moxml-differential [--corpus DIR]... [--file FILE]... [--seed N]
//!     [--mutants N] [--time SECONDS] [--dispositions FILE]
//!     [--report-dir DIR] [--max-input BYTES] [--max-failures N]
//!     [--oracles DIR] [--require-oracles] [--verbose] [--help]
//! ```
//!
//! `--corpus` and `--file` add seeds to the bundled corpus (never
//! replace it). With `--report-dir`, every unexplained divergence
//! leaves `<sha256>.xml` (the repro input) and `mismatches.txt` in
//! that directory, on success and on failure alike.

use std::path::PathBuf;
use std::process::ExitCode;

use moxml_differential::harness::{self, Config};

const USAGE: &str = "\
moxml-differential — differential oracle harness for moxml (#925)

USAGE:
  moxml-differential [OPTIONS]

OPTIONS:
  --corpus DIR         add a seed-corpus directory (repeatable; bundled corpus is kept)
  --file FILE          add a single seed file (repeatable)
  --seed N             PRNG seed for deterministic mutations (default 1)
  --mutants N          mutants per seed input (default 4)
  --time SECONDS       stop after this many seconds (wall clock)
  --dispositions FILE  dispositions TSV (default differential/dispositions.tsv)
  --report-dir DIR     write <sha256>.xml repros and mismatches.txt here
  --max-input BYTES    cap on a mutant input (default 65536)
  --max-failures N     print at most N unexplained mismatches (default 50)
  --oracles DIR        directory holding the Python oracle bridges
  --require-oracles    fail (exit 2) when an oracle is unavailable instead of skipping
  --verbose            print dispositioned (accepted) divergences too
  --help               show this help

Exit codes: 0 = no unexplained divergence, 1 = unexplained divergence(s),
2 = harness/oracle error.
";

fn main() -> ExitCode {
    let mut cfg = Config::defaults();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut index = 0;
    let need = |args: &[String], index: &mut usize, flag: &str| -> String {
        *index += 1;
        match args.get(*index) {
            Some(value) => value.clone(),
            None => {
                eprintln!("moxml-differential: {flag} requires a value\n\n{USAGE}");
                std::process::exit(2);
            }
        }
    };
    while index < args.len() {
        let arg = args[index].as_str();
        match arg {
            "--corpus" => {
                let value = need(&args, &mut index, "--corpus");
                cfg.corpus_dirs.push(PathBuf::from(value));
            }
            "--file" => {
                let value = need(&args, &mut index, "--file");
                cfg.files.push(PathBuf::from(value));
            }
            "--seed" => {
                let value = need(&args, &mut index, "--seed");
                match value.parse() {
                    Ok(seed) => cfg.seed = seed,
                    Err(_) => {
                        eprintln!("moxml-differential: invalid --seed '{value}'");
                        return ExitCode::from(2);
                    }
                }
            }
            "--mutants" => {
                let value = need(&args, &mut index, "--mutants");
                match value.parse() {
                    Ok(mutants) => cfg.mutants = mutants,
                    Err(_) => {
                        eprintln!("moxml-differential: invalid --mutants '{value}'");
                        return ExitCode::from(2);
                    }
                }
            }
            "--time" => {
                let value = need(&args, &mut index, "--time");
                match value.parse() {
                    Ok(seconds) => cfg.time_seconds = Some(seconds),
                    Err(_) => {
                        eprintln!("moxml-differential: invalid --time '{value}'");
                        return ExitCode::from(2);
                    }
                }
            }
            "--dispositions" => {
                let value = need(&args, &mut index, "--dispositions");
                cfg.dispositions = PathBuf::from(value);
            }
            "--report-dir" => {
                let value = need(&args, &mut index, "--report-dir");
                cfg.report_dir = Some(PathBuf::from(value));
            }
            "--max-input" => {
                let value = need(&args, &mut index, "--max-input");
                match value.parse() {
                    Ok(max) => cfg.max_input = max,
                    Err(_) => {
                        eprintln!("moxml-differential: invalid --max-input '{value}'");
                        return ExitCode::from(2);
                    }
                }
            }
            "--max-failures" => {
                let value = need(&args, &mut index, "--max-failures");
                match value.parse() {
                    Ok(max) => cfg.max_failures = max,
                    Err(_) => {
                        eprintln!("moxml-differential: invalid --max-failures '{value}'");
                        return ExitCode::from(2);
                    }
                }
            }
            "--oracles" => {
                let value = need(&args, &mut index, "--oracles");
                cfg.oracle_dir = PathBuf::from(value);
            }
            "--require-oracles" => cfg.require_oracles = true,
            "--verbose" => cfg.verbose = true,
            "--help" | "-h" => {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("moxml-differential: unknown argument '{other}'\n\n{USAGE}");
                return ExitCode::from(2);
            }
        }
        index += 1;
    }

    let report = match harness::run(&cfg) {
        Ok(report) => report,
        Err(err) => {
            eprintln!("moxml-differential: {err}");
            return ExitCode::from(2);
        }
    };
    print!("{}", report.summary);
    for line in &report.unexplained_lines {
        println!("{line}");
    }
    if report.unexplained_total > report.unexplained_lines.len() {
        println!(
            "... and {} more unexplained divergences",
            report.unexplained_total - report.unexplained_lines.len()
        );
    }
    if cfg.verbose {
        for line in &report.stale {
            println!("{line}");
        }
    }
    if let Some(dir) = &cfg.report_dir {
        if let Err(err) = report.write_reports(dir) {
            eprintln!("moxml-differential: {err}");
            return ExitCode::from(2);
        }
        println!(
            "report: {} ({} repro files)",
            dir.display(),
            report.repros.len()
        );
    }
    if report.skipped.is_some() {
        return ExitCode::SUCCESS;
    }
    if report.unexplained_total > 0 {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
