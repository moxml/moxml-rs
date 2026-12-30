//! Differential harness: the same input through moxml and the oracle
//! engines, comparing strict parse verdicts, recover-mode tree shape,
//! C14N bytes and XPath 1.0 results; every divergence is looked up in
//! the dispositions table, and an unexplained divergence fails the run.
//!
//! Stages mirror leptris's libxml2 differential harness
//! (`leptris/test/differential/libxml2/diff_libxml2.cpp`):
//!
//! * `strict`  — moxml (`Document::parse_with`, DOCTYPE internal subset
//!   allowed) vs libxml2 and expat: accepted vs rejected.
//! * `recover` — moxml recover mode (`strict: false`) tree dump vs
//!   libxml2 `XML_PARSE_RECOVER` tree dump in the normalized shape.
//! * `c14n`    — canonical bytes, only when both moxml and libxml2
//!   accept the input strictly: inclusive C14N 1.0 with/without
//!   comments, exclusive C14N 1.0 with/without comments, inclusive
//!   C14N 1.1 with comments (via `xmllint --c14n11`).
//! * `xpath`   — a fixed XPath 1.0 query suite (plus namespace-bound
//!   queries), only when both accept strictly, comparing normalized
//!   node-sets and scalar values.

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use moxml::c14n::{canonicalize, canonicalize_exclusive, CanonicalizeOptions, ExclusiveOptions};
use moxml::c14n_extra::{canonicalize_with_algorithm, C14nAlgorithm, C14nOptions};
use moxml::document::{Document, Error as MoxmlError, ParseConfig};
use moxml::xpath::evaluate_from;
use sha2::{Digest, Sha256};

use crate::dispositions::{Mismatch, Table};
use crate::dump::document_dump;
use crate::mutate::make_mutant;
use crate::normalize;
use crate::ops::parse_policy;
use crate::oracle::{Engine, Oracle, XPathOutcome};

/// One XPath query in the differential suite.
pub struct XPathQuery {
    pub expr: &'static str,
    pub namespaces: &'static [(&'static str, &'static str)],
}

const NO_NS: &[(&str, &str)] = &[];
const NS_PX: &[(&str, &str)] = &[("p", "urn:p"), ("x", "urn:x")];
const NS_A: &[(&str, &str)] = &[("a", "urn:a")];

/// The fixed XPath 1.0 query set applied to every strictly accepted
/// document. Scalar and node-set results are both compared; a query
/// that errors in both engines is agreement, one that errors in only
/// one engine is a divergence.
pub const XPATH_QUERIES: &[XPathQuery] = &[
    // Document-node results are not representable in an lxml result
    // list (the document node is dropped), so document-node access is
    // compared through count()/string(). Evaluation uses the root
    // element as context node on both sides (lxml's ElementTree.xpath
    // context); absolute paths are unaffected by the context node.
    XPathQuery {
        expr: "count(/)",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "string(/)",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "/*",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "//*",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "count(//*)",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "count(//node())",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "count(//text())",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "count(//comment())",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "count(//processing-instruction())",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "count(//@*)",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "//*[1]",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "//*[last()]",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "//*[@*]",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "//*[not(@*)]",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "//@*",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "//@*[1]",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "string(/*)",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "name(/*)",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "local-name(/*)",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "namespace-uri(/*)",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "boolean(/*)",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "not(/*)",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "number(' 42 ')",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "string(number(' 42 '))",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "1 + 2 * 3",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "floor(3.7) + ceiling(3.2) + round(2.5)",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "concat('a', '-', string(count(//*)))",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "starts-with('abc', 'a')",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "contains('abc', 'b')",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "substring('12345', 2, 3)",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "substring-before('a:b', ':')",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "substring-after('a:b', ':')",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "string-length('abc')",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "normalize-space('  a   b  ')",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "translate('abc', 'abc', 'xyz')",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "sum(//@*[number(.) = number(.)])",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "count(//*[position() = 1])",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "count(//*[position() > 1])",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "count(//*[last()])",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "descendant::*",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "ancestor-or-self::*",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "//*/../*",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "count(//*/..)",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "//*[contains(name(), 'a')]",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "//*[starts-with(name(), 'a')]",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "//*[string-length(name()) > 2]",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "//*[local-name() = 'a' or local-name() = 'b']",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "//text()[normalize-space()]",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "count(//*[contains(., 'a')])",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "count(//*[namespace-uri() = 'urn:a'])",
        namespaces: NO_NS,
    },
    XPathQuery {
        expr: "//p:elem",
        namespaces: NS_PX,
    },
    XPathQuery {
        expr: "count(//p:elem)",
        namespaces: NS_PX,
    },
    XPathQuery {
        expr: "//x:item/@x:value",
        namespaces: NS_PX,
    },
    XPathQuery {
        expr: "string(//p:elem/@p:id)",
        namespaces: NS_PX,
    },
    XPathQuery {
        expr: "count(//a:*)",
        namespaces: NS_A,
    },
];

/// One C14N variant: the stage detail name, the oracle mode and the
/// comment setting.
struct C14nVariant {
    name: &'static str,
    mode: &'static str,
    with_comments: bool,
}

const C14N_VARIANTS: &[C14nVariant] = &[
    C14nVariant {
        name: "inclusive10",
        mode: "inclusive10",
        with_comments: false,
    },
    C14nVariant {
        name: "inclusive10+comments",
        mode: "inclusive10",
        with_comments: true,
    },
    C14nVariant {
        name: "exclusive10",
        mode: "exclusive10",
        with_comments: false,
    },
    C14nVariant {
        name: "exclusive10+comments",
        mode: "exclusive10",
        with_comments: true,
    },
    C14nVariant {
        name: "inclusive11+comments",
        mode: "inclusive11",
        with_comments: true,
    },
];

#[derive(Debug, Clone)]
pub struct Config {
    pub corpus_dirs: Vec<PathBuf>,
    pub files: Vec<PathBuf>,
    pub seed: u64,
    pub mutants: usize,
    pub time_seconds: Option<u64>,
    pub dispositions: PathBuf,
    pub report_dir: Option<PathBuf>,
    pub max_failures: usize,
    pub max_input: usize,
    pub verbose: bool,
    pub oracle_dir: PathBuf,
    pub require_oracles: bool,
}

impl Config {
    /// Defaults rooted at the crate manifest: bundled corpus,
    /// dispositions and oracle bridges, seed 1, 4 mutants per seed.
    pub fn defaults() -> Config {
        let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        Config {
            corpus_dirs: vec![manifest.join("corpus")],
            files: Vec::new(),
            seed: 1,
            mutants: 4,
            time_seconds: None,
            dispositions: manifest.join("dispositions.tsv"),
            report_dir: None,
            max_failures: 50,
            max_input: 64 * 1024,
            verbose: false,
            oracle_dir: manifest.join("oracles"),
            require_oracles: std::env::var_os("MOXML_DIFF_REQUIRE_ORACLES").is_some(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct StageStats {
    pub checked: usize,
    pub mismatch: usize,
    pub accepted: usize,
    pub unexplained: usize,
}

#[derive(Debug, Clone, Default)]
pub struct Report {
    pub cases: usize,
    pub seeds: usize,
    pub oracle_versions: Vec<String>,
    pub oracle_missing: Vec<String>,
    pub stages: BTreeMap<&'static str, StageStats>,
    pub unexplained_total: usize,
    pub unexplained_lines: Vec<String>,
    pub stale: Vec<String>,
    pub skipped: Option<String>,
    pub summary: String,
    /// Unexplained repro inputs: (sha256, bytes), for report files.
    pub repros: Vec<(String, Vec<u8>)>,
    /// Unexplained mismatch lines, for `mismatches.txt`.
    pub mismatch_lines: Vec<String>,
}

impl Report {
    /// Writes `mismatches.txt` and `<sha>.xml` repro files into `dir`.
    pub fn write_reports(&self, dir: &std::path::Path) -> Result<(), String> {
        std::fs::create_dir_all(dir)
            .map_err(|err| format!("cannot create report dir {}: {err}", dir.display()))?;
        let mut text = String::new();
        for line in &self.mismatch_lines {
            text.push_str(line);
            text.push('\n');
        }
        std::fs::write(dir.join("mismatches.txt"), text)
            .map_err(|err| format!("cannot write mismatches.txt: {err}"))?;
        for (sha, data) in &self.repros {
            std::fs::write(dir.join(format!("{sha}.xml")), data)
                .map_err(|err| format!("cannot write repro {sha}.xml: {err}"))?;
        }
        Ok(())
    }
}

/// Runs the harness over the configured corpus and mutations.
pub fn run(cfg: &Config) -> Result<Report, String> {
    let table = Table::load(&cfg.dispositions)?;
    let mut oracle_missing = Vec::new();

    let mut libxml2 = match Oracle::spawn(Engine::Libxml2, &cfg.oracle_dir) {
        Ok(oracle) => {
            if let Some(reason) = oracle.unavailable() {
                oracle_missing.push(format!("libxml2: {reason}"));
                None
            } else {
                Some(oracle)
            }
        }
        Err(err) => {
            oracle_missing.push(format!("libxml2: {err}"));
            None
        }
    };
    let mut expat = match Oracle::spawn(Engine::Expat, &cfg.oracle_dir) {
        Ok(oracle) => {
            if let Some(reason) = oracle.unavailable() {
                oracle_missing.push(format!("expat: {reason}"));
                None
            } else {
                Some(oracle)
            }
        }
        Err(err) => {
            oracle_missing.push(format!("expat: {err}"));
            None
        }
    };

    if cfg.require_oracles && !oracle_missing.is_empty() {
        return Err(format!(
            "required differential oracle(s) unavailable: {}",
            oracle_missing.join("; ")
        ));
    }

    let mut oracle_versions = Vec::new();
    if let Some(oracle) = &libxml2 {
        if let Some(version) = oracle.version() {
            oracle_versions.push(version.to_string());
        }
    }
    if let Some(oracle) = &expat {
        if let Some(version) = oracle.version() {
            oracle_versions.push(version.to_string());
        }
    }

    let Some(libxml2_oracle) = libxml2.as_mut() else {
        let reason = oracle_missing.join("; ");
        return Ok(Report {
            oracle_versions,
            oracle_missing,
            skipped: Some(reason.clone()),
            summary: format!("moxml_differential: skipped (no libxml2 oracle: {reason})"),
            ..Report::default()
        });
    };

    let seeds = collect_seeds(cfg)?;
    if seeds.is_empty() {
        return Err("no seed inputs found".to_string());
    }

    let expat_ref = expat.as_mut();
    let mut runner = Runner {
        cfg,
        table: &table,
        libxml2: libxml2_oracle,
        expat: expat_ref,
        used_rules: HashSet::new(),
        stats: BTreeMap::new(),
        unexpected_lines: Vec::new(),
        mismatch_lines: Vec::new(),
        repros: Vec::new(),
        repro_shas: HashSet::new(),
        unexplained_total: 0,
        cases: 0,
        oracle_missing,
        started: Instant::now(),
    };

    'outer: for (doc_index, (label, data)) in seeds.iter().enumerate() {
        if runner.timed_out() {
            break;
        }
        runner.cases += 1;
        runner.check_case(data, label)?;
        for mutant_index in 0..cfg.mutants {
            if runner.timed_out() {
                break 'outer;
            }
            let mutant = make_mutant(data, cfg.seed, doc_index, mutant_index, cfg.max_input);
            let mutant_label = format!("{label}#mut{mutant_index}");
            runner.cases += 1;
            runner.check_case(&mutant, &mutant_label)?;
        }
    }

    let stale: Vec<String> = table
        .stale(&runner.used_rules)
        .into_iter()
        .map(|rule| {
            format!(
                "dispositions.tsv:{}: unused rule: {} {} {} {}",
                rule.line, rule.stage, rule.key, rule.detail, rule.disposition
            )
        })
        .collect();

    let mut summary = String::new();
    summary.push_str(&format!(
        "moxml_differential: seed={} seeds={} mutants_per_seed={} cases={}\n",
        cfg.seed,
        seeds.len(),
        cfg.mutants,
        runner.cases
    ));
    for version in &oracle_versions {
        summary.push_str(&format!("  oracle: {version}\n"));
    }
    for stage in ["strict", "recover", "c14n", "xpath"] {
        let stats = runner.stats.get(stage).cloned().unwrap_or_default();
        summary.push_str(&format!(
            "  {stage}: checked={} mismatch={} accepted={} unexplained={}\n",
            stats.checked, stats.mismatch, stats.accepted, stats.unexplained
        ));
    }
    if !stale.is_empty() {
        summary.push_str(&format!("  stale_dispositions={}\n", stale.len()));
    }
    if !runner.oracle_missing.is_empty() {
        summary.push_str(&format!(
            "  oracle_missing={}\n",
            runner.oracle_missing.join("; ")
        ));
    }

    if cfg.require_oracles && !runner.oracle_missing.is_empty() {
        return Err(format!(
            "required differential oracle(s) unavailable: {}",
            runner.oracle_missing.join("; ")
        ));
    }

    Ok(Report {
        cases: runner.cases,
        seeds: seeds.len(),
        oracle_versions,
        oracle_missing: runner.oracle_missing,
        stages: runner.stats,
        unexplained_total: runner.unexplained_total,
        unexplained_lines: runner.unexpected_lines,
        stale,
        skipped: None,
        summary,
        repros: runner.repros,
        mismatch_lines: runner.mismatch_lines,
    })
}

fn collect_seeds(cfg: &Config) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut seeds = Vec::new();
    for dir in &cfg.corpus_dirs {
        let entries = std::fs::read_dir(dir)
            .map_err(|err| format!("cannot read corpus dir {}: {err}", dir.display()))?;
        let mut paths: Vec<PathBuf> = entries
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| path.is_file())
            .collect();
        paths.sort();
        for path in paths {
            let data = std::fs::read(&path)
                .map_err(|err| format!("cannot read seed {}: {err}", path.display()))?;
            let label = path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            seeds.push((label, data));
        }
    }
    for path in &cfg.files {
        let data = std::fs::read(path)
            .map_err(|err| format!("cannot read seed {}: {err}", path.display()))?;
        seeds.push((path.display().to_string(), data));
    }
    Ok(seeds)
}

struct Runner<'a> {
    cfg: &'a Config,
    table: &'a Table,
    libxml2: &'a mut Oracle,
    expat: Option<&'a mut Oracle>,
    used_rules: HashSet<usize>,
    stats: BTreeMap<&'static str, StageStats>,
    unexpected_lines: Vec<String>,
    mismatch_lines: Vec<String>,
    repros: Vec<(String, Vec<u8>)>,
    repro_shas: HashSet<String>,
    unexplained_total: usize,
    cases: usize,
    oracle_missing: Vec<String>,
    started: Instant,
}

impl Runner<'_> {
    fn timed_out(&self) -> bool {
        match self.cfg.time_seconds {
            Some(limit) => self.started.elapsed() >= Duration::from_secs(limit),
            None => false,
        }
    }

    fn stats_mut(&mut self, stage: &'static str) -> &mut StageStats {
        self.stats.entry(stage).or_default()
    }

    fn note_oracle_missing(&mut self, reason: &str) {
        let entry = reason.to_string();
        if !self
            .oracle_missing
            .iter()
            .any(|existing| existing == &entry)
        {
            self.oracle_missing.push(entry);
        }
    }

    fn record(&mut self, mut mismatch: Mismatch, data: &[u8]) {
        let sha = sha256_hex(data);
        mismatch.keys.insert(0, format!("sha256:{sha}"));
        let stats = self.stats.entry(mismatch.stage).or_default();
        stats.mismatch += 1;
        match self.table.lookup_index(&mismatch) {
            Some(index) => {
                self.used_rules.insert(index);
                stats.accepted += 1;
                if self.cfg.verbose {
                    let rule = &self.table.rules[index];
                    let key_note = mismatch
                        .keys
                        .iter()
                        .find(|key| *key == &rule.key)
                        .cloned()
                        .unwrap_or_else(|| "any".to_string());
                    println!(
                        "accepted [{}] sha256={} key={} disposition={} line={} ({})",
                        mismatch.stage,
                        sha,
                        key_note,
                        rule.disposition,
                        rule.line,
                        mismatch.summary
                    );
                }
            }
            None => {
                stats.unexplained += 1;
                self.unexplained_total += 1;
                let line = format!(
                    "UNEXPLAINED [{}] sha256={} detail={} keys={} {}",
                    mismatch.stage,
                    sha,
                    mismatch.detail,
                    mismatch.keys.join(","),
                    mismatch.summary
                );
                self.mismatch_lines.push(line.clone());
                if self.unexpected_lines.len() < self.cfg.max_failures {
                    self.unexpected_lines.push(line);
                }
                if self.repro_shas.insert(sha.clone()) {
                    self.repros.push((sha, data.to_vec()));
                }
            }
        }
    }

    fn check_case(&mut self, data: &[u8], label: &str) -> Result<(), String> {
        let policy = parse_policy();
        let moxml_parse = Document::parse_with(data, &policy);
        let moxml_ok = moxml_parse.is_ok();

        // ---- strict: libxml2 ------------------------------------------
        self.stats_mut("strict").checked += 1;
        let libxml2_parse = self.libxml2.parse(data)?;
        let mut libxml2_accepted = false;
        if let Some(reason) = libxml2_parse.unavailable {
            self.note_oracle_missing(&format!("libxml2: {reason}"));
        } else {
            libxml2_accepted = libxml2_parse.accepted;
            if libxml2_accepted != moxml_ok {
                let mut keys = feature_keys(data);
                if moxml_ok {
                    keys.push("moxml-accepted".to_string());
                    if keys.iter().any(|key| key == "feature:doctype") {
                        keys.push("moxml-accepted-doctype".to_string());
                    }
                } else {
                    keys.push("moxml-reject".to_string());
                    if let Err(err) = &moxml_parse {
                        keys.push(moxml_error_key(err));
                    }
                }
                if libxml2_accepted {
                    keys.push("libxml2-accepted".to_string());
                }
                for error in &libxml2_parse.errors {
                    if let Some(key) = error.class_key(Engine::Libxml2) {
                        keys.push(key);
                    }
                }
                let detail = if libxml2_accepted {
                    "moxml=ERR,libxml2=OK"
                } else {
                    "moxml=OK,libxml2=ERR"
                };
                let summary = format!(
                    "case={label} moxml={} libxml2={} errors=[{}]",
                    moxml_state(&moxml_parse),
                    if libxml2_accepted { "OK" } else { "ERR" },
                    libxml2_parse
                        .errors
                        .iter()
                        .map(|error| error.describe(Engine::Libxml2))
                        .collect::<Vec<_>>()
                        .join(" | ")
                );
                self.record(
                    Mismatch::new("strict", keys, detail).with_summary(summary),
                    data,
                );
            }
        }

        // ---- strict: expat --------------------------------------------
        if self.expat.is_some() {
            self.stats_mut("strict").checked += 1;
            let expat_parse = self
                .expat
                .as_deref_mut()
                .expect("checked above")
                .parse(data)?;
            if let Some(reason) = expat_parse.unavailable {
                self.note_oracle_missing(&format!("expat: {reason}"));
            } else if expat_parse.accepted != moxml_ok {
                let mut keys = feature_keys(data);
                if moxml_ok {
                    keys.push("moxml-accepted".to_string());
                    if keys.iter().any(|key| key == "feature:doctype") {
                        keys.push("moxml-accepted-doctype".to_string());
                    }
                } else {
                    keys.push("moxml-reject".to_string());
                    if let Err(err) = &moxml_parse {
                        keys.push(moxml_error_key(err));
                    }
                }
                if expat_parse.accepted {
                    keys.push("expat-accepted".to_string());
                }
                for error in &expat_parse.errors {
                    if let Some(key) = error.class_key(Engine::Expat) {
                        keys.push(key);
                    }
                }
                let detail = if expat_parse.accepted {
                    "moxml=ERR,expat=OK"
                } else {
                    "moxml=OK,expat=ERR"
                };
                let summary = format!(
                    "case={label} moxml={} expat={} errors=[{}]",
                    moxml_state(&moxml_parse),
                    if expat_parse.accepted { "OK" } else { "ERR" },
                    expat_parse
                        .errors
                        .iter()
                        .map(|error| error.describe(Engine::Expat))
                        .collect::<Vec<_>>()
                        .join(" | ")
                );
                self.record(
                    Mismatch::new("strict", keys, detail).with_summary(summary),
                    data,
                );
            }
        }

        // ---- recover: tree shape --------------------------------------
        self.stats_mut("recover").checked += 1;
        let recover_config = ParseConfig {
            strict: false,
            allow_doctype: true,
            ..ParseConfig::default()
        };
        let (moxml_dump, moxml_fallback) = match Document::parse_with_config(data, &recover_config)
        {
            Ok(doc) => (document_dump(&doc), !doc.parse_diagnostics().is_empty()),
            Err(_) => (String::new(), false),
        };
        let libxml2_recover = self.libxml2.recover(data)?;
        if let Some(reason) = libxml2_recover.unavailable {
            self.note_oracle_missing(&format!("libxml2: {reason}"));
        } else if moxml_dump != libxml2_recover.dump {
            let mut keys = feature_keys(data);
            if moxml_fallback {
                keys.push("recover-moxml-fallback".to_string());
            }
            if moxml_dump.is_empty() {
                keys.push("recover-moxml-empty".to_string());
            }
            if libxml2_recover.dump.is_empty() {
                keys.push("recover-libxml2-empty".to_string());
            }
            if moxml_dump.is_empty() && !libxml2_recover.dump.is_empty() {
                keys.push("recover:libxml2-keeps-tree".to_string());
            }
            let detail = if moxml_fallback {
                "moxml-fallback"
            } else {
                "tree-shape"
            };
            let summary = format!(
                "case={label} moxml={} libxml2={}",
                clip(&moxml_dump, 160),
                clip(&libxml2_recover.dump, 160)
            );
            self.record(
                Mismatch::new("recover", keys, detail).with_summary(summary),
                data,
            );
        }

        // c14n and xpath run only when both engines accept strictly
        // (leptris's well-formed contract).
        let (Ok(doc), true) = (&moxml_parse, libxml2_accepted) else {
            return Ok(());
        };

        // ---- c14n -----------------------------------------------------
        for variant in C14N_VARIANTS {
            self.stats_mut("c14n").checked += 1;
            let moxml_result = moxml_c14n(doc, variant);
            let oracle_result = self
                .libxml2
                .c14n(data, variant.mode, variant.with_comments)?;
            if let Some(reason) = oracle_result.unavailable {
                self.note_oracle_missing(&format!("libxml2 c14n: {reason}"));
                continue;
            }
            match (&moxml_result, &oracle_result.output) {
                (Ok(moxml_out), Some(oracle_out)) => {
                    if moxml_out.as_bytes() != oracle_out.as_slice() {
                        let mut keys = feature_keys(data);
                        keys.push("c14n-diff".to_string());
                        keys.push(format!("c14n:{}", variant.name));
                        let summary = format!(
                            "case={label} variant={} moxml={:?} libxml2={:?}",
                            variant.name,
                            clip(moxml_out, 160),
                            clip(&String::from_utf8_lossy(oracle_out), 160)
                        );
                        self.record(
                            Mismatch::new("c14n", keys, variant.name).with_summary(summary),
                            data,
                        );
                    }
                }
                _ => {
                    let mut keys = feature_keys(data);
                    keys.push(format!("c14n:{}", variant.name));
                    if let Err(err) = &moxml_result {
                        keys.push("c14n-moxml-error".to_string());
                        keys.push(moxml_error_key(err));
                    }
                    let oracle_failed = oracle_result.output.is_none();
                    if oracle_failed {
                        keys.push("c14n-oracle-error".to_string());
                        if oracle_result.stage.as_deref() == Some("c14n") {
                            keys.push("libxml2-c14n-error".to_string());
                        }
                        if oracle_result.stage.as_deref() == Some("parse") {
                            for error in &oracle_result.errors {
                                if let Some(key) = error.class_key(Engine::Libxml2) {
                                    keys.push(key);
                                }
                            }
                        }
                    }
                    let summary = format!(
                        "case={label} variant={} moxml={} libxml2={}",
                        variant.name,
                        match &moxml_result {
                            Ok(out) => format!("OK({:?})", clip(out, 80)),
                            Err(err) => format!("ERR({err})"),
                        },
                        match &oracle_result.output {
                            Some(out) =>
                                format!("OK({:?})", clip(&String::from_utf8_lossy(out), 80)),
                            None => format!(
                                "ERR({} {})",
                                oracle_result.stage.as_deref().unwrap_or("error"),
                                clip(oracle_result.error.as_deref().unwrap_or(""), 100)
                            ),
                        }
                    );
                    self.record(
                        Mismatch::new("c14n", keys, variant.name).with_summary(summary),
                        data,
                    );
                }
            }
        }

        // ---- xpath ----------------------------------------------------
        for query in XPATH_QUERIES {
            self.stats_mut("xpath").checked += 1;
            let mut ns_map = std::collections::HashMap::new();
            for (prefix, uri) in query.namespaces {
                ns_map.insert((*prefix).to_string(), (*uri).to_string());
            }
            let moxml_result = evaluate_from(doc, doc.root(), query.expr, &ns_map);
            let oracle_result = self.libxml2.xpath(data, query.expr, query.namespaces)?;
            match &oracle_result {
                XPathOutcome::Unavailable(reason) => {
                    self.note_oracle_missing(&format!("libxml2 xpath: {reason}"));
                    continue;
                }
                XPathOutcome::Result(oracle_value) => match &moxml_result {
                    Ok(moxml_value) => {
                        let normalized = normalize::normalize_moxml(doc, moxml_value);
                        if !normalize::equal(&normalized, oracle_value) {
                            let mut keys = feature_keys(data);
                            keys.push("xpath-result".to_string());
                            let summary = format!(
                                "case={label} expr={:?} moxml={} libxml2={}",
                                query.expr,
                                normalize::describe(&normalized),
                                normalize::describe(oracle_value)
                            );
                            self.record(
                                Mismatch::new("xpath", keys, query.expr).with_summary(summary),
                                data,
                            );
                        }
                    }
                    Err(err) => {
                        let mut keys = feature_keys(data);
                        keys.push("xpath-moxml-error".to_string());
                        keys.push(moxml_error_key(err));
                        let summary = format!(
                            "case={label} expr={:?} moxml=ERR({err}) libxml2={}",
                            query.expr,
                            normalize::describe(oracle_value)
                        );
                        self.record(
                            Mismatch::new("xpath", keys, query.expr).with_summary(summary),
                            data,
                        );
                    }
                },
                XPathOutcome::Error { stage, message, .. } => {
                    if moxml_result.is_ok() {
                        let mut keys = feature_keys(data);
                        keys.push("xpath-libxml2-error".to_string());
                        keys.push(format!("libxml2-xpath-error:{stage}"));
                        let summary = format!(
                            "case={label} expr={:?} moxml={} libxml2=ERR({stage}: {})",
                            query.expr,
                            match &moxml_result {
                                Ok(value) =>
                                    normalize::describe(&normalize::normalize_moxml(doc, value)),
                                Err(_) => "ERR".to_string(),
                            },
                            clip(message, 100)
                        );
                        self.record(
                            Mismatch::new("xpath", keys, query.expr).with_summary(summary),
                            data,
                        );
                    }
                }
            }
        }
        Ok(())
    }
}

fn moxml_c14n(doc: &Document, variant: &C14nVariant) -> Result<String, MoxmlError> {
    match variant.mode {
        "inclusive10" => canonicalize(
            doc,
            &CanonicalizeOptions {
                with_comments: variant.with_comments,
            },
        ),
        "inclusive11" => canonicalize_with_algorithm(
            doc,
            &C14nOptions {
                with_comments: variant.with_comments,
                algorithm: C14nAlgorithm::Inclusive11,
                inclusive_namespaces: Vec::new(),
            },
        ),
        "exclusive10" => canonicalize_exclusive(
            doc,
            &ExclusiveOptions {
                with_comments: variant.with_comments,
                inclusive_namespaces: Vec::new(),
            },
        ),
        _ => unreachable!("unknown c14n mode"),
    }
}

fn moxml_state(result: &Result<Document, MoxmlError>) -> String {
    match result {
        Ok(_) => "OK".to_string(),
        Err(err) => format!("ERR({err})"),
    }
}

fn moxml_error_key(err: &MoxmlError) -> String {
    match err {
        MoxmlError::Malformed { message, .. } => {
            format!("moxml-error:malformed:{}", crate::slug(message))
        }
        MoxmlError::Encoding => "moxml-error:encoding".to_string(),
        MoxmlError::DoctypeForbidden => "moxml-error:doctype-forbidden".to_string(),
        MoxmlError::ExternalEntity => "moxml-error:external-entity".to_string(),
        MoxmlError::EntityLimit => "moxml-error:entity-limit".to_string(),
        MoxmlError::UndefinedEntity(_) => "moxml-error:undefined-entity".to_string(),
        MoxmlError::DepthLimit => "moxml-error:depth-limit".to_string(),
        MoxmlError::UnboundPrefix(_) => "moxml-error:unbound-prefix".to_string(),
        MoxmlError::DuplicateAttribute(_) => "moxml-error:duplicate-attribute".to_string(),
        MoxmlError::InvalidName(_) => "moxml-error:invalid-name".to_string(),
        MoxmlError::InvalidContent(_) => "moxml-error:invalid-content".to_string(),
        MoxmlError::InvalidNode => "moxml-error:invalid-node".to_string(),
        _ => "moxml-error:other".to_string(),
    }
}

fn feature_keys(data: &[u8]) -> Vec<String> {
    let mut keys = Vec::new();
    let text = String::from_utf8_lossy(data);
    if text.contains("<!DOCTYPE") {
        keys.push("feature:doctype".to_string());
        if text.contains(" SYSTEM") || text.contains(" PUBLIC") {
            keys.push("feature:external-subset".to_string());
        }
        if text.contains("<!ENTITY") {
            keys.push("feature:entity-decl".to_string());
        }
    }
    if text.contains("<![CDATA[") {
        keys.push("feature:cdata".to_string());
    }
    if text.contains("<!--") {
        keys.push("feature:comment".to_string());
    }
    if text.contains("<?") {
        keys.push("feature:pi".to_string());
    }
    if text.contains("&#") {
        keys.push("feature:char-ref".to_string());
    } else if text.contains('&') {
        keys.push("feature:entity-or-amp".to_string());
    }
    if data.starts_with(&[0xEF, 0xBB, 0xBF]) {
        keys.push("feature:bom".to_string());
    }
    if std::str::from_utf8(data).is_err() {
        keys.push("feature:non-utf8".to_string());
    }
    keys
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for byte in digest.iter() {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn clip(text: &str, max: usize) -> String {
    let mut out = String::new();
    for c in text.chars() {
        if out.chars().count() >= max {
            out.push_str("...");
            break;
        }
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}
