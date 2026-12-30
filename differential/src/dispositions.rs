//! Dispositions allow-list for differential divergences.
//!
//! Mirrors leptris's `test/differential/libxml2/dispositions.tsv`:
//! tab-separated, five columns —
//!
//! ```text
//! stage    strict | recover | xpath | c14n
//! key      sha256:<hex> | any | class key
//! detail   "*" or the stage detail (variant, expression, verdict shape)
//! disposition  accepted | moxml-policy | moxml-limitation |
//!              libxml2-limitation | libxml2-quirk | followup
//! reason   one-line justification (with test/issue reference)
//! ```
//!
//! Rules are matched in file order and the first match wins. A rule
//! matches when its stage matches, its key is `any` or one of the
//! mismatch's keys, and its detail is `*` or the mismatch's detail.
//! A divergence no rule explains fails the run.

use std::collections::HashSet;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct Rule {
    pub line: usize,
    pub stage: String,
    pub key: String,
    pub detail: String,
    pub disposition: String,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct Table {
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone)]
pub struct Mismatch {
    pub stage: &'static str,
    pub keys: Vec<String>,
    pub detail: String,
    pub summary: String,
}

impl Mismatch {
    pub fn new(stage: &'static str, keys: Vec<String>, detail: impl Into<String>) -> Mismatch {
        Mismatch {
            stage,
            keys,
            detail: detail.into(),
            summary: String::new(),
        }
    }

    pub fn with_summary(mut self, summary: impl Into<String>) -> Mismatch {
        self.summary = summary.into();
        self
    }
}

const STAGES: &[&str] = &["strict", "recover", "xpath", "c14n"];

impl Table {
    pub fn load(path: &Path) -> Result<Table, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|err| format!("cannot read dispositions file {}: {err}", path.display()))?;
        Table::parse(&text, &path.display().to_string())
    }

    pub fn parse(text: &str, origin: &str) -> Result<Table, String> {
        let mut rules = Vec::new();
        for (index, raw) in text.lines().enumerate() {
            let line_no = index + 1;
            let line = raw.trim_end_matches('\r');
            if line.trim().is_empty() || line.trim_start().starts_with('#') {
                continue;
            }
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() != 5 {
                return Err(format!(
                    "{origin}:{line_no}: expected 5 tab-separated columns, found {}",
                    cols.len()
                ));
            }
            if !STAGES.contains(&cols[0]) {
                return Err(format!(
                    "{origin}:{line_no}: unknown stage '{}' (expected one of {})",
                    cols[0],
                    STAGES.join(", ")
                ));
            }
            if cols[1].is_empty() || cols[2].is_empty() || cols[3].is_empty() || cols[4].is_empty()
            {
                return Err(format!(
                    "{origin}:{line_no}: disposition columns must be non-empty"
                ));
            }
            rules.push(Rule {
                line: line_no,
                stage: cols[0].to_string(),
                key: cols[1].to_string(),
                detail: cols[2].to_string(),
                disposition: cols[3].to_string(),
                reason: cols[4].to_string(),
            });
        }
        Ok(Table { rules })
    }

    /// First rule matching the mismatch, if any.
    pub fn lookup(&self, mismatch: &Mismatch) -> Option<&Rule> {
        self.lookup_index(mismatch).map(|index| &self.rules[index])
    }

    /// Index of the first matching rule (for matched/stale tracking).
    pub fn lookup_index(&self, mismatch: &Mismatch) -> Option<usize> {
        self.rules.iter().position(|rule| {
            rule.stage == mismatch.stage
                && (rule.key == "any" || mismatch.keys.iter().any(|k| k == &rule.key))
                && (rule.detail == "*" || rule.detail == mismatch.detail)
        })
    }

    pub fn stale(&self, used: &HashSet<usize>) -> Vec<&Rule> {
        self.rules
            .iter()
            .enumerate()
            .filter(|(index, _)| !used.contains(index))
            .map(|(_, rule)| rule)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
# comment
strict\tlibxml2-fatal:1:76\t*\taccepted\tknown tag mismatch
xpath\tsha256:abc\tcount(//*)\taccepted\tpinned expression
";

    #[test]
    fn parses_and_matches_first_rule() {
        let table = Table::parse(SAMPLE, "test").unwrap();
        assert_eq!(table.rules.len(), 2);
        let mismatch = Mismatch::new(
            "strict",
            vec!["sha256:def".into(), "libxml2-fatal:1:76".into()],
            "moxml=OK,libxml2=ERR",
        );
        let rule = table.lookup(&mismatch).unwrap();
        assert_eq!(rule.line, 2);
        assert_eq!(rule.disposition, "accepted");
    }

    #[test]
    fn detail_must_match_unless_wildcard() {
        let table = Table::parse(SAMPLE, "test").unwrap();
        let mismatch = Mismatch::new("xpath", vec!["sha256:abc".into()], "count(//a)");
        assert!(table.lookup(&mismatch).is_none());
        let matching = Mismatch::new("xpath", vec!["sha256:abc".into()], "count(//*)");
        assert!(table.lookup(&matching).is_some());
    }

    #[test]
    fn rejects_malformed_rows() {
        assert!(Table::parse("strict\tkey\tdetail\n", "test").is_err());
        assert!(Table::parse("bogus\tkey\t*\taccepted\treason\n", "test").is_err());
    }

    #[test]
    fn any_key_matches() {
        let table = Table::parse("recover\tany\t*\taccepted\tfallback\n", "test").unwrap();
        let mismatch = Mismatch::new("recover", vec!["sha256:ff".into()], "tree-shape");
        assert!(table.lookup(&mismatch).is_some());
    }
}
