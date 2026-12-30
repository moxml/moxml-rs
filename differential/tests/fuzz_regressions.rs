//! Fuzz-target regression tests: the committed seeds under
//! `fuzz/seeds/<target>/` (plus the differential corpus for the
//! single-document surfaces) replay through the shared operations in
//! `moxml_differential::ops`. A panic, abort or hang in any operation
//! fails the test. Committing a crasher as a seed turns a fuzz finding
//! into a permanent regression test.

use std::path::PathBuf;

use moxml_differential::ops;

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn repo_root() -> PathBuf {
    manifest_dir()
        .parent()
        .expect("differential crate sits under the repo root")
        .to_path_buf()
}

fn seed_files(target: &str) -> Vec<PathBuf> {
    let dir = repo_root().join("fuzz").join("seeds").join(target);
    let entries = std::fs::read_dir(&dir)
        .unwrap_or_else(|err| panic!("cannot read fuzz seed dir {}: {err}", dir.display()));
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.is_file())
        .collect();
    paths.sort();
    paths
}

fn replay(target: &str, op: fn(&[u8])) -> usize {
    let paths = seed_files(target);
    assert!(
        !paths.is_empty(),
        "no committed fuzz seeds for target '{target}'"
    );
    for path in &paths {
        let data = std::fs::read(path)
            .unwrap_or_else(|err| panic!("cannot read seed {}: {err}", path.display()));
        op(&data);
    }
    paths.len()
}

fn replay_corpus(target: &str, op: fn(&[u8])) -> usize {
    let dir = repo_root().join("differential").join("corpus");
    let entries = std::fs::read_dir(&dir)
        .unwrap_or_else(|err| panic!("cannot read corpus {}: {err}", dir.display()));
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.is_file())
        .collect();
    paths.sort();
    assert!(
        !paths.is_empty(),
        "differential corpus for '{target}' is empty"
    );
    for path in &paths {
        let data = std::fs::read(path)
            .unwrap_or_else(|err| panic!("cannot read corpus seed {}: {err}", path.display()));
        op(&data);
    }
    paths.len()
}

#[test]
fn parse_seeds_replay() {
    let seeds = replay("parse_document", ops::parse);
    let corpus = replay_corpus("parse", ops::parse);
    assert!(seeds > 0 && corpus > 0);
}

#[test]
fn c14n_seeds_replay() {
    let seeds = replay("c14n", ops::c14n);
    let corpus = replay_corpus("c14n", ops::c14n);
    assert!(seeds > 0 && corpus > 0);
}

#[test]
fn xpath_seeds_replay() {
    assert!(replay("xpath", ops::xpath) > 0);
}

#[test]
fn xsd_seeds_replay() {
    assert!(replay("xsd", ops::xsd) > 0);
}

#[test]
fn relaxng_seeds_replay() {
    assert!(replay("relaxng", ops::relaxng) > 0);
}

#[test]
fn serialize_seeds_replay() {
    let seeds = replay("serialize", ops::serialize);
    let corpus = replay_corpus("serialize", ops::serialize);
    assert!(seeds > 0 && corpus > 0);
}

#[test]
fn html_seeds_replay() {
    let seeds = replay("html", ops::html);
    let corpus = replay_corpus("html", ops::html);
    assert!(seeds > 0 && corpus > 0);
}

#[test]
fn xslt_seeds_replay() {
    assert!(replay("xslt", ops::xslt) > 0);
}

#[test]
fn corpus_through_all_two_part_surfaces() {
    let dir = manifest_dir().join("corpus");
    let entries = std::fs::read_dir(&dir).expect("corpus dir");
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.is_file())
        .collect();
    paths.sort();
    let schema = br#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:element name="root" type="xs:anyType"/></xs:schema>"#;
    let rng = br#"<element name="root" xmlns="http://relaxng.org/ns/structure/1.0"><zeroOrMore><text/></zeroOrMore></element>"#;
    let xslt = br#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template match="/"><out/></xsl:template></xsl:stylesheet>"#;
    for path in paths {
        let data = std::fs::read(&path).expect("read corpus seed");
        ops::xpath(&ops::join_two(&data, b"count(//*)"));
        ops::xsd(&ops::join_two(schema, &data));
        ops::relaxng(&ops::join_two(rng, &data));
        ops::xslt(&ops::join_two(xslt, &data));
    }
}

#[test]
fn no_seed_exceeds_the_documented_caps() {
    let root = repo_root().join("fuzz").join("seeds");
    let entries = std::fs::read_dir(&root).expect("fuzz seeds root");
    for entry in entries {
        let dir = entry.expect("seed dir entry").path();
        if !dir.is_dir() {
            continue;
        }
        for path in seed_files(&dir.file_name().unwrap().to_string_lossy()) {
            let size = std::fs::metadata(&path).expect("seed metadata").len() as usize;
            assert!(
                size <= ops::MAX_INPUT,
                "seed {} is {} bytes (cap {})",
                path.display(),
                size,
                ops::MAX_INPUT
            );
        }
    }
}
