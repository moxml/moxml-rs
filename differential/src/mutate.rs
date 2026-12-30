//! Deterministic seeded mutations of the differential corpus.
//!
//! Mirrors leptris's libxml2 differential harness
//! (`mutate_once` / `make_mutant` in
//! `leptris/test/differential/libxml2/diff_libxml2.cpp`): a SplitMix64
//! PRNG keyed by `--seed`, the document index and the mutant index, and
//! eight byte-level operators (byte replace, token insert, range
//! delete, range duplicate, truncate, range replace with token, byte
//! insert, byte swap). 1–4 operators apply per mutant. The sequence is
//! identical on every platform and run.

const TOKENS: &[&[u8]] = &[
    b"<",
    b">",
    b"&",
    b"\"",
    b"'",
    b"/",
    b"?",
    b"!",
    b"[",
    b"]",
    b"-",
    b":",
    b"=",
    b" ",
    b"\n",
    b"\t",
    b"<a>",
    b"</a>",
    b"<a/>",
    b"<a b='1'>",
    b"</b>",
    b"<![CDATA[",
    b"]]>",
    b"<!--",
    b"-->",
    b"<?pi ",
    b"?>",
    b"<?xml version='1.0'?>",
    b"&amp;",
    b"&lt;",
    b"&foo;",
    b"&#65;",
    b"&#x41;",
    b"<!DOCTYPE r [<!ENTITY e 'v'>]>",
    b"<!ENTITY e 'v'>",
    b"<!ELEMENT r ANY>",
    b"xmlns:p='urn:x'",
    b"xmlns:p=\"\"",
    b"xmlns='urn:d'",
    b"<p:a>",
    b"</p:a>",
    b"<!ATTLIST r a CDATA 'd'>",
    b"<r>",
    b"</r>",
    b"text",
    b"&e;",
    b"<!DOCTYPE r>",
    b"<?xml ",
    b"-->",
    b"--",
    b"&#0;",
    b"<![CDATA[",
];

const BYTE_ALPHABET: &[u8] = b"<>&\"'/?![]-:= \n\tabcxyzABC0129&;.#_";

const GOLDEN: u64 = 0x9E37_79B9_7F4A_7C15;

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(if seed == 0 { GOLDEN } else { seed })
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(GOLDEN);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
}

fn mix64(mut x: u64) -> u64 {
    x = x.wrapping_add(GOLDEN);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Deterministic mutant `mutant_index` of `base` for document
/// `doc_index` under `seed`.
pub fn make_mutant(
    base: &[u8],
    seed: u64,
    doc_index: usize,
    mutant_index: usize,
    max_input: usize,
) -> Vec<u8> {
    let mut rng = Rng::new(
        mix64(seed)
            ^ mix64((doc_index as u64).wrapping_mul(GOLDEN).wrapping_add(1))
            ^ mix64(
                (mutant_index as u64)
                    .wrapping_mul(0xD1B5_4A32_D192_ED03)
                    .wrapping_add(7),
            ),
    );
    let mut current = base.to_vec();
    let count = 1 + rng.below(4);
    for _ in 0..count {
        current = mutate_once(&current, &mut rng, max_input);
    }
    current
}

fn mutate_once(input: &[u8], rng: &mut Rng, max_input: usize) -> Vec<u8> {
    let mut out = input.to_vec();
    if out.is_empty() {
        return b"<r/>".to_vec();
    }
    match rng.below(8) {
        0 => {
            let pos = rng.below(out.len());
            out[pos] = BYTE_ALPHABET[rng.below(BYTE_ALPHABET.len())];
        }
        1 => {
            let token = TOKENS[rng.below(TOKENS.len())];
            let pos = rng.below(out.len() + 1);
            out.splice(pos..pos, token.iter().copied());
        }
        2 => {
            let pos = rng.below(out.len());
            let mut count = 1 + rng.below(16);
            if pos + count > out.len() {
                count = out.len() - pos;
            }
            out.drain(pos..pos + count);
        }
        3 => {
            let pos = rng.below(out.len());
            let mut count = 1 + rng.below(32);
            if pos + count > out.len() {
                count = out.len() - pos;
            }
            let chunk: Vec<u8> = out[pos..pos + count].to_vec();
            let insert_at = rng.below(out.len() + 1);
            out.splice(insert_at..insert_at, chunk);
        }
        4 => {
            if out.len() > 1 {
                let len = 1 + rng.below(out.len() - 1);
                out.truncate(len);
            }
        }
        5 => {
            let pos = rng.below(out.len());
            let mut count = 1 + rng.below(24);
            if pos + count > out.len() {
                count = out.len() - pos;
            }
            let token = TOKENS[rng.below(TOKENS.len())];
            out.splice(pos..pos + count, token.iter().copied());
        }
        6 => {
            let pos = rng.below(out.len() + 1);
            let byte = BYTE_ALPHABET[rng.below(BYTE_ALPHABET.len())];
            out.insert(pos, byte);
        }
        _ => {
            if out.len() >= 2 {
                let a = rng.below(out.len());
                let b = rng.below(out.len());
                out.swap(a, b);
            }
        }
    }
    if out.len() > max_input {
        out.truncate(max_input);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_across_calls() {
        let base = b"<root xmlns:p=\"urn:p\"><p:a x=\"1\">text</p:a></root>";
        let first = make_mutant(base, 1, 3, 2, 4096);
        let second = make_mutant(base, 1, 3, 2, 4096);
        assert_eq!(first, second);
    }

    #[test]
    fn seeded_sequences_differ() {
        let base = b"<root><a/></root>";
        let a = make_mutant(base, 1, 0, 0, 4096);
        let b = make_mutant(base, 2, 0, 0, 4096);
        assert_ne!(a, b);
    }

    #[test]
    fn respects_max_input() {
        let base = vec![b'a'; 4096];
        let mutant = make_mutant(&base, 7, 1, 1, 128);
        assert!(mutant.len() <= 128);
    }

    #[test]
    fn empty_input_still_yields_a_mutant() {
        let mutant = make_mutant(b"", 1, 0, 0, 4096);
        assert!(!mutant.is_empty());
        assert!(mutant.len() <= 4096);
    }
}
