#![no_main]

//! Fuzz target: Inclusive C14N serialization and the canonical SHA-256
//! digest over parser-accepted documents (the reference reader is the
//! front door, so only well-formed XML reaches the serializer).

use libfuzzer_sys::fuzz_target;
use moxml::c14n::{canonical_digest_xml, canonicalize_xml, CanonicalizeOptions};

const MAX_INPUT: usize = 256 * 1024;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    let plain = CanonicalizeOptions::default();
    let _ = canonicalize_xml(data, &plain);
    let _ = canonical_digest_xml(data, &plain);
    let comments = CanonicalizeOptions::with_comments();
    let _ = canonicalize_xml(data, &comments);
});
