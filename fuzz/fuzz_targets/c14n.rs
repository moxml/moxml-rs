#![no_main]

//! Fuzz target: inclusive C14N 1.0 and 1.1, exclusive C14N 1.0 (with
//! and without comments), the canonical SHA-256 digest, node and
//! XPath-subset canonicalization — see `moxml_differential::ops::c14n`.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    moxml_differential::ops::c14n(data);
});
