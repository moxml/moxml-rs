#![no_main]

//! Fuzz target: RELAX NG schema compilation and validation (input =
//! 2-byte big-endian schema length + schema + document) — see
//! `moxml_differential::ops::relaxng`.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    moxml_differential::ops::relaxng(data);
});
