#![no_main]

//! Fuzz target: XSD schema compilation and validation (input = 2-byte
//! big-endian schema length + schema + document) — see
//! `moxml_differential::ops::xsd`.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    moxml_differential::ops::xsd(data);
});
