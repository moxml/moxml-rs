#![no_main]

//! Fuzz target: XSLT stylesheet compilation and transformation (input
//! = 2-byte big-endian stylesheet length + stylesheet + document) —
//! see `moxml_differential::ops::xslt`.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    moxml_differential::ops::xslt(data);
});
