#![no_main]

//! Fuzz target: XPath 1.0 evaluation and the XPath 2.0 function
//! detector over a parsed document (input = 2-byte big-endian
//! expression length + XML + expression), namespaced and variable-bound
//! forms, and prepared evaluation — see
//! `moxml_differential::ops::xpath`.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    moxml_differential::ops::xpath(data);
});
