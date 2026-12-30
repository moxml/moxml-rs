#![no_main]

//! Fuzz target: XML serialization (options, subtrees, fragments,
//! round-trips) and the XML emitter helpers — see
//! `moxml_differential::ops::serialize`.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    moxml_differential::ops::serialize(data);
});
