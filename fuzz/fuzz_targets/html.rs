#![no_main]

//! Fuzz target: the HTML5 face — WHATWG and HTML4 parse lanes, HTML
//! and XHTML serialization, and fragment parsing with context elements
//! — see `moxml_differential::ops::html`.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    moxml_differential::ops::html(data);
});
