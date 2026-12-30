#![no_main]

//! Fuzz target: strict parsing (default safe policy and DOCTYPE
//! internal-subset policy), recover mode (`strict: false`, diagnostics
//! and fallback), entity modes (expand / keep / disabled), Ox
//! text-reference recovery and attribute-whitespace options, and the
//! leptris engine — see `moxml_differential::ops::parse`.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    moxml_differential::ops::parse(data);
});
