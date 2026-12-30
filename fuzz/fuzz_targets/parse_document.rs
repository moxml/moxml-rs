#![no_main]

//! Fuzz target: the document parser under the default policy and under
//! an allowed-DOCTYPE policy (entity resolver, expansion budget and
//! depth limit included). Inputs are capped so a single execution stays
//! cheap and the policy bounds remain the thing under test.

use libfuzzer_sys::fuzz_target;
use moxml::document::{Document, ParserPolicy};

const MAX_INPUT: usize = 256 * 1024;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    // Safe default profile: DOCTYPE rejected, 1 MiB expansion cap,
    // 256 nesting levels.
    let _ = Document::parse(data);
    // DOCTYPE allowed (internal subset only): exercise the entity
    // resolver and the expansion budget, still bounded by the same cap.
    let allow_doctype = ParserPolicy {
        allow_doctype: true,
        ..ParserPolicy::default()
    };
    let _ = Document::parse_with(data, &allow_doctype);
});
