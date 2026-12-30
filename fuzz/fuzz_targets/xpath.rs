#![no_main]

//! Fuzz target: XPath 1.0 compilation and evaluation over a parsed
//! document. The input is split in half — the first part must parse as
//! XML, the second is the expression — so the compiler sees arbitrary
//! expressions against a real tree.

use libfuzzer_sys::fuzz_target;
use moxml::document::Document;

const MAX_EXPR: usize = 4096;

fuzz_target!(|data: &[u8]| {
    let split = data.len() / 2;
    let (xml, expr) = data.split_at(split);
    if expr.len() > MAX_EXPR {
        return;
    }
    let Ok(expression) = std::str::from_utf8(expr) else {
        return;
    };
    let Ok(doc) = Document::parse(xml) else {
        return;
    };
    let _ = doc.xpath(expression);
});
