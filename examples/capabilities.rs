//! Print the runtime capability report as JSON (moxml-ruby#965).
//!
//! The model's 24 capability keys and this build's served booleans, in
//! report order, plus the crate version. This is the probe used by
//! moxml-testsuite's `tools/capability_matrix.rb` to generate the
//! cross-runtime capability matrix from the runtimes themselves.
//!
//! Usage:
//!   cargo run --quiet --example capabilities

use moxml::capabilities::capabilities;
use serde_json::{Map, Value};

fn main() {
    let mut report = Map::new();
    for (key, served) in capabilities() {
        report.insert(key.to_string(), Value::Bool(served));
    }
    let output = serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "capabilities": report,
    });
    println!(
        "{}",
        serde_json::to_string(&output).expect("capability report serializes")
    );
}
