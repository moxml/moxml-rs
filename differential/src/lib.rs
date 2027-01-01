//! Differential oracle harness for moxml (moxml/moxml-ruby#925).
//!
//! Mirrors leptris's libxml2 differential harness
//! (`leptris/test/differential/libxml2`): the same inputs run through
//! moxml and the oracle engines (libxml2 through lxml, expat through
//! pyexpat), and every divergence is bucketed against a dispositions
//! file. An unexplained divergence fails the run.
//!
//! * [`ops`] holds the per-surface fuzz operations shared with the
//!   `cargo-fuzz` targets in `../fuzz` and replayed by the regression
//!   tests.
//! * [`oracle`] drives the persistent Python oracle bridges in
//!   `oracles/` (line-delimited JSON over stdin/stdout).
//! * [`dispositions`] loads and matches `dispositions.tsv`.
//! * [`mutate`] produces deterministic seeded mutations of the corpus.
//! * [`dump`] and [`normalize`] render moxml's recover-mode tree and
//!   XPath results in the oracle's normalized shapes.
//! * [`harness`] runs the strict / recover / c14n / xpath stages.

pub mod dispositions;
pub mod dump;
pub mod engine_swap;
pub mod harness;
pub mod mutate;
pub mod normalize;
pub mod ops;
pub mod oracle;

/// Lowercase hex encoding used across the oracle protocol.
pub fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

/// Lowercase hex decoding; `None` on malformed input.
pub fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() & 1 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut index = 0;
    while index < bytes.len() {
        let hi = (bytes[index] as char).to_digit(16)?;
        let lo = (bytes[index + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
        index += 2;
    }
    Some(out)
}

/// JSON string escaping matching Python's
/// `json.dumps(s, ensure_ascii=False)` for the characters XML can carry,
/// so tree dumps produced on the two sides compare byte-for-byte.
pub(crate) fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A short stable key fragment derived from an error message.
pub(crate) fn slug(text: &str) -> String {
    let mut out = String::new();
    let mut last_dash = true;
    for c in text.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= 48 {
            break;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        out.push_str("unnamed");
    }
    out
}
