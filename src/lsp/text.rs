//! LSP position/offset conversion.
//!
//! LSP positions are zero-based `(line, character)` pairs where
//! `character` counts UTF-16 code units. The moxml document model and
//! its source spans use byte offsets into the UTF-8 source, so the
//! language server converts at every boundary.

/// Converts a byte offset into a zero-based LSP position
/// (`line`, UTF-16 `character`). Offsets past the end of `text` clamp
/// to the end; offsets inside a multi-byte character clamp down to the
/// character boundary.
pub fn position_at(text: &str, byte_offset: usize) -> (u32, u32) {
    let mut offset = byte_offset.min(text.len());
    while offset > 0 && !text.is_char_boundary(offset) {
        offset -= 1;
    }
    let mut line = 0u32;
    let mut character = 0u32;
    for (index, ch) in text.char_indices() {
        if index >= offset {
            break;
        }
        if ch == '\n' {
            line += 1;
            character = 0;
        } else {
            character += ch.len_utf16() as u32;
        }
    }
    (line, character)
}

/// Converts a zero-based LSP position into a byte offset into `text`.
/// Out-of-range lines clamp to the end of the text; out-of-range
/// characters clamp to the end of the line (before its line break).
pub fn offset_at(text: &str, line: u32, character: u32) -> usize {
    let mut current_line = 0u32;
    let mut line_start = 0usize;
    if line > 0 {
        let mut found = false;
        for (index, ch) in text.char_indices() {
            if ch == '\n' {
                current_line += 1;
                if current_line == line {
                    line_start = index + 1;
                    found = true;
                    break;
                }
            }
        }
        if !found {
            return text.len();
        }
    }
    let mut column = 0u32;
    for (index, ch) in text[line_start..].char_indices() {
        if ch == '\n' {
            return line_start + index;
        }
        if column >= character {
            return line_start + index;
        }
        column += ch.len_utf16() as u32;
    }
    text.len()
}

/// Builds the LSP `Position` JSON object for a byte offset.
pub fn position_json(text: &str, byte_offset: usize) -> serde_json::Value {
    let (line, character) = position_at(text, byte_offset);
    serde_json::json!({ "line": line, "character": character })
}

/// Builds the LSP `Range` JSON object for a byte range.
pub fn range_json(text: &str, start: usize, end: usize) -> serde_json::Value {
    let end = end.max(start);
    serde_json::json!({
        "start": position_json(text, start),
        "end": position_json(text, end),
    })
}

/// The LSP range covering the whole document.
pub fn full_range_json(text: &str) -> serde_json::Value {
    let (line, character) = position_at(text, text.len());
    serde_json::json!({
        "start": { "line": 0, "character": 0 },
        "end": { "line": line, "character": character },
    })
}

/// The zero-based line of a byte offset.
pub fn line_at(text: &str, byte_offset: usize) -> u32 {
    position_at(text, byte_offset).0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_ascii_and_multiline_positions() {
        let text = "abc\ndef\n";
        assert_eq!(position_at(text, 0), (0, 0));
        assert_eq!(position_at(text, 3), (0, 3));
        assert_eq!(position_at(text, 4), (1, 0));
        assert_eq!(position_at(text, 7), (1, 3));
        assert_eq!(position_at(text, 8), (2, 0));
        assert_eq!(position_at(text, 999), (2, 0));

        assert_eq!(offset_at(text, 0, 0), 0);
        assert_eq!(offset_at(text, 0, 2), 2);
        assert_eq!(offset_at(text, 1, 1), 5);
        assert_eq!(offset_at(text, 0, 99), 3);
        assert_eq!(offset_at(text, 5, 0), text.len());
    }

    #[test]
    fn counts_utf16_code_units() {
        // "é" is one UTF-16 unit, one byte pair; "😀" is two units.
        let text = "é😀x";
        assert_eq!(position_at(text, 0), (0, 0));
        assert_eq!(position_at(text, 2), (0, 1));
        assert_eq!(position_at(text, 6), (0, 3));
        assert_eq!(position_at(text, 7), (0, 4));
        assert_eq!(offset_at(text, 0, 3), 6);
        assert_eq!(offset_at(text, 0, 4), 7);
        // Mid-character offsets clamp down to the boundary.
        assert_eq!(position_at(text, 3), (0, 1));
    }
}
