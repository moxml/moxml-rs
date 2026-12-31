//! Byte-oriented HTML encoding sniffing and decoding (WHATWG HTML
//! §13.2.3.2 "Determining the character encoding").
//!
//! Mirrors the Ruby `Moxml::HtmlEncoding` (moxml-ruby#988). The model's
//! `parse_html` face takes decoded strings; this module selects an
//! encoding before decoding for callers holding response/body bytes.
//!
//! Precedence: BOM > transport (HTTP Content-Type) > first 1024 bytes
//! meta prescan > default Windows-1252. UTF-16 declarations in meta
//! fall back to UTF-8 (the HTML prescan rule) while a real UTF-16 BOM
//! is honoured.

/// Default HTML encoding (WHATWG Encoding Standard).
pub const DEFAULT: &str = "windows-1252";
/// Maximum number of bytes inspected by the meta prescan.
pub const PRESCAN_LIMIT: usize = 1024;

const SPACE_BYTES: [u8; 5] = [0x09, 0x0A, 0x0C, 0x0D, 0x20];
const SPACE_ANGLE_BYTES: [u8; 7] = [0x09, 0x0A, 0x0C, 0x0D, 0x20, 0x3C, 0x3E];
const TAG_END_BYTES: [u8; 2] = [0x2F, 0x3E];

/// Error returned by [`decode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HtmlEncodingError {
    /// The resolved canonical encoding has no available decoder.
    UnsupportedEncoding(String),
    /// The decoder reported invalid byte sequences.
    InvalidBytes(String),
}

impl std::fmt::Display for HtmlEncodingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HtmlEncodingError::UnsupportedEncoding(label) => {
                write!(f, "unsupported HTML encoding {label:?}")
            }
            HtmlEncodingError::InvalidBytes(label) => {
                write!(f, "invalid {label} byte sequence")
            }
        }
    }
}

impl std::error::Error for HtmlEncodingError {}

/// WHATWG label lookup; returns the canonical encoding name or `None`.
pub fn lookup(label: &str) -> Option<&'static str> {
    let text = label.trim().to_ascii_lowercase();
    if text.is_empty() {
        return None;
    }
    Some(match text.as_str() {
        "utf-8" | "utf8" | "unicode-1-1-utf-8" | "unicode11utf8" | "unicode20utf8"
        | "x-unicode20utf8" => "utf-8",
        "windows-1252" | "ansi_x3.4-1968" | "ascii" | "cp1252" | "cp819" | "csisolatin1"
        | "ibm819" | "iso-8859-1" | "iso-ir-100" | "iso8859-1" | "iso88591" | "iso_8859-1"
        | "iso_8859-1:1987" | "l1" | "latin1" | "us-ascii" | "x-cp1252" => "windows-1252",
        "iso-8859-2" | "csisolatin2" | "iso-ir-101" | "iso8859-2" | "iso88592" | "iso_8859-2"
        | "iso_8859-2:1987" | "l2" | "latin2" => "iso-8859-2",
        "euc-jp" | "cseucpkdfmtjapanese" | "x-euc-jp" => "euc-jp",
        "utf-16" | "utf-16le" | "unicode" | "ucs-2" | "csunicode" | "iso-10646-ucs-2"
        | "unicodefeff" => "utf-16le",
        "utf-16be" | "unicodefffe" => "utf-16be",
        _ => return None,
    })
}

/// Returns the WHATWG canonical encoding name for `bytes`.
pub fn sniff(bytes: &[u8], transport_encoding: Option<&str>) -> &'static str {
    if let Some(bom) = sniff_bom(bytes) {
        return bom;
    }
    if let Some(label) = transport_encoding {
        if let Some(transport) = lookup(label) {
            return transport;
        }
    }
    let head = &bytes[..bytes.len().min(PRESCAN_LIMIT)];
    if let Some(meta) = prescan(head) {
        return meta;
    }
    DEFAULT
}

/// Decodes `bytes` to a UTF-8 `String`, stripping a matching BOM.
pub fn decode(bytes: &[u8], transport_encoding: Option<&str>) -> Result<String, HtmlEncodingError> {
    let label = sniff(bytes, transport_encoding);
    let data = strip_bom(bytes, label);
    let encoding = match label {
        "utf-8" => encoding_rs::UTF_8,
        "windows-1252" => encoding_rs::WINDOWS_1252,
        "iso-8859-2" => encoding_rs::ISO_8859_2,
        "euc-jp" => encoding_rs::EUC_JP,
        "utf-16le" => encoding_rs::UTF_16LE,
        "utf-16be" => encoding_rs::UTF_16BE,
        "shift_jis" => encoding_rs::SHIFT_JIS,
        "iso-2022-jp" => encoding_rs::ISO_2022_JP,
        "gbk" => encoding_rs::GBK,
        "big5" => encoding_rs::BIG5,
        other => return Err(HtmlEncodingError::UnsupportedEncoding(other.to_string())),
    };
    let (text, had_errors) = encoding.decode_without_bom_handling(data);
    if had_errors {
        return Err(HtmlEncodingError::InvalidBytes(label.to_string()));
    }
    Ok(text.into_owned())
}

fn sniff_bom(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        Some("utf-8")
    } else if bytes.starts_with(&[0xFF, 0xFE]) {
        Some("utf-16le")
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        Some("utf-16be")
    } else {
        None
    }
}

fn strip_bom<'a>(bytes: &'a [u8], label: &str) -> &'a [u8] {
    match label {
        "utf-8" if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) => &bytes[3..],
        "utf-16le" if bytes.starts_with(&[0xFF, 0xFE]) => &bytes[2..],
        "utf-16be" if bytes.starts_with(&[0xFE, 0xFF]) => &bytes[2..],
        _ => bytes,
    }
}

/// Port of the WHATWG HTML meta prescan (html5lib `EncodingParser`).
pub fn prescan(bytes: &[u8]) -> Option<&'static str> {
    EncodingScanner::new(bytes).scan()
}

struct EncodingScanner {
    data: Vec<u8>,
    encoding: Option<&'static str>,
}

struct AttrRead {
    name: Vec<u8>,
    value: Vec<u8>,
    next: usize,
}

impl EncodingScanner {
    fn new(bytes: &[u8]) -> Self {
        let mut data = bytes.to_vec();
        data.make_ascii_lowercase();
        EncodingScanner {
            data,
            encoding: None,
        }
    }

    fn scan(&mut self) -> Option<&'static str> {
        if find_subslice(&self.data, b"<meta").is_none() {
            return None;
        }
        let mut pos = 0usize;
        while let Some(rel) = find_byte(&self.data[pos..], b'<') {
            let idx = pos + rel;
            if self.data[idx..].starts_with(b"<!--") {
                let Some(close) = find_subslice(&self.data[idx + 4..], b"-->") else {
                    return self.encoding;
                };
                pos = idx + 4 + close + 3;
            } else if self.data[idx..].starts_with(b"<meta") && self.meta_followed_by_space(idx + 5)
            {
                let (result, after) = self.handle_meta(idx + 5);
                if let Some(codec) = result {
                    return Some(codec);
                }
                pos = if after > idx { after } else { idx + 5 };
            } else if self.data[idx..].starts_with(b"</") {
                pos = self.handle_possible_end_tag(idx + 2);
            } else if self.data[idx..].starts_with(b"<!") || self.data[idx..].starts_with(b"<?") {
                let Some(close) = find_byte(&self.data[idx + 2..], b'>') else {
                    return self.encoding;
                };
                pos = idx + 2 + close + 1;
            } else {
                pos = self.handle_possible_tag(idx + 1);
            }
            if pos > self.data.len() {
                break;
            }
        }
        self.encoding
    }

    fn meta_followed_by_space(&self, pos: usize) -> bool {
        pos < self.data.len() && SPACE_BYTES.contains(&self.data[pos])
    }

    fn handle_possible_end_tag(&mut self, pos: usize) -> usize {
        let byte = self.data.get(pos).copied();
        match byte {
            Some(b) if is_ascii_letter(b) => self.handle_possible_tag(pos),
            _ => match find_byte(&self.data[pos.min(self.data.len())..], b'>') {
                Some(rel) => pos + rel + 1,
                None => self.data.len(),
            },
        }
    }

    fn handle_possible_tag(&mut self, pos: usize) -> usize {
        let byte = self.data.get(pos).copied();
        if let Some(b) = byte {
            if !is_ascii_letter(b) {
                return pos;
            }
        }
        let mut p = pos;
        while p < self.data.len() && !SPACE_ANGLE_BYTES.contains(&self.data[p]) {
            p += 1;
        }
        if p >= self.data.len() {
            return p;
        }
        let b = self.data[p];
        if b == b'<' {
            return p;
        }
        if b == b'>' {
            return p + 1;
        }
        loop {
            match self.read_attribute(p) {
                Some(attr) => p = attr.next,
                None => break,
            }
        }
        p
    }

    fn handle_meta(&mut self, pos: usize) -> (Option<&'static str>, usize) {
        let mut has_pragma = false;
        let mut pending: Option<&'static str> = None;
        let mut p = pos;
        loop {
            let Some(attr) = self.read_attribute(p) else {
                return (None, p);
            };
            p = attr.next;
            match attr.name.as_slice() {
                b"http-equiv" => {
                    has_pragma = attr.value == b"content-type";
                    if has_pragma {
                        if let Some(codec) = pending {
                            self.encoding = Some(codec);
                            return (Some(codec), p);
                        }
                    }
                }
                b"charset" => {
                    if let Some(mut codec) = lookup_bytes(&attr.value) {
                        if codec == "utf-16le" || codec == "utf-16be" {
                            codec = "utf-8";
                        }
                        self.encoding = Some(codec);
                        return (Some(codec), p);
                    }
                }
                b"content" => {
                    if let Some(tentative) = parse_content_attr(&attr.value) {
                        if let Some(mut codec) = lookup_bytes(tentative) {
                            if codec == "utf-16le" || codec == "utf-16be" {
                                codec = "utf-8";
                            }
                            if has_pragma {
                                self.encoding = Some(codec);
                                return (Some(codec), p);
                            }
                            pending = Some(codec);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn read_attribute(&self, pos: usize) -> Option<AttrRead> {
        let mut p = pos;
        while p < self.data.len() && (SPACE_BYTES.contains(&self.data[p]) || self.data[p] == b'/') {
            p += 1;
        }
        if p >= self.data.len() {
            return None;
        }
        if self.data[p] == b'>' {
            return None;
        }

        let mut name = Vec::new();
        while p < self.data.len() {
            let b = self.data[p];
            if b == b'=' || SPACE_BYTES.contains(&b) {
                break;
            }
            if TAG_END_BYTES.contains(&b) {
                return Some(AttrRead {
                    name,
                    value: Vec::new(),
                    next: p,
                });
            }
            name.push(b);
            p += 1;
        }
        if p >= self.data.len() {
            return None;
        }
        if self.data[p] == b'>' {
            return Some(AttrRead {
                name,
                value: Vec::new(),
                next: p,
            });
        }
        while p < self.data.len() && SPACE_BYTES.contains(&self.data[p]) {
            p += 1;
        }
        if p >= self.data.len() {
            return Some(AttrRead {
                name,
                value: Vec::new(),
                next: p,
            });
        }
        if self.data[p] != b'=' {
            return Some(AttrRead {
                name,
                value: Vec::new(),
                next: p,
            });
        }
        p += 1;
        while p < self.data.len() && SPACE_BYTES.contains(&self.data[p]) {
            p += 1;
        }
        if p >= self.data.len() {
            return None;
        }
        let b = self.data[p];
        if b == b'>' {
            return Some(AttrRead {
                name,
                value: Vec::new(),
                next: p,
            });
        }
        let mut value = Vec::new();
        if b == b'\'' || b == b'"' {
            let quote = b;
            p += 1;
            while p < self.data.len() {
                let c = self.data[p];
                if c == quote {
                    return Some(AttrRead {
                        name,
                        value,
                        next: p + 1,
                    });
                }
                value.push(c);
                p += 1;
            }
            return None;
        }
        while p < self.data.len() {
            let c = self.data[p];
            if SPACE_ANGLE_BYTES.contains(&c) {
                break;
            }
            value.push(c);
            p += 1;
        }
        if p >= self.data.len() {
            return None;
        }
        Some(AttrRead {
            name,
            value,
            next: p,
        })
    }
}

fn lookup_bytes(value: &[u8]) -> Option<&'static str> {
    let text = std::str::from_utf8(value).ok()?;
    lookup(text)
}

fn parse_content_attr(value: &[u8]) -> Option<&[u8]> {
    let idx = find_subslice(value, b"charset")?;
    let mut p = idx + 7;
    while p < value.len() && SPACE_BYTES.contains(&value[p]) {
        p += 1;
    }
    if value.get(p) != Some(&b'=') {
        return None;
    }
    p += 1;
    while p < value.len() && SPACE_BYTES.contains(&value[p]) {
        p += 1;
    }
    if p >= value.len() {
        return None;
    }
    let b = value[p];
    if b == b'"' || b == b'\'' {
        let quote = b;
        p += 1;
        let close = value[p..].iter().position(|&c| c == quote)? + p;
        Some(&value[p..close])
    } else {
        let start = p;
        p += 1;
        while p < value.len() && !SPACE_BYTES.contains(&value[p]) {
            p += 1;
        }
        Some(&value[start..p])
    }
}

fn is_ascii_letter(b: u8) -> bool {
    b.is_ascii_alphabetic()
}

fn find_byte(haystack: &[u8], needle: u8) -> Option<usize> {
    haystack.iter().position(|&b| b == needle)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffs_boms_before_transport_or_meta() {
        assert_eq!(
            sniff(b"\xEF\xBB\xBF<meta charset='iso8859-2'>", None),
            "utf-8"
        );
        assert_eq!(sniff(b"\xFF\xFE<\x00", None), "utf-16le");
        assert_eq!(sniff(b"\xFE\xFF\x00<", None), "utf-16be");
    }

    #[test]
    fn honours_transport_over_meta_and_defaults_to_windows_1252() {
        assert_eq!(
            sniff(b"<meta charset='utf-8'>", Some("iso-8859-2")),
            "iso-8859-2"
        );
        assert_eq!(sniff(b"<p>no meta</p>", None), "windows-1252");
    }

    #[test]
    fn prescans_meta_charset_and_http_equiv() {
        assert_eq!(sniff(b"<meta charset=\"iso8859-2\">", None), "iso-8859-2");
        assert_eq!(sniff(b"<meta charset=iso8859-2>", None), "iso-8859-2");
        assert_eq!(
            sniff(
                b"<meta http-equiv=\"Content-Type\" content=\"text/html; charset=euc-jp\">",
                None
            ),
            "euc-jp"
        );
        assert_eq!(
            sniff(
                b"<meta charset=\"utf-8\"><meta charset=\"iso-8859-2\">",
                None
            ),
            "utf-8"
        );
    }

    #[test]
    fn maps_utf16_meta_labels_to_utf8_and_unknown_to_default() {
        assert_eq!(sniff(b"<meta charset=\"UTF-16\">", None), "utf-8");
        assert_eq!(sniff(b"<meta charset=\"UTF-16BE\">", None), "utf-8");
        assert_eq!(sniff(b"<meta charset=\"bogus\">", None), "windows-1252");
    }

    #[test]
    fn skips_comments_and_observes_prescan_limit() {
        assert_eq!(
            sniff(
                b"<!-- <meta charset=\"iso8859-2\"> --><meta charset=\"euc-jp\">",
                None
            ),
            "euc-jp"
        );
        let mut late = b"<!-- ".to_vec();
        late.extend(std::iter::repeat(b'x').take(1100));
        late.extend_from_slice(b" --><meta charset=\"iso8859-2\">");
        assert_eq!(sniff(&late, None), "windows-1252");
    }

    #[test]
    fn decodes_bytes_and_strips_matching_bom() {
        assert_eq!(decode(b"\xEF\xBB\xBFcaf\xC3\xA9", None).unwrap(), "café");
        assert_eq!(
            decode(b"<p>\x93hi\x94</p>", None).unwrap(),
            "<p>\u{201c}hi\u{201d}</p>"
        );
    }
}
