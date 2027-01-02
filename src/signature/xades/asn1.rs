//! Minimal ASN.1 DER reader/encoder for X.509 certificates, CMS
//! `SignedData` and RFC 3161 `TSTInfo`.
//!
//! Only definite-length, low-tag-number DER is needed by the XAdES
//! timestamp and certificate checks. Malformed input is rejected with a
//! descriptive error string.

/// One DER tag-length-value triple.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Tlv<'a> {
    pub tag: u8,
    /// The complete TLV (tag + length + value).
    pub full: &'a [u8],
    /// The value octets.
    pub value: &'a [u8],
}

/// A cursor over a concatenation of DER values.
#[derive(Debug, Clone)]
pub(crate) struct Der<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> Der<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Der<'a> {
        Der { data, offset: 0 }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.offset >= self.data.len()
    }

    pub(crate) fn peek_tag(&self) -> Option<u8> {
        self.data.get(self.offset).copied()
    }

    /// Reads the next TLV, or `None` at the end of input.
    pub(crate) fn next(&mut self) -> Result<Option<Tlv<'a>>, String> {
        if self.is_empty() {
            return Ok(None);
        }
        let start = self.offset;
        let tag = *self.data.get(start).ok_or("truncated DER tag")?;
        if tag & 0x1f == 0x1f {
            return Err("high-tag-number DER form is not supported".into());
        }
        let mut pos = start + 1;
        let first = *self.data.get(pos).ok_or("truncated DER length")?;
        pos += 1;
        let len = if first & 0x80 == 0 {
            first as usize
        } else {
            let count = (first & 0x7f) as usize;
            if count == 0 || count > 4 {
                return Err("unsupported DER length encoding".into());
            }
            let mut len = 0usize;
            for _ in 0..count {
                let byte = *self.data.get(pos).ok_or("truncated DER length")?;
                pos += 1;
                len = (len << 8) | byte as usize;
            }
            len
        };
        let end = pos.checked_add(len).ok_or("DER length overflow")?;
        if end > self.data.len() {
            return Err("DER value extends past the end of the input".into());
        }
        self.offset = end;
        Ok(Some(Tlv {
            tag,
            full: &self.data[start..end],
            value: &self.data[pos..end],
        }))
    }

    /// Reads the next TLV and requires `tag`.
    pub(crate) fn expect(&mut self, tag: u8) -> Result<Tlv<'a>, String> {
        match self.next()? {
            Some(tlv) if tlv.tag == tag => Ok(tlv),
            Some(tlv) => Err(format!(
                "expected DER tag 0x{tag:02x}, found 0x{:02x}",
                tlv.tag
            )),
            None => Err(format!("missing DER element with tag 0x{tag:02x}")),
        }
    }

    /// Requires the input to be fully consumed.
    pub(crate) fn finish(self) -> Result<(), String> {
        if self.is_empty() {
            Ok(())
        } else {
            Err("unexpected trailing DER data".into())
        }
    }
}

impl<'a> Tlv<'a> {
    pub(crate) fn children(&self) -> Der<'a> {
        Der::new(self.value)
    }

    pub(crate) fn as_oid(&self) -> Result<String, String> {
        if self.tag != 0x06 {
            return Err(format!(
                "expected OBJECT IDENTIFIER (0x06), found 0x{:02x}",
                self.tag
            ));
        }
        oid_string(self.value)
    }

    /// Integer magnitude: DER INTEGER content without leading zero
    /// padding. Negative integers are rejected.
    pub(crate) fn as_unsigned_integer(&self) -> Result<Vec<u8>, String> {
        if self.tag != 0x02 {
            return Err(format!("expected INTEGER (0x02), found 0x{:02x}", self.tag));
        }
        if self.value.is_empty() {
            return Err("empty INTEGER".into());
        }
        if self.value[0] & 0x80 != 0 {
            return Err("negative INTEGER is not allowed".into());
        }
        let mut bytes = self.value;
        while bytes.len() > 1 && bytes[0] == 0 {
            bytes = &bytes[1..];
        }
        if bytes == [0] {
            return Ok(Vec::new());
        }
        Ok(bytes.to_vec())
    }

    /// Parses a non-negative INTEGER that must fit in an `i64`.
    pub(crate) fn as_unsigned_i64(&self) -> Result<i64, String> {
        let magnitude = self.as_unsigned_integer()?;
        if magnitude.len() > 8 {
            return Err("INTEGER is too large".into());
        }
        let mut value: u64 = 0;
        for byte in magnitude {
            value = (value << 8) | u64::from(byte);
        }
        i64::try_from(value).map_err(|_| "INTEGER is too large".into())
    }

    /// Parses UTCTime (0x17) or GeneralizedTime (0x18) into an ISO 8601
    /// UTC string `YYYY-MM-DDThh:mm:ssZ`.
    pub(crate) fn as_time(&self) -> Result<String, String> {
        if self.tag != 0x17 && self.tag != 0x18 {
            return Err(format!(
                "expected UTCTime/GeneralizedTime, found 0x{:02x}",
                self.tag
            ));
        }
        let text = std::str::from_utf8(self.value).map_err(|_| "time is not ASCII")?;
        let (year, rest) = if self.tag == 0x17 {
            if text.len() < 13 || !text.ends_with('Z') {
                return Err("malformed UTCTime".into());
            }
            let yy: u32 = parse_field(&text[0..2])?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &text[2..])
        } else {
            if text.len() < 15 || !text.ends_with('Z') {
                return Err("malformed GeneralizedTime".into());
            }
            let yyyy: u32 = parse_field(&text[0..4])?;
            (yyyy, &text[4..])
        };
        let month = parse_field(&rest[0..2])?;
        let day = parse_field(&rest[2..4])?;
        let hour = parse_field(&rest[4..6])?;
        let minute = parse_field(&rest[6..8])?;
        let second = parse_field(&rest[8..10])?;
        if !(1..=12).contains(&month)
            || !(1..=31).contains(&day)
            || hour > 23
            || minute > 59
            || second > 60
        {
            return Err("time field out of range".into());
        }
        Ok(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
        ))
    }
}

fn parse_field(text: &str) -> Result<u32, String> {
    text.parse::<u32>()
        .map_err(|_| format!("invalid numeric time field {text:?}"))
}

/// Decodes DER OBJECT IDENTIFIER content octets into dotted form.
pub(crate) fn oid_string(bytes: &[u8]) -> Result<String, String> {
    if bytes.is_empty() {
        return Err("empty OBJECT IDENTIFIER".into());
    }
    let mut components: Vec<u64> = Vec::new();
    let mut value: u128 = 0;
    let mut first = true;
    for (index, &byte) in bytes.iter().enumerate() {
        value = (value << 7) | u128::from(byte & 0x7f);
        if value > u128::from(u64::MAX) {
            return Err("OBJECT IDENTIFIER component overflow".into());
        }
        if byte & 0x80 == 0 {
            if first {
                let (root, second) = if value < 40 {
                    (0, value)
                } else if value < 80 {
                    (1, value - 40)
                } else {
                    (2, value - 80)
                };
                components.push(root);
                components.push(u64::try_from(second).map_err(|_| "OID overflow")?);
                first = false;
            } else {
                components.push(value as u64);
            }
            value = 0;
        } else if index + 1 == bytes.len() {
            return Err("truncated OBJECT IDENTIFIER component".into());
        }
    }
    if first {
        return Err("incomplete OBJECT IDENTIFIER".into());
    }
    Ok(components
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join("."))
}

/// Encodes a DER length.
pub(crate) fn encode_length(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else {
        let mut bytes = Vec::new();
        let mut value = len;
        while value > 0 {
            bytes.push((value & 0xff) as u8);
            value >>= 8;
        }
        bytes.reverse();
        let mut out = vec![0x80 | bytes.len() as u8];
        out.extend_from_slice(&bytes);
        out
    }
}

/// Encodes one TLV with the given tag.
pub(crate) fn encode_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&encode_length(value.len()));
    out.extend_from_slice(value);
    out
}

/// Encodes a DER SEQUENCE over pre-encoded children.
pub(crate) fn encode_sequence(parts: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for part in parts {
        body.extend_from_slice(part);
    }
    encode_tlv(0x30, &body)
}
