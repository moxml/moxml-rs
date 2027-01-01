//! Internal DTD subset validator and normalizer for the reference XML
//! reader (XML 1.0/1.1 grammar rules needed for XMLTS conformance).
//!
//! This module parses the internal subset declarations rather than
//! skipping them: ELEMENT content models (mixed/children/occurrence
//! indicators), ATTLIST types/defaults, ENTITY/PE values, NOTATION
//! declarations, and internal parameter-entity references (with the
//! WFC that PEs must not occur inside markup declarations in the
//! internal subset). External identifiers remain opaque (never
//! resolved), matching the safe non-validating mode.

use std::collections::{HashMap, HashSet};

use super::{is_name_char, is_name_start, is_xml_11_char, is_xml_11_literal_char, is_xml_char};

const MAX_PE_DEPTH: usize = 16;

pub(super) enum DtdFailure {
    Malformed { at: usize, message: String },
    ExternalEntity,
}

pub(super) struct DtdState {
    allow_external: bool,
    version_11: bool,
    pub(super) entities: HashMap<String, String>,
    pub(super) external_entities: HashSet<String>,
    pub(super) unparsed_entities: HashSet<String>,
    pub(super) attr_types: HashMap<String, HashMap<String, bool>>,
    pub(super) parameter_entities: HashMap<String, String>,
    pub(super) external_parameter_entities: HashSet<String>,
    active_pes: HashSet<String>,
    depth: usize,
}

impl DtdState {
    pub(super) fn new(allow_external: bool, version_11: bool) -> Self {
        DtdState {
            allow_external,
            version_11,
            entities: HashMap::new(),
            external_entities: HashSet::new(),
            unparsed_entities: HashSet::new(),
            attr_types: HashMap::new(),
            parameter_entities: HashMap::new(),
            external_parameter_entities: HashSet::new(),
            active_pes: HashSet::new(),
            depth: 0,
        }
    }
}

/// Parses the internal subset starting at `src` (positioned right after
/// `[`). Returns the number of bytes consumed before the closing `]`.
pub(super) fn parse_internal_subset(src: &str, state: &mut DtdState) -> Result<usize, DtdFailure> {
    let mut parser = DtdParser {
        src,
        pos: 0,
        state,
        stop_at_bracket: true,
    };
    parser.parse_sequence()?;
    Ok(parser.pos)
}

struct DtdParser<'a, 'b> {
    src: &'a str,
    pos: usize,
    state: &'b mut DtdState,
    stop_at_bracket: bool,
}

impl<'a, 'b> DtdParser<'a, 'b> {
    fn err<T>(&self, message: impl Into<String>) -> Result<T, DtdFailure> {
        Err(DtdFailure::Malformed {
            at: self.pos,
            message: message.into(),
        })
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn starts(&self, s: &str) -> bool {
        self.rest().starts_with(s)
    }

    fn eat(&mut self, s: &str) -> bool {
        if self.starts(s) {
            self.pos += s.len();
            true
        } else {
            false
        }
    }

    fn skip_s(&mut self) -> bool {
        let before = self.pos;
        while matches!(
            self.rest().as_bytes().first(),
            Some(b' ' | b'\t' | b'\r' | b'\n')
        ) {
            self.pos += 1;
        }
        self.pos > before
    }

    fn require_s(&mut self) -> Result<(), DtdFailure> {
        if self.skip_s() {
            Ok(())
        } else {
            self.err("expected whitespace")
        }
    }

    fn keyword(&mut self, kw: &str) -> bool {
        if !self.starts(kw) {
            return false;
        }
        let after = self.rest()[kw.len()..].chars().next();
        if after.is_some_and(|c| is_name_char(c) || c == ':') {
            return false;
        }
        self.pos += kw.len();
        true
    }

    fn name(&mut self) -> Result<&'a str, DtdFailure> {
        let rest = self.rest();
        let mut it = rest.char_indices();
        match it.next() {
            Some((_, c)) if is_name_start(c) || c == ':' => {}
            _ => return self.err("expected a name"),
        }
        let end = it
            .find(|(_, c)| !(is_name_char(*c) || *c == ':'))
            .map_or(rest.len(), |(i, _)| i);
        self.pos += end;
        Ok(&rest[..end])
    }

    fn nmtoken(&mut self) -> Result<&'a str, DtdFailure> {
        let rest = self.rest();
        let end = rest
            .char_indices()
            .find(|(_, c)| !(is_name_char(*c) || *c == ':'))
            .map_or(rest.len(), |(i, _)| i);
        if end == 0 {
            return self.err("expected an NMTOKEN");
        }
        self.pos += end;
        Ok(&rest[..end])
    }

    fn quoted_literal(&mut self) -> Result<&'a str, DtdFailure> {
        let q = match self.peek() {
            Some(c @ ('"' | '\'')) => c,
            _ => return self.err("expected a quoted literal"),
        };
        self.pos += 1;
        let start = self.pos;
        let Some(rel) = self.rest().find(q) else {
            return self.err("unterminated quoted literal");
        };
        let body = &self.src[start..start + rel];
        self.pos += rel + 1;
        Ok(body)
    }

    fn check_literal_chars(&self, s: &str, at: usize) -> Result<(), DtdFailure> {
        let ok = if self.state.version_11 {
            s.chars().all(is_xml_11_literal_char)
        } else {
            s.chars().all(is_xml_char)
        };
        if ok {
            Ok(())
        } else {
            Err(DtdFailure::Malformed {
                at,
                message: "character not allowed in DTD literal".into(),
            })
        }
    }

    /// Validates an attribute default literal: no `<`, and references
    /// must be syntactically complete.
    fn validate_att_value(&self, raw: &str, at: usize) -> Result<(), DtdFailure> {
        self.check_literal_chars(raw, at)?;
        if raw.contains('<') {
            return Err(DtdFailure::Malformed {
                at,
                message: "'<' in attribute default value".into(),
            });
        }
        let mut stack = Vec::new();
        self.validate_default_refs(raw, at, &mut stack)
    }

    fn validate_default_refs(
        &self,
        raw: &str,
        at: usize,
        stack: &mut Vec<String>,
    ) -> Result<(), DtdFailure> {
        let mut i = 0usize;
        while i < raw.len() {
            let c = raw[i..].chars().next().unwrap();
            if c == '&' {
                let Some(rel) = raw[i..].find(';') else {
                    return Err(DtdFailure::Malformed {
                        at: at + i,
                        message: "unterminated reference in attribute default".into(),
                    });
                };
                let semi = i + rel;
                let body = &raw[i + 1..semi];
                if let Some(num) = body.strip_prefix('#') {
                    self.parse_char_ref(num, at + i)?;
                } else if matches!(body, "amp" | "lt" | "gt" | "quot" | "apos") {
                    // predefined entities are always available
                } else {
                    if body.is_empty() || !valid_dtd_name(body) {
                        return Err(DtdFailure::Malformed {
                            at: at + i,
                            message: "invalid reference in attribute default".into(),
                        });
                    }
                    if stack.iter().any(|n| n == body) {
                        return Err(DtdFailure::Malformed {
                            at: at + i,
                            message: "recursive entity reference in attribute default".into(),
                        });
                    }
                    if stack.len() >= MAX_PE_DEPTH {
                        return Err(DtdFailure::Malformed {
                            at: at + i,
                            message: "entity nesting too deep in attribute default".into(),
                        });
                    }
                    let Some(value) = self.state.entities.get(body) else {
                        return Err(DtdFailure::Malformed {
                            at: at + i,
                            message: format!(
                                "entity '{body}' in attribute default is not declared before use"
                            ),
                        });
                    };
                    if value.contains('<') {
                        return Err(DtdFailure::Malformed {
                            at: at + i,
                            message: "'<' in entity replacement text used in attribute default"
                                .into(),
                        });
                    }
                    stack.push(body.to_string());
                    self.validate_default_refs(value, at + i, stack)?;
                    stack.pop();
                }
                i = semi + 1;
                continue;
            }
            i += c.len_utf8();
        }
        Ok(())
    }

    /// Validates an EntityValue: no literal `%` (WFC: PE reference in
    /// internal subset markup declaration), references must be well
    /// formed. Returns the value with numeric character references
    /// decoded when `decode_numeric` is set (used for parameter entity
    /// replacement text).
    fn validate_entity_value(
        &self,
        raw: &str,
        at: usize,
        decode_numeric: bool,
    ) -> Result<String, DtdFailure> {
        self.check_literal_chars(raw, at)?;
        let mut out = String::with_capacity(raw.len());
        let mut i = 0usize;
        let bytes = raw.as_bytes();
        while i < raw.len() {
            let c = raw[i..].chars().next().unwrap();
            if c == '%' {
                return Err(DtdFailure::Malformed {
                    at: at + i,
                    message: "parameter entity reference in markup declaration".into(),
                });
            }
            if c == '&' {
                let Some(rel) = raw[i..].find(';') else {
                    return Err(DtdFailure::Malformed {
                        at: at + i,
                        message: "unterminated reference in entity value".into(),
                    });
                };
                let semi = i + rel;
                let body = &raw[i + 1..semi];
                if let Some(num) = body.strip_prefix('#') {
                    let ch = self.parse_char_ref(num, at + i)?;
                    if decode_numeric {
                        out.push(ch);
                    } else {
                        out.push_str(&raw[i..=semi]);
                    }
                } else {
                    if body.is_empty() || !valid_dtd_name(body) {
                        return Err(DtdFailure::Malformed {
                            at: at + i,
                            message: "invalid entity reference in entity value".into(),
                        });
                    }
                    out.push_str(&raw[i..=semi]);
                }
                i = semi + 1;
                continue;
            }
            if decode_numeric {
                out.push(c);
            }
            i += c.len_utf8();
        }
        // Keep the raw slice for GE values (existing expansion logic
        // handles references when the entity is used).
        let _ = bytes;
        Ok(out)
    }

    fn parse_char_ref(&self, body: &str, at: usize) -> Result<char, DtdFailure> {
        let n = if let Some(h) = body.strip_prefix('x') {
            u32::from_str_radix(h, 16)
        } else {
            body.parse::<u32>()
        };
        let allowed = |c: &char| {
            if self.state.version_11 {
                is_xml_11_char(*c)
            } else {
                is_xml_char(*c)
            }
        };
        match n.ok().and_then(char::from_u32).filter(allowed) {
            Some(c) => Ok(c),
            None => Err(DtdFailure::Malformed {
                at,
                message: "invalid character reference in DTD".into(),
            }),
        }
    }

    /// Parses a sequence of internal-subset components until EOF (or
    /// the closing `]` when stop_at_bracket).
    fn parse_sequence(&mut self) -> Result<(), DtdFailure> {
        loop {
            self.skip_s();
            if self.stop_at_bracket && self.starts("]") {
                return Ok(());
            }
            if self.pos >= self.src.len() {
                if self.stop_at_bracket {
                    return self.err("unterminated internal DTD subset");
                }
                return Ok(());
            }
            if self.starts("<!--") {
                self.comment()?;
            } else if self.starts("<?") {
                self.pi()?;
            } else if self.starts("<!ELEMENT") {
                self.pos += "<!ELEMENT".len();
                self.element_decl()?;
            } else if self.starts("<!ATTLIST") {
                self.pos += "<!ATTLIST".len();
                self.attlist_decl()?;
            } else if self.starts("<!ENTITY") {
                self.pos += "<!ENTITY".len();
                self.entity_decl()?;
            } else if self.starts("<!NOTATION") {
                self.pos += "<!NOTATION".len();
                self.notation_decl()?;
            } else if self.starts("<!") {
                return self.err("unsupported or malformed DTD declaration");
            } else if self.starts("%") {
                self.parameter_entity_reference()?;
            } else {
                return self.err("unexpected content in internal DTD subset");
            }
        }
    }

    fn comment(&mut self) -> Result<(), DtdFailure> {
        let start = self.pos;
        self.pos += "<!--".len();
        let Some(rel) = self.rest().find("-->") else {
            return self.err("unterminated comment");
        };
        let body = &self.src[self.pos..self.pos + rel];
        if body.contains("--") || body.ends_with('-') {
            return Err(DtdFailure::Malformed {
                at: start,
                message: "'--' inside a comment".into(),
            });
        }
        self.check_literal_chars(body, self.pos)?;
        self.pos += rel + "-->".len();
        Ok(())
    }

    fn pi(&mut self) -> Result<(), DtdFailure> {
        let start = self.pos;
        self.pos += 2;
        let target = self.name()?;
        if target.eq_ignore_ascii_case("xml") || target.contains(':') {
            return Err(DtdFailure::Malformed {
                at: start,
                message: "reserved or invalid processing instruction target".into(),
            });
        }
        if self.starts("?>") {
            self.pos += 2;
            return Ok(());
        }
        if !self.skip_s() {
            return Err(DtdFailure::Malformed {
                at: self.pos,
                message: "expected whitespace after processing instruction target".into(),
            });
        }
        let Some(rel) = self.rest().find("?>") else {
            return self.err("unterminated processing instruction");
        };
        let data = &self.src[self.pos..self.pos + rel];
        self.check_literal_chars(data, self.pos)?;
        self.pos += rel + 2;
        Ok(())
    }

    fn parameter_entity_reference(&mut self) -> Result<(), DtdFailure> {
        let start = self.pos;
        self.pos += 1; // '%'
        if !self.state.allow_external {
            return Err(DtdFailure::ExternalEntity);
        }
        let name = self.name()?.to_string();
        if !self.eat(";") {
            return Err(DtdFailure::Malformed {
                at: start,
                message: "expected ';' immediately after parameter entity name".into(),
            });
        }
        if let Some(replacement) = self.state.parameter_entities.get(&name).cloned() {
            if self.state.active_pes.contains(&name) || self.state.depth >= MAX_PE_DEPTH {
                return Err(DtdFailure::Malformed {
                    at: start,
                    message: "recursive parameter entity reference".into(),
                });
            }
            self.state.active_pes.insert(name.clone());
            self.state.depth += 1;
            let result = {
                let mut nested = DtdParser {
                    src: &replacement,
                    pos: 0,
                    state: &mut *self.state,
                    stop_at_bracket: false,
                };
                nested.parse_sequence().map(|_| nested.pos)
            };
            self.state.depth -= 1;
            self.state.active_pes.remove(&name);
            if let Err(failure) = result {
                return Err(match failure {
                    DtdFailure::ExternalEntity => DtdFailure::ExternalEntity,
                    DtdFailure::Malformed { message, .. } => DtdFailure::Malformed {
                        at: start,
                        message: format!("in parameter entity {name}: {message}"),
                    },
                });
            }
        } else if !self.state.external_parameter_entities.contains(&name) {
            // Non-validating mode: external/undeclared PE references
            // are opaque and never read; keep accepting them.
        }
        Ok(())
    }

    fn external_id(&mut self) -> Result<(), DtdFailure> {
        if !self.state.allow_external {
            return Err(DtdFailure::ExternalEntity);
        }
        if self.keyword("SYSTEM") {
            self.require_s()?;
            let lit_at = self.pos;
            let lit = self.quoted_literal()?;
            self.check_literal_chars(lit, lit_at)?;
        } else if self.keyword("PUBLIC") {
            self.require_s()?;
            let pub_at = self.pos;
            let pubid = self.quoted_literal()?;
            self.validate_pubid(pubid, pub_at)?;
            self.require_s()?;
            let lit_at = self.pos;
            let sys = self.quoted_literal()?;
            self.check_literal_chars(sys, lit_at)?;
        } else {
            return self.err("expected SYSTEM or PUBLIC external identifier");
        }
        Ok(())
    }

    fn validate_pubid(&self, pubid: &str, at: usize) -> Result<(), DtdFailure> {
        let ok = pubid.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    ' ' | '\r'
                        | '\n'
                        | '-'
                        | '\''
                        | '('
                        | ')'
                        | '+'
                        | ','
                        | '.'
                        | '/'
                        | ':'
                        | '='
                        | '?'
                        | ';'
                        | '!'
                        | '*'
                        | '#'
                        | '@'
                        | '$'
                        | '%'
                        | '_'
                )
        });
        if ok {
            Ok(())
        } else {
            Err(DtdFailure::Malformed {
                at,
                message: "invalid character in public identifier".into(),
            })
        }
    }

    fn entity_decl(&mut self) -> Result<(), DtdFailure> {
        self.require_s()?;
        let parameter = if self.eat("%") {
            self.require_s()?;
            true
        } else {
            false
        };
        // The safe parser profile admits general internal entities only:
        // parameter entity declarations are rejected alongside their
        // references unless the explicit non-validating conformance mode
        // enables external references.
        if parameter && !self.state.allow_external {
            return Err(DtdFailure::ExternalEntity);
        }
        let name = self.name()?.to_string();
        if name.contains(':') {
            return self.err("colon in entity name");
        }
        self.require_s()?;
        if self.starts("SYSTEM") || self.starts("PUBLIC") {
            if !self.state.allow_external {
                return Err(DtdFailure::ExternalEntity);
            }
            self.external_id()?;
            let had_s = self.skip_s();
            let mut unparsed = false;
            if !parameter && self.starts("NDATA") {
                if !had_s {
                    return self.err("expected whitespace before NDATA");
                }
                self.pos += "NDATA".len();
                if !self.starts(" ")
                    && !self.starts("\t")
                    && !self.starts("\r")
                    && !self.starts("\n")
                {
                    return self.err("expected whitespace after NDATA");
                }
                self.require_s()?;
                self.name()?;
                self.skip_s();
                unparsed = true;
            }
            if !self.eat(">") {
                return self.err("expected '>' after entity declaration");
            }
            if parameter {
                self.state.external_parameter_entities.insert(name);
            } else {
                self.state.external_entities.insert(name.clone());
                if unparsed {
                    self.state.unparsed_entities.insert(name);
                }
            }
        } else {
            let value_at = self.pos;
            let raw = self.quoted_literal()?;
            let processed = self.validate_entity_value(raw, value_at, true)?;
            self.skip_s();
            if !self.eat(">") {
                return self.err("expected '>' after entity declaration");
            }
            if parameter {
                self.state.parameter_entities.insert(name, processed);
            } else {
                self.state.entities.entry(name).or_insert(processed);
            }
        }
        Ok(())
    }

    fn element_decl(&mut self) -> Result<(), DtdFailure> {
        self.require_s()?;
        let _name = self.name()?;
        self.require_s()?;
        if self.keyword("EMPTY") || self.keyword("ANY") {
            self.skip_s();
            if !self.eat(">") {
                return self.err("expected '>' after ELEMENT declaration");
            }
            return Ok(());
        }
        if !self.starts("(") {
            return self.err("expected EMPTY, ANY or a content model");
        }
        self.content_model(true)?;
        self.skip_s();
        if !self.eat(">") {
            return self.err("expected '>' after ELEMENT declaration");
        }
        Ok(())
    }

    fn content_model(&mut self, allow_mixed: bool) -> Result<(), DtdFailure> {
        // Current position is at '('.
        self.pos += 1;
        self.skip_s();
        if self.starts("#PCDATA") {
            if !allow_mixed {
                return self.err("mixed content #PCDATA is only allowed at the top level");
            }
            self.pos += "#PCDATA".len();
            let mut names = 0usize;
            loop {
                self.skip_s();
                if self.starts("|") {
                    self.pos += 1;
                    self.skip_s();
                    self.name()?;
                    names += 1;
                } else {
                    break;
                }
            }
            if !self.eat(")") {
                return self.err("expected ')' in mixed content model");
            }
            if self.eat("*") {
                // (#PCDATA|...)*
            } else if names > 0 {
                return self.err("mixed content with names must end in ')*'");
            }
            return Ok(());
        }
        // Children content: parse first cp; we are already inside '('.
        self.parse_cp()?;
        self.skip_s();
        let mut separator: Option<char> = None;
        loop {
            if self.eat(")") {
                break;
            }
            let sep = match self.peek() {
                Some(c @ (',' | '|')) => c,
                _ => return self.err("expected ',', '|' or ')' in content model"),
            };
            if let Some(prev) = separator {
                if prev != sep {
                    return self.err("mixed ',' and '|' in content model group");
                }
            } else {
                separator = Some(sep);
            }
            self.pos += 1;
            self.skip_s();
            self.parse_cp()?;
            self.skip_s();
        }
        // occurrence indicator is parsed inside parse_cp for nested
        // groups; the top-level children group may carry one here.
        if matches!(self.peek(), Some('?' | '*' | '+')) {
            self.pos += 1;
        }
        Ok(())
    }

    fn parse_cp(&mut self) -> Result<(), DtdFailure> {
        if self.starts("(") {
            self.content_model(false)?;
            return Ok(());
        }
        self.name()?;
        if matches!(self.peek(), Some('?' | '*' | '+')) {
            self.pos += 1;
        } else if self.rest().chars().next().is_some() {
            // whitespace before an occurrence indicator is not allowed:
            // let the caller see the indicator as an invalid separator.
        }
        Ok(())
    }

    fn attlist_decl(&mut self) -> Result<(), DtdFailure> {
        self.require_s()?;
        let element = self.name()?.to_string();
        loop {
            let had_s = self.skip_s();
            if self.eat(">") {
                return Ok(());
            }
            if !had_s {
                return self.err("expected whitespace before attribute definition");
            }
            let attr = self.name()?.to_string();
            self.require_s()?;
            let tokenized = self.att_type()?;
            self.require_s()?;
            self.default_decl()?;
            self.state
                .attr_types
                .entry(element.clone())
                .or_default()
                .insert(attr, tokenized);
        }
    }

    fn att_type(&mut self) -> Result<bool, DtdFailure> {
        for kw in [
            "CDATA", "IDREFS", "IDREF", "ID", "ENTITIES", "ENTITY", "NMTOKENS", "NMTOKEN",
        ] {
            if self.keyword(kw) {
                return Ok(kw != "CDATA");
            }
        }
        if self.keyword("NOTATION") {
            self.require_s()?;
            if !self.eat("(") {
                return self.err("expected '(' after NOTATION");
            }
            self.skip_s();
            self.name()?;
            loop {
                self.skip_s();
                if self.starts("|") {
                    self.pos += 1;
                    self.skip_s();
                    self.name()?;
                } else {
                    break;
                }
            }
            if !self.eat(")") {
                return self.err("expected ')' in NOTATION type");
            }
            return Ok(true);
        }
        if self.eat("(") {
            self.skip_s();
            self.nmtoken()?;
            loop {
                self.skip_s();
                if self.starts("|") {
                    self.pos += 1;
                    self.skip_s();
                    self.nmtoken()?;
                } else {
                    break;
                }
            }
            if !self.eat(")") {
                return self.err("expected ')' in enumerated attribute type");
            }
            return Ok(true);
        }
        self.err("illegal attribute type")
    }

    fn default_decl(&mut self) -> Result<(), DtdFailure> {
        if self.keyword("#REQUIRED") || self.keyword("#IMPLIED") {
            return Ok(());
        }
        if self.keyword("#FIXED") {
            self.require_s()?;
            let at = self.pos;
            let raw = self.quoted_literal()?;
            return self.validate_att_value(raw, at);
        }
        if matches!(self.peek(), Some('"' | '\'')) {
            let at = self.pos;
            let raw = self.quoted_literal()?;
            return self.validate_att_value(raw, at);
        }
        self.err("illegal attribute default declaration")
    }

    fn notation_decl(&mut self) -> Result<(), DtdFailure> {
        self.require_s()?;
        let name = self.name()?;
        if name.contains(':') {
            return self.err("colon in notation name");
        }
        self.require_s()?;
        if !self.state.allow_external {
            return Err(DtdFailure::ExternalEntity);
        }
        if self.keyword("SYSTEM") {
            self.require_s()?;
            let at = self.pos;
            let sys = self.quoted_literal()?;
            self.check_literal_chars(sys, at)?;
        } else if self.keyword("PUBLIC") {
            self.require_s()?;
            let at = self.pos;
            let pubid = self.quoted_literal()?;
            self.validate_pubid(pubid, at)?;
            let had_s = self.skip_s();
            if had_s && matches!(self.peek(), Some('"' | '\'')) {
                let at = self.pos;
                let sys = self.quoted_literal()?;
                self.check_literal_chars(sys, at)?;
            }
        } else {
            return self.err("expected SYSTEM or PUBLIC in NOTATION declaration");
        }
        self.skip_s();
        if !self.eat(">") {
            return self.err("expected '>' after NOTATION declaration");
        }
        Ok(())
    }
}

fn valid_dtd_name(s: &str) -> bool {
    let mut it = s.chars();
    match it.next() {
        Some(c) if is_name_start(c) || c == ':' => {}
        _ => return false,
    }
    it.all(|c| is_name_char(c) || c == ':')
}
