//! External DTD subset and external entity resolution through an OASIS
//! XML Catalog resolver (mirroring `Moxml::Catalog::Preprocessor` in
//! moxml-ruby).
//!
//! Used by the catalog-aware parse face (`ParseConfig { resolve_external
//! ... }`). The external subset named by `DOCTYPE PUBLIC`/`SYSTEM` is
//! resolved through the catalog (or, when the catalog has no match,
//! against the document base URI), read through the resolver, and its
//! general entity declarations are folded into the DOCTYPE internal
//! subset so the parser sees them. External general entities referenced
//! in the document are resolved and spliced with loop and size bounds;
//! parameter entities inside the DTD (including external modules) are
//! expanded with the same guards.
//!
//! Content fetched from a network location is untrusted with respect to
//! the local filesystem: its declarations are kept separate from local
//! declarations, and a remote system identifier may only resolve to
//! another network location (never a local file).

use std::collections::HashMap;

use super::uri::URIUtils;
use super::{CatalogError, CatalogErrorReason, Resolver};

const MAX_DEPTH: usize = 16;
const MAX_EXPANDED_BYTES: usize = 1_048_576;

#[derive(Debug, Clone)]
enum EntityKind {
    Internal {
        value: String,
    },
    External {
        public_id: Option<String>,
        system_id: Option<String>,
        unparsed: bool,
    },
}

#[derive(Debug, Clone)]
struct EntityDecl {
    kind: EntityKind,
    base: Option<String>,
}

impl EntityDecl {
    fn internal_value(&self) -> Option<&str> {
        match &self.kind {
            EntityKind::Internal { value } => Some(value),
            EntityKind::External { .. } => None,
        }
    }

    fn is_external(&self) -> bool {
        matches!(self.kind, EntityKind::External { .. })
    }

    fn is_unparsed(&self) -> bool {
        matches!(self.kind, EntityKind::External { unparsed: true, .. })
    }

    fn public_id(&self) -> Option<&str> {
        match &self.kind {
            EntityKind::External { public_id, .. } => public_id.as_deref(),
            EntityKind::Internal { .. } => None,
        }
    }

    fn system_id(&self) -> Option<&str> {
        match &self.kind {
            EntityKind::External { system_id, .. } => system_id.as_deref(),
            EntityKind::Internal { .. } => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Doctype {
    name: String,
    public_id: Option<String>,
    system_id: Option<String>,
    internal_subset: Option<String>,
    start_offset: usize,
    end_offset: usize,
}

/// Pure-Rust external DTD/entity preprocessor backed by a [`Resolver`].
pub struct Preprocessor {
    resolver: Resolver,
    base_uri: Option<String>,
    entities: HashMap<String, EntityDecl>,
    parameter_entities: HashMap<String, EntityDecl>,
    external_entities: HashMap<String, EntityDecl>,
    new_external_decls: Vec<(String, EntityDecl)>,
    remote_entities: HashMap<String, EntityDecl>,
    remote_parameter_entities: HashMap<String, EntityDecl>,
    remote_external_entities: HashMap<String, EntityDecl>,
    remote_new_external_decls: Vec<(String, EntityDecl)>,
    expanded_bytes: usize,
    expanding_entities: Vec<String>,
    expanding_parameters: Vec<String>,
}

impl Preprocessor {
    /// Builds a preprocessor over `resolver`.
    pub fn new(resolver: Resolver) -> Preprocessor {
        Preprocessor {
            resolver,
            base_uri: None,
            entities: HashMap::new(),
            parameter_entities: HashMap::new(),
            external_entities: HashMap::new(),
            new_external_decls: Vec::new(),
            remote_entities: HashMap::new(),
            remote_parameter_entities: HashMap::new(),
            remote_external_entities: HashMap::new(),
            remote_new_external_decls: Vec::new(),
            expanded_bytes: 0,
            expanding_entities: Vec::new(),
            expanding_parameters: Vec::new(),
        }
    }

    /// Returns `xml` with external DTD subset declarations folded in and
    /// external entity references resolved. Input without an external
    /// reference is returned unchanged.
    pub fn process(&mut self, xml: &str, base_uri: Option<&str>) -> Result<String, CatalogError> {
        self.base_uri = URIUtils::normalize_location(base_uri);
        self.entities.clear();
        self.parameter_entities.clear();
        self.external_entities.clear();
        self.new_external_decls.clear();
        self.remote_entities.clear();
        self.remote_parameter_entities.clear();
        self.remote_external_entities.clear();
        self.remote_new_external_decls.clear();
        self.expanded_bytes = 0;
        self.expanding_entities.clear();
        self.expanding_parameters.clear();

        let source = xml;
        let Some(doctype) = self.find_doctype(source) else {
            return Ok(source.to_string());
        };

        let internal = doctype.internal_subset.clone().unwrap_or_default();
        if !internal.is_empty() {
            let base = self.base_uri.clone();
            self.scan_dtd(&internal, base, false, 0)?;
        }

        let has_external_id = doctype.system_id.is_some() || doctype.public_id.is_some();
        if has_external_id {
            self.load_external_subset(&doctype)?;
        }

        let body = &source[doctype.end_offset..];
        let expanded_body =
            if self.external_entities.is_empty() && self.remote_external_entities.is_empty() {
                body.to_string()
            } else {
                self.expand_body_entities(body, 0)?
            };

        let appended = self
            .new_external_decls
            .iter()
            .chain(self.remote_new_external_decls.iter())
            .map(|(name, declaration)| serialize_declaration(name, declaration))
            .collect::<Vec<_>>()
            .join("\n");

        let result = if has_external_id || !appended.is_empty() {
            let merged = merge_internal_subset(&internal, &appended);
            let doctype_text = build_doctype(&doctype.name, &merged);
            format!(
                "{}{}{}",
                &source[..doctype.start_offset],
                doctype_text,
                expanded_body
            )
        } else if expanded_body == body {
            source.to_string()
        } else {
            let doctype_text = &source[doctype.start_offset..doctype.end_offset];
            format!(
                "{}{}{}",
                &source[..doctype.start_offset],
                doctype_text,
                expanded_body
            )
        };
        Ok(result)
    }

    // -- DOCTYPE scanning ---------------------------------------------

    fn find_doctype(&self, source: &str) -> Option<Doctype> {
        let bytes = source.as_bytes();
        let mut pos = if source.starts_with('\u{feff}') {
            '\u{feff}'.len_utf8()
        } else {
            0
        };
        let length = bytes.len();
        while pos < length {
            if starts_at(bytes, pos, b"<!--") {
                let close = find_from(source, pos + 4, "-->")?;
                pos = close + 3;
            } else if starts_at(bytes, pos, b"<?") {
                let close = find_from(source, pos + 2, "?>")?;
                pos = close + 2;
            } else if starts_at(bytes, pos, b"<!DOCTYPE")
                && (pos + 9 >= length || is_ws(bytes[pos + 9]))
            {
                return self.parse_doctype_at(source, pos);
            } else if is_ws(bytes[pos]) {
                pos += 1;
            } else {
                return None;
            }
        }
        None
    }

    fn parse_doctype_at(&self, source: &str, start: usize) -> Option<Doctype> {
        let bytes = source.as_bytes();
        let length = bytes.len();
        let mut pos = skip_ws(source, start + 9);
        let name_start = pos;
        while pos < length && !is_ws(bytes[pos]) && bytes[pos] != b'[' && bytes[pos] != b'>' {
            pos += char_step(source, pos);
        }
        let name = source.get(name_start..pos)?;
        if name.is_empty() {
            return None;
        }
        let name = name.to_string();

        pos = skip_ws(source, pos);
        let mut public_id = None;
        let mut system_id = None;
        if keyword_at(source, pos, "SYSTEM") {
            pos = skip_ws(source, pos + 6);
            let (literal, after) = read_literal(source, pos);
            system_id = literal;
            pos = after;
        } else if keyword_at(source, pos, "PUBLIC") {
            pos = skip_ws(source, pos + 6);
            let (literal, after) = read_literal(source, pos);
            public_id = literal;
            pos = skip_ws(source, after);
            let (literal, after) = read_literal(source, pos);
            system_id = literal;
            pos = after;
        }
        pos = skip_ws(source, pos);

        let mut internal_subset = None;
        if bytes.get(pos) == Some(&b'[') {
            let subset_start = pos + 1;
            let subset_end = find_subset_end(source, subset_start)?;
            internal_subset = Some(source[subset_start..subset_end].to_string());
            pos = skip_ws(source, subset_end + 1);
        }
        if bytes.get(pos) != Some(&b'>') {
            return None;
        }
        Some(Doctype {
            name,
            public_id,
            system_id,
            internal_subset,
            start_offset: start,
            end_offset: pos + 1,
        })
    }

    // -- DTD scanning -------------------------------------------------

    fn load_external_subset(&mut self, doctype: &Doctype) -> Result<(), CatalogError> {
        let location = self.resolve_location(
            doctype.public_id.as_deref(),
            doctype.system_id.as_deref(),
            self.base_uri.as_deref(),
        );
        let Some(location) = location else {
            let error = CatalogError::new(
                CatalogErrorReason::UnresolvedDtd,
                format!(
                    "cannot resolve external DTD subset (public: {:?}, system: {:?})",
                    doctype.public_id, doctype.system_id
                ),
            );
            return Err(match &doctype.system_id {
                Some(system_id) => error.with_uri(system_id.clone()),
                None => error,
            });
        };
        if URIUtils::network_uri(&location) {
            let content = self.read_remote_location(&location, "external DTD subset")?;
            self.scan_remote_dtd(&content, Some(location), 0)
        } else {
            let content = self.read_local_location(&location, "external DTD subset")?;
            self.scan_dtd(&content, Some(location), true, 0)
        }
    }

    fn resolve_location(
        &self,
        public_id: Option<&str>,
        system_id: Option<&str>,
        base: Option<&str>,
    ) -> Option<String> {
        if let Some(mapped) = self.resolver.resolve_external(public_id, system_id) {
            return Some(mapped);
        }
        let system_id = system_id.filter(|value| !value.is_empty())?;
        let absolute = match base {
            Some(base) => URIUtils::resolve(system_id, Some(base)),
            None => system_id.to_string(),
        };
        if base.is_some() && absolute != system_id {
            if let Some(mapped_abs) = self.resolver.resolve_external(public_id, Some(&absolute)) {
                return Some(mapped_abs);
            }
        }
        fetchable_location(&absolute)
    }

    fn read_local_location(&self, location: &str, label: &str) -> Result<String, CatalogError> {
        self.resolver.read_local(location).map_err(|error| {
            CatalogError::new(
                error.reason(),
                format!("cannot read {label} {location}: {}", error.message()),
            )
            .with_uri(location)
        })
    }

    fn read_remote_location(&self, location: &str, label: &str) -> Result<String, CatalogError> {
        self.resolver.read_remote(location).map_err(|error| {
            CatalogError::new(
                error.reason(),
                format!("cannot read {label} {location}: {}", error.message()),
            )
            .with_uri(location)
        })
    }

    fn scan_dtd(
        &mut self,
        text: &str,
        base: Option<String>,
        external: bool,
        depth: usize,
    ) -> Result<(), CatalogError> {
        if depth > MAX_DEPTH {
            return Err(resource_error(
                "DTD parameter entity nesting limit exceeded",
            ));
        }
        let bytes = text.as_bytes();
        let length = bytes.len();
        let mut pos = 0usize;
        while pos < length {
            if starts_at(bytes, pos, b"<!--") {
                pos = match find_from(text, pos + 4, "-->") {
                    Some(close) => close + 3,
                    None => length,
                };
            } else if starts_at(bytes, pos, b"<?") {
                pos = match find_from(text, pos + 2, "?>") {
                    Some(close) => close + 2,
                    None => length,
                };
            } else if starts_at(bytes, pos, b"<![") {
                pos = self.scan_conditional(text, pos, base.clone(), external, depth)?;
            } else if bytes[pos] == b'%' {
                if let Some((name, end)) = pe_ref_at(text, pos) {
                    self.expand_parameter_entity(&name, base.clone(), external, depth)?;
                    pos = end;
                } else {
                    pos += 1;
                }
            } else if starts_at(bytes, pos, b"<!") && entity_declaration_at(text, pos) {
                let (name, declaration, parameter, end_pos) =
                    self.parse_entity_declaration(text, pos, base.clone());
                if let (Some(name), Some(declaration)) = (name, declaration) {
                    self.record_entity(&name, declaration, parameter, external);
                }
                pos = end_pos;
            } else if starts_at(bytes, pos, b"<!") {
                pos = self.skip_declaration(text, pos + 2);
            } else {
                pos += char_step(text, pos);
            }
        }
        Ok(())
    }

    fn scan_remote_dtd(
        &mut self,
        text: &str,
        base: Option<String>,
        depth: usize,
    ) -> Result<(), CatalogError> {
        if depth > MAX_DEPTH {
            return Err(resource_error(
                "DTD parameter entity nesting limit exceeded",
            ));
        }
        let bytes = text.as_bytes();
        let length = bytes.len();
        let mut pos = 0usize;
        while pos < length {
            if starts_at(bytes, pos, b"<!--") {
                pos = match find_from(text, pos + 4, "-->") {
                    Some(close) => close + 3,
                    None => length,
                };
            } else if starts_at(bytes, pos, b"<?") {
                pos = match find_from(text, pos + 2, "?>") {
                    Some(close) => close + 2,
                    None => length,
                };
            } else if starts_at(bytes, pos, b"<![") {
                pos = self.scan_remote_conditional(text, pos, base.clone(), depth)?;
            } else if bytes[pos] == b'%' {
                if let Some((name, end)) = pe_ref_at(text, pos) {
                    self.expand_remote_parameter_entity(&name, base.clone(), depth)?;
                    pos = end;
                } else {
                    pos += 1;
                }
            } else if starts_at(bytes, pos, b"<!") && entity_declaration_at(text, pos) {
                let (name, declaration, parameter, end_pos) =
                    self.parse_entity_declaration(text, pos, base.clone());
                if let (Some(name), Some(declaration)) = (name, declaration) {
                    self.record_remote_entity(&name, declaration, parameter);
                }
                pos = end_pos;
            } else if starts_at(bytes, pos, b"<!") {
                pos = self.skip_declaration(text, pos + 2);
            } else {
                pos += char_step(text, pos);
            }
        }
        Ok(())
    }

    fn scan_conditional(
        &mut self,
        source: &str,
        pos: usize,
        base: Option<String>,
        external: bool,
        depth: usize,
    ) -> Result<usize, CatalogError> {
        let bytes = source.as_bytes();
        let mut cursor = skip_ws(source, pos + 3);
        let keyword;
        let cursor_after;
        if bytes.get(cursor) == Some(&b'%') {
            let mut supplied = None;
            let mut after = cursor;
            if let Some((name, end)) = pe_ref_at(source, cursor) {
                if let Some(pe) = self.parameter_entities.get(&name) {
                    if let Some(value) = pe.internal_value() {
                        supplied = Some(value.trim().to_ascii_uppercase());
                    }
                }
                after = end;
            }
            keyword = supplied;
            cursor_after = after;
        } else {
            let keyword_start = cursor;
            while cursor < bytes.len() && bytes[cursor].is_ascii_alphabetic() {
                cursor += 1;
            }
            keyword = Some(source[keyword_start..cursor].to_ascii_uppercase());
            cursor_after = cursor;
        }
        cursor = skip_ws(source, cursor_after);
        if bytes.get(cursor) != Some(&b'[') {
            return Ok(self.skip_declaration(source, pos + 3));
        }
        let content_start = cursor + 1;
        let Some(end_pos) = find_conditional_end(source, content_start) else {
            return Ok(source.len());
        };
        if keyword.as_deref() == Some("INCLUDE") {
            self.scan_dtd(&source[content_start..end_pos], base, external, depth)?;
        }
        Ok(end_pos + 3)
    }

    fn scan_remote_conditional(
        &mut self,
        source: &str,
        pos: usize,
        base: Option<String>,
        depth: usize,
    ) -> Result<usize, CatalogError> {
        let bytes = source.as_bytes();
        let mut cursor = skip_ws(source, pos + 3);
        let keyword;
        let cursor_after;
        if bytes.get(cursor) == Some(&b'%') {
            let mut supplied = None;
            let mut after = cursor;
            if let Some((name, end)) = pe_ref_at(source, cursor) {
                if let Some(pe) = self
                    .remote_parameter_entities
                    .get(&name)
                    .or_else(|| self.parameter_entities.get(&name))
                {
                    if let Some(value) = pe.internal_value() {
                        supplied = Some(value.trim().to_ascii_uppercase());
                    }
                }
                after = end;
            }
            keyword = supplied;
            cursor_after = after;
        } else {
            let keyword_start = cursor;
            while cursor < bytes.len() && bytes[cursor].is_ascii_alphabetic() {
                cursor += 1;
            }
            keyword = Some(source[keyword_start..cursor].to_ascii_uppercase());
            cursor_after = cursor;
        }
        cursor = skip_ws(source, cursor_after);
        if bytes.get(cursor) != Some(&b'[') {
            return Ok(self.skip_declaration(source, pos + 3));
        }
        let content_start = cursor + 1;
        let Some(end_pos) = find_conditional_end(source, content_start) else {
            return Ok(source.len());
        };
        if keyword.as_deref() == Some("INCLUDE") {
            self.scan_remote_dtd(&source[content_start..end_pos], base, depth)?;
        }
        Ok(end_pos + 3)
    }

    fn parse_entity_declaration(
        &self,
        source: &str,
        start: usize,
        base: Option<String>,
    ) -> (Option<String>, Option<EntityDecl>, bool, usize) {
        let bytes = source.as_bytes();
        let mut pos = skip_ws(source, start + 8);
        let parameter = bytes.get(pos) == Some(&b'%');
        if parameter {
            pos += 1;
        }
        pos = skip_ws(source, pos);

        let name_start = pos;
        while pos < bytes.len() && !is_ws(bytes[pos]) && bytes[pos] != b'>' {
            pos += char_step(source, pos);
        }
        let name = source.get(name_start..pos).unwrap_or("");
        if name.is_empty() {
            return (None, None, false, self.skip_declaration(source, start + 2));
        }
        let name = name.to_string();

        pos = skip_ws(source, pos);
        if matches!(bytes.get(pos).copied(), Some(b'"') | Some(b'\'')) {
            let (value, after) = read_literal(source, pos);
            let end_pos = self.skip_declaration(source, after);
            let declaration = EntityDecl {
                kind: EntityKind::Internal {
                    value: value.unwrap_or_default(),
                },
                base,
            };
            (Some(name), Some(declaration), parameter, end_pos)
        } else if keyword_at(source, pos, "SYSTEM") || keyword_at(source, pos, "PUBLIC") {
            let (declaration, end_pos) = self.parse_external_id(source, pos, base);
            (Some(name), Some(declaration), parameter, end_pos)
        } else {
            (None, None, false, self.skip_declaration(source, pos))
        }
    }

    fn parse_external_id(
        &self,
        source: &str,
        pos: usize,
        base: Option<String>,
    ) -> (EntityDecl, usize) {
        let bytes = source.as_bytes();
        let mut public_id = None;
        let system_keyword = keyword_at(source, pos, "SYSTEM");
        let mut pos = skip_ws(source, pos + 6);
        if !system_keyword {
            let (literal, after) = read_literal(source, pos);
            public_id = literal;
            pos = skip_ws(source, after);
        }
        let (literal, after) = read_literal(source, pos);
        let system_id = literal;
        let mut pos = skip_ws(source, after);
        let mut unparsed = false;
        if keyword_at(source, pos, "NDATA") {
            unparsed = true;
            pos = skip_ws(source, pos + 5);
            while pos < bytes.len() && !is_ws(bytes[pos]) && bytes[pos] != b'>' {
                pos += char_step(source, pos);
            }
        }
        let end_pos = self.skip_declaration(source, pos);
        let declaration = EntityDecl {
            kind: EntityKind::External {
                public_id,
                system_id,
                unparsed,
            },
            base,
        };
        (declaration, end_pos)
    }

    fn record_entity(
        &mut self,
        name: &str,
        declaration: EntityDecl,
        parameter: bool,
        external: bool,
    ) {
        if parameter {
            if self.parameter_entities.contains_key(name)
                || self.remote_parameter_entities.contains_key(name)
            {
                return;
            }
            self.parameter_entities
                .insert(name.to_string(), declaration);
            return;
        }
        if self.entities.contains_key(name) || self.remote_entities.contains_key(name) {
            return;
        }
        if !declaration.is_external() {
            if external {
                self.new_external_decls
                    .push((name.to_string(), declaration.clone()));
            }
        } else if !declaration.is_unparsed() {
            self.external_entities
                .insert(name.to_string(), declaration.clone());
        }
        self.entities.insert(name.to_string(), declaration);
    }

    fn record_remote_entity(&mut self, name: &str, declaration: EntityDecl, parameter: bool) {
        if parameter {
            if self.parameter_entities.contains_key(name)
                || self.remote_parameter_entities.contains_key(name)
            {
                return;
            }
            self.remote_parameter_entities
                .insert(name.to_string(), declaration);
            return;
        }
        if self.entities.contains_key(name) || self.remote_entities.contains_key(name) {
            return;
        }
        if !declaration.is_external() {
            self.remote_new_external_decls
                .push((name.to_string(), declaration.clone()));
        } else if !declaration.is_unparsed() {
            self.remote_external_entities
                .insert(name.to_string(), declaration.clone());
        }
        self.remote_entities.insert(name.to_string(), declaration);
    }

    fn skip_declaration(&self, source: &str, pos: usize) -> usize {
        let bytes = source.as_bytes();
        let mut pos = pos;
        let mut quote: Option<u8> = None;
        while pos < bytes.len() {
            let byte = bytes[pos];
            if let Some(active) = quote {
                if byte == active {
                    quote = None;
                }
            } else if byte == b'"' || byte == b'\'' {
                quote = Some(byte);
            } else if byte == b'>' {
                return pos + 1;
            }
            pos += char_step(source, pos);
        }
        pos
    }

    // -- parameter entity expansion -----------------------------------

    fn expand_parameter_entity(
        &mut self,
        name: &str,
        base: Option<String>,
        external: bool,
        depth: usize,
    ) -> Result<(), CatalogError> {
        let Some(declaration) = self.parameter_entities.get(name).cloned() else {
            return Ok(());
        };
        if self.expanding_parameters.iter().any(|entry| entry == name) {
            return Err(resource_error(format!(
                "recursive parameter entity %{name};"
            )));
        }
        self.expanding_parameters.push(name.to_string());
        let outcome = self.expand_parameter_entity_body(name, &declaration, base, external, depth);
        self.expanding_parameters.pop();
        outcome
    }

    fn expand_parameter_entity_body(
        &mut self,
        name: &str,
        declaration: &EntityDecl,
        base: Option<String>,
        external: bool,
        depth: usize,
    ) -> Result<(), CatalogError> {
        if let Some(value) = declaration.internal_value() {
            let base = declaration.base.clone().or(base);
            self.scan_dtd(value, base, external, depth + 1)
        } else {
            let location = self.entity_location(declaration)?;
            let label = format!("parameter entity %{name};");
            if URIUtils::network_uri(&location) {
                let content = self.read_remote_location(&location, &label)?;
                self.scan_remote_dtd(&content, Some(location), depth + 1)
            } else {
                let content = self.read_local_location(&location, &label)?;
                self.scan_dtd(&content, Some(location), external, depth + 1)
            }
        }
    }

    fn expand_remote_parameter_entity(
        &mut self,
        name: &str,
        base: Option<String>,
        depth: usize,
    ) -> Result<(), CatalogError> {
        let Some(declaration) = self
            .remote_parameter_entities
            .get(name)
            .or_else(|| self.parameter_entities.get(name))
            .cloned()
        else {
            return Ok(());
        };
        if self.expanding_parameters.iter().any(|entry| entry == name) {
            return Err(resource_error(format!(
                "recursive parameter entity %{name};"
            )));
        }
        self.expanding_parameters.push(name.to_string());
        let outcome = self.expand_remote_parameter_entity_body(name, &declaration, base, depth);
        self.expanding_parameters.pop();
        outcome
    }

    fn expand_remote_parameter_entity_body(
        &mut self,
        name: &str,
        declaration: &EntityDecl,
        base: Option<String>,
        depth: usize,
    ) -> Result<(), CatalogError> {
        if let Some(value) = declaration.internal_value() {
            let base = declaration.base.clone().or(base);
            self.scan_remote_dtd(value, base, depth + 1)
        } else {
            let location = self.remote_entity_location(declaration)?;
            let content =
                self.read_remote_location(&location, &format!("parameter entity %{name};"))?;
            self.scan_remote_dtd(&content, Some(location), depth + 1)
        }
    }

    // -- external entity expansion ------------------------------------

    fn expand_body_entities(&mut self, text: &str, depth: usize) -> Result<String, CatalogError> {
        if depth > MAX_DEPTH {
            return Err(resource_error("external entity nesting limit exceeded"));
        }
        let bytes = text.as_bytes();
        let length = bytes.len();
        let mut out = String::with_capacity(text.len());
        let mut pos = 0usize;
        while pos < length {
            if starts_at(bytes, pos, b"<!--") {
                let finish = match find_from(text, pos + 4, "-->") {
                    Some(close) => close + 3,
                    None => length,
                };
                out.push_str(&text[pos..finish]);
                pos = finish;
            } else if starts_at(bytes, pos, b"<![CDATA[") {
                let finish = match find_from(text, pos + 9, "]]>") {
                    Some(close) => close + 3,
                    None => length,
                };
                out.push_str(&text[pos..finish]);
                pos = finish;
            } else if starts_at(bytes, pos, b"<?") {
                let finish = match find_from(text, pos + 2, "?>") {
                    Some(close) => close + 2,
                    None => length,
                };
                out.push_str(&text[pos..finish]);
                pos = finish;
            } else if bytes[pos] == b'&' {
                if let Some((replacement, finish)) =
                    self.expand_entity_reference(text, pos, depth)?
                {
                    out.push_str(&replacement);
                    pos = finish;
                } else {
                    out.push('&');
                    pos += 1;
                }
            } else {
                let next = text[pos..]
                    .char_indices()
                    .skip(1)
                    .find(|(_, c)| *c == '<' || *c == '&')
                    .map(|(index, _)| pos + index)
                    .unwrap_or(length);
                out.push_str(&text[pos..next]);
                pos = next;
            }
        }
        Ok(out)
    }

    fn expand_entity_reference(
        &mut self,
        source: &str,
        pos: usize,
        depth: usize,
    ) -> Result<Option<(String, usize)>, CatalogError> {
        let Some(relative) = source[pos + 1..].find(';') else {
            return Ok(None);
        };
        let semi = pos + 1 + relative;
        let name = &source[pos + 1..semi];
        if !valid_entity_name(name) {
            return Ok(None);
        }
        if !self.external_entities.contains_key(name)
            && !self.remote_external_entities.contains_key(name)
        {
            return Ok(None);
        }
        let replacement = self.expand_entity(name, depth)?;
        Ok(Some((replacement, semi + 1)))
    }

    fn expand_entity(&mut self, name: &str, depth: usize) -> Result<String, CatalogError> {
        if self.external_entities.contains_key(name) {
            self.expand_local_entity(name, depth)
        } else if self.remote_external_entities.contains_key(name) {
            self.expand_remote_entity(name, depth)
        } else {
            Ok(format!("&{name};"))
        }
    }

    fn expand_local_entity(&mut self, name: &str, depth: usize) -> Result<String, CatalogError> {
        self.check_entity_depth(depth)?;
        let Some(declaration) = self.external_entities.get(name).cloned() else {
            return Ok(format!("&{name};"));
        };
        if self.expanding_entities.iter().any(|entry| entry == name) {
            return Err(resource_error(format!(
                "recursive external entity &{name};"
            )));
        }
        let location = self.entity_location(&declaration)?;
        let label = format!("external entity &{name};");
        let content = if URIUtils::network_uri(&location) {
            self.read_remote_location(&location, &label)?
        } else {
            self.read_local_location(&location, &label)?
        };
        self.expand_entity_content(name, &content, depth)
    }

    fn expand_remote_entity(&mut self, name: &str, depth: usize) -> Result<String, CatalogError> {
        self.check_entity_depth(depth)?;
        let Some(declaration) = self.remote_external_entities.get(name).cloned() else {
            return Ok(format!("&{name};"));
        };
        if self.expanding_entities.iter().any(|entry| entry == name) {
            return Err(resource_error(format!(
                "recursive external entity &{name};"
            )));
        }
        let location = self.remote_entity_location(&declaration)?;
        let content = self.read_remote_location(&location, &format!("external entity &{name};"))?;
        self.expand_entity_content(name, &content, depth)
    }

    fn expand_entity_content(
        &mut self,
        name: &str,
        content: &str,
        depth: usize,
    ) -> Result<String, CatalogError> {
        self.expanded_bytes = self.expanded_bytes.saturating_add(content.len());
        if self.expanded_bytes > MAX_EXPANDED_BYTES {
            return Err(resource_error("external entity expansion limit exceeded"));
        }
        self.expanding_entities.push(name.to_string());
        let outcome = self.expand_body_entities(content, depth + 1);
        self.expanding_entities.pop();
        outcome
    }

    fn check_entity_depth(&self, depth: usize) -> Result<(), CatalogError> {
        if depth > MAX_DEPTH {
            return Err(resource_error("external entity nesting limit exceeded"));
        }
        Ok(())
    }

    fn entity_location(&self, declaration: &EntityDecl) -> Result<String, CatalogError> {
        let system_id = declaration.system_id();
        let public_id = declaration.public_id();
        if let Some(mapped) = self.resolver.resolve_external(public_id, system_id) {
            return Ok(mapped);
        }
        let Some(system_id) = system_id.filter(|value| !value.is_empty()) else {
            return Err(CatalogError::new(
                CatalogErrorReason::ResourceError,
                format!("cannot resolve external entity (public: {public_id:?})"),
            ));
        };
        let absolute = match &declaration.base {
            Some(base) => URIUtils::resolve(system_id, Some(base)),
            None => system_id.to_string(),
        };
        if declaration.base.is_some() && absolute != system_id {
            if let Some(mapped_abs) = self.resolver.resolve_external(public_id, Some(&absolute)) {
                return Ok(mapped_abs);
            }
        }
        let Some(location) = fetchable_location(&absolute) else {
            return Err(CatalogError::new(
                CatalogErrorReason::ResourceError,
                format!("cannot resolve external entity (system: {system_id:?})"),
            )
            .with_uri(system_id));
        };
        Ok(location)
    }

    fn remote_entity_location(&self, declaration: &EntityDecl) -> Result<String, CatalogError> {
        let system_id = declaration.system_id();
        let public_id = declaration.public_id();
        let mapped = self.resolver.resolve_external(public_id, system_id);
        if let Some(mapped) = mapped {
            if URIUtils::network_uri(&mapped) {
                return Ok(mapped);
            }
            return Err(remote_local_access_error(&mapped, system_id));
        }
        let Some(system_id) = system_id.filter(|value| !value.is_empty()) else {
            return Err(CatalogError::new(
                CatalogErrorReason::ResourceError,
                format!("cannot resolve external entity (public: {public_id:?})"),
            ));
        };
        let absolute = match &declaration.base {
            Some(base) => URIUtils::resolve(system_id, Some(base)),
            None => system_id.to_string(),
        };
        if declaration.base.is_some() && absolute != system_id {
            if let Some(mapped_abs) = self.resolver.resolve_external(public_id, Some(&absolute)) {
                if URIUtils::network_uri(&mapped_abs) {
                    return Ok(mapped_abs);
                }
                return Err(remote_local_access_error(&mapped_abs, Some(system_id)));
            }
        }
        if !URIUtils::network_uri(&absolute) {
            return Err(remote_local_access_error(&absolute, Some(system_id)));
        }
        Ok(absolute)
    }
}

fn resource_error(message: impl Into<String>) -> CatalogError {
    CatalogError::new(CatalogErrorReason::ResourceError, message)
}

fn remote_local_access_error(location: &str, system_id: Option<&str>) -> CatalogError {
    let error = CatalogError::new(
        CatalogErrorReason::LocalFileDisabled,
        format!(
            "remote content may not resolve local resource {location:?} (system: {system_id:?})"
        ),
    );
    match system_id {
        Some(system_id) => error.with_uri(system_id),
        None => error,
    }
}

/// Only file and http(s) locations can be read; an unmapped URN or other
/// scheme is an unresolved reference.
fn fetchable_location(location: &str) -> Option<String> {
    if URIUtils::file_uri(location) || URIUtils::network_uri(location) {
        return Some(location.to_string());
    }
    if URIUtils::has_scheme(location) {
        return None;
    }
    Some(URIUtils::path_to_file_uri(location))
}

// -- DOCTYPE rebuilding ------------------------------------------------

fn merge_internal_subset(internal: &str, appended: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    let original = internal.trim();
    if !original.is_empty() {
        parts.push(original);
    }
    if !appended.is_empty() {
        parts.push(appended);
    }
    parts.join("\n")
}

fn build_doctype(name: &str, merged_internal: &str) -> String {
    if merged_internal.is_empty() {
        format!("<!DOCTYPE {name}>")
    } else {
        format!("<!DOCTYPE {name} [\n{merged_internal}\n]>")
    }
}

fn serialize_declaration(name: &str, declaration: &EntityDecl) -> String {
    let value = declaration.internal_value().unwrap_or("");
    let delimiter = if value.contains('"') && !value.contains('\'') {
        '\''
    } else {
        '"'
    };
    let escaped = if delimiter == '"' {
        value.replace('"', "&#34;")
    } else {
        value.replace('\'', "&#39;")
    };
    format!("<!ENTITY {name} {delimiter}{escaped}{delimiter}>")
}

// -- lexical helpers ---------------------------------------------------

fn is_ws(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

fn starts_at(bytes: &[u8], pos: usize, pattern: &[u8]) -> bool {
    bytes.get(pos..pos + pattern.len()) == Some(pattern)
}

fn find_from(source: &str, pos: usize, needle: &str) -> Option<usize> {
    source.get(pos..)?.find(needle).map(|index| pos + index)
}

fn char_step(source: &str, pos: usize) -> usize {
    source
        .get(pos..)
        .and_then(|rest| rest.chars().next())
        .map(char::len_utf8)
        .unwrap_or(1)
}

fn skip_ws(source: &str, mut pos: usize) -> usize {
    let bytes = source.as_bytes();
    while pos < bytes.len() && is_ws(bytes[pos]) {
        pos += 1;
    }
    pos
}

fn keyword_at(source: &str, pos: usize, word: &str) -> bool {
    source.get(pos..pos + word.len()) == Some(word)
        && (pos + word.len() >= source.len() || is_ws(source.as_bytes()[pos + word.len()]))
}

fn read_literal(source: &str, pos: usize) -> (Option<String>, usize) {
    let bytes = source.as_bytes();
    let Some(&quote) = bytes.get(pos) else {
        return (None, pos);
    };
    if quote != b'"' && quote != b'\'' {
        return (None, pos);
    }
    let mut cursor = pos + 1;
    while cursor < bytes.len() {
        if bytes[cursor] == quote {
            return (Some(source[pos + 1..cursor].to_string()), cursor + 1);
        }
        cursor += char_step(source, cursor);
    }
    (None, pos)
}

fn find_subset_end(source: &str, pos: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut pos = pos;
    let mut quote: Option<u8> = None;
    while pos < bytes.len() {
        let byte = bytes[pos];
        if let Some(active) = quote {
            if byte == active {
                quote = None;
            }
        } else if starts_at(bytes, pos, b"<!--") {
            let close = find_from(source, pos + 4, "-->")?;
            pos = close + 3;
            continue;
        } else if byte == b'"' || byte == b'\'' {
            quote = Some(byte);
        } else if byte == b']' {
            return Some(pos);
        }
        pos += char_step(source, pos);
    }
    None
}

fn find_conditional_end(source: &str, pos: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut pos = pos;
    let mut depth = 1usize;
    while pos < bytes.len() {
        if starts_at(bytes, pos, b"<![") {
            depth += 1;
            pos += 3;
        } else if starts_at(bytes, pos, b"]]>") {
            depth -= 1;
            if depth == 0 {
                return Some(pos);
            }
            pos += 3;
        } else {
            pos += char_step(source, pos);
        }
    }
    None
}

fn entity_declaration_at(source: &str, pos: usize) -> bool {
    let bytes = source.as_bytes();
    starts_at(bytes, pos, b"<!ENTITY") && bytes.get(pos + 8).is_some_and(|byte| is_ws(*byte))
}

fn pe_ref_at(source: &str, pos: usize) -> Option<(String, usize)> {
    let bytes = source.as_bytes();
    if bytes.get(pos) != Some(&b'%') {
        return None;
    }
    let mut cursor = pos + 1;
    let first = *bytes.get(cursor)?;
    if !(first.is_ascii_alphabetic() || first == b'_' || first == b':') {
        return None;
    }
    cursor += 1;
    while let Some(&byte) = bytes.get(cursor) {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b':' | b'-') {
            cursor += 1;
        } else {
            break;
        }
    }
    if bytes.get(cursor) != Some(&b';') {
        return None;
    }
    Some((source[pos + 1..cursor].to_string(), cursor + 1))
}

fn valid_entity_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_' || first == b':') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b':' | b'-'))
}
