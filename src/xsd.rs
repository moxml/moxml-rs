//! XSD structural validation face — the Rust mirror of the
//! moxml/moxml-ruby XSD facade and the `xsd_structural` conformance
//! family's committed verdicts.
//!
//! The model owns the verdict over the schema source: named and inline
//! element declarations, complex-type sequence/choice/all content
//! models, attribute declarations, strict/lax/skip wildcards,
//! substitution groups, abstract declarations, and the built-in
//! lexical table. Validation is intentionally tier-1: schemas outside
//! the supported subset validate laxly, never false-reporting.

use std::collections::HashMap;
use std::fmt;
use std::ops::Range;
use std::path::{Path, PathBuf};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::Arc;

use crate::document::{line_column, Child, Document, Error, NodeId, QName, Result};
use crate::lexical;
use crate::wildcard::{Namespace as WildcardNamespace, Wildcard};

const XSD_NS: &str = "http://www.w3.org/2001/XMLSchema";
const XSI_NS: &str = "http://www.w3.org/2001/XMLSchema-instance";

/// One validation finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError {
    pub message: String,
    /// 1-based line when known (from the native engine, or computed by
    /// [`Schema::validate_xml`] from `span.start`).
    pub line: Option<usize>,
    /// 1-based column when known (from the native engine, or computed by
    /// [`Schema::validate_xml`] from `span.start`).
    pub column: Option<usize>,
    /// Element/component path when the engine reports one.
    pub path: Option<String>,
    /// Source byte span of the offending element in the validated
    /// document, when the finding comes from the structural validator
    /// over a parsed document. `None` for built documents and native
    /// engine findings that carry no offset.
    pub span: Option<Range<usize>>,
}

impl ValidationError {
    fn new(message: impl Into<String>) -> ValidationError {
        ValidationError {
            message: message.into(),
            line: None,
            column: None,
            path: None,
            span: None,
        }
    }

    /// Fills `line`/`column` from `span.start` using the validated
    /// source bytes (when both are absent and a span is known).
    fn fill_position(&mut self, source: &[u8]) {
        if self.line.is_none() && self.column.is_none() {
            if let Some(span) = &self.span {
                let (line, column) = line_column(source, span.start);
                self.line = Some(line);
                self.column = Some(column);
            }
        }
    }
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line {
            Some(line) => write!(f, "{line}: {}", self.message),
            None => f.write_str(&self.message),
        }
    }
}

impl std::error::Error for ValidationError {}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug)]
struct NativeSchema {
    ptr: *mut crate::leptris_ffi::LeptrisXsdSchema,
}

#[cfg(not(target_arch = "wasm32"))]
unsafe impl Send for NativeSchema {}
#[cfg(not(target_arch = "wasm32"))]
unsafe impl Sync for NativeSchema {}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for NativeSchema {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { crate::leptris_ffi::leptris_xsd_free(self.ptr) };
        }
    }
}

/// A compiled XSD schema.
#[derive(Debug, Clone)]
pub struct Schema {
    target_namespace: Option<String>,
    element_form_default_qualified: bool,
    attribute_form_default_qualified: bool,
    elements: HashMap<NameKey, ElementDecl>,
    attributes: HashMap<NameKey, AttributeDecl>,
    complex_types: HashMap<NameKey, ComplexType>,
    simple_types: HashMap<NameKey, NameKey>,
    version: String,
    path: Option<PathBuf>,
    #[cfg(not(target_arch = "wasm32"))]
    native: Option<Arc<NativeSchema>>,
    #[cfg(not(target_arch = "wasm32"))]
    native_declarations: usize,
}

impl Schema {
    /// Compiles a schema document (a string of XML) into the
    /// validation face. A malformed schema or one whose root is not
    /// `xs:schema` is an error.
    pub fn compile(xsd: &str) -> Result<Schema> {
        let doc = Document::parse(xsd.as_bytes())?;
        let root = doc.root();
        let root_name = doc.name(root)?;
        if root_name.namespace.as_deref() != Some(XSD_NS) || root_name.local != "schema" {
            return Err(Error::InvalidContent(
                "XSD schema root must be xs:schema".into(),
            ));
        }
        let mut schema = Schema {
            target_namespace: None,
            element_form_default_qualified: false,
            attribute_form_default_qualified: false,
            elements: HashMap::new(),
            attributes: HashMap::new(),
            complex_types: HashMap::new(),
            simple_types: HashMap::new(),
            version: "1.0".into(),
            path: None,
            #[cfg(not(target_arch = "wasm32"))]
            native: None,
            #[cfg(not(target_arch = "wasm32"))]
            native_declarations: 0,
        };
        let mut parser = SchemaParser {
            doc: &doc,
            schema: &mut schema,
        };
        parser.parse_schema(root)?;
        Ok(schema)
    }

    /// Compiles an XSD schema from a file path (include/import
    /// schemaLocations resolve relative to the file's directory).
    pub fn compile_file<P: AsRef<Path>>(path: P) -> Result<Schema> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            use crate::leptris_ffi as ffi;
            use std::ffi::CString;
            let path_str = path.as_ref().to_string_lossy();
            let cs = CString::new(path_str.as_ref())
                .map_err(|_| Error::InvalidContent("NUL in schema path".into()))?;
            let mut status: ffi::LeptrisStatus = 0;
            let ptr = unsafe { ffi::leptris_xsd_compile_file(cs.as_ptr(), &mut status) };
            if ptr.is_null() || status != ffi::LEPTRIS_OK {
                let message = if ptr.is_null() {
                    unsafe { ffi::last_error() }
                } else {
                    let error = unsafe { ffi::cstr_to_string(ffi::leptris_xsd_error(ptr)) }
                        .unwrap_or_else(|| "XSD compile failed".into());
                    unsafe { ffi::leptris_xsd_free(ptr) };
                    error
                };
                return Err(Error::InvalidContent(message));
            }
            let version = unsafe { ffi::cstr_to_string(ffi::leptris_xsd_version(ptr)) }
                .unwrap_or_else(|| "1.0".into());
            let declarations = unsafe { ffi::leptris_xsd_declaration_count(ptr) };
            let structural = std::fs::read_to_string(path.as_ref())
                .ok()
                .and_then(|source| Schema::compile(&source).ok());
            let mut schema = match structural {
                Some(mut schema) => {
                    schema.version = version;
                    schema
                }
                None => Schema {
                    target_namespace: None,
                    element_form_default_qualified: false,
                    attribute_form_default_qualified: false,
                    elements: HashMap::new(),
                    attributes: HashMap::new(),
                    complex_types: HashMap::new(),
                    simple_types: HashMap::new(),
                    version,
                    path: None,
                    native: None,
                    native_declarations: 0,
                },
            };
            schema.path = Some(path.as_ref().to_path_buf());
            schema.native = Some(Arc::new(NativeSchema { ptr }));
            schema.native_declarations = declarations;
            Ok(schema)
        }
        #[cfg(target_arch = "wasm32")]
        {
            let source = std::fs::read_to_string(path.as_ref())
                .map_err(|e| Error::InvalidContent(format!("cannot read schema: {e}")))?;
            Schema::compile(&source)
        }
    }

    /// Compiles a set of schema documents (paths) into one schema:
    /// imports resolve across the whole set.
    pub fn compile_set<P: AsRef<Path>>(paths: &[P]) -> Result<Schema> {
        if paths.is_empty() {
            return Err(Error::InvalidContent(
                "schema set needs at least one path".into(),
            ));
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            use crate::leptris_ffi as ffi;
            use std::ffi::CString;
            let c_paths: Vec<CString> = paths
                .iter()
                .map(|p| {
                    CString::new(p.as_ref().to_string_lossy().as_ref())
                        .map_err(|_| Error::InvalidContent("NUL in schema path".into()))
                })
                .collect::<Result<Vec<_>>>()?;
            let ptrs: Vec<*const std::os::raw::c_char> =
                c_paths.iter().map(|p| p.as_ptr()).collect();
            let mut status: ffi::LeptrisStatus = 0;
            let ptr =
                unsafe { ffi::leptris_xsd_compile_set(ptrs.as_ptr(), ptrs.len(), &mut status) };
            if ptr.is_null() || status != ffi::LEPTRIS_OK {
                let message = if ptr.is_null() {
                    unsafe { ffi::last_error() }
                } else {
                    let error = unsafe { ffi::cstr_to_string(ffi::leptris_xsd_error(ptr)) }
                        .unwrap_or_else(|| "XSD compile failed".into());
                    unsafe { ffi::leptris_xsd_free(ptr) };
                    error
                };
                return Err(Error::InvalidContent(message));
            }
            let version = unsafe { ffi::cstr_to_string(ffi::leptris_xsd_version(ptr)) }
                .unwrap_or_else(|| "1.0".into());
            let declarations = unsafe { ffi::leptris_xsd_declaration_count(ptr) };
            let structural = std::fs::read_to_string(paths[0].as_ref())
                .ok()
                .and_then(|source| Schema::compile(&source).ok());
            let mut schema = match structural {
                Some(mut schema) => {
                    schema.version = version;
                    schema
                }
                None => Schema {
                    target_namespace: None,
                    element_form_default_qualified: false,
                    attribute_form_default_qualified: false,
                    elements: HashMap::new(),
                    attributes: HashMap::new(),
                    complex_types: HashMap::new(),
                    simple_types: HashMap::new(),
                    version,
                    path: None,
                    native: None,
                    native_declarations: 0,
                },
            };
            schema.path = Some(paths[0].as_ref().to_path_buf());
            schema.native = Some(Arc::new(NativeSchema { ptr }));
            schema.native_declarations = declarations;
            Ok(schema)
        }
        #[cfg(target_arch = "wasm32")]
        {
            let source = std::fs::read_to_string(paths[0].as_ref())
                .map_err(|e| Error::InvalidContent(format!("cannot read schema: {e}")))?;
            Schema::compile(&source)
        }
    }

    /// Compiles a schema from a file path (alias; Ruby's `xsd_file`).
    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Schema> {
        Schema::compile_file(path)
    }

    /// Validates a parsed document. Empty means valid.
    pub fn validate(&self, doc: &Document) -> Vec<ValidationError> {
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(native) = &self.native {
            return native_validate(native, doc);
        }
        self.validate_structural(doc)
    }

    fn validate_structural(&self, doc: &Document) -> Vec<ValidationError> {
        let mut errors = Vec::new();
        let root = doc.root();
        match doc.name(root) {
            Ok(name) => {
                let key = NameKey::from_qname(name);
                match self.elements.get(&key) {
                    Some(decl) => self.validate_element(doc, root, decl, &mut errors),
                    None => errors.push(ValidationError::new(format!(
                        "root element {} has no global declaration",
                        key.display()
                    ))),
                }
            }
            Err(e) => errors.push(ValidationError::new(format!("no root element: {e}"))),
        }
        let span = doc.node_span(root);
        for error in &mut errors {
            if error.span.is_none() {
                error.span = span.clone();
            }
        }
        errors
    }

    /// Whether a document valid against this schema.
    pub fn is_valid(&self, doc: &Document) -> bool {
        self.validate(doc).is_empty()
    }

    /// Compatibility spelling with the Ruby facade's `valid?` intent.
    pub fn valid(&self, doc: &Document) -> bool {
        self.is_valid(doc)
    }

    /// Parses and validates an XML string. Structural findings gain the
    /// 1-based `line`/`column` of their source `span.start`.
    pub fn validate_xml(&self, xml: &str) -> Result<Vec<ValidationError>> {
        let doc = Document::parse(xml.as_bytes())?;
        let mut errors = self.validate(&doc);
        for error in &mut errors {
            error.fill_position(xml.as_bytes());
        }
        Ok(errors)
    }

    /// Number of schema component declarations indexed (global
    /// elements, global attributes, named complex and simple types).
    pub fn declarations(&self) -> usize {
        #[cfg(not(target_arch = "wasm32"))]
        if self.native.is_some() {
            return self.native_declarations;
        }
        self.elements.len()
            + self.attributes.len()
            + self.complex_types.len()
            + self.simple_types.len()
    }

    /// The file path this schema was compiled from, when compiled
    /// via `compile_file` / `compile_set`.
    pub fn schema_path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// The XSD version the schema source declares (`vc:minVersion="1.1"`
    /// scopes the document to 1.1; anything else is 1.0).
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Validates a lexical value against a named simple type (`xs:NAME`
    /// or a schema simpleType by local name). Unknown types answer true
    /// (tier-1 lax scope).
    pub fn simple_valid(&self, type_name: &str, value: &str) -> bool {
        let key = if let Some(local) = type_name.strip_prefix("xs:") {
            NameKey {
                ns: Some(XSD_NS.to_string()),
                local: local.to_string(),
            }
        } else {
            let candidate = NameKey {
                ns: self.target_namespace.clone(),
                local: type_name.to_string(),
            };
            if self.simple_types.contains_key(&candidate) {
                candidate
            } else {
                self.simple_types
                    .keys()
                    .find(|k| k.local == type_name)
                    .cloned()
                    .unwrap_or(candidate)
            }
        };
        let mut errors = Vec::new();
        self.validate_simple_value(
            &key,
            value,
            &NameKey {
                ns: None,
                local: type_name.to_string(),
            },
            &mut errors,
        );
        errors.is_empty()
    }

    /// Structured validation rows (the tier-1 flat report).
    pub fn structured_errors(&self, doc: &Document) -> Vec<ValidationError> {
        self.validate(doc)
    }

    fn validate_element(
        &self,
        doc: &Document,
        id: NodeId,
        decl: &ElementDecl,
        errors: &mut Vec<ValidationError>,
    ) {
        let mark = errors.len();
        self.validate_element_inner(doc, id, decl, errors);
        let span = doc.node_span(id);
        for error in &mut errors[mark..] {
            if error.span.is_none() {
                error.span = span.clone();
            }
        }
    }

    fn validate_element_inner(
        &self,
        doc: &Document,
        id: NodeId,
        decl: &ElementDecl,
        errors: &mut Vec<ValidationError>,
    ) {
        if decl.abstract_ {
            errors.push(ValidationError::new(format!(
                "element {} is abstract",
                decl.qname.display()
            )));
            return;
        }
        let children = element_children(doc, id);
        let nilled = doc.attributes(id).unwrap_or(&[]).iter().any(|a| {
            a.name.namespace.as_deref() == Some(XSI_NS)
                && a.name.local == "nil"
                && matches!(a.value.trim(), "true" | "1")
        });
        if nilled {
            if !decl.nillable {
                errors.push(ValidationError::new(format!(
                    "element {} is not nillable",
                    decl.qname.display()
                )));
            }
            if !children.is_empty() || !doc.text(id).unwrap_or_default().trim().is_empty() {
                errors.push(ValidationError::new(format!(
                    "nilled element {} must be empty",
                    decl.qname.display()
                )));
            }
            return;
        }
        let complex = decl.inline_complex.as_deref().or_else(|| {
            decl.type_ref
                .as_ref()
                .and_then(|k| self.complex_types.get(k))
        });
        if let Some(ct) = complex {
            self.validate_attributes(doc, id, ct, errors);
            match &ct.content {
                Some(content) => {
                    let mut pos = 0;
                    match self.match_particle(doc, content, &children, &mut pos, errors) {
                        Match::Matched => {}
                        Match::Miss => {
                            errors.push(ValidationError::new(format!(
                                "element {} does not satisfy its content model",
                                decl.qname.display()
                            )));
                        }
                        Match::Failed => return,
                    }
                    if pos != children.len() {
                        let extra = doc
                            .name(children[pos])
                            .map(NameKey::from_qname)
                            .map(|k| k.display())
                            .unwrap_or_else(|_| "?".into());
                        let mut error = ValidationError::new(format!(
                            "unexpected element {extra} in {}",
                            decl.qname.display()
                        ));
                        error.span = doc.node_span(children[pos]);
                        errors.push(error);
                    }
                }
                None if !children.is_empty() => {
                    errors.push(ValidationError::new(format!(
                        "element {} has unexpected child elements",
                        decl.qname.display()
                    )));
                }
                None => {}
            }
            return;
        }
        if !children.is_empty() {
            errors.push(ValidationError::new(format!(
                "simple element {} has child elements",
                decl.qname.display()
            )));
        }
        let text = doc.text(id).unwrap_or_default();
        if let Some(type_key) = decl.inline_simple_base.as_ref().or(decl.type_ref.as_ref()) {
            self.validate_simple_value(type_key, &text, &decl.qname, errors);
        }
    }

    fn validate_simple_value(
        &self,
        type_key: &NameKey,
        value: &str,
        element: &NameKey,
        errors: &mut Vec<ValidationError>,
    ) {
        if type_key.ns.as_deref() == Some(XSD_NS) {
            let builtin = format!("xs:{}", type_key.local);
            let candidate = value.trim();
            match lexical::valid(&builtin, candidate) {
                Ok(true) => {}
                Ok(false) => errors.push(ValidationError::new(format!(
                    "element {} has invalid lexical value {:?} for {}",
                    element.display(),
                    value,
                    builtin
                ))),
                Err(_) => {}
            }
            return;
        }
        if let Some(base) = self.simple_types.get(type_key) {
            self.validate_simple_value(base, value, element, errors);
        }
    }

    fn validate_attributes(
        &self,
        doc: &Document,
        id: NodeId,
        ct: &ComplexType,
        errors: &mut Vec<ValidationError>,
    ) {
        let attrs = doc.attributes(id).unwrap_or(&[]);
        for attr in attrs {
            if attr.name.namespace.as_deref() == Some(XSI_NS) {
                continue;
            }
            let key = NameKey::from_qname(&attr.name);
            if let Some(decl) = ct.attributes.iter().find(|a| a.qname == key) {
                if let Some(tk) = decl.inline_simple_base.as_ref().or(decl.type_ref.as_ref()) {
                    self.validate_simple_value(tk, &attr.value, &key, errors);
                }
                continue;
            }
            if let Some(wc) = &ct.any_attribute {
                if !wc.covers(key.ns.as_deref(), self.target_namespace.as_deref()) {
                    errors.push(ValidationError::new(format!(
                        "attribute {} is not allowed",
                        key.display()
                    )));
                    continue;
                }
                match wc.process {
                    ProcessContents::Strict => {
                        if let Some(decl) = self.attributes.get(&key) {
                            if let Some(tk) =
                                decl.inline_simple_base.as_ref().or(decl.type_ref.as_ref())
                            {
                                self.validate_simple_value(tk, &attr.value, &key, errors);
                            }
                        } else {
                            errors.push(ValidationError::new(format!(
                                "attribute {}: not declared (strict)",
                                key.display()
                            )));
                        }
                    }
                    ProcessContents::Lax => {
                        if let Some(decl) = self.attributes.get(&key) {
                            if let Some(tk) =
                                decl.inline_simple_base.as_ref().or(decl.type_ref.as_ref())
                            {
                                self.validate_simple_value(tk, &attr.value, &key, errors);
                            }
                        }
                    }
                    ProcessContents::Skip => {}
                }
                continue;
            }
            errors.push(ValidationError::new(format!(
                "attribute {} is not declared",
                key.display()
            )));
        }
        for decl in &ct.attributes {
            if decl.required
                && !attrs
                    .iter()
                    .any(|a| NameKey::from_qname(&a.name) == decl.qname)
            {
                errors.push(ValidationError::new(format!(
                    "missing required attribute {}",
                    decl.qname.display()
                )));
            }
        }
    }

    fn match_particle(
        &self,
        doc: &Document,
        particle: &Particle,
        children: &[NodeId],
        pos: &mut usize,
        errors: &mut Vec<ValidationError>,
    ) -> Match {
        let max = particle.max.unwrap_or(usize::MAX);
        let mut count = 0usize;
        while count < max {
            let before = *pos;
            match self.match_once(doc, &particle.kind, children, pos, errors) {
                Match::Matched => count += 1,
                Match::Miss => {
                    *pos = before;
                    break;
                }
                Match::Failed => return Match::Failed,
            }
        }
        if count < particle.min {
            Match::Miss
        } else {
            Match::Matched
        }
    }

    fn match_once(
        &self,
        doc: &Document,
        kind: &ParticleKind,
        children: &[NodeId],
        pos: &mut usize,
        errors: &mut Vec<ValidationError>,
    ) -> Match {
        if *pos >= children.len() {
            return Match::Miss;
        }
        let child = children[*pos];
        let key = match doc.name(child) {
            Ok(name) => NameKey::from_qname(name),
            Err(_) => return Match::Miss,
        };
        match kind {
            ParticleKind::Element(decl) => {
                if key != decl.qname {
                    return Match::Miss;
                }
                *pos += 1;
                self.validate_element(doc, child, decl, errors);
                Match::Matched
            }
            ParticleKind::Ref(target) => {
                let Some(decl) = self.resolve_ref(target, &key) else {
                    return Match::Miss;
                };
                *pos += 1;
                self.validate_element(doc, child, decl, errors);
                Match::Matched
            }
            ParticleKind::Any(wc) => {
                if !wc.covers(key.ns.as_deref(), self.target_namespace.as_deref()) {
                    return Match::Miss;
                }
                match wc.process {
                    ProcessContents::Strict => {
                        let Some(decl) = self.elements.get(&key) else {
                            let mut error = ValidationError::new(format!(
                                "element {}: not declared (strict)",
                                key.display()
                            ));
                            error.span = doc.node_span(child);
                            errors.push(error);
                            return Match::Failed;
                        };
                        *pos += 1;
                        self.validate_element(doc, child, decl, errors);
                        Match::Matched
                    }
                    ProcessContents::Lax => {
                        if let Some(decl) = self.elements.get(&key) {
                            self.validate_element(doc, child, decl, errors);
                        }
                        *pos += 1;
                        Match::Matched
                    }
                    ProcessContents::Skip => {
                        *pos += 1;
                        Match::Matched
                    }
                }
            }
            ParticleKind::Sequence(ps) => {
                let start = *pos;
                for p in ps {
                    match self.match_particle(doc, p, children, pos, errors) {
                        Match::Matched => {}
                        Match::Miss => {
                            *pos = start;
                            return Match::Miss;
                        }
                        Match::Failed => return Match::Failed,
                    }
                }
                Match::Matched
            }
            ParticleKind::Choice(ps) => {
                for p in ps {
                    let start = *pos;
                    match self.match_particle(doc, p, children, pos, errors) {
                        Match::Matched => return Match::Matched,
                        Match::Miss => *pos = start,
                        Match::Failed => return Match::Failed,
                    }
                }
                Match::Miss
            }
            ParticleKind::All(ps) => {
                let start = *pos;
                let mut remaining: Vec<&Particle> = ps.iter().collect();
                while let Some(index) = remaining.iter().position(|p| {
                    let mut probe = *pos;
                    let mut scratch = Vec::new();
                    matches!(
                        self.match_particle(doc, p, children, &mut probe, &mut scratch),
                        Match::Matched
                    )
                }) {
                    let p = remaining.remove(index);
                    match self.match_particle(doc, p, children, pos, errors) {
                        Match::Matched => {}
                        Match::Miss => {
                            *pos = start;
                            return Match::Miss;
                        }
                        Match::Failed => return Match::Failed,
                    }
                }
                Match::Matched
            }
        }
    }

    fn resolve_ref(&self, target: &NameKey, key: &NameKey) -> Option<&ElementDecl> {
        if key == target {
            return self.elements.get(key).filter(|d| !d.abstract_);
        }
        let mut heads = vec![target.clone()];
        loop {
            let mut added = false;
            for (name, decl) in &self.elements {
                let Some(group) = &decl.substitution_group else {
                    continue;
                };
                if heads.contains(group) && !heads.contains(name) {
                    if name == key {
                        return (!decl.abstract_).then_some(decl);
                    }
                    heads.push(name.clone());
                    added = true;
                }
            }
            if !added {
                return None;
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn native_validate(native: &NativeSchema, doc: &Document) -> Vec<ValidationError> {
    use crate::leptris_ffi as ffi;
    use crate::native_raw::RawDoc;
    let raw = match RawDoc::from_document(doc) {
        Ok(raw) => raw,
        Err(e) => {
            return vec![ValidationError::new(format!(
                "cannot prepare document: {e}"
            ))]
        }
    };
    let ok = unsafe { ffi::leptris_xsd_validate(native.ptr, raw.ptr) };
    if ok == 1 {
        return Vec::new();
    }
    let mut records: *const ffi::LeptrisXsdErrorRecord = std::ptr::null();
    let count = unsafe { ffi::leptris_xsd_error_report(native.ptr, &mut records) };
    let mut errors = Vec::new();
    if count > 0 && !records.is_null() {
        let slice = unsafe { std::slice::from_raw_parts(records, count) };
        for record in slice {
            let message = unsafe { ffi::cstr_to_string(record.message) }
                .unwrap_or_else(|| "XSD validation failed".into());
            let line = if record.line > 0 {
                Some(record.line as usize)
            } else {
                None
            };
            let column = if record.column > 0 {
                Some(record.column as usize)
            } else {
                None
            };
            let path = unsafe { ffi::cstr_to_string(record.component) };
            errors.push(ValidationError {
                message,
                line,
                column,
                path,
                span: None,
            });
        }
    } else {
        let count = unsafe { ffi::leptris_xsd_error_count(native.ptr) };
        for i in 0..count {
            let message = unsafe { ffi::cstr_to_string(ffi::leptris_xsd_error_at(native.ptr, i)) }
                .unwrap_or_else(|| "XSD validation failed".into());
            errors.push(ValidationError::new(message));
        }
        if errors.is_empty() {
            let message = unsafe { ffi::cstr_to_string(ffi::leptris_xsd_error(native.ptr)) }
                .unwrap_or_else(|| "XSD validation failed".into());
            errors.push(ValidationError::new(message));
        }
    }
    errors
}

/// Compiles a schema (convenience alias for [`Schema::compile`]).
pub fn compile_xsd(xsd: &str) -> Result<Schema> {
    Schema::compile(xsd)
}

/// Evaluates the facade-owned built-in lexical table (`xs:NAME`
/// reference spelling), mirroring `Moxml::XSD.builtin_valid?`.
pub fn builtin_valid(
    builtin: &str,
    lexical_value: &str,
) -> std::result::Result<bool, lexical::UnknownBuiltin> {
    lexical::valid(builtin, lexical_value)
}

/// Whether the XSD validation face is available (always true on the
/// native Rust tier).
pub fn supported() -> bool {
    true
}

#[derive(Debug, Clone)]
enum Match {
    Matched,
    Miss,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct NameKey {
    ns: Option<String>,
    local: String,
}

impl NameKey {
    fn from_qname(q: &QName) -> NameKey {
        NameKey {
            ns: q.namespace.as_deref().map(str::to_string),
            local: q.local.clone(),
        }
    }

    fn display(&self) -> String {
        match &self.ns {
            Some(ns) => format!("{{{ns}}}{}", self.local),
            None => self.local.clone(),
        }
    }
}

#[derive(Debug, Clone)]
struct ElementDecl {
    qname: NameKey,
    type_ref: Option<NameKey>,
    inline_simple_base: Option<NameKey>,
    inline_complex: Option<Box<ComplexType>>,
    abstract_: bool,
    nillable: bool,
    substitution_group: Option<NameKey>,
}

impl ElementDecl {
    fn new(qname: NameKey) -> ElementDecl {
        ElementDecl {
            qname,
            type_ref: None,
            inline_simple_base: None,
            inline_complex: None,
            abstract_: false,
            nillable: false,
            substitution_group: None,
        }
    }
}

#[derive(Debug, Clone)]
struct AttributeDecl {
    qname: NameKey,
    type_ref: Option<NameKey>,
    inline_simple_base: Option<NameKey>,
    required: bool,
}

#[derive(Debug, Clone, Default)]
struct ComplexType {
    content: Option<Particle>,
    attributes: Vec<AttributeDecl>,
    any_attribute: Option<WildcardDecl>,
}

#[derive(Debug, Clone)]
struct Particle {
    min: usize,
    max: Option<usize>,
    kind: ParticleKind,
}

impl Particle {
    fn once(kind: ParticleKind) -> Particle {
        Particle {
            min: 1,
            max: Some(1),
            kind,
        }
    }
}

#[derive(Debug, Clone)]
enum ParticleKind {
    Element(Box<ElementDecl>),
    Ref(NameKey),
    Any(WildcardDecl),
    Sequence(Vec<Particle>),
    Choice(Vec<Particle>),
    All(Vec<Particle>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcessContents {
    Strict,
    Lax,
    Skip,
}

#[derive(Debug, Clone)]
struct WildcardDecl {
    wildcard: Wildcard,
    process: ProcessContents,
}

impl WildcardDecl {
    fn covers(&self, namespace: Option<&str>, target_namespace: Option<&str>) -> bool {
        let ns = match namespace {
            None => WildcardNamespace::Local,
            Some(uri) if Some(uri) == target_namespace => WildcardNamespace::Tns,
            Some(uri) => WildcardNamespace::Uri(uri.to_string()),
        };
        self.wildcard.covers(&ns)
    }
}

type Scope = HashMap<Option<String>, String>;

struct SchemaParser<'a> {
    doc: &'a Document,
    schema: &'a mut Schema,
}

impl<'a> SchemaParser<'a> {
    fn parse_schema(&mut self, root: NodeId) -> Result<()> {
        let scope = self.extend_scope(&Scope::new(), root)?;
        self.schema.target_namespace = self
            .attr_value(root, "targetNamespace")
            .filter(|s| !s.is_empty());
        self.schema.element_form_default_qualified =
            self.attr_value(root, "elementFormDefault").as_deref() == Some("qualified");
        self.schema.attribute_form_default_qualified =
            self.attr_value(root, "attributeFormDefault").as_deref() == Some("qualified");
        if self
            .attr_value_ns(
                root,
                "http://www.w3.org/2007/XMLSchema-versioning",
                "minVersion",
            )
            .as_deref()
            == Some("1.1")
        {
            self.schema.version = "1.1".into();
        }
        for child in element_children(self.doc, root) {
            let name = self.doc.name(child)?;
            if name.namespace.as_deref() != Some(XSD_NS) {
                continue;
            }
            let child_scope = self.extend_scope(&scope, child)?;
            match name.local.as_str() {
                "element" => {
                    if self.attr_value(child, "ref").is_some() {
                        continue;
                    }
                    let decl = self.parse_element_decl(child, &child_scope, true)?;
                    self.schema.elements.insert(decl.qname.clone(), decl);
                }
                "attribute" => {
                    let decl = self.parse_attribute_decl(child, &child_scope, true)?;
                    self.schema.attributes.insert(decl.qname.clone(), decl);
                }
                "complexType" => {
                    if let Some(name) = self.attr_value(child, "name") {
                        let ct = self.parse_complex_type(child, &child_scope)?;
                        let key = NameKey {
                            ns: self.schema.target_namespace.clone(),
                            local: name,
                        };
                        self.schema.complex_types.insert(key, ct);
                    }
                }
                "simpleType" => {
                    if let (Some(name), Some(base)) = (
                        self.attr_value(child, "name"),
                        self.parse_simple_type_base(child, &child_scope)?,
                    ) {
                        let key = NameKey {
                            ns: self.schema.target_namespace.clone(),
                            local: name,
                        };
                        self.schema.simple_types.insert(key, base);
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn parse_element_decl(
        &mut self,
        id: NodeId,
        scope: &Scope,
        is_global: bool,
    ) -> Result<ElementDecl> {
        let Some(name) = self.attr_value(id, "name") else {
            return Err(Error::InvalidContent(
                "xs:element declaration has no name".into(),
            ));
        };
        let ns = if is_global {
            self.schema.target_namespace.clone()
        } else if self.attr_value(id, "form").as_deref() == Some("unqualified") {
            None
        } else if self.attr_value(id, "form").as_deref() == Some("qualified")
            || self.schema.element_form_default_qualified
        {
            self.schema.target_namespace.clone()
        } else {
            None
        };
        let mut decl = ElementDecl::new(NameKey { ns, local: name });
        decl.type_ref = self
            .attr_value(id, "type")
            .map(|v| self.resolve_qname(&v, scope));
        decl.abstract_ = matches!(
            self.attr_value(id, "abstract").as_deref(),
            Some("true") | Some("1")
        );
        decl.nillable = matches!(
            self.attr_value(id, "nillable").as_deref(),
            Some("true") | Some("1")
        );
        decl.substitution_group = self
            .attr_value(id, "substitutionGroup")
            .map(|v| self.resolve_qname(&v, scope));
        for child in element_children(self.doc, id) {
            let n = self.doc.name(child)?;
            if n.namespace.as_deref() != Some(XSD_NS) {
                continue;
            }
            let child_scope = self.extend_scope(scope, child)?;
            match n.local.as_str() {
                "complexType" => {
                    decl.inline_complex =
                        Some(Box::new(self.parse_complex_type(child, &child_scope)?));
                }
                "simpleType" => {
                    decl.inline_simple_base = self.parse_simple_type_base(child, &child_scope)?;
                }
                _ => {}
            }
        }
        Ok(decl)
    }

    fn parse_attribute_decl(
        &mut self,
        id: NodeId,
        scope: &Scope,
        is_global: bool,
    ) -> Result<AttributeDecl> {
        let Some(name) = self.attr_value(id, "name") else {
            return Err(Error::InvalidContent(
                "xs:attribute declaration has no name".into(),
            ));
        };
        let qualified = is_global
            || self.attr_value(id, "form").as_deref() == Some("qualified")
            || self.schema.attribute_form_default_qualified;
        let ns = qualified
            .then(|| self.schema.target_namespace.clone())
            .flatten();
        let mut decl = AttributeDecl {
            qname: NameKey { ns, local: name },
            type_ref: self
                .attr_value(id, "type")
                .map(|v| self.resolve_qname(&v, scope)),
            inline_simple_base: None,
            required: self.attr_value(id, "use").as_deref() == Some("required"),
        };
        for child in element_children(self.doc, id) {
            let n = self.doc.name(child)?;
            if n.namespace.as_deref() == Some(XSD_NS) && n.local == "simpleType" {
                let child_scope = self.extend_scope(scope, child)?;
                decl.inline_simple_base = self.parse_simple_type_base(child, &child_scope)?;
            }
        }
        Ok(decl)
    }

    fn parse_simple_type_base(&mut self, id: NodeId, scope: &Scope) -> Result<Option<NameKey>> {
        for child in element_children(self.doc, id) {
            let n = self.doc.name(child)?;
            if n.namespace.as_deref() != Some(XSD_NS) {
                continue;
            }
            let child_scope = self.extend_scope(scope, child)?;
            if n.local == "restriction" || n.local == "extension" {
                if let Some(base) = self.attr_value(child, "base") {
                    return Ok(Some(self.resolve_qname(&base, &child_scope)));
                }
                for sub in element_children(self.doc, child) {
                    let sn = self.doc.name(sub)?;
                    if sn.namespace.as_deref() == Some(XSD_NS)
                        && (sn.local == "restriction" || sn.local == "extension")
                    {
                        let sub_scope = self.extend_scope(&child_scope, sub)?;
                        if let Some(base) = self.attr_value(sub, "base") {
                            return Ok(Some(self.resolve_qname(&base, &sub_scope)));
                        }
                    }
                }
            }
        }
        Ok(None)
    }

    fn parse_complex_type(&mut self, id: NodeId, scope: &Scope) -> Result<ComplexType> {
        let mut ct = ComplexType::default();
        let mut work = vec![(id, scope.clone())];
        while let Some((current, current_scope)) = work.pop() {
            for child in element_children(self.doc, current) {
                let n = self.doc.name(child)?;
                if n.namespace.as_deref() != Some(XSD_NS) {
                    continue;
                }
                let child_scope = self.extend_scope(&current_scope, child)?;
                match n.local.as_str() {
                    "sequence" | "choice" | "all" => {
                        let particles = self.parse_particles(child, &child_scope)?;
                        let kind = match n.local.as_str() {
                            "sequence" => ParticleKind::Sequence(particles),
                            "choice" => ParticleKind::Choice(particles),
                            _ => ParticleKind::All(particles),
                        };
                        ct.content = Some(Particle::once(kind));
                    }
                    "attribute" => {
                        let decl = self.parse_attribute_decl(child, &child_scope, false)?;
                        ct.attributes.push(decl);
                    }
                    "anyAttribute" => {
                        ct.any_attribute = Some(self.parse_wildcard(child));
                    }
                    "complexContent" | "simpleContent" => {
                        for sub in element_children(self.doc, child) {
                            let sn = self.doc.name(sub)?;
                            if sn.namespace.as_deref() == Some(XSD_NS)
                                && (sn.local == "extension" || sn.local == "restriction")
                            {
                                let sub_scope = self.extend_scope(&child_scope, sub)?;
                                work.push((sub, sub_scope));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(ct)
    }

    fn parse_particles(&mut self, container: NodeId, scope: &Scope) -> Result<Vec<Particle>> {
        let mut out = Vec::new();
        for child in element_children(self.doc, container) {
            let n = self.doc.name(child)?;
            if n.namespace.as_deref() != Some(XSD_NS) {
                continue;
            }
            let child_scope = self.extend_scope(scope, child)?;
            let min = self
                .attr_value(child, "minOccurs")
                .and_then(|v| v.parse().ok())
                .unwrap_or(1);
            let max = match self.attr_value(child, "maxOccurs").as_deref() {
                Some("unbounded") => None,
                Some(v) => Some(v.parse().unwrap_or(1)),
                None => Some(1),
            };
            let kind = match n.local.as_str() {
                "element" => {
                    if let Some(reference) = self.attr_value(child, "ref") {
                        ParticleKind::Ref(self.resolve_qname(&reference, &child_scope))
                    } else {
                        let decl = self.parse_element_decl(child, &child_scope, false)?;
                        ParticleKind::Element(Box::new(decl))
                    }
                }
                "any" => ParticleKind::Any(self.parse_wildcard(child)),
                "sequence" => ParticleKind::Sequence(self.parse_particles(child, &child_scope)?),
                "choice" => ParticleKind::Choice(self.parse_particles(child, &child_scope)?),
                "all" => ParticleKind::All(self.parse_particles(child, &child_scope)?),
                "group" => {
                    for sub in element_children(self.doc, child) {
                        let sn = self.doc.name(sub)?;
                        if sn.namespace.as_deref() == Some(XSD_NS)
                            && matches!(sn.local.as_str(), "sequence" | "choice" | "all")
                        {
                            let sub_scope = self.extend_scope(&child_scope, sub)?;
                            let particles = self.parse_particles(sub, &sub_scope)?;
                            out.push(Particle {
                                min,
                                max,
                                kind: ParticleKind::Sequence(particles),
                            });
                        }
                    }
                    continue;
                }
                _ => continue,
            };
            out.push(Particle { min, max, kind });
        }
        Ok(out)
    }

    fn parse_wildcard(&self, id: NodeId) -> WildcardDecl {
        let namespace = self.attr_value(id, "namespace");
        let process = match self.attr_value(id, "processContents").as_deref() {
            Some("lax") => ProcessContents::Lax,
            Some("skip") => ProcessContents::Skip,
            _ => ProcessContents::Strict,
        };
        let not_namespace = self.attr_value(id, "notNamespace");
        let not_qname = self.attr_value(id, "notQName").unwrap_or_default();
        let tokens: Vec<&str> = not_qname.split_whitespace().collect();
        WildcardDecl {
            wildcard: Wildcard::new(
                namespace.as_deref(),
                match process {
                    ProcessContents::Strict => "strict",
                    ProcessContents::Lax => "lax",
                    ProcessContents::Skip => "skip",
                },
                not_namespace.as_deref(),
                &tokens,
            ),
            process,
        }
    }

    fn extend_scope(&self, base: &Scope, id: NodeId) -> Result<Scope> {
        let mut scope = base.clone();
        for decl in self.doc.namespace_declarations(id)? {
            scope.insert(decl.prefix, decl.uri);
        }
        Ok(scope)
    }

    fn attr_value(&self, id: NodeId, name: &str) -> Option<String> {
        self.doc.attributes(id).ok()?.iter().find_map(|a| {
            (a.name.namespace.is_none() && a.name.local == name).then(|| a.value.clone())
        })
    }

    fn attr_value_ns(&self, id: NodeId, namespace: &str, name: &str) -> Option<String> {
        self.doc.attributes(id).ok()?.iter().find_map(|a| {
            (a.name.namespace.as_deref() == Some(namespace) && a.name.local == name)
                .then(|| a.value.clone())
        })
    }

    fn resolve_qname(&self, value: &str, scope: &Scope) -> NameKey {
        let value = value.trim();
        if let Some((prefix, local)) = value.split_once(':') {
            let ns = scope
                .get(&Some(prefix.to_string()))
                .cloned()
                .filter(|s| !s.is_empty());
            NameKey {
                ns,
                local: local.to_string(),
            }
        } else {
            let ns = scope.get(&None).cloned().filter(|s| !s.is_empty());
            NameKey {
                ns,
                local: value.to_string(),
            }
        }
    }
}

fn element_children(doc: &Document, id: NodeId) -> Vec<NodeId> {
    match doc.children(id) {
        Ok(children) => children
            .into_iter()
            .filter_map(|c| match c {
                Child::Element(id) => Some(id),
                _ => None,
            })
            .collect(),
        Err(_) => Vec::new(),
    }
}
