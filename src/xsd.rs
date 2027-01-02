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

use crate::catalog::{Composition, Resolver, URIUtils};
use crate::document::{line_column, Child, Document, Error, NodeId, ParserPolicy, QName, Result};
use crate::lexical;
use crate::wildcard::{Namespace as WildcardNamespace, Wildcard};

const XSD_NS: &str = "http://www.w3.org/2001/XMLSchema";
const XSI_NS: &str = "http://www.w3.org/2001/XMLSchema-instance";

/// The XSD version a schema is compiled under.
///
/// `Auto` follows the schema's own version markers (`vc:minVersion`,
/// `@version`); `Xsd10` and `Xsd11` pin the version the facade checks
/// and reports (mirroring moxml/moxml-ruby's `schema_version:` option).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SchemaVersion {
    #[default]
    Auto,
    Xsd10,
    Xsd11,
}

impl SchemaVersion {
    /// Parses the public spelling: `auto`, `1.0`, or `1.1`.
    pub fn parse(value: &str) -> Result<SchemaVersion> {
        match value {
            "auto" => Ok(SchemaVersion::Auto),
            "1.0" => Ok(SchemaVersion::Xsd10),
            "1.1" => Ok(SchemaVersion::Xsd11),
            other => Err(Error::InvalidContent(format!(
                "schema_version must be auto, '1.0' or '1.1', got {other:?}"
            ))),
        }
    }

    /// The public spelling of this selection.
    pub fn as_str(&self) -> &'static str {
        match self {
            SchemaVersion::Auto => "auto",
            SchemaVersion::Xsd10 => "1.0",
            SchemaVersion::Xsd11 => "1.1",
        }
    }

    /// The pinned version for the schema checker, or `None` for `Auto`.
    pub fn explicit(&self) -> Option<&'static str> {
        match self {
            SchemaVersion::Auto => None,
            SchemaVersion::Xsd10 => Some("1.0"),
            SchemaVersion::Xsd11 => Some("1.1"),
        }
    }
}

/// Engine compile-error classes the facade re-evaluates itself rather
/// than trusting (mirrors moxml/moxml-ruby's `UNTRUSTED_ENGINE_ERRORS`).
pub const UNTRUSTED_ENGINE_ERRORS: &[&str] = &[
    "upa:",
    "pattern facet is not a supported regular expression",
    "facet-value:",
    "facet-applicability:",
    "a-props-correct:",
    "identity-constraint selector/field",
    "cos-elt-substs:",
    "cos-ct-extends:",
    "st-props-correct:",
    "derivation-ok:",
    // leptris reports this derivation-ok family without the rule
    // prefix; the facade's constraint checker re-evaluates the mixed /
    // element-only content-type rule (moxml/moxml-ruby#952).
    "the extension content type and its base must both be mixed or both element-only",
    "scc-no-xsi:",
    "src-annotation:",
    "src-include.1:",
    "src-element.2:",
    "duplicate attribute use:",
    "type-ref:",
    "cos-element-consistent:",
];

/// Whether an engine compile error belongs to a class the facade
/// re-evaluates instead of trusting.
pub fn untrusted_engine_error(engine_error: &str) -> bool {
    let message = engine_error
        .strip_prefix("invalid content: ")
        .unwrap_or(engine_error);
    UNTRUSTED_ENGINE_ERRORS
        .iter()
        .any(|prefix| message.starts_with(prefix))
}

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

/// Compile options for the XSD file/set faces: the schema version
/// selection and an optional OASIS XML Catalog resolver.
///
/// With a catalog resolver, `xs:include` / `xs:import` /
/// `xs:redefine` / `xs:override` `schemaLocation` references (and the
/// schema inputs themselves) are resolved through the catalog,
/// mirroring moxml-ruby's `Context#xsd_file(..., catalog:)` and
/// `#xsd_set(..., catalog:)`.
#[derive(Debug, Clone, Default)]
pub struct CompileOptions {
    schema_version: SchemaVersion,
    catalog: Option<Resolver>,
}

impl CompileOptions {
    /// Default options: automatic schema version, no catalog.
    pub fn new() -> CompileOptions {
        CompileOptions::default()
    }

    /// Sets the schema version selection.
    pub fn schema_version(mut self, version: SchemaVersion) -> CompileOptions {
        self.schema_version = version;
        self
    }

    /// Sets the catalog resolver used for schema inputs and
    /// `schemaLocation` references.
    pub fn catalog(mut self, resolver: Resolver) -> CompileOptions {
        self.catalog = Some(resolver);
        self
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
    simple_types: HashMap<NameKey, SimpleTypeDecl>,
    element_patterns: HashMap<String, Vec<regex::Regex>>,
    attribute_patterns: HashMap<String, Vec<regex::Regex>>,
    version: String,
    path: Option<PathBuf>,
    #[cfg(not(target_arch = "wasm32"))]
    native: Option<Arc<NativeSchema>>,
    #[cfg(not(target_arch = "wasm32"))]
    native_declarations: usize,
}

impl Schema {
    /// Compiles a schema document (a string of XML) into the
    /// validation face. A malformed schema, one whose root is not
    /// `xs:schema`, or one violating a Schema Component Constraint is
    /// an error.
    pub fn compile(xsd: &str) -> Result<Schema> {
        Schema::compile_with_version(xsd, SchemaVersion::Auto)
    }

    /// Compiles a schema document under an explicit schema version
    /// selection (`Auto` follows the schema's own `vc:minVersion` /
    /// `@version` markers).
    pub fn compile_with_version(xsd: &str, version: SchemaVersion) -> Result<Schema> {
        let findings =
            crate::xsd_constraints::check_schema(Some(xsd), None, &[], version.explicit());
        if let Some(first) = findings.first() {
            return Err(Error::InvalidContent(format!(
                "schema compile failed: {first}"
            )));
        }
        let mut schema = Schema::compile_structural(xsd)?;
        if let Some(explicit) = version.explicit() {
            schema.version = explicit.to_string();
        }
        Ok(schema)
    }

    fn compile_structural(xsd: &str) -> Result<Schema> {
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
            element_patterns: HashMap::new(),
            attribute_patterns: HashMap::new(),
            version: "1.0".into(),
            path: None,
            #[cfg(not(target_arch = "wasm32"))]
            native: None,
            #[cfg(not(target_arch = "wasm32"))]
            native_declarations: 0,
        };
        let (element_patterns, attribute_patterns) = build_pattern_index(xsd);
        schema.element_patterns = element_patterns;
        schema.attribute_patterns = attribute_patterns;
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
        Schema::compile_file_with_version(path, SchemaVersion::Auto)
    }

    /// Compiles an XSD schema from a file path under an explicit
    /// schema version selection.
    pub fn compile_file_with_version<P: AsRef<Path>>(
        path: P,
        schema_version: SchemaVersion,
    ) -> Result<Schema> {
        Schema::compile_file_with_options(
            path,
            &CompileOptions::new().schema_version(schema_version),
        )
    }

    /// Compiles an XSD schema from a file path (or URI) with compile
    /// options.
    ///
    /// With a catalog resolver, the input path/URI and every
    /// `xs:include` / `xs:import` / `xs:redefine` / `xs:override`
    /// `schemaLocation` resolve through the catalog; the schema graph
    /// is prepared in a private temporary directory and compiled from
    /// the rewritten root. Without a catalog the path is compiled
    /// directly by the engine, exactly as before.
    pub fn compile_file_with_options<P: AsRef<Path>>(
        path: P,
        options: &CompileOptions,
    ) -> Result<Schema> {
        let path_ref = path.as_ref();
        if let Some(resolver) = &options.catalog {
            let input = path_ref.to_string_lossy().into_owned();
            let composition = Composition::new(resolver.clone());
            let prepared = composition.prepare_xsd(std::slice::from_ref(&input))?;
            let root_path = prepared.root_paths()[0].clone();
            let root_source = prepared.root_sources()[0].clone();
            let schema_path = if path_ref.exists() {
                Some(path_ref.to_path_buf())
            } else {
                URIUtils::to_path(&prepared.root_locations()[0]).map(PathBuf::from)
            };
            return Schema::compile_file_prepared(
                &root_path,
                Some(&root_source),
                options.schema_version,
                schema_path,
            );
        }
        let source = std::fs::read_to_string(path_ref).ok();
        Schema::compile_file_prepared(
            path_ref,
            source.as_deref(),
            options.schema_version,
            Some(path_ref.to_path_buf()),
        )
    }

    fn compile_file_prepared(
        path_ref: &Path,
        structural_source: Option<&str>,
        schema_version: SchemaVersion,
        schema_path: Option<PathBuf>,
    ) -> Result<Schema> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            use crate::leptris_ffi as ffi;
            use std::ffi::CString;
            let path_str = path_ref.to_string_lossy();
            let cs = CString::new(path_str.as_ref())
                .map_err(|_| Error::InvalidContent("NUL in schema path".into()))?;
            let mut status: ffi::LeptrisStatus = 0;
            let ptr = unsafe { ffi::leptris_xsd_compile_file(cs.as_ptr(), &mut status) };
            if ptr.is_null() {
                return Err(Error::InvalidContent(unsafe { ffi::last_error() }));
            }
            if status != ffi::LEPTRIS_OK {
                let error = unsafe { ffi::cstr_to_string(ffi::leptris_xsd_error(ptr)) }
                    .unwrap_or_else(|| "XSD compile failed".into());
                if !untrusted_engine_error(&error) {
                    unsafe { ffi::leptris_xsd_free(ptr) };
                    return Err(Error::InvalidContent(format!(
                        "schema compile failed: {error}"
                    )));
                }
            }
            let paths_vec = vec![path_ref.to_path_buf()];
            let findings = crate::xsd_constraints::check_schema(
                None,
                Some(path_ref),
                &paths_vec,
                schema_version.explicit(),
            );
            if let Some(first) = findings.first() {
                unsafe { ffi::leptris_xsd_free(ptr) };
                return Err(Error::InvalidContent(format!(
                    "schema compile failed: {first}"
                )));
            }
            if let Some(explicit) = schema_version.explicit() {
                let dialect = if explicit == "1.1" { 1 } else { 0 };
                unsafe { ffi::leptris_xsd_set_processor_dialect(ptr, dialect) };
            }
            let engine_version = unsafe { ffi::cstr_to_string(ffi::leptris_xsd_version(ptr)) }
                .unwrap_or_else(|| "1.0".into());
            let version = schema_version
                .explicit()
                .map(String::from)
                .unwrap_or(engine_version);
            let declarations = unsafe { ffi::leptris_xsd_declaration_count(ptr) };
            let structural =
                structural_source.and_then(|source| Schema::compile_structural(source).ok());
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
                    element_patterns: HashMap::new(),
                    attribute_patterns: HashMap::new(),
                    version,
                    path: None,
                    native: None,
                    native_declarations: 0,
                },
            };
            schema.path = schema_path;
            schema.native = Some(Arc::new(NativeSchema { ptr }));
            schema.native_declarations = declarations;
            Ok(schema)
        }
        #[cfg(target_arch = "wasm32")]
        {
            let source = match structural_source {
                Some(source) => source.to_string(),
                None => std::fs::read_to_string(path_ref)
                    .map_err(|e| Error::InvalidContent(format!("cannot read schema: {e}")))?,
            };
            let mut schema = Schema::compile_with_version(&source, schema_version)?;
            schema.path = schema_path;
            Ok(schema)
        }
    }

    /// Compiles a set of schema documents (paths) into one schema:
    /// imports resolve across the whole set.
    pub fn compile_set<P: AsRef<Path>>(paths: &[P]) -> Result<Schema> {
        Schema::compile_set_with_version(paths, SchemaVersion::Auto)
    }

    /// Compiles a set of schema documents under an explicit schema
    /// version selection.
    pub fn compile_set_with_version<P: AsRef<Path>>(
        paths: &[P],
        schema_version: SchemaVersion,
    ) -> Result<Schema> {
        Schema::compile_set_with_options(
            paths,
            &CompileOptions::new().schema_version(schema_version),
        )
    }

    /// Compiles a set of schema documents (paths or URIs) into one
    /// schema with compile options.
    ///
    /// With a catalog resolver, every set member and every
    /// `schemaLocation` reference resolves through the catalog and the
    /// graph is prepared in a private temporary directory.
    pub fn compile_set_with_options<P: AsRef<Path>>(
        paths: &[P],
        options: &CompileOptions,
    ) -> Result<Schema> {
        if paths.is_empty() {
            return Err(Error::InvalidContent(
                "schema set needs at least one path".into(),
            ));
        }
        if let Some(resolver) = &options.catalog {
            let inputs: Vec<String> = paths
                .iter()
                .map(|path| path.as_ref().to_string_lossy().into_owned())
                .collect();
            let composition = Composition::new(resolver.clone());
            let prepared = composition.prepare_xsd(&inputs)?;
            let engine_paths: Vec<PathBuf> = prepared.root_paths().to_vec();
            let root_source = prepared.root_sources()[0].clone();
            let schema_path = if paths[0].as_ref().exists() {
                Some(paths[0].as_ref().to_path_buf())
            } else {
                URIUtils::to_path(&prepared.root_locations()[0]).map(PathBuf::from)
            };
            return Schema::compile_set_prepared(
                &engine_paths,
                Some(&root_source),
                options.schema_version,
                schema_path,
            );
        }
        let engine_paths: Vec<PathBuf> = paths
            .iter()
            .map(|path| path.as_ref().to_path_buf())
            .collect();
        let source = std::fs::read_to_string(&engine_paths[0]).ok();
        Schema::compile_set_prepared(
            &engine_paths,
            source.as_deref(),
            options.schema_version,
            Some(engine_paths[0].clone()),
        )
    }

    fn compile_set_prepared(
        engine_paths: &[PathBuf],
        structural_source: Option<&str>,
        schema_version: SchemaVersion,
        schema_path: Option<PathBuf>,
    ) -> Result<Schema> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            use crate::leptris_ffi as ffi;
            use std::ffi::CString;
            let c_paths: Vec<CString> = engine_paths
                .iter()
                .map(|p| {
                    CString::new(p.to_string_lossy().as_ref())
                        .map_err(|_| Error::InvalidContent("NUL in schema path".into()))
                })
                .collect::<Result<Vec<_>>>()?;
            let ptrs: Vec<*const std::os::raw::c_char> =
                c_paths.iter().map(|p| p.as_ptr()).collect();
            let mut status: ffi::LeptrisStatus = 0;
            let ptr =
                unsafe { ffi::leptris_xsd_compile_set(ptrs.as_ptr(), ptrs.len(), &mut status) };
            if ptr.is_null() {
                return Err(Error::InvalidContent(unsafe { ffi::last_error() }));
            }
            if status != ffi::LEPTRIS_OK {
                let error = unsafe { ffi::cstr_to_string(ffi::leptris_xsd_error(ptr)) }
                    .unwrap_or_else(|| "XSD compile failed".into());
                if !untrusted_engine_error(&error) {
                    unsafe { ffi::leptris_xsd_free(ptr) };
                    return Err(Error::InvalidContent(format!(
                        "schema compile failed: {error}"
                    )));
                }
            }
            let findings = crate::xsd_constraints::check_schema(
                None,
                None,
                engine_paths,
                schema_version.explicit(),
            );
            if let Some(first) = findings.first() {
                unsafe { ffi::leptris_xsd_free(ptr) };
                return Err(Error::InvalidContent(format!(
                    "schema compile failed: {first}"
                )));
            }
            if let Some(explicit) = schema_version.explicit() {
                let dialect = if explicit == "1.1" { 1 } else { 0 };
                unsafe { ffi::leptris_xsd_set_processor_dialect(ptr, dialect) };
            }
            let engine_version = unsafe { ffi::cstr_to_string(ffi::leptris_xsd_version(ptr)) }
                .unwrap_or_else(|| "1.0".into());
            let version = schema_version
                .explicit()
                .map(String::from)
                .unwrap_or(engine_version);
            let declarations = unsafe { ffi::leptris_xsd_declaration_count(ptr) };
            let structural =
                structural_source.and_then(|source| Schema::compile_structural(source).ok());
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
                    element_patterns: HashMap::new(),
                    attribute_patterns: HashMap::new(),
                    version,
                    path: None,
                    native: None,
                    native_declarations: 0,
                },
            };
            schema.path = schema_path;
            schema.native = Some(Arc::new(NativeSchema { ptr }));
            schema.native_declarations = declarations;
            Ok(schema)
        }
        #[cfg(target_arch = "wasm32")]
        {
            let source = match structural_source {
                Some(source) => source.to_string(),
                None => std::fs::read_to_string(&engine_paths[0])
                    .map_err(|e| Error::InvalidContent(format!("cannot read schema: {e}")))?,
            };
            let mut schema = Schema::compile_with_version(&source, schema_version)?;
            schema.path = schema_path;
            Ok(schema)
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
            let errors = native_validate(native, doc);
            return self.dismiss_pattern_findings(errors, doc);
        }
        self.validate_structural(doc)
    }

    /// Drops engine lexical findings that schema pattern facets accept
    /// (the Rust mirror of moxml/moxml-ruby's pattern dismissal, #464).
    fn dismiss_pattern_findings(
        &self,
        errors: Vec<ValidationError>,
        doc: &Document,
    ) -> Vec<ValidationError> {
        if self.element_patterns.is_empty() && self.attribute_patterns.is_empty() {
            return errors;
        }
        let Some((elements, attributes)) = self.pattern_vouch_table(doc) else {
            return errors;
        };
        errors
            .into_iter()
            .filter(|error| {
                let Some((kind, name)) = lexical_subject(&error.message) else {
                    return true;
                };
                let vouched = match kind.as_str() {
                    "element" => elements.get(&name).copied().unwrap_or(false),
                    "attribute" => attributes.get(&name).copied().unwrap_or(false),
                    _ => false,
                };
                !vouched
            })
            .collect()
    }

    fn pattern_vouch_table(
        &self,
        doc: &Document,
    ) -> Option<(HashMap<String, bool>, HashMap<String, bool>)> {
        let root = doc.root();
        let mut elements: HashMap<String, Vec<bool>> = HashMap::new();
        let mut attributes: HashMap<String, Vec<bool>> = HashMap::new();
        self.collect_pattern_witnesses(doc, root, &mut elements, &mut attributes);
        let collapse = |map: HashMap<String, Vec<bool>>| {
            map.into_iter()
                .map(|(name, matches)| {
                    let ok = !matches.is_empty() && matches.iter().all(|m| *m);
                    (name, ok)
                })
                .collect::<HashMap<_, _>>()
        };
        Some((collapse(elements), collapse(attributes)))
    }

    fn collect_pattern_witnesses(
        &self,
        doc: &Document,
        node: NodeId,
        elements: &mut HashMap<String, Vec<bool>>,
        attributes: &mut HashMap<String, Vec<bool>>,
    ) {
        for child in doc.child_elements(node).unwrap_or_default() {
            let cname = doc.name(child).map(|q| q.local.clone()).unwrap_or_default();
            if let Some(patterns) = self.element_patterns.get(&cname) {
                let text_only = doc
                    .child_elements(child)
                    .map(|kids| kids.is_empty())
                    .unwrap_or(false);
                let text = doc.text(child).unwrap_or_default();
                let ok = text_only && patterns.iter().any(|re| re.is_match(&text));
                elements.entry(cname).or_default().push(ok);
            }
            for attr in doc.attributes(child).unwrap_or(&[]) {
                if attr.name.namespace.as_deref() == Some(XSI_NS) {
                    continue;
                }
                if let Some(patterns) = self.attribute_patterns.get(&attr.name.local) {
                    let ok = patterns.iter().any(|re| re.is_match(&attr.value));
                    attributes
                        .entry(attr.name.local.clone())
                        .or_default()
                        .push(ok);
                }
            }
            self.collect_pattern_witnesses(doc, child, elements, attributes);
        }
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

    /// Content-model check for one element's child sequence.
    ///
    /// `element_name` is the local name of a top-level (global)
    /// `xs:element` declaration; `children` are the child elements'
    /// `(local_name, namespace_uri)` pairs in document order (`None`
    /// or an empty URI means no namespace).
    ///
    /// Answers `Some(true)` when the sequence satisfies the
    /// declaration's compiled content model (sequence/choice/all with
    /// occurrence bounds and `xs:any` wildcards), `Some(false)` when
    /// it does not, and `None` when `element_name` is not a top-level
    /// element declaration (the engine's `-1` contract; moxml-ruby's
    /// `content_valid?` raises `ArgumentError` on that case).
    ///
    /// On native targets a schema compiled through the engine
    /// ([`Schema::compile_file`] / [`Schema::compile_set`]) answers
    /// through `leptris_xsd_content_valid`; a string-compiled schema
    /// answers from the structural model with the same element,
    /// occurrence and wildcard semantics.
    pub fn content_valid(
        &self,
        element_name: &str,
        children: &[(&str, Option<&str>)],
    ) -> Option<bool> {
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(native) = &self.native {
            return native_content_valid(native, element_name, children);
        }
        self.content_valid_structural(element_name, children)
    }

    fn content_valid_structural(
        &self,
        element_name: &str,
        children: &[(&str, Option<&str>)],
    ) -> Option<bool> {
        let exact = NameKey {
            ns: self.target_namespace.clone(),
            local: element_name.to_string(),
        };
        let decl = self.elements.get(&exact).or_else(|| {
            self.elements
                .iter()
                .find(|(key, _)| key.local == element_name)
                .map(|(_, decl)| decl)
        })?;
        if decl.inline_simple.is_some() {
            return Some(children.is_empty());
        }
        if let Some(complex) = decl.inline_complex.as_deref() {
            return Some(match &complex.content {
                Some(model) => self.content_model_valid(model, children),
                None => children.is_empty(),
            });
        }
        let Some(type_ref) = &decl.type_ref else {
            // No type attribute: anyType accepts all content.
            return Some(true);
        };
        if type_ref.ns.as_deref() == Some(XSD_NS) || self.simple_types.contains_key(type_ref) {
            // Built-in or simpleType reference: text-only content.
            return Some(children.is_empty());
        }
        if let Some(complex) = self.complex_types.get(type_ref) {
            return Some(match &complex.content {
                Some(model) => self.content_model_valid(model, children),
                None => children.is_empty(),
            });
        }
        // Unknown type: accept-empty (the engine's contract).
        Some(children.is_empty())
    }

    fn content_model_valid(&self, model: &Particle, children: &[(&str, Option<&str>)]) -> bool {
        self.particle_ends(model, children, 0)
            .contains(&children.len())
    }

    /// Possible end positions after matching `particle` starting at
    /// `start`, honoring its occurrence window. A set-of-positions walk
    /// (like the engine's NFA) keeps alternatives from being committed
    /// greedily.
    fn particle_ends(
        &self,
        particle: &Particle,
        children: &[(&str, Option<&str>)],
        start: usize,
    ) -> Vec<usize> {
        let limit = particle.max.unwrap_or_else(|| {
            children
                .len()
                .saturating_add(particle.min)
                .saturating_add(1)
        });
        let mut reachable = vec![start];
        let mut accepted = Vec::new();
        if particle.min == 0 {
            accepted.push(start);
        }
        for count in 1..=limit {
            let mut next: Vec<usize> = Vec::new();
            for &pos in &reachable {
                for end in self.particle_kind_ends(&particle.kind, children, pos) {
                    if !next.contains(&end) {
                        next.push(end);
                    }
                }
            }
            next.sort_unstable();
            next.dedup();
            if next.is_empty() {
                break;
            }
            if count >= particle.min {
                for &end in &next {
                    if !accepted.contains(&end) {
                        accepted.push(end);
                    }
                }
            }
            if particle.max.is_none() && next == reachable && count >= particle.min {
                break;
            }
            reachable = next;
        }
        accepted.sort_unstable();
        accepted.dedup();
        accepted
    }

    fn particle_kind_ends(
        &self,
        kind: &ParticleKind,
        children: &[(&str, Option<&str>)],
        pos: usize,
    ) -> Vec<usize> {
        match kind {
            ParticleKind::Element(decl) => match children.get(pos) {
                Some(child) if self.element_particle_matches(decl, *child) => vec![pos + 1],
                _ => Vec::new(),
            },
            ParticleKind::Ref(target) => match children.get(pos) {
                Some(child) if self.resolve_ref(target, &child_name_key(*child)).is_some() => {
                    vec![pos + 1]
                }
                _ => Vec::new(),
            },
            ParticleKind::Any(wildcard) => match children.get(pos) {
                Some(child)
                    if wildcard.covers(child_ns(child.1), self.target_namespace.as_deref()) =>
                {
                    vec![pos + 1]
                }
                _ => Vec::new(),
            },
            ParticleKind::Sequence(particles) => {
                let mut positions = vec![pos];
                for particle in particles {
                    let mut next = Vec::new();
                    for &start in &positions {
                        for end in self.particle_ends(particle, children, start) {
                            if !next.contains(&end) {
                                next.push(end);
                            }
                        }
                    }
                    positions = next;
                    if positions.is_empty() {
                        break;
                    }
                }
                positions
            }
            ParticleKind::Choice(particles) => {
                let mut out = Vec::new();
                for particle in particles {
                    for end in self.particle_ends(particle, children, pos) {
                        if !out.contains(&end) {
                            out.push(end);
                        }
                    }
                }
                out.sort_unstable();
                out.dedup();
                out
            }
            ParticleKind::All(particles) => self.all_ends(particles, children, pos),
        }
    }

    /// Order-free `xs:all`: every end position whose segment can be
    /// assigned to the member particles within their occurrence
    /// windows.
    fn all_ends(
        &self,
        particles: &[Particle],
        children: &[(&str, Option<&str>)],
        start: usize,
    ) -> Vec<usize> {
        let mut ends = Vec::new();
        for end in start..=children.len() {
            if self.all_segment_matches(particles, &children[start..end]) {
                ends.push(end);
            }
        }
        ends
    }

    fn all_segment_matches(
        &self,
        particles: &[Particle],
        segment: &[(&str, Option<&str>)],
    ) -> bool {
        fn assign(
            schema: &Schema,
            particles: &[Particle],
            segment: &[(&str, Option<&str>)],
            index: usize,
            counts: &mut [usize],
        ) -> bool {
            if index == segment.len() {
                return particles
                    .iter()
                    .zip(counts.iter())
                    .all(|(particle, count)| *count >= particle.min);
            }
            let child = segment[index];
            for (slot, particle) in particles.iter().enumerate() {
                let max = particle.max.unwrap_or(usize::MAX);
                if counts[slot] >= max {
                    continue;
                }
                if schema.particle_kind_matches_child_once(&particle.kind, child) {
                    counts[slot] += 1;
                    if assign(schema, particles, segment, index + 1, counts) {
                        return true;
                    }
                    counts[slot] -= 1;
                }
            }
            false
        }
        let mut counts = vec![0usize; particles.len()];
        assign(self, particles, segment, 0, &mut counts)
    }

    fn particle_kind_matches_child_once(
        &self,
        kind: &ParticleKind,
        child: (&str, Option<&str>),
    ) -> bool {
        match kind {
            ParticleKind::Element(decl) => self.element_particle_matches(decl, child),
            ParticleKind::Ref(target) => self.resolve_ref(target, &child_name_key(child)).is_some(),
            ParticleKind::Any(wildcard) => {
                wildcard.covers(child_ns(child.1), self.target_namespace.as_deref())
            }
            ParticleKind::Sequence(_) | ParticleKind::Choice(_) | ParticleKind::All(_) => {
                let single = [child];
                self.particle_kind_ends(kind, &single, 0).contains(&1)
            }
        }
    }

    fn element_particle_matches(&self, decl: &ElementDecl, child: (&str, Option<&str>)) -> bool {
        if decl.qname.local != child.0 {
            return false;
        }
        let child_ns = child_ns(child.1);
        match decl.qname.ns.as_deref() {
            // A qualified particle admits its own namespace and (per
            // the engine's lenient #1871 posture) a no-namespace child.
            Some(particle_ns) => child_ns.is_none() || child_ns == Some(particle_ns),
            None => {
                if child_ns.is_none() {
                    return true;
                }
                // Engine's lenient no-global fallback for an unqualified
                // particle: a qualified child is admitted only when no
                // global declaration with that expanded name exists.
                !self.elements.contains_key(&NameKey {
                    ns: child_ns.map(str::to_string),
                    local: child.0.to_string(),
                })
            }
        }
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
        if let Some(type_key) = decl.simple_base() {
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
        if let Some(decl) = self.simple_types.get(type_key) {
            if let Some(base) = &decl.base {
                self.validate_simple_value(base, value, element, errors);
            }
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
                if let Some(tk) = decl.simple_base() {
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
                            if let Some(tk) = decl.simple_base() {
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
                            if let Some(tk) = decl.simple_base() {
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

/// Extracts the inner `(kind, name)` from an engine lexical finding:
/// `element 'elem' @8:22: attribute 'att': lexical value does not
/// match its type` → `("attribute", "att")`.
fn lexical_subject(message: &str) -> Option<(String, String)> {
    let rest = message.strip_suffix(": lexical value does not match its type")?;
    if !rest.contains(" @") {
        return None;
    }
    let (_, inner) = rest.rsplit_once(": ")?;
    let (kind, quoted) = inner.split_once(' ')?;
    if kind != "element" && kind != "attribute" {
        return None;
    }
    let name = quoted.strip_prefix('\'')?.strip_suffix('\'')?;
    Some((kind.to_string(), name.to_string()))
}

/// Indexes the pattern facets of a schema source for the dismissal
/// (the Rust mirror of `SchemaRules.index_patterns`).
fn build_pattern_index(
    source: &str,
) -> (
    HashMap<String, Vec<regex::Regex>>,
    HashMap<String, Vec<regex::Regex>>,
) {
    let policy = ParserPolicy {
        allow_doctype: true,
        ..ParserPolicy::default()
    };
    let Ok(doc) = Document::parse_with(source.as_bytes(), &policy) else {
        return (HashMap::new(), HashMap::new());
    };
    let root = doc.root();
    let root_local = doc.name(root).map(|q| q.local.clone()).unwrap_or_default();
    if root_local != "schema" {
        return (HashMap::new(), HashMap::new());
    }
    let mut named: HashMap<String, Vec<regex::Regex>> = HashMap::new();
    collect_named_patterns(&doc, root, &mut named);
    let mut element_sink: HashMap<String, Option<Vec<regex::Regex>>> = HashMap::new();
    let mut attribute_sink: HashMap<String, Option<Vec<regex::Regex>>> = HashMap::new();
    collect_decl_patterns(&doc, root, &named, &mut element_sink, &mut attribute_sink);
    let strip = |sink: HashMap<String, Option<Vec<regex::Regex>>>| {
        sink.into_iter()
            .filter_map(|(name, patterns)| patterns.map(|p| (name, p)))
            .collect::<HashMap<_, _>>()
    };
    (strip(element_sink), strip(attribute_sink))
}

fn collect_named_patterns(
    doc: &Document,
    node: NodeId,
    named: &mut HashMap<String, Vec<regex::Regex>>,
) {
    for child in doc.child_elements(node).unwrap_or_default() {
        let cname = doc.name(child).map(|q| q.local.clone()).unwrap_or_default();
        if cname == "simpleType" {
            if let Some(name) = plain_attr_value(doc, child, "name") {
                if let Some(patterns) = restriction_patterns(doc, child) {
                    named.insert(name, patterns);
                    continue;
                }
            }
        }
        collect_named_patterns(doc, child, named);
    }
}

fn plain_attr_value(doc: &Document, id: NodeId, name: &str) -> Option<String> {
    doc.attributes(id).ok()?.iter().find_map(|a| {
        let ns = a.name.namespace.as_deref().unwrap_or("");
        (ns.is_empty() && a.name.local == name).then(|| a.value.clone())
    })
}

fn restriction_patterns(doc: &Document, simple_type: NodeId) -> Option<Vec<regex::Regex>> {
    let restriction = doc
        .child_elements(simple_type)
        .ok()?
        .into_iter()
        .find(|child| {
            doc.name(*child)
                .map(|q| q.local == "restriction")
                .unwrap_or(false)
        })?;
    let facets: Vec<NodeId> = doc
        .child_elements(restriction)
        .ok()?
        .into_iter()
        .filter(|child| {
            doc.name(*child)
                .map(|q| q.local == "pattern")
                .unwrap_or(false)
        })
        .collect();
    let mut patterns = Vec::new();
    for facet in facets {
        let value = plain_attr_value(doc, facet, "value").unwrap_or_default();
        patterns.push(crate::xsd_regex::translate(&value)?);
    }
    Some(patterns)
}

fn collect_decl_patterns(
    doc: &Document,
    node: NodeId,
    named: &HashMap<String, Vec<regex::Regex>>,
    element_sink: &mut HashMap<String, Option<Vec<regex::Regex>>>,
    attribute_sink: &mut HashMap<String, Option<Vec<regex::Regex>>>,
) {
    for child in doc.child_elements(node).unwrap_or_default() {
        let cname = doc.name(child).map(|q| q.local.clone()).unwrap_or_default();
        if cname == "element" || cname == "attribute" {
            let patterns = decl_patterns(doc, child, named);
            let name = plain_attr_value(doc, child, "name");
            let sink = if cname == "element" {
                &mut *element_sink
            } else {
                &mut *attribute_sink
            };
            register_pattern(sink, name, patterns);
        }
        collect_decl_patterns(doc, child, named, element_sink, attribute_sink);
    }
}

fn decl_patterns(
    doc: &Document,
    decl: NodeId,
    named: &HashMap<String, Vec<regex::Regex>>,
) -> Option<Vec<regex::Regex>> {
    let inline = doc.child_elements(decl).ok()?.into_iter().find(|child| {
        doc.name(*child)
            .map(|q| q.local == "simpleType")
            .unwrap_or(false)
    });
    if let Some(inline) = inline {
        restriction_patterns(doc, inline)
    } else {
        let type_attr = plain_attr_value(doc, decl, "type")?;
        let local = type_attr.rsplit(':').next().unwrap_or(&type_attr);
        named.get(local).cloned()
    }
}

fn register_pattern(
    sink: &mut HashMap<String, Option<Vec<regex::Regex>>>,
    name: Option<String>,
    patterns: Option<Vec<regex::Regex>>,
) {
    let Some(name) = name else { return };
    let Some(patterns) = patterns else { return };
    if patterns.is_empty() {
        return;
    }
    match sink.entry(name) {
        std::collections::hash_map::Entry::Occupied(mut e) => {
            e.insert(None);
        }
        std::collections::hash_map::Entry::Vacant(e) => {
            e.insert(Some(patterns));
        }
    }
}

/// A child's effective namespace: `None` and an empty URI are both
/// "no namespace" (the engine's `child_ns = uri && uri[0]` rule).
fn child_ns(uri: Option<&str>) -> Option<&str> {
    uri.filter(|value| !value.is_empty())
}

fn child_name_key(child: (&str, Option<&str>)) -> NameKey {
    NameKey {
        ns: child_ns(child.1).map(str::to_string),
        local: child.0.to_string(),
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn native_content_valid(
    native: &NativeSchema,
    element_name: &str,
    children: &[(&str, Option<&str>)],
) -> Option<bool> {
    use crate::leptris_ffi as ffi;
    use std::ffi::CString;
    let element = CString::new(element_name).ok()?;
    let mut name_strings = Vec::with_capacity(children.len());
    let mut ns_strings = Vec::with_capacity(children.len());
    for (name, ns) in children {
        let Ok(name) = CString::new(*name) else {
            return Some(false);
        };
        name_strings.push(name);
        let ns = match child_ns(*ns) {
            Some(uri) => match CString::new(uri) {
                Ok(value) => Some(value),
                Err(_) => return Some(false),
            },
            None => None,
        };
        ns_strings.push(ns);
    }
    let name_ptrs: Vec<*const std::os::raw::c_char> =
        name_strings.iter().map(|name| name.as_ptr()).collect();
    let all_unqualified = ns_strings.iter().all(Option::is_none);
    let ns_ptrs: Option<Vec<*const std::os::raw::c_char>> = if all_unqualified {
        None
    } else {
        Some(
            ns_strings
                .iter()
                .map(|ns| ns.as_ref().map_or(std::ptr::null(), |uri| uri.as_ptr()))
                .collect(),
        )
    };
    let names_ptr: *const *const std::os::raw::c_char = if name_ptrs.is_empty() {
        std::ptr::null()
    } else {
        name_ptrs.as_ptr()
    };
    let ns_ptr: *const *const std::os::raw::c_char = ns_ptrs
        .as_ref()
        .map_or(std::ptr::null(), |ptrs| ptrs.as_ptr());
    let code = unsafe {
        ffi::leptris_xsd_content_valid(
            native.ptr,
            element.as_ptr(),
            names_ptr,
            ns_ptr,
            name_ptrs.len(),
        )
    };
    match code {
        1 => Some(true),
        0 => Some(false),
        _ => None,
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

/// Read-only description of an XSD element declaration, for completion
/// and hover (exposed for tooling such as `moxml::lsp`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ElementInfo {
    /// Local name of the element.
    pub name: String,
    /// Namespace of the declaration (`targetNamespace` when qualified).
    pub namespace: Option<String>,
    /// Referenced type name (`xs:string`, a schema type, or the base of
    /// an inline `xs:simpleType`); `None` for an anonymous complex type.
    pub type_name: Option<String>,
    /// `xs:annotation/xs:documentation` text, when present.
    pub documentation: Option<String>,
    /// Allowed child element local names in content-model order
    /// (substitution-group members included).
    pub children: Vec<String>,
    /// Attribute declarations on this element, in declaration order.
    pub attributes: Vec<AttributeInfo>,
    /// Enumeration facet values for a simple-typed element.
    pub enumerations: Vec<String>,
}

/// Read-only description of an XSD attribute declaration.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AttributeInfo {
    /// Local name of the attribute.
    pub name: String,
    /// Namespace of the declaration, when the attribute is qualified.
    pub namespace: Option<String>,
    /// Whether the attribute is `use="required"`.
    pub required: bool,
    /// Referenced (or inline base) type name.
    pub type_name: Option<String>,
    /// `xs:annotation/xs:documentation` text, when present.
    pub documentation: Option<String>,
    /// Enumeration facet values of the attribute's simple type.
    pub enumerations: Vec<String>,
}

/// Wildcard (`xs:any` / `xs:anyAttribute`) description for schema
/// introspection.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WildcardInfo {
    /// `strict`, `lax` or `skip`.
    pub process_contents: String,
}

/// One content-model particle (`xs:sequence`, `xs:choice`, `xs:all`,
/// `xs:element`, `xs:any`) exposed for schema-aware tooling such as the
/// MCP schema oracle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParticleInfo {
    /// Particle kind: `sequence`, `choice`, `all`, `element`, `any`.
    pub kind: String,
    /// Element local name for `element` particles.
    pub name: Option<String>,
    /// Element namespace for `element` particles.
    pub namespace: Option<String>,
    /// Referenced/inline type name for `element` particles.
    pub type_name: Option<String>,
    /// Element documentation, when present.
    pub documentation: Option<String>,
    /// Minimum occurrences (`minOccurs`).
    pub min_occurs: usize,
    /// Maximum occurrences (`None` = unbounded).
    pub max_occurs: Option<usize>,
    /// Nested particles for sequence/choice/all.
    pub children: Vec<ParticleInfo>,
    /// Wildcard process contents for `any` particles.
    pub process_contents: Option<String>,
}

/// Read-only model of an XSD element declaration: its [`ElementInfo`]
/// plus the ordered content-model particle tree and wildcards, for
/// schema-aware explanations.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ElementModel {
    /// Name, type, documentation, children and attributes.
    pub element: ElementInfo,
    /// Ordered content-model particles (`None` for simple/empty types).
    pub content: Option<ParticleInfo>,
    /// `xs:anyAttribute` wildcard, when declared.
    pub any_attribute: Option<WildcardInfo>,
    /// Whether the element is `nillable`.
    pub nillable: bool,
    /// Whether the element is `abstract`.
    pub abstract_: bool,
}

impl Schema {
    /// Local names of the globally declared elements, sorted.
    pub fn root_elements(&self) -> Vec<String> {
        let mut names: Vec<String> = self.elements.keys().map(|key| key.local.clone()).collect();
        names.sort();
        names.dedup();
        names
    }

    /// Completion/hover description of an element declaration, matched
    /// by local name (global declarations first, then inline
    /// declarations in content models).
    pub fn element_info(&self, local: &str) -> Option<ElementInfo> {
        let decl = self.find_element_decl(local)?;
        Some(self.element_info_for_decl(decl))
    }

    /// The schema's `targetNamespace`, when declared.
    pub fn target_namespace(&self) -> Option<&str> {
        self.target_namespace.as_deref()
    }

    /// Rich element model (content-model particles, wildcards and
    /// flags) for the first declaration matching `local`, global
    /// declarations first then inline declarations in content models.
    pub fn element_model(&self, local: &str) -> Option<ElementModel> {
        let decl = self.find_element_decl(local)?;
        Some(self.element_model_for_decl(decl))
    }

    /// Rich element model for a path of element names starting at a
    /// global declaration (`["invoice", "line"]` follows `invoice` then
    /// its `line` child declaration). Prefixes and positional
    /// predicates (`line[2]`) are ignored when resolving local names.
    pub fn element_model_at_path(&self, path: &[String]) -> Option<ElementModel> {
        let first = local_path_segment(path.first()?)?;
        let mut decl = self.find_global_element(&first)?;
        for segment in &path[1..] {
            let local = local_path_segment(segment)?;
            decl = self.find_child_decl(decl, &local)?;
        }
        Some(self.element_model_for_decl(decl))
    }

    fn find_global_element(&self, local: &str) -> Option<&ElementDecl> {
        let mut globals: Vec<&ElementDecl> = self
            .elements
            .values()
            .filter(|decl| decl.qname.local == local)
            .collect();
        globals.sort_by(|a, b| {
            let a_tns = a.qname.ns == self.target_namespace;
            let b_tns = b.qname.ns == self.target_namespace;
            b_tns
                .cmp(&a_tns)
                .then_with(|| a.qname.ns.cmp(&b.qname.ns))
                .then_with(|| a.qname.local.cmp(&b.qname.local))
        });
        globals.first().copied()
    }

    fn find_child_decl<'a>(
        &'a self,
        decl: &'a ElementDecl,
        local: &str,
    ) -> Option<&'a ElementDecl> {
        let complex = decl.inline_complex.as_deref().or_else(|| {
            decl.type_ref
                .as_ref()
                .and_then(|key| self.complex_types.get(key))
        })?;
        let particle = complex.content.as_ref()?;
        self.find_in_particle(particle, local)
    }

    fn decl_type_name(&self, decl: &ElementDecl) -> Option<String> {
        decl.type_ref
            .as_ref()
            .or_else(|| {
                decl.inline_simple
                    .as_ref()
                    .and_then(|decl| decl.base.as_ref())
            })
            .map(|key| self.display_type_name(key))
    }

    fn element_info_for_decl(&self, decl: &ElementDecl) -> ElementInfo {
        let complex = decl.inline_complex.as_deref().or_else(|| {
            decl.type_ref
                .as_ref()
                .and_then(|key| self.complex_types.get(key))
        });
        let type_name = self.decl_type_name(decl);
        let mut info = ElementInfo {
            name: decl.qname.local.clone(),
            namespace: decl.qname.ns.clone(),
            type_name,
            documentation: decl.documentation.clone(),
            ..ElementInfo::default()
        };
        if let Some(ct) = complex {
            info.children = self.child_element_names(ct);
            info.attributes = ct
                .attributes
                .iter()
                .map(|attribute| self.attribute_info(attribute))
                .collect();
            if info.documentation.is_none() {
                info.documentation = ct.documentation.clone();
            }
        } else {
            if let Some(inline) = &decl.inline_simple {
                info.enumerations = inline.enumerations.clone();
                if info.documentation.is_none() {
                    info.documentation = inline.documentation.clone();
                }
            }
            if info.enumerations.is_empty() {
                if let Some(key) = decl.simple_base() {
                    info.enumerations = self.simple_type_enumerations(key);
                }
            }
            if info.documentation.is_none() {
                if let Some(base) = decl.simple_base() {
                    info.documentation = self
                        .simple_types
                        .get(base)
                        .and_then(|simple| simple.documentation.clone());
                }
            }
        }
        info
    }

    fn element_model_for_decl(&self, decl: &ElementDecl) -> ElementModel {
        let complex = decl.inline_complex.as_deref().or_else(|| {
            decl.type_ref
                .as_ref()
                .and_then(|key| self.complex_types.get(key))
        });
        ElementModel {
            element: self.element_info_for_decl(decl),
            content: complex
                .and_then(|ct| ct.content.as_ref())
                .map(|particle| self.particle_info(particle)),
            any_attribute: complex
                .and_then(|ct| ct.any_attribute.as_ref())
                .map(|wildcard| WildcardInfo {
                    process_contents: process_contents_name(wildcard.process).to_string(),
                }),
            nillable: decl.nillable,
            abstract_: decl.abstract_,
        }
    }

    fn particle_info(&self, particle: &Particle) -> ParticleInfo {
        let mut info = ParticleInfo {
            kind: String::new(),
            name: None,
            namespace: None,
            type_name: None,
            documentation: None,
            min_occurs: particle.min,
            max_occurs: particle.max,
            children: Vec::new(),
            process_contents: None,
        };
        match &particle.kind {
            ParticleKind::Element(decl) => {
                info.kind = "element".to_string();
                info.name = Some(decl.qname.local.clone());
                info.namespace = decl.qname.ns.clone();
                info.type_name = self.decl_type_name(decl);
                info.documentation = decl.documentation.clone();
            }
            ParticleKind::Ref(key) => {
                info.kind = "element".to_string();
                info.name = Some(key.local.clone());
                info.namespace = key.ns.clone();
                if let Some(decl) = self.elements.get(key) {
                    info.type_name = self.decl_type_name(decl);
                    info.documentation = decl.documentation.clone();
                }
            }
            ParticleKind::Any(wildcard) => {
                info.kind = "any".to_string();
                info.process_contents = Some(process_contents_name(wildcard.process).to_string());
            }
            ParticleKind::Sequence(particles) => {
                info.kind = "sequence".to_string();
                info.children = particles.iter().map(|p| self.particle_info(p)).collect();
            }
            ParticleKind::Choice(particles) => {
                info.kind = "choice".to_string();
                info.children = particles.iter().map(|p| self.particle_info(p)).collect();
            }
            ParticleKind::All(particles) => {
                info.kind = "all".to_string();
                info.children = particles.iter().map(|p| self.particle_info(p)).collect();
            }
        }
        info
    }

    /// Enumeration facet values declared by the named simple type (a
    /// schema simple type or `xs:NAME` builtin; unknown types answer
    /// empty).
    pub fn enumerations(&self, type_name: &str) -> Vec<String> {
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
                    .find(|key| key.local == type_name)
                    .cloned()
                    .unwrap_or(candidate)
            }
        };
        self.simple_type_enumerations(&key)
    }

    fn display_type_name(&self, key: &NameKey) -> String {
        if key.ns.as_deref() == Some(XSD_NS) {
            format!("xs:{}", key.local)
        } else {
            key.local.clone()
        }
    }

    /// Follows a named simple type's restriction chain and returns the
    /// enumeration values it declares (cycle safe).
    fn simple_type_enumerations(&self, key: &NameKey) -> Vec<String> {
        let mut seen: Vec<NameKey> = Vec::new();
        let mut current = Some(key.clone());
        while let Some(candidate) = current {
            if seen.contains(&candidate) {
                break;
            }
            seen.push(candidate.clone());
            let Some(decl) = self.simple_types.get(&candidate) else {
                break;
            };
            if !decl.enumerations.is_empty() {
                return decl.enumerations.clone();
            }
            current = decl.base.clone();
        }
        Vec::new()
    }

    fn attribute_info(&self, decl: &AttributeDecl) -> AttributeInfo {
        let inline = decl.inline_simple.as_ref();
        let type_key = inline
            .and_then(|simple| simple.base.as_ref())
            .or(decl.type_ref.as_ref());
        let mut enumerations = inline
            .map(|simple| simple.enumerations.clone())
            .unwrap_or_default();
        if enumerations.is_empty() {
            if let Some(key) = type_key {
                enumerations = self.simple_type_enumerations(key);
            }
        }
        let documentation = decl
            .documentation
            .clone()
            .or_else(|| inline.and_then(|simple| simple.documentation.clone()))
            .or_else(|| {
                type_key
                    .and_then(|key| self.simple_types.get(key))
                    .and_then(|simple| simple.documentation.clone())
            });
        AttributeInfo {
            name: decl.qname.local.clone(),
            namespace: decl.qname.ns.clone(),
            required: decl.required,
            type_name: type_key.map(|key| self.display_type_name(key)),
            documentation,
            enumerations,
        }
    }

    fn child_element_names(&self, ct: &ComplexType) -> Vec<String> {
        let mut names = Vec::new();
        if let Some(content) = &ct.content {
            self.collect_particle_names(content, &mut names);
        }
        names
    }

    fn collect_particle_names(&self, particle: &Particle, names: &mut Vec<String>) {
        match &particle.kind {
            ParticleKind::Element(decl) => {
                push_unique(names, decl.qname.local.clone());
                self.push_substitution_members(&decl.qname, names);
            }
            ParticleKind::Ref(key) => {
                if let Some(decl) = self.elements.get(key) {
                    push_unique(names, decl.qname.local.clone());
                    self.push_substitution_members(key, names);
                } else {
                    push_unique(names, key.local.clone());
                }
            }
            ParticleKind::Any(_) => {}
            ParticleKind::Sequence(particles)
            | ParticleKind::Choice(particles)
            | ParticleKind::All(particles) => {
                for particle in particles {
                    self.collect_particle_names(particle, names);
                }
            }
        }
    }

    fn push_substitution_members(&self, head: &NameKey, names: &mut Vec<String>) {
        let mut members: Vec<&NameKey> = self
            .elements
            .iter()
            .filter(|(_, decl)| decl.substitution_group.as_ref() == Some(head))
            .map(|(key, _)| key)
            .collect();
        members.sort_by(|a, b| a.local.cmp(&b.local).then_with(|| a.ns.cmp(&b.ns)));
        for member in members {
            push_unique(names, member.local.clone());
        }
    }

    fn find_element_decl(&self, local: &str) -> Option<&ElementDecl> {
        let mut globals: Vec<&ElementDecl> = self
            .elements
            .values()
            .filter(|decl| decl.qname.local == local)
            .collect();
        globals.sort_by(|a, b| a.qname.ns.cmp(&b.qname.ns));
        if let Some(decl) = globals.first() {
            return Some(decl);
        }
        let mut type_keys: Vec<&NameKey> = self.complex_types.keys().collect();
        type_keys.sort_by(|a, b| a.local.cmp(&b.local).then_with(|| a.ns.cmp(&b.ns)));
        for key in type_keys {
            if let Some(decl) = self.find_in_complex(&self.complex_types[key], local) {
                return Some(decl);
            }
        }
        let mut element_keys: Vec<&NameKey> = self.elements.keys().collect();
        element_keys.sort_by(|a, b| a.local.cmp(&b.local).then_with(|| a.ns.cmp(&b.ns)));
        for key in element_keys {
            if let Some(decl) = self.find_in_decl(&self.elements[key], local) {
                return Some(decl);
            }
        }
        None
    }

    fn find_in_decl<'a>(&'a self, decl: &'a ElementDecl, local: &str) -> Option<&'a ElementDecl> {
        decl.inline_complex
            .as_deref()
            .and_then(|ct| self.find_in_complex(ct, local))
    }

    fn find_in_complex<'a>(&'a self, ct: &'a ComplexType, local: &str) -> Option<&'a ElementDecl> {
        ct.content
            .as_ref()
            .and_then(|particle| self.find_in_particle(particle, local))
    }

    fn find_in_particle<'a>(
        &'a self,
        particle: &'a Particle,
        local: &str,
    ) -> Option<&'a ElementDecl> {
        match &particle.kind {
            ParticleKind::Element(decl) => {
                if decl.qname.local == local {
                    Some(decl.as_ref())
                } else {
                    self.find_in_decl(decl, local)
                }
            }
            ParticleKind::Ref(key) => {
                if key.local == local {
                    self.elements.get(key)
                } else {
                    None
                }
            }
            ParticleKind::Any(_) => None,
            ParticleKind::Sequence(particles)
            | ParticleKind::Choice(particles)
            | ParticleKind::All(particles) => particles
                .iter()
                .find_map(|particle| self.find_in_particle(particle, local)),
        }
    }
}

fn local_path_segment(segment: &str) -> Option<String> {
    let segment = segment.trim();
    if segment.is_empty() || segment == "/" || segment.starts_with('@') {
        return None;
    }
    let without_predicate = segment.split('[').next().unwrap_or(segment).trim();
    let local = without_predicate
        .rsplit(':')
        .next()
        .unwrap_or(without_predicate)
        .trim();
    if local.is_empty() {
        None
    } else {
        Some(local.to_string())
    }
}

fn process_contents_name(process: ProcessContents) -> &'static str {
    match process {
        ProcessContents::Strict => "strict",
        ProcessContents::Lax => "lax",
        ProcessContents::Skip => "skip",
    }
}

fn push_unique(names: &mut Vec<String>, name: String) {
    if !names.contains(&name) {
        names.push(name);
    }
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
    inline_simple: Option<SimpleTypeDecl>,
    inline_complex: Option<Box<ComplexType>>,
    abstract_: bool,
    nillable: bool,
    substitution_group: Option<NameKey>,
    documentation: Option<String>,
}

impl ElementDecl {
    fn new(qname: NameKey) -> ElementDecl {
        ElementDecl {
            qname,
            type_ref: None,
            inline_simple: None,
            inline_complex: None,
            abstract_: false,
            nillable: false,
            substitution_group: None,
            documentation: None,
        }
    }

    /// The simple-type base this declaration validates against (inline
    /// `xs:simpleType` first, then the referenced type).
    fn simple_base(&self) -> Option<&NameKey> {
        self.inline_simple
            .as_ref()
            .and_then(|decl| decl.base.as_ref())
            .or(self.type_ref.as_ref())
    }
}

#[derive(Debug, Clone, Default)]
struct SimpleTypeDecl {
    base: Option<NameKey>,
    enumerations: Vec<String>,
    documentation: Option<String>,
}

#[derive(Debug, Clone)]
struct AttributeDecl {
    qname: NameKey,
    type_ref: Option<NameKey>,
    inline_simple: Option<SimpleTypeDecl>,
    required: bool,
    documentation: Option<String>,
}

impl AttributeDecl {
    /// The simple-type base this attribute validates against (inline
    /// `xs:simpleType` first, then the referenced type).
    fn simple_base(&self) -> Option<&NameKey> {
        self.inline_simple
            .as_ref()
            .and_then(|decl| decl.base.as_ref())
            .or(self.type_ref.as_ref())
    }
}

#[derive(Debug, Clone, Default)]
struct ComplexType {
    content: Option<Particle>,
    attributes: Vec<AttributeDecl>,
    any_attribute: Option<WildcardDecl>,
    documentation: Option<String>,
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
                    if let Some(name) = self.attr_value(child, "name") {
                        let decl = self.parse_simple_type(child, &child_scope)?;
                        let key = NameKey {
                            ns: self.schema.target_namespace.clone(),
                            local: name,
                        };
                        self.schema.simple_types.insert(key, decl);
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
        decl.documentation = self.documentation_of(id)?;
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
                    decl.inline_simple = Some(self.parse_simple_type(child, &child_scope)?);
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
            inline_simple: None,
            required: self.attr_value(id, "use").as_deref() == Some("required"),
            documentation: None,
        };
        decl.documentation = self.documentation_of(id)?;
        for child in element_children(self.doc, id) {
            let n = self.doc.name(child)?;
            if n.namespace.as_deref() == Some(XSD_NS) && n.local == "simpleType" {
                let child_scope = self.extend_scope(scope, child)?;
                decl.inline_simple = Some(self.parse_simple_type(child, &child_scope)?);
            }
        }
        Ok(decl)
    }

    fn parse_simple_type(&self, id: NodeId, scope: &Scope) -> Result<SimpleTypeDecl> {
        let mut decl = SimpleTypeDecl {
            base: None,
            enumerations: Vec::new(),
            documentation: self.documentation_of(id)?,
        };
        for child in element_children(self.doc, id) {
            let n = self.doc.name(child)?;
            if n.namespace.as_deref() != Some(XSD_NS) {
                continue;
            }
            if n.local != "restriction" && n.local != "extension" {
                continue;
            }
            let child_scope = self.extend_scope(scope, child)?;
            if let Some(base) = self.attr_value(child, "base") {
                decl.base = Some(self.resolve_qname(&base, &child_scope));
            }
            for facet in element_children(self.doc, child) {
                let facet_name = self.doc.name(facet)?;
                if facet_name.namespace.as_deref() != Some(XSD_NS) {
                    continue;
                }
                match facet_name.local.as_str() {
                    "enumeration" => {
                        if let Some(value) = self.attr_value(facet, "value") {
                            decl.enumerations.push(value);
                        }
                    }
                    "restriction" | "extension" if decl.base.is_none() => {
                        let facet_scope = self.extend_scope(&child_scope, facet)?;
                        if let Some(base) = self.attr_value(facet, "base") {
                            decl.base = Some(self.resolve_qname(&base, &facet_scope));
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(decl)
    }

    /// Concatenated `xs:annotation/xs:documentation` text of a schema
    /// component (multiple documentation elements join with a blank
    /// line); `None` when the component has no documentation.
    fn documentation_of(&self, id: NodeId) -> Result<Option<String>> {
        let mut parts: Vec<String> = Vec::new();
        for child in element_children(self.doc, id) {
            let name = self.doc.name(child)?;
            if name.namespace.as_deref() != Some(XSD_NS) || name.local != "annotation" {
                continue;
            }
            for sub in element_children(self.doc, child) {
                let sub_name = self.doc.name(sub)?;
                if sub_name.namespace.as_deref() != Some(XSD_NS)
                    || sub_name.local != "documentation"
                {
                    continue;
                }
                let text = self.doc.descendant_text(sub)?;
                let text = text.trim();
                if !text.is_empty() {
                    parts.push(text.to_string());
                }
            }
        }
        Ok(if parts.is_empty() {
            None
        } else {
            Some(parts.join("\n\n"))
        })
    }

    fn parse_complex_type(&mut self, id: NodeId, scope: &Scope) -> Result<ComplexType> {
        let mut ct = ComplexType {
            documentation: self.documentation_of(id)?,
            ..ComplexType::default()
        };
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
