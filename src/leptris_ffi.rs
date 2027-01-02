//! Direct bindings to libleptris C entry points not yet wrapped by the
//! `leptris` crate (XPath context/namespaces, XSLT, RELAX NG).
//! The engine library is linked by the `leptris` dependency; these
//! declarations resolve against the same symbols.
#![allow(non_camel_case_types)]
#![allow(dead_code)]

use std::os::raw::{c_char, c_int, c_longlong, c_uint, c_void};

pub type LeptrisStatus = c_int;
pub const LEPTRIS_OK: c_int = 0;
pub const LEPTRIS_ERROR_MEMORY: LeptrisStatus = -1;
pub const LEPTRIS_ERROR_PARSE: LeptrisStatus = -2;
pub const LEPTRIS_ERROR_XPATH: LeptrisStatus = -3;
pub const LEPTRIS_ERROR_NULL_ARG: LeptrisStatus = -4;
pub const LEPTRIS_ERROR_INVALID_ARG: LeptrisStatus = -5;
pub const LEPTRIS_ERROR_NOT_FOUND: LeptrisStatus = -6;
pub const LEPTRIS_ERROR_IO: LeptrisStatus = -7;
pub const LEPTRIS_ERROR_NOT_IMPLEMENTED: LeptrisStatus = -8;
pub const LEPTRIS_ERROR_NOT_SUPPORTED: LeptrisStatus = -9;

#[repr(C)]
pub struct LeptrisDocument {
    _private: [u8; 0],
}
#[repr(C)]
pub struct LeptrisElement {
    _private: [u8; 0],
}
#[repr(C)]
pub struct LeptrisNode {
    _private: [u8; 0],
}
#[repr(C)]
pub struct LeptrisXPathResult {
    _private: [u8; 0],
}
#[repr(C)]
pub struct LeptrisXPathNsSet {
    _private: [u8; 0],
}
#[repr(C)]
pub struct LeptrisXPathCompiled {
    _private: [u8; 0],
}
#[repr(C)]
pub struct LeptrisXPathVariableSet {
    _private: [u8; 0],
}
/// Opaque item-sequence builder for external XPath variable values
/// (`leptris_xpath_seq_*` / `leptris_xpath_variable_set_sequence`,
/// libleptris 1.10.45 / leptris#2766).
#[repr(C)]
pub struct LeptrisXPathSeq {
    _private: [u8; 0],
}
#[repr(C)]
pub struct LeptrisRelaxNg {
    _private: [u8; 0],
}
#[repr(C)]
pub struct LeptrisXslt {
    _private: [u8; 0],
}
#[repr(C)]
pub struct LeptrisXsdSchema {
    _private: [u8; 0],
}
#[repr(C)]
pub struct LeptrisDoctype {
    _private: [u8; 0],
}
#[repr(C)]
pub struct LeptrisXsdErrorRecord {
    pub kind: *const c_char,
    pub component: *const c_char,
    pub line: u32,
    pub column: u32,
    pub message: *const c_char,
}

pub type LeptrisNodeRef = *mut LeptrisNode;

/// Custom XPath/XSLT extension function handler: receives stringified
/// arguments and returns a `malloc`-allocated NUL-terminated string
/// (or NULL on error). The engine frees the returned string.
pub type LeptrisXPathFn = unsafe extern "C" fn(
    args: *const *const c_char,
    argc: c_int,
    user_data: *mut c_void,
) -> *mut c_char;

pub type LeptrisXPathResultType = c_int;
pub const LEPTRIS_XPATH_NODESET: c_int = 0;
pub const LEPTRIS_XPATH_BOOLEAN: c_int = 1;
pub const LEPTRIS_XPATH_NUMBER: c_int = 2;
pub const LEPTRIS_XPATH_STRING: c_int = 3;
/// XPath 3.0 function item (closure, named reference, partial
/// application or builtin closure): carried internally as a
/// one-member synthetic node whose content is a `\x03F*` carrier.
pub const LEPTRIS_XPATH_FUNCTION: c_int = 4;

/// XPath language version selector for `leptris_xpath_eval_versioned`
/// / `leptris_xpath_eval_with_options` (`LeptrisXPathVersion` in
/// libleptris types.h): strict 1.0, 2.0 grammar, 3.0 grammar or the
/// full 3.1 grammar (libleptris 1.10.45 / leptris#2767 adds the
/// 2.0/3.0 selectors).
pub type LeptrisXPathVersion = c_int;
pub const LEPTRIS_XPATH_10: LeptrisXPathVersion = 1;
pub const LEPTRIS_XPATH_20: LeptrisXPathVersion = 2;
pub const LEPTRIS_XPATH_31: LeptrisXPathVersion = 3;
pub const LEPTRIS_XPATH_30: LeptrisXPathVersion = 4;

/// Kind of one item in the typed result view
/// (`leptris_xpath_result_item_kind`, libleptris 1.10.44 / moxml #136).
pub type LeptrisXPathItemKind = c_int;
pub const LEPTRIS_XPATH_ITEM_NODE: LeptrisXPathItemKind = 0;
pub const LEPTRIS_XPATH_ITEM_ATOMIC: LeptrisXPathItemKind = 1;
pub const LEPTRIS_XPATH_ITEM_MAP: LeptrisXPathItemKind = 2;
pub const LEPTRIS_XPATH_ITEM_ARRAY: LeptrisXPathItemKind = 3;
pub const LEPTRIS_XPATH_ITEM_FUNCTION: LeptrisXPathItemKind = 4;

/// Kind of an XPath 3.0/4.0 function item
/// (`leptris_xpath_function_kind`).
pub type LeptrisXPathFunctionKind = c_int;
pub const LEPTRIS_XPATH_FN_NAMED: LeptrisXPathFunctionKind = 0;
pub const LEPTRIS_XPATH_FN_INLINE: LeptrisXPathFunctionKind = 1;
pub const LEPTRIS_XPATH_FN_PARTIAL: LeptrisXPathFunctionKind = 2;
pub const LEPTRIS_XPATH_FN_BUILTIN: LeptrisXPathFunctionKind = 3;

/// Evaluation options for `leptris_xpath_eval_with_options`
/// (append-only ABI: pass `struct_size = size_of`). When `has_clock`
/// is set, `current-dateTime()`, `current-date()`, `current-time()`
/// and `fn:implicit-timezone()` read this instant/offset instead of
/// the system clock.
#[repr(C)]
pub struct LeptrisXPathEvalOptions {
    pub struct_size: usize,
    pub has_clock: c_int,
    pub current_time: c_longlong,
    pub has_timezone: c_int,
    pub tz_offset_minutes: c_int,
    pub flags: c_uint,
}

pub type LeptrisXPathNodeKind = c_int;
pub const LEPTRIS_XPATH_NODE_ELEMENT: c_int = 0;
pub const LEPTRIS_XPATH_NODE_ATTRIBUTE: c_int = 1;
pub const LEPTRIS_XPATH_NODE_TEXT: c_int = 2;
pub const LEPTRIS_XPATH_NODE_OTHER: c_int = 3;

pub const LEPTRIS_NODE_TYPE_ELEMENT: c_int = 0;
pub const LEPTRIS_NODE_TYPE_TEXT: c_int = 1;
pub const LEPTRIS_NODE_TYPE_COMMENT: c_int = 2;
pub const LEPTRIS_NODE_TYPE_CDATA: c_int = 3;
pub const LEPTRIS_NODE_TYPE_PI: c_int = 4;
pub const LEPTRIS_NODE_TYPE_DOCTYPE: c_int = 5;
pub const LEPTRIS_NODE_TYPE_ATTRIBUTE: c_int = 6;
pub const LEPTRIS_NODE_TYPE_DOCUMENT: c_int = 9;
pub const LEPTRIS_NODE_TYPE_ENTITY_REF: c_int = 10;

/// Subtree digest flags (`LeptrisDigestFlags` in libleptris types.h).
pub type LeptrisDigestFlags = c_int;
pub const LEPTRIS_DIGEST_DEFAULT: LeptrisDigestFlags = 0;
/// Skip whitespace-only text nodes entirely.
pub const LEPTRIS_DIGEST_DROP_WS_TEXT: LeptrisDigestFlags = 1;
/// Hash attributes in document order instead of the sorted canonical
/// order.
pub const LEPTRIS_DIGEST_ATTR_ORDER: LeptrisDigestFlags = 2;

extern "C" {
    pub fn leptris_version_components(major: *mut c_int, minor: *mut c_int, patch: *mut c_int);
    pub fn leptris_parse_string(
        xml: *const c_char,
        length: usize,
        status: *mut LeptrisStatus,
    ) -> *mut LeptrisDocument;
    pub fn leptris_parse_html_string(
        html: *const c_char,
        length: usize,
        status: *mut LeptrisStatus,
    ) -> *mut LeptrisDocument;
    pub fn leptris_parse_html4_string(
        html: *const c_char,
        length: usize,
        status: *mut LeptrisStatus,
    ) -> *mut LeptrisDocument;
    pub fn leptris_document_internal_subset(doc: *mut LeptrisDocument) -> *mut LeptrisDoctype;
    pub fn leptris_doctype_get_name(dt: *mut LeptrisDoctype) -> *const c_char;
    pub fn leptris_doctype_get_public_id(dt: *mut LeptrisDoctype) -> *const c_char;
    pub fn leptris_doctype_get_system_id(dt: *mut LeptrisDoctype) -> *const c_char;
    pub fn leptris_doctype_get_internal_subset(dt: *mut LeptrisDoctype) -> *const c_char;
    pub fn leptris_document_free(doc: *mut LeptrisDocument);
    pub fn leptris_document_first_child(doc: *mut LeptrisDocument) -> LeptrisNodeRef;
    pub fn leptris_node_get_type(node: LeptrisNodeRef) -> c_int;
    pub fn leptris_node_first_child(node: LeptrisNodeRef) -> LeptrisNodeRef;
    pub fn leptris_node_next_sibling(node: LeptrisNodeRef) -> LeptrisNodeRef;
    /// Content-defined 64-bit Merkle digest of a subtree's content
    /// (libleptris #869): element name/prefix/resolved namespace URI,
    /// attributes sorted by (namespace URI, local name) and
    /// first-wins deduplicated, children hashed in document order;
    /// text/CDATA/comment/PI hash their content. NULL hashes to 0.
    pub fn leptris_node_digest(node: LeptrisNodeRef, flags: LeptrisDigestFlags) -> u64;
    pub fn leptris_element_as_node(elem: *mut LeptrisElement) -> LeptrisNodeRef;
    pub fn leptris_node_as_element(node: LeptrisNodeRef) -> *mut LeptrisElement;
    pub fn leptris_last_error() -> *const c_char;
    pub fn leptris_document_last_error(doc: *mut LeptrisDocument) -> *const c_char;
    /// Document URI / base URI (`leptris#2278`): the document-uri
    /// property `fn:document-uri()` answers and the root
    /// `fn:base-uri()` resolves `xml:base` against.
    pub fn leptris_document_uri(doc: *mut LeptrisDocument) -> *const c_char;
    /// Sets the document URI (copied; NULL or "" clears it).
    pub fn leptris_document_set_uri(doc: *mut LeptrisDocument, uri: *const c_char)
        -> LeptrisStatus;

    pub fn leptris_xpath_eval(
        doc: *mut LeptrisDocument,
        context: *mut LeptrisElement,
        expression: *const c_char,
    ) -> *mut LeptrisXPathResult;
    pub fn leptris_xpath_eval_with_vars_context(
        doc: *mut LeptrisDocument,
        context: *mut LeptrisElement,
        expression: *const c_char,
        variables: *mut LeptrisXPathVariableSet,
    ) -> *mut LeptrisXPathResult;
    /// Evaluates with variables, namespaces, a pinned language version
    /// and evaluation options (injected clock/timezone; libleptris
    /// 1.10.44, moxml #136).
    pub fn leptris_xpath_eval_with_options(
        doc: *mut LeptrisDocument,
        context: *mut LeptrisElement,
        expression: *const c_char,
        variables: *mut LeptrisXPathVariableSet,
        namespaces: *mut LeptrisXPathNsSet,
        version: LeptrisXPathVersion,
        options: *const LeptrisXPathEvalOptions,
        status: *mut LeptrisStatus,
    ) -> *mut LeptrisXPathResult;
    pub fn leptris_xpath_eval_ns(
        doc: *mut LeptrisDocument,
        context: *mut LeptrisElement,
        expression: *const c_char,
        ns: *mut LeptrisXPathNsSet,
    ) -> *mut LeptrisXPathResult;
    pub fn leptris_xpath_result_type(result: *mut LeptrisXPathResult) -> LeptrisXPathResultType;
    pub fn leptris_xpath_result_count(result: *mut LeptrisXPathResult) -> usize;
    pub fn leptris_xpath_result_get_node(
        result: *mut LeptrisXPathResult,
        index: usize,
    ) -> LeptrisNodeRef;
    pub fn leptris_xpath_result_node_kind(
        result: *mut LeptrisXPathResult,
        index: usize,
    ) -> LeptrisXPathNodeKind;
    pub fn leptris_xpath_result_node_name(
        result: *mut LeptrisXPathResult,
        index: usize,
    ) -> *const c_char;
    pub fn leptris_xpath_result_node_value(
        result: *mut LeptrisXPathResult,
        index: usize,
    ) -> *const c_char;
    pub fn leptris_xpath_result_node_owner(
        result: *mut LeptrisXPathResult,
        index: usize,
    ) -> *mut LeptrisElement;
    pub fn leptris_xpath_result_boolean(result: *mut LeptrisXPathResult) -> c_int;
    pub fn leptris_xpath_result_number(result: *mut LeptrisXPathResult) -> f64;
    pub fn leptris_xpath_result_string(result: *mut LeptrisXPathResult) -> *mut c_char;
    pub fn leptris_xpath_result_free(result: *mut LeptrisXPathResult);
    pub fn leptris_free_string(s: *mut c_char);

    // ---- Typed result view (libleptris 1.10.44, moxml #136) ----
    /// Typed-atom type name of a single-atomic result (`xs:date`,
    /// `xs:dateTime`, `xs:QName`, ...), or NULL for untyped/string-class
    /// atoms and non-scalar results. Static string.
    pub fn leptris_xpath_result_atomic_type(result: *mut LeptrisXPathResult) -> *const c_char;
    /// True when a NUMBER result carries an exact int64 value.
    pub fn leptris_xpath_result_is_int(result: *mut LeptrisXPathResult) -> c_int;
    /// Exact int64 value of an integer-fidelity NUMBER result.
    pub fn leptris_xpath_result_int_value(result: *mut LeptrisXPathResult) -> c_longlong;
    /// Canonical lexical form carried by a single-atomic result
    /// (decimal spelling / `{uri}local` QName), owned by the result.
    pub fn leptris_xpath_result_decimal_lex(result: *mut LeptrisXPathResult) -> *const c_char;
    /// Number of items in the typed result view.
    pub fn leptris_xpath_result_item_count(result: *mut LeptrisXPathResult) -> usize;
    /// Kind of item `index` in the typed result view.
    pub fn leptris_xpath_result_item_kind(
        result: *mut LeptrisXPathResult,
        index: usize,
    ) -> LeptrisXPathItemKind;
    /// Atomic type name of item `index`, or NULL for nodes, maps,
    /// arrays and function items. Static string.
    pub fn leptris_xpath_result_item_atomic_type(
        result: *mut LeptrisXPathResult,
        index: usize,
    ) -> *const c_char;
    /// Lexical string value of item `index` (type marker stripped,
    /// QName lexical name). Caller frees with `leptris_free_string`.
    pub fn leptris_xpath_result_item_string(
        result: *mut LeptrisXPathResult,
        index: usize,
    ) -> *mut c_char;
    /// Raw carrier bytes of a synthetic sequence member (including its
    /// leading type marker), owned by the result.
    pub fn leptris_xpath_result_item_raw(
        result: *mut LeptrisXPathResult,
        index: usize,
    ) -> *const c_char;

    // ---- Function-item introspection (libleptris 1.10.44) ----
    pub fn leptris_xpath_function_kind(result: *mut LeptrisXPathResult)
        -> LeptrisXPathFunctionKind;
    /// Lexical name of a named function reference; caller frees with
    /// `leptris_free_string`.
    pub fn leptris_xpath_function_name(result: *mut LeptrisXPathResult) -> *mut c_char;
    pub fn leptris_xpath_function_arity(result: *mut LeptrisXPathResult) -> c_int;
    pub fn leptris_xpath_function_param_count(result: *mut LeptrisXPathResult) -> usize;
    /// Inline parameter name; caller frees with `leptris_free_string`.
    pub fn leptris_xpath_function_param_name(
        result: *mut LeptrisXPathResult,
        index: usize,
    ) -> *mut c_char;
    /// Inline parameter `as` sequence type; caller frees with
    /// `leptris_free_string`.
    pub fn leptris_xpath_function_param_type(
        result: *mut LeptrisXPathResult,
        index: usize,
    ) -> *mut c_char;
    /// Inline `as` return sequence type; caller frees with
    /// `leptris_free_string`.
    pub fn leptris_xpath_function_return_type(result: *mut LeptrisXPathResult) -> *mut c_char;
    pub fn leptris_xpath_function_bound_count(result: *mut LeptrisXPathResult) -> usize;
    pub fn leptris_xpath_function_bound_position(
        result: *mut LeptrisXPathResult,
        index: usize,
    ) -> c_int;
    /// Bound argument value of a partial application; caller frees with
    /// `leptris_free_string`.
    pub fn leptris_xpath_function_bound_value(
        result: *mut LeptrisXPathResult,
        bound_index: usize,
    ) -> *mut c_char;

    pub fn leptris_xpath_compile(expression: *const c_char) -> *mut LeptrisXPathCompiled;
    pub fn leptris_xpath_compiled_free(compiled: *mut LeptrisXPathCompiled);
    pub fn leptris_xpath_register_function(
        doc: *mut LeptrisDocument,
        name: *const c_char,
        function: LeptrisXPathFn,
        user_data: *mut c_void,
    ) -> LeptrisStatus;
    pub fn leptris_xpath_function_supported(function_name: *const c_char) -> c_int;
    pub fn leptris_xpath_compiled_eval_ns_vars(
        compiled: *mut LeptrisXPathCompiled,
        doc: *mut LeptrisDocument,
        context: *mut LeptrisElement,
        ns: *mut LeptrisXPathNsSet,
        variables: *mut LeptrisXPathVariableSet,
    ) -> *mut LeptrisXPathResult;

    pub fn leptris_xpath_ns_set_new() -> *mut LeptrisXPathNsSet;
    pub fn leptris_xpath_ns_set_free(set: *mut LeptrisXPathNsSet);
    pub fn leptris_xpath_ns_set_add(
        set: *mut LeptrisXPathNsSet,
        prefix: *const c_char,
        uri: *const c_char,
    ) -> LeptrisStatus;

    pub fn leptris_xpath_variable_set_new() -> *mut LeptrisXPathVariableSet;
    pub fn leptris_xpath_variable_set_free(set: *mut LeptrisXPathVariableSet);
    pub fn leptris_xpath_variable_set_boolean(
        set: *mut LeptrisXPathVariableSet,
        name: *const c_char,
        value: c_int,
    ) -> LeptrisStatus;
    pub fn leptris_xpath_variable_set_number(
        set: *mut LeptrisXPathVariableSet,
        name: *const c_char,
        value: f64,
    ) -> LeptrisStatus;
    pub fn leptris_xpath_variable_set_string(
        set: *mut LeptrisXPathVariableSet,
        name: *const c_char,
        value: *const c_char,
    ) -> LeptrisStatus;

    /// Sequence-valued external variable builder (libleptris 1.10.45 /
    /// leptris#2766): `leptris_xpath_seq_new` creates an item builder,
    /// the `add_*` calls append items, and
    /// `leptris_xpath_variable_set_sequence` copies the sequence into
    /// the variable set (replacing any previous binding of that name);
    /// the builder is freed with `leptris_xpath_seq_free`.
    pub fn leptris_xpath_seq_new() -> *mut LeptrisXPathSeq;
    pub fn leptris_xpath_seq_free(seq: *mut LeptrisXPathSeq);
    pub fn leptris_xpath_seq_count(seq: *const LeptrisXPathSeq) -> usize;
    pub fn leptris_xpath_seq_add_string(
        seq: *mut LeptrisXPathSeq,
        value: *const c_char,
    ) -> LeptrisStatus;
    pub fn leptris_xpath_seq_add_typed_string(
        seq: *mut LeptrisXPathSeq,
        type_name: *const c_char,
        lexical: *const c_char,
    ) -> LeptrisStatus;
    pub fn leptris_xpath_seq_add_boolean(seq: *mut LeptrisXPathSeq, value: c_int) -> LeptrisStatus;
    pub fn leptris_xpath_seq_add_int(seq: *mut LeptrisXPathSeq, value: c_longlong)
        -> LeptrisStatus;
    pub fn leptris_xpath_seq_add_number(seq: *mut LeptrisXPathSeq, value: f64) -> LeptrisStatus;
    pub fn leptris_xpath_seq_add_node(
        seq: *mut LeptrisXPathSeq,
        node: LeptrisNodeRef,
    ) -> LeptrisStatus;
    pub fn leptris_xpath_seq_add_raw(
        seq: *mut LeptrisXPathSeq,
        raw: *const c_char,
    ) -> LeptrisStatus;
    pub fn leptris_xpath_variable_set_sequence(
        set: *mut LeptrisXPathVariableSet,
        name: *const c_char,
        seq: *const LeptrisXPathSeq,
    ) -> LeptrisStatus;

    pub fn leptris_xslt_parse(stylesheet_xml: *const c_char, len: usize) -> *mut LeptrisXslt;
    pub fn leptris_xslt_free(xslt: *mut LeptrisXslt);
    pub fn leptris_xslt_apply(
        xslt: *mut LeptrisXslt,
        doc: *mut LeptrisDocument,
    ) -> *mut LeptrisDocument;
    pub fn leptris_xslt_apply_string(
        xslt: *mut LeptrisXslt,
        doc: *mut LeptrisDocument,
    ) -> *mut c_char;
    pub fn leptris_xslt_apply_string_params(
        xslt: *mut LeptrisXslt,
        doc: *mut LeptrisDocument,
        pairs: *const *const c_char,
        count: usize,
    ) -> *mut c_char;
    pub fn leptris_xslt_parse_ex(
        stylesheet_xml: *const c_char,
        len: usize,
        opts: *const LeptrisXsltCompileOptions,
    ) -> *mut LeptrisXslt;
    pub fn leptris_xslt_parse_file_ex(
        path: *const c_char,
        opts: *const LeptrisXsltCompileOptions,
    ) -> *mut LeptrisXslt;
    pub fn leptris_xslt_is_schema_aware(xslt: *mut LeptrisXslt) -> c_int;
    pub fn leptris_xslt_validate_source(
        xslt: *mut LeptrisXslt,
        doc: *mut LeptrisDocument,
        validation_mode: c_uint,
        errbuf: *mut c_char,
        errcap: usize,
    ) -> LeptrisStatus;
    pub fn leptris_xslt_check_streamable(
        xslt: *mut LeptrisXslt,
        errbuf: *mut c_char,
        errcap: usize,
    ) -> LeptrisStatus;
    pub fn leptris_xslt_apply_stream(
        xslt: *mut LeptrisXslt,
        xml: *const c_char,
        len: usize,
        out: *const LeptrisXsltOutputStream,
        opts: *const LeptrisXsltStreamOptions,
        errbuf: *mut c_char,
        errcap: usize,
    ) -> LeptrisStatus;
    pub fn leptris_xslt_apply_stream_file(
        xslt: *mut LeptrisXslt,
        path: *const c_char,
        out: *const LeptrisXsltOutputStream,
        opts: *const LeptrisXsltStreamOptions,
        errbuf: *mut c_char,
        errcap: usize,
    ) -> LeptrisStatus;
    pub fn leptris_alloc_buffer(len: usize) -> *mut c_char;

    pub fn leptris_rng_parse(
        schema: *const c_char,
        len: usize,
        status: *mut LeptrisStatus,
    ) -> *mut LeptrisRelaxNg;
    pub fn leptris_rng_parse_file(
        path: *const c_char,
        status: *mut LeptrisStatus,
    ) -> *mut LeptrisRelaxNg;
    pub fn leptris_rng_free(rng: *mut LeptrisRelaxNg);
    pub fn leptris_rng_validate(rng: *mut LeptrisRelaxNg, doc: *mut LeptrisDocument) -> c_int;
    pub fn leptris_rng_error(rng: *mut LeptrisRelaxNg) -> *const c_char;
    pub fn leptris_rng_error_count(rng: *mut LeptrisRelaxNg) -> usize;
    pub fn leptris_rng_error_message(rng: *mut LeptrisRelaxNg, i: usize) -> *const c_char;
    pub fn leptris_rng_error_line(rng: *mut LeptrisRelaxNg, i: usize) -> c_int;
    pub fn leptris_rng_error_column(rng: *mut LeptrisRelaxNg, i: usize) -> c_int;

    pub fn leptris_xsd_compile(
        xsd: *const c_char,
        len: usize,
        status: *mut LeptrisStatus,
    ) -> *mut LeptrisXsdSchema;
    pub fn leptris_xsd_compile_file(
        path: *const c_char,
        status: *mut LeptrisStatus,
    ) -> *mut LeptrisXsdSchema;
    pub fn leptris_xsd_compile_set(
        paths: *const *const c_char,
        count: usize,
        status: *mut LeptrisStatus,
    ) -> *mut LeptrisXsdSchema;
    pub fn leptris_xsd_free(schema: *mut LeptrisXsdSchema);
    pub fn leptris_xsd_validate(schema: *mut LeptrisXsdSchema, doc: *mut LeptrisDocument) -> c_int;
    /// Content-model check for one element's child sequence: 1 valid,
    /// 0 invalid, -1 unknown element declaration. `child_ns` may be
    /// NULL (all children unqualified).
    pub fn leptris_xsd_content_valid(
        schema: *mut LeptrisXsdSchema,
        element_name: *const c_char,
        child_names: *const *const c_char,
        child_ns: *const *const c_char,
        child_count: usize,
    ) -> c_int;
    pub fn leptris_xsd_error(schema: *mut LeptrisXsdSchema) -> *const c_char;
    pub fn leptris_xsd_error_count(schema: *mut LeptrisXsdSchema) -> usize;
    pub fn leptris_xsd_error_at(schema: *mut LeptrisXsdSchema, i: usize) -> *const c_char;
    pub fn leptris_xsd_error_report(
        schema: *mut LeptrisXsdSchema,
        out: *mut *const LeptrisXsdErrorRecord,
    ) -> usize;
    pub fn leptris_xsd_version(schema: *mut LeptrisXsdSchema) -> *const c_char;
    pub fn leptris_xsd_set_processor_dialect(
        schema: *mut LeptrisXsdSchema,
        dialect_11: c_int,
    ) -> c_int;
    pub fn leptris_xsd_declaration_count(schema: *mut LeptrisXsdSchema) -> usize;
}

pub unsafe fn cstr_to_string(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    Some(std::ffi::CStr::from_ptr(ptr).to_string_lossy().into_owned())
}

pub unsafe fn last_error() -> String {
    cstr_to_string(leptris_last_error()).unwrap_or_else(|| "unknown libleptris error".into())
}

pub unsafe fn doc_error(doc: *mut LeptrisDocument) -> String {
    cstr_to_string(leptris_document_last_error(doc))
        .unwrap_or_else(|| "unknown libleptris error".into())
}

/// The per-document error snapshot when the engine recorded one
/// (XPath evaluation and XSLT transform failures snapshot their
/// reason onto the source document), `None` otherwise.
pub unsafe fn doc_error_opt(doc: *mut LeptrisDocument) -> Option<String> {
    cstr_to_string(leptris_document_last_error(doc)).filter(|message| !message.is_empty())
}

// ---- DTD validation (leptris/dtd.h) --------------------------------------

#[repr(C)]
pub struct LeptrisDtd {
    _private: [u8; 0],
}

#[repr(C)]
pub struct LeptrisDtdError {
    pub message: *mut c_char,
    pub element_name: *mut c_char,
    pub line: c_int,
    pub column: c_int,
}

extern "C" {
    pub fn leptris_dtd_parse(dtd_content: *const c_char, len: usize) -> *mut LeptrisDtd;
    pub fn leptris_document_get_dtd(doc: *mut LeptrisDocument) -> *mut LeptrisDtd;
    pub fn leptris_dtd_validate(
        doc: *mut LeptrisDocument,
        dtd: *mut LeptrisDtd,
        error: *mut LeptrisDtdError,
    ) -> c_int;
    pub fn leptris_dtd_free(dtd: *mut LeptrisDtd);
    pub fn leptris_dtd_error_free(error: *mut LeptrisDtdError);
}

// ---- XSLT schema-aware compile options and streaming output sink
// (libleptris xslt_public.c, leptris#2684/#2685) ---------------------------

/// Schema resolver callback for `xsl:import-schema`: return 1 with a
/// newly allocated (engine-freed) buffer in `out_bytes`/`out_len`, or 0
/// to fail the compile (XTSE0215).
pub type LeptrisSchemaResolver = Option<
    extern "C" fn(
        user_data: *mut c_void,
        location: *const c_char,
        base_uri: *const c_char,
        out_bytes: *mut *mut c_char,
        out_len: *mut usize,
    ) -> c_int,
>;

/// Compile options for `leptris_xslt_parse_ex` / `_parse_file_ex`
/// (append-only ABI: pass `struct_size = size_of`).
#[repr(C)]
pub struct LeptrisXsltCompileOptions {
    pub struct_size: usize,
    pub base_uri: *const c_char,
    pub resolve_schema: LeptrisSchemaResolver,
    pub schema_user_data: *mut c_void,
    pub flags: c_uint,
}

/// Compile flag: bit0 selects the XSD 1.1 dialect for imported schemas.
pub const LEPTRIS_XSLT_COMPILE_XSD11: c_uint = 0x1;

/// Streaming XSLT output sink write callback: returns the number of
/// bytes consumed; a short return aborts the transform with
/// `LEPTRIS_ERROR_IO`.
pub type LeptrisXsltSinkWrite =
    Option<extern "C" fn(user_data: *mut c_void, data: *const c_char, len: usize) -> usize>;

/// Streaming XSLT output stream (leptris#2684): `write` is required;
/// `user_data` is passed through unchanged.
#[repr(C)]
pub struct LeptrisXsltOutputStream {
    pub write: LeptrisXsltSinkWrite,
    pub user_data: *mut c_void,
}

/// Options for `leptris_xslt_apply_stream` / `_apply_stream_file`
/// (append-only ABI: pass `struct_size = size_of`).
#[repr(C)]
pub struct LeptrisXsltStreamOptions {
    pub struct_size: usize,
    pub flags: c_uint,
    pub output_chunk: usize,
    pub capture_limit: usize,
}

// ---- Node read accessors for typed extension-function node handles ---

#[repr(C)]
pub struct LeptrisAttribute {
    _private: [u8; 0],
}

extern "C" {
    pub fn leptris_element_name(elem: *mut LeptrisElement) -> *const c_char;
    // Node serialization (used by the map/array carrier encoder for
    // element members, matching the engine's ctor_member_markup).
    pub fn leptris_element_serialize(
        elem: *mut LeptrisElement,
        options: *const c_void,
    ) -> *mut c_char;

    pub fn leptris_element_text(elem: *mut LeptrisElement) -> *const c_char;
    pub fn leptris_text_node_get_content(node: LeptrisNodeRef) -> *const c_char;
    pub fn leptris_comment_node_get_content(node: LeptrisNodeRef) -> *const c_char;
    pub fn leptris_cdata_node_get_content(node: LeptrisNodeRef) -> *const c_char;
    pub fn leptris_pi_node_get_target(node: LeptrisNodeRef) -> *const c_char;
    pub fn leptris_pi_node_get_data(node: LeptrisNodeRef) -> *const c_char;
    pub fn leptris_attribute_get_name(attr: *mut LeptrisAttribute) -> *const c_char;
    pub fn leptris_attribute_get_value(
        elem: *mut LeptrisElement,
        attr: *mut LeptrisAttribute,
    ) -> *const c_char;
    pub fn leptris_node_parent(node: LeptrisNodeRef) -> *mut LeptrisElement;
}

// ---- XSLT transform-scoped extension functions (leptris#2686 /
// leptris#2693, libleptris 1.10.35+ public XSLT extension ABI) ----------

#[repr(C)]
pub struct leptris_xslt_fn_call {
    _private: [u8; 0],
}
pub type LeptrisXsltFnCall = *mut leptris_xslt_fn_call;

pub type LeptrisXsltFnArgKind = c_int;
pub const LEPTRIS_XSLT_FN_ARG_STRING: c_int = 0;
pub const LEPTRIS_XSLT_FN_ARG_NUMBER: c_int = 1;
pub const LEPTRIS_XSLT_FN_ARG_BOOLEAN: c_int = 2;
pub const LEPTRIS_XSLT_FN_ARG_NODESET: c_int = 3;
pub const LEPTRIS_XSLT_FN_ARG_SEQUENCE: c_int = 4;
pub const LEPTRIS_XSLT_FN_ARG_OTHER: c_int = 5;

pub type LeptrisXsltFnCallback =
    Option<unsafe extern "C" fn(call: LeptrisXsltFnCall, user_data: *mut c_void) -> c_int>;
pub type LeptrisXsltFnFreeUserData = Option<unsafe extern "C" fn(user_data: *mut c_void)>;
pub type LeptrisXsltFnInitState =
    Option<unsafe extern "C" fn(user_data: *mut c_void) -> *mut c_void>;
pub type LeptrisXsltFnFreeState =
    Option<unsafe extern "C" fn(state: *mut c_void, user_data: *mut c_void)>;

#[repr(C)]
pub struct LeptrisXsltFnHooks {
    pub struct_size: usize,
    pub free_user_data: LeptrisXsltFnFreeUserData,
    pub init_state: LeptrisXsltFnInitState,
    pub free_state: LeptrisXsltFnFreeState,
    pub flags: c_uint,
}

extern "C" {
    pub fn leptris_xslt_register_function_ex(
        xslt: *mut LeptrisXslt,
        ns_uri: *const c_char,
        local_name: *const c_char,
        min_args: c_int,
        max_args: c_int,
        callback: LeptrisXsltFnCallback,
        user_data: *mut c_void,
        hooks: *const LeptrisXsltFnHooks,
    ) -> LeptrisStatus;
    pub fn leptris_xslt_unregister_function(
        xslt: *mut LeptrisXslt,
        ns_uri: *const c_char,
        local_name: *const c_char,
    ) -> LeptrisStatus;
    pub fn leptris_xslt_fn_arg_count(call: LeptrisXsltFnCall) -> usize;
    pub fn leptris_xslt_fn_arg_kind(call: LeptrisXsltFnCall, index: usize) -> LeptrisXsltFnArgKind;
    pub fn leptris_xslt_fn_arg_string(call: LeptrisXsltFnCall, index: usize) -> *const c_char;
    pub fn leptris_xslt_fn_arg_number(
        call: LeptrisXsltFnCall,
        index: usize,
        out: *mut f64,
    ) -> c_int;
    pub fn leptris_xslt_fn_arg_boolean(
        call: LeptrisXsltFnCall,
        index: usize,
        out: *mut c_int,
    ) -> c_int;
    pub fn leptris_xslt_fn_arg_type_name(call: LeptrisXsltFnCall, index: usize) -> *const c_char;
    pub fn leptris_xslt_fn_arg_node_count(call: LeptrisXsltFnCall, index: usize) -> usize;
    pub fn leptris_xslt_fn_arg_node(
        call: LeptrisXsltFnCall,
        index: usize,
        node_index: usize,
    ) -> LeptrisNodeRef;
    pub fn leptris_xslt_fn_arg_item_count(call: LeptrisXsltFnCall, index: usize) -> usize;
    pub fn leptris_xslt_fn_arg_item_string(
        call: LeptrisXsltFnCall,
        index: usize,
        item_index: usize,
    ) -> *const c_char;
    pub fn leptris_xslt_fn_context_node(call: LeptrisXsltFnCall) -> LeptrisNodeRef;
    pub fn leptris_xslt_fn_current_node(call: LeptrisXsltFnCall) -> LeptrisNodeRef;
    pub fn leptris_xslt_fn_context_position(call: LeptrisXsltFnCall) -> f64;
    pub fn leptris_xslt_fn_context_size(call: LeptrisXsltFnCall) -> f64;
    pub fn leptris_xslt_fn_namespace_uri(
        call: LeptrisXsltFnCall,
        prefix: *const c_char,
    ) -> *const c_char;
    pub fn leptris_xslt_fn_user_data(call: LeptrisXsltFnCall) -> *mut c_void;
    pub fn leptris_xslt_fn_state(call: LeptrisXsltFnCall) -> *mut c_void;
    pub fn leptris_xslt_fn_fail(
        call: LeptrisXsltFnCall,
        code: *const c_char,
        message: *const c_char,
    );
    pub fn leptris_xslt_fn_return_string(call: LeptrisXsltFnCall, value: *const c_char);
    pub fn leptris_xslt_fn_return_number(call: LeptrisXsltFnCall, value: f64);
    pub fn leptris_xslt_fn_return_boolean(call: LeptrisXsltFnCall, value: c_int);
    pub fn leptris_xslt_fn_return_nodes(
        call: LeptrisXsltFnCall,
        nodes: *const LeptrisNodeRef,
        count: usize,
    );
}

// ---- XSLT extension instructions (libleptris #2693 ABI) --------------

#[repr(C)]
pub struct leptris_xslt_ext_instr_call {
    _private: [u8; 0],
}
pub type LeptrisXsltExtInstrCall = *mut leptris_xslt_ext_instr_call;

pub type LeptrisXsltExtInstrCallback =
    Option<unsafe extern "C" fn(call: LeptrisXsltExtInstrCall, user_data: *mut c_void) -> c_int>;

#[repr(C)]
pub struct LeptrisXsltExtInstrHooks {
    pub struct_size: usize,
    pub free_user_data: LeptrisXsltFnFreeUserData,
    pub flags: c_uint,
}

extern "C" {
    pub fn leptris_xslt_register_extension_instruction_ex(
        xslt: *mut LeptrisXslt,
        ns_uri: *const c_char,
        local_name: *const c_char,
        callback: LeptrisXsltExtInstrCallback,
        user_data: *mut c_void,
        hooks: *const LeptrisXsltExtInstrHooks,
    ) -> LeptrisStatus;
    pub fn leptris_xslt_unregister_extension_instruction(
        xslt: *mut LeptrisXslt,
        ns_uri: *const c_char,
        local_name: *const c_char,
    ) -> LeptrisStatus;
    pub fn leptris_xslt_ext_instr_attribute(
        call: LeptrisXsltExtInstrCall,
        qname: *const c_char,
    ) -> *const c_char;
    pub fn leptris_xslt_ext_instr_attribute_avt(
        call: LeptrisXsltExtInstrCall,
        qname: *const c_char,
    ) -> *const c_char;
    pub fn leptris_xslt_ext_instr_content(call: LeptrisXsltExtInstrCall) -> *const c_char;
    pub fn leptris_xslt_ext_instr_fail(
        call: LeptrisXsltExtInstrCall,
        code: *const c_char,
        message: *const c_char,
    );
}

// ---- XSLT output-sink registry (libleptris #2693/#2760, moxml
// #136/#139) ----------------------------------------------------------

/// Output-sink write callback: receives serialized output destined
/// for `destination` (the AVT-evaluated href as written). Return the
/// number of bytes consumed; a short return aborts the output write.
pub type LeptrisXsltOutputSinkWrite = Option<
    extern "C" fn(
        user_data: *mut c_void,
        destination: *const c_char,
        data: *const c_char,
        len: usize,
    ) -> usize,
>;

/// Optional destination-finished callback (one output document done).
pub type LeptrisXsltOutputSinkClose =
    Option<extern "C" fn(user_data: *mut c_void, destination: *const c_char)>;

/// Optional hooks for `leptris_xslt_register_output_sink_ex`.
#[repr(C)]
pub struct LeptrisXsltOutputSinkHooks {
    pub struct_size: usize,
    pub free_user_data: LeptrisXsltFnFreeUserData,
    pub close_destination: LeptrisXsltOutputSinkClose,
    pub flags: c_uint,
}

extern "C" {
    /// Registers an output sink for destinations starting with
    /// `scheme` ("" is a catch-all that turns every
    /// `xsl:result-document`, including ones in imported/included
    /// modules, into in-memory capture with no file I/O).
    pub fn leptris_xslt_register_output_sink_ex(
        xslt: *mut LeptrisXslt,
        scheme: *const c_char,
        write: LeptrisXsltOutputSinkWrite,
        user_data: *mut c_void,
        hooks: *const LeptrisXsltOutputSinkHooks,
    ) -> LeptrisStatus;
    /// Non-hook form (no close callback / free_user_data).
    pub fn leptris_xslt_register_output_sink(
        xslt: *mut LeptrisXslt,
        scheme: *const c_char,
        write: LeptrisXsltOutputSinkWrite,
        user_data: *mut c_void,
    ) -> LeptrisStatus;
    /// Removes a sink registration (runs `free_user_data`).
    pub fn leptris_xslt_unregister_output_sink(
        xslt: *mut LeptrisXslt,
        scheme: *const c_char,
    ) -> LeptrisStatus;
}
