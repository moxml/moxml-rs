//! XPath 1.0 evaluation over the moxml document arena.
//!
//! Evaluation runs in libleptris (the engine), and every result node is
//! mapped back to the moxml arena's [`NodeId`] identity. The public
//! value mirrors Ruby's XPath result classes: a node set (in document
//! order), boolean, number or string.

#![cfg(not(target_arch = "wasm32"))]

use std::collections::HashMap;
use std::ffi::CString;
use std::ptr;

use crate::document::{Document, Error, NodeId, NodeKind, Result, SerializeOptions};
use crate::extension::{ExtensionFunctions, FunctionRegistration};
use crate::leptris_ffi as ffi;
use crate::xpath2::XPath2SequenceItem;

/// The XPath node kind of a node-set entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XPathNodeKind {
    Element,
    Attribute,
    Text,
    Other,
    Namespace,
}

/// One node in an XPath node-set result, mapped back to arena identity
/// when the node belongs to the source document (attributes and
/// namespace nodes carry their owner element instead).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XPathNode {
    pub kind: XPathNodeKind,
    /// Arena handle for elements/text/comments/CDATA/PIs; `None` for
    /// synthetic attribute and namespace nodes.
    pub node: Option<NodeId>,
    /// Owner element for attribute/namespace nodes.
    pub owner: Option<NodeId>,
    pub name: Option<String>,
    pub value: Option<String>,
}

/// XPath expression result.
#[derive(Debug, Clone, PartialEq)]
pub enum XPathValue {
    NodeSet(Vec<XPathNode>),
    Boolean(bool),
    Number(f64),
    String(String),
}

impl XPathValue {
    pub fn is_nodeset(&self) -> bool {
        matches!(self, XPathValue::NodeSet(_))
    }

    pub fn nodes(&self) -> Option<&[XPathNode]> {
        match self {
            XPathValue::NodeSet(nodes) => Some(nodes),
            _ => None,
        }
    }

    pub fn into_nodes(self) -> Option<Vec<XPathNode>> {
        match self {
            XPathValue::NodeSet(nodes) => Some(nodes),
            _ => None,
        }
    }

    pub fn node_ids(&self) -> Vec<NodeId> {
        match self {
            XPathValue::NodeSet(nodes) => nodes.iter().filter_map(|n| n.node).collect(),
            _ => Vec::new(),
        }
    }

    /// XPath 1.0 boolean conversion.
    pub fn to_bool(&self) -> bool {
        match self {
            XPathValue::NodeSet(nodes) => !nodes.is_empty(),
            XPathValue::Boolean(b) => *b,
            XPathValue::Number(n) => !n.is_nan() && *n != 0.0,
            XPathValue::String(s) => !s.is_empty(),
        }
    }

    /// XPath 1.0 number conversion.
    pub fn to_number(&self) -> f64 {
        match self {
            XPathValue::Number(n) => *n,
            XPathValue::Boolean(b) => {
                if *b {
                    1.0
                } else {
                    0.0
                }
            }
            XPathValue::String(s) => s.trim().parse().unwrap_or(f64::NAN),
            XPathValue::NodeSet(nodes) => match nodes.first() {
                Some(n) => n
                    .value
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .parse()
                    .unwrap_or(f64::NAN),
                None => f64::NAN,
            },
        }
    }

    /// XPath 1.0 string conversion (first node's string value for a
    /// node-set).
    pub fn to_string_value(&self) -> String {
        match self {
            XPathValue::String(s) => s.clone(),
            XPathValue::Boolean(b) => b.to_string(),
            XPathValue::Number(n) => format_xpath_number(*n),
            XPathValue::NodeSet(nodes) => nodes
                .first()
                .map(|n| n.value.clone().unwrap_or_default())
                .unwrap_or_default(),
        }
    }
}

fn format_xpath_number(n: f64) -> String {
    if n.is_nan() {
        return "NaN".into();
    }
    if n.is_infinite() {
        return if n.is_sign_positive() {
            "Infinity".into()
        } else {
            "-Infinity".into()
        };
    }
    if n == 0.0 {
        return "0".into();
    }
    if n.fract() == 0.0 && n.abs() < 1e15 {
        format!("{}", n as i64)
    } else {
        format!("{n}")
    }
}

struct RawDocument {
    ptr: *mut ffi::LeptrisDocument,
    xml: CString,
}

impl Drop for RawDocument {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { ffi::leptris_document_free(self.ptr) };
        }
        let _ = &self.xml;
    }
}

fn log_content(kind: NodeKind) -> i32 {
    match kind {
        NodeKind::Element => ffi::LEPTRIS_NODE_TYPE_ELEMENT,
        NodeKind::Text => ffi::LEPTRIS_NODE_TYPE_TEXT,
        NodeKind::Comment => ffi::LEPTRIS_NODE_TYPE_COMMENT,
        NodeKind::CData => ffi::LEPTRIS_NODE_TYPE_CDATA,
        NodeKind::ProcessingInstruction => ffi::LEPTRIS_NODE_TYPE_PI,
        NodeKind::EntityReference => ffi::LEPTRIS_NODE_TYPE_ENTITY_REF,
    }
}

fn our_preorder(doc: &Document) -> Vec<NodeId> {
    let mut out = Vec::new();
    for id in doc.prolog() {
        out.push(*id);
    }
    let mut stack = vec![doc.root()];
    while let Some(id) = stack.pop() {
        out.push(id);
        if let Ok(children) = doc.child_ids(id) {
            for child in children.into_iter().rev() {
                stack.push(child);
            }
        }
    }
    for id in doc.epilog() {
        out.push(*id);
    }
    out
}

unsafe fn raw_subtree_preorder(node: ffi::LeptrisNodeRef, out: &mut Vec<ffi::LeptrisNodeRef>) {
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        if current.is_null() {
            continue;
        }
        out.push(current);
        let mut children = Vec::new();
        let mut child = ffi::leptris_node_first_child(current);
        while !child.is_null() {
            children.push(child);
            child = ffi::leptris_node_next_sibling(child);
        }
        for child in children.into_iter().rev() {
            stack.push(child);
        }
    }
}

unsafe fn raw_preorder(doc: *mut ffi::LeptrisDocument) -> Vec<ffi::LeptrisNodeRef> {
    let mut tops = Vec::new();
    let mut node = ffi::leptris_document_first_child(doc);
    while !node.is_null() {
        tops.push(node);
        node = ffi::leptris_node_next_sibling(node);
    }
    let mut out = Vec::new();
    for top in tops {
        raw_subtree_preorder(top, &mut out);
    }
    out
}

struct EvaluationContext {
    raw: RawDocument,
    /// Custom extension functions registered on `raw` for this
    /// evaluation's lifetime (declared after `raw`, so the engine
    /// document is freed before the callback slots).
    registration: Option<FunctionRegistration>,
    /// raw node pointer -> arena handle
    raw_to_arena: HashMap<usize, NodeId>,
    /// arena handle -> raw node pointer
    arena_to_raw: HashMap<NodeId, usize>,
}

fn build_eval_context(
    doc: &Document,
    functions: Option<&ExtensionFunctions>,
) -> Result<EvaluationContext> {
    let opts = SerializeOptions {
        xml_declaration: false,
        preserve_declaration: false,
        include_doctype: false,
        ..SerializeOptions::default()
    };
    // Serialize the document-level nodes without the newline separators
    // `serialize` inserts between prolog/epilog nodes and the root: the
    // engine reader keeps whitespace after a prolog comment/PI as a
    // document-level text node, which shifts the arena/raw node mapping
    // and leaks phantom text nodes into XPath results.
    let mut xml_string = String::new();
    for id in doc.prolog() {
        xml_string.push_str(&doc.to_xml_node_with(*id, &opts)?);
    }
    xml_string.push_str(&doc.to_xml_node_with(doc.root(), &opts)?);
    for id in doc.epilog() {
        xml_string.push_str(&doc.to_xml_node_with(*id, &opts)?);
    }
    let xml = CString::new(xml_string).map_err(|_| Error::XPath("NUL in document".into()))?;
    let mut status: ffi::LeptrisStatus = 0;
    let raw_ptr =
        unsafe { ffi::leptris_parse_string(xml.as_ptr(), xml.as_bytes().len(), &mut status) };
    if raw_ptr.is_null() || status != ffi::LEPTRIS_OK {
        let message = unsafe { ffi::last_error() };
        return Err(Error::XPath(format!(
            "document could not be prepared for XPath: {message}"
        )));
    }
    let raw = RawDocument { ptr: raw_ptr, xml };
    if let Some(uri) = doc.base_uri() {
        if let Ok(c_uri) = CString::new(uri) {
            unsafe { ffi::leptris_document_set_uri(raw.ptr, c_uri.as_ptr()) };
        }
    }
    let registration = match functions {
        Some(set) if !set.is_empty() => Some(
            FunctionRegistration::register(raw.ptr, set)
                .map_err(|err| Error::XPath(err.to_string()))?,
        ),
        _ => None,
    };
    let ours = our_preorder(doc);
    let mut raw_nodes = unsafe { raw_preorder(raw.ptr) };
    raw_nodes.retain(
        |node| unsafe { ffi::leptris_node_get_type(*node) } != ffi::LEPTRIS_NODE_TYPE_DOCTYPE,
    );
    let mut raw_to_arena = HashMap::new();
    let mut arena_to_raw = HashMap::new();
    if raw_nodes.len() == ours.len() {
        for (raw_node, arena_id) in raw_nodes.iter().zip(ours.iter()) {
            let raw_kind = unsafe { ffi::leptris_node_get_type(*raw_node) };
            let arena_kind = doc.node_kind(*arena_id).map(log_content).unwrap_or(-1);
            if raw_kind == arena_kind
                || (raw_kind == ffi::LEPTRIS_NODE_TYPE_ENTITY_REF
                    && arena_kind == ffi::LEPTRIS_NODE_TYPE_ENTITY_REF)
            {
                raw_to_arena.insert(*raw_node as usize, *arena_id);
                arena_to_raw.insert(*arena_id, *raw_node as usize);
            }
        }
    } else {
        // Different shaping (e.g. engine-side entity expansion): map by
        // document-order position where the kinds agree.
        let common = raw_nodes.len().min(ours.len());
        for index in 0..common {
            let raw_kind = unsafe { ffi::leptris_node_get_type(raw_nodes[index]) };
            let arena_kind = doc.node_kind(ours[index]).map(log_content).unwrap_or(-1);
            if raw_kind == arena_kind {
                raw_to_arena.insert(raw_nodes[index] as usize, ours[index]);
                arena_to_raw.insert(ours[index], raw_nodes[index] as usize);
            }
        }
    }
    Ok(EvaluationContext {
        raw,
        registration,
        raw_to_arena,
        arena_to_raw,
    })
}

/// Optional XPath variable values.
#[derive(Debug, Clone, PartialEq)]
pub enum XPathVariable {
    Boolean(bool),
    Number(f64),
    String(String),
}

/// Evaluates `expression` against the document node (the XPath root).
pub fn evaluate(
    doc: &Document,
    expression: &str,
    namespaces: &HashMap<String, String>,
) -> Result<XPathValue> {
    evaluate_inner(doc, None, expression, namespaces, &HashMap::new(), None)
}

/// Evaluates `expression` with `node` as the XPath context node.
pub fn evaluate_from(
    doc: &Document,
    node: NodeId,
    expression: &str,
    namespaces: &HashMap<String, String>,
) -> Result<XPathValue> {
    evaluate_inner(
        doc,
        Some(node),
        expression,
        namespaces,
        &HashMap::new(),
        None,
    )
}

/// Evaluates with XPath variables bound.
pub fn evaluate_with_variables(
    doc: &Document,
    node: Option<NodeId>,
    expression: &str,
    namespaces: &HashMap<String, String>,
    variables: &HashMap<String, XPathVariable>,
) -> Result<XPathValue> {
    evaluate_inner(doc, node, expression, namespaces, variables, None)
}

/// Evaluates `expression` with custom extension functions callable by
/// name. The functions are registered on the evaluation's own engine
/// document and released with it — nothing leaks into another call.
pub fn evaluate_with_functions(
    doc: &Document,
    node: Option<NodeId>,
    expression: &str,
    namespaces: &HashMap<String, String>,
    variables: &HashMap<String, XPathVariable>,
    functions: &ExtensionFunctions,
) -> Result<XPathValue> {
    evaluate_inner(
        doc,
        node,
        expression,
        namespaces,
        variables,
        Some(functions),
    )
}

/// A document serialized and parsed once for repeated XPath evaluation.
///
/// Every free evaluation call rebuilds the engine document from the
/// moxml arena; an evaluator keeps that prepared document (and the
/// arena node mapping) alive so a validation pass can evaluate many
/// expressions without re-serializing the tree each time. The
/// snapshot is taken at [`XPathEvaluator::new`] /
/// [`XPathEvaluator::new_with_functions`]; later mutations of the
/// document are not seen. Not thread-safe (one evaluation at a time,
/// as with the free functions).
pub struct XPathEvaluator {
    ctx: EvaluationContext,
}

impl XPathEvaluator {
    /// Prepares `doc` for repeated evaluation.
    pub fn new(doc: &Document) -> Result<XPathEvaluator> {
        Ok(XPathEvaluator {
            ctx: build_eval_context(doc, None)?,
        })
    }

    /// Prepares `doc` for repeated evaluation with custom extension
    /// functions registered for the evaluator's lifetime.
    pub fn new_with_functions(
        doc: &Document,
        functions: &ExtensionFunctions,
    ) -> Result<XPathEvaluator> {
        Ok(XPathEvaluator {
            ctx: build_eval_context(doc, Some(functions))?,
        })
    }

    /// Evaluates `expression` with `context` as the XPath context node
    /// (`None` = document root), namespace bindings and variables.
    pub fn evaluate(
        &self,
        doc: &Document,
        context: Option<NodeId>,
        expression: &str,
        namespaces: &HashMap<String, String>,
        variables: &HashMap<String, XPathVariable>,
    ) -> Result<XPathValue> {
        evaluate_prepared(&self.ctx, doc, context, expression, namespaces, variables)
    }
}

fn evaluate_inner(
    doc: &Document,
    context: Option<NodeId>,
    expression: &str,
    namespaces: &HashMap<String, String>,
    variables: &HashMap<String, XPathVariable>,
    functions: Option<&ExtensionFunctions>,
) -> Result<XPathValue> {
    if expression.trim().is_empty() {
        return Err(Error::XPath("empty expression".into()));
    }
    let ctx = build_eval_context(doc, functions)?;
    evaluate_prepared(&ctx, doc, context, expression, namespaces, variables)
}

/// Clock injected into an XPath evaluation
/// (`leptris_xpath_eval_with_options`, libleptris 1.10.44 / #2764).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct XPathEngineClock {
    /// Seconds since 1970-01-01T00:00:00Z.
    pub unix_seconds: i64,
    /// Offset from UTC in minutes (e.g. 120 = +02:00).
    pub timezone_offset_minutes: i32,
}

/// A typed atomic item from the engine's typed result view
/// (`leptris_xpath_result_item_*`, libleptris 1.10.44 / #2763).
#[derive(Debug, Clone)]
pub(crate) struct XPathEngineAtomic {
    pub type_name: Option<String>,
    pub lexical: Option<String>,
    pub number_value: Option<f64>,
    pub boolean_value: Option<bool>,
    pub is_int: bool,
    pub int_value: i64,
    pub raw: Option<String>,
}

/// One declared parameter of an inline function item.
#[derive(Debug, Clone)]
pub(crate) struct XPathEngineParam {
    pub name: Option<String>,
    pub type_name: Option<String>,
}

/// Function-item introspection (`leptris_xpath_function_*`,
/// libleptris 1.10.44 / #2763).
#[derive(Debug, Clone)]
pub(crate) struct XPathEngineFunctionInfo {
    pub kind: ffi::LeptrisXPathFunctionKind,
    pub name: Option<String>,
    pub arity: usize,
    pub params: Vec<XPathEngineParam>,
    pub return_type: Option<String>,
    pub bound_positions: Vec<usize>,
    pub bound_values: Vec<String>,
}

/// One item decoded from the engine's typed result view.
#[derive(Debug, Clone)]
pub(crate) enum XPathEngineTypedItem {
    Node(XPathNode),
    Atomic(XPathEngineAtomic),
    Map(String),
    Array(String),
    Function {
        carrier: String,
        info: Option<XPathEngineFunctionInfo>,
    },
}

/// Evaluates an expression through the typed engine result view
/// (`leptris_xpath_eval_with_options`, libleptris 1.10.44) for the
/// `xpath2` lane. `version` is the engine language selector
/// (`LEPTRIS_XPATH_20` / `LEPTRIS_XPATH_30` / `LEPTRIS_XPATH_31`;
/// `xpath2` runs its own lexical gate first as a complement).
/// `sequence_variables` binds sequence-valued external variables
/// through `leptris_xpath_variable_set_sequence`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_raw_typed(
    doc: &Document,
    context: Option<NodeId>,
    expression: &str,
    namespaces: &HashMap<String, String>,
    variables: &HashMap<String, XPathVariable>,
    sequence_variables: &HashMap<String, Vec<XPath2SequenceItem>>,
    functions: Option<&ExtensionFunctions>,
    version: ffi::LeptrisXPathVersion,
    clock: Option<XPathEngineClock>,
) -> Result<Vec<XPathEngineTypedItem>> {
    if expression.trim().is_empty() {
        return Err(Error::XPath("empty expression".into()));
    }
    let ctx = build_eval_context(doc, functions)?;
    evaluate_prepared_typed(
        &ctx,
        doc,
        context,
        expression,
        namespaces,
        variables,
        sequence_variables,
        version,
        clock,
    )
}

fn evaluate_prepared(
    ctx: &EvaluationContext,
    doc: &Document,
    context: Option<NodeId>,
    expression: &str,
    namespaces: &HashMap<String, String>,
    variables: &HashMap<String, XPathVariable>,
) -> Result<XPathValue> {
    evaluate_prepared_raw(ctx, doc, context, expression, namespaces, variables)
}

fn evaluate_prepared_raw(
    ctx: &EvaluationContext,
    doc: &Document,
    context: Option<NodeId>,
    expression: &str,
    namespaces: &HashMap<String, String>,
    variables: &HashMap<String, XPathVariable>,
) -> Result<XPathValue> {
    if expression.trim().is_empty() {
        return Err(Error::XPath("empty expression".into()));
    }
    if let Some(registration) = &ctx.registration {
        registration.clear_errors();
    }
    let expr = CString::new(expression).map_err(|_| Error::XPath("NUL in expression".into()))?;

    let mut context_elem: *mut ffi::LeptrisElement = ptr::null_mut();
    if let Some(node) = context {
        if let Some(raw_addr) = ctx.arena_to_raw.get(&node) {
            let raw_node = *raw_addr as ffi::LeptrisNodeRef;
            context_elem = unsafe { ffi::leptris_node_as_element(raw_node) };
        }
    }

    let ns_set = if namespaces.is_empty() {
        ptr::null_mut()
    } else {
        let set = unsafe { ffi::leptris_xpath_ns_set_new() };
        if set.is_null() {
            return Err(Error::XPath("failed to allocate namespace set".into()));
        }
        for (prefix, uri) in namespaces {
            let p = CString::new(prefix.as_str())
                .map_err(|_| Error::XPath("NUL in namespace prefix".into()))?;
            let u = CString::new(uri.as_str())
                .map_err(|_| Error::XPath("NUL in namespace URI".into()))?;
            let status = unsafe { ffi::leptris_xpath_ns_set_add(set, p.as_ptr(), u.as_ptr()) };
            if status != ffi::LEPTRIS_OK {
                unsafe { ffi::leptris_xpath_ns_set_free(set) };
                return Err(Error::XPath(format!(
                    "invalid namespace binding {prefix}={uri}"
                )));
            }
        }
        set
    };

    let var_set = if variables.is_empty() {
        ptr::null_mut()
    } else {
        let set = unsafe { ffi::leptris_xpath_variable_set_new() };
        if set.is_null() {
            unsafe { ffi::leptris_xpath_ns_set_free(ns_set) };
            return Err(Error::XPath("failed to allocate variable set".into()));
        }
        for (name, value) in variables {
            let n = CString::new(name.as_str())
                .map_err(|_| Error::XPath("NUL in variable name".into()))?;
            let status = unsafe {
                match value {
                    XPathVariable::Boolean(b) => {
                        ffi::leptris_xpath_variable_set_boolean(set, n.as_ptr(), *b as i32)
                    }
                    XPathVariable::Number(v) => {
                        ffi::leptris_xpath_variable_set_number(set, n.as_ptr(), *v)
                    }
                    XPathVariable::String(s) => {
                        let cs = CString::new(s.as_str())
                            .map_err(|_| Error::XPath("NUL in variable value".into()))?;
                        ffi::leptris_xpath_variable_set_string(set, n.as_ptr(), cs.as_ptr())
                    }
                }
            };
            if status != ffi::LEPTRIS_OK {
                unsafe {
                    ffi::leptris_xpath_variable_set_free(set);
                    ffi::leptris_xpath_ns_set_free(ns_set);
                }
                return Err(Error::XPath(format!("invalid variable {name}")));
            }
        }
        set
    };

    let mut compiled: *mut ffi::LeptrisXPathCompiled = ptr::null_mut();
    let result = unsafe {
        if ns_set.is_null() && var_set.is_null() {
            ffi::leptris_xpath_eval(ctx.raw.ptr, context_elem, expr.as_ptr())
        } else if var_set.is_null() {
            ffi::leptris_xpath_eval_ns(ctx.raw.ptr, context_elem, expr.as_ptr(), ns_set)
        } else if ns_set.is_null() {
            ffi::leptris_xpath_eval_with_vars_context(
                ctx.raw.ptr,
                context_elem,
                expr.as_ptr(),
                var_set,
            )
        } else {
            compiled = ffi::leptris_xpath_compile(expr.as_ptr());
            if compiled.is_null() {
                ptr::null_mut()
            } else {
                ffi::leptris_xpath_compiled_eval_ns_vars(
                    compiled,
                    ctx.raw.ptr,
                    context_elem,
                    ns_set,
                    var_set,
                )
            }
        }
    };
    if !compiled.is_null() {
        unsafe { ffi::leptris_xpath_compiled_free(compiled) };
    }
    if !var_set.is_null() {
        unsafe { ffi::leptris_xpath_variable_set_free(var_set) };
    }
    if !ns_set.is_null() {
        unsafe { ffi::leptris_xpath_ns_set_free(ns_set) };
    }
    if result.is_null() {
        if let Some(message) = ctx
            .registration
            .as_ref()
            .and_then(|registration| registration.take_error())
        {
            return Err(Error::XPath(message));
        }
        let message = unsafe { ffi::doc_error_opt(ctx.raw.ptr) }
            .unwrap_or_else(|| unsafe { ffi::last_error() });
        return Err(Error::XPath(message));
    }
    let value = unsafe { read_result(ctx, result, doc) };
    unsafe { ffi::leptris_xpath_result_free(result) };
    value
}

fn build_ns_set(namespaces: &HashMap<String, String>) -> Result<*mut ffi::LeptrisXPathNsSet> {
    if namespaces.is_empty() {
        return Ok(ptr::null_mut());
    }
    let set = unsafe { ffi::leptris_xpath_ns_set_new() };
    if set.is_null() {
        return Err(Error::XPath("failed to allocate namespace set".into()));
    }
    for (prefix, uri) in namespaces {
        let p = match CString::new(prefix.as_str()) {
            Ok(p) => p,
            Err(_) => {
                unsafe { ffi::leptris_xpath_ns_set_free(set) };
                return Err(Error::XPath("NUL in namespace prefix".into()));
            }
        };
        let u = match CString::new(uri.as_str()) {
            Ok(u) => u,
            Err(_) => {
                unsafe { ffi::leptris_xpath_ns_set_free(set) };
                return Err(Error::XPath("NUL in namespace URI".into()));
            }
        };
        let status = unsafe { ffi::leptris_xpath_ns_set_add(set, p.as_ptr(), u.as_ptr()) };
        if status != ffi::LEPTRIS_OK {
            unsafe { ffi::leptris_xpath_ns_set_free(set) };
            return Err(Error::XPath(format!(
                "invalid namespace binding {prefix}={uri}"
            )));
        }
    }
    Ok(set)
}

/// Deepest Map/Array/Sequence nesting accepted in a sequence-valued
/// variable (guards the recursive carrier encoder against stack
/// exhaustion).
const MAX_SEQUENCE_NESTING: usize = 128;

fn status_reason(status: ffi::LeptrisStatus) -> &'static str {
    match status {
        ffi::LEPTRIS_ERROR_MEMORY => "memory allocation failed",
        ffi::LEPTRIS_ERROR_NULL_ARG => "null argument",
        ffi::LEPTRIS_ERROR_INVALID_ARG => "invalid argument",
        ffi::LEPTRIS_ERROR_NOT_SUPPORTED => "not supported",
        ffi::LEPTRIS_ERROR_NOT_IMPLEMENTED => "not implemented",
        ffi::LEPTRIS_ERROR_NOT_FOUND => "not found",
        ffi::LEPTRIS_ERROR_IO => "I/O error",
        ffi::LEPTRIS_ERROR_XPATH => "XPath error",
        ffi::LEPTRIS_ERROR_PARSE => "parse error",
        _ => "engine error",
    }
}

fn sequence_status(operation: &str, status: ffi::LeptrisStatus) -> Result<()> {
    if status == ffi::LEPTRIS_OK {
        Ok(())
    } else {
        Err(Error::XPath(format!(
            "{operation}: {} (status {status})",
            status_reason(status)
        )))
    }
}

fn check_sequence_depth(depth: usize) -> Result<()> {
    if depth > MAX_SEQUENCE_NESTING {
        return Err(Error::XPath(format!(
            "sequence-valued variable nesting exceeds {MAX_SEQUENCE_NESTING} levels"
        )));
    }
    Ok(())
}

/// Validates a plain string item's bytes: NUL is rejected (the C
/// builder takes NUL-terminated strings) and a leading engine carrier
/// marker (`\x03` / `\x05`) is rejected because the engine would
/// reinterpret the string as a typed/aggregate/sequence carrier.
fn sequence_string_bytes(value: &str, what: &str) -> Result<Vec<u8>> {
    let bytes = value.as_bytes();
    if bytes.contains(&0) {
        return Err(Error::XPath(format!("NUL in {what}")));
    }
    if matches!(bytes.first(), Some(0x03) | Some(0x05)) {
        return Err(Error::XPath(format!(
            "{what} must not start with an engine carrier marker (U+0003 / U+0005); \
             use XPath2SequenceItem::Raw for carrier bytes"
        )));
    }
    Ok(bytes.to_vec())
}

/// Like [`sequence_string_bytes`], additionally rejecting the engine's
/// map/array entry delimiters (`\x01`, `\x02`) and nested-aggregate
/// escape byte (`\x0E`). A plain value containing one of those bytes
/// would corrupt the enclosing `\x03MAP` / `\x03LST` entry scan.
fn map_value_string_bytes(value: &str, what: &str) -> Result<Vec<u8>> {
    let bytes = sequence_string_bytes(value, what)?;
    if let Some(byte) = bytes
        .iter()
        .find(|byte| matches!(**byte, 0x01 | 0x02 | 0x0E))
    {
        return Err(Error::XPath(format!(
            "{what} contains the engine carrier delimiter 0x{byte:02x}"
        )));
    }
    Ok(bytes)
}

/// Validates a raw engine carrier passed through `add_raw`. Node
/// pointer carriers (`\x03P<16 hex>`) would let safe Rust code forge
/// an arbitrary node pointer; callers use `XPath2SequenceItem::Node`
/// instead.
fn validate_raw_carrier(raw: &str) -> Result<()> {
    let bytes = raw.as_bytes();
    if bytes.contains(&0) {
        return Err(Error::XPath("NUL in sequence variable raw carrier".into()));
    }
    if bytes.len() == 18 && bytes.starts_with(b"\x03P") {
        return Err(Error::XPath(
            "sequence variable raw carrier cannot be a node pointer carrier; \
             use XPath2SequenceItem::Node"
                .into(),
        ));
    }
    Ok(())
}

/// The engine carrier bytes retained by a decoded function item
/// (`XPath2Function::raw_carrier`), validated for the C builder.
fn function_carrier_bytes(function: &crate::xpath2::XPath2Function) -> Result<&[u8]> {
    let carrier = function.raw_carrier().ok_or_else(|| {
        Error::XPath("sequence variable function item has no engine carrier".into())
    })?;
    let bytes = carrier.as_bytes();
    if bytes.contains(&0) {
        return Err(Error::XPath(
            "NUL in sequence variable function carrier".into(),
        ));
    }
    if bytes.len() < 3 || bytes[0] != 0x03 || bytes[1] != b'F' {
        return Err(Error::XPath(
            "sequence variable function item carries no function-item carrier".into(),
        ));
    }
    Ok(bytes)
}

/// The engine's inverse of `xp_marker_type_name` /
/// `xpath_atomic_mark_for_type`: maps an XSD type name to the
/// two-byte atomic carrier mark (string-family names have no mark and
/// stay plain untyped strings, matching `leptris_xpath_seq_add_typed_string`).
fn atomic_type_mark(type_name: &str) -> Option<char> {
    let local = if let Some(rest) = type_name.strip_prefix("xs:") {
        rest
    } else if let Some(rest) = type_name.strip_prefix("Q{http://www.w3.org/2001/XMLSchema}") {
        rest
    } else {
        type_name
    };
    match local {
        "integer" | "int" | "long" | "short" | "byte" | "nonPositiveInteger"
        | "negativeInteger" | "nonNegativeInteger" | "positiveInteger" | "unsignedLong"
        | "unsignedInt" | "unsignedShort" | "unsignedByte" => Some('N'),
        "decimal" => Some('D'),
        "double" => Some('O'),
        "float" => Some('F'),
        "boolean" => Some('B'),
        "dateTime" => Some('T'),
        "date" => Some('E'),
        "time" => Some('t'),
        "gYear" => Some('Y'),
        "gYearMonth" => Some('J'),
        "gMonthDay" => Some('K'),
        "gDay" => Some('Q'),
        "gMonth" => Some('H'),
        "hexBinary" => Some('X'),
        "base64Binary" => Some('W'),
        "QName" => Some('Z'),
        "duration" | "yearMonthDuration" | "dayTimeDuration" => Some('d'),
        "untypedAtomic" => Some('U'),
        _ => None,
    }
}

/// Encodes one typed atomic value as the engine's 2-byte mark carrier
/// (`\x03<mark><lexical>`, boolean `\x03Bt`/`\x03Bf`); a string-family
/// type name encodes as a plain untyped string.
fn encoded_typed_atom(type_name: &str, lexical: &str, in_map_value: bool) -> Result<Vec<u8>> {
    if type_name.as_bytes().contains(&0) {
        return Err(Error::XPath(
            "NUL in sequence variable atomic type name".into(),
        ));
    }
    let bytes = lexical.as_bytes();
    if bytes.contains(&0) {
        return Err(Error::XPath(
            "NUL in sequence variable atomic lexical value".into(),
        ));
    }
    match atomic_type_mark(type_name) {
        None => {
            if in_map_value {
                map_value_string_bytes(lexical, "sequence variable atomic lexical value")
            } else {
                sequence_string_bytes(lexical, "sequence variable atomic lexical value")
            }
        }
        Some('B') => Ok(vec![
            0x03,
            b'B',
            if lexical == "true" || lexical == "1" {
                b't'
            } else {
                b'f'
            },
        ]),
        Some(mark) => {
            if in_map_value {
                if let Some(byte) = bytes
                    .iter()
                    .find(|byte| matches!(**byte, 0x01 | 0x02 | 0x0E))
                {
                    return Err(Error::XPath(format!(
                        "sequence variable atomic lexical value contains the engine carrier delimiter 0x{byte:02x}"
                    )));
                }
            }
            let mut out = Vec::with_capacity(bytes.len() + 2);
            out.push(0x03);
            out.push(mark as u8);
            out.extend_from_slice(bytes);
            Ok(out)
        }
    }
}

fn format_engine_number(value: f64) -> String {
    if value.is_nan() {
        "NaN".to_string()
    } else if value.is_infinite() {
        if value.is_sign_positive() {
            "INF".to_string()
        } else {
            "-INF".to_string()
        }
    } else {
        format!("{value}")
    }
}

fn validate_map_key(key: &str) -> Result<()> {
    let bytes = key.as_bytes();
    if bytes.contains(&0) {
        return Err(Error::XPath("NUL in sequence variable map key".into()));
    }
    if let Some(byte) = bytes
        .iter()
        .find(|byte| matches!(**byte, 0x01 | 0x02 | 0x0E))
    {
        return Err(Error::XPath(format!(
            "sequence variable map key contains the engine entry delimiter 0x{byte:02x}"
        )));
    }
    if bytes.first() == Some(&0x03) {
        return Err(Error::XPath(
            "sequence variable map key must not start with the engine atomic marker U+0003".into(),
        ));
    }
    Ok(())
}

fn is_aggregate_or_function_carrier(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x03MAP")
        || bytes.starts_with(b"\x03LST")
        || (bytes.len() >= 3
            && bytes[0] == 0x03
            && bytes[1] == b'F'
            && matches!(bytes[2], b'N' | b'R' | b'P' | b'B'))
}

/// Engine nested-aggregate escaping: `\x02` -> `\x0E0`, `\x01` ->
/// `\x0E1`, `\x0E` -> `\x0EE` (bijective at any nesting depth).
fn escape_aggregate_into(bytes: &[u8], out: &mut Vec<u8>) {
    for &byte in bytes {
        match byte {
            0x02 => out.extend_from_slice(&[0x0E, b'0']),
            0x01 => out.extend_from_slice(&[0x0E, b'1']),
            0x0E => out.extend_from_slice(&[0x0E, b'E']),
            other => out.push(other),
        }
    }
}

fn lookup_raw_node(ctx: &EvaluationContext, node: NodeId) -> Result<usize> {
    ctx.arena_to_raw.get(&node).copied().ok_or_else(|| {
        Error::XPath(format!(
            "sequence variable node {node:?} is not part of the source document"
        ))
    })
}

/// Encodes a source-document node as a map/array/sequence-entry value
/// the way the engine's own constructors do: elements ride their
/// serialized markup, other nodes their string value.
fn encode_nested_node(
    node_id: NodeId,
    ctx: &EvaluationContext,
    doc: &Document,
    out: &mut Vec<u8>,
) -> Result<()> {
    let raw = lookup_raw_node(ctx, node_id)?;
    let raw_node = raw as ffi::LeptrisNodeRef;
    let node_type = unsafe { ffi::leptris_node_get_type(raw_node) };
    if node_type == ffi::LEPTRIS_NODE_TYPE_ELEMENT {
        let element = unsafe { ffi::leptris_node_as_element(raw_node) };
        let serialized = unsafe { ffi::leptris_element_serialize(element, ptr::null()) };
        let markup = unsafe { owned_c_string(serialized) }
            .ok_or_else(|| Error::XPath("failed to serialize node for sequence variable".into()))?;
        out.extend_from_slice(&sequence_string_bytes(&markup, "serialized node value")?);
    } else {
        let text = doc.content(node_id).map_err(|error| {
            Error::XPath(format!(
                "sequence variable node value could not be read: {error}"
            ))
        })?;
        out.extend_from_slice(&sequence_string_bytes(&text, "node value")?);
    }
    Ok(())
}

fn encode_map(
    entries: &[(String, XPath2SequenceItem)],
    ctx: &EvaluationContext,
    doc: &Document,
    depth: usize,
    out: &mut Vec<u8>,
) -> Result<()> {
    check_sequence_depth(depth)?;
    out.extend_from_slice(b"\x03MAP");
    for (key, value) in entries {
        validate_map_key(key)?;
        out.push(0x02);
        out.extend_from_slice(key.as_bytes());
        out.push(0x01);
        encode_sequence_value(value, ctx, doc, depth + 1, out, true)?;
    }
    Ok(())
}

fn encode_array(
    items: &[XPath2SequenceItem],
    ctx: &EvaluationContext,
    doc: &Document,
    depth: usize,
    out: &mut Vec<u8>,
) -> Result<()> {
    check_sequence_depth(depth)?;
    out.extend_from_slice(b"\x03LST");
    for (index, item) in items.iter().enumerate() {
        out.push(0x02);
        out.extend_from_slice((index + 1).to_string().as_bytes());
        out.push(0x01);
        encode_sequence_value(item, ctx, doc, depth + 1, out, true)?;
    }
    Ok(())
}

fn flatten_sequence_items<'a>(
    items: &'a [XPath2SequenceItem],
    out: &mut Vec<&'a XPath2SequenceItem>,
) {
    for item in items {
        if let XPath2SequenceItem::Sequence(inner) = item {
            flatten_sequence_items(inner, out);
        } else {
            out.push(item);
        }
    }
}

/// Encodes one item as the raw content stored in a `\x05` sequence
/// frame (inner carriers unescaped; the frame encoder escapes them).
fn encode_sequence_raw_item(
    item: &XPath2SequenceItem,
    ctx: &EvaluationContext,
    doc: &Document,
    depth: usize,
    out: &mut Vec<u8>,
) -> Result<()> {
    check_sequence_depth(depth)?;
    match item {
        XPath2SequenceItem::Map(entries) => encode_map(entries, ctx, doc, depth + 1, out),
        XPath2SequenceItem::Array(items) => encode_array(items, ctx, doc, depth + 1, out),
        XPath2SequenceItem::Raw(raw) => {
            validate_raw_carrier(raw)?;
            out.extend_from_slice(raw.as_bytes());
            Ok(())
        }
        XPath2SequenceItem::Function(function) => {
            out.extend_from_slice(function_carrier_bytes(function)?);
            Ok(())
        }
        XPath2SequenceItem::Sequence(inner) => {
            let mut flat = Vec::new();
            flatten_sequence_items(inner, &mut flat);
            match flat.len() {
                0 => {
                    out.push(0x05);
                    Ok(())
                }
                1 => encode_sequence_raw_item(flat[0], ctx, doc, depth + 1, out),
                _ => {
                    out.push(0x05);
                    for (index, child) in flat.iter().enumerate() {
                        let mut raw_item = Vec::new();
                        encode_sequence_raw_item(child, ctx, doc, depth + 1, &mut raw_item)?;
                        out.extend_from_slice(format!("\x0B{}\x0C", index + 1).as_bytes());
                        for byte in raw_item {
                            out.push(match byte {
                                0x02 => 0x1E,
                                0x01 => 0x1F,
                                0x0B => 0x1C,
                                0x0C => 0x1D,
                                other => other,
                            });
                        }
                    }
                    Ok(())
                }
            }
        }
        other => encode_sequence_value(other, ctx, doc, depth + 1, out, false),
    }
}

/// Encodes a sequence value: `\x05` alone for the empty sequence, the
/// bare item for a single-item sequence (matching the engine's own
/// collapse), and `\x05` + `\x0B<index>\x0C<escaped item>` frames for
/// two or more items.
fn encode_sequence_frame(
    items: &[XPath2SequenceItem],
    ctx: &EvaluationContext,
    doc: &Document,
    depth: usize,
    out: &mut Vec<u8>,
    in_map_value: bool,
) -> Result<()> {
    check_sequence_depth(depth)?;
    let mut flat = Vec::new();
    flatten_sequence_items(items, &mut flat);
    match flat.len() {
        0 => {
            out.push(0x05);
            Ok(())
        }
        1 => encode_sequence_value(flat[0], ctx, doc, depth + 1, out, in_map_value),
        _ => {
            out.push(0x05);
            for (index, item) in flat.iter().enumerate() {
                let mut raw_item = Vec::new();
                encode_sequence_raw_item(item, ctx, doc, depth + 1, &mut raw_item)?;
                out.extend_from_slice(format!("\x0B{}\x0C", index + 1).as_bytes());
                for byte in raw_item {
                    out.push(match byte {
                        0x02 => 0x1E,
                        0x01 => 0x1F,
                        0x0B => 0x1C,
                        0x0C => 0x1D,
                        other => other,
                    });
                }
            }
            Ok(())
        }
    }
}

/// Encodes one item as a map-entry / array-member / sequence-entry
/// value (nested aggregates escaped one level).
fn encode_sequence_value(
    item: &XPath2SequenceItem,
    ctx: &EvaluationContext,
    doc: &Document,
    depth: usize,
    out: &mut Vec<u8>,
    in_map_value: bool,
) -> Result<()> {
    check_sequence_depth(depth)?;
    match item {
        XPath2SequenceItem::String(value) => {
            let bytes = if in_map_value {
                map_value_string_bytes(value, "sequence variable string")?
            } else {
                sequence_string_bytes(value, "sequence variable string")?
            };
            out.extend_from_slice(&bytes);
        }
        XPath2SequenceItem::TypedString { type_name, lexical } => {
            out.extend_from_slice(&encoded_typed_atom(type_name, lexical, in_map_value)?);
        }
        XPath2SequenceItem::TypedAtom(atom) => {
            out.extend_from_slice(&encoded_typed_atom(
                atom.type_name(),
                atom.lexical(),
                in_map_value,
            )?);
        }
        XPath2SequenceItem::Boolean(value) => {
            out.push(0x03);
            out.push(b'B');
            out.push(if *value { b't' } else { b'f' });
        }
        XPath2SequenceItem::Integer(value) => {
            out.push(0x03);
            out.push(b'N');
            out.extend_from_slice(value.to_string().as_bytes());
        }
        XPath2SequenceItem::Number(value) => {
            out.push(0x03);
            out.push(b'O');
            out.extend_from_slice(format_engine_number(*value).as_bytes());
        }
        XPath2SequenceItem::Node(node_id) => encode_nested_node(*node_id, ctx, doc, out)?,
        XPath2SequenceItem::Raw(raw) => {
            validate_raw_carrier(raw)?;
            let bytes = raw.as_bytes();
            if is_aggregate_or_function_carrier(bytes) {
                escape_aggregate_into(bytes, out);
            } else {
                if in_map_value && !bytes.starts_with(&[0x05]) {
                    if let Some(byte) = bytes
                        .iter()
                        .find(|byte| matches!(**byte, 0x01 | 0x02 | 0x0E))
                    {
                        return Err(Error::XPath(format!(
                            "sequence variable raw carrier contains the engine entry delimiter 0x{byte:02x}"
                        )));
                    }
                }
                out.extend_from_slice(bytes);
            }
        }
        XPath2SequenceItem::Function(function) => {
            escape_aggregate_into(function_carrier_bytes(function)?, out);
        }
        XPath2SequenceItem::Map(entries) => {
            let mut carrier = Vec::new();
            encode_map(entries, ctx, doc, depth + 1, &mut carrier)?;
            escape_aggregate_into(&carrier, out);
        }
        XPath2SequenceItem::Array(items) => {
            let mut carrier = Vec::new();
            encode_array(items, ctx, doc, depth + 1, &mut carrier)?;
            escape_aggregate_into(&carrier, out);
        }
        XPath2SequenceItem::Sequence(items) => {
            encode_sequence_frame(items, ctx, doc, depth + 1, out, in_map_value)?;
        }
    }
    Ok(())
}

fn add_raw_bytes(seq: *mut ffi::LeptrisXPathSeq, bytes: &[u8]) -> Result<()> {
    let raw =
        CString::new(bytes).map_err(|_| Error::XPath("NUL in sequence variable carrier".into()))?;
    let status = unsafe { ffi::leptris_xpath_seq_add_raw(seq, raw.as_ptr()) };
    sequence_status("sequence variable raw carrier", status)
}

/// Appends one top-level sequence item through the engine builder.
/// Top-level nested `Sequence` values flatten into the variable's
/// sequence; nodes use `leptris_xpath_seq_add_node`.
fn push_sequence_item(
    seq: *mut ffi::LeptrisXPathSeq,
    item: &XPath2SequenceItem,
    ctx: &EvaluationContext,
    doc: &Document,
    depth: usize,
) -> Result<()> {
    check_sequence_depth(depth)?;
    match item {
        XPath2SequenceItem::String(value) => {
            let bytes = sequence_string_bytes(value, "sequence variable string")?;
            let value = CString::new(bytes)
                .map_err(|_| Error::XPath("NUL in sequence variable string".into()))?;
            let status = unsafe { ffi::leptris_xpath_seq_add_string(seq, value.as_ptr()) };
            sequence_status("sequence variable string", status)
        }
        XPath2SequenceItem::TypedString { type_name, lexical } => {
            if type_name.as_bytes().contains(&0) {
                return Err(Error::XPath(
                    "NUL in sequence variable atomic type name".into(),
                ));
            }
            if atomic_type_mark(type_name).is_none() {
                sequence_string_bytes(lexical, "sequence variable typed string")?;
            } else if lexical.as_bytes().contains(&0) {
                return Err(Error::XPath(
                    "NUL in sequence variable atomic lexical value".into(),
                ));
            }
            let type_name = CString::new(type_name.as_bytes())
                .map_err(|_| Error::XPath("NUL in sequence variable atomic type name".into()))?;
            let lexical = CString::new(lexical.as_bytes()).map_err(|_| {
                Error::XPath("NUL in sequence variable atomic lexical value".into())
            })?;
            let status = unsafe {
                ffi::leptris_xpath_seq_add_typed_string(seq, type_name.as_ptr(), lexical.as_ptr())
            };
            sequence_status("sequence variable typed string", status)
        }
        XPath2SequenceItem::TypedAtom(atom) => {
            let type_name = CString::new(atom.type_name())
                .map_err(|_| Error::XPath("NUL in sequence variable atomic type name".into()))?;
            let lexical = CString::new(atom.lexical()).map_err(|_| {
                Error::XPath("NUL in sequence variable atomic lexical value".into())
            })?;
            let status = unsafe {
                ffi::leptris_xpath_seq_add_typed_string(seq, type_name.as_ptr(), lexical.as_ptr())
            };
            sequence_status("sequence variable typed atom", status)
        }
        XPath2SequenceItem::Boolean(value) => {
            let status = unsafe { ffi::leptris_xpath_seq_add_boolean(seq, *value as i32) };
            sequence_status("sequence variable boolean", status)
        }
        XPath2SequenceItem::Integer(value) => {
            let status =
                unsafe { ffi::leptris_xpath_seq_add_int(seq, *value as std::os::raw::c_longlong) };
            sequence_status("sequence variable integer", status)
        }
        XPath2SequenceItem::Number(value) => {
            let status = unsafe { ffi::leptris_xpath_seq_add_number(seq, *value) };
            sequence_status("sequence variable number", status)
        }
        XPath2SequenceItem::Node(node_id) => {
            let raw = lookup_raw_node(ctx, *node_id)?;
            let status =
                unsafe { ffi::leptris_xpath_seq_add_node(seq, raw as ffi::LeptrisNodeRef) };
            sequence_status("sequence variable node", status)
        }
        XPath2SequenceItem::Raw(raw) => {
            validate_raw_carrier(raw)?;
            let raw = CString::new(raw.as_bytes())
                .map_err(|_| Error::XPath("NUL in sequence variable raw carrier".into()))?;
            let status = unsafe { ffi::leptris_xpath_seq_add_raw(seq, raw.as_ptr()) };
            sequence_status("sequence variable raw carrier", status)
        }
        XPath2SequenceItem::Function(function) => {
            add_raw_bytes(seq, function_carrier_bytes(function)?)
        }
        XPath2SequenceItem::Map(entries) => {
            let mut carrier = Vec::new();
            encode_map(entries, ctx, doc, depth + 1, &mut carrier)?;
            add_raw_bytes(seq, &carrier)
        }
        XPath2SequenceItem::Array(items) => {
            let mut carrier = Vec::new();
            encode_array(items, ctx, doc, depth + 1, &mut carrier)?;
            add_raw_bytes(seq, &carrier)
        }
        XPath2SequenceItem::Sequence(inner) => {
            for child in inner {
                push_sequence_item(seq, child, ctx, doc, depth + 1)?;
            }
            Ok(())
        }
    }
}

fn build_var_set(
    variables: &HashMap<String, XPathVariable>,
    sequence_variables: &HashMap<String, Vec<XPath2SequenceItem>>,
    ctx: &EvaluationContext,
    doc: &Document,
) -> Result<*mut ffi::LeptrisXPathVariableSet> {
    if variables.is_empty() && sequence_variables.is_empty() {
        return Ok(ptr::null_mut());
    }
    let set = unsafe { ffi::leptris_xpath_variable_set_new() };
    if set.is_null() {
        return Err(Error::XPath("failed to allocate variable set".into()));
    }
    // Scalar bindings first; sequence bindings follow so
    // `leptris_xpath_variable_set_sequence` can replace a same-name
    // scalar binding (the engine setter removes a differing-type
    // entry before rebinding).
    for (name, value) in variables {
        let n = match CString::new(name.as_str()) {
            Ok(n) => n,
            Err(_) => {
                unsafe { ffi::leptris_xpath_variable_set_free(set) };
                return Err(Error::XPath("NUL in variable name".into()));
            }
        };
        let status = match value {
            XPathVariable::Boolean(b) => unsafe {
                ffi::leptris_xpath_variable_set_boolean(set, n.as_ptr(), *b as i32)
            },
            XPathVariable::Number(v) => unsafe {
                ffi::leptris_xpath_variable_set_number(set, n.as_ptr(), *v)
            },
            XPathVariable::String(s) => match CString::new(s.as_str()) {
                Ok(cs) => unsafe {
                    ffi::leptris_xpath_variable_set_string(set, n.as_ptr(), cs.as_ptr())
                },
                Err(_) => {
                    unsafe { ffi::leptris_xpath_variable_set_free(set) };
                    return Err(Error::XPath("NUL in variable value".into()));
                }
            },
        };
        if status != ffi::LEPTRIS_OK {
            unsafe { ffi::leptris_xpath_variable_set_free(set) };
            return Err(Error::XPath(format!(
                "invalid variable {name}: {} (status {status})",
                status_reason(status)
            )));
        }
    }
    for (name, items) in sequence_variables {
        let bound = (|| -> Result<()> {
            let c_name = CString::new(name.as_str())
                .map_err(|_| Error::XPath("NUL in variable name".into()))?;
            let seq = unsafe { ffi::leptris_xpath_seq_new() };
            if seq.is_null() {
                return Err(Error::XPath(
                    "failed to allocate XPath sequence builder".into(),
                ));
            }
            let result = (|| -> Result<()> {
                for item in items {
                    push_sequence_item(seq, item, ctx, doc, 0)?;
                }
                let status =
                    unsafe { ffi::leptris_xpath_variable_set_sequence(set, c_name.as_ptr(), seq) };
                if status != ffi::LEPTRIS_OK {
                    return Err(Error::XPath(format!(
                        "invalid sequence variable {name}: {} (status {status})",
                        status_reason(status)
                    )));
                }
                Ok(())
            })();
            unsafe { ffi::leptris_xpath_seq_free(seq) };
            result
        })();
        if let Err(error) = bound {
            unsafe { ffi::leptris_xpath_variable_set_free(set) };
            return Err(error);
        }
    }
    Ok(set)
}

unsafe fn owned_c_string(ptr: *mut std::os::raw::c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let value = ffi::cstr_to_string(ptr);
    ffi::leptris_free_string(ptr);
    value
}

#[allow(clippy::too_many_arguments)]
fn evaluate_prepared_typed(
    ctx: &EvaluationContext,
    doc: &Document,
    context: Option<NodeId>,
    expression: &str,
    namespaces: &HashMap<String, String>,
    variables: &HashMap<String, XPathVariable>,
    sequence_variables: &HashMap<String, Vec<XPath2SequenceItem>>,
    version: ffi::LeptrisXPathVersion,
    clock: Option<XPathEngineClock>,
) -> Result<Vec<XPathEngineTypedItem>> {
    if expression.trim().is_empty() {
        return Err(Error::XPath("empty expression".into()));
    }
    if let Some(registration) = &ctx.registration {
        registration.clear_errors();
    }
    let expr = CString::new(expression).map_err(|_| Error::XPath("NUL in expression".into()))?;
    let mut context_elem: *mut ffi::LeptrisElement = ptr::null_mut();
    if let Some(node) = context {
        if let Some(raw_addr) = ctx.arena_to_raw.get(&node) {
            let raw_node = *raw_addr as ffi::LeptrisNodeRef;
            context_elem = unsafe { ffi::leptris_node_as_element(raw_node) };
        }
    }
    let ns_set = build_ns_set(namespaces)?;
    let var_set = match build_var_set(variables, sequence_variables, ctx, doc) {
        Ok(set) => set,
        Err(err) => {
            if !ns_set.is_null() {
                unsafe { ffi::leptris_xpath_ns_set_free(ns_set) };
            }
            return Err(err);
        }
    };
    let options = clock.map(|clock| ffi::LeptrisXPathEvalOptions {
        struct_size: std::mem::size_of::<ffi::LeptrisXPathEvalOptions>(),
        has_clock: 1,
        current_time: clock.unix_seconds as std::os::raw::c_longlong,
        has_timezone: 1,
        tz_offset_minutes: clock.timezone_offset_minutes as std::os::raw::c_int,
        flags: 0,
    });
    let mut status: ffi::LeptrisStatus = ffi::LEPTRIS_OK;
    let result = unsafe {
        ffi::leptris_xpath_eval_with_options(
            ctx.raw.ptr,
            context_elem,
            expr.as_ptr(),
            var_set,
            ns_set,
            version,
            options
                .as_ref()
                .map_or(ptr::null(), |options| options as *const _),
            &mut status,
        )
    };
    if !var_set.is_null() {
        unsafe { ffi::leptris_xpath_variable_set_free(var_set) };
    }
    if !ns_set.is_null() {
        unsafe { ffi::leptris_xpath_ns_set_free(ns_set) };
    }
    if result.is_null() {
        if let Some(message) = ctx
            .registration
            .as_ref()
            .and_then(|registration| registration.take_error())
        {
            return Err(Error::XPath(message));
        }
        let message = unsafe { ffi::doc_error_opt(ctx.raw.ptr) }
            .unwrap_or_else(|| unsafe { ffi::last_error() });
        return Err(Error::XPath(message));
    }
    let items = unsafe { read_typed_result(ctx, result, doc) };
    unsafe { ffi::leptris_xpath_result_free(result) };
    Ok(items)
}

unsafe fn read_typed_result(
    ctx: &EvaluationContext,
    result: *mut ffi::LeptrisXPathResult,
    doc: &Document,
) -> Vec<XPathEngineTypedItem> {
    let result_type = ffi::leptris_xpath_result_type(result);
    let count = ffi::leptris_xpath_result_item_count(result);
    let mut items = Vec::with_capacity(count);
    for index in 0..count {
        let kind = ffi::leptris_xpath_result_item_kind(result, index);
        let item = match kind {
            ffi::LEPTRIS_XPATH_ITEM_NODE => {
                XPathEngineTypedItem::Node(read_single_node(ctx, result, index, doc))
            }
            ffi::LEPTRIS_XPATH_ITEM_ATOMIC => {
                let non_nodeset = index == 0
                    && matches!(
                        result_type,
                        ffi::LEPTRIS_XPATH_BOOLEAN
                            | ffi::LEPTRIS_XPATH_NUMBER
                            | ffi::LEPTRIS_XPATH_STRING
                    );
                let type_name =
                    ffi::cstr_to_string(ffi::leptris_xpath_result_item_atomic_type(result, index));
                let lexical = owned_c_string(ffi::leptris_xpath_result_item_string(result, index));
                let raw = ffi::cstr_to_string(ffi::leptris_xpath_result_item_raw(result, index));
                let number_value = if non_nodeset && result_type == ffi::LEPTRIS_XPATH_NUMBER {
                    Some(ffi::leptris_xpath_result_number(result))
                } else {
                    None
                };
                let boolean_value = if non_nodeset && result_type == ffi::LEPTRIS_XPATH_BOOLEAN {
                    Some(ffi::leptris_xpath_result_boolean(result) != 0)
                } else {
                    None
                };
                XPathEngineTypedItem::Atomic(XPathEngineAtomic {
                    type_name,
                    lexical,
                    number_value,
                    boolean_value,
                    is_int: non_nodeset && ffi::leptris_xpath_result_is_int(result) != 0,
                    int_value: if non_nodeset {
                        ffi::leptris_xpath_result_int_value(result)
                    } else {
                        0
                    },
                    raw,
                })
            }
            ffi::LEPTRIS_XPATH_ITEM_MAP => XPathEngineTypedItem::Map(
                ffi::cstr_to_string(ffi::leptris_xpath_result_item_raw(result, index))
                    .unwrap_or_default(),
            ),
            ffi::LEPTRIS_XPATH_ITEM_ARRAY => XPathEngineTypedItem::Array(
                ffi::cstr_to_string(ffi::leptris_xpath_result_item_raw(result, index))
                    .unwrap_or_default(),
            ),
            ffi::LEPTRIS_XPATH_ITEM_FUNCTION => {
                let carrier =
                    ffi::cstr_to_string(ffi::leptris_xpath_result_item_raw(result, index))
                        .unwrap_or_default();
                let info = if result_type == ffi::LEPTRIS_XPATH_FUNCTION {
                    Some(read_function_info(result))
                } else {
                    None
                };
                XPathEngineTypedItem::Function { carrier, info }
            }
            _ => XPathEngineTypedItem::Node(read_single_node(ctx, result, index, doc)),
        };
        items.push(item);
    }
    items
}

unsafe fn read_function_info(result: *mut ffi::LeptrisXPathResult) -> XPathEngineFunctionInfo {
    let param_count = ffi::leptris_xpath_function_param_count(result);
    let mut params = Vec::with_capacity(param_count);
    for index in 0..param_count {
        params.push(XPathEngineParam {
            name: owned_c_string(ffi::leptris_xpath_function_param_name(result, index)),
            type_name: owned_c_string(ffi::leptris_xpath_function_param_type(result, index)),
        });
    }
    let bound_count = ffi::leptris_xpath_function_bound_count(result);
    let mut bound_positions = Vec::with_capacity(bound_count);
    let mut bound_values = Vec::with_capacity(bound_count);
    for index in 0..bound_count {
        let position = ffi::leptris_xpath_function_bound_position(result, index);
        bound_positions.push(if position > 0 { position as usize } else { 0 });
        bound_values.push(
            owned_c_string(ffi::leptris_xpath_function_bound_value(result, index))
                .unwrap_or_default(),
        );
    }
    let arity = ffi::leptris_xpath_function_arity(result);
    XPathEngineFunctionInfo {
        kind: ffi::leptris_xpath_function_kind(result),
        name: owned_c_string(ffi::leptris_xpath_function_name(result)),
        arity: if arity > 0 { arity as usize } else { 0 },
        params,
        return_type: owned_c_string(ffi::leptris_xpath_function_return_type(result)),
        bound_positions,
        bound_values,
    }
}

unsafe fn read_result(
    ctx: &EvaluationContext,
    result: *mut ffi::LeptrisXPathResult,
    doc: &Document,
) -> Result<XPathValue> {
    let kind = ffi::leptris_xpath_result_type(result);
    Ok(match kind {
        ffi::LEPTRIS_XPATH_NODESET => XPathValue::NodeSet(read_nodeset_result(ctx, result, doc)),
        ffi::LEPTRIS_XPATH_BOOLEAN => {
            XPathValue::Boolean(ffi::leptris_xpath_result_boolean(result) != 0)
        }
        ffi::LEPTRIS_XPATH_NUMBER => XPathValue::Number(ffi::leptris_xpath_result_number(result)),
        ffi::LEPTRIS_XPATH_STRING => {
            let ptr = ffi::leptris_xpath_result_string(result);
            let s = ffi::cstr_to_string(ptr).unwrap_or_default();
            if !ptr.is_null() {
                ffi::leptris_free_string(ptr);
            }
            XPathValue::String(s)
        }
        ffi::LEPTRIS_XPATH_FUNCTION => {
            return Err(Error::XPath("unknown XPath result type".into()));
        }
        _ => return Err(Error::XPath("unknown XPath result type".into())),
    })
}

unsafe fn read_single_node(
    ctx: &EvaluationContext,
    result: *mut ffi::LeptrisXPathResult,
    index: usize,
    doc: &Document,
) -> XPathNode {
    let node_ptr = ffi::leptris_xpath_result_get_node(result, index);
    let raw_kind = ffi::leptris_xpath_result_node_kind(result, index);
    let kind = match raw_kind {
        ffi::LEPTRIS_XPATH_NODE_ELEMENT => XPathNodeKind::Element,
        ffi::LEPTRIS_XPATH_NODE_ATTRIBUTE => XPathNodeKind::Attribute,
        ffi::LEPTRIS_XPATH_NODE_TEXT => XPathNodeKind::Text,
        _ => XPathNodeKind::Other,
    };
    let name = ffi::cstr_to_string(ffi::leptris_xpath_result_node_name(result, index));
    let value = ffi::cstr_to_string(ffi::leptris_xpath_result_node_value(result, index));
    let owner = {
        let owner_elem = ffi::leptris_xpath_result_node_owner(result, index);
        if owner_elem.is_null() {
            None
        } else {
            let owner_node = ffi::leptris_element_as_node(owner_elem);
            ctx.raw_to_arena.get(&(owner_node as usize)).copied()
        }
    };
    let node = if node_ptr.is_null() {
        None
    } else {
        ctx.raw_to_arena.get(&(node_ptr as usize)).copied()
    };
    let value = value.or_else(|| node.and_then(|id| doc.descendant_text(id).ok()));
    XPathNode {
        kind,
        node,
        owner,
        name,
        value,
    }
}

unsafe fn read_nodeset_result(
    ctx: &EvaluationContext,
    result: *mut ffi::LeptrisXPathResult,
    doc: &Document,
) -> Vec<XPathNode> {
    let count = ffi::leptris_xpath_result_count(result);
    let mut nodes = Vec::with_capacity(count);
    for index in 0..count {
        nodes.push(read_single_node(ctx, result, index, doc));
    }
    nodes
}

impl Document {
    /// Evaluates an XPath expression against the document node.
    pub fn xpath(&self, expression: &str) -> Result<XPathValue> {
        evaluate(self, expression, &HashMap::new())
    }

    /// Evaluates an XPath expression with namespace bindings.
    pub fn xpath_with(
        &self,
        expression: &str,
        namespaces: &HashMap<String, String>,
    ) -> Result<XPathValue> {
        evaluate(self, expression, namespaces)
    }

    /// Evaluates an XPath expression with `node` as context.
    pub fn xpath_from(
        &self,
        node: NodeId,
        expression: &str,
        namespaces: &HashMap<String, String>,
    ) -> Result<XPathValue> {
        evaluate_from(self, node, expression, namespaces)
    }

    /// Evaluates an XPath expression with custom extension functions
    /// callable from the expression (registered for this evaluation
    /// only).
    pub fn xpath_with_functions(
        &self,
        expression: &str,
        namespaces: &HashMap<String, String>,
        functions: &ExtensionFunctions,
    ) -> Result<XPathValue> {
        evaluate_with_functions(
            self,
            None,
            expression,
            namespaces,
            &HashMap::new(),
            functions,
        )
    }

    /// All element handles matched by an XPath expression.
    pub fn xpath_elements(
        &self,
        expression: &str,
        namespaces: &HashMap<String, String>,
    ) -> Result<Vec<NodeId>> {
        let value = evaluate(self, expression, namespaces)?;
        Ok(value
            .into_nodes()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|n| n.node)
            .filter(|id| self.node_kind(*id).ok() == Some(NodeKind::Element))
            .collect())
    }

    /// First element handle matched by an XPath expression.
    pub fn at_xpath(
        &self,
        expression: &str,
        namespaces: &HashMap<String, String>,
    ) -> Result<Option<NodeId>> {
        Ok(self
            .xpath_elements(expression, namespaces)?
            .into_iter()
            .next())
    }
}

const XPATH10_FUNCTIONS: &[&str] = &[
    "id",
    "local-name",
    "namespace-uri",
    "name",
    "string",
    "concat",
    "starts-with",
    "contains",
    "substring-before",
    "substring-after",
    "substring",
    "string-length",
    "normalize-space",
    "translate",
    "boolean",
    "not",
    "true",
    "false",
    "lang",
    "number",
    "sum",
    "floor",
    "ceiling",
    "round",
    "position",
    "last",
    "count",
];

/// Whether the expression takes the namespace axis anywhere.
pub fn namespace_axis_expression(expression: &str) -> bool {
    let compact: String = expression.chars().filter(|c| !c.is_whitespace()).collect();
    compact.contains("namespace::")
}

/// Whether the expression calls an XPath 2.0+ function (outside the
/// XPath 1.0 function set).
pub fn xpath20_function_expression(expression: &str) -> bool {
    let bytes = expression.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i] as char;
        if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            while i < bytes.len() {
                let ch = bytes[i] as char;
                if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                    i += 1;
                } else {
                    break;
                }
            }
            let name = &expression[start..i];
            let mut j = i;
            while j < bytes.len() && (bytes[j] as char).is_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'(' && !XPATH10_FUNCTIONS.contains(&name) {
                return true;
            }
            continue;
        }
        if c == '\'' || c == '"' {
            let quote = c;
            i += 1;
            while i < bytes.len() && bytes[i] as char != quote {
                i += 1;
            }
            i += 1;
            continue;
        }
        i += 1;
    }
    false
}

/// Whether the expression carries an unprefixed name test.
pub fn unprefixed_name_test_expression(expression: &str) -> bool {
    let bytes = expression.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i] as char;
        if c == '\'' || c == '"' {
            let quote = c;
            i += 1;
            while i < bytes.len() && bytes[i] as char != quote {
                i += 1;
            }
            i += 1;
            continue;
        }
        if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            while i < bytes.len() {
                let ch = bytes[i] as char;
                if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                    i += 1;
                } else {
                    break;
                }
            }
            let name = &expression[start..i];
            // Exclude axes (`::`), functions (`(`), and node-type tests.
            let rest = &expression[i..];
            let trimmed = rest.trim_start();
            if trimmed.starts_with("::") || trimmed.starts_with('(') {
                continue;
            }
            if !matches!(
                name,
                "and"
                    | "or"
                    | "div"
                    | "mod"
                    | "self"
                    | "child"
                    | "descendant"
                    | "parent"
                    | "ancestor"
                    | "following"
                    | "preceding"
                    | "attribute"
                    | "namespace"
                    | "text"
                    | "node"
                    | "comment"
                    | "processing-instruction"
            ) && !rest.starts_with(':')
            {
                return true;
            }
            continue;
        }
        i += 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::document::Document;

    /// Documents with document-level comments/PIs must evaluate with the
    /// real nodes mapped to arena identity: serialization for the engine
    /// must not inject whitespace between prolog/epilog nodes and the
    /// root (which the engine reader keeps as document-level text nodes).
    #[test]
    fn prolog_and_epilog_nodes_keep_arena_identity() {
        let xml = b"<?xml version=\"1.0\"?>\n<!-- leading -->\n<?pi-before data?>\n<root><!-- inside --><?pi-inner x?><a>text</a></root>\n<!-- trailing -->\n<?pi-after?>";
        let doc = Document::parse(xml).unwrap();

        let root = doc.xpath("/*").unwrap();
        let nodes = root.nodes().expect("node-set").to_vec();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].node, Some(doc.root()));
        assert_eq!(nodes[0].kind, XPathNodeKind::Element);

        assert_eq!(doc.xpath("string(/)").unwrap().to_string_value(), "text");
        assert_eq!(doc.xpath("count(//text())").unwrap().to_number(), 1.0);
        assert_eq!(doc.xpath("count(//comment())").unwrap().to_number(), 3.0);
        assert_eq!(
            doc.xpath("count(//processing-instruction())")
                .unwrap()
                .to_number(),
            3.0
        );
        assert_eq!(doc.xpath("count(//*)").unwrap().to_number(), 2.0);

        let elements = doc.xpath("//*").unwrap();
        let ids: Vec<NodeId> = elements.node_ids();
        assert_eq!(ids.len(), 2);
        assert_eq!(ids[0], doc.root());
    }

    #[test]
    fn prolog_whitespace_is_not_a_text_node() {
        let doc = Document::parse(b"<?pi target?>\n<root>only</root>").unwrap();
        assert_eq!(doc.xpath("count(//text())").unwrap().to_number(), 1.0);
        assert_eq!(doc.xpath("string(/)").unwrap().to_string_value(), "only");
        assert_eq!(doc.xpath("count(//*)").unwrap().to_number(), 1.0);
    }
}
