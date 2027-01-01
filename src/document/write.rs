//! Deterministic serialization. Same document + same options => same
//! bytes: declarations first (in document order), then attributes in
//! document order, fixed escaping, long-form empties (`<a></a>`) by
//! default, the short form (`<a/>`) when `expand_empty` is false.

use super::error::{Error, Result};
use super::{check_decl, is_xml_char, valid_name, Document, Node, NodeId, XML_NS};

/// Line ending applied to the serialized output (`\n` or `\r\n`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LineEnding {
    #[default]
    Lf,
    CrLf,
}

/// Serialization options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerializeOptions {
    /// Emit the XML declaration plus a newline. When the document
    /// carries a parsed declaration its version/encoding/standalone
    /// are preserved; otherwise `1.0`/`UTF-8` is emitted.
    pub xml_declaration: bool,
    /// When the document carries a parsed declaration, keep it in the
    /// output even if `xml_declaration` is false (the Ruby document
    /// round-trip default). Set false to omit it.
    pub preserve_declaration: bool,
    /// Indent element-only content by this many spaces; `None` writes
    /// the content exactly as stored.
    pub indent: Option<usize>,
    /// Per-level indentation unit (overrides `indent` spaces; with
    /// `indent` = 1 a `\t` unit indents one tab per level).
    pub indent_text: Option<String>,
    /// Emit long-form empty elements (`<a></a>`), matching the Ruby
    /// facade's committed serialization contract. `false` emits the
    /// short form (`<a/>`).
    pub expand_empty: bool,
    /// Output line ending.
    pub line_ending: LineEnding,
    /// Emit document-level comments/PIs before the root element.
    pub include_prolog: bool,
    /// Emit document-level comments/PIs after the root element.
    pub include_epilog: bool,
    /// Emit the parsed DOCTYPE declaration before the root element.
    pub include_doctype: bool,
}

impl Default for SerializeOptions {
    fn default() -> Self {
        SerializeOptions {
            xml_declaration: false,
            preserve_declaration: true,
            indent: None,
            indent_text: None,
            expand_empty: true,
            line_ending: LineEnding::Lf,
            include_prolog: true,
            include_epilog: true,
            include_doctype: true,
        }
    }
}

fn declaration_xml(doc: &Document) -> String {
    match &doc.declaration {
        Some(d) => {
            let version = if d.version.is_empty() {
                "1.0"
            } else {
                &d.version
            };
            let mut s = format!("<?xml version=\"{version}\"");
            if let Some(enc) = &d.encoding {
                s.push_str(&format!(" encoding=\"{enc}\""));
            }
            if let Some(standalone) = &d.standalone {
                s.push_str(&format!(" standalone=\"{standalone}\""));
            }
            s.push_str("?>");
            s
        }
        None => "<?xml version=\"1.0\" encoding=\"UTF-8\"?>".to_string(),
    }
}

fn indent_unit(opts: &SerializeOptions, level: usize) -> String {
    let n = opts.indent.unwrap_or(0);
    let total = n * level;
    match &opts.indent_text {
        Some(unit) => unit.repeat(total),
        None => " ".repeat(total),
    }
}

fn apply_line_ending(out: String, line_ending: LineEnding) -> String {
    match line_ending {
        LineEnding::Lf => out,
        LineEnding::CrLf => {
            let mut converted = String::with_capacity(out.len() + out.matches('\n').count());
            let mut chars = out.chars().peekable();
            while let Some(c) = chars.next() {
                if c == '\r' && chars.peek() == Some(&'\n') {
                    continue;
                }
                if c == '\n' {
                    converted.push_str("\r\n");
                } else {
                    converted.push(c);
                }
            }
            converted
        }
    }
}

type Scope = Vec<(Option<String>, String)>;

fn lookup<'a>(scope: &'a Scope, prefix: Option<&str>) -> Option<&'a str> {
    scope
        .iter()
        .rev()
        .find(|(p, _)| p.as_deref() == prefix)
        .map(|(_, u)| u.as_str())
}

pub(super) fn escape_text(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#13;"),
            c => out.push(c),
        }
    }
}

fn escape_attr(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\n' => out.push_str("&#10;"),
            '\r' => out.push_str("&#13;"),
            '\t' => out.push_str("&#9;"),
            c => out.push(c),
        }
    }
}

pub(super) fn check_chars(s: &str, what: &str) -> Result<()> {
    if s.chars().all(is_xml_char) {
        Ok(())
    } else {
        Err(Error::InvalidContent(format!(
            "{what} has a character illegal in XML 1.0"
        )))
    }
}

pub(super) fn serialize(doc: &Document, opts: &SerializeOptions) -> Result<String> {
    serialize_mode(doc, opts, SerializeMode::Xml)
}

/// Serializes a single node (element/subtree or leaf) without any
/// document-level declaration, prolog or epilog.
pub(super) fn serialize_node(
    doc: &Document,
    id: NodeId,
    opts: &SerializeOptions,
) -> Result<String> {
    let mut out = String::new();
    let mut scope: Scope = vec![(Some("xml".into()), XML_NS.into())];
    let mut tasks = vec![Task::Node {
        id,
        depth: 0,
        pad: None,
    }];
    drain_tasks(
        doc,
        opts,
        SerializeMode::Xml,
        &mut scope,
        &mut out,
        &mut tasks,
    )?;
    Ok(apply_line_ending(out, opts.line_ending))
}

/// Serializes a sequence of sibling nodes (fragment serialization).
pub(super) fn serialize_nodes(
    doc: &Document,
    ids: &[NodeId],
    opts: &SerializeOptions,
) -> Result<String> {
    let mut out = String::new();
    let mut scope: Scope = vec![(Some("xml".into()), XML_NS.into())];
    let mut tasks: Vec<Task> = ids
        .iter()
        .rev()
        .map(|id| Task::Node {
            id: *id,
            depth: 0,
            pad: None,
        })
        .collect();
    drain_tasks(
        doc,
        opts,
        SerializeMode::Xml,
        &mut scope,
        &mut out,
        &mut tasks,
    )?;
    Ok(apply_line_ending(out, opts.line_ending))
}

fn drain_tasks(
    doc: &Document,
    opts: &SerializeOptions,
    mode: SerializeMode,
    scope: &mut Scope,
    out: &mut String,
    tasks: &mut Vec<Task>,
) -> Result<()> {
    while let Some(task) = tasks.pop() {
        match task {
            Task::Node { id, depth, pad } => {
                if let Some(n) = pad {
                    out.push('\n');
                    out.push_str(&indent_unit(opts, n));
                }
                match &doc.nodes[id.0] {
                    Node::Element(_) => write_open(doc, id, opts, mode, depth, scope, out, tasks)?,
                    other => write_leaf(other, out)?,
                }
            }
            Task::Close { qn, mark, pad } => {
                if let Some(n) = pad {
                    out.push('\n');
                    out.push_str(&indent_unit(opts, n));
                }
                out.push_str("</");
                out.push_str(&qn);
                out.push('>');
                scope.truncate(mark);
            }
        }
    }
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn serialize_xhtml(doc: &Document, opts: &SerializeOptions) -> Result<String> {
    serialize_mode(doc, opts, SerializeMode::Xhtml)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SerializeMode {
    Xml,
    #[cfg(not(target_arch = "wasm32"))]
    Xhtml,
}

fn serialize_mode(doc: &Document, opts: &SerializeOptions, mode: SerializeMode) -> Result<String> {
    let mut out = String::new();
    if (opts.xml_declaration || (opts.preserve_declaration && doc.declaration.is_some()))
        && mode == SerializeMode::Xml
    {
        out.push_str(&declaration_xml(doc));
        out.push('\n');
    }
    if opts.include_doctype {
        if let Some(dt) = &doc.doctype {
            out.push_str(&dt.raw);
            out.push('\n');
        }
    }
    if opts.include_prolog {
        for id in &doc.prolog {
            match &doc.nodes[id.0] {
                Node::Element(_) => return Err(Error::InvalidNode),
                other => write_leaf(other, &mut out)?,
            }
            out.push('\n');
        }
    }
    let mut scope: Scope = vec![(Some("xml".into()), XML_NS.into())];
    // Iterative (explicit stack): tree depth never costs call-stack.
    let mut tasks = vec![Task::Node {
        id: doc.root,
        depth: 0,
        pad: None,
    }];
    drain_tasks(doc, opts, mode, &mut scope, &mut out, &mut tasks)?;
    if opts.include_epilog {
        for id in &doc.epilog {
            out.push('\n');
            match &doc.nodes[id.0] {
                Node::Element(_) => return Err(Error::InvalidNode),
                other => write_leaf(other, &mut out)?,
            }
        }
    }
    Ok(apply_line_ending(out, opts.line_ending))
}

#[cfg(not(target_arch = "wasm32"))]
fn is_html_void(local: &str) -> bool {
    matches!(
        local,
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

enum Task {
    Node {
        id: NodeId,
        depth: usize,
        /// Newline plus this many spaces before the node.
        pad: Option<usize>,
    },
    Close {
        qn: String,
        mark: usize,
        pad: Option<usize>,
    },
}

/// Writes an element's start tag; queues its children and end tag.
#[allow(clippy::too_many_arguments)]
fn write_open(
    doc: &Document,
    id: NodeId,
    opts: &SerializeOptions,
    mode: SerializeMode,
    depth: usize,
    scope: &mut Scope,
    out: &mut String,
    tasks: &mut Vec<Task>,
) -> Result<()> {
    let Node::Element(e) = &doc.nodes[id.0] else {
        return Err(Error::InvalidNode);
    };
    let mark = scope.len();
    // Declarations to emit: explicit ones first, then whatever the
    // element and its attributes need that is not yet in scope.
    let mut decls: Vec<(Option<String>, String)> = e.namespaces.clone();
    for (p, u) in &decls {
        scope.push((p.clone(), u.clone()));
    }
    let mut need = |prefix: Option<&str>, uri: Option<&str>, scope: &mut Scope| -> Result<()> {
        let want = uri.unwrap_or("");
        let have = lookup(scope, prefix).unwrap_or("");
        if have != want && !(prefix == Some("xml") && want == XML_NS) {
            // Never emit a document the parser refuses: a second
            // binding of one prefix on one element is a conflict.
            if decls.iter().any(|(p, _)| p.as_deref() == prefix) {
                return Err(Error::InvalidContent(format!(
                    "prefix '{}' is bound to two different namespaces on one element",
                    prefix.unwrap_or("")
                )));
            }
            check_decl(prefix, want)?;
            decls.push((prefix.map(String::from), want.to_string()));
            scope.push((prefix.map(String::from), want.to_string()));
        }
        Ok(())
    };
    if let Some(p) = e.name.prefix.as_deref() {
        if e.name.namespace.is_none() {
            return Err(Error::InvalidName(e.name.qualified()));
        }
        need(Some(p), e.name.namespace.as_deref(), scope)?;
    } else {
        need(None, e.name.namespace.as_deref(), scope)?;
    }
    for a in &e.attributes {
        match (&a.name.prefix, &a.name.namespace) {
            (Some(p), Some(_)) => need(Some(p), a.name.namespace.as_deref(), scope)?,
            (None, None) => {}
            _ => return Err(Error::InvalidName(a.name.qualified())),
        }
    }
    for (p, u) in &decls {
        check_decl(p.as_deref(), u)?;
    }
    let qn = e.name.qualified();
    if !valid_name(&e.name.local) {
        return Err(Error::InvalidName(qn));
    }
    out.push('<');
    out.push_str(&qn);
    for (p, u) in &decls {
        match p {
            Some(p) => {
                if !valid_name(p) {
                    return Err(Error::InvalidName(p.clone()));
                }
                out.push_str(" xmlns:");
                out.push_str(p);
            }
            None => out.push_str(" xmlns"),
        }
        out.push_str("=\"");
        check_chars(u, "namespace URI")?;
        escape_attr(u, out);
        out.push('"');
    }
    for a in &e.attributes {
        if !valid_name(&a.name.local) {
            return Err(Error::InvalidName(a.name.qualified()));
        }
        check_chars(&a.value, "attribute value")?;
        out.push(' ');
        out.push_str(&a.name.qualified());
        out.push_str("=\"");
        escape_attr(&a.value, out);
        out.push('"');
    }
    let short_empty = e.children.is_empty()
        && match mode {
            SerializeMode::Xml => !opts.expand_empty,
            #[cfg(not(target_arch = "wasm32"))]
            SerializeMode::Xhtml => is_html_void(&e.name.local),
        };
    if short_empty {
        out.push_str("/>");
        scope.truncate(mark);
    } else {
        out.push('>');
        let indent = opts.indent.filter(|_| {
            !e.children.is_empty()
                && e.children
                    .iter()
                    .all(|c| !matches!(doc.nodes[c.0], Node::Text(_) | Node::CData(_)))
        });
        tasks.push(Task::Close {
            qn,
            mark,
            pad: indent.map(|_| depth),
        });
        for c in e.children.iter().rev() {
            tasks.push(Task::Node {
                id: *c,
                depth: depth + 1,
                pad: indent.map(|_| depth + 1),
            });
        }
    }
    Ok(())
}

fn write_leaf(node: &Node, out: &mut String) -> Result<()> {
    match node {
        Node::Element(_) => return Err(Error::InvalidNode),
        Node::Text(t) => {
            check_chars(t, "text")?;
            escape_text(t, out);
        }
        Node::CData(t) => {
            check_chars(t, "CDATA")?;
            // `]]>` cannot appear inside one section: split it.
            out.push_str("<![CDATA[");
            out.push_str(&t.replace("]]>", "]]]]><![CDATA[>"));
            out.push_str("]]>");
        }
        Node::Comment(t) => {
            check_chars(t, "comment")?;
            if t.contains("--") || t.ends_with('-') {
                return Err(Error::InvalidContent(
                    "comment contains '--' or ends with '-'".into(),
                ));
            }
            out.push_str("<!--");
            out.push_str(t);
            out.push_str("-->");
        }
        Node::Pi { target, data } => {
            if !valid_name(target) || target.eq_ignore_ascii_case("xml") || data.contains("?>") {
                return Err(Error::InvalidContent(
                    "invalid processing instruction".into(),
                ));
            }
            check_chars(data, "processing instruction")?;
            out.push_str("<?");
            out.push_str(target);
            if !data.is_empty() {
                out.push(' ');
                out.push_str(data);
            }
            out.push_str("?>");
        }
        Node::EntityReference(name) => {
            if !valid_name(name) {
                return Err(Error::InvalidName(name.clone()));
            }
            out.push('&');
            out.push_str(name);
            out.push(';');
        }
    }
    Ok(())
}
