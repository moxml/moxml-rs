//! Plan-compiled materialization (Rust mirror of `Moxml::Plan` and
//! `Moxml::StructPlan`).
//!
//! Handlers run bottom-up as each element completes; children are the
//! values of matched child elements whose parent also matched. An
//! unmatched element is a barrier: its matched descendants surface at
//! top level.

use std::collections::HashMap;

use crate::document::{Document, NodeId, NodeKind, Result};

type Row = (String, Vec<(String, String)>, Option<String>, usize);

fn rows(doc: &Document) -> Result<Vec<Row>> {
    fn walk(doc: &Document, id: NodeId, depth: usize, out: &mut Vec<Row>) -> Result<()> {
        let mut stack: Vec<(NodeId, usize)> = vec![(id, depth)];
        while let Some((current, d)) = stack.pop() {
            if doc.node_kind(current)? != NodeKind::Element {
                continue;
            }
            let name = doc.name(current)?.local.clone();
            let mut attrs = Vec::new();
            for a in doc.attributes(current)? {
                attrs.push((a.name.local.clone(), a.value.clone()));
            }
            let mut first_text = None;
            let children = doc.child_ids(current)?;
            for child in &children {
                if doc.node_kind(*child)? == NodeKind::Text {
                    first_text = Some(doc.content(*child)?);
                    break;
                }
            }
            out.push((name, attrs, first_text, d));
            for child in children.into_iter().rev() {
                if doc.node_kind(child)? == NodeKind::Element {
                    stack.push((child, d + 1));
                }
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(doc, doc.root(), 0, &mut out)?;
    Ok(out)
}

type PlanHandlerFn<T> = dyn Fn(&HashMap<String, String>, Option<&str>, Vec<T>) -> T;
type PlanMeta = Option<(String, HashMap<String, String>, Option<String>)>;

/// A planned element handler.
pub struct PlanHandler<T> {
    name: String,
    handler: Box<PlanHandlerFn<T>>,
}

/// Shape-compiled materializer.
pub struct Plan<T> {
    handlers: Vec<PlanHandler<T>>,
}

impl<T> Default for Plan<T> {
    fn default() -> Self {
        Plan {
            handlers: Vec::new(),
        }
    }
}

impl<T> Plan<T> {
    pub fn new() -> Plan<T> {
        Plan::default()
    }

    /// Registers a handler for elements with the given local name.
    pub fn on<F>(mut self, name: &str, handler: F) -> Self
    where
        F: Fn(&HashMap<String, String>, Option<&str>, Vec<T>) -> T + 'static,
    {
        self.handlers.push(PlanHandler {
            name: name.to_string(),
            handler: Box::new(handler),
        });
        self
    }

    /// Mutable registration form.
    pub fn add_on<F>(&mut self, name: &str, handler: F) -> &mut Self
    where
        F: Fn(&HashMap<String, String>, Option<&str>, Vec<T>) -> T + 'static,
    {
        self.handlers.push(PlanHandler {
            name: name.to_string(),
            handler: Box::new(handler),
        });
        self
    }

    fn handler_for(&self, name: &str) -> Option<&PlanHandlerFn<T>> {
        self.handlers
            .iter()
            .find(|h| h.name == name)
            .map(|h| h.handler.as_ref())
    }

    /// Parses XML and materializes the plan.
    pub fn parse(&self, xml: &[u8]) -> Result<Vec<T>> {
        let doc = Document::parse(xml)?;
        self.materialize(&doc)
    }

    /// Materializes the plan against a parsed document.
    pub fn materialize(&self, doc: &Document) -> Result<Vec<T>> {
        let rows = rows(doc)?;
        let mut results: Vec<T> = Vec::new();
        let mut frames: Vec<Option<Vec<T>>> = Vec::new();
        // (name, attrs, text)
        let mut meta: Vec<PlanMeta> = Vec::new();

        let close_top =
            |frames: &mut Vec<Option<Vec<T>>>, meta: &mut Vec<PlanMeta>, results: &mut Vec<T>| {
                let m = meta.pop().flatten();
                let children = frames.pop().flatten();
                if let Some((name, attrs, text)) = m {
                    if let Some(handler) = self.handler_for(&name) {
                        let child_values = children.unwrap_or_default();
                        let value = handler(&attrs, text.as_deref(), child_values);
                        match frames.last_mut() {
                            Some(Some(parent_children)) => parent_children.push(value),
                            _ => results.push(value),
                        }
                    }
                }
            };

        for (name, attr_pairs, text, depth) in rows {
            while frames.len() > depth {
                close_top(&mut frames, &mut meta, &mut results);
            }
            if self.handler_for(&name).is_some() {
                let attrs: HashMap<String, String> = attr_pairs.into_iter().collect();
                frames.push(Some(Vec::new()));
                meta.push(Some((name, attrs, text)));
            } else {
                frames.push(None);
                meta.push(None);
            }
        }
        while !meta.is_empty() {
            close_top(&mut frames, &mut meta, &mut results);
        }
        Ok(results)
    }
}

/// Struct-plan descriptor (Rust mirror of `Moxml::StructPlan`).
///
/// Rust has no dynamic member assignment, so builders produce `T`
/// from the collected attribute map, first text child and child
/// values — the same bottom-up barrier semantics as `Plan`.
pub struct StructPlan<T> {
    plan: Plan<T>,
}

impl<T> Default for StructPlan<T> {
    fn default() -> Self {
        StructPlan { plan: Plan::new() }
    }
}

impl<T> StructPlan<T> {
    pub fn new() -> StructPlan<T> {
        StructPlan::default()
    }

    /// Registers an element type builder.
    pub fn element<F>(mut self, name: &str, build: F) -> Self
    where
        F: Fn(&HashMap<String, String>, Option<&str>, Vec<T>) -> T + 'static,
    {
        self.plan.add_on(name, build);
        self
    }

    /// Parses XML and materializes typed values.
    pub fn parse(&self, xml: &[u8]) -> Result<Vec<T>> {
        self.plan.parse(xml)
    }

    pub fn materialize(&self, doc: &Document) -> Result<Vec<T>> {
        self.plan.materialize(doc)
    }

    /// Borrow the underlying plan.
    pub fn plan(&self) -> &Plan<T> {
        &self.plan
    }
}

/// Typed scalar conversion for struct-plan slots (lenient: unparseable
/// input keeps the raw string).
#[derive(Debug, Clone, PartialEq)]
pub enum Scalar {
    String(String),
    Integer(i64),
    Float(f64),
    Boolean(bool),
}

impl Scalar {
    pub fn from_text(value: &str, kind: ScalarKind) -> Scalar {
        match kind {
            ScalarKind::String => Scalar::String(value.to_string()),
            ScalarKind::Integer => value
                .trim()
                .parse::<i64>()
                .map(Scalar::Integer)
                .unwrap_or_else(|_| Scalar::String(value.to_string())),
            ScalarKind::Float => value
                .trim()
                .parse::<f64>()
                .map(Scalar::Float)
                .unwrap_or_else(|_| Scalar::String(value.to_string())),
            ScalarKind::Boolean => match value.trim() {
                "t" | "1" | "y" | "Y" | "true" => Scalar::Boolean(true),
                "f" | "0" | "n" | "N" | "false" => Scalar::Boolean(false),
                _ => Scalar::String(value.to_string()),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScalarKind {
    String,
    Integer,
    Float,
    Boolean,
}
