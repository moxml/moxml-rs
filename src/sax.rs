//! Event-driven SAX parsing (Rust mirror of Ruby's `Moxml::SAX`).
//!
//! Backed by libleptris's SAX parser. Handlers receive namespace
//! declarations split out of the attribute list, matching the Ruby
//! facade's `on_start_element(name, attrs, namespaces)` contract.

#![cfg(not(target_arch = "wasm32"))]

use std::cell::RefCell;
use std::rc::Rc;

use crate::document::{Error, Result};

/// A namespace declaration delivered to a SAX handler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamespaceBinding {
    /// `None` for the default `xmlns` declaration.
    pub prefix: Option<String>,
    pub uri: String,
}

/// Event callbacks. Every method has a no-op default.
pub trait Handler {
    fn start_document(&mut self) {}
    fn end_document(&mut self) {}
    fn start_element(
        &mut self,
        _name: &str,
        _attributes: &[(String, String)],
        _namespaces: &[NamespaceBinding],
    ) {
    }
    fn end_element(&mut self, _name: &str) {}
    fn characters(&mut self, _text: &str) {}
    fn cdata(&mut self, _text: &str) {}
    fn comment(&mut self, _text: &str) {}
    fn processing_instruction(&mut self, _target: &str, _data: &str) {}
    fn start_prefix_mapping(&mut self, _prefix: &str, _uri: &str) {}
    fn end_prefix_mapping(&mut self, _prefix: &str) {}
    fn error(&mut self, _message: &str, _line: i32, _column: i32) {}
}

fn split_attributes(pairs: &[(String, String)]) -> (Vec<(String, String)>, Vec<NamespaceBinding>) {
    let mut attrs = Vec::new();
    let mut namespaces = Vec::new();
    for (name, value) in pairs {
        if name == "xmlns" {
            namespaces.push(NamespaceBinding {
                prefix: None,
                uri: value.clone(),
            });
        } else if let Some(prefix) = name.strip_prefix("xmlns:") {
            if !prefix.is_empty() {
                namespaces.push(NamespaceBinding {
                    prefix: Some(prefix.to_string()),
                    uri: value.clone(),
                });
            } else {
                attrs.push((name.clone(), value.clone()));
            }
        } else {
            attrs.push((name.clone(), value.clone()));
        }
    }
    (attrs, namespaces)
}

/// Parses `xml` and invokes `handler` for each event.
pub fn parse<H: Handler + ?Sized>(xml: &[u8], handler: &mut H) -> Result<()> {
    let shared: Rc<RefCell<&mut H>> = Rc::new(RefCell::new(handler));
    let error_slot: Rc<RefCell<Option<(String, i32, i32)>>> = Rc::new(RefCell::new(None));

    let h = shared.clone();
    let start_document = Some(Box::new(move || {
        h.borrow_mut().start_document();
    }) as Box<dyn FnMut()>);
    let h = shared.clone();
    let end_document = Some(Box::new(move || {
        h.borrow_mut().end_document();
    }) as Box<dyn FnMut()>);
    let h = shared.clone();
    let start_element = Some(Box::new(move |name: &str, pairs: &[(String, String)]| {
        let (attrs, ns) = split_attributes(pairs);
        h.borrow_mut().start_element(name, &attrs, &ns);
    }) as Box<dyn FnMut(&str, &[(String, String)])>);
    let h = shared.clone();
    let end_element = Some(Box::new(move |name: &str| {
        h.borrow_mut().end_element(name);
    }) as Box<dyn FnMut(&str)>);
    let h = shared.clone();
    let characters = Some(Box::new(move |text: &str| {
        h.borrow_mut().characters(text);
    }) as Box<dyn FnMut(&str)>);
    let h = shared.clone();
    let comment = Some(Box::new(move |text: &str| {
        h.borrow_mut().comment(text);
    }) as Box<dyn FnMut(&str)>);
    let h = shared.clone();
    let cdata = Some(Box::new(move |text: &str| {
        h.borrow_mut().cdata(text);
    }) as Box<dyn FnMut(&str)>);
    let h = shared.clone();
    let processing_instruction = Some(Box::new(move |target: &str, data: &str| {
        h.borrow_mut().processing_instruction(target, data);
    }) as Box<dyn FnMut(&str, &str)>);
    let h = shared.clone();
    let start_prefix_mapping = Some(Box::new(move |prefix: &str, uri: &str| {
        h.borrow_mut().start_prefix_mapping(prefix, uri);
    }) as Box<dyn FnMut(&str, &str)>);
    let h = shared.clone();
    let end_prefix_mapping = Some(Box::new(move |prefix: &str| {
        h.borrow_mut().end_prefix_mapping(prefix);
    }) as Box<dyn FnMut(&str)>);
    let h = shared.clone();
    let errors = error_slot.clone();
    let error = Some(Box::new(move |message: &str, line: i32, column: i32| {
        *errors.borrow_mut() = Some((message.to_string(), line, column));
        h.borrow_mut().error(message, line, column);
    }) as Box<dyn FnMut(&str, i32, i32)>);

    let mut handler = leptris::sax::Handler {
        start_document,
        end_document,
        start_element,
        end_element,
        characters,
        comment,
        cdata,
        processing_instruction,
        start_prefix_mapping,
        end_prefix_mapping,
        error,
    };
    let result = leptris::sax::parse(xml, &mut handler);
    match result {
        Ok(()) => Ok(()),
        Err(_) => {
            let message = error_slot
                .borrow()
                .clone()
                .map(|(message, line, column)| format!("{message} (line {line}, column {column})"))
                .unwrap_or_else(|| "SAX parse failed".into());
            let at = error_slot
                .borrow()
                .as_ref()
                .map(|(_, line, _)| (*line).max(0) as usize)
                .unwrap_or(0);
            Err(Error::Malformed { at, message })
        }
    }
}

/// A recorded SAX event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaxEvent {
    StartDocument,
    EndDocument,
    StartElement {
        name: String,
        attributes: Vec<(String, String)>,
        namespaces: Vec<NamespaceBinding>,
    },
    EndElement(String),
    Characters(String),
    CData(String),
    Comment(String),
    ProcessingInstruction {
        target: String,
        data: String,
    },
    StartPrefixMapping {
        prefix: String,
        uri: String,
    },
    EndPrefixMapping(String),
}

/// Handler that records every event for inspection.
#[derive(Debug, Default)]
pub struct EventRecorder {
    pub events: Vec<SaxEvent>,
    pub errors: Vec<(String, i32, i32)>,
}

impl Handler for EventRecorder {
    fn start_document(&mut self) {
        self.events.push(SaxEvent::StartDocument);
    }
    fn end_document(&mut self) {
        self.events.push(SaxEvent::EndDocument);
    }
    fn start_element(
        &mut self,
        name: &str,
        attributes: &[(String, String)],
        namespaces: &[NamespaceBinding],
    ) {
        self.events.push(SaxEvent::StartElement {
            name: name.to_string(),
            attributes: attributes.to_vec(),
            namespaces: namespaces.to_vec(),
        });
    }
    fn end_element(&mut self, name: &str) {
        self.events.push(SaxEvent::EndElement(name.to_string()));
    }
    fn characters(&mut self, text: &str) {
        self.events.push(SaxEvent::Characters(text.to_string()));
    }
    fn cdata(&mut self, text: &str) {
        self.events.push(SaxEvent::CData(text.to_string()));
    }
    fn comment(&mut self, text: &str) {
        self.events.push(SaxEvent::Comment(text.to_string()));
    }
    fn processing_instruction(&mut self, target: &str, data: &str) {
        self.events.push(SaxEvent::ProcessingInstruction {
            target: target.to_string(),
            data: data.to_string(),
        });
    }
    fn start_prefix_mapping(&mut self, prefix: &str, uri: &str) {
        self.events.push(SaxEvent::StartPrefixMapping {
            prefix: prefix.to_string(),
            uri: uri.to_string(),
        });
    }
    fn end_prefix_mapping(&mut self, prefix: &str) {
        self.events
            .push(SaxEvent::EndPrefixMapping(prefix.to_string()));
    }
    fn error(&mut self, message: &str, line: i32, column: i32) {
        self.errors.push((message.to_string(), line, column));
    }
}

/// Parses XML and returns the complete SAX event stream.
pub fn parse_events(xml: &[u8]) -> Result<Vec<SaxEvent>> {
    let mut recorder = EventRecorder::default();
    parse(xml, &mut recorder)?;
    Ok(recorder.events)
}
