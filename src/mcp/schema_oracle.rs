//! Schema oracle: answers "what can go here?" for an XSD element path.
//!
//! The oracle reads the compiled [`Schema`] model (declarations, content
//! particles, attributes, types and documentation) and returns a stable
//! JSON description: allowed children, content-model summary/order,
//! required and optional attributes, types, enumerations, wildcards and
//! human-readable hints.

use serde_json::{json, Map, Value};

use crate::mcp::error::ToolError;
use crate::xsd::{AttributeInfo, ElementModel, ParticleInfo, Schema};

/// Evaluates an XSD schema oracle query. With neither `path` nor
/// `element`, lists the global root elements.
pub fn evaluate(
    schema: &Schema,
    path: Option<&str>,
    element: Option<&str>,
) -> Result<Value, ToolError> {
    if path.is_some() && element.is_some() {
        return Err(ToolError::invalid_arguments(
            "schema_oracle accepts either 'path' or 'element', not both",
        ));
    }
    let mut target_path: Option<Vec<String>> = None;
    let mut query_label: Option<String> = None;
    if let Some(raw_path) = path {
        let trimmed = raw_path.trim();
        let segments = split_path(trimmed);
        if segments.is_empty() {
            return list_roots(schema);
        }
        query_label = Some(format!("/{}", segments.join("/")));
        target_path = Some(segments);
    } else if let Some(raw_element) = element {
        let trimmed = raw_element.trim();
        if trimmed.is_empty() {
            return Err(ToolError::invalid_arguments("'element' must not be empty"));
        }
        let segments = split_path(trimmed);
        if segments.len() != 1 {
            return Err(ToolError::invalid_arguments(
                "'element' must be a single local name; use 'path' for nested elements",
            ));
        }
        if let Some(model) = schema.element_model(&segments[0]) {
            return Ok(model_json(schema, &model, &format!("/{}", segments[0])));
        }
        let path_label = format!("/{}", segments[0]);
        let mut error = ToolError::new(
            "schema_oracle_path_not_found",
            format!(
                "no XSD element declaration matches element '{}'",
                segments[0]
            ),
        )
        .with_path(path_label);
        if let Some(suggestion) = suggestion_for(schema, &segments) {
            error.message.push_str("; ");
            error.message.push_str(&suggestion);
        }
        return Err(error);
    }

    let Some(segments) = target_path else {
        return list_roots(schema);
    };
    let model = schema.element_model_at_path(&segments).ok_or_else(|| {
        let path_label = query_label.clone().unwrap_or_default();
        let mut error = ToolError::new(
            "schema_oracle_path_not_found",
            format!("no XSD element declaration matches path '{path_label}'"),
        )
        .with_path(path_label);
        if let Some(suggestion) = suggestion_for(schema, &segments) {
            error.message.push_str("; ");
            error.message.push_str(&suggestion);
        }
        error
    })?;
    Ok(model_json(
        schema,
        &model,
        query_label.as_deref().unwrap_or(""),
    ))
}

fn split_path(raw: &str) -> Vec<String> {
    raw.trim_start_matches('/')
        .trim_end_matches('/')
        .split('/')
        .map(str::trim)
        .filter(|segment| !segment.is_empty())
        .map(str::to_string)
        .collect()
}

fn list_roots(schema: &Schema) -> Result<Value, ToolError> {
    let roots = schema.root_elements();
    let root_models: Vec<ElementModel> = roots
        .iter()
        .filter_map(|name| schema.element_model(name))
        .collect();
    let root_entries: Vec<Value> = root_models
        .iter()
        .map(|model| {
            let info = &model.element;
            let mut entry = Map::new();
            entry.insert("name".to_string(), json!(info.name));
            entry.insert("namespace".to_string(), json!(info.namespace));
            entry.insert("type".to_string(), json!(info.type_name));
            entry.insert("documentation".to_string(), json!(info.documentation));
            entry.insert("abstract".to_string(), json!(model.abstract_));
            entry.insert("nillable".to_string(), json!(model.nillable));
            if !info.children.is_empty() {
                entry.insert("children".to_string(), json!(info.children));
            }
            Value::Object(entry)
        })
        .collect();
    let mut result = Map::new();
    result.insert("ok".to_string(), json!(true));
    result.insert("schema_type".to_string(), json!("xsd"));
    result.insert(
        "target_namespace".to_string(),
        json!(schema.target_namespace()),
    );
    result.insert("roots".to_string(), json!(root_entries));
    result.insert(
        "hint".to_string(),
        json!(
            "Pass 'path' (for example \"/root/child\") or 'element' to inspect allowed children, \
             attributes, types and required content order."
        ),
    );
    Ok(Value::Object(result))
}

fn suggestion_for(schema: &Schema, segments: &[String]) -> Option<String> {
    if segments.len() == 1 {
        let roots = schema.root_elements();
        if roots.is_empty() {
            return Some("the schema declares no global elements".to_string());
        }
        return Some(format!("root elements: {}", roots.join(", ")));
    }
    let parent_segments = &segments[..segments.len() - 1];
    let parent = schema.element_model_at_path(parent_segments)?;
    let allowed = allowed_children(&parent);
    if allowed.is_empty() {
        Some(format!(
            "the parent element /{} declares no child elements",
            parent_segments.join("/")
        ))
    } else {
        Some(format!(
            "allowed children at /{}: {}",
            parent_segments.join("/"),
            allowed.join(", ")
        ))
    }
}

fn model_json(schema: &Schema, model: &ElementModel, path: &str) -> Value {
    let info = &model.element;
    let allowed = allowed_children(model);
    let mut element = Map::new();
    element.insert("name".to_string(), json!(info.name));
    element.insert("namespace".to_string(), json!(info.namespace));
    element.insert("type".to_string(), json!(info.type_name));
    element.insert("documentation".to_string(), json!(info.documentation));
    element.insert("nillable".to_string(), json!(model.nillable));
    element.insert("abstract".to_string(), json!(model.abstract_));
    if !info.enumerations.is_empty() {
        element.insert("enumerations".to_string(), json!(info.enumerations));
    }

    let attributes: Vec<Value> = info.attributes.iter().map(attribute_json).collect();

    let particle = model.content.as_ref().map(particle_json);
    let summary = model
        .content
        .as_ref()
        .map(content_summary)
        .unwrap_or_else(|| "empty".to_string());
    let required_sequence = required_sequence(model);
    let wildcards: Vec<Value> = model
        .content
        .as_ref()
        .map(collect_wildcards)
        .unwrap_or_default();

    let mut content = Map::new();
    content.insert("summary".to_string(), json!(summary));
    content.insert("allowed_children".to_string(), json!(allowed));
    content.insert("required_sequence".to_string(), json!(required_sequence));
    content.insert("particle".to_string(), particle.unwrap_or(Value::Null));
    content.insert("wildcards".to_string(), json!(wildcards));

    let mut hints: Vec<String> = Vec::new();
    if let Some(documentation) = &info.documentation {
        hints.push(format!("Documentation: {documentation}"));
    }
    if let Some(particle) = &model.content {
        match particle.kind.as_str() {
            "choice" => {
                let names = allowed_children(model);
                if !names.is_empty() {
                    hints.push(format!("Choose one of: {}.", names.join(", ")));
                }
            }
            "sequence" => {
                if !allowed.is_empty() {
                    hints.push(format!("Content order: {}.", content_summary(particle)));
                }
            }
            "all" if !allowed.is_empty() => {
                hints.push(format!(
                    "All allowed children may appear in any order: {}.",
                    allowed.join(", ")
                ));
            }
            _ => {}
        }
        if !wildcards.is_empty() {
            hints.push(
                "The content model also admits wildcard elements (see content.wildcards)."
                    .to_string(),
            );
        }
    } else if !info.enumerations.is_empty() {
        hints.push(format!(
            "Simple content; allowed values: {}.",
            info.enumerations.join(", ")
        ));
    } else if properties_has_attributes(&attributes) {
        hints.push(
            "The element has no declared child elements; use the listed attributes.".to_string(),
        );
    } else {
        hints.push("The element has no declared children or attributes.".to_string());
    }
    let required_attributes = required_attribute_names(&info.attributes);
    if !required_attributes.is_empty() {
        hints.push(format!(
            "Required attributes: {}.",
            required_attributes.join(", ")
        ));
    }
    if model.nillable {
        hints.push("The element is nillable (xsi:nil=\"true\").".to_string());
    }
    if model.abstract_ {
        hints.push("The element is abstract; use a substitution-group member.".to_string());
    }

    let mut result = Map::new();
    result.insert("ok".to_string(), json!(true));
    result.insert("schema_type".to_string(), json!("xsd"));
    result.insert(
        "target_namespace".to_string(),
        json!(schema.target_namespace()),
    );
    result.insert("path".to_string(), json!(path));
    result.insert("element".to_string(), Value::Object(element));
    result.insert("allowed_children".to_string(), json!(allowed));
    result.insert("required_sequence".to_string(), json!(required_sequence));
    result.insert("content_summary".to_string(), json!(summary));
    result.insert("content".to_string(), Value::Object(content));
    result.insert("attributes".to_string(), json!(attributes));
    result.insert(
        "any_attribute".to_string(),
        model
            .any_attribute
            .as_ref()
            .map(|wildcard| json!({"process_contents": wildcard.process_contents}))
            .unwrap_or(Value::Null),
    );
    result.insert("hints".to_string(), json!(hints));
    Value::Object(result)
}

fn properties_has_attributes(attributes: &[Value]) -> bool {
    !attributes.is_empty()
}

fn required_attribute_names(attributes: &[AttributeInfo]) -> Vec<String> {
    attributes
        .iter()
        .filter(|attribute| attribute.required)
        .map(|attribute| attribute.name.clone())
        .collect()
}

fn attribute_json(attribute: &AttributeInfo) -> Value {
    let mut map = Map::new();
    map.insert("name".to_string(), json!(attribute.name));
    map.insert("namespace".to_string(), json!(attribute.namespace));
    map.insert("required".to_string(), json!(attribute.required));
    map.insert("type".to_string(), json!(attribute.type_name));
    map.insert("documentation".to_string(), json!(attribute.documentation));
    if !attribute.enumerations.is_empty() {
        map.insert("enumerations".to_string(), json!(attribute.enumerations));
    }
    Value::Object(map)
}

fn particle_json(particle: &ParticleInfo) -> Value {
    let mut map = Map::new();
    map.insert("kind".to_string(), json!(particle.kind));
    match particle.kind.as_str() {
        "element" => {
            map.insert("name".to_string(), json!(particle.name));
            map.insert("namespace".to_string(), json!(particle.namespace));
            map.insert("type".to_string(), json!(particle.type_name));
            map.insert("documentation".to_string(), json!(particle.documentation));
            map.insert("min_occurs".to_string(), json!(particle.min_occurs));
            map.insert("max_occurs".to_string(), json!(particle.max_occurs));
            map.insert("required".to_string(), json!(particle.min_occurs >= 1));
        }
        "any" => {
            map.insert(
                "process_contents".to_string(),
                json!(particle.process_contents),
            );
            map.insert("min_occurs".to_string(), json!(particle.min_occurs));
            map.insert("max_occurs".to_string(), json!(particle.max_occurs));
            map.insert("required".to_string(), json!(particle.min_occurs >= 1));
        }
        _ => {
            map.insert("min_occurs".to_string(), json!(particle.min_occurs));
            map.insert("max_occurs".to_string(), json!(particle.max_occurs));
            map.insert("required".to_string(), json!(particle.min_occurs >= 1));
            map.insert(
                "items".to_string(),
                Value::Array(particle.children.iter().map(particle_json).collect()),
            );
        }
    }
    Value::Object(map)
}

fn occurrence_suffix(min: usize, max: Option<usize>) -> String {
    match (min, max) {
        (1, Some(1)) => String::new(),
        (0, Some(1)) => "?".to_string(),
        (0, None) => "*".to_string(),
        (1, None) => "+".to_string(),
        (min, Some(max)) => format!("{{{min},{max}}}"),
        (min, None) => format!("{{{min},unbounded}}"),
    }
}

fn summarize_particle(particle: &ParticleInfo) -> String {
    match particle.kind.as_str() {
        "element" => {
            let name = particle.name.as_deref().unwrap_or("?");
            format!(
                "{name}{}",
                occurrence_suffix(particle.min_occurs, particle.max_occurs)
            )
        }
        "any" => format!(
            "any({}){}",
            particle.process_contents.as_deref().unwrap_or("strict"),
            occurrence_suffix(particle.min_occurs, particle.max_occurs)
        ),
        "sequence" | "all" => {
            let inner: Vec<String> = particle.children.iter().map(summarize_particle).collect();
            format!(
                "{}({}){}",
                if particle.kind == "sequence" {
                    "sequence"
                } else {
                    "all"
                },
                inner.join(", "),
                occurrence_suffix(particle.min_occurs, particle.max_occurs)
            )
        }
        "choice" => {
            let inner: Vec<String> = particle.children.iter().map(summarize_particle).collect();
            format!(
                "choice({}){}",
                inner.join(" | "),
                occurrence_suffix(particle.min_occurs, particle.max_occurs)
            )
        }
        other => other.to_string(),
    }
}

fn content_summary(particle: &ParticleInfo) -> String {
    summarize_particle(particle)
}

fn collect_element_names(particle: &ParticleInfo, names: &mut Vec<String>) {
    if particle.kind != "element" {
        for child in &particle.children {
            collect_element_names(child, names);
        }
        return;
    }
    let Some(name) = &particle.name else {
        return;
    };
    if !names.contains(name) {
        names.push(name.clone());
    }
}

fn allowed_children(model: &ElementModel) -> Vec<String> {
    let mut names = Vec::new();
    if let Some(content) = &model.content {
        collect_element_names(content, &mut names);
    }
    names
}

fn required_sequence(model: &ElementModel) -> Vec<String> {
    let Some(content) = &model.content else {
        return Vec::new();
    };
    if content.kind != "sequence" {
        return Vec::new();
    }
    let mut names = Vec::new();
    for child in &content.children {
        if child.kind != "element" || child.min_occurs == 0 {
            continue;
        }
        if let Some(name) = &child.name {
            names.push(name.clone());
        }
    }
    names
}

fn collect_wildcards(particle: &ParticleInfo) -> Vec<Value> {
    let mut wildcards = Vec::new();
    collect_wildcards_into(particle, &mut wildcards);
    wildcards
}

fn collect_wildcards_into(particle: &ParticleInfo, sink: &mut Vec<Value>) {
    if particle.kind == "any" {
        sink.push(json!({
            "process_contents": particle.process_contents,
            "min_occurs": particle.min_occurs,
            "max_occurs": particle.max_occurs,
        }));
        return;
    }
    for child in &particle.children {
        collect_wildcards_into(child, sink);
    }
}
