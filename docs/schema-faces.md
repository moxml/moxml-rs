# Schema faces and introspection

Issue: moxml/moxml-rs#110. Engine prerequisites: leptris/yeptris#2021
(JSON Schema 2020-12), leptris/reptirs#3 (SHACL/ShEx). XSD 1.0/1.1,
RELAX NG and Schematron faces already exist (`moxml::xsd`,
`moxml::relaxng`, `moxml::schematron`).

## JSON Schema 2020-12 (`moxml::jsonschema`)

Engine: `yeptris::schema` (the engine's compile-once validator,
leptris/yeptris#2021). `compile(schema_json)` compiles a schema once into
an immutable `Schema` plan; `validate(schema, instance_bytes)`,
`validate_json`, `validate_yaml`, `validate_str`, `validate_value`
(`yeptris::Value`), `validate_document` and `is_valid` validate many
instances. Violations are the engine's `Violation` rows: `code`,
`keyword`, instance JSON Pointer `path`, keyword location `schema_path`,
`message`, `line`/`col`/`offset`. A malformed instance is
`JsonSchemaError` (kind `Parse`/`Depth`/`Encoding`/`Schema`/`Other`),
never a violation. The keyword subset is the engine's 2020-12 practical
subset (documented on `yeptris::schema::Schema`). Structured
introspection is `introspection::introspect_json_schema`.

## TOML ↔ JSON Schema 2020-12 mapping (`moxml::toml_schema`)

| TOML | JSON | JSON Schema 2020-12 |
|---|---|---|
| table, inline table | object | `{"type":"object","properties":{...},"required":[...]}` |
| array of tables (`[[x]]`) | array of objects | `{"type":"array","items":{"type":"object",...}}` |
| array | array | `{"type":"array","items":<merged element schema>}` |
| string / integer / float / boolean | string / integer / number / boolean | `{"type":"string"|"integer"|"number"|"boolean"}` |
| offset date-time | RFC 3339 string | `{"type":"string","format":"date-time","x-toml-datetime":"offset"}` |
| local date-time | string | `{"type":"string","x-toml-datetime":"local-date-time"}` |
| local date | string | `{"type":"string","format":"date","x-toml-datetime":"date"}` |
| local time | string | `{"type":"string","format":"time","x-toml-datetime":"time"}` |

- **Introspector** — `infer_schema(&teptris::Value)`,
  `infer_schema_from_document`, `infer_schema_from_text`: tables become
  objects with every present key marked `required`; arrays of tables
  merge into an array of objects (properties union; a key is required
  only when every element carries it); heterogeneous arrays become
  `anyOf`; datetimes map per the table above.
- **Projection** — `toml_to_json(document)` / `toml_to_json_value`
  delegate to the engine's natural JSON emitter
  (`Document::to_json_natural_string`: tables → objects, datetimes →
  RFC 3339 strings, non-finite floats → null). The tagged
  `to_json_string` form (toml-crate `{"type":..,"value":..}` objects) is
  not the mapping target.
- **Validation** — `validate_document(schema, document)` /
  `validate_text(schema, toml_text)` project the TOML document to JSON
  and validate against a compiled JSON Schema, returning the engine's
  violations with JSON Pointer paths in the projected object.

## Introspection API (`moxml::introspection`)

`SchemaDescription` — schema `moxml.schema-introspection/1`
(`INTROSPECTION_SCHEMA`) — is the serializable schema description for
canon's Schema IR (serde `Serialize`/`Deserialize`, `to_json`,
`to_json_pretty`, `from_json`):

- `format`: `xsd` | `json-schema` | `toml-mapping` | `schematron` |
  `dtd`; `spec_version`, `source`, `target_namespace`;
- XSD (`introspect_xsd`): `elements` — name, namespace, type, global,
  `abstract_`, `nillable`, `default`, `fixed`, `substitution_group`,
  `occurrence` (min/max), `facets`, `attributes` (name, type,
  `required`, `default`, `fixed`, facets, documentation), content model
  `content` particle tree (`element`/`sequence`/`choice`/`all`/`any`/
  `group_ref`, `minOccurs`/`maxOccurs`, wildcard `processContents` +
  namespace constraint), `any_attribute`, `mixed`, documentation and
  `source` (`line`, `column`, `offset`); `types` (simple: base +
  facets — enumerations, patterns, length/min/max, digit counts,
  whiteSpace; complex: content/attributes/anyAttribute/mixed);
  `attributes` (global declarations); `keys` (`key`/`unique`/`keyref`,
  name, selector, fields, refer);
- JSON Schema (`introspect_json_schema`): `JsonSchemaDescription` —
  `spec_version`, `$id`, title, description, root `JsonSchemaNode`
  (types, properties with required flags, enum/const/default, format,
  pattern, numeric/string/array/object bounds, `items`/`prefixItems`,
  `contains`/`minContains`/`maxContains`, `$ref`/`$dynamicRef`,
  `additionalProperties`/`unevaluatedProperties`, `allOf`/`anyOf`/
  `oneOf`/`not`, `contentEncoding`/`contentMediaType`) and `$defs`;
- TOML mapping (`introspect_toml`): `spec_version` + the inferred JSON
  Schema 2020-12 document;
- Schematron (`introspect_schematron`): title, schema id, default phase,
  query binding, namespaces, patterns (id, title, documents, active,
  is-a, rule count) and phases (id, active patterns, let count).

**Versioned JSON Schema of the introspection document**:
`introspection_json_schema()` returns
`data/schema-introspection.schema.json` (JSON Schema 2020-12). The test
suite compiles it with the JSON Schema face and validates every
description emitted above against it, and checks that a wrong
`schema_version` is rejected.

## XSD content-model checks (`moxml::xsd::Schema::content_valid`)

`Schema::content_valid(element_name, children) -> Option<bool>` is the
content-model-only slice mirroring moxml-ruby's
`XSD::Schema#content_valid?` and libleptris's
`leptris_xsd_content_valid`. `element_name` is the local name of a
top-level (global) `xs:element` declaration; `children` is the child
sequence as `(local_name, Option<ns_uri>)` pairs in document order
(`None` or an empty URI means no namespace). `Some(true)` means the
sequence satisfies the declaration's content model (sequence / choice /
all with occurrence bounds and `xs:any` wildcards); `Some(false)` means
it does not; `None` is the engine's `-1` unknown-element contract
(moxml-ruby raises `ArgumentError`). Schemas compiled through the
engine (`Schema::compile_file` / `Schema::compile_set`, native targets)
answer through `leptris_xsd_content_valid`; string-compiled schemas
answer from the structural model with the same element, namespace,
occurrence and wildcard semantics. `tests/xsd_content_valid.rs` covers
both paths.

## DTD (`moxml::dtd`)

- **Validation** (engine-backed through libleptris's `leptris/dtd.h`):
  `Dtd::parse(content)` compiles DTD declarations; `Dtd::validate(doc)`
  validates a parsed document (required attributes, declared content
  models, attribute types); `Dtd::validate_xml(xml)` is the XML-text
  shorthand; `validate_internal_subset(xml)` validates a document
  against the DTD in its own `DOCTYPE` internal subset. Errors are
  `DtdError::Validation { message, element, line, column }` or
  `Malformed` / `Document`.
- **Introspection** (model, `introspect_dtd(content)`): `<!ELEMENT>`
  content models as particle trees (`sequence`/`choice`, `pcdata`,
  `any_content`, occurrence suffixes `?` `*` `+`), `<!ATTLIST>`
  declarations (type, `#REQUIRED`/`#IMPLIED`/`#FIXED`/default,
  enumeration facets), `<!ENTITY>` and `<!NOTATION>` names
  (`introspect_inventory`), with source locations. The result is a
  `SchemaDescription` (format `dtd`) validated by the introspection
  schema.

## RELAX NG and Schematron

Existing faces: `moxml::relaxng` (`Schema::compile`, `validate`,
`validate_xml`), `moxml::schematron` (`SchematronSchema::parse`,
`validate`, introspection via `patterns`/`phases`/`namespaces` surfaced
in `introspection::introspect_schematron`).

## SHACL / ShEx (`moxml::shacl`) — blocked on reptirs

The SHACL/ShEx parser and validator are the `reptirs` engine's job
(leptris/reptirs#3), not built yet. `supported()` is `false`;
`parse_shapes` / `validate` return `ShaclError::EngineUnavailable` with
the tracked blocker `leptris/reptirs#3`; the engine registry reports the
`shacl`/`shex` rows as blocked.

Shipped model slice: `Shape` (id, targets, property shapes, severity,
message, description, `closed`, `ignoredProperties`), `PropertyShape`
(path, minCount/maxCount, datatype, class, nodeKind, `in`, pattern,
flags, severity, message), `PropertyPath` (predicate, inverse, sequence,
alternative, zeroOrMore, oneOrMore, zeroOrOne), `NodeKind`, `Severity`,
`Shapes` (ordered collection with lookup by id), `ValidationResult`.
No SHACL/ShEx algorithm is implemented in moxml.

## No schema fetching

No face fetches schemas from the network: schemas are compiled from
caller-supplied text/bytes; the JSON-LD loader policy (moxml-rs#108) is
the one place with a network-fetch hook and it defaults to refusing.
