# The `moxml mcp` MCP server

Status: shipped as the agent-ready surface for moxml/moxml-rs#88. Native
targets only.

`moxml mcp` exposes the moxml processing model to AI agents and
automation hosts over the Model Context Protocol (MCP) using
newline-delimited JSON-RPC 2.0 on stdin/stdout.

```
moxml mcp [--stdio]
```

`--stdio` is accepted as a compatibility flag and is the only transport.
Protocol frames go to stdout; diagnostics (if any) go to stderr.

## Client configuration

```json
{
  "mcpServers": {
    "moxml": {
      "command": "moxml",
      "args": ["mcp", "--stdio"]
    }
  }
}
```

Claude Desktop (`claude_desktop_config.json`) uses the same
`mcpServers` shape. Cursor/Windsurf-style hosts accept the equivalent
command/args pair.

## Protocol

- Transport: newline-delimited JSON-RPC 2.0 (one JSON message per line,
  no embedded newlines).
- Lifecycle: `initialize` → `notifications/initialized` → requests.
  Requests before `initialize` answer JSON-RPC `-32002`.
- Methods: `initialize`, `ping`, `tools/list`, `tools/call`,
  `resources/list` and `prompts/list` (empty discovery results), plus
  notifications (`notifications/initialized`, `notifications/cancelled`,
  `notifications/progress`, `exit`) which never produce a response.
- Protocol revisions negotiated: `2025-11-25`, `2025-06-18`,
  `2025-03-26`, `2024-11-05`. The server echoes a supported requested
  revision, otherwise answers its newest supported revision.
- Tool schemas are versioned with `_meta["moxml.toolSchemaVersion"]`
  (currently `1.0`).
- `tools/call` returns both `content[0].text` (pretty-printed JSON) and
  the same object in `structuredContent`. Tool-level failures return
  `isError: true` with `{"ok": false, "error": {"code": "...", ...}}`.
  Unknown tools/invalid protocol params are JSON-RPC `-32602`.

### Structured tool errors

Stable error codes include: `invalid_arguments`, `malformed_xml`,
`invalid_encoding`, `doctype_forbidden`, `external_entity`,
`entity_limit`, `depth_limit`, `undefined_entity`, `unbound_prefix`,
`duplicate_attribute`, `invalid_name`, `invalid_content`, `xpath_error`,
`xslt_error`, `xsd_compile_error`, `relaxng_compile_error`,
`schematron_compile_error`, `unsupported_validator`,
`schema_oracle_path_not_found`, `key_error`, `signing_error`,
`signature_verification_error`, `unknown_algorithm`,
`unsupported_signature_feature`, `reference_not_found`, `ambiguous_id`,
`malformed_signature`. Parse errors carry `offset`,
`line` and `column`.

## Safety defaults

- XML parsing uses the untrusted-document policy: DOCTYPE is rejected by
  default (`doctype_forbidden`); external entities, external DTD subsets
  and parameter entities are always refused (`external_entity`) even when
  `allow_doctype: true` opts into an internal subset.
- Entity-expansion and nesting-depth limits apply; tools never fetch
  network resources.
- Tools are pure: they never write files or mutate host state. File paths
  are read only when explicitly requested (`xsd_path`, `schema_path`,
  `key_pem` is inline key material).
- Keys are passed explicitly as PEM strings; no ambient key store or
  network key lookup exists.

## Tools

| Tool | What it does |
|---|---|
| `capabilities` | Server/tool schema version, supported protocol revisions, tools, validators and explicit features (`signature`/`xades` are `true` only with the `crypto` feature; `merge: false`, `spans: true`, `schema_oracle`, `c14n`). |
| `parse` | Parse XML and return root summary, element/attribute counts, DOCTYPE flag and normalized XML (optional `include_xml: false`). |
| `parse_with_spans` | Element tree in document order with full byte span, start/end tag spans, attribute value spans and 1-based line/column. |
| `format` | Deterministic pretty-print via `moxml::formatter` (`indent` 0–64, attribute wrap/sort, preserve whitespace). |
| `validate` | Validate against XSD 1.0/1.1 (`xsd`/`xsd_path`, `schema_version`), RELAX NG (`relaxng`/`relaxng_path`) and/or Schematron (`schematron`/`schematron_path`, `phase`); returns deterministic JSON findings and a SARIF 2.1.0 log. DTD request (`dtd`/`dtd_path`) returns `unsupported_validator`. |
| `xpath` | XPath 1.0 evaluation with optional `namespaces` map; JSON node-set/scalar results. |
| `xslt` | Compile and apply an XSLT stylesheet with optional top-level string `params`. |
| `c14n` | Inclusive C14N 1.0 or Exclusive C14N 1.0 (`with_comments`, `exclusive`, `inclusive_namespaces`), returning canonical XML and SHA-256 digest. |
| `diff` | Structural element/namespace/attribute/text diff between two XML documents. |
| `sign_xml` | XML Signature (XMLDSig) sign + attach with an explicit PEM private key and configurable algorithms/transforms (only listed with the `crypto` feature). |
| `verify_signature` | XMLDSig verification with optional PEM key or embedded KeyInfo; reports coverage and per-reference digests (only listed with the `crypto` feature). |
| `schema_oracle` | XSD "what can go here?": allowed children, content-model summary/particle tree, required sequence, attributes (required/type/enumerations/docs), wildcards and hints for a path (or root listing). See limitations below. |

### Validation findings and SARIF

Findings are sorted deterministically by validator family, line, column,
path, code and message. Each finding has `validator`, `code`,
`severity` (`error`/`warning`), `failing`, `message`, `path`, `line`,
`column`, `offset`, plus `span` when available. Schematron failed
asserts are `schematron_assert_failed` (error, failing) and fired reports
are `schematron_report` (warning, informational).

The `sarif` field is a SARIF 2.1.0 log (`$schema`, `version`, one run with
driver `moxml`, sorted unique rule ids, artifact URI default
`input.xml`, override via `artifact_uri`).

### Schema oracle

```json
{
  "name": "schema_oracle",
  "arguments": {
    "schema": "<xs:schema ...>",
    "path": "/note/item"
  }
}
```

Omit `path`/`element` to list global root elements. `path` accepts
prefixes and positional predicates (`/note/item[2]`) and resolves element
declarations through sequences, choices and type references. Output: `element` (name/namespace/type/documentation/nillable/abstract/
enumerations), top-level `allowed_children`, `required_sequence` and
`content_summary`, `content` (`summary`, `allowed_children`,
`required_sequence`, recursive `particle`, `wildcards`), `attributes`,
`any_attribute` and `hints`.

## Agent recipe: validate → explain → patch → revalidate

1. Call `parse_with_spans` on the draft to get stable paths and byte
   spans for each element.
2. Call `validate` with the XSD/RELAX NG/Schematron schema and read
   `findings` (or feed the `sarif` log to a CI code-scanning surface).
3. For an unknown element or attribute, call `schema_oracle` with the
   failing path to see allowed children, required sequence, required
   attributes and enumerations.
4. Apply a minimal patch to the source text using the spans from step 1
   (or propose the replacement to a human).
5. Call `validate` again; stop only when `valid: true` and no
   `spec`/`error` findings remain. Keep the SARIF output as evidence.

## Limitations (explicit)

- **DTD validation**: moxml-rs has no DTD content-model validator.
  `validate` reports `unsupported_validator` for `dtd`/`dtd_path`.
- **XAdES**: the `sign_xml` / `verify_signature` MCP tools (present
  only when the server is built with the `crypto` feature) expose
  XMLDSig (and `capabilities` reports `features.xades: true` because
  the Rust library implements XAdES; without `crypto` both tools are
  absent and `signature`/`xades` report `false`). ETSI EN 319 132-1 baseline
  profiles B-B/B-T/B-LT/B-LTA, `TimeStampToken` handling and
  `RenewedDigestsV2` are available through `moxml::signature::xades`
  (offline only: timestamp tokens, CRLs/OCSP responses and certificates
  are caller-supplied; see `docs/signature.md`).
- **Merge**: no three-way XML merge API exists in moxml-rs; `diff` is
  available and `capabilities` reports `features.merge: false`.
- **Schema oracle**: XSD is supported; `schema_type: "relaxng"` or
  `"dtd"` returns `unsupported_validator`.
- **Transports**: stdio only; streamable HTTP is not implemented.
