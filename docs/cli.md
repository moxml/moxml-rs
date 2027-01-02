# The `moxml` command-line interface

Status: shipped (moxml/moxml-ruby#886). Native targets only.

`moxml` is a single binary over the moxml processing model:

```
moxml <command> [options]

Commands:
  xpath <expression> <file|->     Evaluate an XPath 1.0 expression
  validate <file|-> --xsd <schema> | --relaxng <schema> | --schematron <schema>
                                  Validate a document against a schema
  c14n <file|->                   Canonicalize a document (C14N)
  digest <file|->                 Print the canonical SHA-256 digest
  diff <a> <b>                    Report structural differences between two documents
  format <file|->                 Pretty-print a document
  fmt [options] [FILE...]         Deterministically format XML (in place, stdout, or --check)
  lsp [--stdio]                   Run the schema-aware XML language server
  mcp [--stdio]                   Run the agent-facing MCP server (JSON-RPC 2.0 on stdio)
  verify <signed-xml>             Verify XML Signature (xmldsig-core) elements
```

Build it with `cargo build --bin moxml` (or `cargo install --path .`);
the binary auto-discovers from `src/bin/moxml/main.rs`.

## Global behaviour

- A file argument of `-` reads the document from standard input.
- `-h` / `--help` prints the command list; `moxml <command> --help` prints
  command options; `moxml help <command>` does the same.
- `-V` / `--version` prints `moxml <crate version>`.
- Exit codes: `0` success (for `validate`/`verify`: valid / verified),
  `1` runtime error or invalid/unverifiable document, `2` usage error.
- Usage errors and runtime errors are written to standard error as
  `error: <message>` followed by the command usage (usage errors only).
- Argument parsing is std-only: options are `--name` or `--name=value`,
  `--` ends option parsing, and the single-dash flags are `-h`, `-V` and
  the positional `-`.

## `moxml xpath`

```
moxml xpath <expression> <file|-> [--ns prefix=uri]... [--json]
```

Evaluates an XPath 1.0 expression (`moxml::xpath`) against the document
node. `--ns prefix=uri` binds a namespace prefix for the expression and
may be repeated; a prefix bound to two different URIs is rejected.

A node-set prints one node per line: elements as serialized XML,
text/attribute/namespace nodes as their string value, comments and
processing instructions as serialized XML. Boolean, number and string
results print their XPath string value.

With `--json`, a node-set is a JSON array of objects:

```json
[
  {
    "kind": "element",
    "name": "item",
    "path": "/root[1]/item[1]",
    "value": "one",
    "xml": "<item id=\"a\">one</item>"
  }
]
```

| field | meaning |
|---|---|
| `kind` | `element`, `attribute`, `text`, `namespace`, `comment`, `processing-instruction`, `cdata`, `entity-reference` or `other` |
| `name` | qualified or local name (`null` when unknown) |
| `path` | document path (`/root[1]/item[2]`, attribute `/root[1]/item[2]/@id`) |
| `value` | string value |
| `xml` | node serialized as XML (`null` for attribute and namespace nodes) |

Boolean, number and string results are JSON scalars; non-finite numbers
(`NaN`, `Infinity`, `-Infinity`) are JSON strings. Integral numbers in the
exact `f64` range are emitted as JSON integers.

```sh
moxml xpath '//item/@id' doc.xml
moxml xpath 'count(//p:para)' --ns p=urn:example doc.xml --json
cat doc.xml | moxml xpath '//title/text()' -
```

## `moxml validate`

```
moxml validate <file|-> --xsd <schema> [--json | --sarif]
moxml validate <file|-> --relaxng <schema> [--json | --sarif]
moxml validate <file|-> --schematron <schema> [--phase <phase>] [--json | --sarif]
```

Validates the document against any combination of XSD (`moxml::xsd`),
RELAX NG (`moxml::relaxng`) and Schematron (`moxml::schematron`);
findings from every given schema are reported together. At least one
schema option is required. `--phase` selects a Schematron phase id
(`#DEFAULT` and `#ALL` are recognized by the library) and requires
`--schematron`.

The command is a thin wrapper over the public library facade
`moxml::validation` (`Request`, `Report`, `Finding`, `validate_bytes`,
`validate_file`, `validate_document`, `sarif`, `json`, `text`), the Rust
counterpart of `Moxml::Validation` (moxml-ruby): same validator order
(`parse`, `xsd`, `relaxng`, `schematron`), same finding kinds and the
same SARIF rule/result layout. Findings are deterministically ordered by
validator family, line, column, path, id and message.

An XML well-formedness failure is reported as a `parse` finding with
kind `parse-error` (the document is invalid, exit status 1), not as a
runtime error. Schema compilation and I/O failures remain runtime errors.

Schematron validity follows ISO/IEC 19757-3: failed `sch:assert`
assertions make the document invalid; fired `sch:report` entries are
informational (severity `note`), are printed, and do not change the exit
status.

Human-readable output prints one line per finding and `valid` when there
are no findings:

```
xsd: element 'item' @1:13: attribute 'id': required but absent [path: id] [line 1, column 13]
schematron: duplicate id a [kind: failed-assert] [pattern: ids] [rule: item-rule] [assertion: id-unique] [path: /root[1]/item[1]] [line 1, column 7]
```

With `--json`:

```json
{
  "file": "doc.xml",
  "valid": false,
  "findings": [
    {
      "validator": "schematron",
      "message": "duplicate id a",
      "path": "/root[1]/item[1]",
      "line": 1,
      "column": 7,
      "severity": "error",
      "id": "id-unique",
      "kind": "failed-assert",
      "pattern": "ids",
      "rule": "item-rule",
      "assertion": "id-unique",
      "test": "count(//*[@id = $id]) = 1"
    }
  ]
}
```

Every finding has `validator` (`parse`, `xsd`, `relaxng` or
`schematron`), `severity` (`error`, `warning` or `note`), `kind`,
`message`, `path`, `line` and `column`. Schematron findings also carry
`id`, `role`, `flag`, `pattern`, `rule`, `assertion` and `test` when
declared in the schema.

With `--sarif` the command prints a SARIF 2.1.0 log (`$schema`,
`version`, one `run` with tool driver `moxml-validate`, one rule per
finding family/id and one result per finding with
`physicalLocation.artifactLocation.uri` and `region.startLine` /
`startColumn`), identical to `Moxml::Validation.sarif`.

Exit status: `0` valid, `1` invalid or runtime error, `2` usage error.

```sh
moxml validate doc.xml --xsd schema.xsd
moxml validate doc.xml --relaxng schema.rng
moxml validate doc.xml --schematron rules.sch --phase ids-only
moxml validate doc.xml --xsd schema.xsd --schematron rules.sch --json
moxml validate doc.xml --xsd schema.xsd --sarif
```

## `moxml c14n`

```
moxml c14n <file|-> [--with-comments] [--exclusive]
```

Writes the canonical XML form of the document to standard output followed
by a newline. The default is Inclusive Canonical XML 1.0 (`moxml::c14n`);
`--exclusive` selects Exclusive XML Canonicalization 1.0
(`canonicalize_exclusive`). `--with-comments` retains comment nodes.

```sh
moxml c14n doc.xml
moxml c14n doc.xml --exclusive --with-comments
```

## `moxml digest`

```
moxml digest <file|-> [--with-comments] [--exclusive]
```

Prints the lowercase SHA-256 hex digest of the canonical form selected by
the same `--with-comments` / `--exclusive` options as `c14n`.

```sh
moxml digest doc.xml
cat doc.xml | moxml digest -
```

## `moxml diff`

```
moxml diff <a> <b> [--json]
```

Reports structural differences between two XML documents. At most one of
the two paths may be `-` (standard input). Documents are parsed and
compared as element trees keyed by element path (`/root[1]/item[2]`).
Elements present in only one document are reported as added/removed;
elements present in both are compared by expanded name, declared
namespace bindings, attributes (qualified name to value) and direct text
content (Text + CDATA).

Finding order: changed and removed entries in document order of `<a>`,
followed by added entries in document order of `<b>`; namespace and
attribute entries are sorted by name.

Human output:

```
+/- element <path> <qualified-name>
+/-/~ attribute <path> <name>: "<value>" [-> "<value>"]
+/-/~ namespace <path> <prefix|(default)>: "<uri>" [-> "<uri>"]
~ name <path>: "<before>" -> "<after>"
~ text <path>: "<before>" -> "<after>"
```

With `--json`:

```json
{
  "equal": false,
  "changes": [
    {
      "op": "changed",
      "kind": "attribute",
      "path": "/root[1]/item[2]",
      "name": "id",
      "before": "b",
      "after": "c"
    }
  ]
}
```

`op` is `added`, `removed` or `changed`; `kind` is `element`, `name`,
`attribute`, `namespace` or `text`. `name` is the attribute qualified
name or namespace prefix (`null` for the default namespace, and `null`
for name/text/element changes). `before`/`after` hold the values (`null`
when absent).

Exit status: `0` when the comparison completes (whether or not the
documents differ; check `equal` or the changes list), `1` runtime error,
`2` usage error.

```sh
moxml diff before.xml after.xml
moxml diff before.xml after.xml --json
```

## `moxml format`

```
moxml format <file|-> [--indent <n>]
```

Pretty-prints an XML document using the model's serializer
(`SerializeOptions::indent`). `--indent` is the number of spaces per
indentation level (default `2`; `0` disables indentation; maximum `64`).
Element-only content is indented; mixed content and text nodes are
preserved as written. The XML declaration, prolog and epilog are
preserved; empty elements serialize in long form (`<a></a>`).

```sh
moxml format doc.xml
moxml format doc.xml --indent 4
```

## `moxml fmt`

```
moxml fmt [--indent <n>] [--attribute-wrap] [--sort-attributes]
          [--preserve-whitespace] [--check] [FILE...]
```

Deterministic pretty-printer (`moxml::formatter`). Formatting is
idempotent (`fmt(fmt(x)) == fmt(x)`) and round-trip safe: re-parsing the
output yields the same elements, attributes, namespaces and significant
character data.

Modes:

- `FILE...` — each file is formatted **in place** (a file whose
  formatted form equals its current contents is not rewritten); no
  output is printed.
- no file, or `-` — read standard input and write the formatted document
  to standard output. `-` cannot be combined with file arguments.
- `--check` — do not write anything; print the path of each file that is
  not already formatted (one per line) and exit `1`, or exit `0` when
  every input is formatted. With standard input `--check` only sets the
  exit status.

Options:

| option | effect |
|---|---|
| `--indent <n>` | Spaces per indentation level (default `2`; `0` disables indentation and whitespace normalisation; maximum `64`). |
| `--attribute-wrap` | Place every attribute of a block-level element on its own line, indented one level deeper than the element. |
| `--sort-attributes` | Sort attributes lexicographically by qualified name. Namespace declarations stay first, in document order. |
| `--preserve-whitespace` | Do not add or remove whitespace anywhere (implies no indentation and no attribute wrapping). |

Whitespace rules:

- Element-only content (elements, comments and processing instructions,
  with at most whitespace-only text between them) is re-indented: each
  child goes on its own line and the inter-element whitespace is
  normalised.
- Mixed content and text-only content are preserved verbatim.
- `xml:space="preserve"` disables whitespace normalisation for the
  element and its descendants; a descendant `xml:space="default"`
  re-enables formatting inside that descendant.
- CDATA sections are never altered (a `]]>` inside a section is split
  as `]]]]><![CDATA[>`).
- Comments and processing instructions stay in place: on their own
  lines in element-only content, inline inside mixed content; document
  prolog/epilog comments and PIs are preserved.
- Empty elements serialize in short form (`<a/>`); an element containing
  only whitespace text keeps that text.
- The XML declaration (as parsed), DOCTYPE (source spelling), prolog and
  epilog are preserved. Attribute values escape `& < > "`, newline
  (`&#10;`), carriage return (`&#13;`) and tab (`&#9;`) so values
  round-trip exactly.

Exit status: `0` success (with `--check`: everything is formatted), `1`
on a parse/read/write error or unformatted input under `--check`, `2`
usage error.

```sh
moxml fmt doc.xml
moxml fmt --indent 4 --attribute-wrap doc.xml
cat doc.xml | moxml fmt -
moxml fmt --check src/*.xml
```

`moxml format` (single document to stdout, long-form empties) remains
available for the earlier behaviour.

## `moxml lsp`

```
moxml lsp [--stdio]
```

Runs the schema-aware XML language server over stdin/stdout (LSP 3.17,
`Content-Length`-framed JSON-RPC). It publishes well-formedness
diagnostics plus XSD, RELAX NG and ISO Schematron findings, and serves
`completion`, `hover`, `documentSymbol`, `foldingRange`, `formatting`,
quick-fix `codeAction` and `workspace/didChangeConfiguration`. See
[lsp.md](lsp.md) for capabilities, configuration and editor setup.

Exit status: `0` after a clean `shutdown`/`exit`, `1` on a protocol or
I/O error or an `exit` without `shutdown`, `2` usage error.

## `moxml verify`

```
moxml verify <signed-xml> [--key <pem-file>] [--json]
```

Verifies every `ds:Signature` element in the document
(`moxml::signature::verify`). `--key` takes a PEM-encoded RSA, ECDSA or
DSA key (private or public). When `--key` is omitted the verification
key is extracted from the signature's KeyInfo (`KeyValue` or
`X509Certificate`); a document with no usable key is reported as
unverifiable.

Human output:

```
valid: yes
signatures: 1
signature 1: valid
  reference "": valid
```

Invalid references additionally print `expected:` / `computed:` digests;
a failing signature prints its `code:` (see
[signature.md](signature.md)) and any `unsigned elements:` count from the
coverage check; per-signature errors and top-level errors print as
`error: <message>`.

With `--json`:

```json
{
  "file": "signed.xml",
  "valid": true,
  "signature_count": 1,
  "error": null,
  "signatures": [
    {
      "signature_id": null,
      "valid": true,
      "signature_valid": true,
      "code": "valid",
      "coverage": {
        "covers_root": true,
        "unsigned_elements": 0
      },
      "error": null,
      "references": [
        {
          "uri": "",
          "digest_method": "http://www.w3.org/2001/04/xmlenc#sha256",
          "expected": "...",
          "computed": "...",
          "valid": true
        }
      ]
    }
  ]
}
```

Exit status: `0` when every signature verifies (and at least one
signature is present), `1` when invalid or unverifiable or on runtime
error, `2` usage error.

```sh
moxml verify signed.xml
moxml verify signed.xml --key public.pem --json
```


## `moxml mcp`

```
moxml mcp [--stdio]
```

Runs the agent-facing Model Context Protocol (MCP) server over
newline-delimited JSON-RPC 2.0 on stdin/stdout. It exposes deterministic
tools for parsing, formatting, source spans, XSD/RELAX NG/Schematron
validation (JSON findings plus a SARIF 2.1.0 log), XPath, XSLT, C14N,
structural diff, XMLDSig sign/verify, an XSD schema oracle and a
capability report. See [docs/mcp.md](mcp.md) for tool schemas, client
configuration, safety defaults, the validate → explain → patch →
revalidate recipe and explicit limitations (DTD validation and merge
are unsupported by moxml-rs and reported as such; XAdES baseline
profiles are available in the Rust library, `moxml::signature::xades`).
