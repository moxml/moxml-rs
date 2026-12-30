# The `moxml lsp` language server

Status: shipped (moxml/moxml-ruby#924). Native targets only.

`moxml lsp` is a schema-aware XML Language Server Protocol (3.17) server
built on the moxml processing model and its validators. It speaks
`Content-Length`-framed JSON-RPC over stdin/stdout (`--stdio` is accepted
as a compatibility flag and is the only transport); server diagnostics go
to stderr, so stdout carries protocol frames only.

```
moxml lsp [--stdio]
```

## Capabilities

| LSP request | Behaviour |
|---|---|
| `initialize` / `initialized` / `shutdown` / `exit` | Standard lifecycle; requests before `initialize` answer `-32002`, requests after `shutdown` answer `-32600`, `exit` returns 0 after a clean `shutdown` and 1 otherwise. |
| `textDocument/didOpen` / `didChange` / `didSave` / `didClose` | Full and incremental text sync (declared `change: 1`); every change republishes `textDocument/publishDiagnostics`. |
| `textDocument/publishDiagnostics` | Well-formedness errors, DOCTYPE root-name mismatch, and XSD / RELAX NG / ISO Schematron findings, with source `moxml` and codes `well-formedness`, `external-dtd`, `dtd`, `xsd`, `relaxng`, `schematron-assert`, `schematron-report`, `schema`. |
| `textDocument/completion` | Element-name completion from the active XSD schema's content model (or the global elements at document level), attribute names for the enclosing element (excluding those already present, plus `xml:space`), enumeration values for attribute values (from inline and referenced simple types, plus `true`/`false` for `xs:boolean` and `preserve`/`default` for `xml:space`). Works while the document is mid-edit; incomplete markup still resolves `xsi:schemaLocation` values from the raw text. RELAX NG and Schematron schemas validate but carry no completion metadata. |
| `textDocument/hover` | XSD schema documentation (`xs:annotation/xs:documentation`), type name, required attribute list and enumeration values for elements and attributes; built-in documentation for `xml:space` and the `xsi:schemaLocation` attributes. Works on start tags, end tags and attribute names/values. |
| `textDocument/documentSymbol` | Nested element outline (`SymbolKind.Object`) with the `id` attribute as detail when present. |
| `textDocument/foldingRange` | Fold regions for multi-line elements and multi-line comments (`kind: "comment"`). |
| `textDocument/formatting` | Whole-document `TextEdit` from `moxml::formatter` using the configured format options (default two-space indent, no attribute wrapping, no whitespace preservation). |
| `textDocument/codeAction` | Quick fixes (`kind: "quickfix"`): rename a mismatched end tag, insert missing end tags for unclosed elements, and add a missing required XSD attribute (`name=""`). |
| `workspace/didChangeConfiguration` | Replaces the server settings, reloads catalogs, clears compiled schemas and revalidates every open document. |

The server validates with the same engines as `moxml validate`:

- **XSD** — compiled structural schema (`moxml::xsd`, backed by
  libleptris when compiled from a file).
- **RELAX NG** — `moxml::relaxng` (`libleptris` RNG engine).
- **ISO Schematron** — `moxml::schematron`; failed `assert`s are errors
  (severity 1), fired `report`s are informational (severity 3). Set a
  phase with `validation.phase`.
- **DTD** — the crate carries no DTD content-model validator; the
  server reports a DOCTYPE whose name does not match the document
  element as a warning (`dtd`) and reports external DTD subsets declared
  against the XXE-safe parser policy as warnings (`external-dtd`).

Schemas are discovered per document from, in order:

1. `xsi:noNamespaceSchemaLocation` and `xsi:schemaLocation`
   (`namespace location` pairs). Locations resolve through the
   configured XML catalogs first, then `file://` URIs and paths relative
   to the document or the workspace root. Remote `http(s)` locations are
   never fetched; a catalog must map them.
2. XML catalogs (`moxml.catalogs`) — OASIS catalog subset: `<system>`,
   `<uri>`, `<rewriteSystem>`, `<rewriteURI>`, `<nextCatalog>` and
   `<group>`; entries resolve against the catalog file's directory.
3. `moxml.schemas` pattern associations from the server settings.

The schema kind is inferred from the extension (`.xsd`, `.rng`, `.sch`)
or, for other names, from the root namespace. A schema that fails to
load or compile is published as a warning (`code: "schema"`) on every
document that references it.

## Configuration

Settings are accepted in `initialize.params.initializationOptions` and
replaced by every `workspace/didChangeConfiguration` (`params.settings`).
The `moxml` object is the configuration namespace; a bare object with
the same keys is accepted as a fallback.

```json
{
  "moxml": {
    "validation": true,
    "catalogs": ["catalog.xml"],
    "schemas": [
      { "pattern": "**/notes/*.xml", "xsd": "schemas/note.xsd" },
      { "pattern": "**/*.sch.xml", "schematron": "schemas/rules.sch" },
      { "pattern": "**/*.rng.xml", "relaxng": "schemas/doc.rng" },
      { "pattern": "**/invoices/*.xml", "schemas": ["schemas/invoice.xsd", "schemas/rules.sch"] }
    ],
    "format": {
      "indent": 2,
      "attributeWrap": false,
      "sortAttributes": false,
      "preserveWhitespace": false
    }
  }
}
```

| key | type | meaning |
|---|---|---|
| `validation` | bool or object | Master switch (`true` default). As an object: `enabled`, `xsd`, `relaxng`, `schematron` booleans and `phase` (Schematron phase id). |
| `catalog` / `catalogs` | string or array | XML catalog file paths, relative to the workspace root. |
| `schemas` | array or object | Pattern associations: an array of `{pattern, xsd|relaxng|rng|schematron|sch|schema|schemas}` objects, or a `{pattern: path}` map. Patterns support `*`, `**` and `?` and are matched against the file name, the workspace-relative path and the full path. Schema paths resolve relative to the workspace root; the kind is inferred when not given. |
| `format.indent` | integer | Spaces per indentation level (default 2, maximum 64). |
| `format.attributeWrap` / `attribute_wrap` | bool | Put every attribute of a block-level element on its own line. |
| `format.sortAttributes` / `sort_attributes` | bool | Sort attributes by qualified name (namespace declarations stay first). |
| `format.preserveWhitespace` / `preserve_whitespace` | bool | Do not add or remove whitespace. |

Workspace roots come from `initialize.params.workspaceFolders[].uri`,
falling back to `rootUri` or `rootPath`.

## Editor integration

### VS Code

Any generic LSP client extension can launch the server as a stdio
command (`moxml lsp --stdio`) for the `xml` language. With an extension
built on `vscode-languageclient`, the server and its settings are
configured like this:

```ts
import { LanguageClient } from "vscode-languageclient/node";

const client = new LanguageClient(
  "moxml",
  "moxml",
  { command: "moxml", args: ["lsp", "--stdio"] },
  {
    documentSelector: [{ scheme: "file", language: "xml" }],
    initializationOptions: {
      moxml: {
        catalogs: ["catalog.xml"],
        schemas: [
          { pattern: "**/notes/*.xml", xsd: "schemas/note.xsd" },
        ],
        format: { indent: 2 },
      },
    },
  },
);

await client.start();
```

Registering formatting through a generic client uses the same `moxml`
command; the server's `textDocument/formatting` honours the `format`
settings above, and `moxml fmt` can be configured as the external
formatter instead.

### Neovim (built-in `vim.lsp`)

```lua
vim.lsp.config("moxml", {
  cmd = { "moxml", "lsp", "--stdio" },
  filetypes = { "xml", "xsd", "xsl", "svg", "rng", "sch" },
  root_markers = { "catalog.xml", ".git" },
  init_options = {
    moxml = {
      catalogs = { "catalog.xml" },
      schemas = {
        { pattern = "**/notes/*.xml", xsd = "schemas/note.xsd" },
      },
      format = { indent = 2 },
    },
  },
})
vim.lsp.enable("moxml")
```

### Helix

```toml
[language-server.moxml]
command = "moxml"
args = ["lsp", "--stdio"]

[[language]]
name = "xml"
language-servers = ["moxml"]
formatter = { command = "moxml", args = ["fmt", "-"] }
auto-format = false
```

`moxml fmt` can also be wired as the formatter in the same editors:
see [`cli.md`](cli.md#moxml-fmt). Try formatting and validation in the
browser at the [moxml playground](https://www.moxml.org/playground/).

## Testing the server by hand

The protocol is plain `Content-Length` framing, so a session can be
driven with any JSON-RPC client or the framing helpers in
`moxml::lsp` (`write_message` / `read_message`). The repository test suite (`tests/lsp.rs`) exercises initialize /
didOpen / didChange / diagnostics / completion / hover / documentSymbol /
foldingRange / formatting / codeAction / didChangeConfiguration over the
fixture workspace in `tests/fixtures/lsp`, and drives the `moxml lsp`
binary over stdio.
