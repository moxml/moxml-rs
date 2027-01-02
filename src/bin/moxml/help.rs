//! Help and usage text for the `moxml` CLI.

pub const MAIN_USAGE: &str = "\
Usage: moxml <command> [options]
Run 'moxml --help' for the command list.";

pub const MAIN_HELP: &str = "\
moxml — command-line tool for the moxml XML processing model

Usage:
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

Global options:
  -h, --help                      Show this help
  -V, --version                   Show the moxml version

A file argument of `-` reads the document from standard input.
Run `moxml <command> --help` for command options.

Exit codes:
  0  success (for validate/verify: the document is valid / verified)
  1  runtime error, or an invalid/unverifiable document (validate, verify)
  2  usage error
";

pub const XPATH_USAGE: &str =
    "Usage: moxml xpath <expression> <file|-> [--ns prefix=uri]... [--json]";

pub const XPATH_HELP: &str = "\
Evaluate an XPath 1.0 expression against the document node.

Usage:
  moxml xpath <expression> <file|-> [options]

Arguments:
  <expression>        XPath 1.0 expression (quote it in the shell)
  <file|->            XML file, or `-` to read standard input

Options:
  --ns <prefix>=<uri> Bind a namespace prefix for the expression (repeatable)
  --json              Print the result as JSON
  -h, --help          Show this help

Output:
  A node-set prints one node per line: elements as serialized XML,
  text/attribute/namespace nodes as their string value, comments and
  processing instructions as serialized XML. Boolean, number and string
  results print their XPath string value.

  With --json, a node-set is a JSON array of objects with the fields
    kind   element|attribute|text|namespace|comment|processing-instruction|cdata|entity-reference|other
    name   qualified or local name (null when unknown)
    path   document path (/root[1]/item[2], attribute /root[1]/item[2]/@id)
    value  string value
    xml    the node serialized as XML (null for attribute/namespace nodes)
  Boolean, number and string results are JSON scalars; non-finite numbers
  (`NaN`, `Infinity`, `-Infinity`) are JSON strings.

Examples:
  moxml xpath '//item/@id' doc.xml
  moxml xpath 'count(//p:para)' --ns p=urn:example doc.xml --json
  cat doc.xml | moxml xpath '//title/text()' -
";

pub const VALIDATE_USAGE: &str = "Usage: moxml validate <file|-> (--xsd <schema> | --relaxng <schema> | --schematron <schema>) [--phase <phase>] [--json | --sarif]";

pub const VALIDATE_HELP: &str = "\
Validate a document against an XSD, RELAX NG or Schematron schema.

Usage:
  moxml validate <file|-> --xsd <schema> [--json | --sarif]
  moxml validate <file|-> --relaxng <schema> [--json | --sarif]
  moxml validate <file|-> --schematron <schema> [--phase <phase>] [--json | --sarif]

Arguments:
  <file|->            XML file, or `-` to read standard input

Options:
  --xsd <schema>       XSD schema file
  --relaxng <schema>   RELAX NG schema file (XML syntax)
  --schematron <schema> Schematron schema file (ISO/IEC 19757-3, XML)
  --phase <phase>      Schematron phase id (`#DEFAULT` or `#ALL` accepted;
                       requires --schematron)
  --json               Print the result as JSON
  --sarif              Print the result as a SARIF 2.1.0 log
  -h, --help           Show this help

When several schema options are given the document is validated against
all of them and findings from all are reported. Without a schema option
the command exits with a usage error (2).

Exit status: 0 valid, 1 invalid or runtime error, 2 usage error.
For Schematron, failed `sch:assert` assertions fail validation; fired
`sch:report` entries are informational and do not affect validity.

Output:
  Human-readable: one line per finding (<validator>: <message> ...),
  or `valid` when there are no findings.

  With --json:
    {\"file\": \"...\", \"valid\": true,
     \"findings\": [{\"validator\": \"parse\"|\"xsd\"|\"relaxng\"|\"schematron\",
                   \"severity\": \"error\"|\"warning\"|\"note\",
                   \"message\": \"...\",
                   \"path\": null|\"...\", \"line\": null|1, \"column\": null|2,
                   ...}]}
  Schematron findings additionally carry \"kind\" (\"failed-assert\" or
  \"successful-report\"), and when declared in the schema \"pattern\",
  \"rule\", \"assertion\", \"id\", \"role\", \"flag\" and \"test\".
  An XML parse failure is reported as a \"parse\" finding with kind
  \"parse-error\" (and the document is invalid).

  With --sarif: a SARIF 2.1.0 log with one rule per finding family/id
  and a result per finding, matching `Moxml::Validation.sarif`.
";

pub const C14N_USAGE: &str = "Usage: moxml c14n <file|-> [--with-comments] [--exclusive]";

pub const C14N_HELP: &str = "\
Write the canonical XML (C14N) form of the document to standard output.

Usage:
  moxml c14n <file|-> [options]

Arguments:
  <file|->            XML file, or `-` to read standard input

Options:
  --with-comments     Retain comments in the canonical form
  --exclusive         Use Exclusive XML Canonicalization 1.0
                      (default: Inclusive Canonical XML 1.0)
  -h, --help          Show this help

The canonical form is written to stdout followed by a newline.

Examples:
  moxml c14n doc.xml
  moxml c14n doc.xml --exclusive --with-comments
";

pub const DIGEST_USAGE: &str = "Usage: moxml digest <file|-> [--with-comments] [--exclusive]";

pub const DIGEST_HELP: &str = "\
Print the lowercase SHA-256 hex digest of the canonical form.

Usage:
  moxml digest <file|-> [options]

Arguments:
  <file|->            XML file, or `-` to read standard input

Options:
  --with-comments     Hash the canonical form with comments retained
  --exclusive         Hash the Exclusive C14N 1.0 form
  -h, --help          Show this help

Examples:
  moxml digest doc.xml
  cat doc.xml | moxml digest -
";

pub const DIFF_USAGE: &str = "Usage: moxml diff <a> <b> [--json]";

pub const DIFF_HELP: &str = "\
Report structural differences between two XML documents.

Usage:
  moxml diff <a> <b> [--json]

Arguments:
  <a> <b>             XML files; at most one may be `-` (standard input)

Options:
  --json              Print the result as JSON
  -h, --help          Show this help

Documents are parsed and compared as element trees keyed by element path
(/root[1]/item[2], from the document path). Elements present in only one
document are reported as added/removed; elements present in both are
compared by expanded name, declared namespace bindings, attributes
(qualified name -> value) and direct text content (Text + CDATA).

Finding order: changed and removed entries in document order of <a>,
followed by added entries in document order of <b>; namespace and
attribute entries are sorted by name.

Output (human):
  +/- element <path> <qualified-name>
  +/-/~ attribute <path> <name>: \"<value>\" [-> \"<value>\"]
  +/-/~ namespace <path> <prefix|(default)>: \"<uri>\" [-> \"<uri>\"]
  ~ name <path>: \"<before>\" -> \"<after>\"
  ~ text <path>: \"<before>\" -> \"<after>\"

With --json:
  {\"equal\": false,
   \"changes\": [{\"op\": \"added\"|\"removed\"|\"changed\",
                \"kind\": \"element\"|\"name\"|\"attribute\"|\"namespace\"|\"text\",
                \"path\": \"...\", \"name\": \"...\"|null,
                \"before\": \"...\"|null, \"after\": \"...\"|null}]}

Exit status: 0 when the comparison completes (whether or not the
documents differ; check `equal` / the changes list), 1 on runtime
error, 2 on usage error.
";

pub const FORMAT_USAGE: &str = "Usage: moxml format <file|-> [--indent <n>]";

pub const FORMAT_HELP: &str = "\
Pretty-print an XML document.

Usage:
  moxml format <file|-> [--indent <n>]

Arguments:
  <file|->            XML file, or `-` to read standard input

Options:
  --indent <n>        Spaces per indentation level (default: 2; 0 disables
                      indentation; maximum 64)
  -h, --help          Show this help

Element-only content is indented; mixed content and text nodes are
preserved as written. The XML declaration, prolog and epilog are
preserved; empty elements serialize in long form (<a></a>).

Examples:
  moxml format doc.xml
  moxml format doc.xml --indent 4
";

pub const FMT_USAGE: &str = "Usage: moxml fmt [--indent <n>] [--attribute-wrap] [--sort-attributes] [--preserve-whitespace] [--check] [FILE...]";

pub const FMT_HELP: &str = "\
Deterministically pretty-print XML documents.

Usage:
  moxml fmt [options] [FILE...]

Arguments:
  [FILE...]           Files to format in place; omit (or pass `-`) to read
                      standard input and write standard output

Options:
  --indent <n>        Spaces per indentation level (default: 2; 0 disables
                      indentation; maximum 64)
  --attribute-wrap    Put every attribute of a block-level element on its own
                      indented line
  --sort-attributes   Sort attributes (not namespace declarations) by name
  --preserve-whitespace
                      Do not add or remove whitespace anywhere
  --check             Do not write files; exit 1 when any input is not
                      already formatted and print the unformatted file names
  -h, --help          Show this help

Formatting is idempotent: formatting formatted output yields the same bytes.
Element-only content is indented; mixed content, text-only content and
elements carrying xml:space=\"preserve\" keep their content verbatim; CDATA
sections are never altered; comments and processing instructions stay in
place; empty elements serialize as <a/>.

Exit status: 0 success (with --check: everything is formatted), 1 on a
parse/read/write error or unformatted input under --check, 2 usage error.

Examples:
  moxml fmt doc.xml
  moxml fmt --indent 4 --attribute-wrap doc.xml
  cat doc.xml | moxml fmt -
  moxml fmt --check src/*.xml
";

pub const MCP_USAGE: &str = "Usage: moxml mcp [--stdio]";

pub const MCP_HELP: &str = "\
Run the agent-facing Model Context Protocol (MCP) server over stdio.

Usage:
  moxml mcp [--stdio]

The server speaks newline-delimited JSON-RPC 2.0 (MCP stdio transport)
and exposes deterministic tools for parsing, formatting, source spans,
validation (XSD, RELAX NG, Schematron) with JSON + SARIF results, XPath,
XSLT, C14N, structural diff, XMLDSig sign/verify, an XSD schema oracle
and a capability report.

Options:
  --stdio             Use the stdio transport (the only transport)
  -h, --help          Show this help

Safety: XML parsing rejects DOCTYPE by default; external entities and
network resolution are always refused. Tools never write to the
filesystem or network. DTD validation and merge are not supported by
this server and are reported explicitly.

Client configuration examples and agent recipes are in docs/mcp.md.
";

pub const LSP_USAGE: &str = "Usage: moxml lsp [--stdio]";

pub const LSP_HELP: &str = "\
Run the schema-aware XML language server over stdin/stdout (LSP 3.17).

Usage:
  moxml lsp [--stdio]

Options:
  --stdio             Accepted for editor configuration compatibility (stdio
                      is the only transport)
  -h, --help          Show this help

The server speaks Content-Length framed JSON-RPC on stdin/stdout and logs
errors to stderr. It publishes well-formedness diagnostics plus XSD, RELAX
NG and ISO Schematron validation findings, and serves completion, hover,
documentSymbol, foldingRange, formatting and quick-fix codeAction requests.
Schemas are discovered from xsi:schemaLocation /
xsi:noNamespaceSchemaLocation, XML catalogs and workspace configuration
(workspace/didChangeConfiguration). See docs/lsp.md for editor setup.

Examples:
  moxml lsp
  moxml lsp --stdio
";

pub const VERIFY_USAGE: &str = "Usage: moxml verify <signed-xml> [--key <pem-file>] [--json]";

pub const VERIFY_HELP: &str = "\
Verify the XML Signature (xmldsig-core) elements in a document.

Usage:
  moxml verify <signed-xml> [--key <pem-file>] [--json]

Arguments:
  <signed-xml>        Signed XML file, or `-` to read standard input

Options:
  --key <pem-file>    PEM-encoded RSA/ECDSA/DSA key (private or public)
  --json              Print the result as JSON
  -h, --help          Show this help

When --key is omitted, the verification key is extracted from the
signature's KeyInfo (KeyValue or X509Certificate).

Output (human):
  valid: yes|no
  signatures: <n>
  signature <i>: valid|invalid
    reference \"<uri>\": valid|invalid
    (for invalid references: expected/computed digests)
    error: <message>        (when present)

With --json:
  {\"file\": \"...\", \"valid\": true, \"signature_count\": 1, \"error\": null,
   \"signatures\": [{\"signature_id\": null, \"valid\": true,
                   \"signature_valid\": true, \"error\": null,
                   \"references\": [{\"uri\": \"\", \"digest_method\": \"...\",
                                    \"expected\": \"...\", \"computed\": \"...\",
                                    \"valid\": true}]}]}

Exit status: 0 when every signature verifies (and at least one signature
is present), 1 when invalid or unverifiable or on runtime error, 2 on
usage error.
";

pub fn subcommand_help(command: &str) -> Option<&'static str> {
    match command {
        "xpath" => Some(XPATH_HELP),
        "validate" => Some(VALIDATE_HELP),
        "c14n" => Some(C14N_HELP),
        "digest" => Some(DIGEST_HELP),
        "diff" => Some(DIFF_HELP),
        "format" => Some(FORMAT_HELP),
        "fmt" => Some(FMT_HELP),
        "lsp" => Some(LSP_HELP),
        "mcp" => Some(MCP_HELP),
        "verify" => Some(VERIFY_HELP),
        _ => None,
    }
}
