# Migrating from libxml2 and libxslt to moxml-rs / the `moxml` CLI

libxml2/libxslt are C libraries with a long maintenance tail and a
volunteer-maintained CVE backlog; browsers are removing libxslt-based
XSLT in 2026–2027. moxml-rs wraps the same processing model as the Ruby,
Python and TypeScript runtimes over a memory-safe Rust core, and the
`moxml` CLI covers the common command-line workflows with no C build
dependency.

## Build

```sh
cargo build --bin moxml                 # from a moxml-rs checkout
# or, inside the crate directory:
cargo install --path . --bin moxml
```

## Command map

| libxml2 / libxslt | `moxml` CLI / Rust API |
|---|---|
| `xmllint --xpath '//item/@id' doc.xml` | `moxml xpath '//item/@id' doc.xml [--json]`; `Document::xpath` |
| `xmllint --schema schema.xsd doc.xml` | `moxml validate doc.xml --xsd schema.xsd [--json]`; `xsd::Schema::compile` + `is_valid` |
| `xmllint --relaxng schema.rng doc.xml` | `moxml validate doc.xml --relaxng schema.rng`; `relaxng::Schema::compile` + `valid` |
| Schematron (via Saxon/XSLT) | `moxml validate doc.xml --schematron rules.sch [--phase id] [--json]`; `schematron::SchematronSchema` |
| `xmllint --c14n` | `moxml c14n doc.xml [--exclusive] [--with-comments]`; `c14n::canonicalize` |
| Canonical SHA-256 digest | `moxml digest doc.xml` |
| Structural diff | `moxml diff a.xml b.xml` |
| `xmllint --format doc.xml` | `moxml format doc.xml`; deterministic formatter `moxml fmt [--check]` |
| `xmlsec1 --verify signed.xml` | `moxml verify signed.xml` |
| `xsltproc style.xsl doc.xml` | Rust API: `xslt::Stylesheet::compile` + `apply_to_string` (CLI has no `xslt` subcommand yet) |

## Runnable example

`examples/migration_libxml2.rs` in this repository exercises parsing,
XPath, XSD, RELAX NG, XSLT, canonicalization and the safe DOCTYPE
default:

```sh
cargo run --quiet --example migration_libxml2   # prints ok
```

## Safe defaults and deliberate differences

- **DOCTYPE rejected by default.** `ParseConfig` defaults to
  `allow_doctype: false`; entity expansion and nesting depth are capped
  and external entities/network access are refused. Enable DOCTYPE only
  for trusted documents (`ParseConfig { allow_doctype: true, .. }`).
- **Canonical form and serialization are model-defined.** `moxml c14n`,
  `moxml digest` and `to_xml()` produce the same bytes as the Ruby,
  Python and TypeScript runtimes. Empty elements serialize long-form
  (`<a></a>`) by default; use `SerializeOptions` when a different shape
  is required.
- **No drop-in C ABI yet.** A stable C ABI and a libxml2-compatible
  migration shim are being implemented in
  https://github.com/moxml/moxml-c[moxml-c] (tracked in
  https://github.com/moxml/moxml-c/issues/1[moxml-c#1]). Until then use
  the Rust crate, the CLI, or another runtime binding.
- **Browser XSLT replacement.** Server-side XSLT 2.0/3.0 migration
  recipes, streaming and benchmarks are tracked in
  https://github.com/moxml/moxml-ruby/issues/964[moxml-ruby#964]. Chrome
  disables XSLT in Chrome 158 (Nov 17 2026) and ends exceptions in
  Chrome 176 (Aug 17 2027).
