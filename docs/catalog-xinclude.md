# XML Catalogs, XInclude and namespace fixup

Parity slice for `moxml/moxml-rs#130`: the Rust mirror of moxml-ruby's
`Moxml::Catalog`, `Moxml::XInclude` and `Moxml::NamespaceFixup` faces.

| Face | moxml-rs | Notes |
|---|---|---|
| OASIS XML Catalogs 1.1 resolver | `moxml::catalog` | full entry set, `group`/`prefer`/`xml:base`, `nextCatalog`, delegates, cache, host resource loader |
| Catalog document model | `moxml::catalog::CatalogDocument` | parsed over the moxml XML document arena; invalid/non-catalog resources ignored (§8) |
| Catalog composition | `moxml::catalog::Composition` | XSD `include`/`import`/`redefine`/`override` schema graph preparation and XSLT `include`/`import` inlining |
| External DTD/entity preprocessor | `moxml::catalog::Preprocessor` | folds external subsets into the DOCTYPE, expands external general/parameter entities, keeps remote content isolated from local files |
| XInclude 1.0 | `moxml::xinclude` (native) | `parse="xml"|"text"`, `encoding`, `xpointer` (`element()`, `xpointer()`, `xpath()`, `xmlns()`), `xi:fallback`, `xml:base` fixup, namespace fixup, loop detection, catalog integration, `ParseConfig` activation |
| Namespace fixup | `moxml::namespace_fixup` | `markup`, `markup_all`, `markup_for`, `copy`, `needed_bindings`, `in_scope_bindings` |

## OASIS XML Catalogs 1.1

```rust
use moxml::catalog::{Prefer, Resolver};

let resolver = Resolver::with_catalogs(["catalog.xml"])
    .with_prefer(Prefer::Public)   // default; or Prefer::System
    .with_no_network(true)         // default: http(s) refused
    .with_allow_local_files(true); // default: file: URIs readable

resolver.resolve_system("http://example.com/doc.dtd");
resolver.resolve_public("-//OASIS//DTD DocBook XML V4.1.2//EN");
resolver.resolve_external(Some("-//Acme//DTD//EN"), Some("acme.dtd"));
resolver.resolve_uri("http://example.com/schema.xsd", None);
resolver.resolve_uri("inc.xsd", Some("http://example.com/base/doc.xml"));
resolver.read("file:///tmp/doc.dtd");        // honours posture
resolver.read_local("file:///tmp/doc.dtd");  // local files only

// Host-supplied remote loader (used only with no_network(false)):
let resolver = Resolver::with_catalogs(["catalog.xml"])
    .with_no_network(false)
    .with_resource_loader(|uri| {
        // return Ok(bytes) for http(s) URIs, or a typed CatalogError
        Err(moxml::catalog::CatalogError::new(
            moxml::catalog::CatalogErrorReason::ResourceError,
            format!("not found: {uri}"),
        ))
    });
```

* `Resolver::new()` / `Resolver::from_env()` read the whitespace-separated
  catalog list from `XML_CATALOG_FILES` at construction.
  `Resolver::with_catalogs([...])` takes an explicit list (a path, a URI or
  both; plain paths are normalized to absolute `file:` URIs). An empty list
  matches nothing and never reads the environment.
* `with_document(CatalogDocument)` adds a pre-parsed catalog.
* Supported entries: `system`, `rewriteSystem`, `systemSuffix`, `public`,
  `rewriteURI`, `uri`, `uriSuffix`, `delegateSystem`, `delegatePublic`,
  `delegateURI`, `nextCatalog`, plus `group`/nested `catalog` inheritance of
  `prefer` and `xml:base`.
* Resolution follows XML Catalogs 1.1 §7. System identifiers try `system`,
  `rewriteSystem` (longest prefix), `systemSuffix` (longest suffix),
  `delegateSystem`; public identifiers try `public`, `delegatePublic`
  (longest start string first; `prefer` applies when a system identifier is
  also present); URI references try `uri`, `rewriteURI` (longest prefix),
  `uriSuffix` (longest suffix), `delegateURI`. `nextCatalog` catalogs are
  inserted immediately after the current catalog, in document order.
* A failed delegation stops resolution (it does not fall through to
  `nextCatalog`). Missing, malformed or wrong-namespace catalog resources
  are ignored per §8; delegation and `nextCatalog` cycles are guarded
  (depth 16, visited set).
* Parsed catalog files are cached process-wide keyed by canonical location
  and revalidated against the file's length + modification time;
  `moxml::catalog::resolver::clear_cache()` drops the cache and
  `with_cache(false)` builds an uncached resolver.
* Local reads follow `allow_local_files`; remote reads follow `no_network`.
  moxml-rs ships no HTTP client: with `no_network = true` (default) remote
  reads return `NetworkDisabled` and never call a loader; with
  `no_network = false` remote reads are handed to the host loader supplied
  through `with_resource_loader`/`ResourceLoader` (bytes or a typed
  `CatalogError`; a panic is contained as `ResourceError`). Without a
  loader, `no_network = false` reads return `UnsupportedScheme` telling the
  host to supply the resource. The resolver never performs network I/O
  behind the caller's back.
* `with_policy(Some(&ParserPolicy))` applies the untrusted-document posture:
  catalogs disabled, local files and network refused.
* Errors are `CatalogError { reason, uri, message }` with reason codes
  `resource_error`, `network_disabled`, `local_file_disabled`,
  `unsupported_scheme`, `policy_disabled`, `unresolved_dtd`, `malformed`.

`moxml::catalog::URIUtils` exposes the shared helpers: `has_scheme`,
`file_uri`, `network_uri`, `normalize_uri`, `normalize_public_id`,
`unwrap_publicid_urn`, `resolve`, `path_to_file_uri`, `file_uri_to_path`,
`to_path`, `canonical_location`, `normalize_location`, `base_uri_for`,
`relative_reference`, `same_location`.

## Catalog integration (XSD, XSLT, external DTD/entities)

The resolver is wired into the schema, stylesheet and external-reference
faces (mirroring moxml-ruby's `Context#parse(..., catalog:)`,
`#xsd_file(..., catalog:)`, `#xsd_set(..., catalog:)`,
`#xslt(..., catalog:)` and `#xslt_file(..., catalog:)`). Safe parser
defaults are preserved: catalogs are opt-in, `DOCTYPE` stays rejected by
default, and the untrusted-document profile keeps catalogs and XInclude
inert.

```rust
use moxml::catalog::Resolver;
use moxml::document::{Document, ParseConfig};
use moxml::xsd::{CompileOptions as XsdOptions, Schema};
use moxml::xslt::{CompileOptions as XsltOptions, Stylesheet};

// External DTD subset and external entities through the catalog:
let config = ParseConfig {
    allow_doctype: true,
    catalog: Some(Resolver::with_catalogs(["catalog.xml"])),
    ..ParseConfig::default()
};
let doc = Document::parse_with_config(
    b"<!DOCTYPE r SYSTEM \"urn:test:dtd\"><r>&ext;</r>", &config)?;

// XSD include/import/redefine/override through the catalog:
let xsd = Schema::compile_file_with_options(
    "main.xsd",
    &XsdOptions::new().catalog(Resolver::with_catalogs(["catalog.xml"])),
)?;
let set = Schema::compile_set_with_options(
    &["a.xsd", "b.xsd"],
    &XsdOptions::new().catalog(Resolver::with_catalogs(["catalog.xml"])),
)?;

// XSLT include/import through the catalog (or relative to a base URI):
let resolver = Resolver::with_catalogs(["catalog.xml"]);
let sheet = Stylesheet::compile_file_with_options(
    "style.xsl",
    &XsltOptions::new().catalog(&resolver),
)?;
```

* `ParseConfig` gains `catalog`, `resolve_external` (`Option<bool>`:
  `None` resolves when `catalog` is set; `Some(true)` resolves through an
  empty resolver against `base_uri`), `xinclude` and `untrusted_profile`.
  External resolution runs only when `allow_doctype` is true and the
  profile is not in force; the untrusted profile skips it and leaves
  XInclude inert.
* External DTD/entity resolution mirrors `Moxml::Catalog::Preprocessor`:
  the external subset named by `DOCTYPE PUBLIC`/`SYSTEM` is resolved
  through the catalog (or the document base URI), read through the
  resolver, and its general entity declarations are folded into the
  internal subset; external general entities are spliced with loop and
  size bounds; parameter entities (including external modules and
  conditional sections) expand with the same guards. Remote content is
  tracked separately so a network-fetched DTD can never route a later
  read to a local file (`LocalFileDisabled`). Errors surface as
  `Error::Catalog(CatalogError)` with reasons `unresolved_dtd`,
  `network_disabled`, `local_file_disabled`, `resource_error`, etc.
* XSD compilation prepares the schema graph (`xs:include`, `xs:import`,
  `xs:redefine`, `xs:override`) in a private temporary directory with
  `schemaLocation` rewritten to sibling names, then compiles from the
  rewritten root; unresolved schema inputs fail with `Error::Catalog`.
* XSLT compilation resolves `xsl:include` / `xsl:import` through the
  catalog (or against the stylesheet base URI) and inlines the modules in
  document order with namespace fixup; failures are `Error::Xslt`
  (`cannot resolve`, `stylesheet inclusion loop`, ...). Transform-time
  `document()` calls are **not** routed through the catalog or base URI:
  libleptris 1.10.40 passes the href literally to `leptris_parse_file`
  (relative to the process working directory; absolute paths and
  `document('')` work, `file://` URIs and catalog URIs do not) — see
  `docs/xslt.md`.
* `Resolver` is `PartialEq`/`Eq` (loader identity by pointer) so
  `ParseConfig` keeps its derived equality.

## XInclude 1.0

```rust
use moxml::catalog::Resolver;
use moxml::document::{Document, ParseConfig};
use moxml::xinclude::{self, XIncludeOptions};

let mut doc = Document::parse_with_config(
    b"<r xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"inc.xml\"/></r>",
    &ParseConfig { base_uri: Some("/work/main.xml".into()), ..Default::default() },
)?;
xinclude::process_with_options(
    &mut doc,
    &XIncludeOptions::new()
        .with_base_uri("/work/main.xml")
        .with_resolver(Resolver::with_catalogs(["catalog.xml"])),
)?;
```

Processing is opt-in: calling `xinclude::process` /
`process_with_options` is the activation, or setting `xinclude: true` on
`ParseConfig` (which runs `process_with_options` after parse with the
config's `catalog` resolver and `base_uri`). Nothing is resolved or
fetched otherwise, and XInclude stays inert under
`ParseConfig::untrusted_profile` (which `ParseConfig::from_policy` sets)
or when a policy-disabled resolver is supplied.

* `parse="xml"` (default): the resource (or XPointer selection) is parsed,
  recursively processed for nested `xi:include`, and merged into the tree.
* `parse="text"`: the resource is decoded (UTF-8 default, or the `encoding`
  attribute via `encoding_rs`) and inserted as character data with no markup
  interpretation. An invalid/unknown encoding is a fatal error.
* Omitted/empty `href` selects from the pre-mutation source document
  snapshot (requires `xpointer`; `parse="text"` serializes the document).
* `xpointer`: `element()` child sequences and `element(id/...)`,
  `xpointer()` full XPointers with leading `xmlns(prefix=uri)` parts,
  `xpath()`, and simple `id('...')` expressions; `xpointer(/)` selects the
  whole document. Unknown schemes, evaluation failures and empty matches are
  resource errors; selecting an attribute or namespace node is fatal.
* `xi:fallback` is used on resource errors (unreadable or missing resource,
  malformed included XML, XPointer failure). Fallback children are processed
  as if they replaced the include. More than one fallback, or a stray
  fallback, is a fatal `malformed_include` error.
* `xml:base` fixup: top-level included elements whose base URI differs from
  the include parent's base URI receive an `xml:base` equivalent (relative
  when both are local files); an included element's own `xml:base` is
  combined; selected elements inherit ancestor `xml:base` values.
* Namespace fixup: in-scope namespace bindings needed by the included
  subtree are carried on the top-level included element; an element in no
  default namespace gains `xmlns=""` inside a host default namespace.
* Inclusion loops: processing tracks `(include location, xpointer)` pairs in
  the inclusion chain; a repeat raises `XIncludeError` with reason
  `inclusion_loop`. The same resource with a different xpointer is allowed.
* `accept` / `accept-language` are ignored (content-negotiation hints).
* A document-level `xi:include` is replaced by its single included element.
  Invalid `parse` values, `xpointer` with `parse="text"` and unsupported
  encodings raise `XIncludeError` (`malformed_include` / `fatal_error`).
  Unhandled resource errors raise `XIncludeError` (`resource_error`)
  carrying `href()`.

`XIncludeError { reason, href, message }` exposes reason codes
`malformed_include`, `resource_error`, `inclusion_loop`, `fatal_error`.

### Relation to the engine C XInclude

libleptris also carries `leptris_xinclude_process*` (XInclude 1.0/1.1 with
an exact `uri`/`system` catalog-path subset and a resolver hook). It does
not share moxml-ruby's same-document snapshot, XPointer scheme set,
`xml:base` relative fixup or full OASIS catalog resolution, so this module
implements the harmonized model-level semantics directly over the moxml
document arena rather than wrapping the C entry point.

## Namespace fixup

```rust
use moxml::namespace_fixup;

let markup = namespace_fixup::markup(&source_doc, node)?;
let copied = namespace_fixup::copy(&source_doc, node, &mut target_doc, Some(parent), false)?;
```

`markup` serializes a node with the in-scope namespace declarations its
subtree needs; `markup_for` is host-parent aware; `copy` imports the node
into a target document and declares the needed bindings on the copy's top
element. `all: true` carries every in-scope binding rather than only the
ones used.
