# Package face: ZIP/OOXML/ODF/EPUB container model

Issue: moxml/moxml-rs#109. Engine prerequisite: leptris/leptris#2689 (the
package/container engine behind the engine SPI — not implemented yet).

## Engine boundary (tracked blocker)

Byte-level container parsing — ZIP central directory, ZIP64, CRC
verification, stored/deflate, encryption detection/refusal, streaming
entry iteration — belongs to a package engine behind the engine SPI
(leptris/leptris#2689). No package engine exists yet:

- `moxml::package::supported()` is `false`;
- `moxml::package::engine()` returns
  `EngineAvailability { engine, supported: false, blocker: "leptris/leptris#2689" }`;
- `Package::open(bytes)` returns
  `PackageError::EngineUnavailable { blocker: "leptris/leptris#2689" }`;
- the engine registry (`moxml-rs#106`) reports the `package` format row
  as blocked with the same tracker.

moxml never parses ZIP itself. When the package engine lands it
enumerates the container's entries as `RawPart`s and the model below is
built with `Package::from_parts`.

## Model and services shipped here

`Package::from_parts(raw_parts, &PackageLimits)` builds the container
model over engine-enumerated parts. `raw_parts` are in physical
container order.

### Parts and stable ids

- `PartName::parse` validates and canonicalizes a part name; zip-slip
  and path-traversal forms are refused: empty names, leading `/`
  (absolute), backslashes, NUL bytes, drive-letter prefixes (`C:`),
  `.` / `..` segments, empty segments (`a//b`), trailing `/`.
- `PartId(usize)` is a stable id: parts are sorted by canonical name and
  ids assigned in that order, so an id depends only on the part set, not
  on enumeration order. `parts()`, `part(id)`, `part_by_name(name)` /
  `require_part(name)`.
- `Part { id, name, media_type, bytes }`; `part.xml()` parses the
  payload through the moxml XML face (safe default policy, no DOCTYPE);
  XML failures are `PackageError::MalformedXml { part, line, column, message }`.

### Safe defaults

`PackageLimits` (defaults): `max_entries = 4096`,
`max_part_bytes = 64 MiB`, `max_total_bytes = 256 MiB`,
`max_compression_ratio = 200.0`. Exceeding a limit is
`PackageError::LimitExceeded { limit, actual, allowed, part }`.
Duplicate part names are `PackageError::DuplicatePart`. No network: no
part or relationship is ever fetched.

### OPC (content types and relationships)

- `[Content_Types].xml` → `ContentTypes { defaults, overrides }`;
  `media_type_for(part)` checks overrides first, then the extension
  default (case-insensitive).
- Relationships are parsed from every `_rels/.rels` and per-part
  `_rels/*.rels` part into `Relationship { id, rel_type, target,
  target_mode, source, resolved }`:
  - targets resolve relative to the source part's directory (`.` / `..`
    normalized; escaping the package root is refused) or absolutely
    when they start with `/`;
  - `TargetMode="External"` relationships are recorded as metadata
    only (`is_external()`, `resolved: None`); `related_part` returns
    `None` for them — never fetched;
  - `relationships()`, `relationships_from(source)`,
    `relationships_by_type(type)`, `related_part(rel)`,
    `related_part_by_type(source, type)`.
- The content-type graph and relationship graph drive every role lookup.

### OOXML

`package.ooxml()` → `OoxmlInfo` when `[Content_Types].xml` is present:

- `flavor`: `Word` (`word/...` main part), `Excel` (`xl/...`),
  `PowerPoint` (`ppt/...`), or `Other`;
- `main_part`: the root `officeDocument` relationship target (or the
  conventional `word/document.xml`, `xl/workbook.xml`,
  `ppt/presentation.xml`);
- `styles`, `numbering`, `comments`: resolved from the main part's
  relationships (`.../styles`, `.../numbering`, `.../comments`) with
  the conventional file names as fallback;
- `tracked_changes_raw`: the main document part id — tracked changes
  are `w:ins`/`w:del` inside the raw main part; the model exposes the
  bytes unchanged for canon's diff.

### ODF

`package.odf()` when `mimetype` names an ODF media type
(`application/vnd.oasis.opendocument.*`):

- `mimetype`: the `mimetype` entry content;
- `manifest`: `META-INF/manifest.xml` `file-entry` rows (`full-path`,
  `media-type`, `version`);
- `content`, `styles`, `meta`: the `content.xml`, `styles.xml`,
  `meta.xml` part ids.

### EPUB

`package.epub()` when `mimetype` is `application/epub+zip` (or a
`META-INF/container.xml` accompanies a `mimetype`):

- the `mimetype` first-entry rule is enforced: a non-first `mimetype`
  fails with `PackageError::EpubMimetypeRule { first_entry }`;
- `META-INF/container.xml` → the OPF `rootfile` `full-path` (missing
  container/rootfile is `MalformedPackage`);
- OPF package: `version`, `titles`, `identifiers`, `languages`
  (`dc:title`, `dc:identifier`, `dc:language` in document order),
  `manifest` (`EpubManifestItem { id, href, media_type, properties }`)
  and `spine` (`itemref` idrefs in reading order), plus the `opf` part
  id.

### Detected kind

`PackageKind::{Ooxml(OoxmlFlavor), Odf, Epub, Generic}`; `kind()` and
`kind().as_str()` (`ooxml`, `odf`, `epub`, `generic`).

## Tests

`tests/package.rs` builds synthetic DOCX/XLSX/ODF/EPUB part sets and
exercises: OPC content types and relationship resolution (relative,
absolute, external), OOXML roles and raw tracked-changes part, ODF
manifest/content/styles/meta, EPUB OPF metadata/manifest/spine and the
mimetype first-entry rule, zip-slip/path-traversal refusal (part names
and relationship targets), duplicate parts, every limit, malformed XML
part errors with part name and position, and the tracked engine blocker.

## Follow-up (tracked)

- `leptris/leptris#2689`: package engine (ZIP/ZIP64/CRC/deflate/streaming
  entries, hazard vectors from moxml/conformance#5).
- moxml/moxml-rs#106 registry: register the package engine manifest and
  wire `Package::open` to the engine's entry enumeration once it lands;
  the model and services here stay unchanged.
- canon #533–#537 consume `Package`, `OoxmlInfo`, `OdfInfo`, `EpubInfo`
  and the relationship/content-type lookup services.
