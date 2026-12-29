# Streaming pipeline (`moxml::pipeline`)

Status: shipped (moxml/moxml-ruby#885). Native targets only, like
`moxml::reader` and `moxml::sax`.

`moxml::pipeline` composes the streaming XML faces into a bounded-memory
end-to-end flow over any `std::io::Read`:

```
Read ──▶ incremental XML scanner ──▶ EventSink stages ──▶ Write / digest / records
         (chunked, bounded)          (composable wrappers)
```

Unlike `moxml::sax::parse` (which takes a whole `&[u8]`) and
`moxml::reader::Reader` (which builds a `Document`), the pipeline scans
the source in fixed-size chunks and never holds the document. Every
buffer the pipeline owns is accounted against
`PipelineConfig::max_buffer_bytes`; exceeding the cap fails the run with
`PipelineError::BufferLimit`.

## Faces

| face | contract |
|---|---|
| `Pipeline::run(reader, sink)` | drive any `EventSink` from a reader; returns `(sink, PipelineStats)` |
| `Pipeline::canonicalize(reader, &mut writer)` | stream Inclusive C14N 1.0/1.1 bytes to a writer |
| `Pipeline::digest(reader)` | stream C14N into incremental SHA-256; returns `(hex, PipelineStats)` |
| `Pipeline::materialize(reader, callback)` | stream `MaterializedRecord`s (post-order, same records as `Document::materialize`) |
| `Pipeline::select_records(reader, &selector, callback)` | stream records for selected subtrees (depths relative to each matched root) |
| `Pipeline::filter(reader, &selector, sink)` | forward only selected subtree events to any downstream stage |
| `C14nSink<W>` | canonicalizing stage (`with_output_buffer(cap)` tunes its staging buffer) |
| `DigestWriter` | `std::io::Write` adapter updating SHA-256 incrementally |
| `RecordSink<F>` | materializing stage |
| `FilterSink<S>` | selector-filter stage wrapping another stage |
| `Selector` | streaming element-path matcher (documented subset of XPath) |
| `EventSink` | fallible event interface stages implement and compose through |

`PipelineStats` reports `bytes_in` (bytes read from the source),
`bytes_out` (canonical bytes produced, zero for record-only sinks),
`peak_buffered_bytes` and `records` (records emitted).

## Configuration

`PipelineConfig` defaults: `chunk_size = 64 KiB`, `max_buffer_bytes =
1 MiB`, `max_depth = 256` (matching `ParserPolicy::default().max_depth`),
`with_comments = false`. The effective read chunk is reduced for small
`max_buffer_bytes` caps so the chunk buffers always fit the budget.

## Parser semantics

The scanner is an incremental XML 1.0 reader with the same default
policy as `Document::parse`:

- UTF-8 input only (`Error::Encoding` otherwise, validated across chunk
  boundaries); a leading UTF-8 BOM is skipped.
- DOCTYPE is rejected (`Error::DoctypeForbidden`); external entities are
  never resolved.
- Predefined (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`) and numeric
  character references are expanded; undefined entities fail with
  `Error::UndefinedEntity`.
- XML 1.0 §2.11 line-end normalization, §3.3.3 literal attribute
  whitespace normalization, namespace resolution/validation (duplicate
  attributes, unbound prefixes, reserved `xml`/`xmlns` rules) and
  `max_depth` match the DOM `ReferenceEngine` parser.
- XML declaration parsing/validation and prolog/epilog comments and
  processing instructions follow the DOM parser; the declaration is
  validated and omitted from canonical output.

The resulting whole-document canonical bytes, canonical digest and
materialized records equal the DOM path's output on every fixture in
`tests/streaming_pipeline.rs`, across chunk sizes down to 1 byte.

Not supported (documented gaps): HTML, non-UTF-8 encodings, DTD internal
subsets/custom entities, XML 1.1, and recovery modes.

## Bounded-memory matrix

| Stage | Memory | Bounded by | Notes |
|---|---|---|---|
| scanner / `Pipeline::run` | bounded | `chunk_size` + `max_buffer_bytes` | one token (name, attribute, comment, CDATA, PI, entity reference) must fit the cap; text streams chunk by chunk |
| `C14nSink` / `DigestWriter` / `Pipeline::digest` | bounded | nesting depth, namespace scope, fixed output staging buffer, `max_buffer_bytes` | text and attribute escaping never buffer the document; a single document-level comment/PI and a single token are bounded by the cap |
| `RecordSink` / `Pipeline::materialize` | bounded (record-windowed) | open-element frames + coalesced text node <= `max_buffer_bytes` | a single text node, CDATA section, comment, PI or element attribute set larger than the cap fails with `BufferLimit` |
| `FilterSink` / `Pipeline::select_records` | bounded | same as the wrapped sink | selector state is O(pattern length); the forwarded events keep their original path/depth/scope |
| XML Signature verification | **not streaming** | — | requires the whole document/DOM; use the `signature` module on a `Document` |
| XSD validation | **not streaming** | — | validated documents need a DOM; drive it from a materialized `Document` |

`peak_buffered_bytes` is the high-water mark of the pipeline-owned
buffers: the UTF-8/read chunk buffers, token and attribute staging,
decoded text staging, open-element path/namespace frames, the sink's
own `buffered_bytes` (element frames plus the C14N output staging
buffer) and the current event's attribute/namespace allocation. It does
not include the caller's reader/writer buffers or allocator overhead.

Measured (debug test build, default config):

| input | stage | bytes in | peak buffered |
|---|---|---|---|
| generated catalog, 20k items | `digest` | 5,580,019 | 140,811 |
| generated catalog, 200k items | `digest` | 55,800,019 | 140,811 |
| generated catalog, 4k items | `materialize` | 1,116,019 | 132,921 |
| generated catalog, 36k items | `materialize` | 10,044,019 | 132,921 |
| generated catalog, 4k / 36k items | `select_records("//item")` | 1,116,019 / 10,044,019 | 132,850 |

The peak is independent of document size for the same element shape.

## Streaming selector subset

`Selector` is a documented streaming subset of XPath over element paths:

- optional leading `/` (anchored at the document element) or `//`
  (descendant anywhere); steps separated by `/` or `//`;
- each step is `*` (any element), `prefix:local` (lexical qualified-name
  match as written), or `local` (matches the local part of any prefixed
  or unprefixed element);
- predicates, axes, functions, attribute steps and namespace-URI
  resolution are rejected at parse time with `PipelineError::Selector`.
  Full XPath 1.0 evaluation requires a materialized document (`moxml::xpath`).

`FilterSink` forwards events for the **outermost** matched subtrees only
(a match nested inside an active match is covered by the outer one).
Forwarded `StartElement` events keep their original `path`, `depth` and
in-scope `scope`, so:

- `RecordSink` behind `FilterSink` resolves inherited namespaces and
  emits depths relative to each matched subtree's root — matching
  `Document::materialize_node` for the same element;
- `C14nSink` behind `FilterSink` renders inherited namespace bindings
  on each matched apex element — matching `c14n::canonicalize_node` per
  matched element (concatenated in document order).

## Benchmark harness and measured results

`examples/streaming_bench.rs` streams a procedurally generated XML
catalog (never materialized in memory) through `digest`, `canonicalize`,
`materialize` and `select_records`, reporting wall-clock throughput
(MB/s, 1 MB = 1_000_000 input bytes) and peak memory per stage.

```sh
# Default 100 MB target (release build, default pipeline config):
cargo run --release --example streaming_bench -- --size 100000000

# Bounded-memory assertion mode (25 MB fast path used in CI):
cargo run --example streaming_bench -- --size 25000000 --ci
```

Options: `--size <bytes>` (default 100,000,000), `--chunk-size <bytes>`
(default 65,536), `--max-buffer <bytes>` (default 1,048,576),
`--rss-ceiling <bytes>` (default 134,217,728), `--heap-ceiling <bytes>`
(default 33,554,432), `--ci`.

Protocol: each stage gets a fresh generator (`<catalog>` of items
`<item id="…"><name>record …</name><description>payload-…</description></item>`,
fixed-width zero-padded indexes so the generated bytes are already
canonical); the input is read directly from the generator's
`std::io::Read` implementation (generation cost is included in the
reported MB/s). `peak_buffered_bytes` is the pipeline's own high-water
mark from `PipelineStats`; `rss_peak_bytes` is
`getrusage(RUSAGE_SELF).ru_maxrss` (bytes on macOS, KiB × 1024 on
Linux; process lifetime high-water mark; omitted on non-Unix).
`heap_peak_delta_bytes` (tracked with a counting `#[global_allocator]`
only in `--ci` mode) is the Rust-heap high-water mark above the stage
baseline.

Measured 2026-12-30 on macOS 14.5 / Apple M1 Max, `rustc 1.98.0`
release profile, default pipeline config, 100,000,000-byte target
(99,999,964 generated bytes, 350,877 items):

| stage | seconds | throughput | peak_buffered_bytes | heap_peak_delta_bytes | rss_peak_bytes |
|---|---:|---:|---:|---:|---:|
| `digest` | 1.0806 | 92.5 MB/s | 140,811 | 141,866 | 2,539,520 |
| `canonicalize` | 0.7970 | 125.5 MB/s | 140,811 | 141,866 | 2,867,200 |
| `materialize` | 0.6677 | 149.8 MB/s | 132,925 | 133,886 | 3,948,544 |
| `select_records` (`//item`) | 0.7026 | 142.3 MB/s | 132,854 | 133,929 | 4,554,752 |

Memory is independent of the input size:

| input | stage | peak_buffered_bytes |
|---|---|---:|
| 5,580,019 bytes (20k items) | `digest` | 140,811 |
| 55,800,019 bytes (200k items) | `digest` | 140,811 |
| 1,116,019 / 10,044,019 bytes | `materialize` | 132,921 (both) |
| 1,116,019 / 10,044,019 bytes | `select_records` | 132,850 (both) |

CI runs the bounded-size fast path
(`cargo run --example streaming_bench -- --size 25000000 --ci` on
ubuntu-latest): it asserts `peak_buffered_bytes <= max_buffer_bytes`,
`heap_peak_delta_bytes <= 32 MiB`, `rss_peak_bytes <= 128 MiB`, the
exact byte/record counts for every stage (and the digest is a 64-char
hex string), printing the measured throughput; there are no timing
threshold assertions.

## Errors

`PipelineError` is one of `Xml(document::Error)`, `BufferLimit { limit,
requested }`, `Selector(String)` or `Io(std::io::Error)`. Parse errors
surface as `Error::Malformed { at, message }` (byte offset of the
problem), `Error::Encoding`, `Error::DoctypeForbidden`,
`Error::UndefinedEntity`, `Error::DepthLimit`, `Error::UnboundPrefix`,
`Error::DuplicateAttribute`, `Error::InvalidName` or
`Error::InvalidContent`.

## Example

```rust
use moxml::pipeline::{Pipeline, Selector};

let xml = br#"<catalog xmlns="urn:c"><item id="1">one</item><item id="2">two</item></catalog>"#;

// Streaming canonical digest: no document is materialized.
let (digest, stats) = Pipeline::new()
    .with_chunk_size(4096)
    .with_max_buffer_bytes(256 * 1024)
    .digest(&xml[..])?;
assert_eq!(stats.bytes_in, xml.len() as u64);

// Streaming records for matched subtrees.
let selector = Selector::parse("//item")?;
Pipeline::new().select_records(&xml[..], &selector, |record| {
    // post-order MaterializedRecord for each matched <item> subtree
    let _ = record;
})?;
# Ok::<(), moxml::pipeline::PipelineError>(())
```
