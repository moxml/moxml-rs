# Comparative parse benchmark — results

Recorded 2027-01-02 on an Apple M5 Max (macOS 27.2, `rustc 1.95.0`) with:

```sh
CARGO_PROFILE_RELEASE_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo run --release --manifest-path bench/compare/Cargo.toml -- --json
```

Workloads: generated XML catalogs with 50, 500 and 5,000 `<record>`
elements (6.5 KB / 65 KB / 650 KB; 201 / 2,001 / 20,001 actual elements
including the nested record children). Latency is the median wall-clock
time over the bench's repetitions; peak allocation bytes and allocation
counts are measured by the bench's counting global allocator and are
deterministic. Wall-clock timings vary with host load; compare them as a
dated measurement rather than a universal ranking (quick-xml streams tokens
and builds no tree).

## moxml ReferenceEngine — before / after

Baseline: `origin/main` at `3c9147e` (moxml 0.1.34).
After: `perf/speed-memory-wave` (parse arena, provenance and
string-normalization optimizations).

| elements | metric | before | after | change |
| ---: | --- | ---: | ---: | ---: |
| 50 | median | 73.5 µs | 36.3 µs | −50.7% |
| 50 | peak alloc | 163.0 KiB | 86.7 KiB | −46.8% |
| 50 | allocs | 2,955 | 831 | −71.9% |
| 500 | median | 717.8 µs | 354.9 µs | −50.6% |
| 500 | peak alloc | 1,414.4 KiB | 850.2 KiB | −39.9% |
| 500 | allocs | 29,061 | 8,034 | −72.4% |
| 5000 | median | 8,369.5 µs | 3,552.5 µs | −57.6% |
| 5000 | peak alloc | 19,181.8 KiB | 8,548.9 KiB | −55.4% |
| 5000 | allocs | 290,069 | 80,038 | −72.4% |

Absolute after values: 50 elements = 36,250 ns / 88,784 B / 831 allocs;
500 = 354,875 ns / 870,649 B / 8,034 allocs; 5,000 = 3,552,458 ns /
8,754,039 B / 80,038 allocs.

### What changed

- `expand`, `append_text_content`, `expand_keep_text` and CDATA handling
  normalize line endings in place (and skip normalization entirely when no
  CR/LF/TAB is present) instead of allocating two temporary `String`s via
  chained `str::replace` calls per literal.
- The element/attribute raw name is borrowed from the input instead of
  cloned for every element and end tag; scope lookup no longer allocates a
  `String` per prefixed name; quoted literals are located without building
  a one-character `String`; text and attribute values are pre-sized to
  their source literal; ASCII name scanning and XML character validation
  use byte fast paths.
- `start_tag` reuses a parser-owned attribute staging buffer, resolves
  namespaces through a `&str`-keyed scope map, sizes attribute and span
  lists to the non-`xmlns` attribute count, and uses an allocation-free
  linear scan for duplicate detection on elements with up to 16 attributes
  (hash set above that, keeping dense start tags linear).
- Arena layout: parent links are filled during parsing and packed as
  `u32` slots (4 B/node); the rare large-attribute index moved out of
  `ElementData` into a document side map; element source spans live in a
  compact arena record (`Box<[Option<Range<usize>>]>`, packed end-tag
  range); `children` is an inline enum covering the common 0/1-child case
  without a heap allocation while keeping the 24-byte field footprint.
- Arena vectors are pre-sized from a cheap structural scan of the input
  (start tags and text runs) so node/parent/source storage rarely
  reallocates; `sync_parents` is no longer needed after a ReferenceEngine
  parse.

## Full after-run table

| elements | input bytes | parser | kind | median ms | p99 ms | peak alloc bytes | allocs |
| ---: | ---: | --- | --- | ---: | ---: | ---: | ---: |
| 50 | 6793 | moxml | DOM | 0.036 | 0.039 | 88784 | 831 |
| 50 | 6793 | roxmltree | DOM | 0.021 | 0.023 | 40856 | 163 |
| 50 | 6793 | libxml2 | DOM | 0.041 | 0.046 | 0 | 0 |
| 50 | 6793 | verilith-xml | verified DOM | 0.010 | 0.011 | 34048 | 7 |
| 50 | 6793 | quick-xml | streaming | 0.007 | 0.007 | 64 | 4 |
| 50 | 6793 | rusty_xml | DOM | 0.030 | 0.053 | 69651 | 469 |
| 50 | 6793 | xmloxide | DOM | 0.030 | 0.038 | 99362 | 1029 |
| 500 | 68690 | moxml | DOM | 0.355 | 0.361 | 870649 | 8034 |
| 500 | 68690 | roxmltree | DOM | 0.207 | 0.212 | 390056 | 1513 |
| 500 | 68690 | libxml2 | DOM | 0.329 | 0.335 | 0 | 0 |
| 500 | 68690 | verilith-xml | verified DOM | 0.093 | 0.095 | 343568 | 7 |
| 500 | 68690 | quick-xml | streaming | 0.063 | 0.064 | 64 | 4 |
| 500 | 68690 | rusty_xml | DOM | 0.258 | 0.267 | 687743 | 4522 |
| 500 | 68690 | xmloxide | DOM | 0.293 | 0.386 | 918640 | 10029 |
| 5000 | 701200 | moxml | DOM | 3.552 | 4.328 | 8754039 | 80038 |
| 5000 | 701200 | roxmltree | DOM | 2.013 | 2.067 | 3882056 | 15013 |
| 5000 | 701200 | libxml2 | DOM | 2.947 | 3.042 | 0 | 0 |
| 5000 | 701200 | verilith-xml | verified DOM | 0.963 | 0.983 | 3506128 | 7 |
| 5000 | 701200 | quick-xml | streaming | 0.632 | 0.642 | 64 | 4 |
| 5000 | 701200 | rusty_xml | DOM | 2.903 | 3.457 | 6852183 | 45025 |
| 5000 | 701200 | xmloxide | DOM | 3.061 | 3.217 | 9231644 | 100029 |

The ReferenceEngine `Document::parse` remains an owned-string DOM, so its
allocation count and peak memory are necessarily above read-only,
input-borrowing parsers (`roxmltree`, `verilith-xml`); compared with the
previous release it now sits between `roxmltree`/`libxml2` and the other
owned DOMs on latency and memory.
