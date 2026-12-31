# Comparative XML parser benchmark

`bench/compare` is the reproducible cross-parser lane for the moxml-rs SOTA
2027 assurance work (moxml-rs#87). It parses deterministic generated XML
catalogs (50, 500 and 5,000 records; 6.5 KB / 65 KB / 650 KB) and reports
median/p99 wall-clock latency, peak allocation bytes (via a counting global
allocator), and allocation count for:

| Parser | Kind | Version |
| --- | --- | --- |
| `moxml` | DOM (arena) | path dependency `../..` |
| `quick-xml` | streaming tokenizer | `0.36` |
| `roxmltree` | DOM (read-only) | `0.21` |
| `rusty_xml` | DOM | `0.11.4` |
| `xmloxide` | DOM | `0.6.0` |
| `verilith-xml` | formally verified DOM | `0.1.0` |
| `libxml2` (`xmlReadMemory`/`xmlFreeDoc`) | DOM (C) | system library via `-lxml2` |

## Run

Linux needs `libxml2-dev`; macOS uses the system/Homebrew `libxml2`.

```sh
cargo run --release --manifest-path bench/compare/Cargo.toml
cargo run --release --manifest-path bench/compare/Cargo.toml -- --json
```

The CI `compare-bench` job runs the release build on Ubuntu and uploads the
JSON as `compare-bench-results`. Publish numbers with the commit, hardware,
Rust version and workload sizes; treat them as dated measurements, not a
universal ranking (quick-xml streams tokens and builds no tree, so its
latency/allocation profile is not DOM-comparable).

## Latest local measurement

See [RESULTS.md](RESULTS.md) for the measured table recorded on this change.
