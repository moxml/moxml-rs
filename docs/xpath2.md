# XPath 2.0 / 3.1 lane (`moxml::xpath2`)

Parity slice for `moxml/moxml-rs#130`: the Rust mirror of moxml-ruby's
`Moxml::XPath2` lane over the libleptris XPath 3.1 engine. XPath 1.0
remains the default lane of [`moxml::xpath`](crate::xpath).

## API

```rust
use moxml::document::Document;
use moxml::xpath2::{evaluate, evaluate_sequence, XPath2Item, XPath2Result};

let doc = Document::parse(b"<r><a id=\"1\">1</a><a id=\"2\">2</a></r>")?;

let result = evaluate(&doc, "for $a in //a return string($a/@id)", &Default::default())?;
assert_eq!(result, XPath2Result::Sequence(vec![
    XPath2Item::String("1".into()),
    XPath2Item::String("2".into()),
]));

let items = evaluate_sequence(&doc, "count(//a) + 1", &Default::default())?;
assert_eq!(items, vec![XPath2Item::Number(3.0)]);
```

- `evaluate(doc, expression, namespaces) -> Result<XPath2Result>`:
  ergonomic shape mirroring moxml-ruby's `XPath2.evaluate` — `Empty`
  (the empty sequence), `Item` (one item) or `Sequence` (two or more).
- `evaluate_sequence(doc, expression, namespaces) -> Result<Vec<XPath2Item>>`:
  always a sequence.
- `evaluate_from` / `evaluate_from_sequence`: explicit context node.
- `evaluate_with_variables` / `evaluate_with_options`: external
  variables (`XPathVariable::{Boolean, Number, String}`), context node,
  extension functions (`ExtensionFunctions`) and language version.
- `XPath2Options` builder: `with_context`, `with_variable`,
  `with_variables`, `with_functions`, `with_version`.
- `XPath2Item`: `Node(XPathNode)` (real element/text/comment/PI nodes
  and synthetic attribute/namespace nodes), `String`, `Number`,
  `Boolean`, `Map(Vec<(String, XPath2Item)>)`, `Array(Vec<XPath2Item>)`.
  Helpers: `node()`, `node_id()`, `as_str()`, `as_number()`, `as_bool()`.
- `XPath2Result`: `Empty`, `Item(XPath2Item)`,
  `Sequence(Vec<XPath2Item>)`; helpers `into_sequence()`, `len()`,
  `is_empty()`, `item()`.
- `XPathVersion::{V20, V30, V31}` (`parse`, `as_str`; default `V31`).
- Capability report: `moxml::capabilities()` now reports `xpath2: true`.

## Supported subset (engine-evaluated)

The engine evaluates the XPath 3.1 grammar, covering the XPath 2.0/3.1
constructs moxml-ruby's reference lane serves: sequences and range `to`,
FLWOR (`for`/`let`, positional `at`), quantified and conditional
expressions, value/general/node comparisons, arithmetic and numeric
promotion, sequence types and `xs:*` constructors, the 2.0 function
library (`string-join`, `matches`/`replace`/`tokenize`, `upper-case`,
`distinct-values`, `deep-equal`, date/duration accessors, …), inline
functions and higher-order functions, the map/array/JSON subset
(`map { ... }`, `array { ... }`, lookup `?`, `parse-json`), arrow `=>`
and simple map `!`, namespaces, and extension functions.

Tests: `tests/xpath2.rs`.

## Value-model limits at the engine boundary

The libleptris public result API classifies results as
nodeset/boolean/number/string and encodes XPath 2.0 sequences as
synthetic text members. This lane exposes the engine faithfully and
documents the remaining boundary gaps (tracked on moxml/moxml-rs#130):

- **Sequence member types**: a sequence of atomic items loses its
  per-member type at the engine accessor (the type marker is stripped),
  so members surface as `XPath2Item::String` (their lexical value).
  Single atomic results keep their type (`Boolean`, `Number`, `String`).
- **Maps and arrays**: decoded from the engine's aggregate carriers
  (`\x03MAP` / `\x03LST`, with `\x02key\x01value` entries and one-level
  `\x0E` escape/unescape for nested aggregates) into structured
  `XPath2Item::Map` / `XPath2Item::Array`. Leaf values inside carriers
  are strings (typed markers decode when present inside
  sequence-valued entries); sequence-valued map entries (the engine's
  `\x05` framing) are not decoded and surface as strings.
- **Function items** (`fn:name#arity`): the engine classifies them as
  `LEPTRIS_XPATH_FUNCTION`, which the base `xpath` reader does not map
  yet; they return `Error::XPath` until a typed-result accessor lands
  upstream.
- **Version-specific rejection**: `V20`/`V30`/`V31` select the lane but
  the engine evaluates the full 3.1 grammar for all three; rejection of
  constructs newer than the requested version needs an engine API.
- **Typed date/time/duration/QName atoms and `current_datetime`
  injection**: the engine returns typed constructors (`xs:date`,
  `xs:duration`, …) as strings at the boundary and always reads the
  system clock; typed atom accessors and an injected clock need the same
  upstream result API.
- **Sequence-valued external variables** (`variables: { "x" => [1, 2] }`
  in Ruby): the engine variable set exposes boolean/number/string only.
- **Regex-backed functions on Windows**: the linked engine build on
  Windows omits its regex engine (`#686` family), so `matches`, `replace`
  and `tokenize` return a typed `Error::XPath("Regex functions unavailable
  in this platform build ...")` instead of a result; other XPath 2.0/3.1
  functions are unaffected.

## Cross-runtime notes

- moxml-ruby's `Moxml::XPath2` is a pure-Ruby reference engine with
  typed Ruby exports (Integer, Rational, Date, DateTime, Duration, QName,
  Map, ArrayValue). This Rust lane uses the engine's XPath 3.1 evaluator
  and matches the expression coverage; the value-model items above are
  the remaining parity delta.
- moxml-testsuite's capability matrix currently carries a gap note saying
  `xpath2` is Ruby-only (`#897`); with this lane reporting `true` that
  note is stale and the matrix should be regenerated.
