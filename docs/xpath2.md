# XPath 2.0 / 3.1 lane (`moxml::xpath2`)

Parity slice for `moxml/moxml-rs#130` and `moxml/moxml-rs#136`: the
Rust mirror of moxml-ruby's `Moxml::XPath2` lane over the libleptris
XPath 3.1 engine. XPath 1.0 remains the default lane of
[`moxml::xpath`](crate::xpath).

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
- `XPath2Item`:
  - `Node(XPathNode)` — real element/text/comment/PI nodes and
    synthetic attribute/namespace nodes;
  - `String(String)`, `Number(f64)`, `Boolean(bool)`;
  - `Map(Vec<(String, XPath2Item)>)` and `Array(Vec<XPath2Item>)`;
  - `Sequence(Vec<XPath2Item>)` — a sequence-valued map entry or array
    member (including the empty sequence);
  - `TypedAtom(XPath2Atom)` — a typed atomic value whose engine marker
    survived inside a carrier;
  - `Function(XPath2Function)` — an XPath 3.0 function item.
  Helpers: `node()`, `node_id()`, `as_str()`, `as_number()`,
  `as_bool()`, `as_map()`, `as_array()`, `as_sequence()`,
  `as_function()`, `as_atom()`.
- `XPath2Function`: `kind()` (`XPath2FunctionKind::{Named, Inline,
  Partial, Builtin}`), `name()`, `arity()`, `params()`,
  `parameter_types()`, `return_type()`, `bound_positions()`,
  `is_named()` / `is_inline()` / `is_partial()` / `is_builtin()` and
  `Display` (`name#arity` for named references, `function(params)` for
  inline functions).
- `XPath2Atom`: `kind()` (`XPath2AtomKind`), `type_name()`, `lexical()`
  / `as_str()`.
- `XPath2Result`: `Empty`, `Item(XPath2Item)`,
  `Sequence(Vec<XPath2Item>)`; helpers `into_sequence()`, `len()`,
  `is_empty()`, `item()`.
- `XPathVersion::{V20, V30, V31}` (`parse`, `as_str`; default `V31`).
  `V20`/`V30` enforce the version-specific construct levels described
  below.
- Capability report: `moxml::capabilities()` reports `xpath2: true`.

Example: function items and a typed sequence entry.

```rust
use moxml::document::Document;
use moxml::xpath2::{evaluate, XPath2Item};

let doc = Document::parse(b"<r/>")?;
let item = evaluate(&doc, "upper-case#1", &Default::default())?;
let function = item.item().and_then(XPath2Item::as_function).unwrap();
assert_eq!(function.name(), Some("upper-case"));
assert_eq!(function.arity(), 1);

let item = evaluate(&doc, "map { 'xs': (xs:date('2020-03-15'), 1) }", &Default::default())?;
let entries = item.item().and_then(XPath2Item::as_map).unwrap();
let members = entries[0].1.as_sequence().unwrap();
assert_eq!(members[0].as_atom().unwrap().type_name(), "xs:date");
assert_eq!(members[0].as_atom().unwrap().lexical(), "2020-03-15");
assert_eq!(members[1], XPath2Item::Number(1.0));
```

## Supported subset (engine-evaluated)

The engine evaluates the XPath 3.1 grammar, covering the XPath 2.0/3.1
constructs moxml-ruby's reference lane serves: sequences and range `to`,
FLWOR (`for`/`let`, positional `at`), quantified and conditional
expressions, value/general/node comparisons, arithmetic and numeric
promotion, sequence types and `xs:*` constructors, the 2.0 function
library (`string-join`, `matches`/`replace`/`tokenize`, `upper-case`,
`distinct-values`, `deep-equal`, date/duration accessors, …), inline
functions and higher-order functions, function references, the
map/array/JSON subset (`map { ... }`, `array { ... }`, `[ ... ]`,
lookup `?`, `parse-json`), arrow `=>` and simple map `!`, namespaces,
and extension functions.

Tests: `tests/xpath2.rs` (including a mirror of moxml-ruby's
`spec/consistency/xpath2_spec.rb` feature rows) and the decoder/version
unit tests in `src/xpath2.rs`.

## Version enforcement

The lane enforces the same construct levels as moxml-ruby's reference
parser before evaluation (`XPath2Options::with_version`):

| Construct | Minimum version | Error |
|---|---|---|
| Inline function `function(...)` / `fn(...)` / `fn { ... }` | 3.0 | `Inline functions require XPath 3.0` |
| Simple map `!` | 3.0 | `The simple map operator requires XPath 3.0` |
| String concatenation `\|\|` | 3.0 | `The '||' operator requires XPath 3.0` |
| Dynamic function call `expr(args)` (postfix `(` on a non-name) | 3.0 | `Dynamic function calls require XPath 3.0` |
| Named function reference `name#arity` | 3.0 | `Named function references require XPath 3.0` |
| Mixed FLWOR clauses (`for`/`let` clauses at one nesting level) | 3.0 | `Mixed FLWOR clauses require XPath 3.0` |
| Map constructor `map { ... }` | 3.1 | `Map constructors require XPath 3.1` |
| Array constructor `array { ... }` | 3.1 | `Array constructors require XPath 3.1` |
| Square array constructor `[ ... ]` | 3.1 | `Square array constructors require XPath 3.1` |
| Lookup `?` (postfix or unary) | 3.1 | `Lookup expressions require XPath 3.1` |
| Arrow `=>` | 3.1 | `The arrow operator requires XPath 3.1` |

The gate tokenizes the expression, skipping string literals (including
doubled-quote escapes) and nested XPath comments, and distinguishes
sequence-type occurrence indicators (`?`, `*`, `+`) from lookups and
operators, predicates (`//a[1]`, `(1)[1]`) from square array
constructors, and path steps named after keywords (`//in[1]`,
`//map[1]`) from expressions. A single `let` clause and its bindings
stay available at 2.0 (matching the Ruby reference rows for `let`);
multiple mixed `for`/`let` clauses need 3.0. `V31` runs the full engine
grammar without gating.

## Value model and carrier decoding

The engine's public result API classifies results as
nodeset / boolean / number / string / function item and carries XPath
2.0/3.1 values in synthetic text members and aggregate/function
carriers:

- **Single atomic results** keep their type (`Boolean`, `Number`,
  `String`); `xs:integer`, `xs:decimal`, `xs:double` and `xs:float`
  all surface as `Number` (the engine's `is_int` / decimal lexical
  metadata is not exposed).
- **Top-level sequence members** lose their per-member type at the
  public engine accessor (the type marker is stripped by
  `leptris_xpath_result_node_value`), so members surface as
  `XPath2Item::String` (their lexical value). This includes lookups
  over a sequence-valued map entry (`map { 'a': (1, 2) }?a`).
- **Maps and arrays** decode from `\x03MAP` / `\x03LST` carriers with
  `\x02key\x01value` entries and per-level `\x0E` escape/unescape for
  nested aggregates (`\x02` → `\x0E0`, `\x01` → `\x0E1`, `\x0E` →
  `\x0EE`).
  - **Sequence-valued entries and array members** (`\x05` framing)
    decode into `XPath2Item::Sequence`: `\x05` alone is the empty
    sequence, otherwise each member is an envelope
    `\x0B<index>\x0C<escaped item>` whose item bytes use
    `\x1E`/`\x1F`/`\x1C`/`\x1D` for `\x02`/`\x01`/`\x0B`/`\x0C`. A
    single-item sequence is stored unmarked by the engine and collapses
    to that item; nested aggregates/function items inside a frame decode
    recursively.
  - **Leaf markers** inside carriers: `N`/`D`/`O`/`F` decode to
    `Number` (including `INF`, `-INF`, `NaN`), `B` to `Boolean`,
    `U` (untypedAtomic) to `String`; `E`/`T`/`t`/`d`/`Y`/`J`/`K`/`Q`/
    `H`/`Z`/`X`/`W` decode to `TypedAtom` (`xs:date`, `xs:dateTime`,
    `xs:time`, `xs:duration`, the Gregorian family, `xs:QName`,
    `xs:hexBinary`, `xs:base64Binary`). The engine's `d` marker is
    shared across `xs:duration`/`xs:yearMonthDuration`/
    `xs:dayTimeDuration`, so the decoded kind is `Duration` with the
    lexical form preserved.
  - Unmarked leaf values remain `String`; map keys remain the engine's
    atomized lexical strings.
- **Function items** decode from `LEPTRIS_XPATH_FUNCTION` results
  (`\x03FN` inline, `\x03FR` named reference, `\x03FP`
  `fn:partial-apply`, `\x03FB` builtin) and from the same carriers
  nested in sequences, maps and arrays:
  - `FR` parses `name#arity` into `XPath2FunctionKind::Named`;
  - `FN` parses the parameter list (`\x01`-separated names with
    optional `\x0B<sequence type>`, `\x0D` return type) into
    `Inline`; all-`%n` placeholder parameters (the engine's
    `contains(?, 'x')` wrapper) classify as `Partial`;
  - `FP` unpacks the base carrier and bound positions into
    `Partial` with `bound_positions()` and the remaining arity;
  - `FB` exposes the builtin closure arity.
  The engine strips the `\x03F` prefix of `FP`/`FB` in
  `node_value`; the lane restores it for `LEPTRIS_XPATH_FUNCTION`
  results.

## Remaining engine boundary gaps

These deltas need libleptris changes (tracked on `moxml/moxml-rs#136`);
the public C API of the bundled engine (`libleptris` 1.10.40 in
leptris 1.10.43, and the upstream engine `main`) has not gained typed
result, sequence-variable or clock entry points:

1. **Typed result API (sequence member types and typed atoms)**. The
   internal `struct leptris_xpath_result` carries `atomic_type`,
   `is_int`, `int_value` and `decimal_lex`, and synthetic sequence
   members carry `\x03` type markers; the public API only exposes
   `leptris_xpath_result_type` (nodeset/boolean/number/string/function),
   `count`, `node_kind/name/value/owner`, `boolean/number/string` and
   `node_value`, which strips the marker and returns lexical text only.
   Needed: a public typed view, e.g.
   `leptris_xpath_result_atomic_type(result)` for single results plus
   `leptris_xpath_result_item_count(result)` /
   `leptris_xpath_result_item_kind` / `leptris_xpath_result_item_atomic_type`
   (or a raw item accessor that does not strip markers). This would
   surface single `xs:date`/`xs:dateTime`/`xs:time`/`xs:duration`/
   `xs:QName` atoms, integer/decimal distinction, and top-level
   sequence member types as moxml-ruby's exports do.
2. **Map/array carrier typing**.
   - `xpath_map_encode_value` stamps atomic markers only for
     `XPATH_RESULT_NUMBER`; scalar boolean and typed string atoms
     (`xs:date`, `xs:dateTime`, `xs:duration`, `xs:QName`, …) store
     the bare lexical string, so a single map leaf
     (`map { 'd': xs:date('2020-01-02') }`, `map { 'b': false() }`)
     is indistinguishable from a string.
   - `map_entries_push` stores map keys as bare lexical strings with no
     atomic marker, so numeric/boolean/date keys lose their type.
   - The `'d'` marker is shared by all three duration types; distinct
     markers (or an atomic-type side table) are needed to distinguish
     `xs:duration` / `xs:yearMonthDuration` / `xs:dayTimeDuration`.
   - `xpath_carrier_is_fn` recognizes `\x03FB` (builtin closure) but
     `leptris_xpath_result_type` classifies only `FN`/`FR`/`FP` as
     `LEPTRIS_XPATH_FUNCTION`; a top-level builtin closure reports
     `LEPTRIS_XPATH_NODESET` with the `\x03F` prefix stripped by
     `node_value`. Classification and a raw carrier accessor are
     needed.
   - Map keys are not escaped in `xpath_agg_encode` (a key containing
     `\x02`/`\x01` breaks the entry scan), and the sequence-item
     escapes (`\x1E`–`\x1D`) are not bijective for literal occurrences
     of those bytes.
3. **Versioned grammar**. `leptris_xpath_eval_versioned` accepts only
   `LEPTRIS_XPATH_10` (strict 1.0) and `LEPTRIS_XPATH_31` (full 3.1);
   there are no `LEPTRIS_XPATH_20` / `LEPTRIS_XPATH_30` modes. The lane
   gates 2.0/3.0/3.1 lexically as described above; an engine grammar
   level would cover constructs the scanner cannot resolve semantically
   (e.g. function namespaces such as `map:*`/`array:*` and JSON
   functions, which the Ruby reference parser also defers to runtime).
4. **Sequence-valued external variables**. The engine variable set
   exposes `leptris_xpath_variable_set_boolean/number/string` only; it
   needs sequence/item setters (nodes, atomic types, maps, arrays) to
   accept Ruby-style `variables: { "x" => [1, 2] }`.
5. **Injected evaluation clock**. XPath evaluation has no
   `current-dateTime` / `current-date` / `current-time` or implicit
   timezone injection; the engine reads the system clock. An evaluation
   options/clock entry point is needed for moxml-ruby's
   `current_datetime:` option.
6. **Regex-backed functions on Windows**: the linked engine build on
   Windows omits its regex engine (`#686` family), so `matches`, `replace`
   and `tokenize` return a typed `Error::XPath("Regex functions unavailable
   in this platform build ...")` instead of a result; other XPath 2.0/3.1
   functions are unaffected.

## Cross-runtime notes

- moxml-ruby's `Moxml::XPath2` is a pure-Ruby reference engine with
  typed Ruby exports (Integer, Rational, Date, DateTime, Duration, QName,
  Map, ArrayValue, Function). This Rust lane uses the engine's XPath 3.1
  evaluator and now matches its function-item metadata, sequence-valued
  map/array entries, carrier typed markers and version gates; the
  remaining value-model items above are the engine boundary delta.
- `tests/xpath2.rs::ruby_reference_feature_rows_parity` mirrors the
  feature rows of `spec/consistency/xpath2_spec.rb`, pinning the same
  expressions and version levels (with the documented string boundary
  where the engine erases a top-level sequence member's type). The
  array-subscript row uses `array:get([10, 20], 2)`: the engine applies
  the predicate in `$a[2]` as an XPath filter over the single array
  item (yielding the empty sequence), whereas `$a?2`, `$a(2)` and
  `array:get($a, 2)` select the member as the Ruby reference lane does.
- The cross-runtime feature matrix in `README.md` now records the Rust
  XPath 2.0/3.1 lane; moxml-testsuite's separate capability matrix still
  carries a gap note saying `xpath2` is Ruby-only (`#897`), which is stale
  since `xpath2: true` and should be regenerated in that repository.
