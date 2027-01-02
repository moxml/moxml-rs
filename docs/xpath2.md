# XPath 2.0 / 3.1 lane (`moxml::xpath2`)

Parity slice for `moxml/moxml-rs#130` and `moxml/moxml-rs#136`: the
Rust mirror of moxml-ruby's `Moxml::XPath2` lane over the libleptris
XPath 3.1 engine (libleptris 1.10.45 / leptris 1.10.48). XPath 1.0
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

let items = evaluate_sequence(&doc, "1 to 3", &Default::default())?;
assert_eq!(items, vec![
    XPath2Item::Number(1.0),
    XPath2Item::Number(2.0),
    XPath2Item::Number(3.0),
]);
```

- `evaluate(doc, expression, namespaces) -> Result<XPath2Result>`:
  ergonomic shape mirroring moxml-ruby's `XPath2.evaluate` — `Empty`
  (the empty sequence), `Item` (one item) or `Sequence` (two or more).
- `evaluate_sequence(doc, expression, namespaces) -> Result<Vec<XPath2Item>>`:
  always a sequence.
- `evaluate_from` / `evaluate_from_sequence`: explicit context node.
- `evaluate_with_variables` / `evaluate_with_options`: external
  variables (`XPathVariable::{Boolean, Number, String}`), context node,
  extension functions (`ExtensionFunctions`), language version and the
  injected clock/timezone.
- `evaluate_with_sequence_variables`: external sequence-valued
  variables (`HashMap<String, XPath2Sequence>`).
- `XPath2Options` builder: `with_context`, `with_variable`,
  `with_variables`, `with_sequence_variable`, `with_sequence_variables`,
  `with_functions`, `with_version`, `with_current_datetime` (plus
  `version()` / `current_datetime()` / `sequence_variables()` getters).
  Scalar and sequence bindings replace any earlier binding of the same
  name (later builder calls win; `with_variables` /
  `with_sequence_variables` remove same-name bindings from the other
  map).
- `XPath2SequenceItem` / `XPath2Sequence` (sequence-valued external
  variables, `leptris#2766`): one item per `LeptrisXPathSeq` builder
  entry — `String`, `TypedString { type_name, lexical }`,
  `TypedAtom(XPath2Atom)`, `Boolean`, `Integer(i64)`, `Number(f64)`,
  `Node(NodeId)`, `Raw(String)` engine carrier bytes, `Function(
  XPath2Function)` (bound through its retained carrier), and mapped
  `Map` / `Array` / `Sequence` values. The empty sequence is
  `XPath2Sequence::new()`. A top-level `Node` binds a real node
  reference (`leptris_xpath_seq_add_node`) into the source document; a
  node nested in a `Map`/`Array` value rides the engine's markup
  (element) / string-value (other nodes) encoding. Nested `Sequence`
  values inside map entries or array members use the engine's `\x05`
  framing; top-level `Sequence` items flatten. `Raw` rejects NULs and
  node pointer carriers (`\x03P<16 hex>`); function items pass via
  `Raw` or the mapped `Function` variant (`XPath2Function::raw_carrier()`).
  Builder/limit failures (NULs, carrier-marker strings, map-key
  delimiters, invalid names, foreign nodes, >128 nesting levels) return
  typed `Error::XPath` values with all C memory released.
- `XPath2CurrentDateTime` (injected evaluation clock):
  `utc(unix_seconds)`, `from_unix_seconds(unix_seconds,
  timezone_offset_minutes)`, `from_system_time(SystemTime, offset)`,
  `now(offset)`, `unix_seconds()`, `timezone_offset_minutes()`.
  `current-dateTime()`, `current-date()`, `current-time()` and
  `implicit-timezone()` read this instant/offset instead of the system
  clock.
- `XPath2Item`:
  - `Node(XPathNode)` — real element/text/comment/PI nodes and
    synthetic attribute/namespace nodes;
  - `String(String)`, `Number(f64)`, `Boolean(bool)`;
  - `Map(Vec<(String, XPath2Item)>)` and `Array(Vec<XPath2Item>)`;
  - `Sequence(Vec<XPath2Item>)` — a sequence-valued map entry or array
    member (including the empty sequence);
  - `TypedAtom(XPath2Atom)` — a typed atomic value (`xs:date`,
    `xs:dateTime`, `xs:time`, durations, the Gregorian family,
    `xs:QName`, hex/base64 binary);
  - `Function(XPath2Function)` — an XPath 3.0 function item.
  Helpers: `node()`, `node_id()`, `as_str()`, `as_number()`,
  `as_bool()`, `as_map()`, `as_array()`, `as_sequence()`,
  `as_function()`, `as_atom()`.
- `XPath2Function`: `kind()` (`XPath2FunctionKind::{Named, Inline,
  Partial, Builtin}`), `name()`, `arity()`, `params()`,
  `parameter_types()`, `return_type()`, `bound_positions()`,
  `bound_values()`, `raw_carrier()` (the engine function carrier, usable
  for sequence-variable bindings), `is_named()` / `is_inline()` /
  `is_partial()` / `is_builtin()` and `Display` (`name#arity` for named
  references, `function(params)` for inline functions).
- `XPath2Atom`: `kind()` (`XPath2AtomKind`), `type_name()`, `lexical()`
  / `as_str()`; `XPath2AtomKind::from_type_name("xs:date")` resolves
  engine type names.
- `XPath2Result`: `Empty`, `Item(XPath2Item)`,
  `Sequence(Vec<XPath2Item>)`; helpers `into_sequence()`, `len()`,
  `is_empty()`, `item()`.
- `XPathVersion::{V20, V30, V31}` (`parse`, `as_str`; default `V31`).
  `V20`/`V30` enforce the version-specific construct levels described
  below and map to the engine's `LEPTRIS_XPATH_20` / `LEPTRIS_XPATH_30` /
  `LEPTRIS_XPATH_31` selectors.
- Capability report: `moxml::capabilities()` reports `xpath2: true`.

Example: function items, typed atoms and an injected clock.

```rust
use moxml::document::Document;
use moxml::xpath2::{
    evaluate, evaluate_with_options, XPath2AtomKind, XPath2CurrentDateTime,
    XPath2Item, XPath2Options,
};

let doc = Document::parse(b"<r/>")?;
let item = evaluate(&doc, "upper-case#1", &Default::default())?;
let function = item.item().and_then(XPath2Item::as_function).unwrap();
assert_eq!(function.name(), Some("upper-case"));
assert_eq!(function.arity(), 1);

// Typed atoms survive at the top level and in sequences.
let item = evaluate(&doc, "xs:date('2020-03-15')", &Default::default())?;
let atom = item.item().and_then(XPath2Item::as_atom).unwrap();
assert_eq!(atom.kind(), XPath2AtomKind::Date);
assert_eq!(atom.type_name(), "xs:date");
assert_eq!(atom.lexical(), "2020-03-15");

// Injected clock/timezone (moxml-ruby's current_datetime:).
let options = XPath2Options::new().with_current_datetime(
    XPath2CurrentDateTime::from_unix_seconds(1_714_979_289, 120),
);
let now = evaluate_with_options(&doc, "current-dateTime()", &Default::default(), &options)?;
assert_eq!(now.item().and_then(XPath2Item::as_str), Some("2024-05-06T09:08:09+02:00"));
```

Example: sequence-valued external variables.

```rust
use moxml::document::Document;
use moxml::xpath2::{
    evaluate_with_options, XPath2Item, XPath2Options, XPath2Sequence, XPath2SequenceItem,
};

let doc = Document::parse(b"<r><a id=\"1\">one</a><a id=\"2\">two</a></r>")?;
let items = moxml::xpath2::evaluate_sequence(&doc, "//a", &Default::default())?;
let options = XPath2Options::new()
    .with_sequence_variable("nums", [XPath2SequenceItem::Integer(1), XPath2SequenceItem::Integer(2)])
    .with_sequence_variable("atoms", [
        XPath2SequenceItem::typed_atom(moxml::xpath2::XPath2AtomKind::Date, "2020-01-02"),
        XPath2SequenceItem::typed("xs:decimal", "2.5"),
    ])
    .with_sequence_variable("m", [XPath2SequenceItem::Map(vec![
        ("k".into(), XPath2SequenceItem::Sequence(vec![XPath2SequenceItem::Integer(3)])),
    ])])
    .with_sequence_variable("nodes", [
        XPath2SequenceItem::Node(items[0].node_id().unwrap()),
        XPath2SequenceItem::Node(items[1].node_id().unwrap()),
    ])
    .with_sequence_variable("empty", XPath2Sequence::new());

assert_eq!(
    evaluate_with_options(&doc, "sum($nums)", &Default::default(), &options)?,
    moxml::xpath2::XPath2Result::Item(XPath2Item::Number(3.0))
);
assert_eq!(
    evaluate_with_options(&doc, "string-join($m?k, ',')", &Default::default(), &options)?,
    moxml::xpath2::XPath2Result::Item(XPath2Item::String("3".into()))
);
assert_eq!(
    evaluate_with_options(&doc, "count($nodes)", &Default::default(), &options)?,
    moxml::xpath2::XPath2Result::Item(XPath2Item::Number(2.0))
);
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
extension functions, the URI functions (`base-uri()`,
`document-uri()`, `static-base-uri()`) resolved against the moxml
document's base URI, and the injected clock (`current-dateTime()`,
`current-date()`, `current-time()`, `implicit-timezone()`).

Tests: `tests/xpath2.rs` (including a mirror of moxml-ruby's
`spec/consistency/xpath2_spec.rb` feature rows, sequence-valued external
variable round-trips/replacement/error coverage, and engine
version-selector/4.0-template checks) and the decoder/version unit tests
in `src/xpath2.rs`.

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
| String template `` `...` `` (4.0) | 3.1 (full grammar) | `String templates require XPath 3.1 (4.0 string templates are rejected below the full grammar)` |

The gate tokenizes the expression, skipping string literals (including
doubled-quote escapes) and nested XPath comments, and distinguishes
sequence-type occurrence indicators (`?`, `*`, `+`) from lookups and
operators, predicates (`//a[1]`, `(1)[1]`) from square array
constructors, and path steps named after keywords (`//in[1]`,
`//map[1]`) from expressions. A single `let` clause and its bindings
stay available at 2.0 (matching the Ruby reference rows for `let`);
multiple mixed `for`/`let` clauses need 3.0. `V31` runs the full engine
grammar without gating.

The engine's versioned entry point (`leptris_xpath_eval_with_options`,
libleptris 1.10.45 / leptris 1.10.48) accepts the same language
selectors (`LEPTRIS_XPATH_10`, `LEPTRIS_XPATH_20`, `LEPTRIS_XPATH_30`,
`LEPTRIS_XPATH_31`; `leptris#2767`). The lane passes the selector for
the requested `XPathVersion` (`V20` → `LEPTRIS_XPATH_20`, `V30` →
`LEPTRIS_XPATH_30`, `V31` → `LEPTRIS_XPATH_31`) after its own lexical
scan; `V31` keeps the full grammar and XPath 1.0 continues to use
`leptris_xpath_eval` / `LEPTRIS_XPATH_10` unchanged. The engine gate is
lexical too and does not track sequence-type occurrences: it rejects
any `?` at `LEPTRIS_XPATH_20` (including a valid `xs:integer?`
occurrence). The lane records occurrence indicators inside sequence
types and evaluates such expressions under `LEPTRIS_XPATH_31` after
its scanner has accepted them and rejected every construct above the
requested level. Mixed FLWOR clauses are enforced by the lane scanner;
runtime `map:*`/`array:*` calls are not separately rejected by either
lexical gate (the remaining lexical boundary).
`V20`/`V30` reject 4.0 string templates (`\`...\``) both in the lane
scanner and in the engine gate; `V31` keeps the engine's full grammar.
`XPath2Options::with_current_datetime` and namespaces/variables are
passed through `leptris_xpath_eval_with_options`; `current_time` is
Unix seconds UTC and `tz_offset_minutes` is the offset east of UTC
(e.g. `120` = `+02:00`). The engine renders `current-date()` /
`current-time()` / `current-dateTime()` with the timezone suffix (`Z`
for UTC, `±HH:MM` otherwise).

## Value model and typed result decoding

libleptris 1.10.44+ exposes a typed result view
(`leptris_xpath_result_item_kind` / `_item_atomic_type` /
`_item_string` / `_item_raw`, `leptris_xpath_result_atomic_type` /
`_is_int` / `_int_value` / `_decimal_lex`) and function-item
introspection (`leptris_xpath_function_kind` / `_name` / `_arity` /
`_param_*` / `_return_type` / `_bound_*`). The lane reads every result
item through that view:

- **Atomic items** (single scalar results and top-level sequence
  members alike) keep their engine type:
  - `xs:boolean` → `XPath2Item::Boolean`;
  - `xs:integer`, `xs:decimal`, `xs:double`, `xs:float` →
    `XPath2Item::Number(f64)` (the engine's `int_value` / `decimal_lex`
    metadata is not surfaced as distinct public variants; the existing
    `Number` representation is preserved);
  - `xs:string`, `xs:untypedAtomic`, `xs:anyURI` →
    `XPath2Item::String`;
  - `xs:date`, `xs:dateTime`, `xs:time`, `xs:duration` /
    `xs:yearMonthDuration` / `xs:dayTimeDuration`, the Gregorian
    family, `xs:QName` (lexical name), `xs:hexBinary`,
    `xs:base64Binary` → `XPath2Item::TypedAtom` with the lexical form.
  A `QName` atom carries the lexical name (e.g. `x:y`), matching the
  engine's `item_string` accessor.
- **Maps and arrays** decode from `\x03MAP` / `\x03LST` carriers with
  `\x02key\x01value` entries and per-level `\x0E` escape/unescape for
  nested aggregates (`\x02` → `\x0E0`, `\x01` → `\x0E1`, `\x0E` →
  `\x0EE`). Typed map keys (numeric, boolean, temporal, QName, binary)
  carry the engine's `\x03<mark>` and decode to their atomized lexical
  string (`1` key → `"1"`, `true()` key → `"true"`).
- **Sequence-valued entries and array members** (`\x05` framing)
  decode into `XPath2Item::Sequence`: `\x05` alone is the empty
  sequence, otherwise each member is an envelope
  `\x0B<index>\x0C<escaped item>` whose item bytes use
  `\x1E`/`\x1F`/`\x1C`/`\x1D` for `\x02`/`\x01`/`\x0B`/`\x0C`. A
  single-item sequence is stored unmarked by the engine and collapses
  to that item; nested aggregates/function items inside a frame decode
  recursively.
- **Leaf markers** inside carriers: `N`/`D`/`O`/`F` decode to `Number`
  (including `INF`, `-INF`, `NaN`), `B` to `Boolean`, `U`
  (untypedAtomic) to `String`; `E`/`T`/`t`/`d`/`Y`/`J`/`K`/`Q`/`H`/
  `Z`/`X`/`W` decode to `TypedAtom` (`xs:date`, `xs:dateTime`,
  `xs:time`, `xs:duration`, the Gregorian family, `xs:QName`,
  `xs:hexBinary`, `xs:base64Binary`). The engine's `d` marker is shared
  across `xs:duration`/`xs:yearMonthDuration`/`xs:dayTimeDuration`, so
  the decoded kind is `Duration` with the lexical form preserved.
- **Function items** decode through the engine introspection API for
  top-level results (`\x03FR` named reference, `\x03FN` inline/`?`
  wrapper, `\x03FP` `fn:partial-apply`, `\x03FB` builtin closure):
  kind, name, arity, inline parameter names/types, return type and
  partial bound positions/values (`bound_values()` returns the bound
  argument lexical forms). A partial application of a named reference
  keeps the base function's name (`partial-apply(upper-case#1, ...)` →
  `name() == Some("upper-case")`, `arity() == 0`,
  `bound_positions() == [1]`, `bound_values() == ["ab"]`). Function
  items nested in sequences/maps/arrays fall back to the carrier
  decoder with the same public shape.

Document base URI: `Document::set_base_uri` / `ParseConfig::base_uri`
is copied onto the engine document for evaluation, so `base-uri()`
(with the `xml:base` chain), `document-uri()` and `static-base-uri()`
answer it (and answer `""` without one).

## Remaining engine boundary gaps

Sequence-valued external variables (`leptris#2766`) and the
2.0/3.0/3.1 engine grammar selectors (`leptris#2767`) are bound from
libleptris 1.10.45 / leptris 1.10.48. These deltas remain (tracked on
`moxml/moxml-rs#136` / `docs/xpath2.md`):

1. **Map leaf typed atoms**. Scalar map values stamp numeric/boolean
   markers, but string-class typed atoms (`xs:date`, `xs:QName`, ...)
   and `parse-json` numeric scalars are stored as bare lexical strings,
   so `map { 'd': xs:date('2020-01-02') }` decodes to `String` (the
   sequence-framed form `map { 'd': (xs:date('2020-01-02'),) }` keeps
   the typed marker). Map keys keep their typed markers in the engine
   and decode to lexical strings (the `Map` entry type is `String`, so
   the key's XSD type is not exposed separately). The engine also still
   does not escape keys containing `\x02`/`\x01`.
2. **Numeric subtype fidelity**. `xs:integer`/`xs:decimal`/
   `xs:double`/`xs:float` all map to `XPath2Item::Number(f64)` (the
   pre-existing public variant); exact integer/decimal lexical and
   `is_int` metadata are not surfaced as distinct variants.
3. **`implicit-timezone()` result type**. The injected clock controls
   its value (`PT0S`, `PT2H`, ...), but the engine returns it without
   an `atomic_type` marker, so it decodes as `XPath2Item::String`.
4. **Regex-backed functions on Windows**: the linked engine build on
   Windows omits its regex engine (`#686` family), so `matches`, `replace`
   and `tokenize` return a typed `Error::XPath("Regex functions unavailable
   in this platform build ...")` instead of a result; other XPath 2.0/3.1
   functions are unaffected.

## Cross-runtime notes

- moxml-ruby's `Moxml::XPath2` is a pure-Ruby reference engine with
  typed Ruby exports (Integer, Rational, Date, DateTime, Duration, QName,
  Map, ArrayValue, Function). This Rust lane uses the engine's XPath 3.1
  evaluator and matches its function-item metadata, top-level and
  sequence-member types, sequence-valued map/array entries, typed atoms,
  map keys, injected clock, sequence-valued external variables and
  version gates; numeric values collapse to
  `Number(f64)` and the remaining value-model items above are the engine
  boundary delta.
- `tests/xpath2.rs::ruby_reference_feature_rows_parity` mirrors the
  feature rows of `spec/consistency/xpath2_spec.rb`, pinning the same
  expressions and version levels. The array-subscript row uses
  `array:get([10, 20], 2)`: the engine applies the predicate in `$a[2]`
  as an XPath filter over the single array item (yielding the empty
  sequence), whereas `$a?2`, `$a(2)` and `array:get($a, 2)` select the
  member as the Ruby reference lane does.
- The cross-runtime feature matrix in `README.md` records the Rust
  XPath 2.0/3.1 lane; moxml-testsuite's separate capability matrix still
  carries a gap note saying `xpath2` is Ruby-only (`#897`), which is stale
  since `xpath2: true` and should be regenerated in that repository.
