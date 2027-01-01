//! CBOR face (moxml-rs#108): deterministic encoding (RFC 8949 §4.2),
//! strict decode profile, indefinite-length handling, semantic tags,
//! diagnostic notation and error positions.

#![cfg(not(target_arch = "wasm32"))]

use moxml::cbor::{self, CborErrorKind, DecodeOptions, EncodeOptions};
use yeptris::{Mapping, Number, Tagged, Value};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn from_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn mapping(entries: Vec<(Value, Value)>) -> Value {
    Value::Mapping(Mapping(entries))
}

#[test]
fn deterministic_encoding_matches_rfc8949_core_vectors() {
    // RFC 8949 §4.2.1 example: {"a": 1, "b": [2, 3]}.
    let value = mapping(vec![
        (Value::String("a".into()), Value::Number(Number::I64(1))),
        (
            Value::String("b".into()),
            Value::Sequence(vec![
                Value::Number(Number::I64(2)),
                Value::Number(Number::I64(3)),
            ]),
        ),
    ]);
    let encoded = cbor::encode(&value).unwrap();
    assert_eq!(hex(&encoded), "a26161016162820203");
    // The canonical form decodes back to the same value.
    assert_eq!(cbor::decode(&encoded).unwrap(), value);

    // Insertion order is kept when canonical mode is off.
    let ordered = mapping(vec![
        (Value::String("b".into()), Value::Number(Number::I64(1))),
        (Value::String("a".into()), Value::Number(Number::I64(2))),
    ]);
    let encoded = cbor::encode_with(&ordered, &EncodeOptions::new().canonical(false)).unwrap();
    assert_eq!(hex(&encoded), "a2616201616102");

    // Shortest-form integers: 23 -> 17, 24 -> 1818, 1000 -> 1903e8, -1 -> 20.
    for (number, expected) in [
        (23i64, "17"),
        (24, "1818"),
        (1000, "1903e8"),
        (-1, "20"),
        (-1000, "3903e7"),
    ] {
        let encoded = cbor::encode(&Value::Number(Number::I64(number))).unwrap();
        assert_eq!(hex(&encoded), expected, "number {number}");
    }

    // Preferred float widths (RFC 8949 §4.2.2): half, single or double.
    for (number, expected) in [
        (1.0f64, "f93c00"),
        (1.5, "f93e00"),
        (0.1, "fb3fb999999999999a"),
        (1.0e300, "fb7e37e43c8800759c"),
        (f64::INFINITY, "f97c00"),
        (f64::NAN, "f97e00"),
        (-0.0, "f98000"),
    ] {
        let encoded = cbor::encode(&Value::Number(Number::F64(number)))
            .unwrap_or_else(|error| panic!("encode float {number}: {error:?}"));
        assert_eq!(hex(&encoded), expected, "float {number}");
    }

    // Repeated encodes are byte-identical.
    let again = cbor::encode(&value).unwrap();
    assert_eq!(again, cbor::encode(&value).unwrap());
}

#[test]
fn semantic_tags_round_trip() {
    let tagged = Value::Tagged(Box::new(Tagged {
        tag: "1".into(),
        value: Value::Number(Number::I64(1363896240)),
    }));
    let encoded = cbor::encode(&tagged).unwrap();
    assert_eq!(hex(&encoded), "c11a514b67b0");
    assert_eq!(cbor::decode(&encoded).unwrap(), tagged);

    // Nested tag chain (outermost first): tag 2 (bignum) over a byte
    // string is a tag + text scalar in the value model.
    let bignum_bytes = from_hex("c249010000000000000000");
    let decoded = cbor::decode(&bignum_bytes).unwrap();
    let Value::Tagged(inner) = &decoded else {
        panic!("expected a tagged value, got {decoded:?}");
    };
    assert_eq!(inner.tag, "2");
    // Byte and text strings share one DOM representation, so the byte
    // string re-encodes as a text string (major type 3) under the same
    // tag: the decoded DOM tree is preserved.
    let reencoded = cbor::encode(&decoded).unwrap();
    assert_eq!(hex(&reencoded), "c269010000000000000000");
    assert_eq!(cbor::decode(&reencoded).unwrap(), decoded);
}

#[test]
fn strict_decode_rejects_non_minimal_lengths_and_non_text_keys() {
    // 23 encoded with the one-byte argument form: 0x18 0x17 (non-minimal).
    let non_minimal = [0x18, 0x17];
    assert_eq!(
        cbor::decode(&non_minimal).unwrap(),
        Value::Number(Number::I64(23))
    );
    let error = cbor::decode_with(&non_minimal, &DecodeOptions::new().strict(true)).unwrap_err();
    assert_eq!(error.kind, CborErrorKind::Parse);
    assert!(error.offset.is_some(), "message: {}", error.message);

    // A map keyed by an integer: {1: 2} = a1 01 02.
    let int_key = [0xa1, 0x01, 0x02];
    assert!(cbor::decode(&int_key).is_ok());
    let error = cbor::decode_with(&int_key, &DecodeOptions::new().strict(true)).unwrap_err();
    assert_eq!(error.kind, CborErrorKind::Parse);

    // Minimal definite encodings pass the strict profile.
    let canonical = mapping(vec![
        (Value::String("a".into()), Value::Number(Number::I64(1))),
        (
            Value::String("b".into()),
            Value::Sequence(vec![
                Value::Number(Number::I64(2)),
                Value::Number(Number::I64(3)),
            ]),
        ),
    ]);
    let bytes = cbor::encode(&canonical).unwrap();
    let strict = DecodeOptions::new().strict(true);
    assert_eq!(cbor::decode_with(&bytes, &strict).unwrap(), canonical);
}

#[test]
fn indefinite_lengths_decode_and_encode_definite() {
    // Indefinite array: 9f 01 02 ff -> [1, 2].
    let indefinite_array = from_hex("9f0102ff");
    let value = cbor::decode(&indefinite_array).unwrap();
    assert_eq!(
        value,
        Value::Sequence(vec![
            Value::Number(Number::I64(1)),
            Value::Number(Number::I64(2)),
        ])
    );
    assert_eq!(hex(&cbor::encode(&value).unwrap()), "820102");

    // Indefinite text string chunks: "hi" + "!" -> "hi!".
    let indefinite_text = from_hex("7f6268696121ff");
    let value = cbor::decode(&indefinite_text).unwrap();
    assert_eq!(value, Value::String("hi!".into()));
    assert_eq!(hex(&cbor::encode(&value).unwrap()), "63686921");

    // Indefinite map: {_ "a": 1} -> {a: 1}.
    let indefinite_map = from_hex("bf616101ff");
    let value = cbor::decode(&indefinite_map).unwrap();
    assert_eq!(
        value,
        mapping(vec![(
            Value::String("a".into()),
            Value::Number(Number::I64(1))
        )])
    );
    assert_eq!(hex(&cbor::encode(&value).unwrap()), "a1616101");
}

#[test]
fn decode_errors_carry_kind_and_byte_offset() {
    // Truncated array: [1, ?] -> 82 01.
    let error = cbor::decode(&from_hex("8201")).unwrap_err();
    assert_eq!(error.kind, CborErrorKind::Parse);
    assert!(error.offset.is_some(), "message: {}", error.message);
    assert!(error.to_string().contains("byte"));

    // Trailing bytes after one item.
    let error = cbor::decode(&from_hex("0102")).unwrap_err();
    assert_eq!(error.kind, CborErrorKind::Parse);

    // Ill-formed UTF-8 in a text string: 61 ff.
    let error = cbor::decode(&from_hex("61ff")).unwrap_err();
    assert_eq!(error.kind, CborErrorKind::Encoding);
    assert!(error.offset.is_some());
}

#[test]
fn diagnostic_notation_renders_and_parses() {
    let bytes = cbor::encode(&mapping(vec![
        (Value::String("a".into()), Value::Number(Number::I64(1))),
        (
            Value::String("b".into()),
            Value::Sequence(vec![
                Value::Number(Number::I64(2)),
                Value::Number(Number::I64(3)),
            ]),
        ),
    ]))
    .unwrap();
    let text = cbor::diagnostic(&bytes).unwrap();
    assert_eq!(text, "{\"a\": 1, \"b\": [2, 3]}");
    let parsed = cbor::from_diagnostic(&text).unwrap();
    assert_eq!(parsed, bytes);

    // ASCII-only mode escapes non-ASCII code points.
    let text =
        cbor::diagnostic_with(&cbor::encode(&Value::String("é".into())).unwrap(), true).unwrap();
    assert_eq!(text, "\"\\u00e9\"");
    let text = cbor::diagnostic(&cbor::encode(&Value::String("é".into())).unwrap()).unwrap();
    assert_eq!(text, "\"é\"");

    // Malformed CBOR reports a parse error with a byte offset.
    let error = cbor::diagnostic(&from_hex("ff")).unwrap_err();
    assert_eq!(error.kind, CborErrorKind::Parse);
}

#[test]
fn encode_rejects_unrepresentable_values_with_structured_errors() {
    // A non-decimal YAML tag is not a CBOR tag chain.
    let bad = Value::Tagged(Box::new(Tagged {
        tag: "!foo".into(),
        value: Value::String("bar".into()),
    }));
    let error = cbor::encode(&bad).unwrap_err();
    assert_eq!(error.kind, CborErrorKind::Unsupported);
}
