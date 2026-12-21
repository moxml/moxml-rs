#![cfg(not(target_arch = "wasm32"))]

use moxml::json;
use moxml::toml;
use moxml::yaml;

#[test]
fn json_face_uses_yeptris() {
    let value = json::parse(r#"{"name":"Ada","n":1}"#).unwrap();
    let yeptris::Value::Mapping(map) = value else {
        panic!("expected mapping");
    };
    assert_eq!(
        map.get(&yeptris::Value::String("name".into())),
        Some(&yeptris::Value::String("Ada".into()))
    );
    assert_eq!(
        json::serialize(&yeptris::Value::Mapping(map)).unwrap(),
        "{\"name\":\"Ada\",\"n\":1}\n"
    );
}

#[test]
fn yaml_face_uses_yeptris() {
    let value = yaml::parse("name: Ada\nitems:\n  - one\n  - two\n").unwrap();
    let yeptris::Value::Mapping(map) = value else {
        panic!("expected mapping");
    };
    assert_eq!(
        map.get(&yeptris::Value::String("name".into())),
        Some(&yeptris::Value::String("Ada".into()))
    );
    let out = yaml::serialize(&yeptris::Value::Mapping(map)).unwrap();
    assert!(out.contains("name: Ada"));
    assert_eq!(
        yaml::parse_stream("---\na: 1\n---\na: 2\n").unwrap().len(),
        2
    );
}

#[test]
fn toml_face_uses_teptris() {
    let value = toml::parse("name = \"Ada\"\n[server]\nport = 8080\n").unwrap();
    assert_eq!(value.get("name").and_then(|v| v.as_str()), Some("Ada"));
    let out = toml::serialize(&value).unwrap();
    assert!(out.contains("name = 'Ada'"), "out={out:?}");
    assert!(out.contains("port = 8080"));
}

#[test]
fn engine_crates_are_reexported() {
    assert!(moxml::leptris::Document::parse(b"<r/>").is_ok());
    assert!(!moxml::yeptris::version().is_empty());
    assert!(!moxml::teptris::engine_version().is_empty());
}
