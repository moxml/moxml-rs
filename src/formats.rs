//! The engine-family interface (issue #46): moxml-rs is the full Rust
//! interface for leptris-rs (XML/HTML), yeptris-rs (YAML/JSON) and
//! teptris-rs (TOML). The engine crates are re-exported here intact,
//! with format faces that delegate directly to them.

/// Direct access to the underlying engine crates.
pub mod engines {
    pub use leptris;
    pub use teptris;
    pub use yeptris;
}

/// JSON over `yeptris::json`.
pub mod json {
    pub use yeptris::json::{SerializeOptions, Spacing};
    pub use yeptris::{Result, Value};

    pub fn parse(input: &str) -> Result<Value> {
        yeptris::json::parse(input)
    }

    pub fn serialize(value: &Value) -> Result<String> {
        yeptris::json::serialize(value)
    }

    pub fn serialize_with(value: &Value, options: &SerializeOptions) -> Result<String> {
        yeptris::json::serialize_with(value, options)
    }
}

/// YAML 1.2 over `yeptris`.
pub mod yaml {
    pub use yeptris::{
        Document, EmitOptions, Error, ErrorKind, LineWidth, Mapping, Node, NodeKind, Number,
        Result, Style, Tagged, Value,
    };

    pub fn parse(input: &str) -> Result<Value> {
        let doc = Document::parse(input.as_bytes())?;
        Value::from_document(&doc)
    }

    pub fn parse_stream(input: &str) -> Result<Vec<Value>> {
        yeptris::parse_stream(input.as_bytes())
    }

    pub fn serialize(value: &Value) -> Result<String> {
        yeptris::to_string(value)
    }

    pub fn document(input: &[u8]) -> Result<Document<'_>> {
        Document::parse(input)
    }
}

/// TOML 1.1 over `teptris`.
pub mod toml {
    use std::fmt;

    pub use teptris::{
        Datetime, DatetimeKind, Document, Error as EngineError, ParseError, Table, Value,
    };

    #[derive(Debug)]
    pub enum Error {
        Parse(ParseError),
        Engine(EngineError),
    }

    impl fmt::Display for Error {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Error::Parse(e) => e.fmt(f),
                Error::Engine(e) => e.fmt(f),
            }
        }
    }

    impl std::error::Error for Error {}

    impl From<ParseError> for Error {
        fn from(value: ParseError) -> Self {
            Error::Parse(value)
        }
    }

    impl From<EngineError> for Error {
        fn from(value: EngineError) -> Self {
            Error::Engine(value)
        }
    }

    pub fn parse(input: &str) -> Result<Value, Error> {
        let doc = Document::parse(input.as_bytes())?;
        Ok(doc.to_value()?)
    }

    pub fn serialize(value: &Value) -> Result<String, Error> {
        Ok(teptris::dump(value)?)
    }

    pub fn serialize_json(value: &Value) -> Result<String, Error> {
        Ok(teptris::dump_json(value)?)
    }

    pub fn document(input: &str) -> Result<Document, ParseError> {
        Document::parse(input.as_bytes())
    }
}
