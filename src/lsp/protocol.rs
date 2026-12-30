//! JSON-RPC 2.0 framing for the Language Server Protocol over stdio.
//!
//! Messages are `Content-Length` framed JSON objects; the functions
//! here are pure I/O helpers with no global state.

use std::io::{self, BufRead, Write};

use serde_json::{json, Value};

/// JSON-RPC error codes used by the server.
pub const PARSE_ERROR: i64 = -32700;
pub const INVALID_REQUEST: i64 = -32600;
pub const METHOD_NOT_FOUND: i64 = -32601;
pub const SERVER_NOT_INITIALIZED: i64 = -32002;

/// One decoded JSON-RPC frame.
#[derive(Debug, Clone, PartialEq)]
pub enum Frame {
    /// A decoded JSON message.
    Message(Value),
    /// The frame had a body that was not valid JSON.
    Invalid(String),
}

/// Reads one `Content-Length` framed message.
///
/// Returns `Ok(None)` at end of input before a message begins. An empty
/// header block (a stray blank line between messages) is skipped.
pub fn read_message<R: BufRead>(reader: &mut R) -> io::Result<Option<Frame>> {
    let mut content_length: Option<usize> = None;
    let mut saw_header = false;
    let mut line = String::new();
    loop {
        line.clear();
        let read = reader.read_line(&mut line)?;
        if read == 0 {
            if content_length.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "end of input in the middle of a message header",
                ));
            }
            return Ok(None);
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            if content_length.is_some() {
                break;
            }
            if saw_header {
                // Headers without a Content-Length: treat as a framing error.
                return Ok(Some(Frame::Invalid(
                    "missing Content-Length header".to_string(),
                )));
            }
            continue;
        }
        saw_header = true;
        if let Some((name, value)) = trimmed.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                match value.trim().parse::<usize>() {
                    Ok(length) => content_length = Some(length),
                    Err(_) => {
                        return Ok(Some(Frame::Invalid(format!(
                            "invalid Content-Length header: {value:?}"
                        ))))
                    }
                }
            }
        }
    }
    let length = content_length.unwrap_or(0);
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body)?;
    match serde_json::from_slice::<Value>(&body) {
        Ok(value) => Ok(Some(Frame::Message(value))),
        Err(error) => Ok(Some(Frame::Invalid(format!("invalid JSON body: {error}")))),
    }
}

/// Serializes `message` and writes one `Content-Length` framed message.
pub fn write_message<W: Write>(writer: &mut W, message: &Value) -> io::Result<()> {
    let body = serde_json::to_vec(message)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    write!(writer, "Content-Length: {}\r\n\r\n", body.len())?;
    writer.write_all(&body)?;
    writer.flush()
}

/// A successful JSON-RPC response.
pub fn success(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

/// A JSON-RPC error response.
pub fn failure(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message.into() }
    })
}

/// A JSON-RPC notification (no `id`).
pub fn notification(method: &str, params: Value) -> Value {
    json!({ "jsonrpc": "2.0", "method": method, "params": params })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn frames_messages_with_content_length_headers() {
        let message = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" });
        let mut buffer = Vec::new();
        write_message(&mut buffer, &message).unwrap();
        let text = String::from_utf8(buffer.clone()).unwrap();
        assert!(text.starts_with("Content-Length: "));
        assert!(text.contains("\r\n\r\n"));

        let mut cursor = Cursor::new(buffer);
        let frame = read_message(&mut cursor).unwrap().unwrap();
        assert_eq!(frame, Frame::Message(message));
        assert!(read_message(&mut cursor).unwrap().is_none());
    }

    #[test]
    fn reads_multiple_messages_and_extra_headers() {
        let first = json!({"jsonrpc":"2.0","method":"initialized","params":{}});
        let second = json!({"jsonrpc":"2.0","id":2,"method":"shutdown"});
        let first_body = serde_json::to_string(&first).unwrap();
        let second_body = serde_json::to_string(&second).unwrap();
        let wire = format!(
            "Content-Type: application/vscode-jsonrpc; charset=utf-8\r\nContent-Length: {}\r\n\r\n{}Content-Length: {}\r\n\r\n{}",
            first_body.len(),
            first_body,
            second_body.len(),
            second_body
        );
        let mut cursor = Cursor::new(wire.into_bytes());
        assert_eq!(
            read_message(&mut cursor).unwrap().unwrap(),
            Frame::Message(first)
        );
        assert_eq!(
            read_message(&mut cursor).unwrap().unwrap(),
            Frame::Message(second)
        );
        assert!(read_message(&mut cursor).unwrap().is_none());
    }

    #[test]
    fn reports_invalid_json_bodies() {
        let wire = b"Content-Length: 4\r\n\r\nnope";
        let mut cursor = Cursor::new(&wire[..]);
        match read_message(&mut cursor).unwrap().unwrap() {
            Frame::Invalid(message) => assert!(message.contains("invalid JSON")),
            Frame::Message(value) => panic!("unexpected message: {value}"),
        }
    }

    #[test]
    fn response_constructors_match_the_protocol() {
        assert_eq!(
            success(json!(7), json!(null)),
            json!({"jsonrpc":"2.0","id":7,"result":null})
        );
        assert_eq!(
            failure(Value::Null, PARSE_ERROR, "bad"),
            json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"bad"}})
        );
        assert_eq!(
            notification(
                "textDocument/publishDiagnostics",
                json!({"uri":"file:///a"})
            ),
            json!({"jsonrpc":"2.0","method":"textDocument/publishDiagnostics","params":{"uri":"file:///a"}})
        );
    }
}
