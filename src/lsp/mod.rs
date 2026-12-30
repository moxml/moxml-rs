//! Schema-aware XML Language Server (LSP 3.17) over stdio.
//!
//! The module is side-effect free: [`Server::handle`] maps one decoded
//! JSON-RPC message to the outgoing messages, and [`run_stdio`] is the
//! only I/O driver (`moxml lsp`). Protocol framing lives in
//! [`protocol`], position conversion in [`text`], OASIS catalog support
//! in [`catalog`], settings parsing in [`config`], schema discovery and
//! compilation in [`schema`], and the tolerant markup scanner that
//! powers completion/hover in [`scan`].

mod catalog;
mod config;
mod protocol;
mod scan;
mod schema;
mod server;
mod text;

use std::io::BufReader;

use serde_json::Value;

pub use catalog::{file_uri_to_path, Catalog};
pub use config::{Association, FormatSettings, SchemaSpec, Settings};
pub use protocol::{read_message, write_message, Frame};
pub use schema::{CompiledSchema, SchemaKind, SchemaRef, SchemaRegistry};
pub use server::Server;

/// Runs the language server over stdin/stdout until `exit` or end of
/// input, returning the process exit code (0 after a clean
/// shutdown/exit, 1 otherwise). Protocol output goes to stdout only;
/// diagnostics about the server itself go to stderr.
pub fn run_stdio() -> i32 {
    let stdin = std::io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    let stdout = std::io::stdout();
    let mut writer = stdout.lock();
    let mut server = Server::new();
    loop {
        match read_message(&mut reader) {
            Ok(None) => break,
            Ok(Some(Frame::Invalid(message))) => {
                let response = protocol::failure(Value::Null, protocol::PARSE_ERROR, message);
                if write_message(&mut writer, &response).is_err() {
                    return 1;
                }
            }
            Ok(Some(Frame::Message(message))) => {
                for outgoing in server.handle(message) {
                    if write_message(&mut writer, &outgoing).is_err() {
                        return 1;
                    }
                }
                if let Some(code) = server.exit_code() {
                    return code;
                }
            }
            Err(error) => {
                eprintln!("moxml lsp: {error}");
                return 1;
            }
        }
    }
    if let Some(code) = server.exit_code() {
        code
    } else if server.is_shutdown_requested() {
        0
    } else {
        1
    }
}
