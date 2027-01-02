//! Agent-facing Model Context Protocol (MCP) server over the moxml
//! processing model.
//!
//! `moxml mcp` serves deterministic XML tooling over JSON-RPC 2.0 on
//! stdio: parsing/formatting, source spans, validation (XSD, RELAX NG,
//! Schematron) with JSON + SARIF results, XPath, XSLT, C14N, diff,
//! XMLDSig sign/verify (with the `crypto` feature), an XSD schema oracle
//! and a capability report.
//! Safe parser defaults apply everywhere: DOCTYPE is rejected unless
//! explicitly allowed, external entities and network resolution are
//! always refused, and no tool writes to the filesystem or network.
//!
//! See `docs/mcp.md` for client configuration and agent recipes.

mod error;
mod protocol;
mod sarif;
mod schema_oracle;
mod server;
mod tools;

pub use error::ToolError;
pub use protocol::SUPPORTED_PROTOCOL_VERSIONS;
pub use server::{run_stdio, McpServer};
pub use tools::{TOOL_NAMES, TOOL_SCHEMA_VERSION};
