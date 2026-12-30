//! Persistent Python oracle bridge client.
//!
//! Spawns `python3 -I oracles/<engine>_oracle.py` and exchanges one
//! JSON request/response per line (see the script docstrings for the
//! protocol). A bridge reports a missing dependency (lxml, xmllint) as
//! `{"ok": false, "unavailable": "..."}`, which the harness surfaces as
//! an unavailable oracle rather than a divergence.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use serde_json::{json, Value};

use crate::hex_encode;
use crate::normalize::{self, NormalizedXPath};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    Libxml2,
    Expat,
}

impl Engine {
    pub fn name(self) -> &'static str {
        match self {
            Engine::Libxml2 => "libxml2",
            Engine::Expat => "expat",
        }
    }

    fn script(self) -> &'static str {
        match self {
            Engine::Libxml2 => "libxml2_oracle.py",
            Engine::Expat => "expat_oracle.py",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OracleError {
    pub domain: i64,
    pub code: i64,
    pub name: String,
    pub level: String,
    pub message: String,
    pub line: i64,
    pub column: i64,
}

impl OracleError {
    /// Disposition class key for this error, matching leptris's key
    /// vocabulary (`libxml2-fatal:<domain>:<code>` / `libxml2-error:…`);
    /// expat uses its symbolic error name (`expat-error:<name>`).
    pub fn class_key(&self, engine: Engine) -> Option<String> {
        match engine {
            Engine::Libxml2 => match self.level.as_str() {
                "fatal" => Some(format!("libxml2-fatal:{}:{}", self.domain, self.code)),
                "error" => Some(format!("libxml2-error:{}:{}", self.domain, self.code)),
                _ => None,
            },
            Engine::Expat => {
                let name = if self.name.is_empty() {
                    self.code.to_string()
                } else {
                    self.name.clone()
                };
                Some(format!("expat-error:{}", crate::slug(&name)))
            }
        }
    }

    pub fn describe(&self, engine: Engine) -> String {
        match engine {
            Engine::Libxml2 => format!(
                "{}:{}({}) {}",
                self.domain, self.code, self.level, self.message
            ),
            Engine::Expat => format!(
                "{}:{} {}",
                self.code,
                if self.name.is_empty() {
                    "error"
                } else {
                    &self.name
                },
                self.message
            ),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ParseOutcome {
    pub accepted: bool,
    pub errors: Vec<OracleError>,
    pub unavailable: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct RecoverOutcome {
    pub dump: String,
    pub errors: Vec<OracleError>,
    pub unavailable: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct C14nOutcome {
    pub output: Option<Vec<u8>>,
    pub stage: Option<String>,
    pub error: Option<String>,
    pub errors: Vec<OracleError>,
    pub unavailable: Option<String>,
}

#[derive(Debug, Clone)]
pub enum XPathOutcome {
    Result(NormalizedXPath),
    Error {
        stage: String,
        message: String,
        errors: Vec<OracleError>,
    },
    Unavailable(String),
}

pub struct Oracle {
    engine: Engine,
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    unavailable: Option<String>,
    version: Option<String>,
}

impl Oracle {
    pub fn spawn(engine: Engine, oracle_dir: &Path) -> Result<Oracle, String> {
        let script: PathBuf = oracle_dir.join(engine.script());
        if !script.is_file() {
            return Err(format!("oracle bridge not found: {}", script.display()));
        }
        let mut child = Command::new("python3")
            .arg("-I")
            .arg(&script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| format!("failed to start python3 oracle {}: {err}", script.display()))?;
        let stdin = child.stdin.take();
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "oracle stdout pipe unavailable".to_string())?;
        let mut oracle = Oracle {
            engine,
            child,
            stdin,
            stdout: BufReader::new(stdout),
            unavailable: None,
            version: None,
        };
        let version = oracle.request(&json!({ "op": "version" }))?;
        if let Some(reason) = version.get("unavailable").and_then(Value::as_str) {
            oracle.unavailable = Some(reason.to_string());
        } else {
            oracle.version = version
                .get("version")
                .and_then(Value::as_str)
                .map(String::from);
        }
        Ok(oracle)
    }

    pub fn engine(&self) -> Engine {
        self.engine
    }

    pub fn unavailable(&self) -> Option<&str> {
        self.unavailable.as_deref()
    }

    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    fn request(&mut self, request: &Value) -> Result<Value, String> {
        let line = serde_json::to_string(request)
            .map_err(|err| format!("cannot encode oracle request: {err}"))?;
        {
            let stdin = self
                .stdin
                .as_mut()
                .ok_or_else(|| "oracle stdin closed".to_string())?;
            stdin
                .write_all(line.as_bytes())
                .and_then(|_| stdin.write_all(b"\n"))
                .and_then(|_| stdin.flush())
                .map_err(|err| format!("cannot write to {} oracle: {err}", self.engine.name()))?;
        }
        let mut response = String::new();
        let read = self
            .stdout
            .read_line(&mut response)
            .map_err(|err| format!("cannot read from {} oracle: {err}", self.engine.name()))?;
        if read == 0 {
            return Err(format!(
                "{} oracle exited without a response",
                self.engine.name()
            ));
        }
        serde_json::from_str(&response).map_err(|err| {
            format!(
                "invalid JSON from {} oracle: {err}: {}",
                self.engine.name(),
                response.trim()
            )
        })
    }

    fn remember_unavailable(&mut self, response: &Value) -> Option<String> {
        let reason = response.get("unavailable").and_then(Value::as_str)?;
        self.unavailable = Some(reason.to_string());
        Some(reason.to_string())
    }

    pub fn parse(&mut self, data: &[u8]) -> Result<ParseOutcome, String> {
        if let Some(reason) = &self.unavailable {
            return Ok(ParseOutcome {
                unavailable: Some(reason.clone()),
                ..ParseOutcome::default()
            });
        }
        let response = self.request(&json!({
            "op": "parse",
            "data": hex_encode(data),
        }))?;
        if let Some(reason) = self.remember_unavailable(&response) {
            return Ok(ParseOutcome {
                unavailable: Some(reason),
                ..ParseOutcome::default()
            });
        }
        if response.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(format!(
                "{} oracle parse failed: {}",
                self.engine.name(),
                response
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown error")
            ));
        }
        Ok(ParseOutcome {
            accepted: response
                .get("accepted")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            errors: parse_errors(&response),
            unavailable: None,
        })
    }

    /// libxml2 only: recover-mode tree dump in the normalized shape.
    pub fn recover(&mut self, data: &[u8]) -> Result<RecoverOutcome, String> {
        if let Some(reason) = &self.unavailable {
            return Ok(RecoverOutcome {
                unavailable: Some(reason.clone()),
                ..RecoverOutcome::default()
            });
        }
        let response = self.request(&json!({
            "op": "recover",
            "data": hex_encode(data),
        }))?;
        if let Some(reason) = self.remember_unavailable(&response) {
            return Ok(RecoverOutcome {
                unavailable: Some(reason),
                ..RecoverOutcome::default()
            });
        }
        if response.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(format!(
                "{} oracle recover failed: {}",
                self.engine.name(),
                response
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown error")
            ));
        }
        Ok(RecoverOutcome {
            dump: response
                .get("dump")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            errors: parse_errors(&response),
            unavailable: None,
        })
    }

    /// libxml2 only: canonical bytes for one algorithm/comments variant.
    pub fn c14n(
        &mut self,
        data: &[u8],
        mode: &str,
        with_comments: bool,
    ) -> Result<C14nOutcome, String> {
        if let Some(reason) = &self.unavailable {
            return Ok(C14nOutcome {
                unavailable: Some(reason.clone()),
                ..C14nOutcome::default()
            });
        }
        let response = self.request(&json!({
            "op": "c14n",
            "data": hex_encode(data),
            "mode": mode,
            "with_comments": with_comments,
        }))?;
        if let Some(reason) = self.remember_unavailable(&response) {
            return Ok(C14nOutcome {
                unavailable: Some(reason),
                ..C14nOutcome::default()
            });
        }
        if response.get("ok").and_then(Value::as_bool) == Some(true) {
            let output = response
                .get("output")
                .and_then(Value::as_str)
                .and_then(crate::hex_decode);
            return Ok(C14nOutcome {
                output,
                errors: parse_errors(&response),
                ..C14nOutcome::default()
            });
        }
        Ok(C14nOutcome {
            output: None,
            stage: response
                .get("stage")
                .and_then(Value::as_str)
                .map(String::from),
            error: response
                .get("error")
                .and_then(Value::as_str)
                .map(String::from),
            errors: parse_errors(&response),
            unavailable: None,
        })
    }

    /// libxml2 only: XPath 1.0 evaluation over the parsed document.
    pub fn xpath(
        &mut self,
        data: &[u8],
        expression: &str,
        namespaces: &[(&str, &str)],
    ) -> Result<XPathOutcome, String> {
        if let Some(reason) = &self.unavailable {
            return Ok(XPathOutcome::Unavailable(reason.clone()));
        }
        let mut ns = serde_json::Map::new();
        for (prefix, uri) in namespaces {
            ns.insert((*prefix).to_string(), Value::String((*uri).to_string()));
        }
        let response = self.request(&json!({
            "op": "xpath",
            "data": hex_encode(data),
            "expr": expression,
            "namespaces": Value::Object(ns),
        }))?;
        if let Some(reason) = self.remember_unavailable(&response) {
            return Ok(XPathOutcome::Unavailable(reason));
        }
        if response.get("ok").and_then(Value::as_bool) == Some(true) {
            let result = response
                .get("result")
                .ok_or_else(|| "xpath response missing result".to_string())?;
            let normalized = normalize::from_json(result)?;
            return Ok(XPathOutcome::Result(normalized));
        }
        Ok(XPathOutcome::Error {
            stage: response
                .get("stage")
                .and_then(Value::as_str)
                .unwrap_or("xpath")
                .to_string(),
            message: response
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("unknown error")
                .to_string(),
            errors: parse_errors(&response),
        })
    }
}

impl Drop for Oracle {
    fn drop(&mut self) {
        self.stdin.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn parse_errors(response: &Value) -> Vec<OracleError> {
    response
        .get("errors")
        .and_then(Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .map(|entry| OracleError {
                    domain: entry.get("domain").and_then(Value::as_i64).unwrap_or(0),
                    code: entry.get("code").and_then(Value::as_i64).unwrap_or(0),
                    name: entry
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    level: entry
                        .get("level")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    message: entry
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    line: entry.get("line").and_then(Value::as_i64).unwrap_or(0),
                    column: entry.get("column").and_then(Value::as_i64).unwrap_or(0),
                })
                .collect()
        })
        .unwrap_or_default()
}
