//! The `moxml` command-line binary: `xpath`, `validate`, `c14n`,
//! `digest`, `diff`, `format`, `fmt`, `lsp`, `mcp` and `verify` over the
//! moxml processing model.
//!
//! Native targets only: the processing-model faces it drives (XPath,
//! RELAX NG, XML Signature, C14N extras) are themselves native-gated.

#[cfg(not(target_arch = "wasm32"))]
mod cli;
#[cfg(not(target_arch = "wasm32"))]
mod help;

#[cfg(not(target_arch = "wasm32"))]
fn main() {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    std::process::exit(cli::run(args));
}

#[cfg(target_arch = "wasm32")]
fn main() {
    eprintln!("the moxml command-line interface is not available on wasm32 targets");
    std::process::exit(1);
}
