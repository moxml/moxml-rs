//! Link-path discovery for the teptris engine (native builds).
//!
//! The teptris crate links `-lteptris`; when TEPTRIS_LIB_PATH is not
//! set, look for the sibling engine build layout used by the moxml
//! workspace checkouts before leaving the system search path to the
//! linker. This is only a convenience for local development; consumers
//! install libteptris or set TEPTRIS_LIB_PATH (same contract as the
//! binding crates).

use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rustc-check-cfg=cfg(moxml_leptris_xml_writer)");
    println!("cargo:rerun-if-env-changed=MOXML_LEPTRIS_XML_WRITER");
    if std::env::var_os("MOXML_LEPTRIS_XML_WRITER").is_some_and(|value| value != "0") {
        println!("cargo:rustc-cfg=moxml_leptris_xml_writer");
    }
    println!("cargo:rerun-if-env-changed=TEPTRIS_LIB_PATH");
    if let Ok(path) = std::env::var("TEPTRIS_LIB_PATH") {
        let mut p = PathBuf::from(&path);
        if p.is_file() {
            p.pop();
        }
        if p.is_dir() {
            let dir = p.canonicalize().unwrap_or(p);
            if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc") {
                println!("cargo:rustc-link-arg=-Wl,-rpath,{}", dir.display());
            }
        }
        return;
    }
    let Ok(manifest) = std::env::var("CARGO_MANIFEST_DIR") else {
        return;
    };
    let candidates = [
        "../../leptris/teptris/build-shared/src",
        "../../teptris/build-shared/src",
        "../teptris/build-shared/src",
    ];
    for rel in candidates {
        let dir: PathBuf = Path::new(&manifest).join(rel);
        if has_lib(&dir) {
            let dir = dir.canonicalize().unwrap_or(dir);
            println!("cargo:rustc-link-search=native={}", dir.display());
            if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc") {
                println!("cargo:rustc-link-arg=-Wl,-rpath,{}", dir.display());
            }
            return;
        }
    }
}

fn has_lib(dir: &Path) -> bool {
    [
        "libteptris.dylib",
        "libteptris.so",
        "teptris.dll",
        "libteptris.a",
    ]
    .iter()
    .any(|name| dir.join(name).exists())
}
