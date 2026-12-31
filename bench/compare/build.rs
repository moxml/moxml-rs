fn main() {
    #[cfg(target_os = "macos")]
    println!("cargo:rustc-link-lib=xml2");
    #[cfg(target_os = "linux")]
    println!("cargo:rustc-link-lib=xml2");
    println!("cargo:rerun-if-changed=build.rs");
}
