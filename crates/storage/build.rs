use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    if env::var_os("CARGO_FEATURE_PEBBLE").is_none() {
        return;
    }
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let go_dir = manifest.join("pebble-go");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    for f in ["pebble_ffi.go", "go.mod", "go.sum"] {
        println!("cargo:rerun-if-changed={}", go_dir.join(f).display());
    }

    let archive = out.join("libseth_pebble.a");
    let status = Command::new(env::var("GO").unwrap_or_else(|_| "go".into()))
        .current_dir(&go_dir)
        .args(["build", "-buildmode=c-archive", "-o"])
        .arg(&archive)
        .arg(".")
        .env("CGO_ENABLED", "1")
        .status()
        .expect("failed to run `go build`; set GO=/path/to/go or disable the `pebble` feature");
    assert!(status.success(), "go build -buildmode=c-archive failed");

    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=seth_pebble");
    // Runtime needs of a Go c-archive on Linux.
    if env::var("CARGO_CFG_TARGET_OS").unwrap() == "linux" {
        println!("cargo:rustc-link-lib=dylib=pthread");
        println!("cargo:rustc-link-lib=dylib=resolv");
    }
}
