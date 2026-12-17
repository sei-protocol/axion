use std::env;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(frame_pointers)");
    println!("cargo::rerun-if-changed=build.rs");

    let flags = env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();
    let mut codegen_arg = false;
    for arg in flags.split('\x1f') {
        let value = arg.strip_prefix("-Cforce-frame-pointers=").or_else(|| {
            codegen_arg
                .then(|| arg.strip_prefix("force-frame-pointers="))
                .flatten()
        });
        if value.is_some_and(|value| matches!(value, "yes" | "y" | "on" | "true")) {
            println!("cargo::rustc-cfg=frame_pointers");
            break;
        }
        codegen_arg = arg == "-C";
    }
}
