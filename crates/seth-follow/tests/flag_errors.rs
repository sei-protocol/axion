//! A bad command line names what is wrong before printing the usage.

use std::process::Command;

#[test]
fn bad_flags_say_what_is_wrong() {
    for (args, want) in [
        (
            &["c.json", "--first-road", "0"][..],
            "--first-road takes a number above 0",
        ),
        (
            &["c.json", "--store", "x"],
            "--store takes redb or changelog",
        ),
        (&["c.json", "--rpc"], "--rpc takes a value"),
        (&["c.json", "--nope"], "unknown flag --nope"),
        (&["c.json"], "--genesis is required"),
        (&[], "missing <autobahn.json>"),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_seth-follow"))
            .args(args)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{args:?}");
        assert!(
            stderr.starts_with(&format!("{want}\nusage: ")),
            "{args:?}: {stderr}"
        );
    }
}
