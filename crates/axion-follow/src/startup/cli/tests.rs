use super::*;
use std::fs;

fn parse(args: &[&str]) -> std::result::Result<Flags, String> {
    super::parse(args.iter().map(|a| a.to_string()))
}

#[test]
fn app_hash_is_refused_for_a_restore_that_does_not_check_it() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("snapshot.tar");
    fs::write(&archive, b"").unwrap();
    assert!(check_restore_pin(Some(&archive), true).is_err());
    assert!(check_restore_pin(Some(Path::new("-")), true).is_err());
    assert!(check_restore_pin(Some(&archive), false).is_ok());
    fs::write(dir.path().join("manifest.id"), b"").unwrap();
    assert!(check_restore_pin(Some(dir.path()), true).is_ok());
    assert!(check_restore_pin(None, true).is_ok());
}

#[test]
fn refuses_bad_flags_with_what_is_wrong() {
    let hash = "00".repeat(32);
    let member = [
        "--validator-key",
        "k",
        "--validator-listen",
        "l:1",
        "--validator-addr",
        "a:1",
        "--evm-rpc",
        "e",
    ];
    let cases: [(&[&str], &str); 34] = [
        (&[], "missing <autobahn.json>"),
        (&[], "--genesis is required"),
        (&["--peer"], "--peer takes a value"),
        (&["--bogus"], "unknown flag --bogus"),
        (
            &["--first-road", "0"],
            "--first-road takes a number above 0",
        ),
        (&["--tick-ms", "0"], "--tick-ms takes a number above 0"),
        (
            &["--first-road", "one"],
            "--first-road takes a number above 0",
        ),
        (
            &["--history", "0"],
            "--history takes a number above 0, all or none",
        ),
        (&["--history", "none"], "--history needs --data"),
        (
            &["--role", "seed"],
            "--role takes validator, rpc or archive",
        ),
        (&["--role", "rpc"], "--role needs --data"),
        (
            &["--role", "validator", "--data", "d"],
            "--role validator needs the validator flags",
        ),
        (
            &[
                &member[..],
                &["--data", "d", "--role", "validator", "--history", "all"],
            ]
            .concat(),
            "--role validator keeps at most 8184 roads of --history",
        ),
        (
            &[
                &member[..],
                &["--data", "d", "--role", "validator", "--forward", "f"],
            ]
            .concat(),
            "--role validator takes no --forward",
        ),
        (
            &[&member[..], &["--data", "d", "--role", "archive"]].concat(),
            "--role rpc and archive take no validator flags",
        ),
        (
            &["--role", "rpc", "--data", "d", "--history", "none"],
            "--role rpc keeps history",
        ),
        (
            &["--role", "archive", "--data", "d", "--history", "5"],
            "--role archive keeps --history all",
        ),
        (
            &["--unsafe-skip-upgrades", "5,x"],
            "--unsafe-skip-upgrades takes heights separated by commas",
        ),
        (
            &["--snapshot-every", "0"],
            "--snapshot-every takes a number above 0",
        ),
        (
            &["--served-mib", "0"],
            "--served-mib takes a number above 0",
        ),
        (
            &["--served-roads", "0"],
            "--served-roads takes a number above 0",
        ),
        (
            &["--served-disk-gib", "0"],
            "--served-disk-gib takes a number above 0",
        ),
        (
            &["--mempool-txs", "0"],
            "--mempool-txs takes a number above 0",
        ),
        (&["--store", "lmdb"], "--store takes redb or changelog"),
        (&["--rpc", "nowhere"], "--rpc takes host:port"),
        (&["--app-hash", "00"], "--app-hash takes 32 bytes in hex"),
        (
            &["--min-free-gib", "-1"],
            "--min-free-gib takes a whole number of GiB",
        ),
        (&["--min-free-gib", "1"], "--min-free-gib needs --data"),
        (&["--snapshots", "s"], "--snapshots needs --data"),
        (
            &["--snapshots", "s", "--data", "d", "--store", "changelog"],
            "--snapshots needs --store redb",
        ),
        (&["--import", "i"], "--import and --app-hash go together"),
        (&["--restore", "r"], "--import and --restore need --data"),
        (
            &[
                "--import",
                "i",
                "--app-hash",
                &hash,
                "--restore",
                "r",
                "--data",
                "d",
            ],
            "--import and --restore exclude each other",
        ),
        (
            &member,
            "--validator-key, --validator-listen, --validator-addr and --evm-rpc \
             go together, with --data",
        ),
    ];
    for (i, (extra, why)) in cases.into_iter().enumerate() {
        let mut args = match i {
            0 => vec![],
            1 => vec!["autobahn.json"],
            _ => vec!["autobahn.json", "--genesis", "genesis.json"],
        };
        args.extend_from_slice(extra);
        match parse(&args) {
            Ok(_) => panic!("{args:?} parsed"),
            Err(e) => assert_eq!(e.lines().next(), Some(why), "{args:?}"),
        }
    }
}

#[test]
fn takes_flags_that_go_together() {
    let base = ["autobahn.json", "--genesis", "genesis.json"];
    let Ok(plain) = parse(&base) else {
        panic!("the bare command line")
    };
    assert!(plain.validator.is_none() && plain.min_free_gib.is_none());
    let off = [&base[..], &["--data", "d", "--min-free-gib", "0"]].concat();
    let Ok(off) = parse(&off) else {
        panic!("--min-free-gib 0")
    };
    assert_eq!(off.min_free_gib, Some(0));
    assert_eq!(plain.retention.roads, HISTORY);
    assert!(!plain.retention.prune);
    let none = [&base[..], &["--data", "d", "--history", "none"]].concat();
    let Ok(none) = parse(&none) else {
        panic!("--history none")
    };
    assert_eq!((none.retention.roads, none.retention.prune), (0, true));
    for (role, roads) in [("rpc", HISTORY), ("archive", u64::MAX)] {
        let args = [&base[..], &["--data", "d", "--role", role]].concat();
        let keep = parse(&args).map(|f| (f.retention.roads, f.retention.prune, f.serving));
        assert_eq!(keep, Ok((roads, false, true)), "{role}");
    }
    let member_args = [
        &base[..],
        &[
            "--data",
            "d",
            "--validator-key",
            "k",
            "--validator-listen",
            "l:1",
        ],
        &["--validator-addr", "a:1", "--evm-rpc", "e"],
    ]
    .concat();
    let Ok(member) = parse(&member_args) else {
        panic!("a member's flags")
    };
    assert!(member.validator.is_some_and(|v| v.listen == "l:1"));
    assert_eq!(member.retention.roads, HISTORY);
    // A role's default history never drops roads already on disk.
    let validator = [&member_args[..], &["--role", "validator"]].concat();
    assert!(!member.serving && !parse(&validator).unwrap().serving);
    let keep = parse(&validator).map(|f| (f.retention.roads, f.retention.prune));
    assert_eq!(keep, Ok((VALIDATOR_HISTORY, false)));
    let short = [&validator[..], &["--history", "100"]].concat();
    let keep = parse(&short).map(|f| (f.retention.roads, f.retention.prune));
    assert_eq!(keep, Ok((100, true)));
}

#[test]
fn keeps_every_road_for_history_all() {
    assert_eq!(history_roads("all"), Some(u64::MAX));
    assert_eq!(history_roads("5"), Some(5));
    assert_eq!(history_roads("0"), None);
}

#[test]
fn takes_only_positive_numbers() {
    assert_eq!(positive::<u64>("50"), Ok(50));
    assert_eq!(positive::<usize>("10000"), Ok(10_000));
    for bad in ["0", "-1", "", "5ms", "18446744073709551616"] {
        assert_eq!(positive::<u64>(bad), Err("takes a number above 0"), "{bad}");
    }
}
