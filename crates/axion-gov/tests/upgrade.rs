mod common;

use alloy_primitives::{hex, Address};
use axion_engine::NativeState;
use axion_gov::upgrade::{self, Halt, Plan, Upgrades};
use common::MemState;
use revm::{
    context::{Context, TxEnv},
    database::{CacheDB, EmptyDB},
    primitives::TxKind,
    state::{AccountInfo, Bytecode},
    ExecuteEvm, MainBuilder, MainContext,
};

fn upgrades(names: &[&str]) -> Upgrades {
    Upgrades {
        handlers: names.iter().map(|&name| (name.into(), None)).collect(),
        skip_heights: Vec::new(),
    }
}

fn scheduled(name: &str, height: u64, info: &str) -> MemState {
    let mut state = MemState::default();
    let plan = Plan {
        name: name.into(),
        height,
        info: info.into(),
    };
    upgrade::schedule(&mut state, 1, &plan).unwrap();
    state
}

/// Storage a Solidity contract with the upgrade contract's layout writes reads
/// back as the same plan and records.
#[test]
fn reads_compiler_writes() {
    let code = include_str!("testdata/UpgradeStorageHarness.bin-runtime");
    let contract = Address::repeat_byte(0xc0);
    let mut db = CacheDB::new(EmptyDB::default());
    db.insert_account_info(
        contract,
        AccountInfo::default()
            .with_code(Bytecode::new_raw(hex::decode(code.trim()).unwrap().into())),
    );
    let mut evm = Context::mainnet().with_db(db).build_mainnet();
    let tx = TxEnv::builder()
        .kind(TxKind::Call(contract))
        .data(hex!("7d94792a").into())
        .gas_limit(10_000_000)
        .build()
        .unwrap();
    let outcome = evm.transact(tx).unwrap();
    assert!(outcome.result.is_success(), "{:?}", outcome.result);

    let mut state = MemState::default();
    for (slot, value) in &outcome.state[&contract].storage {
        state.set_storage(upgrade::ADDRESS, *slot, value.present_value);
    }
    let plan = upgrade::current_plan(&mut state).unwrap().unwrap();
    assert_eq!(
        plan,
        Plan {
            name: "v7.0".into(),
            height: 123_456,
            info:
                r#"{"upgradeType":"minor","binaries":{"linux/amd64":"https://example.com/seid"}}"#
                    .into(),
        }
    );
    assert!(plan.is_minor_release());
    assert_eq!(upgrade::applied(&mut state, "v6.8"), 42);
    let long = "an upgrade name longer than thirty-one bytes";
    assert_eq!(upgrade::applied(&mut state, long), 43);
    assert_eq!(upgrade::last_applied(&mut state).unwrap(), long);
}

#[test]
fn applies_a_due_plan() {
    let mut state = scheduled("v7.0", 10, "");
    assert_eq!(
        upgrade::begin_block(&upgrades(&[]), &mut state, 9, false),
        Ok(vec![])
    );
    let known = upgrades(&["v7.0"]);
    assert!(upgrade::current_plan(&mut state).unwrap().is_some());
    assert_eq!(
        upgrade::begin_block(&known, &mut state, 11, false),
        Ok(vec![])
    );
    assert_eq!(upgrade::current_plan(&mut state).unwrap(), None);
    assert_eq!(upgrade::applied(&mut state, "v7.0"), 11);
    assert_eq!(upgrade::last_applied(&mut state).unwrap(), "v7.0");
}

#[test]
fn halts_without_a_handler() {
    let mut state = scheduled("v7.0", 10, "info");
    let halt = upgrade::begin_block(&upgrades(&[]), &mut state, 10, false).unwrap_err();
    assert_eq!(
        halt.to_string(),
        "UPGRADE \"v7.0\" NEEDED at height: 10: info"
    );
}

#[test]
fn skips_a_plan_at_a_skip_height() {
    let mut state = scheduled("v7.0", 10, "info");
    let mut skipping = upgrades(&[]);
    skipping.skip_heights = vec![10];
    let notices = upgrade::begin_block(&skipping, &mut state, 10, false).unwrap();
    assert_eq!(
        notices,
        vec!["UPGRADE \"v7.0\" SKIPPED at 10: info".to_string()]
    );
    assert_eq!(upgrade::current_plan(&mut state).unwrap(), None);
    assert_eq!(upgrade::applied(&mut state, "v7.0"), 0);
}

#[test]
fn halts_a_binary_updated_before_a_major_plan() {
    let mut state = scheduled("v7.0", 10, "");
    let known = upgrades(&["v7.0"]);
    let halt = upgrade::begin_block(&known, &mut state, 9, false).unwrap_err();
    assert!(matches!(halt, Halt::UpdatedBeforeTrigger(_)));
    assert_eq!(
        upgrade::begin_block(&known, &mut state, 9, true),
        Ok(vec![])
    );
    let mut minor = scheduled("v7.0", 10, r#"{"upgradeType":"Minor"}"#);
    assert_eq!(
        upgrade::begin_block(&known, &mut minor, 9, false),
        Ok(vec![])
    );
}

#[test]
fn halts_a_binary_without_the_last_applied_handler() {
    let mut state = MemState::default();
    upgrade::write_genesis(&mut state, &["v6.8".into()], 1).unwrap();
    let halt = upgrade::begin_block(&upgrades(&[]), &mut state, 5, false).unwrap_err();
    assert!(matches!(halt, Halt::WrongBinary(name) if name == "v6.8"));
    assert_eq!(
        upgrade::begin_block(&upgrades(&["v6.8"]), &mut state, 5, false),
        Ok(vec![])
    );
}

/// Cases from sei-chain's `TestIsMinorRelease`, plus duplicate and unusual
/// `upgradeType` keys as Go's `json.Unmarshal` reads them.
#[test]
fn reads_minor_releases_as_go_does() {
    for (info, minor) in [
        (&b""[..], false),
        (br#"{"upgradeType":"minor"}"#, true),
        (br#"{"upgradeType":"MINOR"}"#, true),
        (br#"{"upgradeType":"major"}"#, false),
        (br#"{"binaries":{}}"#, false),
        (b"not json", false),
        (br#"{"upgradeType":"minor""#, false),
        (br#"{"upgradeType":"minor","x":1}"#, true),
        (br#"{"upgradeType":"minor"} x"#, false),
        (br#"{"UpgradeType":"major","upgradeType":"minor"}"#, true),
        (br#"{"upgradeType":"minor","UPGRADETYPE":"major"}"#, false),
        (br#"{"upgradeType":"minor","upgradeType":null}"#, true),
        (br#"{"upgradeType":"minor","upgradeType":1}"#, false),
        (br#"{"upgradeType":["minor"]}"#, false),
        (br#"{"upgradeType":"\ud800","upgradeType":"minor"}"#, true),
        (br#"{"x":"\ud800","upgradeType":"minor"}"#, true),
        (b"{\"x\":\"\xff\",\"upgradeType\":\"minor\"}", true),
        (b"\xff{\"upgradeType\":\"minor\"}", false),
        (b"{\"upgradeType\":\"minor\xff\"}", false),
        (br#"["minor"]"#, false),
        (b"null", false),
    ] {
        let plan = Plan {
            info: info.to_vec(),
            ..Plan::default()
        };
        assert_eq!(
            plan.is_minor_release(),
            minor,
            "{}",
            String::from_utf8_lossy(info)
        );
    }
}

#[test]
fn keeps_plan_info_bytes() {
    let mut state = MemState::default();
    let plan = Plan {
        name: "v7.0".into(),
        height: 10,
        info: vec![0xff; upgrade::MAX_INFO_LENGTH],
    };
    upgrade::schedule(&mut state, 1, &plan).unwrap();
    assert_eq!(upgrade::current_plan(&mut state).unwrap(), Some(plan));
}
