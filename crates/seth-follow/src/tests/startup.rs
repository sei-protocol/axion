//! Startup tests check configuration, activation and allocation validation,
//! including the identity key persisted across restarts.

use super::*;

#[test]
fn batch_activation_requires_explicit_support() {
    assert_eq!(h_batch(b"{}").unwrap(), None);
    let height = h_batch(br#"{"h_batch":0}"#);
    #[cfg(feature = "pq")]
    assert_eq!(height.unwrap(), Some(0));
    #[cfg(not(feature = "pq"))]
    assert!(height.unwrap_err().to_string().contains("--features pq"));
}

#[cfg(not(feature = "pq"))]
#[test]
fn refuses_pq_consensus_before_loading_validators() {
    for config in [
        r#"{"pq_consensus":"mldsa65"}"#,
        r#"{"pq_consensus_schedule":[[1,"shake192f"]]}"#,
    ] {
        let err = load(config.as_bytes(), 1).err().unwrap();
        assert!(err.to_string().contains("--features pq"));
    }
}

#[cfg(not(feature = "pq"))]
#[test]
fn classical_genesis_requires_inactive_registry_parameters() {
    use crate::startup::check_classical_genesis;
    use seth_giga::autobahn::Account;

    let mut alloc = Alloc::from_balances(1, []);
    assert!(check_classical_genesis(&alloc).is_ok());
    for slot in [0, 1, 2, 3, 4, 5, 6, 7, 0x101, 0x108, 0x109, 0x10b, 0x10c] {
        alloc.accounts = vec![(
            seth_executor::REGISTRY,
            Account {
                storage: vec![(U256::from(slot), U256::ONE)],
                ..Default::default()
            },
        )];
        let active = matches!(slot, 3..=7 | 0x101 | 0x108 | 0x109 | 0x10b);
        assert_eq!(
            check_classical_genesis(&alloc).is_err(),
            active,
            "slot {slot}"
        );
    }
}

#[cfg(feature = "pq")]
#[test]
fn pq_genesis_requires_accounts_and_committee_to_agree() {
    use crate::startup::check_pq_genesis;
    use seth_giga::autobahn::Account;
    use seth_sip5::state::Params;

    let mut alloc = Alloc::from_balances(1, []);
    assert!(check_pq_genesis(&alloc, false).is_ok());
    assert!(check_pq_genesis(&alloc, true).is_err());

    let mut storage = Params::genesis(0, 0).words();
    storage.sort_by_key(|&(slot, _)| slot);
    alloc.accounts.push((
        seth_sip5::REGISTRY,
        Account {
            storage,
            ..Default::default()
        },
    ));
    assert!(check_pq_genesis(&alloc, false).is_err());
    assert!(check_pq_genesis(&alloc, true).is_ok());
}

#[cfg(feature = "pq")]
#[test]
fn pq_consensus_only_moves_forward() {
    use serde_json::json;
    use Scheme::{MlDsa65, MlDsa87, Shake192f};
    let initial = json!("mldsa65");
    let fixed = schedule(&initial, &Value::Null).unwrap();
    assert_eq!(fixed.required().collect::<Vec<_>>(), [MlDsa65, Shake192f]);
    assert!(!fixed.uses_shake());
    let steps = schedule(&initial, &json!([[3, "mldsa87"], [5, "shake192f"]])).unwrap();
    assert_eq!(
        [0, 2, 3, 4, 5, u64::MAX].map(|e| steps.at(e)),
        [MlDsa65, MlDsa65, MlDsa87, MlDsa87, Shake192f, Shake192f]
    );
    assert!(schedule(&Value::Null, &json!([[1, "shake192f"]])).is_err());
    for bad in [
        json!("mldsa87"),
        json!([[0, "shake192f"]]),
        json!([[3, "mldsa87"], [2, "shake192f"]]),
        json!([[1, "shake192f"], [2, "mldsa65"]]),
        json!([[2, "mldsa65"]]),
        json!([[1, "unknown"]]),
        json!([["1", "mldsa87"]]),
        json!([[1, "shake192f", 1]]),
    ] {
        assert!(schedule(&initial, &bad).is_err(), "{bad}");
    }
}

#[test]
fn resumes_only_a_state_that_started_with_the_alloc() {
    let alloc = Alloc::from_balances(1, vec![(Address::ZERO, U256::from(1))]);
    let other = Alloc::from_balances(1, vec![(Address::ZERO, U256::from(2))]);
    let mut state = FlatState::new();
    let write = |value: &[u8]| Write {
        key: GENESIS_ALLOC_KEY.to_vec(),
        value: Some(value.to_vec()),
    };
    assert!(check_alloc_resume(&state, &alloc, 1).is_ok());
    assert!(check_alloc_resume(&state, &alloc, 2).is_err());
    state
        .apply_store(CURSOR_STORE, 1, &[write(&alloc.digest())])
        .unwrap();
    assert!(check_alloc_resume(&state, &other, 2).is_err());
    assert!(check_alloc_resume(&state, &alloc, 1).is_err());
    let mut short = FlatState::new();
    short.apply_store(CURSOR_STORE, 1, &[write(&[])]).unwrap();
    assert!(check_alloc_resume(&short, &alloc, 1).is_err());

    let temp = tempfile::tempdir().unwrap();
    let store = RedbStore::open(temp.path(), Retention::ALL).unwrap();
    let store: Arc<dyn Store> = Arc::new(store);
    let mut saved = chain();
    saved.state = state;
    saved.store = Some(store.clone());
    saved.save().unwrap();
    let mut resumed = chain();
    assert!(resumed.resume(&*store).unwrap());
    assert!(resumed.state.is_empty());
    assert!(check_alloc_resume(&resumed.state, &alloc, resumed.next).is_ok());
    assert!(check_alloc_resume(&resumed.state, &other, resumed.next).is_err());
}

#[test]
fn refuses_an_empty_start_past_the_alloc() {
    let alloc = Alloc::from_balances(3, vec![(Address::ZERO, alloy_primitives::U256::from(1))]);
    assert!(check_alloc_start(&alloc, 2).is_ok());
    assert!(check_alloc_start(&alloc, 3).is_ok());
    assert!(check_alloc_start(&alloc, 4).is_err());
}

#[test]
fn rejects_bad_configs() {
    let v = |key: &str, node: &str| {
        format!(
            r#"{{"validator_key":"validator:ed25519:public:{key}","node_key":"node:ed25519:public:{node}","address":"a:1"}}"#
        )
    };
    let (k1, k2) = ("11".repeat(32), "22".repeat(32));
    let load = |json: &str| load(json.as_bytes(), 1);
    let ok = load(&format!(
        r#"{{"validators":[{},{}]}}"#,
        v(&k1, &k1),
        v(&k2, &k2)
    ));
    assert_eq!(ok.unwrap().1.len(), 2);
    for bad in [
        format!(r#"{{"validators":[{},{}]}}"#, v(&k1, &k1), v(&k1, &k2)),
        format!(r#"{{"validators":[{}]}}"#, v(&k1[2..], &k1)),
        format!(r#"{{"validators":[{}]}}"#, v(&k1, &"zz".repeat(32))),
        format!(r#"{{"validators":[{}]}}"#, v(&k1, &k1).replace("node:", "")),
        format!(
            r#"{{"validators":[{}]}}"#,
            v(&k1, &k1).replace(r#","address":"a:1""#, "")
        ),
        r#"{"validators":[]}"#.into(),
        "{}".into(),
        "not json".into(),
    ] {
        assert!(load(&bad).is_err(), "{bad}");
    }
}

#[test]
fn node_key_survives_restarts() {
    let dir = env::temp_dir().join(format!("seth-follow-key-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let seed = crate::keys::seed(Some(&dir)).unwrap();
    assert_eq!(crate::keys::seed(Some(&dir)).unwrap(), seed);
    fs::write(dir.join("node_key"), [1; 31]).unwrap();
    assert!(crate::keys::seed(Some(&dir)).is_err());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn keys_need_their_prefix() {
    let k = Value::from(format!("node:ed25519:public:{}", "ab".repeat(32)));
    assert_eq!(key(&k, "node:ed25519:public:").unwrap(), [0xab; 32]);
    assert!(key(&k, "validator:ed25519:public:").is_err());
    assert!(key(
        &Value::from("node:ed25519:public:ab"),
        "node:ed25519:public:"
    )
    .is_err());
}
