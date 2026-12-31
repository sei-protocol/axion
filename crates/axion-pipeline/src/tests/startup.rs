//! Startup tests check allocation validation and the identity key persisted
//! across restarts.

use super::*;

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
        .apply_store(EVMONLY_STORE, 1, &[write(&alloc.digest())])
        .unwrap();
    assert!(check_alloc_resume(&state, &other, 2).is_err());
    assert!(check_alloc_resume(&state, &alloc, 1).is_err());
    let mut short = FlatState::new();
    short.apply_store(EVMONLY_STORE, 1, &[write(&[])]).unwrap();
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
fn node_key_survives_restarts() {
    let dir = env::temp_dir().join(format!("axion-follow-key-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let seed = crate::keys::seed(Some(&dir)).unwrap();
    assert_eq!(crate::keys::seed(Some(&dir)).unwrap(), seed);
    fs::write(dir.join("node_key"), [1; 31]).unwrap();
    assert!(crate::keys::seed(Some(&dir)).is_err());
    fs::remove_dir_all(&dir).unwrap();
}
