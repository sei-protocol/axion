//! Upgrade tests check that a scheduled upgrade halts before the road extends
//! and that the halt records the upgrade information on disk.

use super::*;
use axion_giga::block::decode;
use axion_state_layout::{balance_key, nonce_key};

/// Schedules an upgrade at road `chain.next` and seals that road.
pub(super) fn upgrade_due(chain: &mut Chain) -> (upgrade::Plan, HashedRoad) {
    use axion_engine::{Env, HookError, NativeCall, NativeOutcome, NativeState};
    use axion_gov::{gov::Electorate, Governance};

    struct Schedule<'a>(&'a upgrade::Plan);

    impl Natives for Schedule<'_> {
        fn addresses(&self) -> &[Address] {
            NoNatives.addresses()
        }
        fn required_gas(&self, address: Address, input: &[u8]) -> u64 {
            NoNatives.required_gas(address, input)
        }
        fn run(&self, call: &NativeCall<'_>, state: &mut dyn NativeState) -> NativeOutcome {
            NoNatives.run(call, state)
        }
        fn begin_block(
            &self,
            env: &Env,
            state: &mut dyn NativeState,
        ) -> std::result::Result<(), HookError> {
            upgrade::schedule(state, env.number, self.0)?;
            Ok(())
        }
    }

    let due = upgrade::Plan {
        name: "v9.9".into(),
        height: chain.next,
        info: b"binaries".to_vec(),
    };
    let env = Env {
        chain_id: chain.network.evm.chain_id,
        spec: chain.network.evm.spec_at(1_700_000_000),
        number: due.height - 1,
        timestamp: 1_700_000_000,
        time_nanos: 1_700_000_000_000_000_000,
        gas_limit: chain.network.gas_limit,
        coinbase: Address::ZERO,
        base_fee: U256::ZERO,
        prevrandao: Default::default(),
        parent_hash: Default::default(),
        epoch: None,
        closing_epoch: None,
    };
    let seeded = axion_engine::begin_block(&env, &chain.state.view(), &Schedule(&due)).unwrap();
    let nonce = Write {
        key: nonce_key(&upgrade::ADDRESS.into_array()).to_vec(),
        value: Some(1u64.to_be_bytes().to_vec()),
    };
    let writes: Vec<_> = seeded[&upgrade::ADDRESS]
        .storage
        .iter()
        .map(|(key, value)| Write {
            key: storage_key(&upgrade::ADDRESS.into_array(), &key.to_be_bytes()).to_vec(),
            value: Some(value.to_be_bytes::<32>().to_vec()),
        })
        .chain([nonce])
        .collect();
    chain.state.apply(env.number, &writes).unwrap();
    chain.network.governance = Some(Arc::new(Governance::new(
        Default::default(),
        Electorate::new([]),
        Default::default(),
    )));

    let decoded = decode(
        &chain.network,
        Block {
            height: due.height,
            timestamp: env.timestamp + 1,
            time_nanos: (env.timestamp + 1) * 1_000_000_000,
            prevrandao: [0; 32],
            hash: [9; 32],
            txs: vec![],
        },
    );
    let (sealed, _) = chain.hash_and_execute_next(chain.execute_road(decoded), None);
    (due, sealed)
}

#[test]
fn a_due_upgrade_halts_before_extending_the_chain() {
    let mut chain = chain();
    let (due, sealed) = upgrade_due(&mut chain);
    let before = (chain.tip, chain.state.checksum());
    assert!(matches!(
        chain.apply_road(sealed),
        Err(Halt::Upgrade { plan, block }) if plan == due && block == due.height
    ));
    assert_eq!(chain.next, due.height);
    assert_eq!((chain.tip, chain.state.checksum()), before);
}

#[test]
fn follows_a_road_calling_the_inactive_staking_address() {
    use alloy_primitives::{hex, TxKind, U256};
    use axion_gov::{abi, staking};

    let doc = br#"{
            "version": 1,
            "chain_id": "axion-test-1",
            "evm_chain_id": 1328,
            "genesis_time": "2026-01-01T00:00:00Z",
            "initial_height": 1,
            "block_gas_limit": 30000000,
            "epoch": { "max_gas": 30000000 },
            "validators": [{
                "validator_key": "0x0101010101010101010101010101010101010101010101010101010101010101",
                "evm_voter": "0x1a642f0E3c3aF545E7AcBD38b07251B3990914F1"
            }],
            "evm_alloc": {
                "0x0000000000000000000000000000000000000001": { "balance": "0x1" }
            },
            "evm_governance": { "params": {
                "voting_period_ns": 172800000000000,
                "expedited_voting_period_ns": 86400000000000,
                "min_deposit": "10000000000000000000",
                "max_deposit_period_ns": 172800000000000,
                "min_expedited_deposit": "20000000000000000000",
                "quorum": 334000000000000000,
                "threshold": 500000000000000000,
                "veto_threshold": 334000000000000000,
                "expedited_quorum": 667000000000000000,
                "expedited_threshold": 667000000000000000
            }}
        }"#;
    let mut chain = chain();
    chain.network.gas_limit = 30_000_000;
    chain.network.governance = Some(Arc::new(
        axion_giga::genesis::Genesis::from_bytes(doc)
            .unwrap()
            .build_governance(governance::RELEASE_NAMES, vec![], false)
            .unwrap()
            .expect("governance enabled"),
    ));
    let gas_price = u128::from(axion_rpc::GAS_PRICE);
    let mut input = abi::selector("delegate(address)").to_vec();
    input.extend(abi::encode(&[abi::Token::Uint(U256::from(1))]));
    let key = k256::ecdsa::SigningKey::from_slice(&[1; 32]).unwrap();
    let tx = sign_eip1559(
        &key,
        alloy_consensus::TxEip1559 {
            chain_id: chain.network.evm.chain_id,
            gas_limit: 100_000,
            max_fee_per_gas: gas_price,
            max_priority_fee_per_gas: gas_price,
            to: TxKind::Call(staking::ADDRESS),
            input: input.into(),
            ..Default::default()
        },
    );

    let sender = axion_executor::admit(&tx, &chain.network.evm, U256::ZERO)
        .unwrap()
        .sender;
    let funded = Write {
        key: balance_key(&sender).to_vec(),
        value: Some([9; 32].to_vec()),
    };
    chain.state.apply(chain.next - 1, &[funded]).unwrap();
    let number = chain.next;
    let block = Block {
        height: number,
        timestamp: 1_700_000_000,
        time_nanos: 1_700_000_000_000_000_000,
        prevrandao: [0; 32],
        hash: [9; 32],
        txs: vec![tx],
    };
    let planned = chain.execute_road(decode(&chain.network, block));
    let (sealed, _) = chain.hash_and_execute_next(planned, None);
    chain.apply_road(sealed).unwrap();
    chain.hand_off().unwrap();

    let [receipt] = chain.head.as_ref().unwrap().receipts.as_slice() else {
        panic!("expected one receipt");
    };
    assert!(receipt.status);
    assert!(receipt.logs.is_empty());
    assert_eq!(chain.next, number + 1);
    let app_hash = hex!("b53361ea57682369f10c52428b738fc70da15f8dc66acad41226dfc18594e2b8");
    chain.receive(number, app_hash).unwrap();
    assert_eq!(chain.hashes.checked, number);
}

#[test]
fn halts_for_an_upgrade_as_sei_chain() {
    let dir = std::env::temp_dir().join(format!("axion-follow-upgrade-{}", std::process::id()));
    let plan = upgrade::Plan {
        name: "v9.9".into(),
        height: 5,
        info: b"binaries".to_vec(),
    };
    let needed = "UPGRADE \"v9.9\" NEEDED at height: 5: binaries";
    assert_eq!(halt_for_upgrade(None, &plan, 5), needed);
    assert_eq!(halt_for_upgrade(Some(&dir), &plan, 5), needed);
    assert_eq!(
        fs::read_to_string(dir.join(governance::UPGRADE_INFO_FILE)).unwrap(),
        r#"{"name":"v9.9","height":5,"info":"binaries"}"#
    );
    fs::write(dir.join("blocked"), "").unwrap();
    let blocked = halt_for_upgrade(Some(&dir.join("blocked")), &plan, 5);
    assert!(blocked.starts_with(&format!("{needed}\nwriting upgrade-info.json: ")));
    fs::remove_dir_all(dir).unwrap();
}
