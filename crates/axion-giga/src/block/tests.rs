use super::*;
use alloy_consensus::{SignableTransaction, TxEnvelope, TxLegacy};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{address, hex, Address, Signature, TxKind};
use axion_blockstm::{BlockStm, Interpreter};
use axion_engine::{Engine, Sequential};
use axion_executor::{SharedKey, SharedRow};
use k256::ecdsa::SigningKey;

#[test]
fn pending_leaves_keep_current_previous_and_cursor_rows_distinct() {
    use crate::apphash::bud_hash;
    let budlets_hash = |rows: &[SharedChange], cursor: &[SharedChange]| {
        PendingLeaves::hash(rows)?.with_cursor(cursor)
    };
    use axion_state_layout::flat::Database;
    let row = |height, byte| {
        let mut stored = value_header(height).to_vec();
        stored.push(byte);
        Some(SharedRow::new((Database::Misc, stored)))
    };
    let mut changes = [
        (SharedKey::from([1].as_slice()), row(3, 10), None),
        (SharedKey::from([3].as_slice()), None, row(5, 30)),
    ];
    let extra = [(SharedKey::from([2].as_slice()), row(4, 20), row(5, 21))];
    let expected = [
        Budlet {
            key: &[1],
            value: &[],
            previous: &[0, 10],
            not_modified_since: 3,
        },
        Budlet {
            key: &[2],
            value: &[0, 21],
            previous: &[0, 20],
            not_modified_since: 4,
        },
        Budlet {
            key: &[3],
            value: &[0, 30],
            previous: &[],
            not_modified_since: 0,
        },
    ];
    assert_eq!(
        budlets_hash(&changes, &extra).unwrap(),
        bud_hash(&expected).unwrap()
    );
    assert!(budlets_hash(&changes, &changes).is_err());
    let bad_cursor = [(
        SharedKey::from([2].as_slice()),
        None,
        Some(SharedRow::new((Database::Misc, vec![0; 8]))),
    )];
    assert!(matches!(budlets_hash(&changes, &bad_cursor),
        Err(BlockError::Internal(s)) if s == "malformed stored value at 02"));
    SharedRow::make_mut(changes[1].2.as_mut().unwrap())
        .1
        .truncate(8);
    assert!(budlets_hash(&changes, &extra).is_err());
    SharedRow::make_mut(changes[0].1.as_mut().unwrap())
        .1
        .clear();
    let err = budlets_hash(&changes, &extra).unwrap_err();
    assert!(matches!(err, BlockError::Internal(s) if s == "malformed stored value at 01"));
}

#[test]
fn pending_leaves_match_the_retained_tree_at_cursor_boundaries_and_midpoint() {
    use axion_bud::{bud_payload, BudTree, OwnedBudlet};
    use axion_state_layout::flat::Database;

    let row = |index: u32| {
        let make = |height, byte| {
            let mut stored = value_header(height).to_vec();
            stored[0] = 3;
            stored.resize(if index.is_multiple_of(97) { 4099 } else { 41 }, byte);
            SharedRow::new((Database::Misc, stored))
        };
        let old = (!index.is_multiple_of(3)).then(|| make(8, 1));
        let new = (!index.is_multiple_of(5)).then(|| make(9, 2));
        (SharedKey::from(index.to_be_bytes().as_slice()), old, new)
    };
    for count in [1, 2, 3, 64, 255, 256, 257, 258, 1024, 1025, 2049] {
        let mut rows: Vec<_> = (0..count).map(row).collect();
        let owned: Vec<_> = rows
            .iter()
            .map(|(key, old, new)| {
                let (previous, not_modified_since) = old
                    .as_ref()
                    .map(|r| bud_payload(&r.1).unwrap())
                    .unwrap_or_default();
                let value = new
                    .as_ref()
                    .map(|r| bud_payload(&r.1).unwrap().0)
                    .unwrap_or_default();
                OwnedBudlet {
                    key: key.to_vec(),
                    value,
                    previous,
                    not_modified_since,
                }
            })
            .collect();
        let expected = BudTree::from_owned(&owned).unwrap().bud_hash();
        for at in [0, rows.len() / 2, rows.len() - 1] {
            let cursor = rows.remove(at);
            let actual = PendingLeaves::hash(&rows)
                .unwrap()
                .with_cursor(std::slice::from_ref(&cursor))
                .unwrap();
            assert_eq!(actual, expected, "{count} leaves, cursor at {at}");
            rows.insert(at, cursor);
        }
    }

    assert!(PendingLeaves::hash(&[row(1), row(1)]).is_err());
    assert!(PendingLeaves::hash(&[row(2), row(1)]).is_err());
    assert!(PendingLeaves::hash(&[row(2)])
        .unwrap()
        .with_cursor(&[row(2)])
        .is_err());
    let mut broken: Vec<_> = (0..512).map(row).collect();
    for at in [1, 401] {
        SharedRow::make_mut(broken[at].2.as_mut().unwrap())
            .1
            .clear();
    }
    assert!(matches!(PendingLeaves::hash(&broken),
        Err(BlockError::Internal(s)) if s == "malformed stored value at 00000001"));
}

const GAS_LIMIT: u64 = 30_000_000;

fn sign<T: SignableTransaction<Signature>>(tx: &T, key: u8) -> Signature {
    let signer = SigningKey::from_slice(&[key; 32]).expect("signer");
    let (sig, recid) = signer
        .sign_prehash_recoverable(tx.signature_hash().as_slice())
        .expect("signature");
    let bytes = sig.to_bytes();
    Signature::new(
        U256::from_be_slice(&bytes[..32]),
        U256::from_be_slice(&bytes[32..]),
        recid.is_y_odd(),
    )
}

fn legacy(nonce: u64, to: TxKind, gas_limit: u64, value: u64, input: &str) -> Vec<u8> {
    legacy_from(1, nonce, to, gas_limit, value, input)
}

fn legacy_from(
    key: u8,
    nonce: u64,
    to: TxKind,
    gas_limit: u64,
    value: u64,
    input: &str,
) -> Vec<u8> {
    let tx = TxLegacy {
        chain_id: Some(713_715),
        nonce,
        gas_price: 1_000_000_000,
        gas_limit,
        to,
        value: U256::from(value),
        input: hex::decode(input).expect("input").into(),
    };
    let signature = sign(&tx, key);
    let mut raw = Vec::new();
    TxEnvelope::Legacy(tx.into_signed(signature)).encode_2718(&mut raw);
    raw
}

/// The test transfer of sei-chain's EVM-only app tests.
fn legacy_transfer(nonce: u64) -> Vec<u8> {
    legacy_transfer_from(1, nonce)
}

fn legacy_transfer_from(key: u8, nonce: u64) -> Vec<u8> {
    let to = address!("1000000000000000000000000000000000000001");
    legacy_from(key, nonce, TxKind::Call(to), 21_000, 1, "")
}

/// The test block of sei-chain's EVM-only app tests at `height`.
fn test_block(height: u64, txs: Vec<Vec<u8>>) -> Block {
    let mut preimage = b"block-".to_vec();
    preimage.extend_from_slice(&height.to_be_bytes());
    Block {
        height,
        timestamp: 1_700_000_000 + height,
        time_nanos: (1_700_000_000 + height) * 1_000_000_000,
        prevrandao: [0; 32],
        hash: keccak256(preimage).0,
        txs,
    }
}

/// Gives `network` a genesis alloc of 2^70 wei for the test signer and 7 wei
/// for 0x…02.
fn fund_test_signer(network: &mut Network) {
    let signer = address!("1a642f0E3c3aF545E7AcBD38b07251B3990914F1");
    let other = address!("0000000000000000000000000000000000000002");
    network.missing_account_balance = None;
    network.alloc = Some(Arc::new(Alloc::from_balances(
        1,
        vec![(other, U256::from(7)), (signer, U256::from(1) << 70)],
    )));
}

/// Blocks run by sei-chain's EVM-only app (b14f92339) with the default
/// storage config and epochs of 1000 roads, starting from InitChain at
/// height 1: two transfers in reverse nonce order, a transfer whose nonce
/// is stale, a create that writes storage and logs, a call that fails, and
/// an empty block.
#[test]
fn matches_sei_chain() {
    let sender = address!("1a642f0E3c3aF545E7AcBD38b07251B3990914F1");
    let expected = [
        (
            vec![legacy_transfer(1), legacy_transfer(0)],
            "5ec4998571ab349dc8993f239d3d04697f3c022660a99eb4b19a1f14c7ead02e",
            "96b4c81a051cf6944f27ace0f9406e8afda145a93c0714f3c426fc1d5755c64c",
            "eda7f3887e13f9f7bec46268ce35d78c592b63cb83c65aebbcc193a9f14df8f4",
            "c975ac3c39cf6861458681fbf4e1876fbd884363d687f546e5217d4f46f10432",
            "7758e5c6f9ab78aaa590022c6e131241508683dd6c673c7a69e880f29343fa63",
        ),
        (
            vec![legacy_transfer(1)],
            "0b08ae923dd157255c22fbb5884927f05f3b083eed5bb66acde4d2a3ebc539f8",
            "959047c0065b5fb0c47040cafaaf15af2ce73863ee3ef7c8d8eab614004b802c",
            "b6bbd66b9c1be2a97755d5f584c0363a31c548f5cc5f52eb3c017a1aec9129cf",
            "9f16add2e709f5ab1f19738f6582eec8caf098a8621da124e611149602db86dd",
            "63b1ff8adb0f1ac7f7ea6cfc4f4044f4eba9f1f393e0605674da17a3dd238083",
        ),
        (
            vec![
                legacy(
                    2,
                    TxKind::Create,
                    200_000,
                    0,
                    "600160005560aa60006000a160fe60005360016000f3",
                ),
                legacy(3, TxKind::Call(sender.create(2)), 50_000, 0, ""),
            ],
            "08f4e93ac9b50885faebc86fd880048a3c78040fc437dd737422ca1f2c8139cf",
            "a5fb343b758a2168f7210e0deb54a3108983b35fc1b40c819690975e85b18880",
            "963a4ed2a25adfd2f74aae567548532d4615e354a2a77b3a59ae51422ab1425b",
            "8c1ca704c7b876901877d831fd4204264450738075ec1cd4332da0a9e0e3cf8f",
            "0e30d7c9c050c6ef3ca0f35a90e6e21147295dea7c410a07a8c943792c0a6dfa",
        ),
        (
            vec![],
            "7dfe042f2553cbb3c2d9aceddac943fb2afdd9df4fa93f8a02cbaff7cf0daa62",
            "10cb09d629310889793bc114b142062b2d204c700cb311aa884aeaeb42b4709a",
            "f754d4fc0930433526c4fb1065cc12ce787135a68e714c9b42247628abe3aa5d",
            "9f16add2e709f5ab1f19738f6582eec8caf098a8621da124e611149602db86dd",
            "8a43a671bff75fd779c03972b06a1a0e37c8342c560b59d45b70c6f2405ea2a4",
        ),
    ];
    let mut network = Network::giga_testnet_0(GAS_LIMIT);
    network.initial_height = Some(1);
    network.epochs = two_validator_epochs(1_000);
    fund_test_signer(&mut network);
    check(&network, expected);
}

#[test]
fn transactions_that_do_not_decode_leave_the_app_hash_alone() {
    let run = |txs| {
        let mut network = Network::giga_testnet_0(GAS_LIMIT);
        network.initial_height = Some(1);
        let block = test_block(1, txs);
        let mut state = FlatState::new();
        execute(&Sequential, &mut state, &network, &Tip::default(), block).expect("executes")
    };
    let clean = run(vec![legacy_transfer(1), legacy_transfer(0)]);
    let dirty = run(vec![
        vec![0xc0],
        legacy_transfer(1),
        vec![3],
        legacy_transfer(0),
    ]);
    assert_eq!(dirty.tip, clean.tip);
    assert_eq!(dirty.output.receipts, clean.output.receipts);
    assert_eq!(
        (clean.output.txs, dirty.output.txs),
        (vec![1, 0], vec![3, 1])
    );
}

/// App hashes of blocks run by sei-chain's EVM-only app (b14f92339) from
/// InitChain at height 1, with epochs of 1000 roads and an `evm_alloc` of 2^70 wei for the test
/// signer and 7 wei for 0x…02: a transfer from the signer beside one from
/// an account the alloc does not fund, another transfer, and an empty
/// block.
#[test]
fn matches_sei_chain_with_an_alloc() {
    let mut network = Network::giga_testnet_0(GAS_LIMIT);
    network.initial_height = Some(1);
    network.epochs = two_validator_epochs(1_000);
    fund_test_signer(&mut network);
    let expected = [
        (
            vec![legacy_transfer(0), legacy_transfer_from(2, 0)],
            "b80600c32c1009aa35efbdbddd19b715560f6cbc6901af6f6dd308808d6b78b5",
            "602bfd5ff3ede62f8e1407459c8836d6d3129e2eeee20d8b82dbea3633f52689",
            "ef6879ff2012ffcdb3660fab55ce3cd2d2bb5ce17f3b8763dce798cefdda0194",
            "b1b9e8e09b7845fe8ed30dbd5e746127c786926f2b591ff290ab4386c70576f7",
            "5755564723b6f79f745ec5c694a9f625f5d70d4152d29b94e0af97e3dabcb87e",
        ),
        (
            vec![legacy_transfer(1)],
            "ec2fb38063d7e42e6e991518a671274598cf1b1a4559850a7bbbd29697423afa",
            "e7e9027a1db370bccb7df36702e6b1512a188f5adfcbc5ac06cbfe01e99e760a",
            "6bc38578984023270726d76ac06617687faf696249bce4ace8660c359a8ad144",
            "708a2ff649c0599db26fa23b40113ed9013d31568a3a7d781d94ce1e7a5f705f",
            "8a335701461b0c2e1ccf24aabcf45d0cbc14c8d84d13c3416a68a499ff065580",
        ),
        (
            vec![],
            "acbfd9ea369e1950ba0f56e05c2951ee16cefc68e056f0560d6e9d06f8a5a813",
            "18667300838ef77d08de62761a0bf7f60b559f74618ef56b5415a33fe24f049f",
            "eafa6758f9a9ea80a32d71e6576859c676ecb5ab6d41aff8d7da3276f10a45db",
            "9f16add2e709f5ab1f19738f6582eec8caf098a8621da124e611149602db86dd",
            "1954dbc6918f6e488949da282b30397590b8f4e5d210f72d44c5322a6cafb8a7",
        ),
    ];
    check(&network, expected);
}

#[test]
fn matches_sei_chain_with_a_zero_balance_in_the_alloc() {
    let signer = address!("1a642f0E3c3aF545E7AcBD38b07251B3990914F1");
    let other = address!("0000000000000000000000000000000000000002");
    let unfunded = address!("0000000000000000000000000000000000000003");
    let mut network = Network::giga_testnet_0(GAS_LIMIT);
    network.initial_height = Some(1);
    network.epochs = two_validator_epochs(1_000);
    network.missing_account_balance = None;
    network.alloc = Some(Arc::new(Alloc::from_balances(
        1,
        vec![
            (other, U256::from(7)),
            (unfunded, U256::ZERO),
            (signer, U256::from(1) << 70),
        ],
    )));
    let expected = [
        (
            vec![legacy_transfer(0), legacy_transfer_from(2, 0)],
            "b80600c32c1009aa35efbdbddd19b715560f6cbc6901af6f6dd308808d6b78b5",
            "808ff230ede026d3e7f79311da546c90e66796b5f970ebcc5b0dda5635467f77",
            "3f1371172b64a1f68b361e3506df259d3782a8e3d4a4371c759c5df95e466625",
            "b1b9e8e09b7845fe8ed30dbd5e746127c786926f2b591ff290ab4386c70576f7",
            "f6a9e434c00866db01335a9617040e41a0ca7a8b77334f01c5aba6c96543c5c6",
        ),
        (
            vec![legacy_transfer(1)],
            "ec2fb38063d7e42e6e991518a671274598cf1b1a4559850a7bbbd29697423afa",
            "87da3a25ca6a799929b095f86f248f8c6328cdab4609bd5394ba607aea4d0b12",
            "6bc38578984023270726d76ac06617687faf696249bce4ace8660c359a8ad144",
            "708a2ff649c0599db26fa23b40113ed9013d31568a3a7d781d94ce1e7a5f705f",
            "f60c672b7adc463416108ee04d9c5c68bdf1028577e360f3f94eb471022284a1",
        ),
        (
            vec![],
            "acbfd9ea369e1950ba0f56e05c2951ee16cefc68e056f0560d6e9d06f8a5a813",
            "91e591df29787060bc2b11ec06cc4461d308ffa919abf6d6c448c340085802bb",
            "eafa6758f9a9ea80a32d71e6576859c676ecb5ab6d41aff8d7da3276f10a45db",
            "9f16add2e709f5ab1f19738f6582eec8caf098a8621da124e611149602db86dd",
            "aeb3c50d0caeea0aa523d3ffe222b6c5ba69fc01270e898f215880915014bdf8",
        ),
    ];
    check(&network, expected);
}

/// Storage gives an evm_alloc account no nonce, with or without a
/// balance, as sei-chain's genesis `SetState` does.
#[test]
fn alloc_storage_gives_no_nonce() {
    let mut accounts = std::collections::BTreeMap::new();
    accounts.insert(
        alloy_primitives::Address::from([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x57, 0x01,
        ]),
        crate::autobahn::Account {
            balance: Some(U256::from(1)),
            storage: vec![(U256::ZERO, U256::from(9))],
            ..Default::default()
        },
    );
    accounts.insert(
        alloy_primitives::Address::from([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x57, 0x02,
        ]),
        crate::autobahn::Account {
            storage: vec![(U256::ZERO, U256::from(11)), (U256::from(3), U256::ZERO)],
            ..Default::default()
        },
    );
    let mut network = Network::giga_testnet_0(GAS_LIMIT);
    network.initial_height = Some(1);
    network.alloc = Some(Arc::new(
        crate::autobahn::Alloc::from_accounts(1, accounts).expect("alloc"),
    ));
    network.missing_account_balance = None;
    let mut state = FlatState::new();
    execute(
        &Sequential,
        &mut state,
        &network,
        &Tip::default(),
        test_block(1, vec![]),
    )
    .expect("block");
    let word = |n: u8| {
        let mut word = [0; 32];
        word[31] = n;
        word
    };
    for (last, slot, value) in [(1, 0, 9), (2, 0, 11), (2, 3, 0)] {
        let mut address = [0; 20];
        address[18..].copy_from_slice(&[0x57, last]);
        assert_eq!(state.nonce(&address).unwrap(), 0);
        assert_eq!(state.storage(&address, &word(slot)).unwrap(), word(value));
    }
}

/// The history contract set up at the initial height keeps the parent
/// hash of that block, as sei-chain's `runBlockStart` stores it after the
/// genesis accounts.
#[test]
fn the_initial_height_stores_its_parent_hash() {
    let mut network = Network::giga_testnet_0(GAS_LIMIT);
    network.initial_height = Some(1);
    let mut state = FlatState::new();
    let tip = Tip {
        block_hash: [7; 32],
        ..Tip::default()
    };
    execute(
        &Sequential,
        &mut state,
        &network,
        &tip,
        test_block(1, vec![]),
    )
    .expect("block");
    let history = axion_engine::HISTORY_STORAGE_ADDRESS.into_array();
    assert_eq!(state.storage(&history, &[0; 32]).unwrap(), [7; 32]);
}

/// Two validators staking 30 and 20 SEI from genesis, with epochs of 3
/// roads: staking's snapshot at the end of epoch 0 gives epoch 2 its
/// committee, as sei-chain's node does.
#[test]
fn staking_gives_epoch_2_its_committee() {
    let mut keys = [
        axion_crypto::ed25519_pubkey_from_seed(&[1u8; 32]),
        axion_crypto::ed25519_pubkey_from_seed(&[2u8; 32]),
    ];
    keys.sort();
    let validator = |i: usize, stake: &str| {
        format!(
            r#"{{"validator_key":"0x{}","evm_voter":"0x00000000000000000000000000000000000000a{i}","evm_stake":{{"operator":"0x00000000000000000000000000000000000000b{i}","self_delegation":"{stake}","min_self_delegation":"0xde0b6b3a7640000"}}}}"#,
            hex::encode(keys[i])
        )
    };
    let doc = format!(
        r#"{{"version":1,"chain_id":"axion-test-1","evm_chain_id":1328,"genesis_time":"2026-01-01T00:00:00Z","initial_height":1,"block_gas_limit":{GAS_LIMIT},"epoch":{{"max_gas":{GAS_LIMIT}}},"validators":[{},{}],"evm_staking":{{}},
        "evm_alloc":{{"0x00000000000000000000000000000000000000b0":{{"balance":"0x1a055690d9db80000"}},
        "0x00000000000000000000000000000000000000b1":{{"balance":"0x1158e460913d00000"}}}},
        "evm_governance":{{"params":{{"voting_period_ns":172800000000000,"expedited_voting_period_ns":86400000000000,
        "min_deposit":"10000000000000000000","max_deposit_period_ns":172800000000000,
        "min_expedited_deposit":"20000000000000000000","quorum":334000000000000000,
        "threshold":500000000000000000,"veto_threshold":334000000000000000,
        "expedited_quorum":667000000000000000,"expedited_threshold":667000000000000000}}}}}}"#,
        validator(0, "0x1a055690d9db80000"),
        validator(1, "0x1158e460913d00000"),
    );
    let native = crate::genesis::Genesis::from_bytes(doc.as_bytes()).expect("genesis");
    let governance = native
        .build_governance(crate::governance::RELEASE_NAMES, vec![], false)
        .expect("config")
        .expect("governed");
    let mut network = Network::giga_testnet_0(GAS_LIMIT);
    network.initial_height = Some(1);
    network.governance = Some(Arc::new(governance));
    network.alloc = Some(Arc::new(native.evm_alloc));
    network.missing_account_balance = None;
    network.epochs = Some(Arc::new(EpochParams {
        chain_id: 713715,
        first_road: 1,
        params: crate::epochs::ConsensusParams {
            epoch_length: 3,
            ..Default::default()
        },
        weights: keys.map(|key| (key, 1)).to_vec(),
    }));
    let mut state = FlatState::new();
    let mut tip = Tip::default();
    for height in 1..=3 {
        tip = execute(
            &Sequential,
            &mut state,
            &network,
            &tip,
            test_block(height, vec![]),
        )
        .expect("block")
        .tip;
    }
    let registry = crate::epochs::read(state.view())
        .expect("row")
        .expect("registry");
    let weights = |index: usize| {
        registry.epochs()[index]
            .members
            .iter()
            .map(|m| (m.key, m.weight))
            .collect::<Vec<_>>()
    };
    assert_eq!(weights(1), [(keys[0], 1), (keys[1], 1)]);
    assert_eq!(weights(2), [(keys[0], 30), (keys[1], 20)]);
}

/// The epochs of two validators of weight 1, `length` roads each, from
/// road 1.
fn two_validator_epochs(length: u64) -> Option<Arc<EpochParams>> {
    let weights = [
        hex!("e0e9f8e88a68d78726d9789517121a4c168a416a95baf6cfca951c725a86f96c"),
        hex!("d3bfb03c5ea8aa2884363bf4d68ebd5e38059b03b8a1519b0e0f5abb627e3bd2"),
    ]
    .map(|key| (key, 1));
    Some(Arc::new(EpochParams {
        chain_id: 713715,
        first_road: 1,
        params: crate::epochs::ConsensusParams {
            epoch_length: length,
            ..Default::default()
        },
        weights: weights.to_vec(),
    }))
}

/// A block's transactions, and its legacy, state, BUD, receipt and app
/// hashes.
type Expected<'a> = (Vec<Vec<u8>>, &'a str, &'a str, &'a str, &'a str, &'a str);

/// Empty blocks run by sei-chain's EVM-only app (b14f92339) from
/// InitChain at height 1, with two validators of weight 1 and epochs of
/// 3 roads: roads 1, 3 and 6 write the epoch registry row.
#[test]
fn commits_the_epoch_registry_at_genesis_and_rollover() {
    let mut network = Network::giga_testnet_0(GAS_LIMIT);
    network.initial_height = Some(1);
    network.epochs = two_validator_epochs(3);
    fund_test_signer(&mut network);
    check(
        &network,
        [
            (
                Vec::new(),
                "4cf267515b50855c2717fbfcc37f1c6611ebefbe15f67dd5f17535a11487a5c2",
                "62490e7cd36f7122ac0afd35ceeb0c583d614b9fb1fe2597b7b512b3d8c97d1f",
                "9f8cdb8129ac26d92227af3330909516ed228c0b095b067f28859b2635656f37",
                "9f16add2e709f5ab1f19738f6582eec8caf098a8621da124e611149602db86dd",
                "d1b6daa4c79beb38cbc3813a71cc7ff8a3e47d48f246d56b3006b213345dba10",
            ),
            (
                Vec::new(),
                "b3f730e920c7ec303cb980860a3dcda3c122bfd3618cb0fa3876ef318ea473d2",
                "abacef93173ccea47f272cd8da082637d02d0e3a28a249d1f11a8bbb30469143",
                "a5826b818be1ed86a26c0d8605fba41f2de3885e497f58f6378f32d106610cc0",
                "9f16add2e709f5ab1f19738f6582eec8caf098a8621da124e611149602db86dd",
                "5a27bd54633b7803b7d486505ad983ee3e13503314930bc162f739f6195de57e",
            ),
            (
                Vec::new(),
                "e1e09bfbf029b761f881361e6d521bf6dbcf12b1c46748ee3908baed676d004d",
                "c034cf69963fdfc1bed0bb5eabac62e75ccb11d301ac569ec7bcce27b6f95087",
                "499095387281153a15a44806175ea63378146fe246c67b1eba3aac92e97f4bfd",
                "9f16add2e709f5ab1f19738f6582eec8caf098a8621da124e611149602db86dd",
                "ca7c923c69fba4ae7b3f8245eccf36b2309d0bbe1baf9708a3f7234b679e0a3f",
            ),
            (
                Vec::new(),
                "128453e0229bcd01709e80c8e89a4a333bb3c3d6f195333efc3dbfe45e3f1ee3",
                "89099a79341c1934a46a8b89d6935dea08c1caa029b194d76a1d9b6153fb25b9",
                "3a85aa0b65744d67a881f84d105d954d324b6fbdf598cc6883e7ba9369149c72",
                "9f16add2e709f5ab1f19738f6582eec8caf098a8621da124e611149602db86dd",
                "9469d4c6df56fe6fb68cddf16d41f7f3c306b18497030d4f78619eb1daadb7ff",
            ),
            (
                Vec::new(),
                "4212e053296e247cbd3cc175dee1680f291e8f8c36249a4c22d4339fddedddbb",
                "d2b3dee41d2d1e68a869840603825db7ded0b38f15fa509705078aecb323d632",
                "f6158fd4604412f75a5edc45f4ecc139f069def1d52a215cdcc26b909f92dc33",
                "9f16add2e709f5ab1f19738f6582eec8caf098a8621da124e611149602db86dd",
                "b90883463fef023141e065f31ded601cae9c494eed5ecd7a16ced79fb4a5c50b",
            ),
            (
                Vec::new(),
                "f3b6c617d9cfdff8f0784dd645b842c84c4532c53f010000f1beb64df06cc59a",
                "fa509f13fb03880a96a95bfe4fdb189a67bd73bab74848fe1e078afc974d4717",
                "b7311499683d1db6b47954eda808b44e8d4436a0e8b10b6ff5d40b4a9d44881a",
                "9f16add2e709f5ab1f19738f6582eec8caf098a8621da124e611149602db86dd",
                "182a142a1c534b0be0331f9149d4d2f28e4ec4535c971946a6999a2ead416a1d",
            ),
            (
                Vec::new(),
                "0bf79f8394fcb50e44a9508de6bf323534eb1f6beb9ddb0f44cff70a50b91778",
                "59b108fd339181eb5b32a04b37efbc12f88dec45e1e82f98a158b86dc01a364c",
                "9d60f88e294ddb6a618bde4e2eaa05f6e414b55328b7ea36df2fd800c9a2fea3",
                "9f16add2e709f5ab1f19738f6582eec8caf098a8621da124e611149602db86dd",
                "349b640f0407e572fc3c17c5be93843c994c1399570ae3422c1bc2fe3f98f9fb",
            ),
        ],
    );
}

#[cfg(feature = "exact-repair")]
fn repair_engine() -> axion_blockstm::ExactRepair {
    axion_blockstm::ExactRepair::new(BlockStm {
        workers: std::num::NonZeroUsize::new(4).unwrap(),
        min_txs: 0,
        min_gas: 0,
        ..BlockStm::default()
    })
}

/// Runs each block of `expected` under each engine from an empty state
/// and checks its legacy, state, BUD, receipt and app hashes.
fn check<const N: usize>(network: &Network, expected: [Expected<'_>; N]) {
    let block_stm = BlockStm {
        min_txs: 0,
        ..BlockStm::default()
    };
    let evm2_block_stm = BlockStm {
        interpreter: Interpreter::Evm2,
        ..block_stm
    };
    for (name, engine) in [
        ("sequential", &Sequential as &dyn Engine),
        ("block-stm", &block_stm),
        #[cfg(feature = "exact-repair")]
        ("exact-repair", &repair_engine()),
        ("evm2-block-stm", &evm2_block_stm),
    ] {
        let mut state = FlatState::new();
        let mut tip = Tip::default();
        for (i, (txs, legacy, state_hash, bud, receipts, app)) in
            expected.iter().cloned().enumerate()
        {
            let height = i as u64 + 1;
            let out =
                execute(engine, &mut state, network, &tip, test_block(height, txs)).expect("block");
            let got = [
                out.tip.legacy_hash,
                out.state_hash,
                out.bud_hash,
                out.receipt_hash,
                out.tip.app_hash,
            ];
            let want = [legacy, state_hash, bud, receipts, app];
            for (part, (got, want)) in ["legacy", "state", "BUD", "receipt", "app"]
                .iter()
                .zip(got.iter().zip(want))
            {
                assert_eq!(hex::encode(got), want, "{part} hash {height} on {name}");
            }
            tip = out.tip;
        }
    }
}

/// Each road spends nonces the one before it leaves, so a road executed
/// ahead of the last one's apply rejects them unless it reads its writes.
#[test]
fn pipelined_roads_commit_as_sequential_ones() {
    let network = Network::giga_testnet_0(GAS_LIMIT);
    let roads = [
        vec![legacy_transfer(0), legacy_transfer(1)],
        vec![legacy_transfer(2)],
        vec![],
        vec![legacy_transfer(3), legacy_transfer(4)],
    ];
    let decoded = || {
        (1..).zip(roads.clone()).map(|(height, txs)| {
            let block = Block {
                height,
                timestamp: 1_700_000_000 + height,
                time_nanos: (1_700_000_000 + height) * 1_000_000_000,
                prevrandao: [0; 32],
                hash: [height as u8; 32],
                txs,
            };
            decode(&network, block)
        })
    };
    let sealer = rayon::ThreadPoolBuilder::new()
        .num_threads(2)
        .build()
        .expect("sealer");
    for engine in [
        &Sequential as &dyn Engine,
        &BlockStm::default(),
        #[cfg(feature = "exact-repair")]
        &repair_engine(),
    ] {
        let (mut state, mut tip) = (FlatState::new(), Tip::default());
        let mut sequential = Vec::new();
        for road in decoded() {
            let planned = plan(engine, &state, &network, &tip, road).expect("plan");
            let executed = commit(&mut state, &network, &tip, planned).expect("commit");
            tip = executed.tip;
            sequential.push(executed);
        }
        assert!(sequential
            .iter()
            .flat_map(|e| &e.output.receipts)
            .all(|r| r.status));

        let (mut piped, mut tip, mut pipelined) = (FlatState::new(), Tip::default(), Vec::new());
        let mut roads = decoded();
        let mut ahead =
            plan(engine, &piped, &network, &tip, roads.next().expect("road")).expect("plan");
        for road in roads {
            let ((sealed, ..), (next, ..)) =
                seal_and_plan(engine, &sealer, &piped, &network, &tip, &ahead, road);
            let executed = apply(&mut piped, ahead, sealed.expect("seal")).expect("apply");
            tip = executed.tip;
            pipelined.push(executed);
            ahead = next.expect("plan");
        }
        pipelined.push(commit(&mut piped, &network, &tip, ahead).expect("commit"));
        let hashes = |e: &Executed| {
            (
                e.tip,
                e.state_hash,
                e.bud_hash,
                e.receipt_hash,
                e.output.evm_lattice,
            )
        };
        assert_eq!(
            pipelined.iter().map(hashes).collect::<Vec<_>>(),
            sequential.iter().map(hashes).collect::<Vec<_>>()
        );
        assert_eq!(piped.entries(), state.entries());

        // A successor planned against pending rows should stay compact,
        // including after an empty road. Compare with the owned reference.
        let (mut piped, mut tip) = (FlatState::new(), Tip::default());
        let mut roads = decoded();
        let mut ahead =
            plan_for_follow(engine, &piped, &network, &tip, roads.next().unwrap()).unwrap();
        for (next, expected) in roads.zip(&sequential) {
            let ((sealed, ..), (child, ..)) =
                seal_and_plan(engine, &sealer, &piped, &network, &tip, &ahead, next);
            let out = apply_for_follow(&mut piped, ahead, sealed.unwrap()).unwrap();
            assert_eq!(out.tip, expected.tip);
            assert_eq!(out.output.receipts, expected.output.receipts);
            tip = out.tip;
            ahead = child.unwrap();
            assert!(matches!(ahead.changes, Changes::Compact(_)));
        }
        let last = commit(&mut piped, &network, &tip, ahead).unwrap();
        assert_eq!(last.output, sequential.last().unwrap().output);
        assert_eq!(piped.entries(), state.entries());
    }
}

fn gov_call(signature: &str, args: &[axion_gov::abi::Token<'_>]) -> String {
    let mut input = axion_gov::abi::selector(signature).to_vec();
    input.extend(axion_gov::abi::encode(args));
    hex::encode(input)
}

/// The release names with `name` added.
fn with_name(name: &str) -> String {
    format!("{}\n{name}\n", crate::governance::RELEASE_NAMES)
}

/// A network whose one voter signs [`legacy`]'s transactions, knowing
/// the upgrades in `release_names`.
fn governed(release_names: &str) -> Network {
    governed_with_epoch_length(release_names, 108_000)
}

fn governed_with_epoch_length(release_names: &str, epoch_length: u64) -> Network {
    let key = axion_crypto::ed25519_pubkey_from_seed(&[1u8; 32]);
    let doc = format!(
        r#"{{"version":1,"chain_id":"axion-test-1","evm_chain_id":1328,"genesis_time":"2026-01-01T00:00:00Z","initial_height":1,"block_gas_limit":{GAS_LIMIT},"epoch":{{"epoch_length":{epoch_length},"max_gas":{GAS_LIMIT}}},
        "validators":[{{"validator_key":"0x{}","evm_voter":"0x1a642f0E3c3aF545E7AcBD38b07251B3990914F1"}}],
        "evm_alloc":{{"0x0000000000000000000000000000000000000001":{{"balance":"0x1"}}}},
        "evm_governance":{{"params":{{"voting_period_ns":172800000000000,"expedited_voting_period_ns":86400000000000,
        "min_deposit":"10000000000000000000","max_deposit_period_ns":172800000000000,
        "min_expedited_deposit":"20000000000000000000","quorum":334000000000000000,
        "threshold":500000000000000000,"veto_threshold":334000000000000000,
        "expedited_quorum":667000000000000000,"expedited_threshold":667000000000000000}}}}}}"#,
        hex::encode(key)
    );
    let governance = crate::genesis::Genesis::from_bytes(doc.as_bytes())
        .expect("genesis")
        .build_governance(release_names, vec![], false)
        .expect("config")
        .expect("governed");
    let mut network = Network::giga_testnet_0(GAS_LIMIT);
    network.governance = Some(Arc::new(governance));
    network
}

/// A proposal submitted, voted on and passed through the governance
/// contracts ends with the same state under both engines.
#[test]
fn governed_blocks_match_across_engines() {
    use axion_gov::abi::Token;
    let call = gov_call;
    let gov = TxKind::Call(axion_gov::gov::ADDRESS);
    let network = governed(crate::governance::RELEASE_NAMES);
    let submit = call(
        "submitTextProposal(string,string,bool)",
        &[
            Token::String("t"),
            Token::String("d"),
            Token::Uint(U256::ZERO),
        ],
    );
    let vote = call(
        "vote(uint64,int32)",
        &[Token::Uint(U256::from(1)), Token::Uint(U256::from(1))],
    );
    let deposit = 10_000_000_000_000_000_000u64;
    let start = 1_700_000_000;
    let blocks = [
        (start, vec![legacy_transfer(0)]),
        (
            start + 1,
            vec![
                legacy(1, gov, 10_000_000, deposit, &submit),
                legacy(2, gov, 10_000_000, 0, &vote),
            ],
        ),
        (start + 1 + 48 * 3_600, vec![legacy_transfer(3)]),
    ];
    let run = |engine: &dyn Engine, network: &Network| {
        let (mut state, mut tip) = (FlatState::new(), Tip::default());
        let mut out = Vec::new();
        for (height, (timestamp, txs)) in (1..).zip(blocks.clone()) {
            let block = Block {
                height,
                timestamp,
                time_nanos: timestamp * 1_000_000_000,
                prevrandao: [0; 32],
                hash: [height as u8; 32],
                txs,
            };
            let executed = execute(engine, &mut state, network, &tip, block).expect("executes");
            assert!(
                executed.output.receipts.iter().all(|r| r.status),
                "block {height}"
            );
            tip = executed.tip;
            out.push((executed.state_hash, executed.output.gas_used));
        }
        out
    };
    let sequential = run(&Sequential, &network);
    #[cfg(feature = "exact-repair")]
    assert_eq!(sequential, run(&repair_engine(), &network));
    assert_eq!(sequential, run(&BlockStm::default(), &network));
    assert_eq!(sequential, run(&BlockStm::default(), &network));
    let ungoverned = Network::giga_testnet_0(GAS_LIMIT);
    assert_ne!(sequential[0].0, run(&Sequential, &ungoverned)[0].0);
}

/// An upgrade the release names lack halts its block; restarting the
/// halted state with the name added to them resumes it, and the old
/// names then refuse the upgraded state.
#[test]
fn resumes_an_upgrade_named_in_the_release_names() {
    use axion_gov::abi::Token;
    let gov = TxKind::Call(axion_gov::gov::ADDRESS);
    let submit = gov_call(
        "submitSoftwareUpgradeProposal(string,string,bool,(string,uint64,string))",
        &[
            Token::String("t"),
            Token::String("d"),
            Token::Uint(U256::ZERO),
            Token::Tuple(vec![
                Token::String("v9.9"),
                Token::Uint(U256::from(4)),
                Token::String(""),
            ]),
        ],
    );
    let vote = gov_call(
        "vote(uint64,int32)",
        &[Token::Uint(U256::from(1)), Token::Uint(U256::from(1))],
    );
    let deposit = 10_000_000_000_000_000_000u64;
    let start = 1_700_000_000;
    let passed = start + 1 + 48 * 3_600;
    let block = |height: u64, timestamp, txs| Block {
        height,
        timestamp,
        time_nanos: timestamp * 1_000_000_000,
        prevrandao: [0; 32],
        hash: [height as u8; 32],
        txs,
    };
    let old = governed(crate::governance::RELEASE_NAMES);
    let (mut state, mut tip) = (FlatState::new(), Tip::default());
    for block in [
        block(1, start, vec![legacy_transfer(0)]),
        block(
            2,
            start + 1,
            vec![
                legacy(1, gov, 10_000_000, deposit, &submit),
                legacy(2, gov, 10_000_000, 0, &vote),
            ],
        ),
        block(3, passed, vec![]),
    ] {
        tip = execute(&Sequential, &mut state, &old, &tip, block)
            .expect("executes")
            .tip;
    }
    let halted = block(4, passed + 1, vec![]);
    assert!(matches!(
        execute(&Sequential, &mut state.clone(), &old, &tip, halted.clone()),
        Err(ExecuteError::Invalid(_))
    ));

    let new = governed(&with_name("v9.9"));
    tip = execute(&Sequential, &mut state, &new, &tip, halted)
        .expect("upgraded")
        .tip;
    let next = block(5, passed + 2, vec![]);
    assert!(matches!(
        execute(&Sequential, &mut state.clone(), &old, &tip, next.clone()),
        Err(ExecuteError::Invalid(_))
    ));
    execute(&Sequential, &mut state, &new, &tip, next).expect("executes");
}

/// A passed upgrade with no handler halts its block, and the block
/// executes once a handler is added.
#[test]
fn needs_the_upgrade_it_has_no_handler_for() {
    use axion_engine::EngineError;
    use axion_gov::abi::Token;
    use axion_gov::upgrade;
    let gov = TxKind::Call(axion_gov::gov::ADDRESS);
    let info = r#"{"binaries":{"linux/amd64":"https://example.com/axion?a=1&b=2"}}"#;
    let submit = gov_call(
        "submitSoftwareUpgradeProposal(string,string,bool,(string,uint64,string))",
        &[
            Token::String("t"),
            Token::String("d"),
            Token::Uint(U256::ZERO),
            Token::Tuple(vec![
                Token::String("v9.9"),
                Token::Uint(U256::from(5)),
                Token::String(info),
            ]),
        ],
    );
    let vote = gov_call(
        "vote(uint64,int32)",
        &[Token::Uint(U256::from(1)), Token::Uint(U256::from(1))],
    );
    let deposit = 10_000_000_000_000_000_000u64;
    let start = 1_700_000_000;
    let passed = start + 1 + 48 * 3_600;
    let block = |height: u64, timestamp, txs| Block {
        height,
        timestamp,
        time_nanos: timestamp * 1_000_000_000,
        prevrandao: [0; 32],
        hash: [height as u8; 32],
        txs,
    };
    let network = governed(crate::governance::RELEASE_NAMES);
    let (mut state, mut tip) = (FlatState::new(), Tip::default());
    for block in [
        block(1, start, vec![legacy_transfer(0)]),
        block(
            2,
            start + 1,
            vec![
                legacy(1, gov, 10_000_000, deposit, &submit),
                legacy(2, gov, 10_000_000, 0, &vote),
            ],
        ),
        block(3, passed, vec![]),
        block(4, passed + 1, vec![]),
    ] {
        tip = execute(&Sequential, &mut state, &network, &tip, block)
            .expect("executes")
            .tip;
    }
    let halted = block(5, passed + 2, vec![]);
    let error = execute(&Sequential, &mut state, &network, &tip, halted.clone())
        .expect_err("needs the upgrade");
    let ExecuteError::Invalid(BlockError::Engine(EngineError::Hook(error))) = error else {
        panic!("expected a hook error, got {error:?}");
    };
    assert_eq!(
        error.downcast_ref::<upgrade::Halt>(),
        Some(&upgrade::Halt::Needed {
            plan: upgrade::Plan {
                name: "v9.9".into(),
                height: 5,
                info: info.as_bytes().to_vec(),
            },
            block: 5,
        })
    );

    let ungoverned = Network::giga_testnet_0(GAS_LIMIT);
    plan(
        &Sequential,
        &state,
        &ungoverned,
        &tip,
        decode(&ungoverned, halted.clone()),
    )
    .expect("ungoverned");
    let upgraded = governed(&with_name("v9.9"));
    execute(&Sequential, &mut state, &upgraded, &tip, halted).expect("upgraded");
}

#[test]
fn distribution_across_an_epoch_matches_on_all_engines() {
    check_distribution(false, None);
}

#[test]
fn distribution_tracks_fees_across_restarts_and_leaves_plain_deposits_alone() {
    check_distribution(true, None);
}

#[test]
fn deferred_rewards_are_claimable_on_the_settlement_road_after_restart() {
    // Offset two settles one pool and closes the next on the same road.
    for offset in 0..3 {
        check_distribution(true, Some(offset));
    }
}

#[test]
fn deferred_settlement_checks_the_effective_epoch_before_the_first_road() {
    let (mut network, ..) = distribution_network(true, Some(2), U256::ZERO, U256::ZERO);
    Arc::make_mut(network.epochs.as_mut().unwrap())
        .params
        .epoch_length = 2;
    for epochs in [network.epochs.take(), None] {
        network.epochs = epochs;
        let mut state = FlatState::new();
        let result = execute(
            &Sequential,
            &mut state,
            &network,
            &Tip::default(),
            test_block(1, vec![]),
        );
        assert!(matches!(
            result,
            Err(ExecuteError::Invalid(BlockError::Internal(e))) if e.contains("settlement_offset")
        ));
        assert!(state.is_empty());
    }
}

fn distribution_network(
    track_collected_fees: bool,
    settlement_offset: Option<u64>,
    opening: U256,
    reserve_deposit: U256,
) -> (Network, Address, Address) {
    use alloy_primitives::B256;
    use axion_gov::{distribution, params, staking};

    let operator = address!("1a642f0E3c3aF545E7AcBD38b07251B3990914F1");
    let dao = Address::repeat_byte(0xd0);
    let sei = staking::POWER_REDUCTION;
    let key = axion_crypto::ed25519_pubkey_from_seed(&[1; 32]);
    let mut network = governed_with_epoch_length(crate::governance::RELEASE_NAMES, 3);
    let gov = Arc::try_unwrap(network.governance.take().unwrap()).unwrap();
    let gov = gov
        .with_staking(staking::Genesis {
            params: staking::default_params(),
            validators: vec![staking::GenesisValidator {
                operator,
                consensus_pubkey: B256::from(key),
                self_delegation: sei,
                min_self_delegation: sei,
            }],
        })
        .with_distribution(distribution::Genesis {
            track_collected_fees,
            settlement_offset,
            production_window: None,
            participation: None,
            params: params::Distribution {
                dao_address: dao,
                withdraw_addr_enabled: true,
            },
            release_schedule: vec![distribution::ReleasePeriod {
                start_time: test_block(1, vec![]).time_nanos,
                end_time: test_block(3, vec![]).time_nanos,
                amount: sei,
            }],
        });
    network.governance = Some(Arc::new(gov));
    network.initial_height = Some(1);
    network.missing_account_balance = None;
    let mut balances = vec![
        (operator, sei * U256::from(3)),
        (distribution::FEE_COLLECTOR, opening),
    ];
    if settlement_offset.is_some() {
        balances.push((distribution::pending_escrow(), reserve_deposit));
    }
    network.alloc = Some(Arc::new(Alloc::from_balances(1, balances)));
    network.epochs = Some(Arc::new(EpochParams {
        chain_id: 713715,
        first_road: 1,
        params: crate::epochs::ConsensusParams {
            epoch_length: 3,
            ..Default::default()
        },
        weights: vec![(key, 1)],
    }));
    (network, operator, dao)
}

/// Fund a single seat and prepare a second, higher-staked validator.
fn replacement_validator(
    network: &mut Network,
    incumbent: Address,
    funds: U256,
) -> ([u8; 32], Vec<u8>) {
    use axion_gov::{
        abi::Token,
        staking::{self, POWER_REDUCTION},
    };
    let gov = Arc::get_mut(network.governance.as_mut().unwrap()).unwrap();
    let params = &mut gov.staking.as_mut().unwrap().params;
    params.max_validators = 1;
    params.create_validator_enabled = true;
    let new = axion_crypto::ed25519_pubkey_from_seed(&[2; 32]);
    let signer = SigningKey::from_slice(&[2; 32]).unwrap();
    let point = signer.verifying_key().to_encoded_point(false);
    let entrant = Address::from_word(keccak256(&point.as_bytes()[1..]));
    network.alloc = Some(Arc::new(Alloc::from_balances(
        1,
        [(incumbent, funds), (entrant, funds)],
    )));
    let create = gov_call(
        "createValidator(bytes32,(string,string,string,string,string),uint256,uint256,uint256,uint256)",
        &[
            Token::Uint(U256::from_be_bytes(new)),
            Token::Tuple(["entrant", "", "", "", ""].map(Token::String).into()),
            Token::Uint(U256::ZERO),
            Token::Uint(U256::ZERO),
            Token::Uint(U256::ZERO),
            Token::Uint(POWER_REDUCTION),
        ],
    );
    let tx = legacy_from(
        2,
        0,
        TxKind::Call(staking::ADDRESS),
        5_000_000,
        2_000_000_000_000_000_000,
        &create,
    );
    (new, tx)
}

#[test]
fn production_keeps_the_retiring_committee_until_its_settlement() {
    use axion_gov::{
        distribution,
        solstorage::{map_u64, map_word, slot},
        staking::POWER_REDUCTION,
    };

    // One seat, initially backed by 1 SEI. A second operator creates a
    // validator with 2 SEI in epoch 0. Its staged delegation takes effect
    // at the end of epoch 1, as projected by the registry at road 3.
    let (mut network, incumbent, _) = distribution_network(true, Some(1), U256::ZERO, U256::ZERO);
    let gov = Arc::get_mut(network.governance.as_mut().unwrap()).unwrap();
    gov.distribution.as_mut().unwrap().production_window = Some(2);
    let old = network.epochs.as_ref().unwrap().weights[0].0;
    let (new, create) =
        replacement_validator(&mut network, incumbent, POWER_REDUCTION * U256::from(3));
    let mut state = FlatState::new();
    let mut tip = Tip::default();
    for height in 1..=8 {
        let txs = if height == 2 {
            vec![create.clone()]
        } else {
            vec![]
        };
        if height == 7 {
            state = FlatState::from_entries(state.entries());
            let stale = decode(&network, test_block(height, vec![])).with_producers(vec![old]);
            assert!(plan(&Sequential, &state, &network, &tip, stale).is_err());
        }
        let producer = if height < 7 { old } else { new };
        let block = decode(&network, test_block(height, txs)).with_producers(vec![producer]);
        let planned = plan(&Sequential, &state, &network, &tip, block).unwrap();
        let result = commit(&mut state, &network, &tip, planned).unwrap();
        tip = result.tip;
        if height == 2 {
            assert!(result.output.receipts[0].status);
        }
        if height == 3 {
            let registry = crate::epochs::read(state.view()).unwrap().unwrap();
            assert_eq!(registry.epochs()[1].members[0].key, old);
            assert_eq!(registry.epochs()[2].members[0].key, new);
        }
        if height >= 7 {
            let entry = |epoch, key: [u8; 32]| {
                let at = map_word(map_u64(slot(26), epoch), key.into());
                let word = state
                    .storage(&distribution::ADDRESS.into_array(), &at.to_be_bytes())
                    .unwrap();
                U256::from_be_bytes(word).as_limbs()[0]
            };
            assert_eq!(entry(1, old), if height == 7 { 2 } else { 0 });
            assert_eq!(entry(1, new), 0);
            assert_eq!(entry(2, old), 0);
            assert_eq!(entry(2, new), 1);
        }
    }
}

#[test]
fn production_windows_follow_canonical_roads_across_restart_without_changing_rewards() {
    use axion_gov::{
        abi::Token,
        distribution,
        solstorage::{map_u64, map_word, slot},
        staking::POWER_REDUCTION,
    };

    let (mut network, operator, dao) = distribution_network(true, Some(1), U256::ZERO, U256::ZERO);
    Arc::get_mut(network.governance.as_mut().unwrap())
        .unwrap()
        .distribution
        .as_mut()
        .unwrap()
        .production_window = Some(2);
    let key = network.epochs.as_ref().unwrap().weights[0].0;
    let first = || decode(&network, test_block(1, vec![]));
    let state = FlatState::new();
    // Missing evidence and a key outside the source committee both fail.
    // An explicit empty set, exercised below, is a valid observation.
    for bad in [first(), first().with_producers(vec![[0xff; 32]])] {
        assert!(plan(&Sequential, &state, &network, &Tip::default(), bad).is_err());
        assert!(state.is_empty());
    }
    // Even a quiet road must bind the source stake to the serving committee.
    let mut mismatched = network.clone();
    Arc::make_mut(mismatched.epochs.as_mut().unwrap()).weights[0].0 = [7; 32];
    let quiet = decode(&mismatched, test_block(1, vec![])).with_producers(vec![]);
    assert!(plan(&Sequential, &state, &mismatched, &Tip::default(), quiet).is_err());

    let claim = gov_call(
        "withdrawDelegationRewards(address)",
        &[Token::Uint(operator.into_word().into())],
    );
    let withdraw = legacy(0, TxKind::Call(distribution::ADDRESS), 1_000_000, 0, &claim);
    let root = |epoch| map_u64(slot(26), epoch);
    let member = |epoch| map_word(root(epoch), key.into());
    let packed = |lo, hi, flag: bool| U256::from_limbs([lo, hi, u64::from(flag), 0]);
    let run = |engine: &dyn Engine, produced: bool, restart: bool| {
        let (mut state, mut tip) = (FlatState::new(), Tip::default());
        let mut hashes = Vec::new();
        for height in 1..=5 {
            if restart && matches!(height, 2 | 4) {
                state = FlatState::from_entries(state.entries());
            }
            let txs = if height == 5 {
                vec![withdraw.clone()]
            } else {
                vec![]
            };
            let keys = if produced && height <= 3 {
                vec![key]
            } else {
                vec![]
            };
            let decoded = decode(&network, test_block(height, txs)).with_producers(keys);
            let before = state.balance(&operator.into_array()).unwrap();
            let planned = plan(engine, &state, &network, &tip, decoded).unwrap();
            let result = commit(&mut state, &network, &tip, planned).unwrap();
            tip = result.tip;
            hashes.push(tip.app_hash);
            let read = |at: U256| {
                U256::from_be_bytes(
                    state
                        .storage(&distribution::ADDRESS.into_array(), &at.to_be_bytes())
                        .unwrap(),
                )
            };
            // Roads one and two share a window. The final road is a
            // separate, short window. Keep both until settlement at five.
            if height <= 4 {
                let windows = if height <= 2 { 1 } else { 2 };
                let earned = if produced { windows } else { 0 };
                assert_eq!(read(root(0)), packed(height.min(3), windows, height >= 3));
                assert_eq!(read(member(0)), packed(earned, earned, true));
            }
            let balance = |a: Address| state.balance(&a.into_array()).unwrap();
            let reserve = if matches!(height, 3 | 4) {
                POWER_REDUCTION
            } else {
                U256::ZERO
            };
            assert_eq!(balance(distribution::pending_escrow()), reserve);
            assert_eq!(balance(distribution::escrow()), U256::ZERO);
            if height >= 4 {
                assert_eq!(read(root(1)), packed(height - 3, 1, false));
                assert_eq!(read(member(1)), packed(0, 0, true));
            }
            if height == 5 {
                assert_eq!(read(root(0)), U256::ZERO);
                assert_eq!(read(member(0)), U256::ZERO);
                let receipt = &result.output.receipts[0];
                assert!(receipt.status);
                let fee = U256::from(receipt.gas_used) * receipt.effective_gas_price;
                assert_eq!(balance(dao), fee);
                assert_eq!(balance(operator), before + POWER_REDUCTION - fee);
                assert_eq!(receipt.logs[0].data, POWER_REDUCTION.to_be_bytes::<32>());
            }
        }
        hashes
    };
    let expected = run(&Sequential, true, false);
    assert_ne!(run(&Sequential, false, true)[2], expected[2]);
    assert_eq!(run(&axion_engine::Evm2Sequential, true, true), expected);
    for interpreter in [Interpreter::Revm, Interpreter::Evm2] {
        let engine = BlockStm {
            interpreter,
            min_txs: 0,
            min_gas: 0,
            ..BlockStm::default()
        };
        assert_eq!(run(&engine, true, true), expected);
        #[cfg(feature = "exact-repair")]
        assert_eq!(
            run(&axion_blockstm::ExactRepair::new(engine), true, true),
            expected
        );
    }
}

fn tipped(nonce: u64, tip: u128, to: TxKind, input: alloy_primitives::Bytes) -> Vec<u8> {
    let tx = TxLegacy {
        chain_id: Some(713_715),
        nonce,
        gas_price: 1_000_000_000 + tip,
        gas_limit: 1_000_000,
        to,
        value: U256::ZERO,
        input,
    };
    let signature = sign(&tx, 1);
    let mut raw = Vec::new();
    TxEnvelope::Legacy(tx.into_signed(signature)).encode_2718(&mut raw);
    raw
}

fn tipped_revert(nonce: u64, tip: u128) -> Vec<u8> {
    // JUMPDEST makes the charged gas odd.
    tipped(nonce, tip, TxKind::Create, hex!("5b60006000fd").into())
}

fn check_distribution(track_collected_fees: bool, settlement_offset: Option<u64>) {
    use axion_gov::{abi::Token, distribution, staking};

    let opening = U256::from(17);
    let deposit = 24;
    let unrelated = opening + U256::from(deposit);
    let reserve_deposit = U256::from(19);
    let sei = staking::POWER_REDUCTION;
    let (network, operator, dao) = distribution_network(
        track_collected_fees,
        settlement_offset,
        opening,
        reserve_deposit,
    );
    // Splitting each road separately would give the DAO one wei too little.
    let first = tipped_revert(1, 1);
    let transfer = legacy(
        0,
        TxKind::Call(distribution::FEE_COLLECTOR),
        21_000,
        deposit,
        "",
    );
    let claim = gov_call(
        "withdrawDelegationRewards(address)",
        &[Token::Uint(operator.into_word().into())],
    );
    let withdraw = |height| {
        test_block(
            height,
            vec![tipped(
                height - 1,
                2,
                TxKind::Call(distribution::ADDRESS),
                hex::decode(&claim).unwrap().into(),
            )],
        )
    };
    let mut blocks = vec![
        test_block(1, vec![transfer, legacy_transfer_from(2, 0)]),
        test_block(2, vec![first.clone(), first]),
        test_block(3, vec![tipped_revert(2, 3)]),
        withdraw(4),
    ];
    if settlement_offset.is_some() {
        // Repeated withdrawals before and after maturity must pay zero.
        blocks.extend((5..=9).map(withdraw));
    } else {
        blocks.extend([test_block(5, vec![]), test_block(6, vec![])]);
    }
    let run = |engine: &dyn Engine, restart: bool| {
        let (mut state, mut tip) = (FlatState::new(), Tip::default());
        let mut hashes = Vec::new();
        // The reference path splits the entire balance on the first close.
        let retained = if track_collected_fees {
            unrelated
        } else {
            U256::ZERO
        };
        let mut tips = unrelated - retained;
        let mut expected_dao = U256::ZERO;
        let mut expected_escrow = U256::ZERO;
        let mut pending = U256::ZERO;
        let base_fee = U256::from(1_000_000_000);
        for block in blocks.clone() {
            let height = block.height;
            let settles = height > 3 && settlement_offset == Some((height - 1) % 3);
            if restart && (height == 3 || settles) {
                state = FlatState::from_entries(state.entries());
            }
            if settles {
                assert!(!pending.is_zero());
                expected_escrow += pending;
                pending = U256::ZERO;
            }
            let before = state.balance(&operator.into_array()).unwrap();
            let result = execute(engine, &mut state, &network, &tip, block).unwrap();
            tip = result.tip;
            hashes.push(tip);
            let out = result.output;
            let balance = |a: Address| state.balance(&a.into_array()).unwrap();
            assert_eq!(
                out.receipts.len(),
                usize::from(height <= 4 || settlement_offset.is_some())
            );
            if height == 2 {
                assert_eq!(
                    result.removed[axion_ordering::Removal::Duplicate as usize],
                    1
                );
            }
            if let Some(receipt) = out.receipts.first() {
                assert_eq!(receipt.status, !matches!(height, 2 | 3));
                assert_eq!(receipt.gas_used, out.gas_used);
                let gas = U256::from(receipt.gas_used);
                let charge = gas * receipt.effective_gas_price;
                expected_dao += gas * base_fee;
                tips += charge - gas * base_fee;
                match height {
                    1 => {
                        assert_eq!(out.rejected.len(), 1);
                        assert_eq!(receipt.gas_used, 21_000);
                    }
                    2 | 3 => {
                        assert_eq!(receipt.gas_used % 2, 1);
                        assert_eq!(balance(operator), before - charge);
                    }
                    4..=9 => {
                        // This must be an F1 withdrawal, even on the first
                        // eligible road. An automatic payment would fail here.
                        assert_eq!(receipt.logs.len(), 1);
                        assert_eq!(receipt.logs[0].data, expected_escrow.to_be_bytes::<32>());
                        assert_eq!(balance(operator), before + expected_escrow - charge);
                        expected_escrow = U256::ZERO;
                    }
                    _ => unreachable!(),
                }
            }
            if height % 3 == 0 {
                expected_dao += tips >> 1;
                let mint = if height == 3 { sei } else { U256::ZERO };
                let pool = mint + tips - (tips >> 1);
                if settlement_offset.is_some() {
                    assert!(pending.is_zero());
                    pending = pool;
                } else {
                    expected_escrow += pool;
                }
                tips = U256::ZERO;
            }
            if settlement_offset.is_some() {
                assert_eq!(
                    balance(distribution::pending_escrow()),
                    reserve_deposit + pending
                );
            }
            assert_eq!(balance(dao), expected_dao);
            assert_eq!(balance(distribution::escrow()), expected_escrow);
            assert_eq!(balance(distribution::FEE_COLLECTOR), retained + tips);
        }
        hashes
    };
    let expected = run(&Sequential, false);
    assert_eq!(run(&axion_engine::Evm2Sequential, true), expected);
    let stm = BlockStm {
        min_txs: 0,
        min_gas: 0,
        ..BlockStm::default()
    };
    assert_eq!(run(&stm, true), expected);
    assert_eq!(
        run(
            &BlockStm {
                interpreter: Interpreter::Evm2,
                ..stm
            },
            true
        ),
        expected
    );
}

#[cfg(feature = "zero-downtime-upgrades")]
#[test]
fn zero_downtime_v1_to_v2_end_to_end() {
    use axion_gov::abi::Token;

    let sender = |k: u8| -> Address {
        let sk = k256::ecdsa::SigningKey::from_bytes(&[k; 32].into()).unwrap();
        let pk = sk.verifying_key().to_encoded_point(false);
        Address::from_slice(&keccak256(&pk.as_bytes()[1..])[12..])
    };
    let ops: [Address; 4] = [sender(1), sender(2), sender(3), sender(4)];
    let pubkeys: [[u8; 32]; 4] = [
        axion_crypto::ed25519_pubkey_from_seed(&[11u8; 32]),
        axion_crypto::ed25519_pubkey_from_seed(&[22u8; 32]),
        axion_crypto::ed25519_pubkey_from_seed(&[33u8; 32]),
        axion_crypto::ed25519_pubkey_from_seed(&[44u8; 32]),
    ];

    let validators_json: Vec<String> = (0..4)
        .map(|i| {
            format!(
                r#"{{"validator_key":"0x{}","evm_voter":"{:?}","evm_stake":{{"operator":"{:?}","self_delegation":"1000000000000000000","min_self_delegation":"1"}}}}"#,
                hex::encode(pubkeys[i]),
                ops[i],
                ops[i],
            )
        })
        .collect();
    let alloc_json: Vec<String> = ops
        .iter()
        .map(|a| format!(r#""{a:?}":{{"balance":"0xde0b6b3a7640000000"}}"#))
        .collect();
    let doc = format!(
        r#"{{"version":1,"chain_id":"axion-zdu-1","evm_chain_id":713715,"genesis_time":"2026-01-01T00:00:00Z","initial_height":1,"block_gas_limit":{GAS_LIMIT},"epoch":{{"epoch_length":6,"max_gas":{GAS_LIMIT},"protocol_version":1}},
        "validators":[{}],
        "evm_alloc":{{{}}},
        "evm_governance":{{"params":{{"voting_period_ns":15000000000,"expedited_voting_period_ns":1000000000,
        "min_deposit":"1000000000000","max_deposit_period_ns":1000000000,
        "min_expedited_deposit":"2000000000000","quorum":1,
        "threshold":500000000000000000,"veto_threshold":334000000000000000,
        "expedited_quorum":2,"expedited_threshold":667000000000000000}}}},
        "evm_staking":{{"params":{{"unbonding_time_ns":1000000000,"max_validators":35,"max_entries":7,"max_voting_power_ratio":"1000000000000000000","max_voting_power_enforcement_threshold":"0"}}}}}}"#,
        validators_json.join(","),
        alloc_json.join(","),
    );
    let genesis = crate::genesis::Genesis::from_bytes(doc.as_bytes()).expect("genesis");
    assert_eq!(genesis.protocol_version, 1);

    let governance = genesis
        .build_governance("", vec![], false)
        .expect("config")
        .expect("governed");
    let mut network = Network::giga_testnet_0(GAS_LIMIT);
    network.missing_account_balance = None;
    network.governance = Some(Arc::new(governance));
    network.initial_height = Some(1);
    network.alloc = Some(Arc::new(genesis.evm_alloc.clone()));
    network.genesis_protocol_version = genesis.protocol_version;
    network.epochs = Some(Arc::new(EpochParams {
        chain_id: 713715,
        first_road: 1,
        params: genesis.epoch,
        weights: pubkeys.iter().map(|k| (*k, 1)).collect(),
    }));

    let mut state = FlatState::new();
    let mut tip = Tip::default();
    let mut nonces = [0u64; 4];
    let mut next_tx_val = |idx: usize, to: Address, value: u64, input_hex: &str| -> Vec<u8> {
        let n = nonces[idx];
        nonces[idx] += 1;
        legacy_from(
            (idx + 1) as u8,
            n,
            TxKind::Call(to),
            10_000_000,
            value,
            input_hex,
        )
    };
    let deposit = 1_000_000_000_000u64;
    let run_road = |net: &Network,
                    st: &mut FlatState,
                    t: &mut Tip,
                    height: u64,
                    txs: Vec<Vec<u8>>|
     -> Result<Executed, ExecuteError> {
        let ts = 1_700_000_000 + height * 10;
        let blk = Block {
            height,
            timestamp: ts,
            time_nanos: unix_nanos(ts, 0),
            prevrandao: prevrandao(ts, 0),
            hash: [height as u8; 32],
            txs,
        };
        let follow = plan_for_follow(&Sequential, st, net, t, decode(net, blk.clone()))?;
        let sealed = seal(st, net, t, &follow)?;
        let mut replica = st.clone();
        let compact = apply_for_follow(&mut replica, follow, sealed)?;
        let out = execute(&Sequential, st, net, t, blk)?;
        assert_eq!(compact.tip, out.tip);
        assert_eq!(compact.app_data, out.app_data);
        assert_eq!(replica.entries(), st.entries());
        for (i, r) in out.output.receipts.iter().enumerate() {
            assert!(
                r.status,
                "tx {i} failed at height {height} (gas_used={})",
                r.gas_used
            );
        }
        *t = out.tip;
        Ok(out)
    };

    let epoch_version = |st: &FlatState, epoch_idx: u64| -> u64 {
        let reg = crate::epochs::read(st.view())
            .expect("read registry")
            .expect("registry row");
        reg.epochs()
            .iter()
            .find(|e| e.index == epoch_idx)
            .unwrap_or_else(|| panic!("epoch {epoch_idx} missing"))
            .protocol_version
    };

    // Road 1 (epoch 0: heights 1..=6): empty genesis block initializes gov & staking state.
    run_road(&network, &mut state, &mut tip, 1, vec![]).expect("road 1");
    assert_eq!(epoch_version(&state, 0), 1);
    assert_eq!(epoch_version(&state, 1), 1);

    // Road 2: submit plan 1 for v2 (earliest=2, expiry=6, 80%).
    let submit1 = gov_call(
        "submitProtocolUpgradeProposal(string,string,bool,uint64,uint64,uint64,uint64)",
        &[
            Token::String("v2"),
            Token::String("upgrade to v2"),
            Token::Uint(U256::ZERO),
            Token::Uint(U256::from(2)),
            Token::Uint(U256::from(2)),
            Token::Uint(U256::from(6)),
            Token::Uint(U256::from(8000)),
        ],
    );
    let vote1 = gov_call(
        "vote(uint64,int32)",
        &[Token::Uint(U256::from(1)), Token::Uint(U256::from(1))],
    );
    run_road(
        &network,
        &mut state,
        &mut tip,
        2,
        vec![next_tx_val(0, axion_gov::gov::ADDRESS, deposit, &submit1)],
    )
    .expect("road 2");
    // Road 3: all 4 vote YES (within 15s voting period).
    let votes1: Vec<Vec<u8>> = (0..4)
        .map(|i| next_tx_val(i, axion_gov::gov::ADDRESS, 0, &vote1))
        .collect();
    run_road(&network, &mut state, &mut tip, 3, votes1).expect("road 3");
    // Road 4: voting period ends at EndBlock(4) -> schedules plan_id = 1.
    run_road(&network, &mut state, &mut tip, 4, vec![]).expect("road 4");
    let slot15 = state
        .view()
        .storage(
            &axion_gov::upgrade::ADDRESS.into_array(),
            &U256::from(axion_gov::upgrade::SLOT_PENDING_PLAN_ID).to_be_bytes::<32>(),
        )
        .expect("read slot15");
    assert_eq!(U256::from_be_bytes(slot15), U256::from(1));

    // Road 5..6 (closing road of epoch 0): 3/4 validators (75% < 80%) signal plan 1 -> defers!
    let sig_p1 = gov_call(
        "signalSupport(uint64,uint64)",
        &[Token::Uint(U256::from(1)), Token::Uint(U256::from(2))],
    );
    let txs = vec![
        next_tx_val(0, axion_gov::upgrade::ADDRESS, 0, &sig_p1),
        next_tx_val(1, axion_gov::upgrade::ADDRESS, 0, &sig_p1),
        next_tx_val(2, axion_gov::upgrade::ADDRESS, 0, &sig_p1),
    ];
    run_road(&network, &mut state, &mut tip, 5, txs).expect("road 5");
    run_road(&network, &mut state, &mut tip, 6, vec![]).expect("road 6");
    assert_eq!(epoch_version(&state, 2), 1);

    // Epoch 1 (heights 7..=12): cancel plan 1 (roads 7..9), then schedule plan 2 (roads 10..12).
    let cancel1 = gov_call(
        "submitCancelProtocolUpgradeProposal(string,string,bool,uint64)",
        &[
            Token::String("cancel"),
            Token::String("bad build"),
            Token::Uint(U256::ZERO),
            Token::Uint(U256::from(1)),
        ],
    );
    let vote2 = gov_call(
        "vote(uint64,int32)",
        &[Token::Uint(U256::from(2)), Token::Uint(U256::from(1))],
    );
    // Road 7: validator 3 also signals for plan 1 (4/4 = 100% >= 80%) right before
    // submitting the cancellation, so reusing stale plan 1 signals WOULD activate
    // replacement plan 2 at road 12 if plan_id scoping were broken.
    let sig1_v3 = gov_call(
        "signalSupport(uint64,uint64)",
        &[Token::Uint(U256::from(1)), Token::Uint(U256::from(2))],
    );
    run_road(
        &network,
        &mut state,
        &mut tip,
        7,
        vec![
            next_tx_val(3, axion_gov::upgrade::ADDRESS, 0, &sig1_v3),
            next_tx_val(0, axion_gov::gov::ADDRESS, deposit, &cancel1),
        ],
    )
    .expect("road 7");
    let votes2: Vec<Vec<u8>> = (0..4)
        .map(|i| next_tx_val(i, axion_gov::gov::ADDRESS, 0, &vote2))
        .collect();
    run_road(&network, &mut state, &mut tip, 8, votes2).expect("road 8");
    run_road(&network, &mut state, &mut tip, 9, vec![]).expect("road 9");

    // Roads 10..12: schedule replacement plan 2.
    let submit2 = gov_call(
        "submitProtocolUpgradeProposal(string,string,bool,uint64,uint64,uint64,uint64)",
        &[
            Token::String("v2-fix"),
            Token::String("replacement"),
            Token::Uint(U256::ZERO),
            Token::Uint(U256::from(2)),
            Token::Uint(U256::from(3)),
            Token::Uint(U256::from(6)),
            Token::Uint(U256::from(8000)),
        ],
    );
    let vote3 = gov_call(
        "vote(uint64,int32)",
        &[Token::Uint(U256::from(3)), Token::Uint(U256::from(1))],
    );
    run_road(
        &network,
        &mut state,
        &mut tip,
        10,
        vec![next_tx_val(0, axion_gov::gov::ADDRESS, deposit, &submit2)],
    )
    .expect("road 10");
    let votes3: Vec<Vec<u8>> = (0..4)
        .map(|i| next_tx_val(i, axion_gov::gov::ADDRESS, 0, &vote3))
        .collect();
    run_road(&network, &mut state, &mut tip, 11, votes3).expect("road 11");
    // Road 12 (closing road of epoch 1): proposal 3 passes -> schedules plan_id = 2.
    // Stale plan_id = 1 signals MUST NOT activate plan_id = 2!
    run_road(&network, &mut state, &mut tip, 12, vec![]).expect("road 12");
    assert_eq!(epoch_version(&state, 3), 1);

    // Epoch 2 (heights 13..=18): all 4 signal plan 2, then validator 4 withdraws -> 75% < 80%.
    let sig_p2 = gov_call(
        "signalSupport(uint64,uint64)",
        &[Token::Uint(U256::from(2)), Token::Uint(U256::from(2))],
    );
    let all_sig: Vec<Vec<u8>> = (0..4)
        .map(|i| next_tx_val(i, axion_gov::upgrade::ADDRESS, 0, &sig_p2))
        .collect();
    run_road(&network, &mut state, &mut tip, 13, all_sig).expect("road 13");
    let withdraw = gov_call("withdrawSignal(uint64)", &[Token::Uint(U256::from(2))]);
    run_road(
        &network,
        &mut state,
        &mut tip,
        14,
        vec![next_tx_val(3, axion_gov::upgrade::ADDRESS, 0, &withdraw)],
    )
    .expect("road 14");
    for h in 15..=18 {
        run_road(&network, &mut state, &mut tip, h, vec![]).expect("epoch 2");
    }
    assert_eq!(epoch_version(&state, 4), 1);

    // Epoch 3 (heights 19..=24): validator 4 re-signals plan 2 -> 100% >= 80% -> locks v2 on epoch 5!
    run_road(
        &network,
        &mut state,
        &mut tip,
        19,
        vec![next_tx_val(3, axion_gov::upgrade::ADDRESS, 0, &sig_p2)],
    )
    .expect("road 19");
    for h in 20..=24 {
        run_road(&network, &mut state, &mut tip, h, vec![]).expect("epoch 3");
    }
    assert_eq!(epoch_version(&state, 5), 2);

    // Epoch 4 (heights 25..=30) is still v1: an un-upgraded binary (max=1) still executes cleanly!
    let mut lagging_binary = network.clone();
    lagging_binary.supported_protocol_versions =
        crate::epochs::SupportedProtocolVersions::new(0, 1);
    for h in 25..=30 {
        run_road(&lagging_binary, &mut state, &mut tip, h, vec![]).expect("epoch 4 on lagging");
    }

    // Road 31 (first road of epoch 5, v2): lagging binary HALTS; upgraded binary (0..=2) succeeds!
    let err = run_road(&lagging_binary, &mut state, &mut tip, 31, vec![])
        .expect_err("lagging binary must halt at v2 activation");
    assert!(format!("{err:?}").contains("unsupported protocol version 2"));
    run_road(&network, &mut state, &mut tip, 31, vec![]).expect("upgraded binary runs epoch 5");
}

fn autobahn_param_change(length: u64) -> Vec<Vec<u8>> {
    use axion_gov::abi::Token;

    let gov = TxKind::Call(axion_gov::gov::ADDRESS);
    let epoch_len = U256::from(length).to_be_bytes::<32>();
    let lane_range = U256::from(12u64).to_be_bytes::<32>();
    let max_txs = U256::from(1_500u64).to_be_bytes::<32>();
    let submit = gov_call(
        "submitParamChangeProposal(string,string,bool,(string,string,bytes)[])",
        &[
            Token::String("autobahn"),
            Token::String("update"),
            Token::Uint(U256::ZERO),
            Token::Array(vec![
                Token::Tuple(vec![
                    Token::String("autobahn"),
                    Token::String("epoch_length"),
                    Token::Bytes(&epoch_len),
                ]),
                Token::Tuple(vec![
                    Token::String("autobahn"),
                    Token::String("lane_range_cap"),
                    Token::Bytes(&lane_range),
                ]),
                Token::Tuple(vec![
                    Token::String("autobahn"),
                    Token::String("max_txs"),
                    Token::Bytes(&max_txs),
                ]),
            ]),
        ],
    );
    let vote = gov_call(
        "vote(uint64,int32)",
        &[Token::Uint(U256::from(1)), Token::Uint(U256::from(1))],
    );

    let deposit = 10_000_000_000_000_000_000u64;
    vec![
        legacy(0, gov, 10_000_000, deposit, &submit),
        legacy(1, gov, 10_000_000, 0, &vote),
    ]
}

/// A passed param-change proposal updating `autobahn` takes effect on epoch
/// N+2 when epoch N closes, leaving epochs N and N+1 unchanged.
#[test]
fn autobahn_param_change_takes_effect_on_next_derived_epoch() {
    let key = axion_crypto::ed25519_pubkey_from_seed(&[1u8; 32]);
    let mut network = governed_with_epoch_length(crate::governance::RELEASE_NAMES, 3);
    network.epochs = Some(Arc::new(EpochParams {
        chain_id: 713715,
        first_road: 1,
        params: crate::epochs::ConsensusParams {
            epoch_length: 3,
            max_gas: GAS_LIMIT,
            ..Default::default()
        },
        weights: vec![(key, 1)],
    }));

    let start = 1_700_000_000u64;
    let blocks = [
        // Road 1 (epoch 0): genesis writes initial autobahn params (epoch_length=3) in EndBlock.
        (1, start, vec![]),
        // Road 2 (epoch 0): submit param-change proposal and vote yes.
        (2, start + 1, autobahn_param_change(5)),
        // Road 3 (closes epoch 0): voting period ends in EndBlock, applies autobahn params,
        // and epoch 2 is derived from post-block params (epoch_length=5, lane_range_cap=12, max_txs=1500).
        (3, start + 1 + 48 * 3_600, vec![]),
    ];

    let run = |engine: &dyn Engine| {
        let (mut state, mut tip) = (FlatState::new(), Tip::default());
        let mut hashes = Vec::new();
        for (height, timestamp, txs) in blocks.clone() {
            let block = Block {
                height,
                timestamp,
                time_nanos: timestamp * 1_000_000_000,
                prevrandao: [0; 32],
                hash: [height as u8; 32],
                txs,
            };
            let executed = execute(engine, &mut state, &network, &tip, block).expect("executes");
            assert!(
                executed.output.receipts.iter().all(|r| r.status),
                "road {height}"
            );
            tip = executed.tip;
            hashes.push(executed.tip.app_hash);
        }
        let registry = crate::epochs::read(state.view())
            .expect("read registry")
            .expect("registry written");
        let epochs = registry.epochs();
        assert_eq!(epochs.len(), 3);
        // Epochs 0 and 1 keep genesis params (length 3, roads 1..4 and 4..7).
        assert_eq!(
            (epochs[0].index, epochs[0].first_road, epochs[0].next_road),
            (0, 1, 4)
        );
        assert_eq!(epochs[0].params.epoch_length, 3);
        assert_eq!(
            (epochs[1].index, epochs[1].first_road, epochs[1].next_road),
            (1, 4, 7)
        );
        assert_eq!(epochs[1].params.epoch_length, 3);
        // Epoch 2 adopts the governance-updated params (length 5, roads 7..12).
        assert_eq!(
            (epochs[2].index, epochs[2].first_road, epochs[2].next_road),
            (2, 7, 12)
        );
        assert_eq!(epochs[2].params.epoch_length, 5);
        assert_eq!(epochs[2].params.lanes.range(), 12);
        assert_eq!(epochs[2].params.max_txs, 1_500);
        hashes
    };
    let seq = run(&Sequential);
    assert_eq!(seq, run(&BlockStm::default()));
}

fn weighted_network() -> (Network, Address, Address) {
    let (mut network, operator, dao) = distribution_network(true, Some(1), U256::ZERO, U256::ZERO);
    let settings = Arc::get_mut(network.governance.as_mut().unwrap())
        .unwrap()
        .distribution
        .as_mut()
        .unwrap();
    settings.production_window = Some(2);
    settings.participation = Some(Participation {
        activity_weights: [2, 3, 5],
        evidence_grace: 1,
    });
    network.reward_domain = Some([90; 32]);
    (network, operator, dao)
}

fn reward_signature(epoch: u64, digest: Hash) -> axion_p2p::autobahn::Signature {
    use axion_p2p::autobahn::{PublicKey, Signature};
    Signature {
        key: Some(PublicKey {
            ed25519: Some(axion_crypto::ed25519_pubkey_from_seed(&[1; 32]).to_vec()),
        }),
        sig: Some(axion_p2p::hot::sign(epoch, &[1; 32], &digest)),
    }
}

fn app_evidence(domain: Hash, epoch: u64, road: u64, app: Hash) -> Evidence {
    use axion_p2p::autobahn::{msg_hash, AppProposal, MsgKind, SignedAppVote};
    let msg = AppProposal {
        chain_id: Some(713715),
        epoch_index: Some(epoch),
        road_index: Some(road),
        app_hash: Some(app.to_vec()),
    };
    Evidence::app(
        domain,
        &[1; 32],
        SignedAppVote {
            sig: Some(reward_signature(epoch, msg_hash(MsgKind::AppVote, &msg))),
            msg: Some(msg),
        },
    )
}

#[test]
fn failed_parent_seal_takes_precedence_over_child_preparation() {
    let (network, ..) = weighted_network();
    let tip = Tip::default();
    let sealer = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap();
    let road = decode(&network, test_block(1, vec![]))
        .with_producers(vec![])
        .with_reward_evidence(vec![]);
    let p = plan(&Sequential, &FlatState::new(), &network, &tip, road).unwrap();
    // A different revision rejects both the seal and the post-parent view.
    let state = FlatState::new();
    let next = decode(&network, test_block(2, vec![]));
    let ((sealed, ..), (child, ..)) =
        seal_and_plan(&Sequential, &sealer, &state, &network, &tip, &p, next);
    assert!(sealed.is_err());
    assert!(matches!(
        child,
        Err(ExecuteError::Apply(BlockError::Internal(why))) if why == "parent seal failed"
    ));
}

#[test]
fn weighted_rewards_follow_changed_epoch_lengths() {
    use axion_gov::{distribution, staking::POWER_REDUCTION};

    // Epoch 2 starts at road 7. Only its last road earns production and an
    // app vote. With weights [2,3,5], a 60 wei pool pays 10 for 1/3 windows
    // and 1/5 votes, or 27 for 1/1 windows and 1/2 votes.
    for (length, expected) in [(5, 10), (2, 27)] {
        let (mut network, operator, _) = weighted_network();
        let key = network.epochs.as_ref().unwrap().weights[0].0;
        let domain = network.reward_domain.unwrap();
        let funds = POWER_REDUCTION * U256::from(20);
        let (incoming, create) = replacement_validator(&mut network, operator, funds);
        let timestamp = |h: u64| 1_700_000_000 + h + if h >= 3 { 48 * 3_600 } else { 0 };
        let gov = Arc::get_mut(network.governance.as_mut().unwrap()).unwrap();
        gov.distribution.as_mut().unwrap().release_schedule[0] = distribution::ReleasePeriod {
            start_time: timestamp(7) * 1_000_000_000,
            end_time: timestamp(8) * 1_000_000_000,
            amount: U256::from(60),
        };
        let (mut state, mut tip) = (FlatState::new(), Tip::default());
        let close = 6 + length;
        let mut piped = None;
        for height in 1..=close + 2 {
            let txs = match height {
                2 => autobahn_param_change(length),
                // Apply in epoch 1 so the incoming validator serves epoch 3.
                5 => vec![create.clone()],
                _ => vec![],
            };
            let mut block = test_block(height, txs);
            block.timestamp = timestamp(height);
            block.time_nanos = block.timestamp * 1_000_000_000;
            let lanes = if height == close { vec![key] } else { vec![] };
            let votes = if height == close + 1 {
                state = FlatState::from_entries(state.entries());
                let registry = crate::epochs::read(state.view()).unwrap().unwrap();
                assert_eq!(registry.epoch_at(close).unwrap().members[0].key, key);
                assert_eq!(registry.epoch_at(height).unwrap().members[0].key, incoming);
                vec![app_evidence(domain, 2, close, tip.app_hash)]
            } else {
                vec![]
            };
            let road = decode(&network, block)
                .with_producers(lanes)
                .with_reward_evidence(votes);
            let p = plan(&Sequential, &state, &network, &tip, road).unwrap();
            if height == close {
                // Sign the reference hash before running the overlapping path.
                let app = seal(&state, &network, &tip, &p).unwrap().app_data().hash();
                let mut child = test_block(close + 1, vec![]);
                child.timestamp = timestamp(close + 1);
                child.time_nanos = child.timestamp * 1_000_000_000;
                let next = decode(&network, child)
                    .with_producers(vec![])
                    .with_reward_evidence(vec![app_evidence(domain, 2, close, app)]);
                let sealer = rayon::ThreadPoolBuilder::new()
                    .num_threads(1)
                    .build()
                    .unwrap();
                let ((sealed, ..), (next, ..)) =
                    seal_and_plan(&Sequential, &sealer, &state, &network, &tip, &p, next);
                assert_eq!(sealed.unwrap().app_data().hash(), app);
                piped = Some(next.unwrap());
            } else if height == close + 1 {
                let piped = piped.take().unwrap();
                assert_eq!(piped.pending().changes(), p.pending().changes());
            }
            let result = commit(&mut state, &network, &tip, p).unwrap();
            tip = result.tip;
            if height == 2 {
                assert_eq!(result.output.receipts.len(), 2);
                assert!(result.output.receipts.iter().all(|r| r.status));
            }
            if height == close {
                assert_eq!(
                    state
                        .balance(&distribution::pending_escrow().into_array())
                        .unwrap(),
                    U256::from(60)
                );
            }
        }
        assert_eq!(
            state.balance(&distribution::escrow().into_array()).unwrap(),
            U256::from(expected)
        );
    }
}

#[test]
fn signed_participation_pays_once_after_replay_and_pipelining() {
    use axion_gov::{abi::Token, distribution, staking::POWER_REDUCTION};
    use axion_p2p::autobahn::{
        hash, msg_hash, CommitVote, MsgKind, RoadBlockHeader, SignedCommitVote, Timestamp,
    };
    let (network, operator, dao) = weighted_network();
    let domain = network.reward_domain.unwrap();
    let key = network.epochs.as_ref().unwrap().weights[0].0;
    let header = |height: u64| RoadBlockHeader {
        chain_id: Some(713715),
        index: Some(height),
        epoch_index: Some((height - 1) / 3),
        timestamp: Some(Timestamp {
            seconds: Some(1_700_000_000 + height as i64),
            nanos: Some(0),
        }),
        ..Default::default()
    };
    let consensus = |road, chain| {
        let msg = CommitVote {
            header: Some(header(road)),
            view_number: Some(7),
        };
        Evidence::commit(
            chain,
            &[1; 32],
            SignedCommitVote {
                sig: Some(reward_signature(0, msg_hash(MsgKind::CommitVote, &msg))),
                msg: Some(msg),
            },
        )
    };
    let attestation = |road, app| app_evidence(domain, 0, road, app);
    let claim = gov_call(
        "withdrawDelegationRewards(address)",
        &[Token::Uint(operator.into_word().into())],
    );
    let withdraw = |nonce| {
        legacy(
            nonce,
            TxKind::Call(distribution::ADDRESS),
            1_000_000,
            0,
            &claim,
        )
    };
    let txs = [
        vec![tipped_revert(0, 1)],
        vec![tipped_revert(1, 3)],
        vec![tipped_revert(2, 5)],
        vec![withdraw(3)], // Still in the evidence grace period.
        vec![],            // Settlement publishes the F1 credit.
        vec![withdraw(4)],
        vec![withdraw(5)], // Replay cannot pay the same credit again.
    ];
    let decoded = |height: u64, records: Vec<Evidence>| {
        let mut block = test_block(height, txs[height as usize - 1].clone());
        block.hash = hash(&header(height));
        let lanes = if height == 1 { vec![key] } else { vec![] };
        decode(&network, block)
            .with_producers(lanes)
            .with_reward_evidence(records)
    };
    let state = FlatState::new();
    let missing = decode(&network, test_block(1, vec![])).with_producers(vec![key]);
    assert!(plan(&Sequential, &state, &network, &Tip::default(), missing).is_err());

    // A duplicate, a conflicting app hash, an authentic vote bound to
    // another genesis and an authentic late vote all earn zero extra credit.
    let records = |height, parent| match height {
        2 => vec![
            consensus(1, domain),
            consensus(1, domain),
            attestation(1, [0xee; 32]),
        ],
        3 => vec![consensus(2, domain), attestation(2, parent)],
        4 => vec![
            consensus(3, [0x55; 32]),
            attestation(3, parent),
            attestation(3, parent),
        ],
        5 => vec![consensus(3, domain)],
        _ => vec![],
    };
    let (mut state, mut tip) = (state, Tip::default());
    let mut hashes = vec![];
    let base_fee = U256::from(1_000_000_000);
    let mut tips = U256::ZERO;
    let mut dao_due = U256::ZERO;
    let mut pending = U256::ZERO;
    let mut claimable = U256::ZERO;
    // The operator starts with 3 SEI and self-delegates one at genesis.
    let mut liquid = POWER_REDUCTION * U256::from(2);
    for height in 1..=txs.len() as u64 {
        if matches!(height, 4 | 6 | 7) {
            state = FlatState::from_entries(state.entries());
        }
        let road = decoded(height, records(height, tip.app_hash));
        let p = plan(&Sequential, &state, &network, &tip, road).unwrap();
        let result = commit(&mut state, &network, &tip, p).unwrap();
        tip = result.tip;
        hashes.push(tip.app_hash);
        let receipts = &result.output.receipts;
        assert_eq!(receipts.len(), usize::from(height != 5));
        if let Some(receipt) = receipts.first() {
            let gas = U256::from(receipt.gas_used);
            dao_due += gas * base_fee;
            assert_eq!(receipt.status, height > 3);
            if height <= 3 {
                let price = U256::from(2 * height - 1);
                assert_eq!(receipt.effective_gas_price, base_fee + price);
                assert_eq!(receipt.gas_used % 2, 1);
                tips += gas * price;
            } else {
                assert_eq!(receipt.effective_gas_price, base_fee);
                assert_eq!(receipt.logs.len(), 1);
                assert_eq!(receipt.logs[0].data, claimable.to_be_bytes::<32>());
                claimable = U256::ZERO;
            }
        }
        if height == 3 {
            // Split once over three odd tips. The pool gets the spare wei.
            dao_due += tips >> 1;
            pending = POWER_REDUCTION + tips - (tips >> 1);
            liquid += POWER_REDUCTION;
            tips = U256::ZERO;
        }
        if height == 5 {
            // Production 1/2, certified commits 2/3, app votes 2/3.
            claimable = pending * U256::from(19) / U256::from(30);
            dao_due += pending - claimable;
            pending = U256::ZERO;
        }
        let balance = |a: Address| state.balance(&a.into_array()).unwrap();
        assert_eq!(balance(distribution::FEE_COLLECTOR), tips);
        assert_eq!(balance(distribution::pending_escrow()), pending);
        assert_eq!(balance(distribution::escrow()), claimable);
        assert_eq!(balance(dao), dao_due);
        assert_eq!(
            balance(operator) + tips + pending + claimable + dao_due,
            liquid
        );
    }

    let expected = state.entries();
    let sealer = rayon::ThreadPoolBuilder::new()
        .num_threads(2)
        .build()
        .unwrap();
    let run = |engine: &dyn Engine| {
        let (mut state, mut tip) = (FlatState::new(), Tip::default());
        let mut p = plan(engine, &state, &network, &tip, decoded(1, vec![])).unwrap();
        assert!(plan_next(engine, &state, &network, &p, decoded(2, vec![])).is_err());
        for (i, app) in hashes.iter().take(hashes.len() - 1).enumerate() {
            let height = i as u64 + 2;
            let next = decoded(height, records(height, *app));
            let ((seal, ..), (next, ..)) =
                seal_and_plan(engine, &sealer, &state, &network, &tip, &p, next);
            tip = apply(&mut state, p, seal.unwrap()).unwrap().tip;
            assert_eq!(tip.app_hash, *app);
            p = next.unwrap();
        }
        let last = commit(&mut state, &network, &tip, p).unwrap();
        assert_eq!(last.tip.app_hash, *hashes.last().unwrap());
        assert_eq!(state.entries(), expected);
    };
    run(&Sequential);
    run(&axion_engine::Evm2Sequential);
    for interpreter in [Interpreter::Revm, Interpreter::Evm2] {
        run(&BlockStm {
            interpreter,
            min_txs: 0,
            min_gas: 0,
            ..Default::default()
        });
    }
}

#[cfg(feature = "bud-proofs")]
#[test]
fn seal_with_bud_matches_seal_and_builds_verifiable_proofs() {
    let network = Network::giga_testnet_0(1);
    let mut state = FlatState::new();
    let tip = Tip::default();
    let block = Block {
        height: 1,
        timestamp: 1_700_000_001,
        time_nanos: 1_700_000_001 * 1_000_000_000,
        prevrandao: [0; 32],
        hash: [0x11; 32],
        txs: Vec::new(),
    };
    let planned = plan(&Sequential, &state, &network, &tip, decode(&network, block)).unwrap();

    let plain = seal(&state, &network, &tip, &planned).unwrap();
    assert!(plain.bud_block().is_none());

    let retained = seal_with_bud(&state, &network, &tip, &planned, true).unwrap();
    assert_eq!(retained.app_data(), plain.app_data());
    assert_eq!(retained.app_data().hash(), plain.app_data().hash());

    let executed = apply(&mut state, planned, retained).unwrap();
    let bud_block = executed.bud_block.as_ref().expect("bud block retained");
    assert_eq!(bud_block.app_data, executed.app_data);
    assert_eq!(bud_block.tree.bud_hash(), executed.bud_hash);
    assert!(!bud_block.budlets.is_empty());

    let app_hash = executed.app_data.hash();
    for budlet in &bud_block.budlets {
        let proof = bud_block.prove(&budlet.key).unwrap().unwrap();
        assert_eq!(proof.verify(&executed.bud_hash), Ok(true));
        let sp = bud_block.state_proof(&budlet.key).unwrap().unwrap();
        assert!(sp.verify(&app_hash, network.evm.chain_id));
        assert_eq!(sp.value_at(1), Some(budlet.value.as_slice()));
    }
    assert_eq!(bud_block.prove(b"absent-key").unwrap(), None);
    assert_eq!(bud_block.state_proof(b"absent-key").unwrap(), None);

    // Block 2 on populated state: updates existing rows (non-empty `previous`
    // and `not_modified_since == 1`) alongside new rows, confirming hash parity
    // between `seal` and `seal_with_bud` across multi-block state transitions.
    let tip2 = executed.tip;
    let block2 = Block {
        height: 2,
        timestamp: 1_700_000_002,
        time_nanos: 1_700_000_002 * 1_000_000_000,
        prevrandao: [0; 32],
        hash: [0x22; 32],
        txs: Vec::new(),
    };
    let planned2 = plan(
        &Sequential,
        &state,
        &network,
        &tip2,
        decode(&network, block2),
    )
    .unwrap();
    let plain2 = seal(&state, &network, &tip2, &planned2).unwrap();
    let retained2 = seal_with_bud(&state, &network, &tip2, &planned2, true).unwrap();
    assert_eq!(retained2.app_data(), plain2.app_data());
    assert_eq!(retained2.app_data().hash(), plain2.app_data().hash());

    let executed2 = apply(&mut state, planned2, retained2).unwrap();
    let bud2 = executed2.bud_block.as_ref().expect("bud block 2 retained");
    assert!(
        bud2.budlets
            .iter()
            .any(|b| !b.previous.is_empty() && b.not_modified_since == 1),
        "expected updated existing row with non-empty previous and since == 1"
    );
    let app_hash2 = executed2.app_data.hash();
    for budlet in &bud2.budlets {
        let sp = bud2.state_proof(&budlet.key).unwrap().unwrap();
        assert!(sp.verify(&app_hash2, network.evm.chain_id));
        assert_eq!(sp.value_at(2), Some(budlet.value.as_slice()));
        if !budlet.previous.is_empty() {
            assert_eq!(sp.value_at(1), Some(budlet.previous.as_slice()));
        }
    }
}

#[cfg(feature = "zero-downtime-upgrades")]
#[test]
fn upgrade_clear_wins_over_a_same_road_write() {
    let addr = axion_gov::upgrade::ADDRESS.into_array();
    let slot = U256::from(axion_gov::upgrade::SLOT_PENDING_VERSION).to_be_bytes();
    let write = |value| Write {
        key: storage_key(&addr, &slot).to_vec(),
        value,
    };
    let mut state = FlatState::new();
    state.apply(1, &[write(Some(vec![1; 32]))]).unwrap();
    let mut writes = vec![write(Some(vec![2; 32]))];
    let view = state.view();
    let staged = view.stage(2, &[("evm", &writes)]).unwrap();
    let staged = stage_upgrade_clears(view, 2, staged, &mut writes, vec![write(None)]).unwrap();
    assert_eq!(writes.len(), 2);
    assert_eq!(staged.changes().len(), 1);
    let (_, old, new) = &staged.changes()[0];
    assert_eq!(&old.as_ref().unwrap().1[9..], &[1; 32]);
    assert!(new.is_none());
    let mut reference = state.clone();
    reference.apply(2, &writes).unwrap();
    state.apply_pending(staged).unwrap();
    assert_eq!(state.entries(), reference.entries());
    assert_eq!(state.checksum(), reference.checksum());
}

#[test]
fn follower_and_owned_plans_agree_on_writes_and_seals() {
    let network = Network::giga_testnet_0(GAS_LIMIT);
    let mut state = FlatState::new();
    let mut tip = Tip::default();
    for (i, txs) in [
        vec![legacy_transfer(1), legacy_transfer(0)],
        vec![legacy(
            2,
            TxKind::Create,
            200_000,
            0,
            "600160005560aa60006000a160fe60005360016000f3",
        )],
        vec![legacy_transfer(2)],
        vec![],
    ]
    .into_iter()
    .enumerate()
    {
        let block = test_block(i as u64 + 1, txs);
        let full = plan(
            &Sequential,
            &state,
            &network,
            &tip,
            decode(&network, block.clone()),
        )
        .unwrap();
        let follow =
            plan_for_follow(&Sequential, &state, &network, &tip, decode(&network, block)).unwrap();
        assert_eq!(follow.pending().changes(), full.pending().changes());
        let (Changes::Compact(evm), Changes::Owned(_, writes)) = (&follow.changes, &full.changes)
        else {
            panic!("expected compact and owned staging");
        };
        assert_eq!(&evm.writes().to_vec(), writes);
        let sealed = seal(&state, &network, &tip, &follow).unwrap();
        let mut reference = state.clone();
        let expected = commit(&mut reference, &network, &tip, full).unwrap();
        let actual = apply_for_follow(&mut state, follow, sealed).unwrap();
        assert_eq!(actual.tip, expected.tip);
        assert_eq!(actual.app_data, expected.app_data);
        assert_eq!(actual.output.receipts, expected.output.receipts);
        assert_eq!(actual.output.rejected, expected.output.rejected);
        assert_eq!(actual.output.evm_lattice, expected.output.evm_lattice);
        assert_eq!(state.entries(), reference.entries());
        tip = actual.tip;
    }
}
