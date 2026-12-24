use super::*;
use alloy_consensus::{SignableTransaction, TxEnvelope, TxLegacy};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{address, hex, Address, Signature, TxKind};
use axion_blockstm::{BlockStm, Interpreter};
use axion_engine::{Engine, Sequential};
use k256::ecdsa::SigningKey;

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

// These fixtures keep the original transactions and receipts. State,
// BUD and chained app hashes were recomputed with the chapter 02
// registry bytes (including field 5), not replayed on the old node.
/// Blocks run by sei-chain's EVM-only app (d1142e120) with the default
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
            "0a5d898d948bc6f8fb931e6c421035cc88ac03a4479b3fbfcc915414ecdd3c3d",
            "0dba6e7565b825976cd56144ea7f428129388785809f44d8d5bc420249b9d721",
            "7ac520baa998e5b7bb388b5d0cda49fa458b5729d2f9674af0ced2333db029bd",
            "c975ac3c39cf6861458681fbf4e1876fbd884363d687f546e5217d4f46f10432",
            "f6f677158259f20cccb840e37736bf27830ca70630263e7fbda1d13d7ac7229a",
        ),
        (
            vec![legacy_transfer(1)],
            "d147a2fa8a883ccd7632bc0e092530c7268137f5aa372f7e8f956e82bf5b04c2",
            "9841421fbd91c020271432be174bd42b3810fdad702bc830dd9836633532cf39",
            "7e2d2003f1744f035927f1c393026b7bb28bcabfc2c544d330973dbe99a58da7",
            "9f16add2e709f5ab1f19738f6582eec8caf098a8621da124e611149602db86dd",
            "4661efa511794ba0b6d01da751b930fb9d62ab226eae407b7feb0f3520e1f27e",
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
            "a7c0563d9a89a66c336340ba60949b10252aa920a84db116324c16875aa86c9a",
            "f4f4e93b6eebf648332dcc9dba2a6acaa17c27f047f6f47cced6d9cbf2a8f4e7",
            "95989206f9b918078ebd59551d15d37ad1ce4a0726fb04ad81265d247169f024",
            "8c1ca704c7b876901877d831fd4204264450738075ec1cd4332da0a9e0e3cf8f",
            "244c4ff55d9ec096ce8586b2414807b4dd281ca45b4231ec80750470c60f6118",
        ),
        (
            vec![],
            "8f8769b10a3b28ab44ff79cb867492bf8d59a857b6488cfb4954aab0f7932bb8",
            "68aaea699e0be24f96b83e1b59de840dabd5c24101d01f978d0693cc871e846f",
            "63ab178800c875a72ae1c32102bb76b43baa7aa581dc375ccde15009a6d95b5b",
            "9f16add2e709f5ab1f19738f6582eec8caf098a8621da124e611149602db86dd",
            "5c98a7c917957afeb38b8c33f2e9c0e3928765c5c034f629f1ce4ba5d503c4ff",
        ),
    ];
    let mut network = Network::giga_testnet_0(GAS_LIMIT);
    network.initial_height = Some(1);
    network.epochs = two_validator_epochs(1_000);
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

/// App hashes of blocks run by sei-chain's EVM-only app (d1142e120) from
/// InitChain at height 1, with epochs of 1000 roads and an `evm_alloc` of 2^70 wei for the test
/// signer and 7 wei for 0x…02: a transfer from the signer beside one from
/// an account the alloc does not fund, another transfer, and an empty
/// block.
#[test]
fn matches_sei_chain_with_an_alloc() {
    let signer = address!("1a642f0E3c3aF545E7AcBD38b07251B3990914F1");
    let other = address!("0000000000000000000000000000000000000002");
    let mut network = Network::giga_testnet_0(GAS_LIMIT);
    network.initial_height = Some(1);
    network.epochs = two_validator_epochs(1_000);
    network.missing_account_balance = None;
    network.alloc = Some(Arc::new(Alloc::from_balances(
        1,
        vec![(other, U256::from(7)), (signer, U256::from(1) << 70)],
    )));
    let expected = [
        (
            vec![legacy_transfer(0), legacy_transfer_from(2, 0)],
            "b80600c32c1009aa35efbdbddd19b715560f6cbc6901af6f6dd308808d6b78b5",
            "27b8b65384869857f997e1bbdd8aec80a593c82bb5bda8445d1f450e88722ba4",
            "afa0f82d279e69c633f7198b6a69568c170a18b6a13cbc146b152226de5c91f3",
            "b1b9e8e09b7845fe8ed30dbd5e746127c786926f2b591ff290ab4386c70576f7",
            "5ed3a55c576bb50cef1115965368ae454767342daa3cb9bbf9d7b2b3935c28fb",
        ),
        (
            vec![legacy_transfer(1)],
            "ec2fb38063d7e42e6e991518a671274598cf1b1a4559850a7bbbd29697423afa",
            "f281c0c16cbe0e9ef1dab6e81542042d6fda3ecdb2fa90d6b8b2905a31e17231",
            "6bc38578984023270726d76ac06617687faf696249bce4ace8660c359a8ad144",
            "708a2ff649c0599db26fa23b40113ed9013d31568a3a7d781d94ce1e7a5f705f",
            "c9cdd2566b9213e96d9be43422091b559147042e6c22522a0754aa426a605f09",
        ),
        (
            vec![],
            "acbfd9ea369e1950ba0f56e05c2951ee16cefc68e056f0560d6e9d06f8a5a813",
            "c184b52dc7f835856a26b872b2deb8bd235d39d6aa97e76fae5963e39464d52b",
            "eafa6758f9a9ea80a32d71e6576859c676ecb5ab6d41aff8d7da3276f10a45db",
            "9f16add2e709f5ab1f19738f6582eec8caf098a8621da124e611149602db86dd",
            "834848c6d5d383b73b275668508ffce17373eb8a7144297aebd02aee414780cc",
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
            "a166444b5f0b29daf3527a3273bab500b4f818bfb0bb089bf2f71c074baf7a8f",
            "4e8b395c1e023f1123ac581257a818db5562e7846db47c7a634aab87a896a9c3",
            "b1b9e8e09b7845fe8ed30dbd5e746127c786926f2b591ff290ab4386c70576f7",
            "cd0a85c124221172994c33816b887fb921f43863da41ba9ae8dab31c95025b90",
        ),
        (
            vec![legacy_transfer(1)],
            "ec2fb38063d7e42e6e991518a671274598cf1b1a4559850a7bbbd29697423afa",
            "4c02e7e81f9e9b23886e08b7b603d0a01c8238175334b98e3f83e348da1398b4",
            "6bc38578984023270726d76ac06617687faf696249bce4ace8660c359a8ad144",
            "708a2ff649c0599db26fa23b40113ed9013d31568a3a7d781d94ce1e7a5f705f",
            "7e9fe9116304f7f165b74751d353bff61b0d8e5f82d07041eb5198096b2b342f",
        ),
        (
            vec![],
            "acbfd9ea369e1950ba0f56e05c2951ee16cefc68e056f0560d6e9d06f8a5a813",
            "7934d8dd95c8cad104660524bf850b002f600cb638a78ba3d9a7db87816a813d",
            "eafa6758f9a9ea80a32d71e6576859c676ecb5ab6d41aff8d7da3276f10a45db",
            "9f16add2e709f5ab1f19738f6582eec8caf098a8621da124e611149602db86dd",
            "8ea79199ce59110aa985853416ee5f808c8b82161079eb7f49ef4ed0a84818ce",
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

/// Empty blocks from sei-chain's EVM-only app (d1142e120), with hashes
/// recomputed for the field-5 registry. The fixture starts at
/// InitChain at height 1, with two validators of weight 1 and epochs of
/// 3 roads: roads 1, 3 and 6 write the epoch registry row.
#[test]
fn commits_the_epoch_registry_at_genesis_and_rollover() {
    let mut network = Network::giga_testnet_0(GAS_LIMIT);
    network.initial_height = Some(1);
    network.epochs = two_validator_epochs(3);
    check(
        &network,
        [
            (
                Vec::new(),
                "89e6383fb43a0e8847f6f82693675c5d47bbe859c235c0cfe8cf870207345e2b",
                "9ea8059d79745f90d6b846d758280e14132a4f0b222811920cd68a508c4689cd",
                "90aacf45d1d0707ecb55ac4a59ef28bd3ef22894a8429afd12740e4c2b04fca9",
                "9f16add2e709f5ab1f19738f6582eec8caf098a8621da124e611149602db86dd",
                "2c84a31271f9c1b80464f7210e46ecdd3e0da02bb312c3d711c10841b709273b",
            ),
            (
                Vec::new(),
                "4a3722b416f11edded99250d9a668fc814aa4f4e0b703e4f177d5ef3ff3ec7f5",
                "b8b8a06dfad687962c2f31342f1bd5c3b664594e6039364813bfc13920f223d4",
                "31ef5de0827daa670b30f6635ad7c76d33aa430e38a35092cab9515ae3d8035e",
                "9f16add2e709f5ab1f19738f6582eec8caf098a8621da124e611149602db86dd",
                "d802a8efaa336a428cb0363930761943ea83b26af655ba9ebf701dcf1cf63b65",
            ),
            (
                Vec::new(),
                "3f06e3e3b85b50e080e73bf70963fcb07943bf77ccc597884f29c01d592e183f",
                "c4ff97cbf3b421298a8a172afe7a8a039fe54543a1a20ca315f5e171bf12a227",
                "abfd1a294089b3ef69fd570b32b91c0d1715ced5ca72ce62f10a6a1823b19060",
                "9f16add2e709f5ab1f19738f6582eec8caf098a8621da124e611149602db86dd",
                "226324d137ee4ef35297f215bc34feea4c70e0300da49023a8b03fa903cd56a1",
            ),
            (
                Vec::new(),
                "7b04ec8d8e32d2fcf514ec52d3fc58d543b2aee65b3d5aa843f42166d7dbcf53",
                "424a56d0d3d9b1e772f0a2a7e1a0ec699cc320492a1bc9ca1059daadfa2e6e85",
                "3730f50f4c057c6adb39440dc7141937ce8e2d0f0b886365a6a958fed79340ad",
                "9f16add2e709f5ab1f19738f6582eec8caf098a8621da124e611149602db86dd",
                "0680c23dadbe10dfc3240e75a3ac12ea0ad5c0fb2ca08ff6fb1fab5edf7e1326",
            ),
            (
                Vec::new(),
                "7fd5d5e796aa1c5b898342bffcea5207d861a1f602d484c8314138af3220392a",
                "2d4cb570bdcf0f9738287ac349b66aac95e52b9aefaab00441f12aee9bd8391a",
                "35abfd036fdcab84bc662582e2e84cba4df97f541628e8134f5a753192f419fa",
                "9f16add2e709f5ab1f19738f6582eec8caf098a8621da124e611149602db86dd",
                "e2aed49797f39f47b3358839f8340a13c65edb1102e37ae2fa8ec3ecc02c820a",
            ),
            (
                Vec::new(),
                "8f4b418f7e8f106c4d39ddc316912c555130723a967760c7801831921182db94",
                "fc9cecb36afc2195d518f30450aa1e453d42a38b2a1fb0747ae1b217e2e73b65",
                "e623d444806603f6ec53db56daba04753dde0e3dbcc724cb4839d1cc641a99ab",
                "9f16add2e709f5ab1f19738f6582eec8caf098a8621da124e611149602db86dd",
                "2d31d7f8374b16b4c875bf410d5c6b5a449860c3472bb63a6f51a6fd5393d37b",
            ),
            (
                Vec::new(),
                "d417b57127b6dfd94d67c377da88f775876ba3ac56bb537202ae4d37d4aed168",
                "45bc0278ebf3993db23e8d1f34ce1073c7802618a877d31cf0d678ec2d49b546",
                "0caf4b5740103113f5a130bf42c358340df12ea739615c531fbb6fb4c1549592",
                "9f16add2e709f5ab1f19738f6582eec8caf098a8621da124e611149602db86dd",
                "a9675239c7d0fe501b71cf76ecb56f46e09587cc0b6f16c60275a8cb5f55ccdb",
            ),
        ],
    );
}

/// Runs each block of `expected` under both engines from an empty state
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
    for engine in [&Sequential as &dyn Engine, &BlockStm::default()] {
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
        let out = execute(&Sequential, st, net, t, blk)?;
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
