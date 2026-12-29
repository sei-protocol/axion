//! Snapshot and checkpoint restart tests verifying that restored followers
//! preserve open votes, pending rewards, and continue executing and settling.

use super::*;
use axion_giga::block::decode;
use axion_storage::import;

#[test]
fn snapshot_preserves_open_votes_and_the_pending_reward_pool() {
    use super::validator_following::{chain_from_genesis, production_genesis};
    use axion_gov::{
        distribution,
        solstorage::{map_u64, map_word, slot},
        staking::POWER_REDUCTION,
    };
    use axion_p2p::autobahn::{
        hash, msg_hash, AppQc, CommitQc, CommitVote, MsgKind, PublicKey, RoadBlockHeader,
        Signature, SignedCommitVote, StateSyncProof, Timestamp,
    };
    use axion_p2p::rewards::Evidence;
    use axion_state_sync::{Params, TrustAnchor};
    use axion_validator::app;

    let seed = [1; 32];
    let key = axion_p2p::ed25519::public(&seed);
    let mut doc = production_genesis(key, false);
    doc["epoch"]["epoch_length"] = 4.into();
    doc["evm_distribution"]["settlement_offset"] = 3.into();
    doc["evm_distribution"]["participation"] =
        serde_json::json!({"activity_weights":[1,2,3],"evidence_grace":3});
    doc["evm_distribution"]["token_release_schedule"] = serde_json::json!([{
        "start_time":"2026-01-01T00:00:01Z", "end_time":"2026-01-01T00:00:04Z",
        "amount":format!("{POWER_REDUCTION:#x}")
    }]);
    let data = tempfile::tempdir().unwrap();
    let mut source = chain_from_genesis(&doc);
    source.store = Some(Arc::from(
        Backend::Redb.open(data.path(), Retention::ALL).unwrap(),
    ));
    let domain = source.network.reward_domain.unwrap();
    let run = |c: &mut Chain, height: u64, records| {
        let timestamp = 1_767_225_600 + height;
        let header = RoadBlockHeader {
            chain_id: Some(1328),
            index: Some(height),
            epoch_index: Some((height - 1) / 4),
            timestamp: Some(Timestamp {
                seconds: Some(timestamp as i64),
                nanos: Some(0),
            }),
            parent_hash: (height > 1).then(|| c.tip.block_hash.to_vec()),
            ..Default::default()
        };
        let block = Block {
            height,
            timestamp,
            time_nanos: unix_nanos(timestamp, 0),
            prevrandao: axion_giga::block::prevrandao(timestamp, 0),
            hash: hash(&header),
            txs: vec![],
        };
        let decoded = decode(&c.network, block)
            .with_producers(if height == 4 { vec![key] } else { vec![] })
            .with_reward_evidence(records);
        let (sealed, _) = c.hash_and_execute_next(c.execute_road(decoded), None);
        let app_data = sealed.plan.as_ref().unwrap().1.app_data();
        c.apply_road(sealed).unwrap();
        c.hand_off().unwrap();
        (header, app_data)
    };
    let commit = |header: RoadBlockHeader| {
        let epoch = header.epoch_index.unwrap();
        let msg = CommitVote {
            header: Some(header),
            view_number: Some(0),
        };
        let digest = msg_hash(MsgKind::CommitVote, &msg);
        SignedCommitVote {
            msg: Some(msg),
            sig: Some(Signature {
                key: Some(PublicKey {
                    ed25519: Some(key.to_vec()),
                }),
                sig: Some(axion_p2p::hot::sign(epoch, &seed, &digest)),
            }),
        }
    };

    // At the snapshot, road 2's app vote is final and road 3's commit is
    // still open. Its app vote arrives twice on the deadline at road 6.
    run(&mut source, 1, vec![]);
    run(&mut source, 2, vec![]);
    let early = Evidence::app(
        domain,
        &seed,
        app::vote(&seed, 1328, 0, 2, source.tip.app_hash),
    );
    let vote = commit(run(&mut source, 3, vec![]).0);
    let late = Evidence::app(
        domain,
        &seed,
        app::vote(&seed, 1328, 0, 3, source.tip.app_hash),
    );
    run(
        &mut source,
        4,
        vec![early, Evidence::commit(domain, &seed, vote)],
    );
    let (header5, app_data5) = run(&mut source, 5, vec![]);
    let commit = commit(header5);
    let app = app::vote(&seed, 1328, 1, 5, source.tip.app_hash);
    let proof = StateSyncProof {
        app_qc: Some(AppQc {
            vote: app.msg,
            sigs: vec![app.sig.unwrap()],
        }),
        app_hash_data: Some(app_data5.encode().to_vec()),
        commit_qc_v2: Some(CommitQc {
            vote: commit.msg,
            sigs: vec![commit.sig.unwrap()],
        }),
    };

    let snap_root = tempfile::tempdir().unwrap();
    let objects_dir = snap_root.path().join("objects");
    let snap_dir = snap_root
        .path()
        .join("snapshots")
        .join("00000000000000000005");
    state_sync::export_snapshot(
        &objects_dir,
        &snap_dir,
        app_data5,
        &proof,
        &source.state.entries(),
        &Params::PROTOCOL,
    )
    .unwrap()
    .unwrap();

    // Reopen an ordinary checkpoint independently of the signed snapshot.
    // Both paths must recover the same pending votes as the live chain.
    source.save().unwrap();
    drop(source.store.take());
    let mut restarted = chain_from_genesis(&doc);
    let checkpoint = Backend::Redb.open(data.path(), Retention::ALL).unwrap();
    assert!(restarted.resume(&*checkpoint).unwrap());
    restarted.record_epochs().unwrap();
    restarted.reach_epochs(5).unwrap();
    assert_eq!(restarted.next, 6);
    assert_eq!(restarted.tip.app_hash, source.tip.app_hash);

    let mut restored = chain_from_genesis(&doc);
    let dir = tempfile::tempdir().unwrap();
    let (store, fresh) = state_sync::open_dir(
        Backend::Redb,
        dir.path(),
        Retention::ALL,
        &snap_dir,
        &TrustAnchor::AppHash(source.tip.app_hash),
        0,
        restored.network.evm.chain_id,
        import::ChainParams {
            chain_id: restored.network.epochs.as_ref().unwrap().chain_id,
            gas_limit: restored.network.gas_limit,
            first_road: 1,
            params: restored.network.epochs.as_ref().unwrap().params,
        },
        &fingerprint(
            &restored.epochs.epoch(1).unwrap().committee,
            1,
            &restored.network,
        ),
        &Params::PROTOCOL,
    )
    .unwrap();
    assert!(fresh);
    assert!(restored.resume(&*store).unwrap());
    restored.record_epochs().unwrap();
    restored.reach_epochs(5).unwrap();
    assert_eq!((restored.next, restored.hashes.checked), (6, 5));
    assert_eq!(restored.tip.app_hash, source.tip.app_hash);

    let pending = distribution::pending_escrow().into_array();
    let counts = |c: &Chain| {
        let member = map_word(map_u64(slot(28), 0), key.into()).to_be_bytes();
        let packed = c
            .state
            .storage(&distribution::ADDRESS.into_array(), &member)
            .unwrap();
        U256::from_be_bytes(packed)
    };
    for c in [&mut source, &mut restarted, &mut restored] {
        assert_eq!(c.state.balance(&pending).unwrap(), POWER_REDUCTION);
        assert_eq!(counts(c), U256::from_limbs([1, 0, 1, 0]));
        run(c, 6, vec![late.clone(), late.clone()]);
        assert_eq!(counts(c), U256::from_limbs([1, 1, 2, 0]));
        for height in 7..=9 {
            run(c, height, vec![]);
        }
        // Weighted production, commits and apps yield (1 + 2 + 6) / 24.
        let reward = POWER_REDUCTION * U256::from(3) / U256::from(8);
        assert_eq!(counts(c), U256::ZERO);
        assert_eq!(c.state.balance(&pending).unwrap(), U256::ZERO);
        assert_eq!(
            c.state
                .balance(&distribution::escrow().into_array())
                .unwrap(),
            reward
        );
        assert_eq!(
            c.state.balance(&[0xee; 20]).unwrap(),
            POWER_REDUCTION - reward
        );
    }
    for height in 6..=9 {
        for recovered in [&restarted, &restored] {
            assert_eq!(
                recovered.hashes.computed[&height],
                source.hashes.computed[&height]
            );
        }
        restored
            .receive(height, source.hashes.computed[&height].app)
            .unwrap();
    }
    restored.settle().unwrap();
    assert_eq!(restored.hashes.checked, 9);
}
