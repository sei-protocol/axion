use super::*;
use axion_p2p::rewards::Evidence;

const REWARDS: RewardConfig = RewardConfig {
    domain: [83; 32],
    grace: 1,
};

fn committee(seed: &[u8; 32], joined: u64) -> Committee {
    Committee::new(
        713715,
        vec![Member {
            key: ed25519::public(seed),
            joined,
            weight: 1,
        }],
    )
    .unwrap()
}

async fn published(node: &Node, road: u64) -> Vec<Vec<u8>> {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let records = node.reward_evidence(road).unwrap();
            if records.len() == 2 {
                return records;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the durable commit vote and the app vote are both available")
}

#[tokio::test]
async fn reward_evidence_waits_for_persistence_and_uses_the_signed_lane() {
    let mut net = Net::with_epochs(6);
    net.epochs = Arc::new(Every(6, committee(&net.seeds[0], 0)));
    let node = Node::open_with_rewards(net.config(0), Some(4), Some(REWARDS)).unwrap();
    // The lane has already advanced. No further idle block is due.
    assert!(tick_lane(&node).await.unwrap().reward_evidence.is_empty());
    let (release, released) = std::sync::mpsc::channel::<()>();
    let released = Mutex::new(released);
    node.persister.set_hook(move |p| {
        if p == Point::Send {
            let _ = released.lock().unwrap().recv();
        }
        Ok(())
    });
    commit_lane_road(&node, true);
    let before = node.reward_evidence(0).unwrap();
    drop(release);
    assert!(before.is_empty());
    node.app_vote(0, [9; 32]);
    let records = published(&node, 0).await;
    let epoch = net.epochs.epoch(0).unwrap();
    let proofs: Vec<_> = records
        .iter()
        .map(|bytes| {
            let proof = Evidence::from_bytes(bytes).unwrap();
            proof.verify(REWARDS.domain, &epoch).unwrap()
        })
        .collect();
    assert!(proofs.iter().any(|p| p.view.is_some()));
    assert!(proofs
        .iter()
        .any(|p| p.view.is_none() && p.commitment == [9; 32]));
    let payload = tick_lane(&node).await.unwrap();
    assert!(payload.txs.is_empty());
    assert_eq!(payload.reward_evidence, records);
    let block = node.lock().lanes.block(&node.key, 1).unwrap().clone();
    let disabled = net.open(1);
    assert!(disabled.take_block(block).await.is_err());
    assert!(disabled.reward_evidence(0).is_err());
    assert!(disabled.submit_reward_evidence(records[0].clone()).is_err());
    // An extra relay after sealing cannot trigger another block.
    node.submit_reward_evidence(records[0].clone()).unwrap();
    assert!(tick_lane(&node).await.is_none());
    assert_eq!(node.reward_evidence(0).unwrap(), records);
    commit_lane_road(&node, true);
    assert!(node.reward_evidence(0).is_err());
    assert!(node.submit_reward_evidence(records[0].clone()).is_err());
}

#[tokio::test]
async fn reward_relay_carries_a_departed_members_votes_alongside_transactions() {
    let net = Net::new();
    let epochs = Arc::new(Changing(
        committee(&net.seeds[0], 0),
        committee(&net.seeds[1], 1),
    ));
    let open = |i| {
        let mut cfg = net.config(i);
        cfg.epochs = epochs.clone();
        Node::open_with_rewards(cfg, Some(2), Some(REWARDS)).unwrap()
    };
    let old = open(0);
    let new = open(1);
    for road in 0..2 {
        commit_lane_road(&old, false);
        let qc = reach(&old, road).await;
        new.take_commit_qc(old.key, qc).unwrap();
    }
    assert!(!old.is_member(&old.key));
    assert!(new.is_member(&new.key));
    old.app_vote(1, [6; 32]);
    let records = published(&old, 1).await;
    assert!(old.submit_reward_evidence(records[0].clone()).is_err());
    let wrong_domain = Evidence::app(
        [0; 32],
        &old.seed,
        app::vote(&old.seed, 713715, 0, 1, [6; 32]),
    );
    assert!(new.submit_reward_evidence(wrong_domain.to_bytes()).is_err());
    assert!(new.submit_reward_evidence(vec![0]).is_err());
    for bytes in &records {
        for _ in 0..2 {
            new.submit_reward_evidence(bytes.clone()).unwrap();
        }
    }
    let tx = Tx {
        raw: vec![1],
        gas_wanted: 21_000,
        gas_estimated: 21_000,
        ..Default::default()
    };
    new.submit(tx, 0, U256::ZERO, new.index(), false).unwrap();
    let payload = tick_lane(&new).await.unwrap();
    assert_eq!(payload.reward_evidence, records);
    assert_eq!(payload.txs, vec![vec![1]]);
    assert_eq!(payload.total_gas_wanted, Some(21_000));
    commit_lane_road(&new, true);
    assert!(new.submit_reward_evidence(records[1].clone()).is_err());
}
