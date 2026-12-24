use super::*;
use axion_p2p::giga::{LaneProposal, StreamLaneProposalsReq, STREAM_LANE_PROPOSALS};
use prost::Message;

/// Hands `node` a message on the lane proposal stream of its member `peer`,
/// returning how the connection ended if it did before the block was held.
async fn receive(node: &Arc<Node>, peer: [u8; 32], message: Vec<u8>) -> Result<()> {
    let (x, y) = tokio::io::duplex(1 << 20);
    let (x, y) = tokio::join!(SecretConnection::new(x), SecretConnection::new(y));
    let (x, y) = (x.unwrap(), y.unwrap());
    let (client, server) = (Mux::new(client_config()), Mux::new(server_config()));
    let (c, s) = (client.clone(), server.clone());
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(async move { drop(c.run(x.reader, x.writer).await) });
    tasks.spawn(async move { drop(s.run(y.reader, y.writer).await) });
    tasks.spawn(async move {
        let s = STREAM_LANE_PROPOSALS.serve(&server).await.unwrap();
        s.recv_msg::<StreamLaneProposalsReq>().await.unwrap();
        s.send(&message).await.unwrap();
        std::future::pending::<()>().await;
    });
    let mut changed = node.changed.subscribe();
    let held = tokio::time::timeout(Duration::from_secs(10), async {
        while node.lock().lanes.block(&peer, 0).is_none() {
            changed.changed().await.unwrap();
        }
    });
    tokio::select! {
        ended = node.clone().run_peer(client, peer) => ended,
        held = held => held.map_err(other),
    }
}

#[tokio::test]
async fn takes_lane_blocks_with_unknown_payload_fields_as_seid_does() {
    let file: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../axion-p2p/testdata/unknown_payload_fields.json"
    ))
    .unwrap();
    let message =
        |v: &serde_json::Value| hex::decode(v["lane_proposal"].as_str().unwrap()).unwrap();
    let sent_on = LaneProposal::decode(&message(&file["output"])[..])
        .unwrap()
        .into_block()
        .unwrap();
    for case in file["cases"].as_array().unwrap() {
        let net = Net::new();
        let node = net.open(0);
        let peer = ed25519::public(&net.seeds[1]);
        receive(&node, peer, message(case))
            .await
            .unwrap_or_else(|e| panic!("{}: {e}", case["name"]));
        assert_eq!(node.lock().lanes.block(&peer, 0), Some(&sent_on));
        let scoring = Node::open_with_rewards(
            net.config(2),
            Some(4),
            Some(RewardConfig {
                domain: [83; 32],
                grace: 1,
            }),
        )
        .unwrap();
        assert!(receive(&scoring, peer, message(case)).await.is_err());
    }
}
