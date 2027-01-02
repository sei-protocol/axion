//! Replays finalized roads through reconstruction, execution and a restart.
use axion_engine::Sequential;
use axion_executor::FlatState;
use axion_giga::block::{commit, plan, scheduled_base_fees, Block, Network, Tip, SEDNA_STORE};
use axion_p2p::autobahn::{LaneId, PublicKey};
use axion_pipeline::decoding::{decode_sedna, restore_sedna};
use axion_state_layout::flat;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

use super::{bundles, list};
use crate::json_u64;

/// The physical Sedna rows, by the part of the key after the store.
fn rows(state: &FlatState) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let store = [SEDNA_STORE.as_bytes(), b"/"].concat();
    state
        .entries()
        .iter()
        .filter_map(|(key, row)| Some((key.strip_prefix(&store[..])?.to_vec(), row.1.to_vec())))
        .collect()
}

/// The transactions each road executes and the Sedna rows it writes, as a node
/// that restarts before every road computes them.
pub fn replay(i: &Value) -> Result<Value, String> {
    let mut network = Network::giga_testnet_0(json_u64(&i["block_gas_limit"])?);
    network.evm.chain_id = json_u64(&i["evm_chain_id"])?;
    network.sedna_height = Some(json_u64(&i["sedna_height"])?);
    let mut state = FlatState::new();
    let mut tip = Tip::default();
    let mut roads = Vec::new();
    for road in list(&i["roads"])? {
        let height = json_u64(&road["height"])?;
        let base_fee = scheduled_base_fees(state.view()).map_err(|e| format!("{e:?}"))?[1];
        if base_fee.to_string() != road["base_fee"].as_str().ok_or("base_fee")? {
            return Err(format!("road {height} base fee {base_fee}"));
        }
        let (mut lanes, mut txs) = (Vec::new(), Vec::new());
        for (lane, raw) in bundles(&road["txs"])? {
            let validator = PublicKey {
                ed25519: Some(lane.to_vec()),
            };
            let lane = LaneId {
                validator: Some(validator),
                joined: Some(0),
            };
            lanes.push((lane, 1));
            txs.push(raw);
        }
        let block = Block {
            height,
            timestamp: height,
            time_nanos: height * 1_000_000_000,
            prevrandao: [0; 32],
            hash: [0; 32],
            txs,
        };
        state = FlatState::from_entries(state.entries());
        let mut accumulator = restore_sedna(&network, &state, height)?;
        let decoded = decode_sedna(
            &network,
            block,
            &mut lanes,
            &mut accumulator,
            &state,
            &|_| None,
        )?;
        let before = rows(&state);
        let planned =
            plan(&Sequential, &state, &network, &tip, decoded).map_err(|e| format!("{e:?}"))?;
        let done = commit(&mut state, &network, &tip, planned).map_err(|e| format!("{e:?}"))?;
        tip = done.tip;

        let after = rows(&state);
        let mut changes = Map::new();
        for (key, row) in &after {
            if before.get(key) != Some(row) {
                let value = row
                    .strip_prefix(&flat::value_header(height)[..])
                    .ok_or("Sedna row without the height of its road")?;
                changes.insert(hex::encode(key), json!(hex::encode(value)));
            }
        }
        for key in before.keys().filter(|key| !after.contains_key(*key)) {
            changes.insert(hex::encode(key), Value::Null);
        }
        let receipts = done.output.receipts.iter();
        let executed: Vec<_> = receipts.map(|r| hex::encode(r.tx_hash)).collect();
        roads.push(json!({ "changes": changes, "executed": executed }));
    }
    Ok(json!({ "roads": roads }))
}
