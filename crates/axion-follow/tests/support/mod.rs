use serde_json::{json, Value};

pub fn add_staking(doc: &mut Value) {
    let op = "0x0000000000000000000000000000000000000001";
    doc["validators"][0]["evm_voter"] = json!(op);
    doc["validators"][0]["evm_stake"] = json!({
        "operator": op,
        "self_delegation": "1000000000000000000",
        "min_self_delegation": "1"
    });
    doc["evm_alloc"][op]["balance"] = json!("1000000000000000000");
    doc["evm_governance"] = json!({"params": {
        "voting_period_ns": 60_000_000_000u64,
        "expedited_voting_period_ns": 30_000_000_000u64,
        "max_deposit_period_ns": 60_000_000_000u64,
        "min_deposit": "1000000000000",
        "min_expedited_deposit": "2000000000000",
        "quorum": 334_000_000_000_000_000u64,
        "threshold": 500_000_000_000_000_000u64,
        "veto_threshold": 334_000_000_000_000_000u64,
        "expedited_quorum": 400_000_000_000_000_000u64,
        "expedited_threshold": 667_000_000_000_000_000u64
    }});
    doc["evm_staking"] = json!({});
}
