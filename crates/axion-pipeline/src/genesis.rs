//! What axion-follow takes from a CometBFT genesis file, read as
//! sei-tendermint reads it.
//! Allocation checks keep the live and saved namespaces tied to the same
//! genesis without changing the persisted fingerprint or taking a chain lock.

use std::io::Result;
use std::path::Path;
use std::sync::Arc;

use serde_json::Value;

use alloy_primitives::U256;
use axion_executor::FlatState;
use axion_giga::autobahn::Alloc;
use axion_giga::autobahn_params::AutobahnParams;
use axion_giga::block::Network;
use axion_giga::cursor::{CURSOR_STORE, GENESIS_ALLOC_KEY};
use axion_giga::epochs::{ConsensusParams, EpochParams};
use axion_giga::genesis::Genesis as NativeGenesis;
use axion_p2p::verify::{Committee, Member};
use axion_state_layout::flat;

use crate::failure::invalid;

/// What a network's genesis file fixes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Genesis {
    /// Execution uses the block gas limit, not the Autobahn producer limit.
    pub gas_limit: u64,
    /// `initial_height`: the height of the first block.
    pub initial_height: u64,
    pub autobahn: AutobahnParams,
}

impl Genesis {
    pub fn read(path: &Path) -> Result<Self> {
        Self::parse(&std::fs::read(path)?)
    }

    fn parse(text: &[u8]) -> Result<Self> {
        let doc: &Value = &serde_json::from_slice(text).map_err(invalid)?;
        let initial_height = match int(&doc["initial_height"], "initial_height")? {
            0 => 1,
            height => u64::try_from(height)
                .map_err(|_| invalid(format!("initial_height is negative: {height}")))?,
        };
        let (autobahn, gas_limit) = AutobahnParams::parse_with_block_gas(text).map_err(invalid)?;
        Ok(Self {
            gas_limit: gas_limit.ok_or_else(|| invalid("Autobahn needs a positive max_gas"))?,
            initial_height,
            autobahn,
        })
    }
}

/// The `chain_id` of the genesis file at `path`.
pub fn chain_id(path: &Path) -> Result<String> {
    let doc = serde_json::from_slice(&std::fs::read(path)?).map_err(invalid)?;
    chain_id_of(&doc)
}

fn chain_id_of(doc: &Value) -> Result<String> {
    doc["chain_id"]
        .as_str()
        .filter(|id| !id.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| invalid("no chain_id"))
}

/// An int64 encoded as a JSON string, where a missing field reads as 0.
fn int(v: &Value, name: &str) -> Result<i64> {
    match v {
        Value::Null => Ok(0),
        Value::String(s) => s
            .parse()
            .map_err(|_| invalid(format!("{name} is not an int64: {s}"))),
        _ => Err(invalid(format!("{name} must be a quoted int64, got {v}"))),
    }
}

/// Refuses to execute from an empty state at road `next` when `alloc` funds
/// an earlier road, which would then never be credited.
pub fn check_alloc_start(alloc: &Alloc, next: u64) -> std::result::Result<(), String> {
    if next <= alloc.height {
        return Ok(());
    }
    Err(format!(
        "evm_alloc funds road {}, but execution starts from an empty state at road {next}; \
         start at --first-road {} or --import a state",
        alloc.height, alloc.height
    ))
}

/// Refuses to resume a state that did not start with `alloc` at road `next`:
/// the genesis alloc row must hold `alloc`'s digest once the alloc's road has
/// executed, and must be missing before it.
pub fn check_alloc_resume(
    state: &FlatState,
    alloc: &Alloc,
    next: u64,
) -> std::result::Result<(), String> {
    let key = flat::physical_key(CURSOR_STORE, GENESIS_ALLOC_KEY).1;
    let row = state
        .row(&key)
        .map_err(|e| format!("read the genesis alloc row: {e}"))?;
    let stored = row
        .as_deref()
        .map(|(_, value)| value.get(flat::value_header(0).len()..));
    match (stored, next > alloc.height) {
        (Some(Some(digest)), true) if digest == alloc.digest().as_slice() => return Ok(()),
        (None, false) => return Ok(()),
        _ => {}
    }
    Err("the stored state did not start with this evm_alloc; \
         start a new chain from an empty --data directory"
        .into())
}

/// The epoch registry row the network writes from its genesis road on.
pub fn epoch_params(
    first_road: u64,
    params: ConsensusParams,
    committee: &Committee,
) -> EpochParams {
    let weights = committee
        .members()
        .iter()
        .map(|m| (m.key, m.weight))
        .collect();
    EpochParams {
        first_road,
        params,
        weights,
    }
}

/// Builds the genesis committee from a validated native [`NativeGenesis`].
/// Every genesis validator has weight 1 and `joined = 0`.
pub fn committee(genesis: &NativeGenesis) -> Result<Committee> {
    let members = genesis
        .validators
        .iter()
        .map(|v| Member {
            key: v.validator_key,
            joined: 0,
            weight: 1,
        })
        .collect();
    Committee::new(members).map_err(invalid)
}

fn registry_slot(alloc: &Alloc) -> impl Fn(U256) -> U256 + '_ {
    let registry = alloc
        .accounts
        .iter()
        .find(|(address, _)| *address == axion_executor::REGISTRY)
        .map(|(_, account)| &account.storage[..])
        .unwrap_or_default();
    move |slot| {
        registry
            .binary_search_by_key(&slot, |&(key, _)| key)
            .map_or(U256::ZERO, |index| registry[index].1)
    }
}

#[cfg(not(feature = "pq"))]
fn check_genesis_registry(alloc: &Alloc) -> Result<()> {
    let slot = registry_slot(alloc);
    let params = axion_executor::RegistryParameterWords::read(|key| {
        Ok::<_, std::convert::Infallible>(slot(key))
    })
    .unwrap();
    if params.active() {
        return Err(invalid("SIP-5 genesis requires --features pq"));
    }
    Ok(())
}

#[cfg(feature = "pq")]
fn check_genesis_registry(alloc: &Alloc, pq_committee: bool) -> Result<()> {
    use axion_pq_auth::state::Params;

    let slot = registry_slot(alloc);
    let params = Params::read(|key| -> Result<_> { Ok(slot(key)) })?;
    match (params != Params::inactive(), pq_committee) {
        (true, false) => Err(invalid("Axion PQ genesis requires a PQ committee")),
        (false, true) => Err(invalid("Axion PQ genesis requires registry parameters")),
        _ => Ok(()),
    }
}

/// Builds [`Network`], genesis [`Committee`], and genesis [`Alloc`] from a
/// validated native [`NativeGenesis`].
pub fn network_from_genesis(
    genesis: &NativeGenesis,
    first_road: u64,
    release_names: &str,
    skip_upgrades: Vec<u64>,
    test_upgrades: bool,
) -> Result<(Network, Committee, Arc<Alloc>)> {
    #[cfg(feature = "pq")]
    let pq_committee = genesis
        .pq
        .as_ref()
        .is_some_and(|pq| !pq.consensus_schedule.is_empty());
    #[cfg(feature = "pq")]
    check_genesis_registry(&genesis.evm_alloc, pq_committee)?;
    #[cfg(not(feature = "pq"))]
    check_genesis_registry(&genesis.evm_alloc)?;

    let committee = committee(genesis)?;
    let mut network = Network::giga_testnet_0(genesis.block_gas_limit);
    network.evm.chain_id = genesis.evm_chain_id;
    #[cfg(feature = "pq")]
    {
        network.evm.h_batch = genesis.pq.as_ref().and_then(|pq| pq.h_batch);
    }
    network.initial_height = Some(genesis.initial_height);
    let alloc = Arc::new(genesis.evm_alloc.clone());
    network.alloc = Some(alloc.clone());
    network.missing_account_balance = None;
    network.governance = genesis
        .build_governance(release_names, skip_upgrades, test_upgrades)
        .map_err(invalid)?
        .map(|gov| {
            #[cfg(feature = "pq")]
            let gov = if pq_committee {
                gov.without_validator_creation()
            } else {
                gov
            };
            Arc::new(gov)
        });
    network.epochs = Some(Arc::new(epoch_params(
        first_road,
        genesis.epoch,
        &committee,
    )));
    Ok((network, committee, alloc))
}

/// Canonical deterministic genesis fingerprint (`SHA-256("axion-genesis-v1" || ...)`).
pub fn genesis_fingerprint(genesis: &NativeGenesis) -> [u8; 32] {
    genesis.hash()
}

/// The genesis committee, first road, EVM chain ID, gas limit, any alloc and
/// the epoch parameters a state follows, as its store keeps them.
pub fn fingerprint(committee: &Committee, first_road: u64, network: &Network) -> Vec<u8> {
    let mut out = first_road.to_be_bytes().to_vec();
    out.extend_from_slice(&network.evm.chain_id.to_be_bytes());
    out.extend_from_slice(&network.gas_limit.to_be_bytes());
    for member in committee.members() {
        out.extend_from_slice(&member.key);
        out.extend_from_slice(&member.weight.to_be_bytes());
    }
    if let Some(alloc) = &network.alloc {
        out.extend_from_slice(&alloc.digest());
    }
    if let Some(epochs) = &network.epochs {
        out.extend_from_slice(b"epoch-params");
        out.extend_from_slice(&epochs.params.encode());
    }
    // A state from before app hashes committed to the chain ID chains on
    // hashes no current seid signs.
    out.extend_from_slice(b"app-hash-chain-id");
    #[cfg(feature = "pq")]
    axion_p2p::hot::fingerprint(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn reads_autobahn_params_as_sei_tendermint_does() {
        let parse = |doc: Value| Genesis::parse(doc.to_string().as_bytes()).map(|g| g.autobahn);
        let p = parse(json!({"autobahn": {"view_timeout": "2s", "epoch_length": "300"}})).unwrap();
        assert_eq!(
            (p.epoch.view_timeout.as_millis(), p.epoch.epoch_length),
            (2000, 300)
        );
        assert_eq!(parse(json!({})).unwrap(), AutobahnParams::default());
        assert!(parse(json!({"autobahn": {"epoch_length": "0"}})).is_err());
    }

    #[test]
    fn reads_initial_height_as_sei_tendermint_does() {
        let parse = |doc: Value| {
            Genesis::parse(doc.to_string().as_bytes())
                .map(|g| g.initial_height)
                .ok()
        };
        assert_eq!(parse(json!({"initial_height": "5"})), Some(5));
        assert_eq!(parse(json!({"initial_height": "0"})), Some(1));
        assert_eq!(parse(json!({})), Some(1));
        assert_eq!(parse(json!({"initial_height": "-1"})), None);
        assert_eq!(parse(json!({"initial_height": 5})), None);
    }

    #[test]
    fn reads_max_gas_wanted_as_sei_tendermint_does() {
        let parse = |wanted: Value| {
            let doc =
                json!({"consensus_params": {"block": {"max_gas": "1", "max_gas_wanted": wanted}}});
            Genesis::parse(doc.to_string().as_bytes())
                .map(|g| g.autobahn.epoch.max_gas_wanted)
                .ok()
        };
        assert_eq!(parse(json!("70000000")), Some(70_000_000));
        assert_eq!(parse(json!("-1")), Some(u64::MAX));
        assert_eq!(parse(json!(null)), Some(50_000_000));
        assert_eq!(parse(json!("-2")), None);
        assert_eq!(parse(json!(70_000_000)), None);
    }

    #[test]
    fn reads_max_gas_as_autobahn_does() {
        let block = |max_gas: Value| json!({"consensus_params": {"block": {"max_gas": max_gas}}});
        let parse = |doc: Value| {
            Genesis::parse(doc.to_string().as_bytes())
                .ok()
                .map(|g| g.gas_limit)
        };
        assert_eq!(parse(block(json!("35000000"))), Some(35_000_000));
        assert_eq!(parse(json!({})), Some(100_000_000));
        assert_eq!(parse(json!({"consensus_params": null})), Some(100_000_000));
        for bad in [
            json!("0"),
            json!("-1"),
            json!(null),
            json!(35_000_000),
            json!("3e7"),
        ] {
            assert_eq!(parse(block(bad.clone())), None, "{bad}");
        }
        assert_eq!(parse(json!({"consensus_params": {}})), None);
    }

    #[test]
    fn repeated_block_fields_preserve_execution_gas_independently_of_producer_gas() {
        let g = Genesis::parse(
            br#"{
            "consensus_params":{"block":{"max_gas":"700"},"block":null},
            "Consensus_Params":{"block":{"max_gas":null,"max_gas_wanted":"600"}},
            "autobahn":{"max_gas":"500"}
        }"#,
        )
        .unwrap();
        let p = g.autobahn.epoch;
        assert_eq!((g.gas_limit, p.max_gas, p.max_gas_wanted), (700, 500, 600));
    }

    #[test]
    fn reads_the_chain_id() {
        let id = |doc: Value| chain_id_of(&doc).ok();
        assert_eq!(
            id(json!({"chain_id": "giga-testnet-0"})).as_deref(),
            Some("giga-testnet-0")
        );
        for bad in [json!({}), json!({"chain_id": ""}), json!({"chain_id": 1})] {
            assert_eq!(id(bad.clone()), None, "{bad}");
        }
    }

    #[test]
    fn builds_network_committee_and_fingerprint_from_native_genesis() {
        let doc = r#"{
            "version": 1,
            "chain_id": "axion-test-1",
            "evm_chain_id": 1328,
            "genesis_time": "2026-01-01T00:00:00Z",
            "initial_height": 1,
            "block_gas_limit": 50000000,
            "epoch": { "max_gas": 40000000 },
            "validators": [{
                "validator_key": "0x0101010101010101010101010101010101010101010101010101010101010101"
            }],
            "evm_alloc": {
                "0x0000000000000000000000000000000000000001": {
                    "balance": "0xde0b6b3a7640000"
                }
            }
        }"#;
        let native = NativeGenesis::from_bytes(doc.as_bytes()).unwrap();
        let (network, comm, alloc) = network_from_genesis(
            &native,
            1,
            axion_giga::governance::RELEASE_NAMES,
            vec![],
            false,
        )
        .unwrap();
        assert_eq!(network.gas_limit, 50_000_000);
        assert_eq!(network.evm.chain_id, 1328);
        assert_eq!(network.initial_height, Some(1));
        assert_eq!(comm.members().len(), 1);
        assert_eq!(comm.members()[0].key, [1u8; 32]);
        assert_eq!(alloc.accounts.len(), 1);
        assert_eq!(genesis_fingerprint(&native), native.hash());
    }

    #[test]
    fn rejects_mismatched_pq_registry_in_native_genesis() {
        let registry = format!("0x{}", hex::encode(axion_executor::REGISTRY));
        let doc = format!(
            r#"{{
            "version": 1,
            "chain_id": "axion-test-1",
            "evm_chain_id": 1328,
            "genesis_time": "2026-01-01T00:00:00Z",
            "initial_height": 1,
            "block_gas_limit": 50000000,
            "epoch": {{ "max_gas": 40000000 }},
            "validators": [{{
                "validator_key": "0x0101010101010101010101010101010101010101010101010101010101010101"
            }}],
            "evm_alloc": {{
                "0x0000000000000000000000000000000000000001": {{
                    "balance": "0x1"
                }},
                "{registry}": {{
                    "storage": {{
                        "0x0000000000000000000000000000000000000000000000000000000000000007": "0x0000000000000000000000000000000000000000000000000000000000000001"
                    }}
                }}
            }}
        }}"#
        );
        let native = NativeGenesis::from_bytes(doc.as_bytes()).unwrap();
        let err = network_from_genesis(
            &native,
            1,
            axion_giga::governance::RELEASE_NAMES,
            vec![],
            false,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("PQ") || err.contains("SIP-5"),
            "unexpected error: {err}"
        );
    }
}
