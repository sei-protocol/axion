//! Native genesis helpers, allocation checks, and committee/network construction.
//! Allocation checks keep the live and saved namespaces tied to the same
//! genesis without changing the persisted fingerprint or taking a chain lock.

use std::io::Result;
use std::sync::Arc;

use alloy_primitives::U256;
use axion_executor::FlatState;
use axion_giga::autobahn::Alloc;
use axion_giga::block::Network;
use axion_giga::cursor::{CURSOR_STORE, GENESIS_ALLOC_KEY};
use axion_giga::epochs::{ConsensusParams, EpochParams};
use axion_giga::genesis::Genesis as NativeGenesis;
use axion_p2p::verify::{Committee, Member};
use axion_state_layout::flat;

use crate::failure::invalid;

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
        chain_id: committee.chain_id(),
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
    Committee::new(genesis.evm_chain_id, members).map_err(invalid)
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

fn check_genesis_registry(genesis: &NativeGenesis, pq_committee: bool) -> Result<()> {
    let slot = registry_slot(&genesis.evm_alloc);
    let params =
        axion_executor::RegistryParameterWords::read(|key| -> Result<_> { Ok(slot(key)) })?;
    let active = params.active();
    if active && genesis.sedna_height.is_some() {
        return Err(invalid("Sedna does not support an active SIP-5 registry"));
    }
    if active && !cfg!(feature = "pq") {
        return Err(invalid("SIP-5 genesis requires --features pq"));
    }
    match (active, pq_committee) {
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
    if genesis.sedna_height.is_some() && !cfg!(feature = "sedna") {
        return Err(invalid(
            "sedna_height requires a build with --features sedna",
        ));
    }
    let pq_committee = genesis
        .pq
        .as_ref()
        .is_some_and(|pq| !pq.consensus_schedule.is_empty());
    check_genesis_registry(genesis, pq_committee)?;

    let committee = committee(genesis)?;
    let mut network = Network::giga_testnet_0(genesis.block_gas_limit);
    network.evm.chain_id = genesis.evm_chain_id;
    network.evm.forks = genesis.forks;
    #[cfg(feature = "pq")]
    {
        network.evm.h_batch = genesis.pq.as_ref().and_then(|pq| pq.h_batch);
    }
    network.initial_height = Some(genesis.initial_height);
    if genesis
        .evm_distribution
        .as_ref()
        .is_some_and(|d| d.participation.is_some())
    {
        if first_road != genesis.initial_height {
            return Err(invalid("participation must start at the genesis height"));
        }
        network.reward_domain = Some(genesis.hash());
    }
    network.sedna_height = genesis.sedna_height;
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
    #[cfg(feature = "zero-downtime-upgrades")]
    {
        network.genesis_protocol_version = genesis.protocol_version;
    }
    Ok((network, committee, alloc))
}

/// Canonical deterministic genesis fingerprint (`SHA-256("axion-genesis-v1" || ...)`).
pub fn genesis_fingerprint(genesis: &NativeGenesis) -> [u8; 32] {
    genesis.hash()
}

/// The genesis committee, first road, EVM chain ID, gas limit, any alloc,
/// epoch parameters and fee tracking rules the store follows.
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
    // Bind the store to both the rules and activation road on Sedna networks.
    if let Some(height) = network.sedna_height {
        out.extend_from_slice(&axion_giga::block::sedna_activation_marker(height));
    }
    // A state from before app hashes committed to the chain ID chains on
    // hashes no current seid signs.
    out.extend_from_slice(b"app-hash-chain-id");
    #[cfg(feature = "pq")]
    axion_p2p::hot::fingerprint(&mut out);
    // Resuming with different fee accounting would either sweep unrelated
    // deposits or forget fees already collected. Preserve old stores' bytes
    // unless the network tracks fees from genesis.
    if let Some(d) = network
        .governance
        .as_ref()
        .and_then(|gov| gov.distribution.as_ref())
        .filter(|d| d.track_collected_fees)
    {
        out.extend_from_slice(b"distribution-collected-fees-v1");
        out.extend_from_slice(d.params.dao_address.as_slice());
        out.push(u8::from(d.params.withdraw_addr_enabled));
        out.extend_from_slice(&(d.release_schedule.len() as u64).to_be_bytes());
        for period in &d.release_schedule {
            out.extend_from_slice(&period.start_time.to_be_bytes());
            out.extend_from_slice(&period.end_time.to_be_bytes());
            out.extend_from_slice(&period.amount.to_be_bytes::<32>());
        }
        if let Some(offset) = d.settlement_offset {
            out.extend_from_slice(b"settlement-offset");
            out.extend_from_slice(&offset.to_be_bytes());
        }
        if let Some(window) = d.production_window {
            out.extend_from_slice(b"production-window");
            out.extend_from_slice(&window.to_be_bytes());
        }
        if let Some(p) = d.participation {
            out.extend_from_slice(b"participation-v1");
            out.extend_from_slice(&network.reward_domain.unwrap_or_default());
            for w in p.activity_weights {
                out.extend_from_slice(&w.to_be_bytes());
            }
            out.extend_from_slice(&p.evidence_grace.to_be_bytes());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(network.sedna_height, None);
        assert_eq!(comm.members().len(), 1);
        assert_eq!(comm.members()[0].key, [1u8; 32]);
        assert_eq!(alloc.accounts.len(), 1);
        assert_eq!(genesis_fingerprint(&native), native.hash());

        let mut enabled = native;
        enabled.sedna_height = Some(5);
        let result = network_from_genesis(
            &enabled,
            1,
            axion_giga::governance::RELEASE_NAMES,
            vec![],
            false,
        );
        #[cfg(not(feature = "sedna"))]
        assert!(result.unwrap_err().to_string().contains("--features sedna"));
        #[cfg(feature = "sedna")]
        {
            let (mut activated, _, _) = result.unwrap();
            assert_eq!(activated.sedna_height, Some(5));
            let original = fingerprint(&comm, 1, &network);
            let at_five = fingerprint(&comm, 1, &activated);
            assert_ne!(at_five, original);
            activated.sedna_height = Some(6);
            assert_ne!(at_five, fingerprint(&comm, 1, &activated));
        }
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
        let build = |native: &NativeGenesis| {
            network_from_genesis(
                native,
                1,
                axion_giga::governance::RELEASE_NAMES,
                vec![],
                false,
            )
        };
        let native = NativeGenesis::from_bytes(doc.as_bytes()).unwrap();
        let err = build(&native).unwrap_err().to_string();
        assert!(
            err.contains("PQ") || err.contains("SIP-5"),
            "unexpected error: {err}"
        );
        #[cfg(feature = "sedna")]
        {
            #[cfg(feature = "pq")]
            let native = {
                // Even a valid PQ committee cannot use the Phase 1 Sedna format.
                let mut doc: serde_json::Value = serde_json::from_str(&doc).unwrap();
                doc["pq"] = serde_json::json!({"consensus_schedule": [[0, "shake192f"]]});
                doc["validators"][0]["pq_root_key"] =
                    serde_json::json!(format!("0x{}", "ab".repeat(48)));
                let matched =
                    NativeGenesis::from_bytes(&serde_json::to_vec(&doc).unwrap()).unwrap();
                check_genesis_registry(&matched, true).unwrap();
                matched
            };
            let mut enabled = native;
            enabled.sedna_height = Some(1);
            let err = build(&enabled).unwrap_err();
            assert!(err
                .to_string()
                .contains("Sedna does not support an active SIP-5 registry"));
        }
    }
}
