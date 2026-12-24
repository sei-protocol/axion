//! The committee of each epoch, kept in the data directory so that a restart
//! reads the epochs this node followed rather than deriving them again.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use axion_giga::epochs::{ConsensusParams, Registry as Row};
use axion_p2p::follow::{Epochs, Genesis};
use axion_p2p::verify::{Committee, Epoch, Member};
use axion_wal::Slot;

use axion_storage::Result;

const SLOT: &str = "epochs";
const MEMBER: usize = 32 + 8 + 8;

/// The epochs from the first road on: the first two run by the genesis
/// committee, each later one registered, durably, when the road that
/// closes the epoch two before it executes.
#[derive(Clone)]
pub struct Registry(Arc<Inner>);

#[derive(Clone)]
struct StoredEpoch {
    first_road: u64,
    next_road: u64,
    params: ConsensusParams,
    committee: Committee,
    #[cfg(feature = "zero-downtime-upgrades")]
    protocol_version: u64,
}

impl StoredEpoch {
    fn same(&self, other: &Self) -> bool {
        #[cfg(feature = "zero-downtime-upgrades")]
        if self.protocol_version != other.protocol_version {
            return false;
        }
        self.first_road == other.first_road
            && self.next_road == other.next_road
            && self.params == other.params
            && members(&self.committee) == members(&other.committee)
    }

    fn to_epoch(&self, index: u64) -> Epoch {
        Epoch {
            index,
            first_road: self.first_road,
            next_road: self.next_road,
            committee: self.committee.clone().with_lane_limits(self.params.lanes),
        }
    }
}

struct Inner {
    first_road: u64,
    params: ConsensusParams,
    epochs: RwLock<BTreeMap<u64, StoredEpoch>>,
    #[cfg(feature = "zero-downtime-upgrades")]
    supported_versions: RwLock<(u64, u64)>,
    slot: Option<Mutex<Slot>>,
}

impl Registry {
    #[cfg(test)]
    pub fn open(genesis: Genesis, dir: Option<&Path>) -> Result<Self> {
        let params = ConsensusParams {
            epoch_length: genesis.length,
            ..Default::default()
        };
        Self::with_params(genesis, params, dir)
    }

    /// Load saved committees only if the genesis and inherited parameters agree.
    pub fn with_params(
        genesis: Genesis,
        params: ConsensusParams,
        dir: Option<&Path>,
    ) -> Result<Self> {
        Self::with_params_inner(
            genesis,
            params,
            #[cfg(feature = "zero-downtime-upgrades")]
            0,
            dir,
        )
    }

    /// Load saved committees with an explicit genesis `protocol_version` so
    /// epochs `0` and `1` (and state-sync trust anchors) match a `v >= 1` chain.
    #[cfg(feature = "zero-downtime-upgrades")]
    pub fn with_params_and_protocol_version(
        genesis: Genesis,
        params: ConsensusParams,
        genesis_protocol_version: u64,
        dir: Option<&Path>,
    ) -> Result<Self> {
        Self::with_params_inner(genesis, params, genesis_protocol_version, dir)
    }

    fn with_params_inner(
        genesis: Genesis,
        params: ConsensusParams,
        #[cfg(feature = "zero-downtime-upgrades")] genesis_protocol_version: u64,
        dir: Option<&Path>,
    ) -> Result<Self> {
        params.validate()?;
        if genesis.length != params.epoch_length {
            return Err("genesis epoch length mismatch".into());
        }
        let e0_next = genesis
            .first_road
            .checked_add(genesis.length)
            .ok_or("genesis epoch roads out of range")?;
        let e1_next = e0_next
            .checked_add(genesis.length)
            .ok_or("genesis epoch roads out of range")?;
        let mut epochs = BTreeMap::from([
            (
                0,
                StoredEpoch {
                    first_road: genesis.first_road,
                    next_road: e0_next,
                    params,
                    committee: genesis.committee.clone(),
                    #[cfg(feature = "zero-downtime-upgrades")]
                    protocol_version: genesis_protocol_version,
                },
            ),
            (
                1,
                StoredEpoch {
                    first_road: e0_next,
                    next_road: e1_next,
                    params,
                    committee: genesis.committee,
                    #[cfg(feature = "zero-downtime-upgrades")]
                    protocol_version: genesis_protocol_version,
                },
            ),
        ]);
        let slot = match dir {
            Some(dir) => {
                let (slot, record) = Slot::open(dir, SLOT)?;
                if let Some(record) = record {
                    let (first_road, saved) = decode_record(&record, params)?;
                    let same = |i| {
                        epochs
                            .get(&i)
                            .zip(saved.get(&i))
                            .is_some_and(|(a, b)| a.same(b))
                    };
                    if first_road != genesis.first_road || !same(0) || !same(1) {
                        return Err("the network's committee or first road differs from \
                                    the epochs this state followed"
                            .into());
                    }
                    epochs = saved;
                }
                Some(Mutex::new(slot))
            }
            None => None,
        };
        let registry = Self(Arc::new(Inner {
            first_road: genesis.first_road,
            params,
            epochs: RwLock::new(epochs),
            #[cfg(feature = "zero-downtime-upgrades")]
            supported_versions: RwLock::new((
                axion_giga::epochs::SUPPORTED_PROTOCOL_VERSION_MIN,
                axion_giga::epochs::SUPPORTED_PROTOCOL_VERSION_MAX,
            )),
            slot,
        }));
        registry.persist(
            &registry
                .0
                .epochs
                .read()
                .unwrap_or_else(PoisonError::into_inner),
        )?;
        Ok(registry)
    }

    /// Returns the known epochs in ascending index order for chapter 04
    /// state-sync trust-anchor verification.
    pub fn snapshot_epochs(&self) -> Vec<axion_giga::epochs::Epoch> {
        let epochs = self.0.epochs.read().unwrap_or_else(PoisonError::into_inner);
        epochs
            .iter()
            .map(|(&index, entry)| {
                let members = entry
                    .committee
                    .members()
                    .iter()
                    .map(|m| axion_giga::epochs::Member {
                        key: m.key,
                        joined: m.joined,
                        weight: m.weight,
                    })
                    .collect();
                axion_giga::epochs::Epoch {
                    params: entry.params,
                    index,
                    first_road: entry.first_road,
                    next_road: entry.next_road,
                    members,
                    #[cfg(feature = "zero-downtime-upgrades")]
                    protocol_version: entry.protocol_version,
                }
            })
            .collect()
    }

    /// Registers the epochs up to the one after that of the road after
    /// `road`, so a node that executed `road` knows the committee of every
    /// road it may certify next, and drops the epochs before that of
    /// `keep_from`, the oldest road the node may still verify or execute.
    /// Fills missing future epochs with the latest known committee and params.
    /// Persists before the epochs are served.
    pub fn reach(&self, road: u64, keep_from: u64) -> Result<()> {
        let next_road = road.checked_add(1).ok_or("road out of range")?;
        if next_road < self.0.first_road {
            return Ok(());
        }
        let needs_update = |e: &BTreeMap<u64, StoredEpoch>| -> Option<(u64, u64)> {
            let index = index_of(e, next_road)?;
            let oldest = index_of(e, keep_from).unwrap_or(0).max(2);
            let latest = *e.keys().next_back().expect("genesis epochs");
            if latest > index && e.range(2..oldest).next().is_none() {
                None
            } else {
                Some((index, oldest))
            }
        };
        if needs_update(&self.0.epochs.read().unwrap_or_else(PoisonError::into_inner)).is_none() {
            return Ok(());
        }
        let mut epochs = self
            .0
            .epochs
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let Some((index, oldest)) = needs_update(&epochs) else {
            return Ok(());
        };
        let (&latest, latest_entry) = epochs.last_key_value().expect("genesis epochs");
        let latest_entry = latest_entry.clone();
        let mut next = epochs.clone();
        let target = index.checked_add(1).ok_or("epoch out of range")?;
        let mut start = latest_entry.next_road;
        for i in (latest + 1)..=target {
            let end = start
                .checked_add(latest_entry.params.epoch_length)
                .ok_or("epoch roads out of range")?;
            if i >= oldest {
                next.insert(
                    i,
                    StoredEpoch {
                        first_road: start,
                        next_road: end,
                        params: latest_entry.params,
                        committee: latest_entry.committee.clone(),
                        #[cfg(feature = "zero-downtime-upgrades")]
                        protocol_version: latest_entry.protocol_version,
                    },
                );
            }
            start = end;
        }
        next.retain(|&i, _| i < 2 || i >= oldest);
        self.persist(&next)?;
        *epochs = next;
        Ok(())
    }

    /// Takes the committees and parameters of the epochs in a state's registry
    /// row, which override those the registry held for them.
    pub fn record(&self, row: &Row) -> Result<()> {
        row.check_genesis(self.0.first_road, self.0.params)?;
        let mut epochs = self
            .0
            .epochs
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let mut next = epochs.clone();
        for e in row.epochs() {
            let members = e.members.iter().map(|m| Member {
                key: m.key,
                joined: m.joined,
                weight: m.weight,
            });
            next.insert(
                e.index,
                StoredEpoch {
                    first_road: e.first_road,
                    next_road: e.next_road,
                    params: e.params,
                    committee: Committee::new(members.collect())?,
                    #[cfg(feature = "zero-downtime-upgrades")]
                    protocol_version: e.protocol_version,
                },
            );
        }
        if next.len() == epochs.len()
            && next
                .iter()
                .zip(epochs.iter())
                .all(|((i1, a), (i2, b))| i1 == i2 && a.same(b))
        {
            return Ok(());
        }
        self.persist(&next)?;
        *epochs = next;
        Ok(())
    }

    /// Both snapshot formats skip closing roads. Check only recorded bounds,
    /// without cloning a committee or extrapolating across a governance change.
    /// Final bounds must be registered before decoding the road so its proof,
    /// execution and save all make the same choice.
    pub(crate) fn wants_snapshot(&self, road: u64, every: u64) -> bool {
        if !road.is_multiple_of(every) {
            return false;
        }
        let epochs = self.0.epochs.read().unwrap_or_else(PoisonError::into_inner);
        epochs
            .values()
            .any(|e| e.first_road <= road && road < e.next_road - 1)
    }

    /// Keep the startup diagnostic for an interval that can only hit closing
    /// roads under every known schedule. A new length can break that alignment.
    pub(crate) fn only_closing_roads(&self, every: u64) -> bool {
        let epochs = self.0.epochs.read().unwrap_or_else(PoisonError::into_inner);
        epochs.values().all(|e| {
            let length = e.params.epoch_length;
            every.is_multiple_of(length) && e.first_road % length == 1 % length
        })
    }

    /// Whether `road` is the genesis road or closes an epoch this registry knows.
    pub fn may_write(&self, road: u64) -> bool {
        road == self.0.first_road || self.epoch(road).is_some_and(|e| road + 1 == e.next_road)
    }

    /// Fails unless the registry holds the committee of every epoch from
    /// that of `from`, the oldest road the node may still verify or execute.
    pub fn check(&self, from: u64) -> Result<()> {
        if from < self.0.first_road {
            return Ok(());
        }
        let epochs = self.0.epochs.read().unwrap_or_else(PoisonError::into_inner);
        let Some(first) = index_of(&epochs, from) else {
            return Err(format!(
                "the epoch registry holds no committee for road {from}; \
                 restore the data directory, or import the state of a later road into an empty one"
            )
            .into());
        };
        let latest = *epochs.keys().next_back().expect("genesis epochs");
        if let Some(i) = (first..=latest).find(|i| !epochs.contains_key(i)) {
            return Err(format!(
                "the epoch registry holds no committee for epoch {i}, which the state \
                 resuming at road {from} needs; restore the data directory, or import \
                 the state of a later road into an empty one"
            )
            .into());
        }
        #[cfg(feature = "zero-downtime-upgrades")]
        {
            let (min_v, max_v) = *self
                .0
                .supported_versions
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(entry) = epochs.get(&first) {
                axion_giga::epochs::check_protocol_version_range(
                    entry.protocol_version,
                    min_v,
                    max_v,
                )
                .map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }

    /// Overrides the supported `[V_min, V_max]` protocol version range used to gate
    /// epoch admission and consensus signing/voting.
    #[cfg(feature = "zero-downtime-upgrades")]
    pub fn set_supported_protocol_versions(&self, min: u64, max: u64) {
        *self
            .0
            .supported_versions
            .write()
            .unwrap_or_else(PoisonError::into_inner) = (min, max);
    }

    #[cfg(feature = "zero-downtime-upgrades")]
    fn version_supported(&self, version: u64) -> bool {
        let (min_v, max_v) = *self
            .0
            .supported_versions
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        axion_giga::epochs::check_protocol_version_range(version, min_v, max_v).is_ok()
    }

    fn persist(&self, epochs: &BTreeMap<u64, StoredEpoch>) -> Result<()> {
        let Some(slot) = &self.0.slot else {
            return Ok(());
        };
        #[cfg(feature = "zero-downtime-upgrades")]
        let record = if epochs.values().any(|e| e.protocol_version != 0) {
            encode_v3(self.0.first_road, epochs)
        } else {
            encode_v2(self.0.first_road, epochs)
        };
        #[cfg(not(feature = "zero-downtime-upgrades"))]
        let record = encode_v2(self.0.first_road, epochs);
        Ok(slot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .write(&record)?)
    }
}

/// The epochs of a registry, with each epoch after the latest registered
/// one run by its committee, as [`Registry::reach`] would register them.
pub struct Ahead<'a>(pub &'a Registry);

impl Epochs for Ahead<'_> {
    fn epoch(&self, road: u64) -> Option<Epoch> {
        let epochs = self
            .0
             .0
            .epochs
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some((&index, entry)) = epochs
            .iter()
            .find(|(_, e)| (e.first_road..e.next_road).contains(&road))
        {
            #[cfg(feature = "zero-downtime-upgrades")]
            if !self.0.version_supported(entry.protocol_version) {
                return None;
            }
            return Some(entry.to_epoch(index));
        }
        let (&latest, entry) = epochs.last_key_value()?;
        #[cfg(feature = "zero-downtime-upgrades")]
        if !self.0.version_supported(entry.protocol_version) {
            return None;
        }
        if road < entry.next_road {
            return None;
        }
        let len = entry.params.epoch_length;
        let offset = (road - entry.next_road) / len;
        let index = latest.checked_add(1)?.checked_add(offset)?;
        let first_road = entry.next_road.checked_add(offset.checked_mul(len)?)?;
        let next_road = first_road.checked_add(len)?;
        Some(Epoch {
            index,
            first_road,
            next_road,
            committee: entry.committee.clone().with_lane_limits(entry.params.lanes),
        })
    }
}

impl Epochs for Registry {
    fn epoch(&self, road: u64) -> Option<Epoch> {
        let epochs = self.0.epochs.read().unwrap_or_else(PoisonError::into_inner);
        let (&index, entry) = epochs
            .iter()
            .find(|(_, e)| (e.first_road..e.next_road).contains(&road))?;
        #[cfg(feature = "zero-downtime-upgrades")]
        if !self.version_supported(entry.protocol_version) {
            return None;
        }
        Some(entry.to_epoch(index))
    }
}

fn index_of(epochs: &BTreeMap<u64, StoredEpoch>, road: u64) -> Option<u64> {
    if let Some((&index, _)) = epochs
        .iter()
        .find(|(_, e)| (e.first_road..e.next_road).contains(&road))
    {
        return Some(index);
    }
    let (&latest, entry) = epochs.last_key_value()?;
    if road < entry.next_road {
        return None;
    }
    let offset = (road - entry.next_road) / entry.params.epoch_length;
    latest.checked_add(1)?.checked_add(offset)
}

fn members(c: &Committee) -> Vec<(&[u8; 32], u64, u64)> {
    c.members()
        .iter()
        .map(|m| (&m.key, m.joined, m.weight))
        .collect()
}

fn encode_v2(first_road: u64, epochs: &BTreeMap<u64, StoredEpoch>) -> Vec<u8> {
    let mut out = b"epoch-params-v2".to_vec();
    out.extend_from_slice(&first_road.to_be_bytes());
    for (index, entry) in epochs {
        out.extend_from_slice(&index.to_be_bytes());
        out.extend_from_slice(&entry.first_road.to_be_bytes());
        out.extend_from_slice(&entry.next_road.to_be_bytes());
        let params = entry.params.encode();
        out.extend_from_slice(&(params.len() as u32).to_be_bytes());
        out.extend_from_slice(&params);
        out.extend_from_slice(&(entry.committee.members().len() as u32).to_be_bytes());
        for m in entry.committee.members() {
            out.extend_from_slice(&m.key);
            out.extend_from_slice(&m.joined.to_be_bytes());
            out.extend_from_slice(&m.weight.to_be_bytes());
        }
    }
    out
}

#[cfg(feature = "zero-downtime-upgrades")]
fn encode_v3(first_road: u64, epochs: &BTreeMap<u64, StoredEpoch>) -> Vec<u8> {
    let mut out = b"epoch-params-v3".to_vec();
    out.extend_from_slice(&first_road.to_be_bytes());
    for (index, entry) in epochs {
        out.extend_from_slice(&index.to_be_bytes());
        out.extend_from_slice(&entry.first_road.to_be_bytes());
        out.extend_from_slice(&entry.next_road.to_be_bytes());
        out.extend_from_slice(&entry.protocol_version.to_be_bytes());
        let params = entry.params.encode();
        out.extend_from_slice(&(params.len() as u32).to_be_bytes());
        out.extend_from_slice(&params);
        out.extend_from_slice(&(entry.committee.members().len() as u32).to_be_bytes());
        for m in entry.committee.members() {
            out.extend_from_slice(&m.key);
            out.extend_from_slice(&m.joined.to_be_bytes());
            out.extend_from_slice(&m.weight.to_be_bytes());
        }
    }
    out
}

fn decode_record(
    record: &[u8],
    genesis_params: ConsensusParams,
) -> Result<(u64, BTreeMap<u64, StoredEpoch>)> {
    fn take<'a>(record: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
        if record.len() < n {
            return Err("truncated epochs".into());
        }
        let (head, rest) = record.split_at(n);
        *record = rest;
        Ok(head)
    }
    let u64_of = |b: &[u8]| u64::from_be_bytes(b.try_into().unwrap());
    let u32_of = |b: &[u8]| u32::from_be_bytes(b.try_into().unwrap());

    let (mut body, has_protocol_version) =
        if let Some(body) = record.strip_prefix(b"epoch-params-v3") {
            #[cfg(not(feature = "zero-downtime-upgrades"))]
            {
                let _ = body;
                return Err("saved epoch record requires zero-downtime-upgrades feature".into());
            }
            #[cfg(feature = "zero-downtime-upgrades")]
            (Some(body), true)
        } else {
            (record.strip_prefix(b"epoch-params-v2"), false)
        };

    if let Some(mut body) = body.take() {
        let first_road = u64_of(take(&mut body, 8)?);
        let mut epochs = BTreeMap::new();
        while !body.is_empty() {
            let index = u64_of(take(&mut body, 8)?);
            let e_first = u64_of(take(&mut body, 8)?);
            let e_next = u64_of(take(&mut body, 8)?);
            #[cfg(feature = "zero-downtime-upgrades")]
            let protocol_version = if has_protocol_version {
                u64_of(take(&mut body, 8)?)
            } else {
                0
            };
            #[cfg(not(feature = "zero-downtime-upgrades"))]
            let _ = has_protocol_version;
            let plen = u32_of(take(&mut body, 4)?) as usize;
            let params = ConsensusParams::decode(take(&mut body, plen)?)?;
            params.validate()?;
            if e_first.checked_add(params.epoch_length) != Some(e_next) {
                return Err("saved epoch roads do not match its length".into());
            }
            let len = u32_of(take(&mut body, 4)?) as usize;
            let members = take(
                &mut body,
                len.checked_mul(MEMBER).ok_or("too many members")?,
            )?
            .chunks(MEMBER)
            .map(|m| Member {
                key: m[..32].try_into().unwrap(),
                joined: u64_of(&m[32..40]),
                weight: u64_of(&m[40..]),
            })
            .collect();
            epochs.insert(
                index,
                StoredEpoch {
                    first_road: e_first,
                    next_road: e_next,
                    params,
                    committee: Committee::new(members)?,
                    #[cfg(feature = "zero-downtime-upgrades")]
                    protocol_version,
                },
            );
        }
        if !epochs.contains_key(&0) || !epochs.contains_key(&1) {
            return Err("epochs without the genesis ones".into());
        }
        if epochs[&0].params != genesis_params || epochs[&1].params != genesis_params {
            return Err("saved epoch parameters differ from genesis".into());
        }
        return Ok((first_road, epochs));
    }

    let bytes = genesis_params.encode();
    let mut body = record
        .strip_prefix(b"epoch-params-v1")
        .and_then(|r| r.strip_prefix(bytes.as_slice()))
        .ok_or("saved epoch parameters differ from genesis")?;
    let first_road = u64_of(take(&mut body, 8)?);
    let mut epochs = BTreeMap::new();
    while !body.is_empty() {
        let index = u64_of(take(&mut body, 8)?);
        let len = u32_of(take(&mut body, 4)?) as usize;
        let members = take(
            &mut body,
            len.checked_mul(MEMBER).ok_or("too many members")?,
        )?
        .chunks(MEMBER)
        .map(|m| Member {
            key: m[..32].try_into().unwrap(),
            joined: u64_of(&m[32..40]),
            weight: u64_of(&m[40..]),
        })
        .collect();
        let e_first = first_road
            .checked_add(
                index
                    .checked_mul(genesis_params.epoch_length)
                    .ok_or("saved epoch roads out of range")?,
            )
            .ok_or("saved epoch roads out of range")?;
        let e_next = e_first
            .checked_add(genesis_params.epoch_length)
            .ok_or("saved epoch roads out of range")?;
        epochs.insert(
            index,
            StoredEpoch {
                first_road: e_first,
                next_road: e_next,
                params: genesis_params,
                committee: Committee::new(members)?,
                #[cfg(feature = "zero-downtime-upgrades")]
                protocol_version: 0,
            },
        );
    }
    if !epochs.contains_key(&0) || !epochs.contains_key(&1) {
        return Err("epochs without the genesis ones".into());
    }
    Ok((first_road, epochs))
}

#[cfg(test)]
mod tests {
    use std::{env, fs};

    use super::*;

    const LENGTH: u64 = 108_000;

    fn committee(weight: u64) -> Committee {
        Committee::new(vec![Member {
            key: [1; 32],
            joined: 0,
            weight,
        }])
        .unwrap()
    }

    fn genesis(weight: u64, first_road: u64) -> Genesis {
        Genesis {
            committee: committee(weight),
            first_road,
            length: LENGTH,
        }
    }

    fn weight(r: &Registry, index: u64) -> Option<u64> {
        let e = r.epoch(5 + index * LENGTH)?;
        assert_eq!((e.index, e.first_road), (index, 5 + index * LENGTH));
        Some(e.committee.members()[0].weight)
    }

    #[test]
    fn rollover_and_restart_keep_the_genesis_lane_limits() {
        let dir = tempfile::tempdir().unwrap();
        let params = ConsensusParams {
            epoch_length: LENGTH,
            lanes: axion_giga::epochs::LaneLimits::new(13, 27).unwrap(),
            ..Default::default()
        };
        let open = || Registry::with_params(genesis(1, 5), params, Some(dir.path())).unwrap();
        let r = open();
        r.reach(5 + LENGTH - 1, 5).unwrap();
        drop(r);
        let r = open();
        for i in 0..=2 {
            let epoch = r.epoch(5 + LENGTH * i).unwrap();
            assert_eq!(epoch.committee.lane_limits(), params.lanes);
        }
        assert!(r.snapshot_epochs().iter().all(|e| e.params == params));
    }

    #[test]
    fn the_state_row_sets_the_committees() {
        let r = Registry::open(genesis(1, 5), None).unwrap();
        let params = axion_giga::epochs::EpochParams {
            first_road: 5,
            params: ConsensusParams {
                epoch_length: LENGTH,
                ..Default::default()
            },
            weights: vec![([1; 32], 4)],
        };
        let row = params
            .after(None, 5 + LENGTH - 1, || Ok(Vec::new()))
            .unwrap()
            .unwrap();
        r.record(&row).unwrap();
        assert_eq!((weight(&r, 1), weight(&r, 2)), (Some(4), Some(4)));
        let mut changed = params.clone();
        changed.params.max_txs = 1;
        assert!(r.record(&changed.genesis().unwrap()).is_err());
        let other = axion_giga::epochs::EpochParams {
            first_road: 6,
            ..params
        };
        assert!(r.record(&other.genesis().unwrap()).is_err());
    }

    #[test]
    fn epochs_ahead_are_run_by_the_latest_committee() {
        let r = Registry::open(genesis(7, 5), None).unwrap();
        for index in [4, u64::MAX / LENGTH - 1] {
            let e = Ahead(&r).epoch(5 + index * LENGTH + 1).unwrap();
            assert_eq!((e.index, e.committee.members()[0].weight), (index, 7));
        }
        assert_eq!(weight(&r, 4), None);
        assert!(Ahead(&r).epoch(4).is_none());
    }

    #[test]
    fn a_restart_serves_the_epochs_it_registered() {
        let dir = env::temp_dir().join(format!("axion-epochs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let r = Registry::open(genesis(1, 5), Some(&dir)).unwrap();
        assert_eq!((weight(&r, 1), weight(&r, 2)), (Some(1), None));
        assert!(r.epoch(4).is_none());
        // The road closing epoch 0 registers epoch 2, durably, at once.
        r.reach(5 + LENGTH - 2, 5).unwrap();
        assert_eq!(weight(&r, 2), None);
        r.reach(5 + LENGTH - 1, 5).unwrap();
        assert_eq!(weight(&r, 2), Some(1));
        drop(r);
        let r = Registry::open(genesis(1, 5), Some(&dir)).unwrap();
        assert_eq!((weight(&r, 2), weight(&r, 3)), (Some(1), None));
        let mut changed = r.0.params;
        changed.lanes = axion_giga::epochs::LaneLimits::new(3, 5).unwrap();
        assert!(Registry::with_params(genesis(1, 5), changed, Some(&dir)).is_err());
        // Saved epochs are served as saved, not derived again.
        let mut saved = r.0.epochs.read().unwrap().clone();
        saved.insert(
            3,
            StoredEpoch {
                first_road: 5 + 3 * LENGTH,
                next_road: 5 + 4 * LENGTH,
                params: r.0.params,
                committee: committee(7),
                #[cfg(feature = "zero-downtime-upgrades")]
                protocol_version: 0,
            },
        );
        r.persist(&saved).unwrap();
        drop(r);
        let r = Registry::open(genesis(1, 5), Some(&dir)).unwrap();
        assert_eq!(weight(&r, 3), Some(7));
        // Every epoch a node still behind its registry needs is kept.
        r.reach(5 + 9 * LENGTH, 5 + LENGTH).unwrap();
        assert_eq!((weight(&r, 10), weight(&r, 11)), (Some(7), None));
        assert_eq!((weight(&r, 2), weight(&r, 3)), (Some(1), Some(7)));
        r.check(5 + LENGTH).unwrap();
        r.reach(5 + 9 * LENGTH, 5 + 8 * LENGTH).unwrap();
        assert_eq!(
            (weight(&r, 1), weight(&r, 7), weight(&r, 8)),
            (Some(1), None, Some(7))
        );
        r.check(5 + 8 * LENGTH).unwrap();
        drop(r);
        let r = Registry::open(genesis(1, 5), Some(&dir)).unwrap();
        assert!(r.check(5 + 7 * LENGTH).is_err());
        drop(r);
        for other in [genesis(2, 5), genesis(1, 6)] {
            assert!(Registry::open(other, Some(&dir)).is_err());
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn snapshot_producers_follow_epoch_changes_and_restart() {
        use crate::{snapshot, state_sync};

        for length in [5, 2] {
            let dir = tempfile::tempdir().unwrap();
            let open = || {
                Registry::open(
                    Genesis {
                        length: 3,
                        ..genesis(1, 1)
                    },
                    Some(dir.path()),
                )
                .unwrap()
            };
            let producers = |r: &Registry, every| {
                let archive = snapshot::Producer::new(
                    dir.path().join("archive"),
                    "test".into(),
                    every,
                    r.clone(),
                )
                .unwrap();
                let sync =
                    state_sync::Producer::new(dir.path().join("sync"), every, r.clone()).unwrap();
                (archive, sync)
            };

            // Start both writers before governance sets the length of epoch 2.
            let r = open();
            let (archive, sync) = producers(&r, 1);
            let params = axion_giga::epochs::EpochParams {
                first_road: 1,
                params: r.0.params,
                weights: vec![([1; 32], 1)],
            };
            let changed = ConsensusParams {
                epoch_length: length,
                ..params.params
            };
            let row = params
                .after_with_params(None, 3, || Ok(vec![]), || Ok(Some(changed)))
                .unwrap()
                .unwrap();
            r.record(&row).unwrap();
            let row = params.after(Some(row), 6, || Ok(vec![])).unwrap().unwrap();
            r.record(&row).unwrap();
            let close = 6 + length;
            for road in 1..=close + 1 {
                let wanted = ![3, 6, close].contains(&road);
                assert_eq!(
                    archive.wants(road),
                    wanted,
                    "archive road {road}, length {length}"
                );
                assert_eq!(
                    sync.wants(road),
                    wanted,
                    "sync road {road}, length {length}"
                );
            }
            drop((archive, sync, r));

            // A cadence of three only hit closing roads at genesis. Road 9
            // is now inside epoch 2 for length five, or starts epoch 3 for two.
            let (archive, sync) = producers(&open(), 3);
            assert!(archive.wants(9) && sync.wants(9));
            assert!(!archive.wants(6) && !sync.wants(6));
        }
    }

    #[test]
    fn records_and_restarts_with_governance_updated_epoch_params() {
        let dir = tempfile::tempdir().unwrap();
        let r = Registry::open(genesis(1, 1), Some(dir.path())).unwrap();
        let mut updated = r.0.params;
        updated.epoch_length = 50_000;
        updated.lanes = axion_giga::epochs::LaneLimits::new(12, 48).unwrap();
        let params = axion_giga::epochs::EpochParams {
            first_road: 1,
            params: r.0.params,
            weights: vec![([1; 32], 1)],
        };
        let row = params
            .after_with_params(
                None,
                LENGTH,
                || Ok(vec![([1; 32], 1)]),
                || Ok(Some(updated)),
            )
            .unwrap()
            .unwrap();
        r.record(&row).unwrap();
        drop(r);

        let r = Registry::open(genesis(1, 1), Some(dir.path())).unwrap();
        let e2 = r.epoch(1 + 2 * LENGTH).expect("epoch 2");
        assert_eq!(
            (e2.index, e2.first_road, e2.next_road),
            (2, 1 + 2 * LENGTH, 1 + 2 * LENGTH + 50_000)
        );
        assert_eq!(e2.committee.lane_limits().range(), 12);
        assert_eq!(e2.committee.lane_limits().buffer(), 48);
        // Reaching past epoch 2 extrapolates using epoch 2's updated length.
        r.reach(1 + 2 * LENGTH + 50_000 - 1, 1).unwrap();
        let e3 = r.epoch(1 + 2 * LENGTH + 50_000).expect("epoch 3");
        assert_eq!(
            (e3.index, e3.first_road, e3.next_road),
            (3, 1 + 2 * LENGTH + 50_000, 1 + 2 * LENGTH + 100_000)
        );
    }

    #[cfg(feature = "zero-downtime-upgrades")]
    #[test]
    fn persists_protocol_version_across_restart_state_sync_and_gates_voting() {
        let dir = tempfile::tempdir().unwrap();
        let params = axion_giga::epochs::EpochParams {
            first_road: 1,
            params: ConsensusParams {
                epoch_length: LENGTH,
                ..Default::default()
            },
            weights: vec![([1; 32], 1)],
        };
        let gen = params.genesis_with_protocol_version(1).unwrap();
        let giga_row = params
            .after(Some(gen.clone()), LENGTH, || Ok(vec![([1; 32], 1)]))
            .unwrap()
            .unwrap()
            .with_newest_protocol_version(2)
            .unwrap();

        let r = Registry::with_params_and_protocol_version(
            genesis(1, 1),
            params.params,
            1,
            Some(dir.path()),
        )
        .unwrap();
        // Before any row is recorded, genesis trust-anchor snapshots already carry v1.
        assert_eq!(
            r.snapshot_epochs()
                .iter()
                .map(|e| e.protocol_version)
                .collect::<Vec<_>>(),
            vec![1, 1]
        );
        assert_eq!(r.snapshot_epochs(), gen.epochs());

        r.record(&giga_row).unwrap();
        drop(r);

        // Reopen across restart: protocol_version MUST survive on disk and in
        // Chapter 04 state-sync trust-anchor snapshots (section 4.5 step A2).
        let reopened = Registry::with_params_and_protocol_version(
            genesis(1, 1),
            params.params,
            1,
            Some(dir.path()),
        )
        .unwrap();
        let snap = reopened.snapshot_epochs();
        assert_eq!(
            snap.iter().map(|e| e.protocol_version).collect::<Vec<_>>(),
            vec![1, 1, 2]
        );
        assert_eq!(snap, giga_row.epochs());

        // Lagging binary (max supported = 1) MUST still pass restart check during epoch 1
        // (preserving the grace window before epoch 2 starts), refuse epoch 2 for consensus
        // voting, and fail restart check once resuming at epoch 2.
        reopened.set_supported_protocol_versions(0, 1);
        assert!(reopened.epoch(1 + LENGTH).is_some());
        assert!(reopened.check(1 + LENGTH).is_ok());
        assert!(reopened.epoch(1 + 2 * LENGTH).is_none());
        assert!(Ahead(&reopened).epoch(1 + 2 * LENGTH).is_none());
        assert!(reopened.check(1 + 2 * LENGTH).is_err());

        // Upgraded binary (max supported = 2) admits epoch 2 and passes restart check.
        reopened.set_supported_protocol_versions(0, 2);
        assert!(reopened.epoch(1 + 2 * LENGTH).is_some());
        assert!(reopened.check(1 + 2 * LENGTH).is_ok());
    }
}
