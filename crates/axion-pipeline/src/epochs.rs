//! The committee of each epoch, kept in the data directory so that a restart
//! reads the epochs this node followed rather than deriving them again.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

#[cfg(feature = "zero-downtime-upgrades")]
use axion_giga::epochs::{
    check_protocol_version_range, SUPPORTED_PROTOCOL_VERSION_MAX, SUPPORTED_PROTOCOL_VERSION_MIN,
};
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
struct Entry {
    committee: Committee,
    #[cfg(feature = "zero-downtime-upgrades")]
    protocol_version: u64,
}

impl Entry {
    fn new(committee: Committee) -> Self {
        Self {
            committee,
            #[cfg(feature = "zero-downtime-upgrades")]
            protocol_version: 0,
        }
    }
}

struct Inner {
    first_road: u64,
    params: ConsensusParams,
    epochs: RwLock<BTreeMap<u64, Entry>>,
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
        params.validate()?;
        if genesis.length != params.epoch_length {
            return Err("genesis epoch length mismatch".into());
        }
        let end = |index: u64| {
            index
                .checked_add(1)?
                .checked_mul(genesis.length)?
                .checked_add(genesis.first_road)
        };
        end(1).ok_or("genesis epoch roads out of range")?;
        let mut epochs = BTreeMap::from([
            (0, Entry::new(genesis.committee.clone())),
            (1, Entry::new(genesis.committee)),
        ]);
        let slot = match dir {
            Some(dir) => {
                let (slot, record) = Slot::open(dir, SLOT)?;
                if let Some(record) = record {
                    let bytes = params.encode();
                    let (first_road, saved) = if let Some(rest) = record
                        .strip_prefix(b"epoch-params-v1")
                        .and_then(|r| r.strip_prefix(bytes.as_slice()))
                    {
                        decode(rest, false)?
                    } else if let Some(rest) = record
                        .strip_prefix(b"epoch-params-v2")
                        .and_then(|r| r.strip_prefix(bytes.as_slice()))
                    {
                        decode(rest, true)?
                    } else {
                        return Err("saved epoch parameters differ from genesis".into());
                    };
                    let same = |i| {
                        epochs.get(&i).map(|e| members(&e.committee))
                            == saved.get(&i).map(|e| members(&e.committee))
                    };
                    if first_road != genesis.first_road || !same(0) || !same(1) {
                        return Err("the network's committee or first road differs from \
                                    the epochs this state followed"
                            .into());
                    }
                    end(*saved.keys().next_back().expect("genesis epochs"))
                        .ok_or("saved epoch roads out of range")?;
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
                SUPPORTED_PROTOCOL_VERSION_MIN,
                SUPPORTED_PROTOCOL_VERSION_MAX,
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

    /// Overrides the supported `[V_min, V_max]` protocol version range used to
    /// gate consensus voting/epoch entry and startup checks.
    #[cfg(feature = "zero-downtime-upgrades")]
    pub fn set_supported_protocol_versions(&self, min: u64, max: u64) {
        *self
            .0
            .supported_versions
            .write()
            .unwrap_or_else(PoisonError::into_inner) = (min, max);
    }

    /// Returns the known epochs in ascending index order for chapter 04
    /// state-sync trust-anchor verification.
    pub fn snapshot_epochs(&self) -> Vec<axion_giga::epochs::Epoch> {
        let epochs = self.0.epochs.read().unwrap_or_else(PoisonError::into_inner);
        epochs
            .iter()
            .map(|(&index, entry)| {
                let first_road = self.0.first_road + index * self.0.params.epoch_length;
                let next_road = first_road + self.0.params.epoch_length;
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
                #[allow(unused_mut)]
                let mut ep = axion_giga::epochs::Epoch::new(
                    self.0.params,
                    index,
                    first_road,
                    next_road,
                    members,
                );
                #[cfg(feature = "zero-downtime-upgrades")]
                {
                    ep.protocol_version = entry.protocol_version;
                }
                ep
            })
            .collect()
    }

    /// Registers the epochs up to the one after that of the road after
    /// `road`, so a node that executed `road` knows the committee of every
    /// road it may certify next, and drops the epochs before that of
    /// `keep_from`, the oldest road the node may still verify or execute.
    /// Fills missing future epochs with the latest known committee.
    /// Persists before the epochs are served.
    pub fn reach(&self, road: u64, keep_from: u64) -> Result<()> {
        let next = road.checked_add(1).ok_or("road out of range")?;
        let Some(index) = self.index(next) else {
            return Ok(());
        };
        let oldest = self.index(keep_from).unwrap_or(0).max(2);
        let current = |e: &BTreeMap<u64, Entry>| {
            *e.keys().next_back().expect("genesis epochs") > index
                && e.range(2..oldest).next().is_none()
        };
        if current(&self.0.epochs.read().unwrap_or_else(PoisonError::into_inner)) {
            return Ok(());
        }
        let mut epochs = self
            .0
            .epochs
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if current(&epochs) {
            return Ok(());
        }
        let latest = *epochs.keys().next_back().expect("genesis epochs");
        let mut next = epochs.clone();
        let entry = next[&latest].clone();
        let target = index.checked_add(1).ok_or("epoch out of range")?;
        self.roads(target).ok_or("epoch roads out of range")?;
        for i in (latest + 1).max(oldest)..=target {
            next.insert(i, entry.clone());
        }
        next.retain(|&i, _| i < 2 || i >= oldest);
        self.persist(&next)?;
        *epochs = next;
        Ok(())
    }

    /// Takes the committees of the epochs in a state's registry row, which
    /// override those the registry held for them.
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
            let entry = Entry {
                committee: Committee::new(members.collect())?,
                #[cfg(feature = "zero-downtime-upgrades")]
                protocol_version: e.protocol_version,
            };
            next.insert(e.index, entry);
        }
        #[cfg(feature = "zero-downtime-upgrades")]
        let unchanged = next
            .iter()
            .map(|(i, e)| (*i, members(&e.committee), e.protocol_version))
            .eq(epochs
                .iter()
                .map(|(i, e)| (*i, members(&e.committee), e.protocol_version)));
        #[cfg(not(feature = "zero-downtime-upgrades"))]
        let unchanged = next
            .iter()
            .map(|(i, e)| (*i, members(&e.committee)))
            .eq(epochs.iter().map(|(i, e)| (*i, members(&e.committee))));
        if unchanged {
            return Ok(());
        }
        self.persist(&next)?;
        *epochs = next;
        Ok(())
    }

    /// Fails unless the registry holds the committee of every epoch from
    /// that of `from`, the oldest road the node may still verify or execute.
    pub fn check(&self, from: u64) -> Result<()> {
        let Some(first) = self.index(from) else {
            return Ok(());
        };
        let epochs = self.0.epochs.read().unwrap_or_else(PoisonError::into_inner);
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
            for i in first..=latest {
                let pv = epochs[&i].protocol_version;
                check_protocol_version_range(pv, min_v, max_v).map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }

    /// The roads `first_road..next_road` of epoch `index`.
    fn roads(&self, index: u64) -> Option<(u64, u64)> {
        let first_road = self
            .0
            .first_road
            .checked_add(index.checked_mul(self.0.params.epoch_length)?)?;
        Some((
            first_road,
            first_road.checked_add(self.0.params.epoch_length)?,
        ))
    }

    /// Epoch `index`, run by `entry`, if this binary supports its `protocol_version`.
    fn at(&self, index: u64, entry: &Entry) -> Option<Epoch> {
        #[cfg(feature = "zero-downtime-upgrades")]
        {
            let (min_v, max_v) = *self
                .0
                .supported_versions
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            check_protocol_version_range(entry.protocol_version, min_v, max_v).ok()?;
        }
        let (first_road, next_road) = self.roads(index)?;
        Some(Epoch {
            index,
            first_road,
            next_road,
            committee: entry
                .committee
                .clone()
                .with_lane_limits(self.0.params.lanes),
        })
    }

    fn index(&self, road: u64) -> Option<u64> {
        Some(road.checked_sub(self.0.first_road)? / self.0.params.epoch_length)
    }

    fn persist(&self, epochs: &BTreeMap<u64, Entry>) -> Result<()> {
        let Some(slot) = &self.0.slot else {
            return Ok(());
        };
        #[cfg(feature = "zero-downtime-upgrades")]
        let has_version = epochs.values().any(|e| e.protocol_version > 0);
        #[cfg(not(feature = "zero-downtime-upgrades"))]
        let has_version = false;
        // Every epoch inherits the same genesis parameters.
        let mut record = if has_version {
            b"epoch-params-v2".to_vec()
        } else {
            b"epoch-params-v1".to_vec()
        };
        record.extend(self.0.params.encode());
        record.extend(encode(self.0.first_road, epochs, has_version));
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
        let index = self.0.index(road)?;
        let epochs = self
            .0
             .0
            .epochs
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let (&latest, entry) = epochs.last_key_value()?;
        let entry = if index > latest {
            entry
        } else {
            epochs.get(&index)?
        };
        self.0.at(index, entry)
    }
}

impl Epochs for Registry {
    fn epoch(&self, road: u64) -> Option<Epoch> {
        let index = self.index(road)?;
        let epochs = self.0.epochs.read().unwrap_or_else(PoisonError::into_inner);
        self.at(index, epochs.get(&index)?)
    }
}

fn members(c: &Committee) -> Vec<(&[u8; 32], u64, u64)> {
    c.members()
        .iter()
        .map(|m| (&m.key, m.joined, m.weight))
        .collect()
}

/// The first road, then per epoch its index, optional protocol version (v2),
/// member count and members.
fn encode(first_road: u64, epochs: &BTreeMap<u64, Entry>, with_version: bool) -> Vec<u8> {
    let mut out = first_road.to_be_bytes().to_vec();
    for (index, entry) in epochs {
        out.extend_from_slice(&index.to_be_bytes());
        if with_version {
            #[cfg(feature = "zero-downtime-upgrades")]
            out.extend_from_slice(&entry.protocol_version.to_be_bytes());
            #[cfg(not(feature = "zero-downtime-upgrades"))]
            out.extend_from_slice(&0u64.to_be_bytes());
        }
        out.extend_from_slice(&(entry.committee.members().len() as u32).to_be_bytes());
        for m in entry.committee.members() {
            out.extend_from_slice(&m.key);
            out.extend_from_slice(&m.joined.to_be_bytes());
            out.extend_from_slice(&m.weight.to_be_bytes());
        }
    }
    out
}

fn decode(mut record: &[u8], with_version: bool) -> Result<(u64, BTreeMap<u64, Entry>)> {
    fn take<'a>(record: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
        if record.len() < n {
            return Err("truncated epochs".into());
        }
        let (head, rest) = record.split_at(n);
        *record = rest;
        Ok(head)
    }
    let u64_of = |b: &[u8]| u64::from_be_bytes(b.try_into().unwrap());
    let first_road = u64_of(take(&mut record, 8)?);
    let mut epochs = BTreeMap::new();
    while !record.is_empty() {
        let index = u64_of(take(&mut record, 8)?);
        let pv = if with_version {
            u64_of(take(&mut record, 8)?)
        } else {
            0
        };
        #[cfg(not(feature = "zero-downtime-upgrades"))]
        if pv != 0 {
            return Err("saved epoch protocol_version requires zero-downtime-upgrades".into());
        }
        let len = u32::from_be_bytes(take(&mut record, 4)?.try_into().unwrap()) as usize;
        let members = take(
            &mut record,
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
            Entry {
                committee: Committee::new(members)?,
                #[cfg(feature = "zero-downtime-upgrades")]
                protocol_version: pv,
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
        saved.insert(3, Entry::new(committee(7)));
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

    #[cfg(feature = "zero-downtime-upgrades")]
    #[test]
    fn persists_protocol_version_across_restart_state_sync_and_gates_voting() {
        let dir = env::temp_dir().join(format!("axion-epochs-zdu-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let params = ConsensusParams {
            epoch_length: LENGTH,
            ..Default::default()
        };
        let ep_params = axion_giga::epochs::EpochParams {
            first_road: 1,
            params,
            weights: vec![([1; 32], 1)],
        };
        let reg_v1 = ep_params.genesis_with_protocol_version(1).unwrap();
        let reg_v2 = ep_params
            .after(Some(reg_v1), LENGTH, || Ok(vec![]))
            .unwrap()
            .unwrap()
            .with_newest_protocol_version(2)
            .unwrap();

        let r = Registry::with_params(genesis(1, 1), params, Some(&dir)).unwrap();
        r.record(&reg_v2).unwrap();
        drop(r);

        // Reopen from disk (simulating restart) and verify state-sync snapshot_epochs() match.
        let r = Registry::with_params(genesis(1, 1), params, Some(&dir)).unwrap();
        let snap = r.snapshot_epochs();
        let versions: Vec<u64> = snap.iter().map(|e| e.protocol_version).collect();
        assert_eq!(versions, vec![1, 1, 2]);
        // Matches Chapter 04 state-sync Step A2 full-epoch equality check.
        assert_eq!(snap.as_slice(), reg_v2.epochs());

        // Lagging binary (0..=1) refuses voting/entering epoch 2 (v2) and fails check() on restart.
        r.set_supported_protocol_versions(0, 1);
        assert!(r.epoch(1).is_some());
        assert!(r.epoch(1 + 2 * LENGTH).is_none());
        assert!(r.check(1).is_err());

        // Upgraded binary (0..=2) admits epoch 2 and passes check().
        r.set_supported_protocol_versions(0, 2);
        assert!(r.epoch(1 + 2 * LENGTH).is_some());
        r.check(1).unwrap();

        drop(r);
        fs::remove_dir_all(&dir).unwrap();
    }
}
