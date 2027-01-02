//! The epoch registry row: the epochs, and their committees, that the state
//! keeps under `autobahn/epoch_registry` (specs 02 §2.4.1).

use std::fmt;
use std::time::Duration;

use alloy_primitives::{hex, keccak256, Address, U256};

use axion_executor::{Row, View};
use axion_state_layout::flat;
use axion_types::MAX_TXS_PER_LANE_BLOCK;
pub use axion_types::{LaneLimits, MAX_VALIDATORS};

/// The FlatKV store of the epoch registry row.
pub const EPOCH_STORE: &str = "autobahn";
/// The key of the epoch registry row in [`EPOCH_STORE`].
pub const EPOCH_KEY: &[u8] = b"epoch_registry";
/// Roads per epoch when genesis leaves `autobahn.epoch_length` unset.
pub const DEFAULT_EPOCH_LENGTH: u64 = 108_000;
/// The newest epochs the registry keeps.
const KEPT: usize = 3;

/// The parameters committed in field 5 of each epoch. Durations are signed
/// nanoseconds on the wire, but only positive values are valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsensusParams {
    pub epoch_length: u64,
    pub view_timeout: Duration,
    pub road_interval: Duration,
    pub lanes: LaneLimits,
    pub max_gas: u64,
    pub max_gas_wanted: u64,
    pub max_txs: u64,
}

impl Default for ConsensusParams {
    fn default() -> Self {
        Self {
            epoch_length: DEFAULT_EPOCH_LENGTH,
            view_timeout: Duration::from_millis(1500),
            road_interval: Duration::from_millis(150),
            lanes: LaneLimits::default(),
            max_gas: 100_000_000,
            max_gas_wanted: 50_000_000,
            max_txs: MAX_TXS_PER_LANE_BLOCK as u64,
        }
    }
}

impl ConsensusParams {
    pub fn validate(&self) -> Result<(), EpochError> {
        if self.epoch_length == 0 {
            return Err(error("epoch length must be greater than 0"));
        }
        if self.road_interval.is_zero()
            || self.road_interval >= self.view_timeout
            || self.view_timeout.as_nanos() > i64::MAX as u128
        {
            return Err(error(
                "expected 0 < road_interval < view_timeout in int64 nanoseconds",
            ));
        }
        if self.max_gas == 0 || self.max_gas_wanted == 0 {
            return Err(error("max_gas and max_gas_wanted must be positive"));
        }
        if !(1..=MAX_TXS_PER_LANE_BLOCK as u64).contains(&self.max_txs) {
            return Err(error("max_txs must be in 1..=2000"));
        }
        Ok(())
    }

    pub fn to_autobahn(&self) -> axion_gov::params::Autobahn {
        axion_gov::params::Autobahn {
            epoch_length: self.epoch_length,
            view_timeout: u64::try_from(self.view_timeout.as_nanos()).unwrap_or(u64::MAX),
            road_interval: u64::try_from(self.road_interval.as_nanos()).unwrap_or(u64::MAX),
            lane_range_cap: self.lanes.range(),
            lane_buffer_cap: self.lanes.buffer(),
            max_gas: self.max_gas,
            max_gas_wanted: self.max_gas_wanted,
            max_txs: self.max_txs,
        }
    }

    pub fn from_autobahn(a: axion_gov::params::Autobahn) -> Result<Self, EpochError> {
        a.validate().map_err(EpochError::from)?;
        Ok(Self {
            epoch_length: a.epoch_length,
            view_timeout: Duration::from_nanos(a.view_timeout),
            road_interval: Duration::from_nanos(a.road_interval),
            lanes: LaneLimits::new(a.lane_range_cap, a.lane_buffer_cap).map_err(error)?,
            max_gas: a.max_gas,
            max_gas_wanted: a.max_gas_wanted,
            max_txs: a.max_txs,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        field_uint(&mut out, 1, self.epoch_length);
        field_uint(&mut out, 2, self.view_timeout.as_nanos() as u64);
        field_uint(&mut out, 3, self.road_interval.as_nanos() as u64);
        field_uint(&mut out, 4, self.lanes.range());
        field_uint(&mut out, 5, self.lanes.buffer());
        field_uint(&mut out, 6, self.max_gas);
        field_uint(&mut out, 7, self.max_gas_wanted);
        field_uint(&mut out, 8, self.max_txs);
        out
    }

    pub fn decode(mut bytes: &[u8]) -> Result<Self, EpochError> {
        let mut values = [0; 8];
        for (i, v) in values.iter_mut().enumerate() {
            if varint(&mut bytes)? != (i as u64 + 1) << 3 {
                return Err(error("unexpected EpochParams field"));
            }
            *v = varint(&mut bytes)?;
        }
        if !bytes.is_empty() {
            return Err(error("extra EpochParams fields"));
        }
        let [epoch_length, timeout, interval, lane_range_cap, lane_buffer_cap, max_gas, max_gas_wanted, max_txs] =
            values;
        Ok(Self {
            epoch_length,
            view_timeout: Duration::from_nanos(timeout),
            road_interval: Duration::from_nanos(interval),
            lanes: LaneLimits::new(lane_range_cap, lane_buffer_cap).map_err(error)?,
            max_gas,
            max_gas_wanted,
            max_txs,
        })
    }
}

/// A committee member: a validator, the epoch its lane began in, and its
/// weight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Member {
    pub key: [u8; 32],
    pub joined: u64,
    pub weight: u64,
}

/// An epoch: its index, its roads `first_road..next_road`, and its
/// committee, sorted by key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Epoch {
    /// The chain ID the committee validates.
    pub chain_id: u64,
    pub params: ConsensusParams,
    pub index: u64,
    pub first_road: u64,
    pub next_road: u64,
    pub members: Vec<Member>,
    #[cfg(feature = "zero-downtime-upgrades")]
    pub protocol_version: u64,
}

impl Epoch {
    pub fn new(
        chain_id: u64,
        params: ConsensusParams,
        index: u64,
        first_road: u64,
        next_road: u64,
        members: Vec<Member>,
    ) -> Self {
        Self {
            chain_id,
            params,
            index,
            first_road,
            next_road,
            members,
            #[cfg(feature = "zero-downtime-upgrades")]
            protocol_version: 0,
        }
    }
}

/// Supported Chapter 06 protocol version bounds for this binary.
#[cfg(feature = "zero-downtime-upgrades")]
pub const SUPPORTED_PROTOCOL_VERSION_MIN: u64 = 0;
#[cfg(feature = "zero-downtime-upgrades")]
pub const SUPPORTED_PROTOCOL_VERSION_MAX: u64 = 2;

/// Shared `[V_min, V_max]` protocol version range read by both execution and
/// consensus epoch admission so the two cannot drift out of sync.
#[cfg(feature = "zero-downtime-upgrades")]
#[derive(Clone, Debug)]
pub struct SupportedProtocolVersions(std::sync::Arc<std::sync::RwLock<(u64, u64)>>);

#[cfg(feature = "zero-downtime-upgrades")]
impl SupportedProtocolVersions {
    /// Compiled-in `[SUPPORTED_PROTOCOL_VERSION_MIN, SUPPORTED_PROTOCOL_VERSION_MAX]`.
    pub fn compiled() -> Self {
        Self::new(
            SUPPORTED_PROTOCOL_VERSION_MIN,
            SUPPORTED_PROTOCOL_VERSION_MAX,
        )
    }

    pub fn new(min: u64, max: u64) -> Self {
        Self(std::sync::Arc::new(std::sync::RwLock::new((min, max))))
    }

    pub fn range(&self) -> (u64, u64) {
        *self
            .0
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn set(&self, min: u64, max: u64) {
        *self
            .0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = (min, max);
    }

    pub fn check(&self, version: u64) -> Result<(), EpochError> {
        let (min_v, max_v) = self.range();
        check_protocol_version_range(version, min_v, max_v)
    }
}

/// Checks Chapter 06 §6.4 dual-path version range: halts when the active epoch's
/// `protocol_version` is outside `min..=max`, and never halts solely because `max > active`.
#[cfg(feature = "zero-downtime-upgrades")]
pub fn check_protocol_version_range(active: u64, min: u64, max: u64) -> Result<(), EpochError> {
    if active < min || active > max {
        return Err(error(format!(
            "unsupported protocol version {active}: binary supports {min}..={max}"
        )));
    }
    Ok(())
}

/// The epochs a network fixes at genesis: its chain ID, the road epoch 0
/// begins at, the roads per epoch, and the validators' weights.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochParams {
    pub chain_id: u64,
    pub first_road: u64,
    pub params: ConsensusParams,
    pub weights: Vec<([u8; 32], u64)>,
}

/// Why an epoch registry is not valid, or a road cannot advance it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochError(String);

impl fmt::Display for EpochError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for EpochError {}

impl From<String> for EpochError {
    fn from(why: String) -> Self {
        Self(why)
    }
}

fn error(why: impl Into<String>) -> EpochError {
    EpochError(why.into())
}

/// The epochs the state keeps, oldest first: two or three consecutive
/// epochs, each beginning where the one before it ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registry {
    epochs: Vec<Epoch>,
}

impl EpochParams {
    /// The registry of a state that holds no row: epochs 0 and 1, both run
    /// by the genesis committee.
    pub fn genesis(&self) -> Result<Registry, EpochError> {
        #[cfg(feature = "zero-downtime-upgrades")]
        {
            self.genesis_with_protocol_version(0)
        }
        #[cfg(not(feature = "zero-downtime-upgrades"))]
        {
            self.params.validate()?;
            let members = committee(&[], &self.weights, 0)?;
            let first = self.first_road;
            let second = first
                .checked_add(self.params.epoch_length)
                .ok_or(error("road out of range"))?;
            let third = second
                .checked_add(self.params.epoch_length)
                .ok_or(error("road out of range"))?;
            Registry::new(vec![
                Epoch::new(
                    self.chain_id,
                    self.params,
                    0,
                    first,
                    second,
                    members.clone(),
                ),
                Epoch::new(self.chain_id, self.params, 1, second, third, members),
            ])
        }
    }

    /// Genesis epoch registry with Chapter 06 opt-in `protocol_version` (`0` or `1`).
    #[cfg(feature = "zero-downtime-upgrades")]
    pub fn genesis_with_protocol_version(
        &self,
        protocol_version: u64,
    ) -> Result<Registry, EpochError> {
        if protocol_version > 1 {
            return Err(error(format!(
                "genesis protocol_version must be 0 or 1, got {protocol_version}"
            )));
        }
        self.params.validate()?;
        let members = committee(&[], &self.weights, 0)?;
        let first = self.first_road;
        let second = first
            .checked_add(self.params.epoch_length)
            .ok_or(error("road out of range"))?;
        let third = second
            .checked_add(self.params.epoch_length)
            .ok_or(error("road out of range"))?;
        let mut e0 = Epoch::new(
            self.chain_id,
            self.params,
            0,
            first,
            second,
            members.clone(),
        );
        let mut e1 = Epoch::new(self.chain_id, self.params, 1, second, third, members);
        e0.protocol_version = protocol_version;
        e1.protocol_version = protocol_version;
        Registry::new(vec![e0, e1])
    }

    /// The epoch `road` is in, or `None` before epoch 0.
    pub fn epoch_of(&self, road: u64) -> Option<u64> {
        road.checked_sub(self.first_road)
            .and_then(|r| r.checked_div(self.params.epoch_length))
    }

    /// The epoch `road` is the last road of, if it closes one.
    pub fn closing_epoch(&self, road: u64) -> Option<u64> {
        let r = road.checked_sub(self.first_road)?;
        (r.checked_add(1)?.checked_rem(self.params.epoch_length)? == 0)
            .then(|| r / self.params.epoch_length)
    }

    /// Whether `road` can write the row: the genesis road, or a road
    /// before an epoch boundary. Every other road leaves the row as it is.
    pub fn may_write(&self, road: u64) -> bool {
        road == self.first_road || self.closing_epoch(road).is_some()
    }

    /// The registry `road` writes to the state, given the registry before
    /// it, or `None` if it writes none.
    /// `staked` gives the weights of the staking snapshot after `road`, and
    /// is read only when `road` closes an epoch.
    /// At epoch 0 close, epoch 1 is already registered. The projected
    /// staking weights determine epoch 2's committee without applying
    /// staking operations that are not yet due.
    pub fn after(
        &self,
        before: Option<Registry>,
        road: u64,
        staked: impl FnOnce() -> Result<Vec<([u8; 32], u64)>, EpochError>,
    ) -> Result<Option<Registry>, EpochError> {
        self.after_with_params(before, road, staked, || Ok(None))
    }

    /// Like [`after`](Self::after), adopting `next_params` (when `Some`) for
    /// the epoch `road` derives on a closing road.
    pub fn after_with_params(
        &self,
        before: Option<Registry>,
        road: u64,
        staked: impl FnOnce() -> Result<Vec<([u8; 32], u64)>, EpochError>,
        next_params: impl FnOnce() -> Result<Option<ConsensusParams>, EpochError>,
    ) -> Result<Option<Registry>, EpochError> {
        let mut registry = match before {
            Some(registry) => registry,
            None => self.genesis()?,
        };
        // A road that already derived the newest epoch derives it again.
        if registry.epochs.len() == KEPT
            && road.checked_add(1) == Some(registry.epochs[0].next_road)
        {
            registry.epochs.pop();
        }
        let newest = registry.newest();
        if road >= newest.first_road {
            return Err(error(format!(
                "road {road}: epoch {} is already registered, the registry needs road {}",
                newest.index,
                newest.first_road.saturating_sub(1)
            )));
        }
        if road + 1 != newest.first_road {
            return Ok((road == self.first_road).then_some(registry));
        }
        let index = newest
            .index
            .checked_add(1)
            .ok_or(error("epoch out of range"))?;
        let params = next_params()
            .map_err(|e| error(format!("read autobahn's params at road {road}: {e}")))?
            .unwrap_or(newest.params);
        params.validate()?;
        let first_road = newest.next_road;
        let next_road = first_road
            .checked_add(params.epoch_length)
            .ok_or(error("road out of range"))?;
        let staked =
            staked().map_err(|e| error(format!("read staking's committee at road {road}: {e}")))?;
        let weights = if staked.is_empty() {
            &self.weights
        } else {
            &staked
        };
        let members = committee(&newest.members, weights, index)?;
        #[allow(unused_mut)]
        let mut next_epoch =
            Epoch::new(self.chain_id, params, index, first_road, next_road, members);
        #[cfg(feature = "zero-downtime-upgrades")]
        {
            next_epoch.protocol_version = newest.protocol_version;
        }
        let mut epochs = registry.epochs;
        epochs.push(next_epoch);
        if epochs.len() > KEPT {
            epochs.remove(0);
        }
        Registry::new(epochs).map(Some)
    }

    /// The registry `road` writes, read from the state `view` it executes
    /// on, or `None` if it writes none.
    /// `storage` reads the staking address's storage after `road`.
    pub fn row_on(
        &self,
        view: View<'_>,
        road: u64,
        storage: impl FnMut(U256) -> Result<U256, EpochError>,
    ) -> Result<Option<Vec<u8>>, EpochError> {
        let before = read(view)?;
        self.row_on_with_params(before, road, storage, || Ok(None))
    }

    /// Like [`row_on`](Self::row_on), taking the pre-block registry `before`
    /// and adopting `next_params` on closing roads.
    pub fn row_on_with_params(
        &self,
        before: Option<Registry>,
        road: u64,
        storage: impl FnMut(U256) -> Result<U256, EpochError>,
        next_params: impl FnOnce() -> Result<Option<ConsensusParams>, EpochError>,
    ) -> Result<Option<Vec<u8>>, EpochError> {
        Ok(self
            .after_with_params(before, road, || staking_weights(storage), next_params)?
            .map(|registry| registry.encode()))
    }

    /// Like [`Self::row_on_with_params`], returning the decoded [`Registry`] before encoding
    /// so callers can evaluate Chapter 06 closing-road readiness on epoch `E + 2`.
    #[cfg(feature = "zero-downtime-upgrades")]
    pub fn registry_on_with_params(
        &self,
        before: Option<Registry>,
        road: u64,
        genesis_protocol_version: u64,
        storage: impl FnMut(U256) -> Result<U256, EpochError>,
        next_params: impl FnOnce() -> Result<Option<ConsensusParams>, EpochError>,
    ) -> Result<Option<Registry>, EpochError> {
        let closing = match before.as_ref() {
            Some(reg) => reg
                .epochs()
                .iter()
                .any(|e| e.next_road.checked_sub(1) == Some(road)),
            None => self.closing_epoch(road).is_some(),
        };
        if road != self.first_road && !closing {
            return Ok(None);
        }
        let before = match before {
            Some(registry) => Some(registry),
            None => Some(self.genesis_with_protocol_version(genesis_protocol_version)?),
        };
        self.after_with_params(before, road, || staking_weights(storage), next_params)
    }

    /// Returns `(active_version, next_version)` for the epoch covering `road`
    /// and its already-committed successor `epoch + 1`.
    #[cfg(feature = "zero-downtime-upgrades")]
    pub fn active_and_next_protocol_versions(
        &self,
        view: View<'_>,
        road: u64,
        genesis_protocol_version: u64,
    ) -> Result<(u64, u64), EpochError> {
        let Some(registry) = read(view)? else {
            if road == self.first_road {
                return Ok((genesis_protocol_version, genesis_protocol_version));
            }
            return Err(error(format!(
                "missing epoch registry for road {road} (first road {})",
                self.first_road
            )));
        };
        let Some(active_ep) = registry.epoch_at(road) else {
            return Err(error(format!("epoch registry does not cover road {road}")));
        };
        let next = registry
            .epochs()
            .iter()
            .find(|e| e.index == active_ep.index.saturating_add(1))
            .map_or(active_ep.protocol_version, |e| e.protocol_version);
        Ok((active_ep.protocol_version, next))
    }

    /// Returns the committed `protocol_version` of the epoch covering `road`.
    #[cfg(feature = "zero-downtime-upgrades")]
    pub fn active_protocol_version(
        &self,
        view: View<'_>,
        road: u64,
        genesis_protocol_version: u64,
    ) -> Result<u64, EpochError> {
        Ok(self
            .active_and_next_protocol_versions(view, road, genesis_protocol_version)?
            .0)
    }
}

#[cfg(feature = "zero-downtime-upgrades")]
impl Registry {
    /// Updates the newest epoch's `protocol_version` after validating monotonicity.
    pub fn with_newest_protocol_version(mut self, version: u64) -> Result<Self, EpochError> {
        if let Some(last) = self.epochs.last_mut() {
            last.protocol_version = version;
        }
        Registry::new(self.epochs)
    }
}

/// The slot of the staking snapshot's member count.
const STAKING_SNAPSHOT_SLOT: U256 = U256::from_limbs([2, 0, 0, 0]);

/// The weight of each member of the staking snapshot that `storage` reads,
/// or none when it is empty. It fails on more than [`MAX_VALIDATORS`]
/// members or a repeated key.
pub fn staking_weights(
    storage: impl FnMut(U256) -> Result<U256, EpochError>,
) -> Result<Vec<([u8; 32], u64)>, EpochError> {
    #[cfg(feature = "pq")]
    if axion_p2p::hot::enabled() {
        return read_staking_weights(storage, Some(axion_p2p::hot::has_keys));
    }
    read_staking_weights(storage, None)
}

fn read_staking_weights(
    mut storage: impl FnMut(U256) -> Result<U256, EpochError>,
    registered: Option<fn(&[u8; 32]) -> bool>,
) -> Result<Vec<([u8; 32], u64)>, EpochError> {
    let n = storage(STAKING_SNAPSHOT_SLOT)?.as_limbs()[0];
    if n > MAX_VALIDATORS as u64 {
        return Err(error(format!("invalid stored bonded set: {n} validators")));
    }
    let data = U256::from_be_bytes(keccak256(STAKING_SNAPSHOT_SLOT.to_be_bytes::<32>()).0);
    let mut weights: Vec<([u8; 32], u64)> = Vec::with_capacity(n as usize);
    let mut operators = std::collections::BTreeSet::new();
    for j in 0..n {
        let first = data.wrapping_add(U256::from(2 * j));
        let key = storage(first.wrapping_add(U256::from(1)))?.to_be_bytes::<32>();
        let row = storage(first)?.to_be_bytes::<32>();
        let power = u64::from_be_bytes(row[4..12].try_into().expect("8 bytes"));
        if let Some(registered) = registered {
            let operator = Address::from_slice(&row[12..]);
            if operator.is_zero() || !operators.insert(operator) {
                return Err(error("zero or duplicate operator in PQ staking snapshot"));
            }
            if !registered(&key) {
                return Err(error("staking snapshot member has no registered PQ keys"));
            }
        }
        if weights.iter().any(|(k, _)| *k == key) {
            return Err(error(format!(
                "duplicate consensus key {} in staking's epoch snapshot",
                hex::encode(key)
            )));
        }
        weights.push((key, power));
    }
    Ok(weights)
}

/// The registry the state `view` holds, if it holds one.
pub fn read(view: View<'_>) -> Result<Option<Registry>, EpochError> {
    let key = flat::physical_key(EPOCH_STORE, EPOCH_KEY).1;
    let row = view
        .shared_row(&key)
        .map_err(|e| error(format!("read epoch registry: {e}")))?;
    row.map(|row| decode_value(row.value())).transpose()
}

/// The registry in a stored FlatKV row.
pub fn decode_row((_, value): &Row) -> Result<Registry, EpochError> {
    decode_value(value)
}

fn decode_value(value: &[u8]) -> Result<Registry, EpochError> {
    let row = value
        .get(flat::value_header(0).len()..)
        .ok_or(error("truncated epoch registry row"))?;
    Registry::decode(row)
}

/// The committee of epoch `index`: the members with weight, sorted by key,
/// each keeping the epoch it joined in `previous` or joining at `index`.
fn committee(
    previous: &[Member],
    weights: &[([u8; 32], u64)],
    index: u64,
) -> Result<Vec<Member>, EpochError> {
    let mut members: Vec<Member> = weights
        .iter()
        .filter(|(_, weight)| *weight > 0)
        .map(|&(key, weight)| Member {
            key,
            joined: previous
                .iter()
                .find(|m| m.key == key)
                .map_or(index, |m| m.joined),
            weight,
        })
        .collect();
    members.sort_by_key(|m| m.key);
    check_members(&members)?;
    Ok(members)
}

fn check_members(members: &[Member]) -> Result<(), EpochError> {
    if members.is_empty() || members.len() > MAX_VALIDATORS {
        return Err(error(format!("committee of {} validators", members.len())));
    }
    if members.windows(2).any(|w| w[0].key >= w[1].key) {
        return Err(error("committee not sorted by key"));
    }
    members
        .iter()
        .try_fold(0u64, |total, m| match m.weight {
            0 => None,
            weight => total.checked_add(weight),
        })
        .ok_or(error(
            "committee with a zero weight or a total weight overflow",
        ))?;
    Ok(())
}

impl Registry {
    fn new(epochs: Vec<Epoch>) -> Result<Self, EpochError> {
        if !(2..=KEPT).contains(&epochs.len()) {
            return Err(error(format!("epoch registry of {} epochs", epochs.len())));
        }
        for (i, e) in epochs.iter().enumerate() {
            e.validate_params()?;
            check_members(&e.members)?;
            if let Some(prev) = i.checked_sub(1).map(|p| &epochs[p]) {
                if prev.index.checked_add(1) != Some(e.index) || prev.next_road != e.first_road {
                    return Err(error(format!(
                        "epoch {} does not follow epoch {}",
                        e.index, prev.index
                    )));
                }
                if e.chain_id != prev.chain_id {
                    return Err(error(format!(
                        "epoch {} chain ID {} differs from {}",
                        e.index, e.chain_id, prev.chain_id
                    )));
                }
                #[cfg(feature = "zero-downtime-upgrades")]
                if e.protocol_version < prev.protocol_version
                    || e.protocol_version > prev.protocol_version.saturating_add(1)
                    || (prev.protocol_version == 0 && e.protocol_version > 0)
                {
                    return Err(error(format!(
                        "epoch {} protocol_version {} invalid after {}",
                        e.index, e.protocol_version, prev.protocol_version
                    )));
                }
                #[cfg(feature = "zero-downtime-upgrades")]
                if e.index == 1 && e.protocol_version != prev.protocol_version {
                    return Err(error("epoch 1 protocol_version differs from epoch 0"));
                }
                // Epochs 0 and 1 are both derived from genesis params; governance updates
                // can only affect epoch 2 onward.
                if e.index == 1 && e.params != prev.params {
                    return Err(error("epoch 1 params differ from epoch 0"));
                }
            }
        }
        Ok(Self { epochs })
    }

    /// The epochs, oldest first.
    pub fn epochs(&self) -> &[Epoch] {
        &self.epochs
    }

    /// Look up the recorded bounds and committee, including governed epochs.
    pub(crate) fn epoch_at(&self, road: u64) -> Option<&Epoch> {
        self.epochs
            .iter()
            .find(|e| (e.first_road..e.next_road).contains(&road))
    }

    /// The epoch `road` is in, when the retained window holds it.
    pub fn epoch_of(&self, road: u64) -> Option<u64> {
        self.epoch_at(road).map(|e| e.index)
    }

    /// The epoch `road` is the last road of, when the retained window holds it.
    pub fn closing_epoch(&self, road: u64) -> Option<u64> {
        let next = road.checked_add(1)?;
        self.epochs
            .iter()
            .find(|e| e.next_road == next)
            .map(|e| e.index)
    }

    /// Checks that any retained genesis epochs (0 and 1) match `first` and
    /// `params`. Later epochs may carry governance-updated params.
    pub fn check_genesis(
        &self,
        chain_id: u64,
        first: u64,
        params: ConsensusParams,
    ) -> Result<(), EpochError> {
        let got = self.newest().chain_id;
        if got != chain_id {
            return Err(error(format!(
                "epoch registry of chain ID {got}, want {chain_id}"
            )));
        }
        for epoch in &self.epochs {
            if epoch.index < 2 {
                let start = epoch
                    .index
                    .checked_mul(params.epoch_length)
                    .and_then(|n| first.checked_add(n));
                if epoch.params != params || start != Some(epoch.first_road) {
                    return Err(error(format!(
                        "epoch {} parameters or roads differ from genesis",
                        epoch.index
                    )));
                }
            } else if epoch.first_road < first {
                return Err(error(format!(
                    "epoch {} begins before genesis road {first}",
                    epoch.index
                )));
            }
        }
        Ok(())
    }

    fn newest(&self) -> &Epoch {
        self.epochs
            .last()
            .expect("a registry keeps at least two epochs")
    }

    /// The row: canonical protobuf bytes of `EpochRegistry`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for e in &self.epochs {
            field_bytes(&mut out, 1, &e.encode());
        }
        out
    }

    /// Reads a row, which must be canonical.
    pub fn decode(row: &[u8]) -> Result<Self, EpochError> {
        let epochs = fields(row)?
            .into_iter()
            .map(|field| match field {
                (1, Value::Bytes(epoch)) => decode_epoch(epoch),
                _ => Err(error("unexpected EpochRegistry field")),
            })
            .collect::<Result<_, _>>()?;
        let registry = Self::new(epochs)?;
        if registry.encode() != row {
            return Err(error("epoch registry row is not canonical"));
        }
        Ok(registry)
    }
}

impl Epoch {
    /// Canonical protobuf bytes of one epoch in the registry.
    pub fn encode(&self) -> Vec<u8> {
        let mut members = Vec::new();
        for m in &self.members {
            let mut lane = Vec::new();
            field_bytes(&mut lane, 1, &{
                let mut key = Vec::new();
                field_bytes(&mut key, 1, &m.key);
                key
            });
            field_uint(&mut lane, 2, m.joined);
            let mut member = Vec::new();
            field_bytes(&mut member, 1, &lane);
            field_uint(&mut member, 2, m.weight);
            field_bytes(&mut members, 1, &member);
        }
        field_uint(&mut members, 2, self.chain_id);
        let mut epoch = Vec::new();
        field_uint(&mut epoch, 1, self.index);
        field_bytes(&mut epoch, 2, &members);
        field_uint(&mut epoch, 3, self.first_road);
        field_uint(&mut epoch, 4, self.next_road);
        field_bytes(&mut epoch, 5, &self.params.encode());
        #[cfg(feature = "zero-downtime-upgrades")]
        if self.protocol_version > 0 {
            field_uint(&mut epoch, 6, self.protocol_version);
        }
        epoch
    }

    pub fn validate_params(&self) -> Result<(), EpochError> {
        self.params.validate()?;
        if self.next_road.checked_sub(self.first_road) != Some(self.params.epoch_length) {
            return Err(error("epoch road range differs from epoch_length"));
        }
        Ok(())
    }
}

fn decode_epoch(bytes: &[u8]) -> Result<Epoch, EpochError> {
    let parsed = fields(bytes)?;
    #[cfg(not(feature = "zero-downtime-upgrades"))]
    let (index, committee, first_road, next_road, params) = match parsed[..] {
        [(1, Value::Uint(index)), (2, Value::Bytes(committee)), (3, Value::Uint(first_road)), (4, Value::Uint(next_road)), (5, Value::Bytes(params))] => {
            (index, committee, first_road, next_road, params)
        }
        _ => return Err(error("epoch registry row is not canonical")),
    };
    #[cfg(feature = "zero-downtime-upgrades")]
    let (index, committee, first_road, next_road, params, protocol_version) = match parsed[..] {
        [(1, Value::Uint(index)), (2, Value::Bytes(committee)), (3, Value::Uint(first_road)), (4, Value::Uint(next_road)), (5, Value::Bytes(params))] => {
            (index, committee, first_road, next_road, params, 0)
        }
        [(1, Value::Uint(index)), (2, Value::Bytes(committee)), (3, Value::Uint(first_road)), (4, Value::Uint(next_road)), (5, Value::Bytes(params)), (6, Value::Uint(pv))]
            if pv > 0 =>
        {
            (index, committee, first_road, next_road, params, pv)
        }
        _ => return Err(error("epoch registry row is not canonical")),
    };
    let mut committee = fields(committee)?;
    let Some((2, Value::Uint(chain_id))) = committee.pop() else {
        return Err(error("Committee without a chain_id"));
    };
    let mut members = Vec::new();
    for member in committee {
        let (1, Value::Bytes(member)) = member else {
            return Err(error("unexpected Committee field"));
        };
        members.push(decode_member(member)?);
    }
    #[allow(unused_mut)]
    let mut epoch = Epoch::new(
        chain_id,
        ConsensusParams::decode(params)?,
        index,
        first_road,
        next_road,
        members,
    );
    #[cfg(feature = "zero-downtime-upgrades")]
    {
        epoch.protocol_version = protocol_version;
    }
    Ok(epoch)
}

fn decode_member(bytes: &[u8]) -> Result<Member, EpochError> {
    let mut member = Member {
        key: [0; 32],
        joined: 0,
        weight: 0,
    };
    for field in fields(bytes)? {
        match field {
            (1, Value::Bytes(lane)) => {
                for field in fields(lane)? {
                    match field {
                        (1, Value::Bytes(key)) => {
                            let [(1, Value::Bytes(key))] = fields(key)?[..] else {
                                return Err(error("unexpected PublicKey"));
                            };
                            member.key = key
                                .try_into()
                                .map_err(|_| error("public key of the wrong length"))?;
                        }
                        (2, Value::Uint(n)) => member.joined = n,
                        _ => return Err(error("unexpected LaneID field")),
                    }
                }
            }
            (2, Value::Uint(n)) => member.weight = n,
            _ => return Err(error("unexpected EpochMember field")),
        }
    }
    Ok(member)
}

enum Value<'a> {
    Uint(u64),
    Bytes(&'a [u8]),
}

/// The fields of a protobuf message of varint and length-delimited fields.
fn fields(mut bytes: &[u8]) -> Result<Vec<(u64, Value<'_>)>, EpochError> {
    let mut out = Vec::new();
    while !bytes.is_empty() {
        if out.len() == MAX_VALIDATORS {
            return Err(error("too many registry fields"));
        }
        let tag = varint(&mut bytes)?;
        let value = match tag & 7 {
            0 => Value::Uint(varint(&mut bytes)?),
            2 => {
                let len =
                    usize::try_from(varint(&mut bytes)?).map_err(|_| error("field too long"))?;
                if len > bytes.len() {
                    return Err(error("truncated field"));
                }
                let (value, rest) = bytes.split_at(len);
                bytes = rest;
                Value::Bytes(value)
            }
            _ => return Err(error("unexpected wire type")),
        };
        out.push((tag >> 3, value));
    }
    Ok(out)
}

fn varint(bytes: &mut &[u8]) -> Result<u64, EpochError> {
    let mut n = 0u64;
    for shift in (0..64).step_by(7) {
        let (&b, rest) = bytes.split_first().ok_or(error("truncated varint"))?;
        if shift == 63 && b > 1 {
            return Err(error("varint out of range"));
        }
        *bytes = rest;
        n |= u64::from(b & 0x7f) << shift;
        if b < 0x80 {
            return Ok(n);
        }
    }
    Err(error("varint too long"))
}

fn put_varint(out: &mut Vec<u8>, mut n: u64) {
    while n >= 0x80 {
        out.push(n as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

fn field_uint(out: &mut Vec<u8>, field: u64, n: u64) {
    put_varint(out, field << 3);
    put_varint(out, n);
}

fn field_bytes(out: &mut Vec<u8>, field: u64, bytes: &[u8]) {
    put_varint(out, field << 3 | 2);
    put_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::HashMap;

    use alloy_primitives::{Address, Bytes, Log, B256};
    use axion_engine::NativeState;
    use axion_gov::staking::storage::StakingStore;
    use axion_gov::staking::BondedValidator;

    /// Storage alone, as staking's epoch snapshot needs.
    #[derive(Default)]
    struct Slots(HashMap<U256, U256>);

    impl NativeState for Slots {
        fn balance(&mut self, _: Address) -> U256 {
            unimplemented!()
        }
        fn add_balance(&mut self, _: Address, _: U256) {
            unimplemented!()
        }
        fn sub_balance(&mut self, _: Address, _: U256) -> bool {
            unimplemented!()
        }
        fn nonce(&mut self, _: Address) -> u64 {
            unimplemented!()
        }
        fn set_nonce(&mut self, _: Address, _: u64) {
            unimplemented!()
        }
        fn set_code(&mut self, _: Address, _: Bytes) {
            unimplemented!()
        }
        fn code(&mut self, _: Address) -> Bytes {
            unimplemented!()
        }
        fn storage(&mut self, _: Address, slot: U256) -> U256 {
            self.0.get(&slot).copied().unwrap_or_default()
        }
        fn set_storage(&mut self, _: Address, slot: U256, value: U256) {
            self.0.insert(slot, value);
        }
        fn log(&mut self, _: Log) {
            unimplemented!()
        }
        fn failed(&self) -> bool {
            false
        }
        fn snapshot(&mut self) -> usize {
            unimplemented!()
        }
        fn revert_to(&mut self, _: usize) {
            unimplemented!()
        }
    }

    /// The weights `staking_weights` reads from the snapshot staking writes
    /// for `set` over `slots`.
    fn snapshot_weights(
        slots: &mut Slots,
        set: &[([u8; 32], u64)],
    ) -> Result<Vec<([u8; 32], u64)>, EpochError> {
        let set: Vec<BondedValidator> = (0u8..)
            .zip(set)
            .map(|(i, &(key, power))| BondedValidator {
                operator: Address::repeat_byte(i.wrapping_add(1)),
                consensus_pubkey: B256::from(key),
                power,
            })
            .collect();
        StakingStore::new(slots).set_epoch_validators(&set);
        staking_weights(|slot| Ok(slots.0.get(&slot).copied().unwrap_or_default()))
    }

    #[test]
    fn pq_snapshot_requires_unique_operators_and_registered_members() {
        let mut slots = Slots::default();
        let known = |key: &[u8; 32]| [1, 2].contains(&key[0]);
        let mut set = [
            BondedValidator {
                operator: Address::repeat_byte(1),
                consensus_pubkey: B256::repeat_byte(1),
                power: 1,
            },
            BondedValidator {
                operator: Address::repeat_byte(2),
                consensus_pubkey: B256::repeat_byte(2),
                power: 1,
            },
        ];
        let read = |slots: &Slots| {
            read_staking_weights(
                |slot| Ok(slots.0.get(&slot).copied().unwrap_or_default()),
                Some(known),
            )
        };
        StakingStore::new(&mut slots).set_epoch_validators(&set);
        assert_eq!(read(&slots).unwrap(), vec![([1; 32], 1), ([2; 32], 1)]);

        set[1].operator = set[0].operator;
        StakingStore::new(&mut slots).set_epoch_validators(&set);
        assert!(read(&slots)
            .unwrap_err()
            .to_string()
            .contains("duplicate operator"));

        set[1].operator = Address::repeat_byte(2);
        set[1].consensus_pubkey = set[0].consensus_pubkey;
        StakingStore::new(&mut slots).set_epoch_validators(&set);
        assert!(read(&slots)
            .unwrap_err()
            .to_string()
            .contains("duplicate consensus key"));

        set[1].consensus_pubkey = B256::repeat_byte(3);
        StakingStore::new(&mut slots).set_epoch_validators(&set);
        assert!(read(&slots)
            .unwrap_err()
            .to_string()
            .contains("no registered PQ keys"));
    }

    #[test]
    fn names_the_epoch_of_a_road_and_the_epoch_it_closes() {
        let p = EpochParams {
            chain_id: 1328,
            first_road: 5,
            params: ConsensusParams {
                epoch_length: 3,
                ..Default::default()
            },
            weights: vec![],
        };
        let at = |road| (p.epoch_of(road), p.closing_epoch(road));
        assert_eq!(at(4), (None, None));
        assert_eq!(at(5), (Some(0), None));
        assert_eq!(at(7), (Some(0), Some(0)));
        assert_eq!(at(8), (Some(1), None));
        assert_eq!(at(10), (Some(1), Some(1)));
    }

    #[test]
    fn reads_the_staking_snapshot_staking_writes() {
        let mut slots = Slots::default();
        let set = [([1; 32], u64::MAX), ([2; 32], 7), ([3; 32], 1)];
        assert_eq!(snapshot_weights(&mut slots, &set).unwrap(), set);
        assert_eq!(
            snapshot_weights(&mut slots, &set[1..2]).unwrap(),
            &set[1..2]
        );
        assert!(snapshot_weights(&mut slots, &[]).unwrap().is_empty());
    }

    #[test]
    fn refuses_a_staking_snapshot_with_a_repeated_key_or_too_many_members() {
        let mut slots = Slots::default();
        assert!(snapshot_weights(&mut slots, &[([1; 32], 1), ([1; 32], 2)]).is_err());
        let set: Vec<([u8; 32], u64)> = (0..=MAX_VALIDATORS as u8).map(|i| ([i; 32], 1)).collect();
        assert!(snapshot_weights(&mut slots, &set[..MAX_VALIDATORS]).is_ok());
        assert!(snapshot_weights(&mut slots, &set).is_err());
    }

    fn params() -> EpochParams {
        EpochParams {
            chain_id: 1328,
            first_road: 1,
            params: ConsensusParams {
                epoch_length: 3,
                ..Default::default()
            },
            weights: vec![([1; 32], 1)],
        }
    }

    #[test]
    fn derives_a_closing_road_seen_again_the_same() {
        let p = params();
        let genesis = p.after(None, 1, || Ok(Vec::new())).unwrap().unwrap();
        assert_eq!(genesis, p.genesis().unwrap());
        assert_eq!(
            p.after(Some(genesis.clone()), 2, || Ok(Vec::new()))
                .unwrap(),
            None
        );
        let third = p
            .after(Some(genesis), 3, || Ok(Vec::new()))
            .unwrap()
            .unwrap();
        let fourth = p
            .after(Some(third.clone()), 6, || Ok(Vec::new()))
            .unwrap()
            .unwrap();
        let indices = |r: &Registry| r.epochs().iter().map(|e| e.index).collect::<Vec<_>>();
        assert_eq!(
            (indices(&third), indices(&fourth)),
            (vec![0, 1, 2], vec![1, 2, 3])
        );
        assert_eq!(
            p.after(Some(fourth.clone()), 6, || Ok(Vec::new())).unwrap(),
            Some(fourth)
        );
        assert_eq!(
            p.after(Some(third.clone()), 1, || Ok(Vec::new())).unwrap(),
            Some(third.clone())
        );
        assert!(p.after(Some(third), 9, || Ok(Vec::new())).is_err());
    }

    #[test]
    fn requires_all_eight_parameter_fields_in_order() {
        let mut fields: Vec<_> = (1..=8).map(|tag| [tag << 3, tag]).collect();
        assert!(ConsensusParams::decode(&fields.concat()).is_ok());
        for i in 0..fields.len() {
            let mut invalid = fields.clone();
            invalid.remove(i);
            assert!(ConsensusParams::decode(&invalid.concat()).is_err());
            let mut invalid = fields.clone();
            invalid.insert(i, fields[i]);
            assert!(ConsensusParams::decode(&invalid.concat()).is_err());
        }
        fields.push([72, 1]);
        assert!(ConsensusParams::decode(&fields.concat()).is_err());
        fields.pop();
        fields.swap(0, 1);
        assert!(ConsensusParams::decode(&fields.concat()).is_err());
    }

    /// The row sei-chain@b14f92339 writes for the genesis epochs of two
    /// validators on chain 713715, with epochs of 3 roads.
    #[test]
    fn matches_the_genesis_row_of_sei_chain() {
        let row = hex!(
            "0a84010800125c0a2a0a260a220a20d3bfb03c5ea8aa2884363bf4d68ebd5e38059b03b8a1519b0e0f5abb627e3bd2"
            "100010010a2a0a260a220a20e0e9f8e88a68d78726d9789517121a4c168a416a95baf6cfca951c725a86f96c"
            "1000100110f3c72b180120042a1e08031080dea0cb051880a3c347200a28283080c2d72f3880e1eb1740d00f"
            "0a84010801125c0a2a0a260a220a20d3bfb03c5ea8aa2884363bf4d68ebd5e38059b03b8a1519b0e0f5abb627e3bd2"
            "100010010a2a0a260a220a20e0e9f8e88a68d78726d9789517121a4c168a416a95baf6cfca951c725a86f96c"
            "1000100110f3c72b180420072a1e08031080dea0cb051880a3c347200a28283080c2d72f3880e1eb1740d00f"
        );
        let weights = [
            hex!("e0e9f8e88a68d78726d9789517121a4c168a416a95baf6cfca951c725a86f96c"),
            hex!("d3bfb03c5ea8aa2884363bf4d68ebd5e38059b03b8a1519b0e0f5abb627e3bd2"),
        ];
        let p = EpochParams {
            chain_id: 713_715,
            weights: weights.map(|k| (k, 1)).to_vec(),
            ..params()
        };
        assert_eq!(hex::encode(p.genesis().unwrap().encode()), hex::encode(row));
        assert!(Registry::decode(&row).is_ok());

        // The chain ID of the second committee, which ends 36 bytes before
        // the row does.
        let at = row.len() - 40;
        assert_eq!(row[at..at + 4], hex!("10f3c72b"));
        let mut other = row.to_vec();
        other[at + 1] ^= 1;
        assert!(Registry::decode(&other).is_err());
        let mut missing = row.to_vec();
        missing.drain(at..at + 4);
        let epoch = row.len() / 2;
        missing[epoch + 1] -= 4;
        missing[epoch + 6] -= 4;
        let error = Registry::decode(&missing).unwrap_err();
        assert!(format!("{error:?}").contains("chain_id"), "{error:?}");
    }

    #[test]
    fn decodes_only_canonical_rows() {
        let row = params().genesis().unwrap().encode();
        assert_eq!(Registry::decode(&row).unwrap().encode(), row);
        let mut noncanonical = row.clone();
        noncanonical.splice(0..1, [0x8a, 0]);
        assert!(Registry::decode(&noncanonical).is_err());
        assert!(Registry::decode(&[row.as_slice(), &[0x10, 0x00]].concat()).is_err());
        assert!(Registry::decode(&row[..row.len() - 1]).is_err());
    }

    #[cfg(feature = "zero-downtime-upgrades")]
    #[test]
    fn protocol_version_encoding_and_monotonicity() {
        let mut e0 = Epoch::new(
            1328,
            ConsensusParams {
                epoch_length: 100,
                ..ConsensusParams::default()
            },
            0,
            0,
            100,
            vec![Member {
                key: [0x01; 32],
                joined: 0,
                weight: 40,
            }],
        );
        let mut e1 = Epoch::new(1328, e0.params, 1, 100, 200, e0.members.clone());
        let legacy_row = Registry::new(vec![e0.clone(), e1.clone()])
            .unwrap()
            .encode();
        assert_eq!(Registry::decode(&legacy_row).unwrap().encode(), legacy_row);

        // Encoding field 6 when protocol_version > 0 round-trips and stays monotonic.
        e0.protocol_version = 1;
        e1.protocol_version = 1;
        let mut e2 = Epoch::new(1328, e0.params, 2, 200, 300, e0.members.clone());
        e2.protocol_version = 2;
        let v_row = Registry::new(vec![e0.clone(), e1.clone(), e2.clone()])
            .unwrap()
            .encode();
        let decoded = Registry::decode(&v_row).unwrap();
        assert_eq!(decoded.epochs()[0].protocol_version, 1);
        assert_eq!(decoded.epochs()[1].protocol_version, 1);
        assert_eq!(decoded.epochs()[2].protocol_version, 2);

        // Epoch 1 differing from epoch 0, 0 -> 1 step, step > 1, and decreasing versions are rejected.
        let mut e1_bad = e1.clone();
        e1_bad.protocol_version = 2;
        assert!(Registry::new(vec![e0.clone(), e1_bad]).is_err());
        let mut e0_v0 = e0.clone();
        let mut e1_v0 = e1.clone();
        let mut e2_v1 = e2.clone();
        e0_v0.protocol_version = 0;
        e1_v0.protocol_version = 0;
        e2_v1.protocol_version = 1;
        assert!(Registry::new(vec![e0_v0, e1_v0, e2_v1]).is_err());
        e2.protocol_version = 3;
        assert!(Registry::new(vec![e0.clone(), e1.clone(), e2.clone()]).is_err());
        e2.protocol_version = 0;
        assert!(Registry::new(vec![e0, e1, e2]).is_err());

        // Dual-path version range check (§6.4): max > active is allowed, active > max halts.
        assert!(check_protocol_version_range(1, 1, 2).is_ok());
        assert!(check_protocol_version_range(2, 1, 2).is_ok());
        assert!(check_protocol_version_range(3, 1, 2).is_err());
    }

    #[cfg(feature = "zero-downtime-upgrades")]
    #[test]
    fn active_versions_follow_governance_changed_epoch_length() {
        let genesis_params = ConsensusParams {
            epoch_length: 6,
            ..Default::default()
        };
        let ep = EpochParams {
            chain_id: 1328,
            first_road: 1,
            params: genesis_params,
            weights: vec![([1; 32], 1)],
        };
        // Epoch 0: roads 1..7 (v1), Epoch 1: roads 7..13 (v1).
        let gen = ep.genesis_with_protocol_version(1).unwrap();
        // Governance extends epoch 2 to 12 roads: roads 13..25 (v1).
        let extended = ConsensusParams {
            epoch_length: 12,
            ..Default::default()
        };
        let after_e0 = ep
            .after_with_params(
                Some(gen),
                6,
                || Ok(vec![([1; 32], 1)]),
                || Ok(Some(extended)),
            )
            .unwrap()
            .unwrap();
        // Epoch 3 (roads 25..37) activates v2.
        let after_e1 = ep
            .after_with_params(Some(after_e0), 12, || Ok(vec![([1; 32], 1)]), || Ok(None))
            .unwrap()
            .unwrap()
            .with_newest_protocol_version(2)
            .unwrap();

        let (db, key) = flat::physical_key(EPOCH_STORE, EPOCH_KEY);
        let mut row = flat::value_header(12).to_vec();
        row.extend_from_slice(&after_e1.encode());
        let state = axion_executor::FlatState::from_entries(std::collections::BTreeMap::from([(
            key,
            (db, row),
        )]));

        // Road 19 would be epoch 3 under genesis length 6, but is still in epoch 2 (v1)
        // under the governance-extended length 12, with next epoch 3 at v2.
        assert_eq!(
            ep.active_and_next_protocol_versions(state.view(), 19, 1)
                .unwrap(),
            (1, 2)
        );
        assert_eq!(ep.active_protocol_version(state.view(), 19, 1).unwrap(), 1);
        assert_eq!(
            ep.active_and_next_protocol_versions(state.view(), 25, 1)
                .unwrap(),
            (2, 2)
        );
        // Uncovered road and missing registry beyond first_road fail closed.
        assert!(ep
            .active_and_next_protocol_versions(state.view(), 100, 1)
            .is_err());
        let empty = axion_executor::FlatState::new();
        assert_eq!(
            ep.active_and_next_protocol_versions(empty.view(), 1, 1)
                .unwrap(),
            (1, 1)
        );
        assert!(ep
            .active_and_next_protocol_versions(empty.view(), 2, 1)
            .is_err());
    }
}
