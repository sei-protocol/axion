//! The epoch registry row: the epochs, and their committees, that the state
//! keeps under `autobahn/epoch_registry` (specs 02 §2.4.1).

use std::fmt;

use alloy_primitives::{hex, keccak256, U256};

use seth_executor::{Row, View};
use seth_state_layout::flat;

/// The FlatKV store of the epoch registry row.
pub const EPOCH_STORE: &str = "autobahn";
/// The key of the epoch registry row in [`EPOCH_STORE`].
pub const EPOCH_KEY: &[u8] = b"epoch_registry";
/// Roads per epoch when genesis leaves `autobahn.epoch_length` unset.
pub const DEFAULT_EPOCH_LENGTH: u64 = 108_000;
/// The most validators a committee holds.
pub const MAX_VALIDATORS: usize = 100;
/// The newest epochs the registry keeps.
const KEPT: usize = 3;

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
    pub index: u64,
    pub first_road: u64,
    pub next_road: u64,
    pub members: Vec<Member>,
}

/// The epochs a network fixes at genesis: the road epoch 0 begins at, the
/// roads per epoch, and the validators' weights.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochParams {
    pub first_road: u64,
    pub length: u64,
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
        if self.length == 0 {
            return Err(error("epoch length must be greater than 0"));
        }
        let members = committee(&[], &self.weights, 0)?;
        let first = self.first_road;
        let second = first
            .checked_add(self.length)
            .ok_or(error("road out of range"))?;
        let third = second
            .checked_add(self.length)
            .ok_or(error("road out of range"))?;
        Registry::new(vec![
            Epoch {
                index: 0,
                first_road: first,
                next_road: second,
                members: members.clone(),
            },
            Epoch {
                index: 1,
                first_road: second,
                next_road: third,
                members,
            },
        ])
    }

    /// The epoch `road` is in, or `None` before epoch 0.
    pub fn epoch_of(&self, road: u64) -> Option<u64> {
        road.checked_sub(self.first_road)
            .and_then(|r| r.checked_div(self.length))
    }

    /// The epoch `road` is the last road of, if it closes one.
    pub fn closing_epoch(&self, road: u64) -> Option<u64> {
        let r = road.checked_sub(self.first_road)?;
        (r.checked_add(1)?.checked_rem(self.length)? == 0).then(|| r / self.length)
    }

    /// Whether `road` can write the row: the genesis road, or a road
    /// before an epoch boundary. Every other road leaves the row as it is.
    pub fn may_write(&self, road: u64) -> bool {
        road.checked_sub(self.first_road)
            .is_some_and(|r| r == 0 || (r + 1).is_multiple_of(self.length))
    }

    /// The registry `road` writes to the state, given the registry before
    /// it, or `None` if it writes none.
    /// `staked` gives the weights of the staking snapshot after `road`, and
    /// is read only when `road` closes an epoch.
    pub fn after(
        &self,
        before: Option<Registry>,
        road: u64,
        staked: impl FnOnce() -> Result<Vec<([u8; 32], u64)>, EpochError>,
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
                newest.first_road - 1
            )));
        }
        if road + 1 != newest.first_road {
            return Ok((road == self.first_road).then_some(registry));
        }
        let index = newest
            .index
            .checked_add(1)
            .ok_or(error("epoch out of range"))?;
        let length = newest.next_road - newest.first_road;
        let first_road = newest.next_road;
        let next_road = first_road
            .checked_add(length)
            .ok_or(error("road out of range"))?;
        let staked =
            staked().map_err(|e| error(format!("read staking's committee at road {road}: {e}")))?;
        let weights = if staked.is_empty() {
            &self.weights
        } else {
            &staked
        };
        let members = committee(&newest.members, weights, index)?;
        let mut epochs = registry.epochs;
        epochs.push(Epoch {
            index,
            first_road,
            next_road,
            members,
        });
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
        if !self.may_write(road) {
            return Ok(None);
        }
        let before = read(view)?;
        Ok(self
            .after(before, road, || staking_weights(storage))?
            .map(|registry| registry.encode()))
    }
}

/// The slot of the staking snapshot's member count.
const STAKING_SNAPSHOT_SLOT: U256 = U256::from_limbs([2, 0, 0, 0]);

/// The weight of each member of the staking snapshot that `storage` reads,
/// or none when it is empty. It fails on more than [`MAX_VALIDATORS`]
/// members or a repeated key.
pub fn staking_weights(
    mut storage: impl FnMut(U256) -> Result<U256, EpochError>,
) -> Result<Vec<([u8; 32], u64)>, EpochError> {
    let n = storage(STAKING_SNAPSHOT_SLOT)?.as_limbs()[0];
    if n > MAX_VALIDATORS as u64 {
        return Err(error(format!("invalid stored bonded set: {n} validators")));
    }
    let data = U256::from_be_bytes(keccak256(STAKING_SNAPSHOT_SLOT.to_be_bytes::<32>()).0);
    let mut weights: Vec<([u8; 32], u64)> = Vec::with_capacity(n as usize);
    for j in 0..n {
        let first = data.wrapping_add(U256::from(2 * j));
        let key = storage(first.wrapping_add(U256::from(1)))?.to_be_bytes::<32>();
        let power = u64::from_be_bytes(
            storage(first)?.to_be_bytes::<32>()[4..12]
                .try_into()
                .expect("8 bytes"),
        );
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
        .row(&key)
        .map_err(|e| error(format!("read epoch registry: {e}")))?;
    row.map(|row| decode_row(&row)).transpose()
}

/// The registry in a stored FlatKV row.
pub fn decode_row((_, value): &Row) -> Result<Registry, EpochError> {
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
            if e.first_road >= e.next_road {
                return Err(error(format!("epoch {} has no roads", e.index)));
            }
            check_members(&e.members)?;
            if let Some(prev) = i.checked_sub(1).map(|p| &epochs[p]) {
                if prev.index.checked_add(1) != Some(e.index) || prev.next_road != e.first_road {
                    return Err(error(format!(
                        "epoch {} does not follow epoch {}",
                        e.index, prev.index
                    )));
                }
            }
        }
        Ok(Self { epochs })
    }

    /// The epochs, oldest first.
    pub fn epochs(&self) -> &[Epoch] {
        &self.epochs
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
            let mut members = Vec::new();
            for m in &e.members {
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
            let mut epoch = Vec::new();
            field_uint(&mut epoch, 1, e.index);
            field_bytes(&mut epoch, 2, &members);
            field_uint(&mut epoch, 3, e.first_road);
            field_uint(&mut epoch, 4, e.next_road);
            field_bytes(&mut out, 1, &epoch);
        }
        out
    }

    /// Reads a row, which must be canonical.
    pub fn decode(row: &[u8]) -> Result<Self, EpochError> {
        let epochs = decode_epochs(row)?;
        let registry = Self::new(epochs)?;
        if registry.encode() != row {
            return Err(error("epoch registry row is not canonical"));
        }
        Ok(registry)
    }
}

/// Decodes the epochs encoded in an `autobahn/epoch_registry` payload
/// (specs 02 §2.4.1) without enforcing the on-chain window-length check.
pub fn decode_epochs(row: &[u8]) -> Result<Vec<Epoch>, EpochError> {
    fields(row)?
        .into_iter()
        .map(|field| match field {
            (1, Value::Bytes(epoch)) => decode_epoch(epoch),
            _ => Err(error("unexpected EpochRegistry field")),
        })
        .collect()
}

fn decode_epoch(bytes: &[u8]) -> Result<Epoch, EpochError> {
    let mut epoch = Epoch {
        index: 0,
        first_road: 0,
        next_road: 0,
        members: Vec::new(),
    };
    for field in fields(bytes)? {
        match field {
            (1, Value::Uint(n)) => epoch.index = n,
            (2, Value::Bytes(committee)) => {
                for member in fields(committee)? {
                    let (1, Value::Bytes(member)) = member else {
                        return Err(error("unexpected Committee field"));
                    };
                    epoch.members.push(decode_member(member)?);
                }
            }
            (3, Value::Uint(n)) => epoch.first_road = n,
            (4, Value::Uint(n)) => epoch.next_road = n,
            _ => return Err(error("unexpected Epoch field")),
        }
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
    use seth_engine::NativeState;
    use seth_gov::staking::storage::StakingStore;
    use seth_gov::staking::BondedValidator;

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
    fn names_the_epoch_of_a_road_and_the_epoch_it_closes() {
        let p = EpochParams {
            first_road: 5,
            length: 3,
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
            first_road: 1,
            length: 3,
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
    fn decodes_only_canonical_rows() {
        let row = params().genesis().unwrap().encode();
        assert_eq!(Registry::decode(&row).unwrap().encode(), row);
        // Epoch 0 without its zero index decodes to the same registry.
        assert_eq!(row[2..4], [0x08, 0x00]);
        let mut short = [&row[..2], &row[4..]].concat();
        short[1] -= 2;
        let err = Registry::decode(&short).unwrap_err();
        assert_eq!(err.to_string(), "epoch registry row is not canonical");
        assert!(Registry::decode(&[row.as_slice(), &[0x10, 0x00]].concat()).is_err());
        assert!(Registry::decode(&row[..row.len() - 1]).is_err());
    }
}
