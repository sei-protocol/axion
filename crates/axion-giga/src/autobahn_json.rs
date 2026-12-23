//! autobahn.json read as Go's `encoding/json` reads it into sei-tendermint's
//! `AutobahnFileConfig`, for the fields Axion uses: member names fold case, and
//! a repeated member decodes into what the members before it left.

use std::collections::BTreeMap;
use std::fmt::{self, Write};

use alloy_primitives::Address;
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use serde_json::value::RawValue;

use crate::autobahn::{hex_u256, parse_address, Account, Accounts};
use crate::autobahn_params::{duration, names};

/// An autobahn.json reduced to one member per field.
#[derive(Debug)]
pub struct Document {
    /// The fields as JSON, each under its declared name, without `evm_alloc`.
    /// Absent optional fields and fields no member set are left out.
    pub text: String,
    /// The `evm_alloc` accounts, when the last `evm_alloc` member is not `null`.
    pub alloc: Option<BTreeMap<Address, Account>>,
}

/// Reads `autobahn` (an autobahn.json) as sei-tendermint does.
pub fn read(autobahn: &[u8]) -> Result<Document, serde_json::Error> {
    let mut slot = zero(&FILE);
    let mut de = serde_json::Deserializer::from_slice(autobahn);
    Member {
        kind: &FILE,
        slot: &mut slot,
    }
    .deserialize(&mut de)?;
    de.end()?;
    let mut text = String::new();
    let mut alloc = None;
    write(&FILE, slot, &mut text, &mut alloc);
    Ok(Document { text, alloc })
}

enum Kind {
    /// A Go struct.
    Group(&'static [(&'static str, Kind)]),
    /// A `utils.Option`: `null` makes it absent but keeps its value.
    Optional(&'static Kind),
    /// A Go slice, whose elements a later array decodes into.
    List(&'static Kind),
    Scalar(Scalar),
    /// `evm_alloc`: a Go map of accounts, which `null` sets to nil.
    Alloc,
}

#[derive(Clone, Copy)]
enum Scalar {
    /// An unsigned integer of this many bits.
    Uint(u32),
    String,
    /// An ed25519 public key: this prefix, then 64 hexadecimal digits.
    Key(&'static str),
    /// A `tcp.HostPort`.
    HostPort,
    Duration,
    /// A `common.Address`, which refuses `null`.
    Address,
    /// A `hexutil.U256`, which refuses `null`.
    Amount,
    /// A `*big.Int`, which `null` sets to nil.
    Integer,
    /// A `bool`, which refuses strings and numbers.
    Bool,
    /// A field Go does not have: any value, the last one kept.
    Extra,
}

const STAKE: Kind = Kind::Group(&[
    ("operator", Kind::Scalar(Scalar::Address)),
    ("self_delegation", Kind::Scalar(Scalar::Amount)),
    ("min_self_delegation", Kind::Scalar(Scalar::Amount)),
]);
const VALIDATOR: Kind = Kind::Group(&[
    (
        "validator_key",
        Kind::Scalar(Scalar::Key("validator:ed25519:public:")),
    ),
    (
        "node_key",
        Kind::Scalar(Scalar::Key("node:ed25519:public:")),
    ),
    ("address", Kind::Scalar(Scalar::HostPort)),
    ("evmrpc", Kind::Scalar(Scalar::Extra)),
    ("pq_root_key", Kind::Scalar(Scalar::Extra)),
    ("pq_hot_cert", Kind::Scalar(Scalar::Extra)),
    ("evm_voter", Kind::Optional(&Kind::Scalar(Scalar::Address))),
    ("evm_stake", Kind::Optional(&STAKE)),
]);
const GOV_PARAMS: Kind = Kind::Group(&[
    ("voting_period", Kind::Scalar(Scalar::Duration)),
    ("expedited_voting_period", Kind::Scalar(Scalar::Duration)),
    ("min_deposit", Kind::Scalar(Scalar::Integer)),
    ("max_deposit_period", Kind::Scalar(Scalar::Duration)),
    ("min_expedited_deposit", Kind::Scalar(Scalar::Integer)),
    ("quorum", Kind::Scalar(Scalar::Uint(64))),
    ("threshold", Kind::Scalar(Scalar::Uint(64))),
    ("veto_threshold", Kind::Scalar(Scalar::Uint(64))),
    ("expedited_quorum", Kind::Scalar(Scalar::Uint(64))),
    ("expedited_threshold", Kind::Scalar(Scalar::Uint(64))),
]);
const GOVERNANCE: Kind = Kind::Group(&[
    ("params", GOV_PARAMS),
    ("starting_proposal_id", Kind::Scalar(Scalar::Uint(64))),
    (
        "applied_upgrades",
        Kind::List(&Kind::Scalar(Scalar::String)),
    ),
]);
const STAKING_PARAMS: Kind = Kind::Group(&[
    ("unbonding_time", Kind::Scalar(Scalar::Duration)),
    ("max_validators", Kind::Scalar(Scalar::Uint(32))),
    ("max_entries", Kind::Scalar(Scalar::Uint(32))),
    ("max_voting_power_ratio", Kind::Scalar(Scalar::Amount)),
    (
        "max_voting_power_enforcement_threshold",
        Kind::Optional(&Kind::Scalar(Scalar::Amount)),
    ),
    ("create_validator_enabled", Kind::Scalar(Scalar::Bool)),
]);
const STAKING: Kind = Kind::Group(&[("params", Kind::Optional(&STAKING_PARAMS))]);
const FILE: Kind = Kind::Group(&[
    ("validators", Kind::List(&VALIDATOR)),
    ("evm_chain_id", Kind::Scalar(Scalar::Uint(64))),
    ("evm_alloc", Kind::Alloc),
    ("evm_governance", Kind::Optional(&GOVERNANCE)),
    ("evm_staking", Kind::Optional(&STAKING)),
    ("pq_consensus", Kind::Scalar(Scalar::Extra)),
    ("pq_consensus_schedule", Kind::Scalar(Scalar::Extra)),
    ("h_batch", Kind::Scalar(Scalar::Extra)),
]);

/// The value a field holds while members are read.
enum Slot {
    Group(Vec<Slot>),
    Optional(bool, Box<Slot>),
    /// The elements, and the elements after the end that a later array starts
    /// from, as Go keeps them past a slice's length.
    List(Vec<Slot>, Vec<Slot>),
    /// `None` until a member sets it, or after `null` removes an integer.
    Scalar(Option<Box<RawValue>>),
    Alloc(bool, BTreeMap<Address, Account>),
}

fn zero(kind: &Kind) -> Slot {
    match kind {
        Kind::Group(fields) => Slot::Group(fields.iter().map(|(_, k)| zero(k)).collect()),
        Kind::Optional(inner) => Slot::Optional(false, Box::new(zero(inner))),
        Kind::List(_) => Slot::List(Vec::new(), Vec::new()),
        Kind::Scalar(_) => Slot::Scalar(None),
        Kind::Alloc => Slot::Alloc(false, BTreeMap::new()),
    }
}

/// Whether `raw`, not `null`, is a value of `scalar`.
fn valid(scalar: Scalar, raw: &str) -> bool {
    let string = || serde_json::from_str::<String>(raw).ok();
    match scalar {
        Scalar::Uint(bits) => {
            serde_json::from_str::<u64>(raw).is_ok_and(|n| n >> (bits - 1) >> 1 == 0)
        }
        Scalar::String | Scalar::Key(_) | Scalar::HostPort => string().is_some(),
        Scalar::Duration => string().is_some_and(|s| duration(&s).is_some()),
        Scalar::Address => string().is_some_and(|s| parse_address(&s).is_some()),
        Scalar::Amount => string().is_some_and(|s| hex_u256(&s).is_some()),
        Scalar::Integer => {
            let digits = raw.strip_prefix('-').unwrap_or(raw);
            !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
        }
        Scalar::Bool => matches!(raw, "true" | "false"),
        Scalar::Extra => true,
    }
}

/// `raw`, not `null`, as a value of `scalar`, in the text Go writes it back
/// with: keys in lower case and a host and port as `net.JoinHostPort` writes it.
fn canonical<E: de::Error>(scalar: Scalar, raw: Box<RawValue>) -> Result<Box<RawValue>, E> {
    let bad = || E::custom(format!("bad value {}", raw.get()));
    if !valid(scalar, raw.get()) {
        return Err(bad());
    }
    let text = match scalar {
        Scalar::Key(prefix) => key(
            prefix,
            &serde_json::from_str::<String>(raw.get()).map_err(E::custom)?,
        ),
        Scalar::HostPort => {
            host_port(&serde_json::from_str::<String>(raw.get()).map_err(E::custom)?)
        }
        _ => return Ok(raw),
    }
    .ok_or_else(bad)?;
    serde_json::value::to_raw_value(&text).map_err(E::custom)
}

/// `s` as sei-tendermint's `PublicKeyFromString` reads it after `prefix`,
/// with its digits in lower case.
fn key(prefix: &str, s: &str) -> Option<String> {
    let digits = s.strip_prefix(prefix)?;
    (digits.len() == 64 && digits.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| format!("{prefix}{}", digits.to_ascii_lowercase()))
}

/// `s` as Go's `net.SplitHostPort` and `strconv.ParseUint(port, 10, 16)` read
/// it, written back as `net.JoinHostPort` writes it.
fn host_port(s: &str) -> Option<String> {
    let colon = s.rfind(':')?;
    let host = if let Some(bracketed) = s.strip_prefix('[') {
        let end = bracketed.find(']')?;
        (end + 2 == colon && !bracketed.contains('[')).then(|| &bracketed[..end])?
    } else {
        (!s.contains(['[', ']']) && !s[..colon].contains(':')).then(|| &s[..colon])?
    };
    let port = &s[colon + 1..];
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port.parse().ok()?;
    Some(if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    })
}

/// One member value, decoded into the value of its field.
struct Member<'a> {
    kind: &'static Kind,
    slot: &'a mut Slot,
}

impl<'de> DeserializeSeed<'de> for Member<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        match (self.kind, self.slot) {
            (Kind::Scalar(scalar), Slot::Scalar(value)) => {
                let raw = Box::<RawValue>::deserialize(d)?;
                match (raw.get(), scalar) {
                    ("null", Scalar::Integer) => *value = None,
                    ("null", Scalar::Address | Scalar::Amount) => {
                        return Err(de::Error::custom("null for an address or amount"))
                    }
                    (
                        "null",
                        Scalar::Uint(_)
                        | Scalar::String
                        | Scalar::Key(_)
                        | Scalar::HostPort
                        | Scalar::Duration
                        | Scalar::Bool,
                    ) => {}
                    _ => *value = Some(canonical(*scalar, raw)?),
                }
                Ok(())
            }
            (Kind::Optional(Kind::Scalar(scalar)), Slot::Optional(present, inner)) => {
                let raw = Box::<RawValue>::deserialize(d)?;
                *present = raw.get() != "null";
                if !*present {
                    return Ok(());
                }
                **inner = Slot::Scalar(Some(canonical(*scalar, raw)?));
                Ok(())
            }
            (Kind::Alloc, Slot::Alloc(present, accounts)) => {
                let alloc = Option::<Accounts>::deserialize(d)?;
                *present = alloc.is_some();
                if !*present {
                    accounts.clear();
                }
                accounts.extend(alloc.into_iter().flat_map(|Accounts(a)| a));
                Ok(())
            }
            (kind, slot) => d.deserialize_any(Composite { kind, slot }),
        }
    }
}

/// A group, optional group or list member.
struct Composite<'a> {
    kind: &'static Kind,
    slot: &'a mut Slot,
}

impl<'de> Visitor<'de> for Composite<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self.kind {
            Kind::List(_) => f.write_str("an array or null"),
            _ => f.write_str("an object or null"),
        }
    }

    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        match self.slot {
            Slot::Optional(present, _) => *present = false,
            Slot::List(elements, kept) => {
                elements.clear();
                kept.clear();
            }
            _ => {}
        }
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let (fields, values) = match (self.kind, self.slot) {
            (Kind::Group(fields), Slot::Group(values)) => (fields, values),
            (Kind::Optional(inner), Slot::Optional(present, slot)) => {
                *present = true;
                return Composite { kind: inner, slot }.visit_map(map);
            }
            _ => return Err(de::Error::custom("an object for a list")),
        };
        while let Some(key) = map.next_key::<String>()? {
            match fields.iter().position(|(name, _)| names(&key, name)) {
                Some(i) => map.next_value_seed(Member {
                    kind: &fields[i].1,
                    slot: &mut values[i],
                })?,
                None => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let (Kind::List(inner), Slot::List(elements, kept)) = (self.kind, self.slot) else {
            return Err(de::Error::custom("an array for an object"));
        };
        let mut earlier = std::mem::take(elements);
        earlier.append(kept);
        let mut earlier = earlier.into_iter();
        loop {
            let mut slot = earlier.next().unwrap_or_else(|| zero(inner));
            let member = Member {
                kind: inner,
                slot: &mut slot,
            };
            if seq.next_element_seed(member)?.is_none() {
                // Go replaces the slice of an empty array with a new one.
                if !elements.is_empty() {
                    kept.push(slot);
                    kept.extend(earlier);
                }
                return Ok(());
            }
            elements.push(slot);
        }
    }
}

/// Writes the JSON of `slot`, or nothing when it holds no value, and takes out
/// the `evm_alloc` accounts.
fn write(
    kind: &Kind,
    slot: Slot,
    out: &mut String,
    alloc: &mut Option<BTreeMap<Address, Account>>,
) -> bool {
    match (kind, slot) {
        (Kind::Group(fields), Slot::Group(values)) => {
            out.push('{');
            let mut first = true;
            for ((name, kind), value) in fields.iter().zip(values) {
                let start = out.len();
                let _ = write!(out, "{}\"{name}\":", if first { "" } else { "," });
                if write(kind, value, out, alloc) {
                    first = false;
                } else {
                    out.truncate(start);
                }
            }
            out.push('}');
            true
        }
        (Kind::Optional(inner), Slot::Optional(present, value)) => {
            present && write(inner, *value, out, alloc)
        }
        (Kind::List(inner), Slot::List(elements, _)) => {
            out.push('[');
            for (i, element) in elements.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                if !write(inner, element, out, alloc) {
                    // A string element that no member set is Go's "".
                    out.push_str("\"\"");
                }
            }
            out.push(']');
            true
        }
        (Kind::Scalar(_), Slot::Scalar(value)) => value.is_some_and(|raw| {
            out.push_str(raw.get());
            true
        }),
        (Kind::Alloc, Slot::Alloc(present, accounts)) => {
            *alloc = present.then_some(accounts);
            false
        }
        _ => unreachable!("a slot has the shape of its kind"),
    }
}
