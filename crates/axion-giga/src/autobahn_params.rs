//! The Autobahn parameters of a genesis file (specs 02 §2.4.2), read as
//! sei-tendermint's `encoding/json` decode of `GenesisDoc` reads them.

use std::fmt;
use std::time::Duration;

use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, Visitor};

use crate::epochs::{ConsensusParams, LaneLimits};

/// The effective Autobahn parameters, defaults applied.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AutobahnParams {
    pub epoch: ConsensusParams,
    /// `lane_vote_routing`: whether a member sends a lane vote to the lane's
    /// owner alone, `"owner"`, and not to every member, `"all"` (specs 02
    /// §2.9).
    pub lane_votes_to_owner: bool,
}

/// The fields that the `autobahn` members of a genesis file set, in
/// nanoseconds for durations.
#[derive(Default)]
struct Fields {
    view_timeout: Option<i64>,
    road_interval: Option<i64>,
    epoch_length: Option<u64>,
    lane_range_cap: Option<u64>,
    lane_buffer_cap: Option<u64>,
    max_gas: Option<u64>,
    max_gas_wanted: Option<u64>,
    max_txs: Option<u64>,
    lane_votes_to_owner: Option<bool>,
}

impl AutobahnParams {
    /// Reads the parameters from the JSON text of a genesis file.
    pub fn parse(genesis: &[u8]) -> Result<Self, String> {
        Self::parse_with_block_gas(genesis).map(|(params, _)| params)
    }

    /// The execution limit comes from the same ordered JSON fields as the
    /// producer fallback. Execution, unlike production, requires positive gas.
    pub fn parse_with_block_gas(genesis: &[u8]) -> Result<(Self, Option<u64>), String> {
        let mut de = serde_json::Deserializer::from_slice(genesis);
        let (f, gas) = de.deserialize_any(Document).map_err(|e| e.to_string())?;
        de.end().map_err(|e| e.to_string())?;
        let max_gas = Gas::limit(gas.max)?;
        let max_gas_wanted = Gas::limit(gas.wanted)?;
        let d = ConsensusParams::default();
        let nanos = |ns: Option<i64>, default| match ns {
            Some(n) if n <= 0 => Err("autobahn: expected a positive duration"),
            Some(n) => Ok(Duration::from_nanos(n as u64)),
            None => Ok(default),
        };
        let epoch = ConsensusParams {
            epoch_length: f.epoch_length.unwrap_or(d.epoch_length),
            view_timeout: nanos(f.view_timeout, d.view_timeout)?,
            road_interval: nanos(f.road_interval, d.road_interval)?,
            lanes: LaneLimits::new(
                f.lane_range_cap.unwrap_or(d.lanes.range()),
                f.lane_buffer_cap.unwrap_or(d.lanes.buffer()),
            )
            .map_err(|e| format!("autobahn: {e}"))?,
            max_gas: f.max_gas.or(max_gas).unwrap_or(d.max_gas),
            max_gas_wanted: f
                .max_gas_wanted
                .or(max_gas_wanted)
                .unwrap_or(d.max_gas_wanted),
            max_txs: f.max_txs.unwrap_or(d.max_txs),
        };
        epoch.validate().map_err(|e| format!("autobahn: {e}"))?;
        let block_gas = if gas.present {
            max_gas.filter(|&limit| limit != u64::MAX)
        } else {
            Some(d.max_gas)
        };
        Ok((
            Self {
                epoch,
                lane_votes_to_owner: f.lane_votes_to_owner.unwrap_or_default(),
            },
            block_gas,
        ))
    }
}

#[derive(Default)]
struct Gas {
    present: bool,
    max: i64,
    wanted: i64,
}

impl Gas {
    /// The reference validates the merged block, not each occurrence.
    fn limit(value: i64) -> Result<Option<u64>, String> {
        match value {
            ..=-2 => Err("consensus_params: block gas below -1".into()),
            -1 => Ok(Some(u64::MAX)),
            0 => Ok(None),
            n => Ok(Some(n as u64)),
        }
    }
}

/// Whether `key` names `name` under Unicode simple case folding, for a
/// lowercase ASCII `name`.
pub(crate) fn names(key: &str, name: &str) -> bool {
    key.chars().count() == name.len()
        && key.chars().zip(name.chars()).all(|(k, n)| {
            k == n
                || k == n.to_ascii_uppercase()
                || (n == 'k' && k == '\u{212A}')
                || (n == 's' && k == '\u{17F}')
        })
}

/// The top-level object: whether the last `autobahn` member is an object,
/// and the fields that every `autobahn` object set.
struct Document;

impl<'de> Visitor<'de> for Document {
    type Value = (Fields, Gas);

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a genesis object or null")
    }

    /// `null` decodes into `GenesisDoc` as `{}` does.
    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(Default::default())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let (mut present, mut fields, mut gas) = (false, Fields::default(), Gas::default());
        while let Some(key) = map.next_key::<String>()? {
            if names(&key, "autobahn") {
                present = map.next_value_seed(Section::Autobahn(&mut fields))?;
            } else if names(&key, "consensus_params") {
                if !map.next_value_seed(Section::Consensus(&mut gas))? {
                    gas = Gas::default();
                }
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok((if present { fields } else { Fields::default() }, gas))
    }
}

/// Decode repeated objects into the same fields, as encoding/json does.
enum Section<'a> {
    Autobahn(&'a mut Fields),
    Consensus(&'a mut Gas),
    Block(&'a mut Gas),
}

impl<'de> DeserializeSeed<'de> for Section<'_> {
    type Value = bool;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<bool, D::Error> {
        d.deserialize_option(self)
    }
}

impl<'de> Visitor<'de> for Section<'_> {
    type Value = bool;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a genesis section or null")
    }

    fn visit_none<E: de::Error>(self) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_unit<E: de::Error>(self) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<bool, D::Error> {
        d.deserialize_map(self)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<bool, A::Error> {
        let f = match self {
            Self::Autobahn(f) => f,
            Self::Consensus(gas) => {
                gas.present = true;
                while let Some(key) = map.next_key::<String>()? {
                    if names(&key, "block") {
                        map.next_value_seed(Section::Block(gas))?;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                return Ok(true);
            }
            Self::Block(gas) => {
                while let Some(key) = map.next_key::<String>()? {
                    let field = if names(&key, "max_gas") {
                        &mut gas.max
                    } else if names(&key, "max_gas_wanted") {
                        &mut gas.wanted
                    } else {
                        map.next_value::<IgnoredAny>()?;
                        continue;
                    };
                    if let Some(s) = map.next_value::<Option<String>>()? {
                        *field = s.parse().map_err(de::Error::custom)?;
                    }
                }
                return Ok(true);
            }
        };
        while let Some(key) = map.next_key::<String>()? {
            let value = |v: Option<String>, parse: fn(&str) -> Option<i64>| {
                v.map(|s| parse(&s).ok_or_else(|| de::Error::custom(format!("{key}: {s:?}"))))
                    .transpose()
            };
            if names(&key, "view_timeout") {
                f.view_timeout = value(map.next_value()?, duration)?;
            } else if names(&key, "road_interval") {
                f.road_interval = value(map.next_value()?, duration)?;
            } else if names(&key, "min_road_block_interval") || names(&key, "lane_block_interval") {
                value(map.next_value()?, duration)?;
            } else if names(&key, "lane_vote_routing") {
                f.lane_votes_to_owner = match map.next_value::<Option<String>>()?.as_deref() {
                    None => None,
                    Some("all") => Some(false),
                    Some("owner") => Some(true),
                    Some(s) => return Err(de::Error::custom(format!("{key}: {s:?}"))),
                };
            } else {
                let field = if names(&key, "epoch_length") {
                    &mut f.epoch_length
                } else if names(&key, "lane_range_cap") {
                    &mut f.lane_range_cap
                } else if names(&key, "lane_buffer_cap") {
                    &mut f.lane_buffer_cap
                } else if names(&key, "max_gas") {
                    &mut f.max_gas
                } else if names(&key, "max_gas_wanted") {
                    &mut f.max_gas_wanted
                } else if names(&key, "max_txs") {
                    &mut f.max_txs
                } else {
                    map.next_value::<IgnoredAny>()?;
                    continue;
                };
                *field = map
                    .next_value::<Option<String>>()?
                    .map(|s| count(&s).ok_or_else(|| de::Error::custom(format!("{key}: {s:?}"))))
                    .transpose()?;
            }
        }
        Ok(true)
    }
}

/// A count: decimal digits only, as Go's `strconv.ParseUint` reads them.
fn count(s: &str) -> Option<u64> {
    s.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| s.parse().ok())?
}

/// A duration in nanoseconds: an int64 count, else a Go duration string.
pub fn duration(s: &str) -> Option<i64> {
    s.parse().ok().or_else(|| go_duration(s))
}

/// Go's `time.ParseDuration`, with its truncation and overflow rules.
fn go_duration(s: &str) -> Option<i64> {
    const MAX: u64 = 1 << 63;
    let (neg, mut rest) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    if rest.is_empty() {
        return None;
    }
    let digits = |s: &str| {
        s.bytes()
            .position(|b| !b.is_ascii_digit())
            .unwrap_or(s.len())
    };
    let mut total: u64 = 0;
    while !rest.is_empty() {
        let n = digits(rest);
        let mut whole: u64 = 0;
        for b in rest[..n].bytes() {
            whole = whole.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
            if whole > MAX {
                return None;
            }
        }
        let mut seen = n;
        rest = &rest[n..];
        let (mut frac, mut scale, mut overflow) = (0u64, 1f64, false);
        if let Some(after) = rest.strip_prefix('.') {
            let n = digits(after);
            for b in after[..n].bytes() {
                match frac
                    .checked_mul(10)
                    .and_then(|x| x.checked_add(u64::from(b - b'0')))
                {
                    Some(x) if !overflow && x <= MAX => (frac, scale) = (x, scale * 10.0),
                    _ => overflow = true,
                }
            }
            seen += n;
            rest = &after[n..];
        }
        if seen == 0 {
            return None;
        }
        let end = rest
            .find(|c: char| c == '.' || c.is_ascii_digit())
            .unwrap_or(rest.len());
        let unit: u64 = match &rest[..end] {
            "ns" => 1,
            "us" | "\u{b5}s" | "\u{3bc}s" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => return None,
        };
        rest = &rest[end..];
        if whole > MAX / unit {
            return None;
        }
        let mut v = whole * unit;
        if frac > 0 {
            v += (frac as f64 * (unit as f64 / scale)) as u64;
            if v > MAX {
                return None;
            }
        }
        total = total.wrapping_add(v);
        if total > MAX {
            return None;
        }
    }
    match neg {
        true => Some((total as i64).wrapping_neg()),
        false => i64::try_from(total).ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_go_durations() {
        for (s, want) in [
            ("1.5s", Some(1_500_000_000)),
            ("1h0m0.000001s", Some(3_600_000_001_000)),
            ("0.9999999999s", Some(999_999_999)),
            ("1.s", Some(1_000_000_000)),
            ("-9223372036854775808ns", Some(i64::MIN)),
            ("9223372036854775808ns9223372036854775808ns", Some(0)),
            ("+150000000", Some(150_000_000)),
            ("9223372036854775808", None),
            ("2562047h47m16.854775808s", None),
            ("1.5", None),
            (".s", None),
            ("-", None),
            ("", None),
            ("2S", None),
        ] {
            assert_eq!(duration(s), want, "{s}");
        }
    }

    #[test]
    fn applies_each_default_on_its_own() {
        let parse = |doc: &str| AutobahnParams::parse(doc.as_bytes());
        let p = parse(r#"{"autobahn":{"view_timeout":"2s"}}"#).unwrap();
        assert_eq!(p.epoch.road_interval, Duration::from_millis(150));
        assert_eq!(parse("{}").unwrap(), AutobahnParams::default());
        assert!(parse(r#"{"autobahn":{"epoch_length":"0"}}"#).is_err());
        assert!(parse(r#"{"autobahn":{"view_timeout":"150ms"}}"#).is_err());
    }

    #[test]
    fn reads_the_lane_vote_routing() {
        let parse = |v: &str| {
            AutobahnParams::parse(
                format!(r#"{{"autobahn":{{"lane_vote_routing":{v}}}}}"#).as_bytes(),
            )
            .map(|p| p.lane_votes_to_owner)
        };
        assert_eq!(parse(r#""owner""#), Ok(true));
        assert_eq!(parse(r#""all""#), Ok(false));
        assert_eq!(parse("null"), Ok(false));
        assert!(parse(r#""Owner""#).is_err());
        assert!(parse("1").is_err());
    }

    #[test]
    fn stops_reading_a_fraction_past_2_pow_63() {
        assert_eq!(duration("0.18446744073709551616s"), Some(184_467_440));
    }
}
