//! The Autobahn parameters of a genesis file (specs 02 §2.4.2), read as
//! sei-tendermint's `encoding/json` decode of `GenesisDoc` reads them.

use std::fmt;
use std::time::Duration;

use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, Visitor};

use crate::epochs::DEFAULT_EPOCH_LENGTH;

/// The effective `autobahn` fields of a genesis file, defaults applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutobahnParams {
    /// `view_timeout`: how long a view lasts before validators time it out.
    pub view_timeout: Duration,
    /// `min_road_block_interval`: the least time between two roads a member
    /// takes part in, after a burst of five. Zero sets no limit.
    pub min_road_block_interval: Duration,
    /// `epoch_length`: the roads in each epoch.
    pub epoch_length: u64,
    /// `lane_block_interval`: how long a producer waits before it seals a
    /// lane block that is not full.
    pub lane_block_interval: Duration,
    /// `lane_vote_routing`: whether a member sends a lane vote to the lane's
    /// owner alone, `"owner"`, and not to every member, `"all"` (specs 02
    /// §2.9).
    pub lane_votes_to_owner: bool,
}

impl Default for AutobahnParams {
    fn default() -> Self {
        Self {
            view_timeout: Duration::from_millis(1500),
            min_road_block_interval: Duration::from_millis(200),
            epoch_length: DEFAULT_EPOCH_LENGTH,
            lane_block_interval: Duration::from_millis(150),
            lane_votes_to_owner: false,
        }
    }
}

/// The fields that the `autobahn` members of a genesis file set, in
/// nanoseconds for durations.
#[derive(Default)]
struct Fields {
    view_timeout: Option<i64>,
    min_road_block_interval: Option<i64>,
    epoch_length: Option<u64>,
    lane_block_interval: Option<i64>,
    lane_votes_to_owner: Option<bool>,
}

impl AutobahnParams {
    /// Reads the parameters from the JSON text of a genesis file.
    pub fn parse(genesis: &[u8]) -> Result<Self, String> {
        let mut de = serde_json::Deserializer::from_slice(genesis);
        let (present, fields) = de.deserialize_any(Document).map_err(|e| e.to_string())?;
        de.end().map_err(|e| e.to_string())?;
        let mut p = Self::default();
        if !present {
            return Ok(p);
        }
        let positive = |name, ns: i64| match ns {
            ..=0 => Err(format!("autobahn: {name} must be greater than 0")),
            ns => Ok(Duration::from_nanos(ns as u64)),
        };
        if let Some(ns) = fields.view_timeout {
            p.view_timeout = positive("view_timeout", ns)?;
        }
        if let Some(ns) = fields.min_road_block_interval {
            p.min_road_block_interval = u64::try_from(ns)
                .map(Duration::from_nanos)
                .map_err(|_| "autobahn: min_road_block_interval must not be negative")?;
        }
        if p.min_road_block_interval >= p.view_timeout {
            return Err(
                "autobahn: min_road_block_interval must be shorter than view_timeout".into(),
            );
        }
        match fields.epoch_length {
            Some(0) => return Err("autobahn: epoch_length must be greater than 0".into()),
            Some(n) => p.epoch_length = n,
            None => {}
        }
        if let Some(ns) = fields.lane_block_interval {
            p.lane_block_interval = positive("lane_block_interval", ns)?;
        }
        if let Some(owner) = fields.lane_votes_to_owner {
            p.lane_votes_to_owner = owner;
        }
        Ok(p)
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
    type Value = (bool, Fields);

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a genesis object or null")
    }

    /// `null` decodes into `GenesisDoc` as `{}` does.
    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok((false, Fields::default()))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let (mut present, mut fields) = (false, Fields::default());
        while let Some(key) = map.next_key::<String>()? {
            if names(&key, "autobahn") {
                present = map.next_value_seed(Section(&mut fields))?;
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok((present, fields))
    }
}

/// One `autobahn` member, which sets the fields that it holds and is
/// present unless `null`.
struct Section<'a>(&'a mut Fields);

impl<'de> DeserializeSeed<'de> for Section<'_> {
    type Value = bool;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<bool, D::Error> {
        d.deserialize_option(self)
    }
}

impl<'de> Visitor<'de> for Section<'_> {
    type Value = bool;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("an autobahn object or null")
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
        let f = self.0;
        while let Some(key) = map.next_key::<String>()? {
            let value = |v: Option<String>, parse: fn(&str) -> Option<i64>| {
                v.map(|s| parse(&s).ok_or_else(|| de::Error::custom(format!("{key}: {s:?}"))))
                    .transpose()
            };
            if names(&key, "view_timeout") {
                f.view_timeout = value(map.next_value()?, duration)?;
            } else if names(&key, "min_road_block_interval") {
                f.min_road_block_interval = value(map.next_value()?, duration)?;
            } else if names(&key, "lane_block_interval") {
                f.lane_block_interval = value(map.next_value()?, duration)?;
            } else if names(&key, "lane_vote_routing") {
                f.lane_votes_to_owner = match map.next_value::<Option<String>>()?.as_deref() {
                    None => None,
                    Some("all") => Some(false),
                    Some("owner") => Some(true),
                    Some(s) => return Err(de::Error::custom(format!("{key}: {s:?}"))),
                };
            } else if names(&key, "epoch_length") {
                f.epoch_length = map
                    .next_value::<Option<String>>()?
                    .map(|s| count(&s).ok_or_else(|| de::Error::custom(format!("{key}: {s:?}"))))
                    .transpose()?;
            } else {
                map.next_value::<IgnoredAny>()?;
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
        assert_eq!(p.min_road_block_interval, Duration::from_millis(200));
        assert_eq!(p.lane_block_interval, Duration::from_millis(150));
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
