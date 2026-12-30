//! Interleave dependence chains in one road. The scheduler sees ordinary
//! signed calls with no hints about the group, profile or permutation.
use super::{feedback, grid, hex, signed, Address, Fixture, U256};
use std::fmt::Write;

const FEEDBACK: u8 = 0xcc;
const TERMINAL: u8 = 0xcd;
const ADD: u8 = 0xce;

// Each ticket occurs exactly once. Change the seed to change which sender
// makes each call while preserving the number of calls per chain.
fn tickets(n: usize, mut seed: u64) -> Vec<usize> {
    let mut order: Vec<_> = (0..n).collect();
    for end in (1..n).rev() {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let index = ((seed as u128 * (end + 1) as u128) >> 64) as usize;
        order.swap(end, index);
    }
    order
}

// Slot zero is reserved for the hidden cross-chain dependency.
fn call(profile: &str, ticket: usize, groups: usize) -> (u8, usize) {
    let slot = 1 + ticket % groups;
    match profile {
        "hot" | "bridge" => (FEEDBACK, slot),
        "out" => (TERMINAL, slot),
        "cold" => (FEEDBACK, ticket + 1),
        "skew" => {
            assert!(groups >= 2);
            let key = if ticket % 4 == 3 {
                2 + (ticket / 4) % (groups - 1)
            } else {
                1
            };
            (FEEDBACK, key)
        }
        "mix" => match ticket % 4 {
            0 => (FEEDBACK, 1 + (ticket / 4) % groups),
            1 => (FEEDBACK, groups + 1 + ticket / 4),
            2 => (TERMINAL, 1),
            _ => (ADD, 1),
        },
        _ => panic!("unknown component fixture {profile}"),
    }
}

// c-{hot|out|cold|skew|mix|bridge}-{EXP count}-{groups}-{shuffle seed}
pub(super) fn generated(name: &str, n: usize) -> Fixture {
    let parts: Vec<_> = name.split('-').collect();
    assert_eq!(parts.len(), 5);
    let profile = parts[1];
    let ops: usize = parts[2].parse().unwrap();
    let groups: usize = parts[3].parse().unwrap();
    let seed: u64 = parts[4].parse().unwrap();
    assert!(ops <= 3090 && (1..=n).contains(&groups));
    let terminal = grid(ops, 100);
    let mut stateful = feedback(&terminal);
    if profile == "bridge" {
        // After the first SLOAD on the declared key, increment shared
        // slot zero by two. Add twice that value to the returned word
        // and feed it into the declared key. All storage words stay odd.
        let tail = "602051602435600202016004355560406000f3";
        stateful = format!(
            "{}6000546002018060005560020260205101602052{tail}",
            stateful.strip_suffix(tail).unwrap()
        );
    }
    let addr = hex::encode(Address::repeat_byte(FEEDBACK));
    let mut text = format!("A {addr} 00 {stateful}\n");
    let last = match profile {
        "cold" => n,
        "mix" => groups + n.div_ceil(4),
        _ => groups,
    };
    for k in 0..=last {
        writeln!(text, "S {addr} {k:08x} {:02x}", 11 + 2 * (k % 100)).unwrap();
    }
    if matches!(profile, "mix" | "out") {
        let addr = hex::encode(Address::repeat_byte(TERMINAL));
        writeln!(text, "A {addr} 00 {terminal}").unwrap();
        for k in 1..=groups {
            writeln!(text, "S {addr} {k:08x} {:02x}", 11 + 2 * (k % 100)).unwrap();
        }
    }
    if profile == "mix" {
        // S[key] += 2 * delta. Return the new value.
        let addr = hex::encode(Address::repeat_byte(ADD));
        writeln!(
            text,
            "A {addr} 00 6004355460243560020201806004355560005260206000f3"
        )
        .unwrap();
        writeln!(text, "S {addr} 01 0b").unwrap();
    }
    let txs = tickets(n, seed)
        .into_iter()
        .enumerate()
        .map(|(i, ticket)| {
            let (target, key) = call(profile, ticket, groups);
            let mut input = vec![0x11, 0x22, 0x33, 0x44];
            input.extend(U256::from(key).to_be_bytes::<32>());
            input.extend(U256::from(i + 1).to_be_bytes::<32>());
            signed(Address::repeat_byte(target), i, input)
        })
        .collect();
    Fixture {
        name: name.to_string(),
        text,
        txs,
        prefix: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn seeded_counts_and_disjoint_private_keys() {
        let counts = |profile, seed| {
            let mut tally = BTreeMap::new();
            for ticket in tickets(128, seed) {
                *tally.entry(call(profile, ticket, 4)).or_insert(0) += 1;
            }
            tally
        };
        let mix = counts("mix", 7);
        assert_eq!(mix, counts("mix", 537));
        assert_ne!(tickets(128, 7), tickets(128, 537));
        assert_eq!(mix[&(ADD, 1)], 32);
        assert_eq!(mix[&(TERMINAL, 1)], 32);
        for key in 1..=36 {
            assert_eq!(mix[&(FEEDBACK, key)], if key <= 4 { 8 } else { 1 });
        }
        assert_eq!(counts("hot", 7), counts("bridge", 7));
        assert_eq!(counts("cold", 7).len(), 128);
        assert_eq!(counts("skew", 7)[&(FEEDBACK, 1)], 96);
    }
}
