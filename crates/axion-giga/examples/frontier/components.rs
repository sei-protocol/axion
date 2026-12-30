//! Interleave dependence chains in one road. The scheduler sees ordinary
//! signed calls with no hints about the group, profile or permutation.
use super::{chain, feedback, grid, hex, keccak256, signed, Address, Fixture, U256};
use std::collections::BTreeSet;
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

// Run with 256 transactions per road, e.g. c-switch-48-4-7 3072 256 8 4.
// The first three ABI words are categories. Word four selects the key
// expression and word five supplies a distinct update amount per call.
const ROAD: usize = 256;

// Matched collision counts with different longest chains. All four use
// the second word and the same bytecode. The fixture parameter k controls
// the distractors only. Multiplication by an odd number permutes the
// tickets so contiguous key ranges cross the other argument categories.
fn matched_key(profile: &str, ticket: usize) -> usize {
    let t = (29 * ticket) % ROAD;
    match profile {
        // Sum of squares 8192. Mean earlier peers 15.5.
        "level" => t / 32,
        "peak" => match t {
            0..80 => 0,
            80..128 => 1 + (t - 80) / 16,
            _ => 4 + (t - 128) / 8,
        },
        // Sum of squares 3328. Mean earlier peers 6. Both have 28 keys.
        "shallow" if t < 192 => t / 16,
        "shallow" => 12 + (t - 192) / 4,
        "spike" if t < 40 => 0,
        "spike" => 1 + (t - 40) / 8,
        _ => unreachable!(),
    }
}

// Two roads per phase. (Shared calls, shared keys) gives depths
// 0, 8, 32, 32, 64, 8, 32, 0. Keep depth fixed across one share
// change and share fixed across several depth changes.
const DEPTH_PHASES: [(usize, usize); 8] = [
    (0, 0),
    (224, 28),
    (224, 7),
    (96, 3),
    (192, 3),
    (192, 24),
    (256, 8),
    (0, 0),
];

fn arguments(profile: &str, ticket: usize, k: usize, road: usize, roads: usize) -> [usize; 4] {
    // Disjoint labels on every road. The first category is crossed with
    // every true key exactly ROAD / (k*k) times on second and joint.
    let base = (road + 1) * 1024;
    let first = base + 1 + ticket % k;
    let mut second = base + 33 + (ticket / k) % k;
    let mut third = base + 65 + (ticket / (k * k)) % k;
    let flag = match profile {
        "first" => 1,
        "switch" if (roads / 3..roads - roads / 3).contains(&road) => 1,
        "switch" | "second" => 3,
        "joint" => {
            // Both categories must match. Together they identify k chains.
            second = base + 33 + (ticket / k) % 2;
            third = base + 65 + (ticket / (2 * k)) % (k / 2);
            2
        }
        "random" | "flip" => {
            // Alternate two private batches with two hot batches. The
            // candidate fields are distributed identically in both phases.
            second = base + 257 + ticket;
            if profile == "flip" && road % 4 >= 2 {
                1
            } else {
                3
            }
        }
        "tail" => {
            // Three quarters of calls use the k hot labels. The rest
            // form 32 small pairs with the same per-call work.
            second = base
                + 257
                + if ticket < 192 {
                    (ticket + ticket / k) % k
                } else {
                    k + (ticket - 192) / 2
                };
            3
        }
        "level" | "peak" | "shallow" | "spike" => {
            second = base + 33 + matched_key(profile, ticket);
            3
        }
        "depth" | "decoy" | "single" => {
            // Depth and decoy have identical category values. Only the
            // actual contract key expression differs. Single makes the
            // true field constant while the first word still varies.
            let (shared, groups) = DEPTH_PHASES[(road / 2) % DEPTH_PHASES.len()];
            second = if profile == "single" {
                base + 33
            } else if ticket < shared {
                // Rotate each complete row of labels, so the first
                // word alone cannot identify the shared key.
                base + 33 + (ticket + ticket / groups) % groups
            } else {
                base + 257 + ticket
            };
            if profile == "decoy" {
                1
            } else {
                3
            }
        }
        "burst" | "blend" => {
            // Only key multiplicity changes. Keep the selector, bytecode,
            // calldata length and choice of storage argument fixed.
            let shared = if profile == "burst" {
                ROAD * usize::from((roads / 3..roads - roads / 3).contains(&road))
            } else {
                (ROAD / 4) * [1, 2, 3, 2][road % 4]
            };
            second = if ticket < shared {
                // Rotate assignments every k tickets so even a quarter
                // road has balanced groups and a misleading first word.
                base + 33 + (ticket + ticket / k) % k
            } else {
                base + 257 + ticket
            };
            3
        }
        _ => unreachable!(),
    };
    [first, second, third, flag]
}

fn argument_fixture(
    name: &str,
    profile: &str,
    ops: usize,
    k: usize,
    seed: u64,
    n: usize,
) -> Fixture {
    assert!(matches!(k, 2 | 4 | 8 | 16) && (profile != "joint" || k >= 4));
    assert!(
        n.is_multiple_of(ROAD),
        "argument fixtures use whole 256-call roads"
    );
    // A single contract for every profile. Copy 32 bytes from offset 4
    // for flag 1, 64 bytes from offset 36 for flag 2, otherwise 32 bytes
    // from offset 36. Hash the copied bytes and keep the slot at memory 0.
    let key = concat!(
        "60643560021460200260200180", // length, length
        "606435600114602002602403",   // source
        "600037600020600052",         // CALLDATACOPY, KECCAK256, MSTORE
    );
    let work = chain("60005154", ops, 32);
    // Store and return the EXP chain's result plus twice the fifth word.
    let code = format!("{key}{work}60205160843560020201806000515560005260206000f3");
    let target = Address::repeat_byte(FEEDBACK);
    let addr = hex::encode(target);
    let mut text = format!("A {addr} 00 {code}\n");
    let mut txs = Vec::with_capacity(n);
    let mut initialized = BTreeSet::new();
    let roads = n / ROAD;
    for road in 0..roads {
        let shuffle = seed.wrapping_add((road as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
        for ticket in tickets(ROAD, shuffle) {
            let i = txs.len();
            let words = arguments(profile, ticket, k, road, roads);
            let mut input = vec![0x11, 0x22, 0x33, 0x44];
            for value in words.into_iter().chain([i + 1]) {
                input.extend(U256::from(value).to_be_bytes::<32>());
            }
            // Seed all slots nonzero so first touches and private calls
            // incur the same SSTORE class as subsequent updates.
            let slot = keccak256(match words[3] {
                1 => &input[4..36],
                2 => &input[36..100],
                _ => &input[36..68],
            });
            if initialized.insert(slot) {
                writeln!(text, "S {addr} {} 0b", hex::encode(slot)).unwrap();
            }
            txs.push(signed(target, i, input));
        }
    }
    Fixture {
        name: name.to_string(),
        text,
        txs,
        prefix: Vec::new(),
    }
}

// c-{profile}-{EXP count}-{groups}-{shuffle seed}
pub(super) fn generated(name: &str, n: usize) -> Fixture {
    let parts: Vec<_> = name.split('-').collect();
    assert_eq!(parts.len(), 5);
    let profile = parts[1];
    let ops: usize = parts[2].parse().unwrap();
    let groups: usize = parts[3].parse().unwrap();
    let seed: u64 = parts[4].parse().unwrap();
    assert!(ops <= 3090 && (1..=n).contains(&groups));
    if matches!(
        profile,
        "first"
            | "second"
            | "switch"
            | "joint"
            | "random"
            | "flip"
            | "burst"
            | "blend"
            | "depth"
            | "decoy"
            | "single"
            | "level"
            | "peak"
            | "shallow"
            | "spike"
            | "tail"
    ) {
        return argument_fixture(name, profile, ops, groups, seed, n);
    }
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
    fn matched_collisions_leave_different_longest_chains() {
        for (profile, keys, longest, pairs) in [
            ("level", 8, 32, 7936),
            ("peak", 20, 80, 7936),
            ("shallow", 28, 16, 3072),
            ("spike", 28, 40, 3072),
        ] {
            let mut seen = BTreeSet::new();
            for road in 0..4 {
                let mut actual = BTreeMap::new();
                let mut crossed = BTreeMap::<_, BTreeSet<_>>::new();
                for t in tickets(ROAD, 9137 + road as u64) {
                    let [a, b, _, flag] = arguments(profile, t, 8, road, 4);
                    assert_eq!(flag, 3);
                    *actual.entry(b).or_insert(0usize) += 1;
                    crossed.entry(b).or_default().insert(a);
                }
                assert_eq!(actual.len(), keys);
                assert_eq!(actual.values().max(), Some(&longest));
                assert_eq!(actual.values().map(|n| n * (n - 1)).sum::<usize>(), pairs);
                assert!(actual.values().all(|&n| n >= 4));
                assert!(crossed.values().all(|v| v.len() > 1));
                assert!(actual.into_keys().all(|key| seen.insert(key)));
            }
        }
    }

    #[test]
    fn depth_changes_independently_of_the_distractor() {
        let depths = [0, 8, 32, 32, 64, 8, 32, 0];
        let shared = [0, 224, 224, 96, 192, 192, 256, 0];
        for k in [2, 4, 8, 16] {
            let mut seen = BTreeSet::new();
            for road in 0..16 {
                let mut actual = BTreeMap::new();
                let mut distractor = BTreeMap::new();
                let mut crossed = BTreeMap::<_, BTreeSet<_>>::new();
                let mut single = BTreeSet::new();
                for t in tickets(ROAD, 9137 + road as u64) {
                    let [a, b, c, mode] = arguments("depth", t, k, road, 16);
                    assert_eq!(mode, 3);
                    assert_eq!(arguments("decoy", t, k, road, 16), [a, b, c, 1]);
                    let [x, y, z, flag] = arguments("single", t, k, road, 16);
                    assert_eq!([x, z, flag], [a, c, 3]);
                    single.insert(y);
                    *actual.entry(b).or_insert(0) += 1;
                    *distractor.entry(a).or_insert(0) += 1;
                    if t < shared[road / 2] {
                        crossed.entry(b).or_default().insert(a);
                    }
                }
                assert_eq!(single.len(), 1);
                assert_eq!(distractor.len(), k);
                assert!(distractor.values().all(|&count| count == ROAD / k));
                assert!(crossed.values().all(|keys| keys.len() > 1));
                assert_eq!(
                    actual.values().filter(|&&n| n == 1).count(),
                    ROAD - shared[road / 2]
                );
                assert!(actual.values().all(|&n| n == 1 || n == depths[road / 2]));
                assert!(actual.into_keys().all(|key| seen.insert(key)));
            }
        }
    }

    #[test]
    fn burst_and_blend_change_multiplicity_on_the_same_argument() {
        for k in [2, 4, 8, 16] {
            for profile in ["burst", "blend"] {
                let mut seen = BTreeSet::new();
                for road in 0..12 {
                    let shared = match profile {
                        "blend" => [64, 128, 192, 128][road % 4],
                        _ if (4..8).contains(&road) => 256,
                        _ => 0,
                    };
                    let mut keys = BTreeMap::new();
                    let mut first = BTreeMap::<_, BTreeSet<_>>::new();
                    for t in tickets(ROAD, 537 + road as u64) {
                        let [a, b, _, flag] = arguments(profile, t, k, road, 12);
                        assert_eq!(flag, 3);
                        *keys.entry(b).or_insert(0) += 1;
                        if t < shared {
                            first.entry(a).or_default().insert(b);
                        }
                    }
                    assert_eq!(keys.values().filter(|&&n| n == 1).count(), ROAD - shared);
                    if shared > 0 {
                        assert_eq!(keys.values().filter(|&&n| n == shared / k).count(), k);
                        assert_eq!(first.len(), k);
                        assert!(first.values().all(|v| v.len() > 1));
                    }
                    assert!(keys.into_keys().all(|key| seen.insert(key)));
                }
            }
        }
    }

    #[test]
    fn argument_roads_have_fresh_balanced_categories_and_switches() {
        for k in [4, 8, 16] {
            let mut seen = BTreeSet::new();
            for road in 0..12 {
                let mut second_counts = BTreeMap::new();
                let mut joint_counts = BTreeMap::new();
                let mut private = BTreeSet::new();
                let mut labels = BTreeSet::new();
                for t in tickets(ROAD, 7 + road as u64) {
                    let [a, b, c, flag] = arguments("second", t, k, road, 12);
                    assert_eq!(flag, 3);
                    *second_counts.entry((a, b)).or_insert(0) += 1;
                    let [x, y, z, mode] = arguments("switch", t, k, road, 12);
                    assert_eq!([x, y, z], [a, b, c]);
                    assert_eq!(mode, if (4..8).contains(&road) { 1 } else { 3 });
                    let [j, p, q, mode] = arguments("joint", t, k, road, 12);
                    assert_eq!(mode, 2);
                    *joint_counts.entry((j, p, q)).or_insert(0) += 1;
                    let unique = arguments("random", t, k, road, 12)[1];
                    assert!(private.insert(unique));
                    labels.extend([a, b, c, p, q, unique]);
                }
                for counts in [
                    second_counts.values().copied().collect::<Vec<_>>(),
                    joint_counts.values().copied().collect(),
                ] {
                    assert_eq!(counts, vec![ROAD / (k * k); k * k]);
                }
                assert!(seen.is_disjoint(&labels));
                seen.extend(labels);
            }
        }
    }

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
