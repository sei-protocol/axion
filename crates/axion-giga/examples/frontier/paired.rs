//! Replay each road across all engines before advancing any engine to the
//! next road. One separate state and model per engine survive the full pass.
//! For distinct classical inputs, REPEAT_PERCENT=0..99 replaces the tail
//! of each road with copies of its prefix. CSV n still counts receipts.
//! stderr reports repeat_recoveries,name,rep,arm,raw,effective,recovered.
//! EXPECT_RECOVERIES=raw or unique additionally checks every timed road.
use super::*;
use axion_executor::{Path, RECOVERED};
use axion_ordering::{Removal, Removed};

struct Lane {
    probe: Probe,
    state: FlatState,
    tip: Tip,
    follow_plan: bool,
}

impl Lane {
    fn new(f: &Fixture, arm: usize, check: bool) -> Self {
        // Engine 17 is a second unmodified STM instance. It provides
        // a negative control for noise and position effects.
        let arm = if arm == 17 { 1 } else { arm };
        Self {
            probe: Probe {
                stm: BlockStm::default(),
                arm,
                repair: (arm > 1).then(|| ExactRepair::with_mode(BlockStm::default(), arm)),
                check,
                last: Mutex::default(),
            },
            state: genesis(&f.text),
            tip: Tip::default(),
            follow_plan: env::var("FOLLOW_PLAN").is_ok_and(|value| value == "1"),
        }
    }

    fn execute(&mut self, network: &Network, block: Block) -> (Executed, Sample) {
        *self.probe.last.lock().unwrap() = Default::default();
        let before = METRICS.reruns.load(Relaxed);
        let fallback = METRICS.roads[1].load(Relaxed);
        let start = Instant::now();
        let decoded = decode(network, block);
        let decode_ns = start.elapsed().as_nanos();
        // Keep the sequential reference on the ordinary plan. Even for a
        // compact plan use public apply below to compare every owned write.
        // The separate follower replay measures apply without expansion.
        let planner = if self.follow_plan {
            axion_giga::block::plan_for_follow
        } else {
            plan
        };
        let planned = planner(&self.probe, &self.state, network, &self.tip, decoded).expect("plan");
        let planned_ns = start.elapsed().as_nanos();
        let sealed = seal(&self.state, network, &self.tip, &planned).expect("seal");
        let sealed_ns = start.elapsed().as_nanos();
        let out = apply(&mut self.state, planned, sealed).expect("apply");
        let wall = start.elapsed().as_nanos();
        let plan_ns = planned_ns - decode_ns;
        let commit_ns = wall - planned_ns;
        let seal_ns = sealed_ns - planned_ns;
        let apply_ns = wall - sealed_ns;
        self.tip = out.tip;
        let reruns = METRICS.reruns.load(Relaxed).wrapping_sub(before);
        let falls = METRICS.roads[1].load(Relaxed).wrapping_sub(fallback);
        let (engine, stats, engine_start) = *self.probe.last.lock().unwrap();
        let post_engine_ns = engine_start.map_or(0, |t| {
            planned_ns.saturating_sub(t.duration_since(start).as_nanos() + u128::from(engine))
        });
        (
            out,
            Sample {
                wall,
                decode_ns,
                plan_ns,
                commit_ns,
                seal_ns,
                apply_ns,
                post_engine_ns,
                engine,
                reruns,
                falls,
                stats,
            },
        )
    }
}

struct Sample {
    wall: u128,
    decode_ns: u128,
    plan_ns: u128,
    commit_ns: u128,
    seal_ns: u128,
    apply_ns: u128,
    post_engine_ns: u128,
    engine: u64,
    reruns: u64,
    falls: u64,
    stats: RepairStats,
}

impl Sample {
    fn emit(&self, name: &str, rep: usize, arm: usize, road: usize, out: &Executed) {
        let n = out.output.receipts.len();
        let failed = out.output.receipts.iter().filter(|r| !r.status).count();
        let gas = out.output.gas_used;
        let Self {
            wall,
            decode_ns,
            plan_ns,
            commit_ns,
            seal_ns,
            apply_ns,
            post_engine_ns,
            engine,
            reruns,
            falls,
            stats: s,
        } = self;
        print!("{name},{rep},{arm},{road},{n},{failed},{gas},{wall},{engine},{reruns},{falls}");
        for v in [
            s.action,
            s.probe as usize,
            s.accepted,
            s.repaired,
            s.retried,
            s.ordered,
            s.compiled,
            s.hits,
            s.steps,
            s.nodes,
            s.rows,
            s.residual,
            s.polynomial,
            s.invariant,
            s.guards,
            s.failed,
        ] {
            print!(",{v}");
        }
        println!(
            ",{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{decode_ns},{plan_ns},{commit_ns},{seal_ns},{apply_ns},{post_engine_ns}",
            s.context,
            s.hint,
            s.mbits,
            s.regret,
            s.estimate,
            s.dependent,
            s.admission,
            s.critical,
            s.deferred,
            s.planning_ns,
            s.chains,
            s.linked,
            s.staged,
            s.diagnostics,
            s.verified,
            s.projection,
            s.samples,
            s.refit,
            s.miss,
            s.collision_mbits,
            s.prefix_ns,
            s.restores,
            s.certified,
            s.detached,
            s.route,
            s.largest,
            s.sparse,
            s.basis,
            s.pairs,
            s.joined,
            s.parked,
            s.peak,
            s.priority,
            s.address_fit,
            s.veto,
            s.discarded
        );
    }
}

// Williams design. One complete cycle uses K passes for even K and 2K
// passes for odd K. Each arm gets every position equally often, and each
// ordered pair of distinct arms occurs equally often as neighbors. Shift
// the row at every road, including when running fewer passes than a cycle.
fn position(width: usize, rep: usize, road: usize, j: usize) -> usize {
    let mirror = width % 2 == 1 && (rep / width) % 2 == 1;
    let j = if mirror { width - 1 - j } else { j };
    let offset = if j & 1 == 0 {
        j / 2
    } else {
        width - j.div_ceil(2)
    };
    (offset + rep + road) % width
}

fn unique(raw: usize, percent: u8) -> usize {
    raw - raw * usize::from(percent) / 100
}

fn repeat_tail(chunk: &mut [Vec<u8>], percent: u8) {
    let (prefix, tail) = chunk.split_at_mut(unique(chunk.len(), percent));
    for (copy, original) in tail.iter_mut().zip(prefix.iter().cycle()) {
        copy.clone_from(original);
    }
}

// Check the sequential oracle itself. SIP-6 may permute the first
// occurrences, but no second occurrence may take the first one's place.
pub(super) fn check_repeats(out: &Executed, raw: usize, percent: u8) {
    let n = unique(raw, percent);
    let mut removed = Removed::default();
    removed[Removal::Duplicate as usize] = (raw - n) as u64;
    assert_eq!(out.removed, removed);
    assert_eq!(out.output.receipts.len(), n);
    assert!(out.output.rejected.is_empty());
    let mut positions = out.output.txs.clone();
    positions.sort_unstable();
    assert!(positions.into_iter().eq(0..n));
}

pub(super) fn run(mut fixture: Fixture, road: usize, arms: &[usize], reps: usize) {
    assert!(!arms.is_empty() && road > 0 && reps > 0);
    for (j, arm) in arms.iter().enumerate() {
        assert!(!arms[..j].contains(arm), "duplicate arm {arm}");
    }
    let network = Network::giga_testnet_0(u64::MAX / 4);
    let check = env::var_os("CHECK_OUTPUT").is_some();
    let step = env::var_os("FRONTIER_STEP").is_some();
    let repeat = env::var("REPEAT_PERCENT").ok().map(|value| {
        let percent = value.parse::<u8>().expect("REPEAT_PERCENT: expected 0..99");
        assert!(percent < 100, "REPEAT_PERCENT: expected 0..99");
        for chunk in fixture.txs.chunks_mut(road) {
            repeat_tail(chunk, percent);
        }
        percent
    });
    let expect = env::var("EXPECT_RECOVERIES").ok();
    if expect.is_some() {
        assert!(
            repeat.is_some(),
            "EXPECT_RECOVERIES requires REPEAT_PERCENT"
        );
    }
    let f = &fixture;
    // Includes the canonical-order prefix comparison when the fixture has
    // a scan. Every timed result below must equal that complete reference.
    let mut expected = Vec::new();
    super::run(f, road, 0, 0, &mut expected, repeat);
    assert_eq!(expected.len(), f.txs.len().div_ceil(road));

    for rep in 0..reps {
        let mut lanes: Vec<_> = arms.iter().map(|&arm| Lane::new(f, arm, check)).collect();
        let mut recoveries = repeat.map(|_| vec![0u64; arms.len()]);
        for (i, chunk) in f.txs.chunks(road).enumerate() {
            let height = i as u64 + 1;
            let block = Block {
                height,
                timestamp: 1_700_000_000 + height,
                time_nanos: (1_700_000_000 + height) * 1_000_000_000,
                prevrandao: [0; 32],
                hash: keccak256(height.to_be_bytes()).0,
                txs: chunk.to_vec(),
            };
            for j in 0..lanes.len() {
                let idx = position(lanes.len(), rep, i, j);
                let arm = arms[idx];
                // Let each Rayon worker process its local queue first,
                // including output drops. Block-STM also has a separate
                // drop thread, so residual carryover may still occur.
                rayon::broadcast(|_| ());
                // Let an external driver alternate builds on the same road. Keep
                // all I/O and agreement checks outside the measured interval.
                if step {
                    println!("ready,{rep},{i}");
                    let mut line = String::new();
                    std::io::stdin().read_line(&mut line).unwrap();
                    assert_eq!(line.trim(), "go");
                }
                let counter = || RECOVERED[Path::Follow as usize].count.load(Relaxed);
                let before = repeat.map(|_| counter());
                let (out, sample) = lanes[idx].execute(&network, block.clone());
                if let (Some(before), Some(counts)) = (before, &mut recoveries) {
                    let count = counter().wrapping_sub(before);
                    let raw = chunk.len() as u64;
                    let effective = expected[i].output.receipts.len() as u64;
                    match expect.as_deref() {
                        Some("raw") => assert_eq!(count, raw),
                        Some("unique") => assert_eq!(count, effective),
                        None => assert!((effective..=raw).contains(&count)),
                        _ => panic!("EXPECT_RECOVERIES: expected raw or unique"),
                    }
                    counts[idx] += count;
                }
                assert_eq!(
                    out.output.receipts.len(),
                    expected[i].output.receipts.len(),
                    "omitted txs {} road {i} arm {arm}",
                    f.name
                );
                assert!(
                    equal(&out, &expected[i]),
                    "mismatch {} rep {rep} arm {arm} road {i}",
                    f.name
                );
                sample.emit(&f.name, rep, arm, i, &out);
                if step {
                    println!(
                        "check,{},{},{},{},{}",
                        hex::encode(out.tip.app_hash),
                        hex::encode(out.tip.legacy_hash),
                        hex::encode(out.state_hash),
                        hex::encode(out.receipt_hash),
                        hex::encode(out.bud_hash)
                    );
                }
            }
        }
        if let Some(counts) = recoveries {
            let raw = f.txs.len();
            let effective: usize = expected.iter().map(|out| out.output.receipts.len()).sum();
            for (arm, recovered) in arms.iter().zip(counts) {
                eprintln!(
                    "repeat_recoveries,{},{rep},{arm},{raw},{effective},{recovered}",
                    f.name
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{position, repeat_tail};

    #[test]
    fn repeats_stay_within_each_road_even_above_half() {
        for (percent, keep) in [(0, 500), (10, 450), (50, 250), (99, 5)] {
            let mut txs: Vec<_> = (0..1003u32).map(|i| i.to_be_bytes().to_vec()).collect();
            for chunk in txs.chunks_mut(500) {
                repeat_tail(chunk, percent);
            }
            for (i, tx) in txs[..1000].iter().enumerate() {
                assert_eq!(tx, &((i / 500 * 500 + i % 500 % keep) as u32).to_be_bytes());
            }
            assert_eq!(txs[1000], 1000u32.to_be_bytes());
            if percent == 99 {
                assert_eq!(txs[1002], txs[1000]);
            }
        }
    }
    #[test]
    fn equal_positions_and_carryover() {
        for width in 1..=12 {
            let copies = 1 + width % 2;
            for road in [0, 1, 23] {
                let mut slots = vec![vec![0; width]; width];
                let mut pairs = slots.clone();
                for rep in 0..width * copies {
                    let order: Vec<_> = (0..width).map(|j| position(width, rep, road, j)).collect();
                    let mut sorted = order.clone();
                    sorted.sort_unstable();
                    assert!(sorted.into_iter().eq(0..width));
                    for (j, &idx) in order.iter().enumerate() {
                        slots[j][idx] += 1;
                    }
                    for p in order.windows(2) {
                        pairs[p[0]][p[1]] += 1;
                    }
                }
                for i in 0..width {
                    for j in 0..width {
                        assert_eq!(slots[i][j], copies);
                        assert_eq!(pairs[i][j], if i == j { 0 } else { copies });
                    }
                }
            }
        }
    }
}
