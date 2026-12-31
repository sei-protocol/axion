//! Paired, offline tests for the feature-gated execution lab.
//! Times include decoding, planning and commit. Workload construction, signature
//! creation and reference comparisons are outside the measured interval.
use alloy_consensus::{SignableTransaction, TxEnvelope, TxLegacy};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{hex, keccak256, Address, Signature, TxKind, U256};
use axion_blockstm::{metrics::METRICS, BlockStm, ExactRepair, RepairStats};
use axion_engine::{Engine, EngineError, EngineOutput, Env, Natives, PreState, Sequential};
use axion_executor::{DecodedTx, FlatState};
use axion_giga::block::{apply, decode, plan, seal, Block, Executed, Network, Tip};
use axion_state_layout::flat::Write;
use axion_state_layout::{balance_key, code_hash_key, code_key, storage_key};
use k256::ecdsa::SigningKey;
use std::{
    env, fs,
    sync::{atomic::Ordering::Relaxed, Mutex},
    time::Instant,
};
#[path = "frontier/components.rs"]
mod components;
#[path = "frontier/paired.rs"]
mod paired;
#[path = "frontier/scan.rs"]
mod scan;
// The allocator axion-follow runs with.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn arr<const N: usize>(s: &str) -> [u8; N] {
    let mut out = [0; N];
    let b = hex::decode(s).expect("hex");
    out[N - b.len()..].copy_from_slice(&b);
    out
}

fn genesis(text: &str) -> FlatState {
    let mut writes = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split(' ').collect();
        let addr: [u8; 20] = arr(f[1]);
        match f[0] {
            "A" => {
                let bal = U256::from_be_bytes::<32>(arr(f[2]));
                if !bal.is_zero() {
                    writes.push(Write {
                        key: balance_key(&addr).to_vec(),
                        value: Some(bal.to_be_bytes::<32>().to_vec()),
                    });
                }
                if f.len() > 3 && !f[3].is_empty() {
                    let code = hex::decode(f[3]).expect("code");
                    writes.push(Write {
                        key: code_hash_key(&addr).to_vec(),
                        value: Some(keccak256(&code).to_vec()),
                    });
                    writes.push(Write {
                        key: code_key(&addr).to_vec(),
                        value: Some(code),
                    });
                }
            }
            _ => writes.push(Write {
                key: storage_key(&addr, &arr(f[2])).to_vec(),
                value: Some(arr::<32>(f[3]).to_vec()),
            }),
        }
    }
    let mut state = FlatState::new();
    state.apply(0, &writes).expect("genesis");
    state
}

struct Probe {
    stm: BlockStm,
    repair: Option<ExactRepair>,
    arm: usize,
    check: bool,
    last: Mutex<(u64, RepairStats, Option<Instant>)>,
}
impl Engine for Probe {
    fn execute(
        &self,
        env: &Env,
        txs: &[DecodedTx],
        state: &dyn PreState,
        natives: &dyn Natives,
    ) -> Result<EngineOutput, EngineError> {
        let t = Instant::now();
        let (out, stats) = match self.arm {
            0 => (
                Sequential.execute(env, txs, state, natives)?,
                RepairStats::default(),
            ),
            1 => {
                // The harness runs one engine at a time. Distinguish a direct
                // sequential choice from both clean STM and a late fallback.
                let serial = METRICS.roads[2].load(Relaxed);
                let completed = METRICS.stm_executions.load(Relaxed);
                let blocked = METRICS.stm_blocked.load(Relaxed);
                let discarded = METRICS.discarded_prefix.load(Relaxed);
                let private = METRICS.discarded_private.load(Relaxed);
                let verified = METRICS.verified_private.load(Relaxed);
                let output = self.stm.execute(env, txs, state, natives)?;
                let sequential = METRICS.roads[2].load(Relaxed) != serial;
                let stats = RepairStats {
                    sequential,
                    action: usize::from(!sequential),
                    // On arm 1 expose the two disjoint STM attempt counts.
                    staged: METRICS.stm_executions.load(Relaxed).wrapping_sub(completed) as usize,
                    retried: METRICS.stm_blocked.load(Relaxed).wrapping_sub(blocked) as usize,
                    verified: METRICS
                        .verified_private
                        .load(Relaxed)
                        .wrapping_sub(verified) as usize,
                    discarded: METRICS
                        .discarded_prefix
                        .load(Relaxed)
                        .wrapping_sub(discarded)
                        .wrapping_add(
                            METRICS
                                .discarded_private
                                .load(Relaxed)
                                .wrapping_sub(private),
                        ) as usize,
                    ..Default::default()
                };
                (output, stats)
            }
            _ => self
                .repair
                .as_ref()
                .unwrap()
                .execute_with_stats(env, txs, state, natives)?,
        };
        *self.last.lock().unwrap() = (t.elapsed().as_nanos() as u64, stats, Some(t));
        if self.check && self.arm != 0 {
            let oracle = Sequential.execute(env, txs, state, natives)?;
            if out.outcomes != oracle.outcomes {
                let pos = out
                    .outcomes
                    .iter()
                    .zip(&oracle.outcomes)
                    .position(|(a, b)| a != b)
                    .unwrap();
                panic!(
                    "tx {pos} engine {} got {:?} expected {:?}",
                    self.arm, out.outcomes[pos], oracle.outcomes[pos]
                );
            }
        }
        Ok(out)
    }
}

struct Fixture {
    name: String,
    text: String,
    txs: Vec<Vec<u8>>,
    prefix: Vec<U256>,
}
fn file(dir: &str) -> Fixture {
    let raw = fs::read(format!("{dir}/txs.bin")).unwrap();
    let mut txs = Vec::new();
    let mut at = 0;
    while at < raw.len() {
        let n = u32::from_be_bytes(raw[at..at + 4].try_into().unwrap()) as usize;
        txs.push(raw[at + 4..at + 4 + n].to_vec());
        at += n + 4;
    }
    Fixture {
        name: dir.rsplit('/').next().unwrap().to_string(),
        text: fs::read_to_string(format!("{dir}/genesis.txt")).unwrap(),
        txs,
        prefix: vec![],
    }
}
fn signed(target: Address, i: usize, input: Vec<u8>) -> Vec<u8> {
    let signer = SigningKey::from_slice(&U256::from(i + 1).to_be_bytes::<32>()).unwrap();
    let tx = TxLegacy {
        chain_id: Some(713_715),
        nonce: 0,
        gas_price: 1_000_000_000,
        gas_limit: 6_000_000,
        to: TxKind::Call(target),
        value: U256::ZERO,
        input: input.into(),
    };
    let (sig, recid) = signer
        .sign_prehash_recoverable(tx.signature_hash().as_slice())
        .unwrap();
    let signature = Signature::from_bytes_and_parity(&sig.to_bytes(), recid.is_y_odd());
    let mut raw = Vec::new();
    TxEnvelope::Legacy(tx.into_signed(signature)).encode_2718(&mut raw);
    raw
}
fn chain(seed: &str, n: usize, offset: usize) -> String {
    // Odd, full-width exponent. Each EXP has the same dynamic gas charge.
    format!(
        "7f{}fd{seed}600117{}905060{offset:02x}52",
        "ef".repeat(31),
        "81900a".repeat(n)
    )
}
fn grid(ops: usize, affected: usize) -> String {
    let k = ops * affected / 100;
    // Both words of the return are observable. The second depends on the
    // stale read. The store is cheap and keeps every opening word odd.
    format!(
        "{}{}60043554602435600202016004355560406000f3",
        chain("602435", ops - k, 0),
        chain("60043554", k, 32)
    )
}
// Identical EXP workload. Only the data dependency of SSTORE differs.
// Read the result at memory offset 32.
fn feedback(common: &str) -> String {
    common.replace(
        "60043554602435600202016004355560406000f3",
        "602051602435600202016004355560406000f3",
    )
}
fn generated(name: &str, n: usize) -> Fixture {
    if name.starts_with("c-") {
        return components::generated(name, n);
    }
    let target = Address::repeat_byte(0xcc);
    let work = "60043560005260805b6020600020600052600190038060085750";
    let square = "6000548080026002020160043560020201";
    let finish = "806020528060005560406000a160206020f3";
    let pair = concat!(
        "6000546003026001546002020160043560020201600052",
        "6000546002026001546005020160043560040201602052",
        "60005160005560205160015560406000a060406000f3",
    );
    let sparse = concat!(
        "6000546002026001540160005260025460005401602052",
        "60005160015560205160025560406000a060406000f3",
    );
    // Every road calls a fresh address and selector. Only PUSH immediates
    // change in the program. In drift, the middle sixteen roads use private
    // slots instead of slot zero. A code fingerprint cannot distinguish them.
    let family_code = |id: usize| {
        if name == "drift" {
            let private = usize::from((12..28).contains(&id));
            let key = format!("60043560{private:02x}02");
            let body = &square[4..];
            let end = &finish[16..];
            format!("{work}60{id:02x}50{key}{body}8060205280{key}55{end}")
        } else {
            format!("{work}60{id:02x}50{square}{finish}")
        }
    };
    let family = matches!(name, "family" | "drift");
    assert!(!family || n <= 52 * 500);
    let mut hot = 100;
    let code = match name {
        "family" | "drift" => family_code(0),
        "nonlinear" | "repeat" => format!("{work}{square}{finish}"),
        // Each of 128 terms contributes 2(x^4+d). Folding is optional.
        "quartic" => format!(
            "60005480{}{finish}",
            "81800280026002020160043560020201".repeat(128)
        ),
        // Change just the storage dependency of the hash chain.
        "loghash" => format!("600054{}{square}{finish}", &work[6..]),
        "statehash" => format!("600054{}{square}60005160020201{finish}", &work[6..]),
        "additive" => format!("{work}{square}60005160020201{finish}"),
        "pair" => pair.to_string(),
        "invariant" => format!("6000548003600052{square}{finish}"),
        "sparse" => sparse.to_string(),
        "branch" | "cross" => {
            let cond = if name == "branch" {
                "600435600116"
            } else {
                "600054600816"
            };
            let header = format!("{cond}60");
            let other = "600054600201";
            let yes = "5b600054600401";
            let dest = header.len() / 2 + 2 + other.len() / 2 + 3;
            let join = dest + yes.len() / 2;
            format!("{header}{dest:02x}57{other}60{join:02x}56{yes}5b{finish}")
        }
        _ => {
            let v: Vec<usize> = name
                .get(2..)
                .unwrap()
                .split('-')
                .map(|x| x.parse().unwrap())
                .collect();
            hot = v[1];
            assert!(hot <= 100 && v[2] <= 100 && v[0] <= 3090);
            let common = grid(v[0], v[2]);
            match &name[..2] {
                "g-" => common,
                "f-" => feedback(&common),
                "l-" => common.replace("60406000f3", "60406000a060406000f3"),
                _ => panic!("unknown fixture {name}"),
            }
        }
    };
    let addr = hex::encode(target);
    let mut text = format!("A {addr} 00 {code}\n");
    for k in 0..=n.max(2) {
        text += &format!("S {addr} {k:08x} {:02x}\n", 11 + 2 * (k % 100));
    }
    if family {
        // Change address, selector and an immediate operand but preserve control flow.
        // Use a distinct PUSH1/POP pair between the hash loop and the store.
        for family in 1..n.div_ceil(500) {
            let addr = hex::encode(Address::repeat_byte(0xcc + u8::try_from(family).unwrap()));
            let bytes = family_code(family);
            text += &format!("A {addr} 00 {bytes}\nS {addr} 00 0b\n");
            if name == "drift" && (12..28).contains(&family) {
                for k in (family * 500 + 1)..=((family + 1) * 500).min(n) {
                    text += &format!("S {addr} {k:08x} 0b\n");
                }
            }
        }
    }
    let mut ds = Vec::new();
    let txs = (0..n)
        .map(|i| {
            let mut input = vec![0x11, 0x22, 0x33, 0x44];
            let target = if family {
                let family = u8::try_from(i / 500).unwrap();
                input[3] = family;
                Address::repeat_byte(0xcc + family)
            } else {
                target
            };
            if ["g-", "f-", "l-"]
                .iter()
                .any(|prefix| name.starts_with(prefix))
            {
                let shared = ((i + 1) * hot / 100) > (i * hot / 100);
                let key = if shared { 0 } else { i + 1 };
                input.extend(U256::from(key).to_be_bytes::<32>());
            }
            let d = if name == "repeat" { i % 8 + 1 } else { i + 1 };
            let word = U256::from(d);
            ds.push(word);
            input.extend(word.to_be_bytes::<32>());
            signed(target, i, input)
        })
        .collect();
    let prefix = if name == "pair" { ds } else { Vec::new() };
    Fixture {
        name: name.to_string(),
        txs,
        text,
        prefix,
    }
}

fn equal(a: &Executed, b: &Executed) -> bool {
    a.output == b.output
        && a.tip == b.tip
        && a.state_hash == b.state_hash
        && a.bud_hash == b.bud_hash
        && a.receipt_hash == b.receipt_hash
        && a.app_data == b.app_data
        && a.base_fees == b.base_fees
        && a.removed == b.removed
        && a.epoch_written == b.epoch_written
}
fn run(
    f: &Fixture,
    road: usize,
    arm: usize,
    rep: usize,
    expected: &mut Vec<Executed>,
    repeat: Option<u8>,
) {
    let network = Network::giga_testnet_0(u64::MAX / 4);
    let mut state = genesis(&f.text);
    let mut tip = Tip::default();
    let probe = Probe {
        stm: BlockStm::default(),
        arm,
        repair: (arm > 1).then(|| ExactRepair::with_mode(BlockStm::default(), arm)),
        check: env::var_os("CHECK_OUTPUT").is_some(),
        last: Mutex::default(),
    };
    let oracle = expected.is_empty();
    let mut carry = [U256::from(11), U256::from(13)];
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
        *probe.last.lock().unwrap() = Default::default();
        let before = METRICS.reruns.load(Relaxed);
        let fallback = METRICS.roads[1].load(Relaxed);
        let start = Instant::now();
        let decoded = decode(&network, block);
        let decode_ns = start.elapsed().as_nanos();
        let planned = plan(&probe, &state, &network, &tip, decoded).expect("plan");
        let planned_ns = start.elapsed().as_nanos();
        let sealed = seal(&state, &network, &tip, &planned).expect("seal");
        let sealed_ns = start.elapsed().as_nanos();
        let out = apply(&mut state, planned, sealed).expect("apply");
        let wall = start.elapsed().as_nanos();
        let plan_ns = planned_ns - decode_ns;
        let commit_ns = wall - planned_ns;
        let seal_ns = sealed_ns - planned_ns;
        let apply_ns = wall - sealed_ns;
        tip = out.tip;
        let reruns = METRICS.reruns.load(Relaxed) - before;
        let falls = METRICS.roads[1].load(Relaxed) - fallback;
        let (engine, st, engine_start) = *probe.last.lock().unwrap();
        let post_engine_ns = engine_start.map_or(0, |t| {
            planned_ns.saturating_sub(t.duration_since(start).as_nanos() + u128::from(engine))
        });
        let n = out.output.receipts.len();
        let failed = out.output.receipts.iter().filter(|r| !r.status).count();
        let gas = out.output.gas_used;
        if let Some(percent) = repeat {
            paired::check_repeats(&out, chunk.len(), percent);
        } else {
            assert_eq!(
                n,
                chunk.len(),
                "omitted txs {} road {i} {:?}",
                f.name,
                out.removed
            );
        }
        if !f.prefix.is_empty() {
            // Canonical cut order can differ from the signed input order.
            let ds: Vec<_> = out
                .output
                .txs
                .iter()
                .map(|&k| f.prefix[i * road + k])
                .collect();
            let states = scan::scan(&ds, carry);
            carry = *states.last().unwrap();
            for (j, r) in out.output.receipts.iter().enumerate() {
                let [x, y] = states[j];
                assert_eq!(
                    r.logs[0].data,
                    [x.to_be_bytes::<32>(), y.to_be_bytes::<32>()].concat(),
                    "scan at {j}"
                );
            }
        }
        if oracle {
            assert_eq!(arm, 0);
            expected.push(out);
            continue;
        }
        assert!(
            equal(&out, &expected[i]),
            "mismatch {} arm {arm} road {i}",
            f.name
        );
        print!(
            "{},{rep},{arm},{i},{n},{failed},{gas},{wall},{engine},{reruns},{falls}",
            f.name
        );
        for v in [
            st.action,
            st.probe as usize,
            st.accepted,
            st.repaired,
            st.retried,
            st.ordered,
            st.compiled,
            st.hits,
            st.steps,
            st.nodes,
            st.rows,
            st.residual,
            st.polynomial,
            st.invariant,
            st.guards,
            st.failed,
        ] {
            print!(",{v}")
        }
        println!(
            ",{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{decode_ns},{plan_ns},{commit_ns},{seal_ns},{apply_ns},{post_engine_ns}",
            st.context,
            st.hint,
            st.mbits,
            st.regret,
            st.estimate,
            st.dependent,
            st.admission,
            st.critical,
            st.deferred,
            st.planning_ns,
            st.chains,
            st.linked,
            st.staged,
            st.diagnostics,
            st.verified,
            st.projection,
            st.samples,
            st.refit,
            st.miss,
            st.collision_mbits,
            st.prefix_ns,
            st.restores,
            st.certified,
            st.detached,
            st.route,
            st.largest,
            st.sparse,
            st.basis,
            st.pairs,
            st.joined,
            st.parked,
            st.peak,
            st.priority,
            st.address_fit,
            st.veto,
            st.discarded
        );
    }
}

// Recovery metrics sum elapsed time across workers. Only on a single
// worker are those intervals disjoint and comparable to decode wall time.
fn recovery_only(paths: &str, road: usize, reps: usize) {
    use axion_executor::{decode_block, Path, RECOVERED};
    assert_eq!(rayon::current_num_threads(), 1, "use one thread");
    let meter = &RECOVERED[Path::Block as usize];
    let network = Network::giga_testnet_0(u64::MAX / 4);
    println!("name,rep,n,decode_ns,recovery_ns");
    for path in paths.split(',') {
        let f = file(path);
        for rep in 0..reps {
            let count = meter.count.load(Relaxed);
            let before = meter.nanos.load(Relaxed);
            let mut decode_ns = 0;
            for chunk in f.txs.chunks(road) {
                let start = Instant::now();
                let decoded = decode_block(chunk, &network.evm);
                decode_ns += start.elapsed().as_nanos();
                assert_eq!(
                    decoded.txs.len(),
                    chunk.len(),
                    "expected valid transactions"
                );
            }
            let n = meter.count.load(Relaxed) - count;
            let recovery_ns = meter.nanos.load(Relaxed) - before;
            assert_eq!(n as usize, f.txs.len(), "expected classical signatures");
            println!("{},{rep},{n},{decode_ns},{recovery_ns}", f.name);
        }
    }
}

fn main() {
    let args: Vec<_> = env::args().collect();
    let get = |i: usize, d: usize| args.get(i).map_or(d, |x| x.parse().unwrap());
    let (n, road, threads, reps) = (get(2, 2000), get(3, 2000), get(4, 8), get(5, 3));
    let arms: Vec<usize> = args
        .get(6)
        .map_or("1,2,3", String::as_str)
        .split(',')
        .map(|x| x.parse().unwrap())
        .collect();
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .unwrap();
    if env::var_os("RECOVERY_ONLY").is_some() {
        pool.install(|| recovery_only(&args[1], road, reps));
        return;
    }
    if args[1] == "scan" {
        pool.install(scan::bench);
        return;
    }
    println!("name,rep,arm,road,n,failed,gas,wall,engine,reruns,fallback,action,probe,accepted,repaired,retried,ordered,compiled,hits,steps,nodes,rows,residual,poly,inv,guards,miss,context,hint,mbits,regret,estimate,dependent,admission,critical,deferred,planning_ns,chains,linked,staged,diagnostics,verified,projection,samples,refit,disagreement,collision_mbits,prefix_ns,restores,certified,detached,route,largest,sparse,basis,pairs,joined,parked,peak,priority,address_fit,veto,discarded,decode_ns,plan_ns,commit_ns,seal_ns,apply_ns,post_engine_ns");
    for name in args[1].split(',') {
        pool.install(|| {
            let f = if std::path::Path::new(name).is_dir() {
                file(name)
            } else {
                generated(name, n)
            };
            if env::var_os("PAIRED").is_some() {
                paired::run(f, road, &arms, reps);
                return;
            }
            let mut expected = Vec::new();
            run(&f, road, 0, 0, &mut expected, None);
            for r in 0..reps {
                for j in 0..arms.len() {
                    let idx = if j % 2 == 0 {
                        j / 2
                    } else {
                        arms.len() - j.div_ceil(2)
                    };
                    let arm = arms[(idx + r) % arms.len()];
                    run(&f, road, arm, r, &mut expected, None);
                }
            }
        });
    }
}
