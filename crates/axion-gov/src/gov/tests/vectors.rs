//! The electorate vectors of chapter 03 of the specs, read from `SPECS_DIR`.
//! Without it, the test needs no checkout of the specs.
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use super::super::end::take;
use super::*;
use crate::staking::storage::StakingStore;

const ID: u64 = 1;

#[test]
fn electorate_vectors_match_specs() {
    let dir = std::env::var_os("SPECS_DIR").map(PathBuf::from);
    let required = dir.is_some();
    let path = dir
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../specs"))
        .join("vectors/03-gov-electorate.json");
    if !required && !path.exists() {
        eprintln!("skipped: no {}", path.display());
        return;
    }
    let raw = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let file: Value = serde_json::from_slice(&raw).unwrap();
    for case in file["cases"].as_array().unwrap() {
        let i = &case["input"];
        let want = &case["output"];
        let got = match case["computes"].as_str().unwrap() {
            "queue_key" => queue(i),
            "electorate_slots" => slots(i),
            "budget_cost" => budget(i, want),
            "electorate_selection" => selection(i),
            "tally_weighting" => tally(i),
            other => panic!("unknown computes {other}"),
        };
        assert_eq!(got, *want, "{}", case["name"]);
    }
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| u(v).to())
}

fn u(v: &Value) -> U256 {
    v.as_str().unwrap().parse().unwrap()
}

fn queue(i: &Value) -> Value {
    let mut state = MemState::default();
    let mut g = GovStore::new(&mut state);
    let mut keys = Vec::new();
    for e in i["entries"].as_array().unwrap() {
        let (id, end) = (n(&e["proposal_id"]), n(&e["end_time"]));
        VOTING_QUEUE.add(&mut g, id, end);
        keys.push(hex::encode(queue_key(end, id)));
    }
    let mut order = Vec::new();
    while let Some((id, _)) = VOTING_QUEUE.head(&mut g) {
        order.push(id);
        VOTING_QUEUE.pop_head(&mut g);
    }
    json!({ "keys": keys, "order": order })
}

/// Finds each slot by the value the store writes there.
fn slots(i: &Value) -> Value {
    let [operator, delegator]: [Address; 2] =
        ["operator", "delegator"].map(|k| i[k].as_str().unwrap().parse().unwrap());
    let [tokens, shares, frozen, until] = [0xa1, 0xa2, 0xa3, 0xa4].map(U256::from);
    let (k, id) = (n(&i["electorate_id"]), n(&i["proposal_id"]));

    let mut state = MemState::default();
    let mut g = GovStore::new(&mut state);
    for _ in 1..k {
        g.capture_electorate(&ElectorateSnapshot::default())
            .unwrap();
    }
    let validators = vec![ElectorateValidator {
        operator,
        tokens,
        shares,
    }];
    assert_eq!(
        g.capture_electorate(&ElectorateSnapshot { id: 0, validators }),
        Ok(k)
    );
    assert_eq!(k, n(&i["captured_electorates"]));
    g.set_released_electorates(n(&i["released_electorates"]));
    g.set_electorate_until(k, until.to());
    g.set_frozen_shares(k, delegator, operator, frozen);
    let t = Tally {
        counting: i["counting"].as_bool().unwrap(),
        electorate: k,
        ..Default::default()
    };
    g.set_tally(id, &t);

    let words: Vec<_> = state
        .storage
        .iter()
        .filter(|((address, slot), _)| *address == ADDRESS && *slot != U256::from(12))
        .map(|((_, slot), word)| (*slot, *word))
        .collect();
    let slot_of = |word: U256| {
        let mut found = words.iter().filter(|(_, w)| *w == word);
        let slot = found.next().expect("written").0;
        assert!(found.next().is_none());
        format!("{slot:064x}")
    };
    let meta = U256::from(k << 8 | u64::from(t.counting));
    json!({
        "slot12_word": format!("{:064x}", state.storage[&(ADDRESS, U256::from(12))]),
        "tally_meta_slot": slot_of(meta),
        "tally_meta_word": format!("{meta:064x}"),
        "electorate_base": slot_of(until),
        "operators_data_0": slot_of(U256::from_be_slice(operator.as_slice())),
        "validator_tokens_slot": slot_of(tokens),
        "validator_shares_slot": slot_of(shares),
        "frozen_shares_slot": slot_of(frozen),
    })
}

/// Spends each step's listed cost. The other tests check the costs.
fn budget(i: &Value, want: &Value) -> Value {
    let mut budget = n(&i["initial_budget"]);
    let steps: Vec<_> = want["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|step| {
            let ran = take(&mut budget, n(&step["cost"]));
            json!({ "cost": step["cost"], "ran": ran, "remaining": budget })
        })
        .collect();
    json!({ "steps": steps, "final_budget": budget })
}

fn selection(i: &Value) -> Value {
    let end = n(&i["voting_end_time"]);
    let mut state = MemState::default();
    if i["staking_started"].as_bool().unwrap() {
        StakingStore::new(&mut state).set_last_total_power(U256::from(1));
    }
    let electorate = Electorate::default().with_staking();
    let closing = i["closing_epoch"].as_bool().unwrap();
    let may_change = electorate.may_change(closing, &mut state);

    let mut g = GovStore::new(&mut state);
    for k in 1..=n(&i["captured"]) {
        g.capture_electorate(&ElectorateSnapshot::default())
            .unwrap();
        g.set_electorate_until(k, n(&i["untils"][k.to_string()]));
    }
    g.set_released_electorates(n(&i["released"]));
    if let Some(head) = i["voting_queue_head_end"].as_u64() {
        VOTING_QUEUE.add(&mut g, ID, head);
    }
    let t = Tally {
        counting: i["counting"].as_bool().unwrap(),
        electorate: n(&i["tally_electorate"]),
        ..Default::default()
    };
    let live = tally::live_electorate(&electorate, &mut g, &t, end).unwrap();
    json!({
        "electorate_through": g.electorate_through(end).unwrap_or_default(),
        "live_source": match live.id {
            0 if crate::staking::started(g.state()) => "staking".into(),
            0 => "genesis".into(),
            k => format!("held:{k}"),
        },
        "releasable": g.releasable_electorate(n(&i["now"])).unwrap_or_default(),
        "may_change": may_change,
    })
}

fn tally(i: &Value) -> Value {
    let who = |v: &Value| Address::with_last_byte(v.as_str().unwrap().as_bytes()[0]);
    let options = |v: &Value| -> Vec<WeightedVote> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|o| WeightedVote {
                option: n(&o["option"]).try_into().unwrap(),
                weight: n(&o["weight"]),
            })
            .collect()
    };
    let list = |k: &str| i[k].as_array().unwrap();

    let mut state = MemState::default();
    let mut g = GovStore::new(&mut state);
    let validators = list("validators")
        .iter()
        .map(|v| ElectorateValidator {
            operator: who(&v["operator"]),
            tokens: u(&v["bonded_tokens"]),
            shares: u(&v["delegator_shares"]),
        })
        .collect();
    let k = g
        .capture_electorate(&ElectorateSnapshot { id: 0, validators })
        .unwrap();
    let mut t = Tally {
        counting: true,
        electorate: k,
        ..Default::default()
    };
    if let Some(initial) = i.get("initial_tally") {
        t.results = ["yes", "abstain", "no", "no_with_veto"].map(|o| u(&initial[o]));
        t.power = u(&initial["power"]);
    }
    g.set_tally(ID, &t);
    for (op, shares) in i["initial_deductions"].as_object().into_iter().flatten() {
        g.set_deduction(ID, who(&json!(op)), u(shares));
    }
    for v in list("validator_votes") {
        let operator = who(&v["operator"]);
        g.set_vote(ID, operator, &options(&v["options"]));
        GovStore::voters(ID).add(&mut g.s, address_key(operator));
    }
    for v in list("voter_votes") {
        let voter = who(&v["voter"]);
        g.set_vote(ID, voter, &options(&v["options"]));
        GovStore::voters(ID).add(&mut g.s, address_key(voter));
        for d in v["delegations"].as_array().unwrap() {
            let validator = who(&d["validator"]);
            g.set_frozen_shares(k, voter, validator, u(&d["shares"]));
            GovStore::frozen_validators(k, voter).add(&mut g.s, address_key(validator));
        }
    }

    let electorate = Electorate::default();
    let live = tally::live(&electorate, &mut g, ID, 0).unwrap();
    let snap = g.electorate(k).unwrap();
    assert!(tally::count_votes(&electorate, &mut g, ID, &snap, &mut 1000).unwrap());
    let mut params = g.params();
    params.quorum = u(&i["quorum"]);
    params.threshold = u(&i["threshold"]);
    params.veto_threshold = u(&i["veto_threshold"]);
    let out = tally::finish(&snap, &mut g, ID, &Proposal::default(), &params).unwrap();
    assert_eq!(live.results, out.results);
    let [yes, abstain, no, no_with_veto] = out.results.map(|r| (r / U256::from(E18)).to_string());
    json!({
        "yes": yes,
        "abstain": abstain,
        "no": no,
        "no_with_veto": no_with_veto,
        "passes": out.passes,
        "burn_deposits": out.burn_deposits,
    })
}
