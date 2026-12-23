#![no_main]

use std::path::Path;
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use axion_pipeline::snapshot;
use axion_pipeline::{Backend, Retention};
use axion_p2p::follow::Epochs;
use axion_p2p::verify::{Committee, Epoch, Member};

const GAS_LIMIT: u64 = 35_000_000;
const COMMITTEE: &[u8] = b"committee";

struct Fixed(Epoch);

impl Epochs for Fixed {
    fn epoch(&self, road: u64) -> Option<Epoch> {
        (self.0.first_road..self.0.next_road)
            .contains(&road)
            .then(|| self.0.clone())
    }
}

fn epochs() -> &'static Fixed {
    static EPOCHS: OnceLock<Fixed> = OnceLock::new();
    EPOCHS.get_or_init(|| {
        let value: serde_json::Value =
            serde_json::from_str(include_str!("../../crates/axion-p2p/testdata/autobahn_golden.json"))
                .unwrap();
        let members = value["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|member| Member {
                key: hex::decode(member["key"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
                joined: member["joined"].as_u64().unwrap(),
                weight: member["weight"].as_u64().unwrap(),
            });
        Fixed(Epoch {
            index: 3,
            first_road: 100,
            next_road: 200,
            committee: Committee::new(members.collect()).unwrap(),
        })
    })
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 16 << 20 {
        return;
    }
    let _ = snapshot::open(
        Backend::Memory,
        Path::new(""),
        Retention::ALL,
        data,
        epochs(),
        snapshot::ChainParams {
            gas_limit: GAS_LIMIT,
            first_road: 1,
            params: Default::default(),
        },
        COMMITTEE,
    );
});
