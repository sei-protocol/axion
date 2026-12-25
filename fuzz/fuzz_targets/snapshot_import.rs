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
        let seeds: [[u8; 32]; 4] = [[1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32]];
        let members = seeds.iter().map(|seed| Member {
            key: axion_p2p::ed25519::public(seed),
            joined: 0,
            weight: 1,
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
