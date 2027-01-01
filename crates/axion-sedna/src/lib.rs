//! Sedna verifiable coded transaction dissemination for Autobahn lanes
//! (arXiv:2512.17045v2).
#![doc = include_str!("../README.md")]

pub mod accumulator;
pub mod bundle;
pub mod codec;
mod microbatch;
pub use microbatch::{
    decode_microbatch, encode_microbatch, has_microbatch_tag, MicrobatchMembers, MAX_MICROBATCH,
};
pub mod gf256;
pub mod planner;
pub mod ratchet;

pub use accumulator::{
    Accumulator, DecodedPayload, FoldedRoad, PreparedRoad, RoadOutcome, MAX_RETAINED_IDS,
    MAX_RETAINED_SYMBOL_BYTES, MAX_ROAD_DECODE_OPS,
};
pub use bundle::{
    build_bundles, build_bundles_from, build_round_bundles_from, commit, compute_tx_id,
    is_sedna_bundle, round_proof_overhead, Bundle, BundleAuth, BundleError, IngressCache, LaneKey,
    PreHeader, PubHeader, SendParams, VerifiedBundle, BUNDLE_HEADER_OVERHEAD, BUNDLE_TYPE_BYTE,
    MAX_DECODE_OVERHEAD, MAX_EXPIRY_WINDOW, MAX_PAYLOAD_LEN, MAX_SYMBOLS_PER_BUNDLE,
    MIN_SYMBOL_LEN, SIGMA_LEN, SYMBOL_META_OVERHEAD,
};
pub use codec::{CodecError, Variant};
pub use planner::{
    early_decode_prob, hypergeom_lt, plan_mds, plan_mds_with_gas, plan_naive, plan_rateless,
    plan_rateless_compact, plan_rateless_first_round, plan_rateless_first_round_with_wire_budget,
    plan_rateless_with_gas, MdsPlan, NaivePlan, RatelessPlan, DEFAULT_EXTRA_WIRE_PERCENT,
    MAX_EXTRA_WIRE_PERCENT,
};
pub use ratchet::{effective_cartel_fraction, ratchet_delay_prob, SenderRatchet};
