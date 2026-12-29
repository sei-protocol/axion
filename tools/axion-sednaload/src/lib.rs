//! Reusable Sedna client and A/B benchmark load generator.

pub mod client;

pub use client::{LaneEndpoint, RoundPlan, RoundReport, SednaClient, SednaPlanConfig, SendOutcome};
