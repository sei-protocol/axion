//! Protobuf types generated from the canonical sei-chain IDL.

/// `proto/eth/tx.proto` — Ethereum transaction envelopes as carried inside Sei.
pub mod eth {
    include!(concat!(env!("OUT_DIR"), "/seiprotocol.seichain.eth.rs"));
}

/// `proto/evm/receipt.proto` — the receipt record persisted by the EVM-only executor.
pub mod evm {
    include!(concat!(env!("OUT_DIR"), "/seiprotocol.seichain.evm.rs"));
}

/// `sei-db/proto/changeset.proto` — the per-block state changeset.
pub mod seidb {
    include!(concat!(env!("OUT_DIR"), "/iavl.rs"));
}
