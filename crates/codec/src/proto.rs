//! Protobuf message types. The normative field tables are in the `specs` repository
//! (`encoding/README.md`); `proto/` in this repository mirrors them for code generation.

/// Transaction bodies and access lists (`proto/transaction.proto`).
pub mod transaction {
    include!(concat!(env!("OUT_DIR"), "/sei.evm.transaction.v1.rs"));
}

/// Stored receipts and logs (`proto/receipt.proto`).
pub mod receipt {
    include!(concat!(env!("OUT_DIR"), "/sei.evm.receipt.v1.rs"));
}

/// State change records (`proto/changeset.proto`).
pub mod changeset {
    include!(concat!(env!("OUT_DIR"), "/sei.state.changeset.v1.rs"));
}
