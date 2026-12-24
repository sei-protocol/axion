//! Wire protocol for talking to Giga nodes on the live network: the
//! Tendermint SecretConnection, the giga handshake, the stream multiplexer
//! and the typed Giga RPCs on top of it.

pub mod addrs;
pub mod autobahn;
pub mod ed25519;
pub mod follow;
pub mod giga;
pub mod handshake;
#[cfg(feature = "pq")]
pub mod hot;
#[cfg(not(feature = "pq"))]
#[path = "classical.rs"]
pub mod hot;
pub mod mux;
pub mod rewards;
pub mod secret;
pub mod serve;
pub mod tcp;
pub mod tls;
pub mod verify;
