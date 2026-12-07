//! The authentication exchange that follows a SecretConnection: each node
//! signs the session challenge with its node key and may claim to be a Giga
//! committee member.

use std::io::{Error, ErrorKind, Result};

use prost::Message;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::ed25519;
use crate::secret::{put_uvarint, Challenge, SecretConnection};

const MAX_SIZE: u64 = 1 << 20;
const MAX_PEX_ADDRS: usize = 100;
const VALIDATOR_TAG: &[u8] = b"SEI_GIGA_VALIDATOR_HANDSHAKE_V1";

#[derive(Clone, PartialEq, Message)]
struct NodePublicKey {
    #[prost(bytes = "vec", tag = "1")]
    ed25519: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
struct HandshakeMsg {
    #[prost(message, optional, tag = "1")]
    node_auth_key: Option<NodePublicKey>,
    #[prost(bytes = "vec", tag = "2")]
    node_auth_sig: Vec<u8>,
    #[prost(bool, tag = "3")]
    sei_giga_connection: bool,
    #[prost(string, optional, tag = "4")]
    self_addr: Option<String>,
    #[prost(string, repeated, tag = "5")]
    pex_addrs: Vec<String>,
    #[prost(bytes = "vec", optional, tag = "6")]
    validator_auth_key: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "7")]
    validator_auth_sig: Option<Vec<u8>>,
    #[prost(string, optional, tag = "8")]
    evm_rpc: Option<String>,
}

/// What a peer proved and advertised during the handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub node_key: [u8; 32],
    pub self_addr: Option<String>,
    pub validator: Option<ValidatorClaim>,
    pub pex_addrs: Vec<String>,
}

/// A committee member's signed claim of its validator key and EVM RPC URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorClaim {
    pub key: [u8; 32],
    pub evm_rpc: String,
}

/// The node ID of an ed25519 node key: hex of the first 20 bytes of its SHA-256.
pub fn node_id(key: &[u8; 32]) -> String {
    hex(&Sha256::digest(key)[..20])
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn invalid(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Error {
    Error::new(ErrorKind::InvalidData, error)
}

/// Runs a giga handshake as a non-validator node with the 32-byte node key
/// `seed`, and checks the peer's authentication and claims.
pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    io: S,
    seed: &[u8; 32],
    self_addr: Option<&str>,
) -> Result<(SecretConnection<S>, Peer)> {
    handshake_over(SecretConnection::new(io).await?, seed, self_addr).await
}

/// [`handshake`] over a connection already established.
pub async fn handshake_over<S: AsyncRead + AsyncWrite + Unpin>(
    conn: SecretConnection<S>,
    seed: &[u8; 32],
    self_addr: Option<&str>,
) -> Result<(SecretConnection<S>, Peer)> {
    let msg = node_msg(&conn.challenge, seed, self_addr.map(str::to_owned));
    exchange(conn, msg).await
}

/// The secret key of a committee member and the EVM RPC URL it advertises.
pub struct Validator<'a> {
    pub seed: &'a [u8; 32],
    pub evm_rpc: &'a str,
}

/// Runs a giga handshake as the committee member `validator`, reachable at
/// `self_addr`, with the node key `seed`.
pub async fn handshake_as_validator<S: AsyncRead + AsyncWrite + Unpin>(
    io: S,
    seed: &[u8; 32],
    self_addr: &str,
    validator: Validator<'_>,
) -> Result<(SecretConnection<S>, Peer)> {
    handshake_as_validator_over(SecretConnection::new(io).await?, seed, self_addr, validator).await
}

/// [`handshake_as_validator`] over a connection already established.
pub async fn handshake_as_validator_over<S: AsyncRead + AsyncWrite + Unpin>(
    conn: SecretConnection<S>,
    seed: &[u8; 32],
    self_addr: &str,
    validator: Validator<'_>,
) -> Result<(SecretConnection<S>, Peer)> {
    let mut msg = node_msg(&conn.challenge, seed, Some(self_addr.to_owned()));
    let signed = claim_sign_bytes(
        &conn.challenge,
        &ed25519::public(seed),
        self_addr,
        validator.evm_rpc,
    );
    msg.validator_auth_key = Some(ed25519::public(validator.seed).to_vec());
    msg.validator_auth_sig =
        Some(ed25519::sign(validator.seed, Some(VALIDATOR_TAG), &signed).to_vec());
    msg.evm_rpc = Some(validator.evm_rpc.to_owned());
    exchange(conn, msg).await
}

fn node_msg(challenge: &Challenge, seed: &[u8; 32], self_addr: Option<String>) -> HandshakeMsg {
    HandshakeMsg {
        node_auth_key: Some(NodePublicKey {
            ed25519: ed25519::public(seed).to_vec(),
        }),
        node_auth_sig: ed25519::sign(seed, None, challenge).to_vec(),
        sei_giga_connection: true,
        self_addr,
        ..Default::default()
    }
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    mut conn: SecretConnection<S>,
    msg: HandshakeMsg,
) -> Result<(SecretConnection<S>, Peer)> {
    let msg = msg.encode_to_vec();
    let send = async {
        conn.writer.write_sized(&msg).await?;
        conn.writer.flush().await
    };
    let (sent, received) = tokio::join!(send, conn.reader.read_sized(MAX_SIZE));
    sent?;
    let peer = verify(&conn.challenge, &received?)?;
    Ok((conn, peer))
}

fn verify(challenge: &Challenge, raw: &[u8]) -> Result<Peer> {
    let msg = HandshakeMsg::decode(raw).map_err(invalid)?;
    if !msg.sei_giga_connection {
        return Err(invalid("not a sei giga connection"));
    }
    let node_key: [u8; 32] = msg
        .node_auth_key
        .and_then(|k| k.ed25519.try_into().ok())
        .ok_or_else(|| invalid("node_auth_key is not a 32-byte ed25519 key"))?;
    let sig: [u8; 64] = msg
        .node_auth_sig
        .try_into()
        .map_err(|_| invalid("node_auth_sig is not 64 bytes"))?;
    if !ed25519::verify(&node_key, None, challenge, &sig) {
        return Err(invalid("bad node_auth_sig"));
    }
    if let Some(addr) = &msg.self_addr {
        let id = addr
            .strip_prefix("mconn://")
            .unwrap_or(addr)
            .split_once('@')
            .map(|(id, _)| id);
        if id != Some(node_id(&node_key).as_str()) {
            return Err(invalid(format!(
                "self_addr {addr:?} is not for node {}",
                node_id(&node_key)
            )));
        }
    }
    if msg.pex_addrs.len() > MAX_PEX_ADDRS {
        return Err(invalid("too many pex_addrs"));
    }
    let validator = match (msg.validator_auth_key, msg.validator_auth_sig, msg.evm_rpc) {
        (None, None, None) => None,
        (Some(key), Some(sig), Some(evm_rpc)) => {
            let self_addr = msg
                .self_addr
                .as_deref()
                .ok_or_else(|| invalid("validator claim requires self_addr"))?;
            let key: [u8; 32] = key
                .try_into()
                .map_err(|_| invalid("validator_auth_key is not 32 bytes"))?;
            let sig: [u8; 64] = sig
                .try_into()
                .map_err(|_| invalid("validator_auth_sig is not 64 bytes"))?;
            let signed = claim_sign_bytes(challenge, &node_key, self_addr, &evm_rpc);
            if !ed25519::verify(&key, Some(VALIDATOR_TAG), &signed, &sig) {
                return Err(invalid("bad validator_auth_sig"));
            }
            Some(ValidatorClaim { key, evm_rpc })
        }
        _ => {
            return Err(invalid(
                "validator claim needs validator_auth_key, validator_auth_sig and evm_rpc",
            ))
        }
    };
    Ok(Peer {
        node_key,
        self_addr: msg.self_addr,
        validator,
        pex_addrs: msg.pex_addrs,
    })
}

fn claim_sign_bytes(
    challenge: &Challenge,
    node_key: &[u8; 32],
    self_addr: &str,
    evm_rpc: &str,
) -> Vec<u8> {
    let mut b = Vec::with_capacity(84 + self_addr.len() + evm_rpc.len());
    b.extend_from_slice(challenge);
    b.extend_from_slice(node_key);
    for s in [self_addr, evm_rpc] {
        put_uvarint(&mut b, s.len() as u64);
        b.extend_from_slice(s.as_bytes());
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claim(
        challenge: &Challenge,
        node: &[u8; 32],
        validator: &[u8; 32],
        addr: &str,
    ) -> HandshakeMsg {
        let evm = "http://v:8545".to_owned();
        let signed = claim_sign_bytes(challenge, &ed25519::public(node), addr, &evm);
        HandshakeMsg {
            node_auth_key: Some(NodePublicKey {
                ed25519: ed25519::public(node).to_vec(),
            }),
            node_auth_sig: ed25519::sign(node, None, challenge).to_vec(),
            sei_giga_connection: true,
            self_addr: Some(addr.to_owned()),
            validator_auth_key: Some(ed25519::public(validator).to_vec()),
            validator_auth_sig: Some(
                ed25519::sign(validator, Some(VALIDATOR_TAG), &signed).to_vec(),
            ),
            evm_rpc: Some(evm),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn peers_authenticate_each_other() {
        let addr = format!("mconn://{}@h:1", node_id(&ed25519::public(&[2; 32])));
        let (a, b) = tokio::io::duplex(64);
        let (a, b) = tokio::join!(
            handshake(a, &[1; 32], None),
            handshake(b, &[2; 32], Some(&addr))
        );
        let (a, b) = (a.unwrap().1, b.unwrap().1);
        assert_eq!(a.node_key, ed25519::public(&[2; 32]));
        assert_eq!(a.self_addr.as_deref(), Some(addr.as_str()));
        assert_eq!(b.node_key, ed25519::public(&[1; 32]));
        assert!(a.validator.is_none());
    }

    #[test]
    fn refuses_a_connection_not_marked_giga() {
        let challenge = [5; 32];
        let mut msg = node_msg(&challenge, &[1; 32], None);
        msg.sei_giga_connection = false;
        let e = verify(&challenge, &msg.encode_to_vec()).unwrap_err();
        assert_eq!(e.to_string(), "not a sei giga connection");
    }

    #[tokio::test]
    async fn a_validator_proves_its_claim() {
        let addr = format!("mconn://{}@h:1", node_id(&ed25519::public(&[2; 32])));
        let validator = Validator {
            seed: &[3; 32],
            evm_rpc: "http://v:8545",
        };
        let (a, b) = tokio::io::duplex(64);
        let (a, _) = tokio::join!(
            handshake(a, &[1; 32], None),
            handshake_as_validator(b, &[2; 32], &addr, validator)
        );
        let claim = a.unwrap().1.validator.unwrap();
        assert_eq!(claim.key, ed25519::public(&[3; 32]));
        assert_eq!(claim.evm_rpc, "http://v:8545");
    }

    #[test]
    fn checks_validator_claims() {
        let (challenge, node, validator) = ([5; 32], [1; 32], [2; 32]);
        let addr = format!(
            "mconn://{}@validator-10:26656",
            node_id(&ed25519::public(&node))
        );
        let ok = claim(&challenge, &node, &validator, &addr);
        let peer = verify(&challenge, &ok.encode_to_vec()).unwrap();
        assert_eq!(peer.validator.unwrap().key, ed25519::public(&validator));

        let mut wrong_challenge = ok.clone();
        wrong_challenge.node_auth_sig = ed25519::sign(&node, None, &[6; 32]).to_vec();
        let mut partial = ok.clone();
        partial.evm_rpc = None;
        let mut moved_rpc = ok.clone();
        moved_rpc.evm_rpc = Some("http://v:8546".into());
        let mut non_giga = ok.clone();
        non_giga.sei_giga_connection = false;
        let mut no_addr = ok.clone();
        no_addr.self_addr = None;
        let mut other_node = ok.clone();
        other_node.self_addr = Some("mconn://00@validator-10:26656".into());
        let mut pex = ok;
        pex.pex_addrs = vec![String::new(); MAX_PEX_ADDRS + 1];
        for bad in [
            wrong_challenge,
            partial,
            moved_rpc,
            non_giga,
            no_addr,
            other_node,
            pex,
        ] {
            assert!(verify(&challenge, &bad.encode_to_vec()).is_err(), "{bad:?}");
        }
    }
}
