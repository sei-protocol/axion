//! The authentication exchange that follows a SecretConnection: each node
//! signs the session challenge with its node key and may claim to be a Giga
//! committee member.

use std::io::{Error, ErrorKind, Result};

use prost::Message;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::ed25519;
use crate::hot;
use crate::secret::{put_uvarint, Challenge, SecretConnection};

const MAX_SIZE: u64 = 1 << 20;
const MAX_PEX_ADDRS: usize = 100;
const MAX_ADDR_BYTES: usize = 1024;
const MAX_ID_BYTES: usize = 128;
const MAX_SIP9_PREFIX_BYTES: usize = 3;
const VALIDATOR_TAG: &[u8] = b"SEI_GIGA_VALIDATOR_HANDSHAKE_V1";
const SIP9_NODE_PREFIX: &[u8] = b"SEI_GIGA_NODE_HANDSHAKE_V2";
const SIP9_VALIDATOR_CONTEXT: &[u8] = b"SEI_GIGA_VALIDATOR_HANDSHAKE_V2";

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
    msg.validator_auth_sig = Some(hot::sign_tagged(validator.seed, VALIDATOR_TAG, &signed));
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
            let signed = claim_sign_bytes(challenge, &node_key, self_addr, &evm_rpc);
            if !hot::verify_tagged(&key, VALIDATOR_TAG, &signed, &sig) {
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

/// Endpoint role in a SIP-9 TLS session-proof handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Client = 0,
    Server = 1,
}

impl Role {
    fn peer(self) -> Self {
        match self {
            Self::Client => Self::Server,
            Self::Server => Self::Client,
        }
    }
}

/// Local parameters for a SIP-9 TLS session-proof handshake.
pub struct Sip9Params<'a> {
    pub role: Role,
    pub network_id: &'a [u8],
    pub epoch: u64,
    pub plane: crate::tls::Plane,
    pub client_spki: &'a [u8],
    pub server_spki: &'a [u8],
    pub node_seed: &'a [u8; 32],
    pub self_addr: Option<&'a str>,
    pub validator: Option<Validator<'a>>,
    pub pex_addrs: &'a [String],
}

/// What a peer proved and advertised during a SIP-9 TLS handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sip9Peer {
    pub network_id: Vec<u8>,
    pub epoch: u64,
    pub node_key: [u8; 32],
    pub self_addr: Option<String>,
    pub evm_rpc: Option<String>,
    pub validator_id: Option<[u8; 32]>,
    pub pex_addrs: Vec<String>,
}

impl Sip9Peer {
    /// Checks exact equality of the SIP-9 §4 peer identity
    /// `(network_id, node_key, validator_id)` across Control/Bulk/Sync planes.
    /// `epoch` is intentionally excluded so a peer crossing an epoch boundary
    /// between Control and auxiliary handshakes does not fail pairing.
    pub fn same_identity(&self, other: &Self) -> bool {
        self.network_id == other.network_id
            && self.node_key == other.node_key
            && self.validator_id == other.validator_id
    }

    /// Converts into the transport-neutral [`Peer`] view.
    pub fn to_peer(&self) -> Peer {
        Peer {
            node_key: self.node_key,
            self_addr: self.self_addr.clone(),
            validator: self.validator_id.map(|key| ValidatorClaim {
                key,
                evm_rpc: self.evm_rpc.clone().unwrap_or_default(),
            }),
            pex_addrs: self.pex_addrs.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Sip9Msg {
    network_id: Vec<u8>,
    epoch: u64,
    node_auth_key: [u8; 32],
    node_signature: [u8; 64],
    self_addr: Option<Vec<u8>>,
    evm_rpc: Option<Vec<u8>>,
    validator_id: Option<Vec<u8>>,
    validator_signature: Option<Vec<u8>>,
    pex_addrs: Vec<Vec<u8>>,
}

fn push_lp(out: &mut Vec<u8>, bytes: &[u8]) {
    put_uvarint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn put_tag_varint(out: &mut Vec<u8>, tag: u64, value: u64) {
    put_uvarint(out, tag << 3);
    put_uvarint(out, value);
}

fn put_tag_bytes(out: &mut Vec<u8>, tag: u64, bytes: &[u8]) {
    put_uvarint(out, (tag << 3) | 2);
    push_lp(out, bytes);
}

/// Encodes `msg` in strict SIP-9 §3 wire order: increasing tags 1..=10,
/// minimal varints, explicit `epoch` even when zero, omitting empty optionals.
fn encode_sip9(msg: &Sip9Msg) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    put_tag_varint(&mut out, 1, 1);
    put_tag_bytes(&mut out, 2, &msg.network_id);
    put_tag_varint(&mut out, 3, msg.epoch);
    put_tag_bytes(&mut out, 4, &msg.node_auth_key);
    put_tag_bytes(&mut out, 5, &msg.node_signature);
    if let Some(addr) = &msg.self_addr {
        if !addr.is_empty() {
            put_tag_bytes(&mut out, 6, addr);
        }
    }
    if let Some(rpc) = &msg.evm_rpc {
        if !rpc.is_empty() {
            put_tag_bytes(&mut out, 7, rpc);
        }
    }
    if let (Some(id), Some(sig)) = (&msg.validator_id, &msg.validator_signature) {
        put_tag_bytes(&mut out, 8, id);
        put_tag_bytes(&mut out, 9, sig);
    }
    for pex in &msg.pex_addrs {
        put_tag_bytes(&mut out, 10, pex);
    }
    out
}

/// Decodes a minimal unsigned base-128 varint from `buf`, advancing it.
fn take_minimal_uvarint(buf: &mut &[u8]) -> Result<u64> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for i in 0..10 {
        let Some((&byte, rest)) = buf.split_first() else {
            return Err(invalid("truncated varint"));
        };
        *buf = rest;
        if i == 9 && byte > 1 {
            return Err(invalid("varint overflow"));
        }
        if byte < 0x80 {
            if i > 0 && byte == 0 {
                return Err(invalid("non-minimal varint"));
            }
            return Ok(value | (u64::from(byte) << shift));
        }
        value |= u64::from(byte & 0x7f) << shift;
        shift += 7;
    }
    Err(invalid("varint overflow"))
}

fn take_len_delimited<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8]> {
    let len =
        usize::try_from(take_minimal_uvarint(buf)?).map_err(|_| invalid("length overflow"))?;
    if buf.len() < len {
        return Err(invalid("truncated length-delimited field"));
    }
    let (head, tail) = buf.split_at(len);
    *buf = tail;
    Ok(head)
}

/// Strictly decodes a SIP-9 §3 `HandshakeMsg` payload.
fn decode_sip9(mut buf: &[u8]) -> Result<Sip9Msg> {
    let mut last_tag = 0u64;
    let mut seen_giga = false;
    let mut network_id: Option<Vec<u8>> = None;
    let mut epoch: Option<u64> = None;
    let mut node_auth_key: Option<[u8; 32]> = None;
    let mut node_signature: Option<[u8; 64]> = None;
    let mut self_addr: Option<Vec<u8>> = None;
    let mut evm_rpc: Option<Vec<u8>> = None;
    let mut validator_id: Option<Vec<u8>> = None;
    let mut validator_signature: Option<Vec<u8>> = None;
    let mut pex_addrs: Vec<Vec<u8>> = Vec::new();

    while !buf.is_empty() {
        let key = take_minimal_uvarint(&mut buf)?;
        let tag = key >> 3;
        let wire_type = key & 0x07;
        if tag == 0 || tag > 10 {
            return Err(invalid(format!("unknown handshake tag {tag}")));
        }
        if tag < last_tag || (tag == last_tag && tag != 10) {
            return Err(invalid(format!(
                "out-of-order or duplicate handshake tag {tag}"
            )));
        }
        last_tag = tag;

        match tag {
            1 => {
                if wire_type != 0 {
                    return Err(invalid("wrong wire type for sei_giga_connection"));
                }
                let v = take_minimal_uvarint(&mut buf)?;
                if v != 1 {
                    return Err(invalid("sei_giga_connection must be 1"));
                }
                seen_giga = true;
            }
            2 => {
                if wire_type != 2 {
                    return Err(invalid("wrong wire type for network_id"));
                }
                let b = take_len_delimited(&mut buf)?;
                if b.is_empty() || b.len() > MAX_ID_BYTES {
                    return Err(invalid("network_id length out of range"));
                }
                network_id = Some(b.to_vec());
            }
            3 => {
                if wire_type != 0 {
                    return Err(invalid("wrong wire type for epoch"));
                }
                epoch = Some(take_minimal_uvarint(&mut buf)?);
            }
            4 => {
                if wire_type != 2 {
                    return Err(invalid("wrong wire type for node_auth_key"));
                }
                let b = take_len_delimited(&mut buf)?;
                let key: [u8; 32] = b
                    .try_into()
                    .map_err(|_| invalid("node_auth_key is not 32 bytes"))?;
                node_auth_key = Some(key);
            }
            5 => {
                if wire_type != 2 {
                    return Err(invalid("wrong wire type for node_signature"));
                }
                let b = take_len_delimited(&mut buf)?;
                let sig: [u8; 64] = b
                    .try_into()
                    .map_err(|_| invalid("node_signature is not 64 bytes"))?;
                node_signature = Some(sig);
            }
            6 => {
                if wire_type != 2 {
                    return Err(invalid("wrong wire type for self_addr"));
                }
                let b = take_len_delimited(&mut buf)?;
                if b.is_empty() || b.len() > MAX_ADDR_BYTES {
                    return Err(invalid("self_addr length out of range"));
                }
                self_addr = Some(b.to_vec());
            }
            7 => {
                if wire_type != 2 {
                    return Err(invalid("wrong wire type for evm_rpc"));
                }
                let b = take_len_delimited(&mut buf)?;
                if b.is_empty() || b.len() > MAX_ADDR_BYTES {
                    return Err(invalid("evm_rpc length out of range"));
                }
                evm_rpc = Some(b.to_vec());
            }
            8 => {
                if wire_type != 2 {
                    return Err(invalid("wrong wire type for validator_id"));
                }
                let b = take_len_delimited(&mut buf)?;
                if b.is_empty() || b.len() > MAX_ID_BYTES {
                    return Err(invalid("validator_id length out of range"));
                }
                validator_id = Some(b.to_vec());
            }
            9 => {
                if wire_type != 2 {
                    return Err(invalid("wrong wire type for validator_signature"));
                }
                let b = take_len_delimited(&mut buf)?;
                if b.is_empty() {
                    return Err(invalid("empty validator_signature"));
                }
                validator_signature = Some(b.to_vec());
            }
            10 => {
                if wire_type != 2 {
                    return Err(invalid("wrong wire type for pex_addrs"));
                }
                if pex_addrs.len() >= MAX_PEX_ADDRS {
                    return Err(invalid("too many pex_addrs"));
                }
                let b = take_len_delimited(&mut buf)?;
                if b.is_empty() || b.len() > MAX_ADDR_BYTES {
                    return Err(invalid("pex_addr length out of range"));
                }
                pex_addrs.push(b.to_vec());
            }
            _ => unreachable!(),
        }
    }

    if !seen_giga {
        return Err(invalid("missing sei_giga_connection"));
    }
    if validator_id.is_some() != validator_signature.is_some() {
        return Err(invalid(
            "validator_id and validator_signature must appear together",
        ));
    }

    Ok(Sip9Msg {
        network_id: network_id.ok_or_else(|| invalid("missing network_id"))?,
        epoch: epoch.ok_or_else(|| invalid("missing epoch"))?,
        node_auth_key: node_auth_key.ok_or_else(|| invalid("missing node_auth_key"))?,
        node_signature: node_signature.ok_or_else(|| invalid("missing node_signature"))?,
        self_addr,
        evm_rpc,
        validator_id,
        validator_signature,
        pex_addrs,
    })
}

/// Constructs the SIP-9 §4 transcript `B` for `role`.
#[allow(clippy::too_many_arguments)]
fn sip9_transcript(
    role: Role,
    network_id: &[u8],
    epoch: u64,
    alpn: &[u8],
    challenge: &Challenge,
    client_spki: &[u8],
    server_spki: &[u8],
    node_auth_key: &[u8; 32],
    validator_id: &[u8],
    self_addr: &[u8],
    evm_rpc: &[u8],
) -> Vec<u8> {
    let mut b = Vec::with_capacity(
        1 + 8
            + 32
            + 32
            + network_id.len()
            + alpn.len()
            + client_spki.len()
            + server_spki.len()
            + validator_id.len()
            + self_addr.len()
            + evm_rpc.len()
            + 32,
    );
    b.push(role as u8);
    push_lp(&mut b, network_id);
    b.extend_from_slice(&epoch.to_be_bytes());
    push_lp(&mut b, alpn);
    b.extend_from_slice(challenge);
    push_lp(&mut b, client_spki);
    push_lp(&mut b, server_spki);
    b.extend_from_slice(node_auth_key);
    push_lp(&mut b, validator_id);
    push_lp(&mut b, self_addr);
    push_lp(&mut b, evm_rpc);
    b
}

fn sip9_node_sign_input(transcript: &[u8]) -> Vec<u8> {
    let mut input = Vec::with_capacity(SIP9_NODE_PREFIX.len() + transcript.len());
    input.extend_from_slice(SIP9_NODE_PREFIX);
    input.extend_from_slice(transcript);
    input
}

/// Reads a SIP-9 §3 length-prefixed frame: at most 3 prefix bytes, minimal
/// varint, payload 1..=1_048_576 bytes checked before allocation.
async fn read_sip9_frame<R: AsyncRead + Unpin>(
    reader: &mut crate::secret::Reader<R>,
) -> Result<Vec<u8>> {
    let mut size = 0u64;
    let mut shift = 0u32;
    for i in 0..MAX_SIP9_PREFIX_BYTES {
        let mut byte = [0u8; 1];
        reader.read_exact(&mut byte).await?;
        let b = byte[0];
        if b < 0x80 {
            if i > 0 && b == 0 {
                return Err(invalid("non-minimal frame length varint"));
            }
            size |= u64::from(b) << shift;
            if size == 0 || size > MAX_SIZE {
                return Err(invalid(format!("handshake size {size} out of range")));
            }
            let mut msg = vec![0u8; size as usize];
            reader.read_exact(&mut msg).await?;
            return Ok(msg);
        }
        size |= u64::from(b & 0x7f) << shift;
        shift += 7;
    }
    Err(invalid("handshake length prefix exceeds 3 bytes"))
}

async fn write_sip9_frame<W: AsyncWrite + Unpin>(
    writer: &mut crate::secret::Writer<W>,
    payload: &[u8],
) -> Result<()> {
    if payload.is_empty() || payload.len() as u64 > MAX_SIZE {
        return Err(invalid("handshake payload size out of range"));
    }
    let mut prefix = Vec::with_capacity(MAX_SIP9_PREFIX_BYTES);
    put_uvarint(&mut prefix, payload.len() as u64);
    writer.write(&prefix).await?;
    writer.write(payload).await?;
    writer.flush().await
}

fn build_sip9_msg(challenge: &Challenge, params: &Sip9Params<'_>) -> Result<Sip9Msg> {
    if params.network_id.is_empty() || params.network_id.len() > MAX_ID_BYTES {
        return Err(invalid("local network_id length out of range"));
    }
    let node_auth_key = ed25519::public(params.node_seed);
    let self_addr = params
        .self_addr
        .filter(|s| !s.is_empty())
        .map(|s| s.as_bytes().to_vec());
    if let Some(a) = &self_addr {
        if a.len() > MAX_ADDR_BYTES {
            return Err(invalid("local self_addr exceeds 1024 bytes"));
        }
    }
    let evm_rpc = params
        .validator
        .as_ref()
        .map(|v| v.evm_rpc)
        .filter(|s| !s.is_empty())
        .map(|s| s.as_bytes().to_vec());
    if let Some(r) = &evm_rpc {
        if r.len() > MAX_ADDR_BYTES {
            return Err(invalid("local evm_rpc exceeds 1024 bytes"));
        }
    }
    let validator_id = params
        .validator
        .as_ref()
        .map(|v| ed25519::public(v.seed).to_vec());

    let transcript = sip9_transcript(
        params.role,
        params.network_id,
        params.epoch,
        params.plane.alpn(),
        challenge,
        params.client_spki,
        params.server_spki,
        &node_auth_key,
        validator_id.as_deref().unwrap_or(&[]),
        self_addr.as_deref().unwrap_or(&[]),
        evm_rpc.as_deref().unwrap_or(&[]),
    );
    let node_input = sip9_node_sign_input(&transcript);
    let node_signature = ed25519::sign(params.node_seed, None, &node_input);
    let validator_signature = params
        .validator
        .as_ref()
        .map(|v| hot::sign_context(u64::MAX, v.seed, SIP9_VALIDATOR_CONTEXT, &transcript));

    let mut pex_addrs = Vec::with_capacity(params.pex_addrs.len().min(MAX_PEX_ADDRS));
    for addr in params.pex_addrs.iter().take(MAX_PEX_ADDRS) {
        let b = addr.as_bytes();
        if !b.is_empty() && b.len() <= MAX_ADDR_BYTES {
            pex_addrs.push(b.to_vec());
        }
    }

    Ok(Sip9Msg {
        network_id: params.network_id.to_vec(),
        epoch: params.epoch,
        node_auth_key,
        node_signature,
        self_addr,
        evm_rpc,
        validator_id,
        validator_signature,
        pex_addrs,
    })
}

fn verify_sip9(challenge: &Challenge, params: &Sip9Params<'_>, raw: &[u8]) -> Result<Sip9Peer> {
    if params.client_spki == params.server_spki {
        return Err(invalid("self-connection: peer presented local TLS SPKI"));
    }
    let msg = decode_sip9(raw)?;
    if msg.network_id != params.network_id {
        return Err(invalid("network_id mismatch"));
    }
    let local_node_key = ed25519::public(params.node_seed);
    if msg.node_auth_key == local_node_key {
        return Err(invalid(
            "self-connection: peer presented local node_auth_key",
        ));
    }

    let transcript = sip9_transcript(
        params.role.peer(),
        &msg.network_id,
        msg.epoch,
        params.plane.alpn(),
        challenge,
        params.client_spki,
        params.server_spki,
        &msg.node_auth_key,
        msg.validator_id.as_deref().unwrap_or(&[]),
        msg.self_addr.as_deref().unwrap_or(&[]),
        msg.evm_rpc.as_deref().unwrap_or(&[]),
    );
    let node_input = sip9_node_sign_input(&transcript);
    if !ed25519::verify(&msg.node_auth_key, None, &node_input, &msg.node_signature) {
        return Err(invalid("bad SIP-9 node_signature"));
    }

    let validator_id = match (msg.validator_id, msg.validator_signature) {
        (None, None) => None,
        (Some(id_bytes), Some(sig)) => {
            let key: [u8; 32] = id_bytes
                .try_into()
                .map_err(|_| invalid("validator_id is not a 32-byte validator key"))?;
            if let Some(local_v) = &params.validator {
                if key == ed25519::public(local_v.seed) {
                    return Err(invalid("self-connection: peer claimed local validator_id"));
                }
            }
            if sig.len() != hot::signature_len(u64::MAX) {
                return Err(invalid("validator_signature length mismatch"));
            }
            if !hot::verify_context(u64::MAX, &key, SIP9_VALIDATOR_CONTEXT, &transcript, &sig) {
                return Err(invalid("bad SIP-9 validator_signature"));
            }
            Some(key)
        }
        _ => unreachable!("decode_sip9 enforces all-or-nothing validator fields"),
    };

    let self_addr = msg
        .self_addr
        .map(|b| String::from_utf8(b).map_err(|_| invalid("self_addr is not UTF-8")))
        .transpose()?;
    let evm_rpc = msg
        .evm_rpc
        .map(|b| String::from_utf8(b).map_err(|_| invalid("evm_rpc is not UTF-8")))
        .transpose()?;
    let pex_addrs = msg
        .pex_addrs
        .into_iter()
        .map(|b| String::from_utf8(b).map_err(|_| invalid("pex_addr is not UTF-8")))
        .collect::<Result<Vec<_>>>()?;

    Ok(Sip9Peer {
        network_id: msg.network_id,
        epoch: msg.epoch,
        node_key: msg.node_auth_key,
        self_addr,
        evm_rpc,
        validator_id,
        pex_addrs,
    })
}

/// Runs the SIP-9 §3/§4 client-first identity and session-proof handshake over
/// an established TLS connection.
pub async fn handshake_tls<S: AsyncRead + AsyncWrite + Unpin>(
    mut conn: SecretConnection<S>,
    params: &Sip9Params<'_>,
) -> Result<(SecretConnection<S>, Sip9Peer)> {
    match params.role {
        Role::Client => {
            let local = encode_sip9(&build_sip9_msg(&conn.challenge, params)?);
            write_sip9_frame(&mut conn.writer, &local).await?;
            let remote_raw = read_sip9_frame(&mut conn.reader).await?;
            let peer = verify_sip9(&conn.challenge, params, &remote_raw)?;
            Ok((conn, peer))
        }
        Role::Server => {
            let remote_raw = read_sip9_frame(&mut conn.reader).await?;
            let peer = verify_sip9(&conn.challenge, params, &remote_raw)?;
            let local = encode_sip9(&build_sip9_msg(&conn.challenge, params)?);
            write_sip9_frame(&mut conn.writer, &local).await?;
            Ok((conn, peer))
        }
    }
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

    #[tokio::test]
    async fn sip9_client_first_handshake_and_validator_proof() {
        let client_spki = b"client-spki-bytes";
        let server_spki = b"server-spki-bytes";
        let (a, b) = tokio::io::duplex(4096);
        let challenge = [7u8; 32];
        let c_conn = SecretConnection::sealed_below(a, challenge);
        let s_conn = SecretConnection::sealed_below(b, challenge);

        let c_params = Sip9Params {
            role: Role::Client,
            network_id: b"pacific-1",
            epoch: 0,
            plane: crate::tls::Plane::Control,
            client_spki,
            server_spki,
            node_seed: &[1; 32],
            self_addr: None,
            validator: None,
            pex_addrs: &[],
        };
        let s_params = Sip9Params {
            role: Role::Server,
            network_id: b"pacific-1",
            epoch: 0,
            plane: crate::tls::Plane::Control,
            client_spki,
            server_spki,
            node_seed: &[2; 32],
            self_addr: Some("v0:26656"),
            validator: Some(Validator {
                seed: &[3; 32],
                evm_rpc: "http://v0:8545",
            }),
            pex_addrs: &["v1:26656".to_owned()],
        };
        let (c_res, s_res) = tokio::join!(
            handshake_tls(c_conn, &c_params),
            handshake_tls(s_conn, &s_params)
        );
        let (_, c_saw) = c_res.unwrap();
        let (_, s_saw) = s_res.unwrap();
        assert_eq!(c_saw.network_id, b"pacific-1");
        assert_eq!(c_saw.epoch, 0);
        assert_eq!(c_saw.node_key, ed25519::public(&[2; 32]));
        assert_eq!(c_saw.validator_id, Some(ed25519::public(&[3; 32])));
        assert_eq!(c_saw.evm_rpc.as_deref(), Some("http://v0:8545"));
        assert_eq!(c_saw.pex_addrs, vec!["v1:26656"]);
        assert_eq!(s_saw.node_key, ed25519::public(&[1; 32]));
        assert!(s_saw.validator_id.is_none());
    }

    #[test]
    fn sip9_strict_decoder_rejects_malformed_wire_inputs() {
        let base = Sip9Msg {
            network_id: b"sei-test".to_vec(),
            epoch: 0,
            node_auth_key: [1; 32],
            node_signature: [2; 64],
            self_addr: Some(b"127.0.0.1:26656".to_vec()),
            evm_rpc: None,
            validator_id: None,
            validator_signature: None,
            pex_addrs: vec![b"10.0.0.1:26656".to_vec()],
        };
        let encoded = encode_sip9(&base);
        assert_eq!(decode_sip9(&encoded).unwrap(), base);

        // Unknown tag 11 appended.
        let mut unknown = encoded.clone();
        put_tag_varint(&mut unknown, 11, 1);
        assert!(decode_sip9(&unknown).is_err());

        // Out-of-order tag (tag 6 after tag 10).
        let mut out_of_order = encoded.clone();
        put_tag_bytes(&mut out_of_order, 6, b"dup");
        assert!(decode_sip9(&out_of_order).is_err());

        // Non-minimal varint for tag 1 (0x08 0x81 0x00 instead of 0x08 0x01).
        let mut non_minimal = vec![0x08, 0x81, 0x00];
        non_minimal.extend_from_slice(&encoded[2..]);
        assert!(decode_sip9(&non_minimal).is_err());

        // Missing epoch (tag 3).
        let mut no_epoch = Vec::new();
        put_tag_varint(&mut no_epoch, 1, 1);
        put_tag_bytes(&mut no_epoch, 2, b"sei-test");
        put_tag_bytes(&mut no_epoch, 4, &[1; 32]);
        put_tag_bytes(&mut no_epoch, 5, &[2; 64]);
        assert!(decode_sip9(&no_epoch).is_err());

        // Empty optional self_addr (tag 6) must be omitted.
        let mut empty_opt = Vec::new();
        put_tag_varint(&mut empty_opt, 1, 1);
        put_tag_bytes(&mut empty_opt, 2, b"sei-test");
        put_tag_varint(&mut empty_opt, 3, 0);
        put_tag_bytes(&mut empty_opt, 4, &[1; 32]);
        put_tag_bytes(&mut empty_opt, 5, &[2; 64]);
        put_tag_bytes(&mut empty_opt, 6, b"");
        assert!(decode_sip9(&empty_opt).is_err());

        // validator_id without validator_signature.
        let mut half_val = Vec::new();
        put_tag_varint(&mut half_val, 1, 1);
        put_tag_bytes(&mut half_val, 2, b"sei-test");
        put_tag_varint(&mut half_val, 3, 0);
        put_tag_bytes(&mut half_val, 4, &[1; 32]);
        put_tag_bytes(&mut half_val, 5, &[2; 64]);
        put_tag_bytes(&mut half_val, 8, &[3; 32]);
        assert!(decode_sip9(&half_val).is_err());

        // self_addr > 1024 bytes.
        let mut big_addr = Vec::new();
        put_tag_varint(&mut big_addr, 1, 1);
        put_tag_bytes(&mut big_addr, 2, b"sei-test");
        put_tag_varint(&mut big_addr, 3, 0);
        put_tag_bytes(&mut big_addr, 4, &[1; 32]);
        put_tag_bytes(&mut big_addr, 5, &[2; 64]);
        put_tag_bytes(&mut big_addr, 6, &vec![b'a'; MAX_ADDR_BYTES + 1]);
        assert!(decode_sip9(&big_addr).is_err());
    }

    #[tokio::test]
    async fn sip9_frame_rejects_4_byte_prefix_and_zero_length() {
        // 4-byte varint prefix (continuation bit set on first 3 bytes).
        let (mut w, r) = tokio::io::duplex(64);
        let mut conn = SecretConnection::sealed_below(r, [0; 32]);
        tokio::io::AsyncWriteExt::write_all(&mut w, &[0x80, 0x80, 0x80, 0x01])
            .await
            .unwrap();
        assert!(read_sip9_frame(&mut conn.reader).await.is_err());

        // Zero-length frame.
        let (mut w, r) = tokio::io::duplex(64);
        let mut conn = SecretConnection::sealed_below(r, [0; 32]);
        tokio::io::AsyncWriteExt::write_all(&mut w, &[0x00])
            .await
            .unwrap();
        assert!(read_sip9_frame(&mut conn.reader).await.is_err());
    }

    #[tokio::test]
    async fn sip9_allows_peer_from_different_epoch_to_connect() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let challenge = [0x42u8; 32];
        let c_spki = b"client-spki-epoch";
        let s_spki = b"server-spki-epoch";
        let c_seed = [1u8; 32];
        let s_seed = [2u8; 32];
        let v_seed = [3u8; 32];
        let c_conn = SecretConnection::sealed_below(a, challenge);
        let s_conn = SecretConnection::sealed_below(b, challenge);

        // Follower still in epoch 0 dials validator already in epoch 2 (e.g. catch-up / fresh sync).
        let c_params = Sip9Params {
            role: Role::Client,
            network_id: b"sei-pacific-1",
            epoch: 0,
            plane: crate::tls::Plane::Sync,
            client_spki: c_spki,
            server_spki: s_spki,
            node_seed: &c_seed,
            self_addr: None,
            validator: None,
            pex_addrs: &[],
        };
        let s_params = Sip9Params {
            role: Role::Server,
            network_id: b"sei-pacific-1",
            epoch: 2,
            plane: crate::tls::Plane::Sync,
            client_spki: c_spki,
            server_spki: s_spki,
            node_seed: &s_seed,
            self_addr: None,
            validator: Some(Validator {
                seed: &v_seed,
                evm_rpc: "",
            }),
            pex_addrs: &[],
        };
        let (c_res, s_res) = tokio::join!(
            handshake_tls(c_conn, &c_params),
            handshake_tls(s_conn, &s_params),
        );
        let (_, c_saw) = c_res.expect("behind follower should connect to ahead validator");
        let (_, s_saw) = s_res.expect("ahead validator should accept behind follower");
        assert_eq!(c_saw.epoch, 2);
        assert_eq!(c_saw.validator_id, Some(ed25519::public(&v_seed)));
        assert_eq!(s_saw.epoch, 0);
        assert_eq!(s_saw.validator_id, None);
    }
}
