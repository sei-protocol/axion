//! The authentication exchange that follows a SecretConnection: each node
//! signs the session challenge with its node key and may claim to be a Giga
//! committee member.

use std::io::{Error, ErrorKind, Result};

use prost::Message;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::autobahn::{msg_hash, MsgKind, NodePublicKey, PublicKey, Signature};
use crate::ed25519;
use crate::follow::Epochs;
use crate::hot;
use crate::secret::{put_uvarint, Challenge, SecretConnection};
use crate::verify::{Epoch, TAG};

const MAX_SIZE: u64 = 1 << 20;
const MAX_PEX_ADDRS: usize = 100;
const MAX_ADDR_BYTES: usize = 1024;
const MAX_ID_BYTES: usize = 128;
const MAX_SIP9_PREFIX_BYTES: usize = 3;
const VALIDATOR_TAG: &[u8] = b"SEI_GIGA_VALIDATOR_HANDSHAKE_V1";
const SIP9_NODE_PREFIX: &[u8] = b"SEI_GIGA_NODE_HANDSHAKE_V2";
const SIP9_VALIDATOR_CONTEXT: &[u8] = b"SEI_GIGA_VALIDATOR_HANDSHAKE_V2";

/// sei-tendermint's `HandshakeV2`.
#[derive(Clone, PartialEq, Message)]
struct HandshakeMsg {
    #[prost(message, optional, tag = "1")]
    node_auth_key: Option<NodePublicKey>,
    #[prost(bytes = "vec", tag = "2")]
    node_auth_sig: Vec<u8>,
    #[prost(string, optional, tag = "4")]
    self_addr: Option<String>,
    #[prost(string, repeated, tag = "5")]
    pex_addrs: Vec<String>,
    #[prost(message, optional, tag = "12")]
    giga: Option<GigaMsg>,
}

#[derive(Clone, PartialEq, Message)]
struct GigaMsg {
    #[prost(message, optional, tag = "1")]
    validator: Option<ValidatorMsg>,
    #[prost(message, optional, tag = "2")]
    expected_node_key: Option<NodePublicKey>,
    #[prost(message, optional, tag = "3")]
    expected_validator: Option<PublicKey>,
    #[prost(uint64, optional, tag = "4")]
    chain_id: Option<u64>,
}

#[derive(Clone, PartialEq, Message)]
struct ValidatorMsg {
    #[prost(message, optional, tag = "1")]
    auth: Option<SignedChallenge>,
    #[prost(string, optional, tag = "2")]
    evm_rpc_url: Option<String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct SignedChallenge {
    #[prost(message, optional, tag = "1")]
    pub msg: Option<ChallengeMsg>,
    #[prost(message, optional, tag = "2")]
    pub sig: Option<Signature>,
}

/// What a validator signs to prove its key to a peer of one session.
#[derive(Clone, PartialEq, Message)]
pub struct ChallengeMsg {
    #[prost(bytes = "vec", optional, tag = "1")]
    pub session_key: Option<Vec<u8>>,
    #[prost(bool, optional, tag = "2")]
    pub is_server: Option<bool>,
    #[prost(uint64, optional, tag = "3")]
    pub chain_id: Option<u64>,
    /// The epoch whose key signs, which only a post-quantum committee names.
    #[prost(uint64, optional, tag = "100")]
    pub epoch_index: Option<u64>,
}

/// The chain a node is on, its side of the session, and the peer a dialer
/// expects to reach.
#[derive(Debug, Clone)]
pub struct Giga {
    chain_id: u64,
    role: Role,
    expected_node_key: Option<[u8; 32]>,
    expected_validator: Option<[u8; 32]>,
    /// Known committees from the current epoch on.
    epochs: Vec<Epoch>,
}

impl Giga {
    /// Dials the node `node_key`, which runs `validator` when that is given.
    pub fn dial(chain_id: u64, node_key: [u8; 32], validator: Option<[u8; 32]>) -> Self {
        Self {
            chain_id,
            role: Role::Client,
            expected_node_key: Some(node_key),
            expected_validator: validator,
            epochs: Vec::new(),
        }
    }

    pub fn accept(chain_id: u64) -> Self {
        Self {
            chain_id,
            role: Role::Server,
            expected_node_key: None,
            expected_validator: None,
            epochs: Vec::new(),
        }
    }

    /// Takes the epochs `epochs` knows from that of `road`, the next road this
    /// node executes. A post-quantum committee's claims are checked in them.
    pub fn with_epochs(mut self, epochs: &(impl Epochs + ?Sized), road: u64) -> Self {
        self.epochs = std::iter::successors(epochs.epoch(road), |e| {
            epochs
                .epoch(e.next_road)
                .filter(|next| next.index > e.index)
        })
        .collect();
        self
    }

    /// The newest epoch in which `validator` is a member.
    fn newest_epoch(&self, validator: &[u8; 32]) -> Option<u64> {
        let member = |e: &&Epoch| e.committee.member(validator).is_some();
        self.epochs.iter().rev().find(member).map(|e| e.index)
    }

    /// A future committee is unknown, but its signing scheme is not.
    fn sync_only(&self, claimed: Option<u64>, validator: &[u8; 32]) -> Result<bool> {
        let index = match (hot::enabled(), claimed) {
            (true, Some(index)) => index,
            (false, None) => return Ok(false),
            _ => return Err(invalid(format!("auth.epoch_index: unexpected {claimed:?}"))),
        };
        if self.epochs.last().is_some_and(|e| index > e.index) {
            if self.role == Role::Client && self.expected_validator.is_none() {
                return Err(invalid("future epoch requires an expected validator"));
            }
            return Ok(true);
        }
        let epoch = self.epochs.iter().find(|e| e.index == index);
        let epoch = epoch.ok_or_else(|| {
            invalid(format!(
                "auth.epoch_index: {index} is not a current or later known epoch"
            ))
        })?;
        if epoch.committee.member(validator).is_none() {
            return Err(invalid(format!(
                "auth.epoch_index: validator is not a member of epoch {index}"
            )));
        }
        Ok(false)
    }

    fn claim(&self, challenge: &Challenge, signer: Role, epoch_index: Option<u64>) -> ChallengeMsg {
        ChallengeMsg {
            session_key: Some(challenge.to_vec()),
            is_server: Some(signer == Role::Server),
            chain_id: Some(self.chain_id),
            epoch_index,
        }
    }
}

/// The signing domain of a validator's claim: a post-quantum committee keeps
/// its own.
fn claim_tag() -> &'static [u8] {
    if hot::enabled() {
        VALIDATOR_TAG
    } else {
        TAG
    }
}

/// What a peer proved and advertised during the handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub node_key: [u8; 32],
    pub self_addr: Option<String>,
    pub validator: Option<ValidatorClaim>,
    pub pex_addrs: Vec<String>,
}

/// A signed validator claim and the advertised EVM RPC URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorClaim {
    pub key: [u8; 32],
    pub evm_rpc: String,
    /// The signer named an epoch beyond our registry. Only a new handshake
    /// can establish membership, even if this key is also a current member.
    pub sync_only: bool,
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
    giga: &Giga,
) -> Result<(SecretConnection<S>, Peer)> {
    exchange(
        SecretConnection::new(io).await?,
        seed,
        self_addr,
        None,
        giga,
    )
    .await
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
    giga: &Giga,
) -> Result<(SecretConnection<S>, Peer)> {
    handshake_as_validator_over(
        SecretConnection::new(io).await?,
        seed,
        self_addr,
        validator,
        giga,
    )
    .await
}

/// [`handshake_as_validator`] over a connection already established.
pub async fn handshake_as_validator_over<S: AsyncRead + AsyncWrite + Unpin>(
    conn: SecretConnection<S>,
    seed: &[u8; 32],
    self_addr: &str,
    validator: Validator<'_>,
    giga: &Giga,
) -> Result<(SecretConnection<S>, Peer)> {
    exchange(conn, seed, Some(self_addr), Some(validator), giga).await
}

fn local_msg(
    challenge: &Challenge,
    seed: &[u8; 32],
    self_addr: Option<&str>,
    validator: Option<&Validator<'_>>,
    giga: &Giga,
) -> HandshakeMsg {
    let validator = validator.and_then(|v| {
        let key = ed25519::public(v.seed);
        // A member of no epoch it knows has no key to claim with.
        let epoch = match hot::enabled() {
            true => Some(giga.newest_epoch(&key)?),
            false => None,
        };
        let claim = giga.claim(challenge, giga.role, epoch);
        let hash = msg_hash(MsgKind::Challenge, &claim);
        Some(ValidatorMsg {
            auth: Some(SignedChallenge {
                msg: Some(claim),
                sig: Some(Signature {
                    key: Some(PublicKey {
                        ed25519: Some(key.to_vec()),
                    }),
                    sig: Some(hot::sign_tagged(
                        epoch.unwrap_or_default(),
                        v.seed,
                        claim_tag(),
                        &hash,
                    )),
                }),
            }),
            evm_rpc_url: Some(v.evm_rpc.to_owned()),
        })
    });
    HandshakeMsg {
        node_auth_key: Some(NodePublicKey {
            ed25519: Some(ed25519::public(seed).to_vec()),
        }),
        node_auth_sig: ed25519::sign(seed, None, challenge).to_vec(),
        self_addr: self_addr.map(str::to_owned),
        pex_addrs: Vec::new(),
        giga: Some(GigaMsg {
            validator,
            expected_node_key: giga.expected_node_key.map(|k| NodePublicKey {
                ed25519: Some(k.to_vec()),
            }),
            expected_validator: giga.expected_validator.map(|k| PublicKey {
                ed25519: Some(k.to_vec()),
            }),
            chain_id: Some(giga.chain_id),
        }),
    }
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    mut conn: SecretConnection<S>,
    seed: &[u8; 32],
    self_addr: Option<&str>,
    validator: Option<Validator<'_>>,
    giga: &Giga,
) -> Result<(SecretConnection<S>, Peer)> {
    let msg = local_msg(&conn.challenge, seed, self_addr, validator.as_ref(), giga).encode_to_vec();
    let send = async {
        conn.writer.write_sized(&msg).await?;
        conn.writer.flush().await
    };
    let (sent, received) = tokio::join!(send, conn.reader.read_sized(MAX_SIZE));
    sent?;
    let local = Local {
        node_key: ed25519::public(seed),
        validator: validator.map(|v| ed25519::public(v.seed)),
        giga,
    };
    let peer = verify(&conn.challenge, &local, &received?)?;
    Ok((conn, peer))
}

/// Who this node is, to check what a peer expects of it.
struct Local<'a> {
    node_key: [u8; 32],
    validator: Option<[u8; 32]>,
    giga: &'a Giga,
}

fn key(bytes: Option<Vec<u8>>, what: &str) -> Result<[u8; 32]> {
    bytes
        .and_then(|k| k.try_into().ok())
        .ok_or_else(|| invalid(format!("{what} is not a 32-byte ed25519 key")))
}

/// Checks a peer's message in sei-tendermint's order: its node key, its
/// address, its chain, the peer it expects, its validator claim, then whether
/// it is the peer this node dialed.
fn verify(challenge: &Challenge, local: &Local<'_>, raw: &[u8]) -> Result<Peer> {
    let msg = HandshakeMsg::decode(raw).map_err(invalid)?;
    let node_key = key(msg.node_auth_key.and_then(|k| k.ed25519), "node_auth_key")?;
    let sig: [u8; 64] = msg
        .node_auth_sig
        .try_into()
        .map_err(|_| invalid("node_auth_sig is not 64 bytes"))?;
    if msg.pex_addrs.len() > MAX_PEX_ADDRS {
        return Err(invalid("too many pex_addrs"));
    }
    let giga = msg
        .giga
        .ok_or_else(|| invalid("not a sei giga connection"))?;
    let chain_id = giga
        .chain_id
        .ok_or_else(|| invalid("giga.chain_id: missing"))?;
    let expected_node_key = giga
        .expected_node_key
        .map(|k| key(k.ed25519, "expected_node_key"))
        .transpose()?;
    let expected_validator = giga
        .expected_validator
        .map(|k| key(k.ed25519, "expected_validator"))
        .transpose()?;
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
    if chain_id != local.giga.chain_id {
        return Err(invalid(format!(
            "giga.chain_id: got {chain_id}, want {}",
            local.giga.chain_id
        )));
    }
    if local.giga.role == Role::Server {
        if expected_node_key != Some(local.node_key) {
            return Err(invalid("peer does not expect this node key"));
        }
        if expected_validator.is_some() && expected_validator != local.validator {
            return Err(invalid("peer expects another validator"));
        }
    }
    let validator = giga
        .validator
        .map(|v| verify_claim(challenge, local.giga, v))
        .transpose()?;
    if local.giga.role == Role::Client {
        if local.giga.expected_node_key != Some(node_key) {
            return Err(invalid("peer has a different node key"));
        }
        if let Some(want) = local.giga.expected_validator {
            match &validator {
                Some(claim) if claim.key == want => {}
                Some(_) => return Err(invalid("peer has a different validator key")),
                None => return Err(invalid("peer did not prove its validator key")),
            }
        }
    }
    Ok(Peer {
        node_key,
        self_addr: msg.self_addr,
        validator,
        pex_addrs: msg.pex_addrs,
    })
}

/// Checks that `url` is what a validator may advertise for its EVM RPC: a ws or
/// wss URL with an authority and no user info, as Go's `net/url` parses it.
/// Returns its host, which may be empty before a port, as sei-chain allows.
pub fn check_evm_rpc_url(url: &str) -> Result<&str> {
    if url.bytes().any(|b| b.is_ascii_control()) {
        return Err(invalid("evm_rpc_url: control character"));
    }
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| invalid("evm_rpc_url: no scheme, want ws or wss"))?;
    if !["ws", "wss"].iter().any(|s| scheme.eq_ignore_ascii_case(s)) {
        return Err(invalid(format!(
            "evm_rpc_url: scheme {scheme:?}, want ws or wss"
        )));
    }
    let (rest, fragment) = rest.split_once('#').unwrap_or((rest, ""));
    let hierarchy = rest.split('?').next().unwrap_or_default();
    // The query is not unescaped until it is read.
    if !escapes(hierarchy)
        .chain(escapes(fragment))
        .all(|b| b.is_some())
    {
        return Err(invalid("evm_rpc_url: invalid percent escape"));
    }
    let authority = hierarchy.split('/').next().unwrap_or_default();
    if authority.is_empty() {
        return Err(invalid("evm_rpc_url: missing host"));
    }
    if authority.contains('@') {
        return Err(invalid("evm_rpc_url: userinfo not allowed"));
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, port) = rest
            .rsplit_once(']')
            .ok_or_else(|| invalid("evm_rpc_url: missing ']' in host"))?;
        let (ip, zone) = host
            .split_once("%25")
            .map_or((host, None), |(ip, zone)| (ip, Some(zone)));
        // Go's net/url allows escaped host bytes, spaces and '%' in a zone.
        let zone_byte =
            |b: u8| b.is_ascii_alphanumeric() || b" !\"$%&'()*+,-.:;<=>[]_~".contains(&b);
        if ip.parse::<std::net::Ipv6Addr>().is_err()
            || zone.is_some_and(|z| z.is_empty() || !escapes(z).flatten().all(zone_byte))
        {
            return Err(invalid("evm_rpc_url: invalid IPv6 host"));
        }
        (
            host,
            port.strip_prefix(':').or(port.is_empty().then_some("")),
        )
    } else {
        let (host, port) = authority.rsplit_once(':').unwrap_or((authority, ""));
        // Only '%' and what is not ASCII may be escaped in a host.
        if escapes(host).flatten().any(|b| b.is_ascii() && b != b'%') {
            return Err(invalid("evm_rpc_url: invalid percent escape in host"));
        }
        (host, Some(port))
    };
    if host.contains([' ', '[', '\\', '^', '`', '{', '|', '}']) {
        return Err(invalid("evm_rpc_url: invalid character in host"));
    }
    if !port.is_some_and(|p| p.bytes().all(|b| b.is_ascii_digit())) {
        return Err(invalid("evm_rpc_url: invalid port"));
    }
    Ok(host)
}

/// The byte of each percent escape in `s`, or `None` where it is malformed.
fn escapes(s: &str) -> impl Iterator<Item = Option<u8>> + '_ {
    s.split('%').skip(1).map(|rest| {
        let hex = rest.get(..2)?;
        let digits = hex.bytes().all(|b| b.is_ascii_hexdigit());
        digits.then(|| u8::from_str_radix(hex, 16).ok())?
    })
}

fn verify_claim(challenge: &Challenge, giga: &Giga, v: ValidatorMsg) -> Result<ValidatorClaim> {
    let evm_rpc = v
        .evm_rpc_url
        .ok_or_else(|| invalid("evm_rpc_url: missing"))?;
    check_evm_rpc_url(&evm_rpc)?;
    let auth = v
        .auth
        .ok_or_else(|| invalid("validator claim without auth"))?;
    let msg = auth
        .msg
        .ok_or_else(|| invalid("validator claim without msg"))?;
    if msg.chain_id != Some(giga.chain_id) {
        return Err(invalid(format!(
            "auth.chain_id: got {:?}, want {}",
            msg.chain_id, giga.chain_id
        )));
    }
    // The peer signs the other side of the session, so it cannot send back
    // the claim this node made.
    if msg != giga.claim(challenge, giga.role.peer(), msg.epoch_index) {
        return Err(invalid("validator claim of another session"));
    }
    let sig = auth
        .sig
        .ok_or_else(|| invalid("validator claim without a signature"))?;
    let key = key(sig.key.and_then(|k| k.ed25519), "validator key")?;
    let sync_only = giga.sync_only(msg.epoch_index, &key)?;
    let epoch = msg.epoch_index.unwrap_or_default();
    let hash = msg_hash(MsgKind::Challenge, &msg);
    let sig = sig.sig.unwrap_or_default();
    if !hot::verify_tagged(epoch, &key, claim_tag(), &hash, &sig) {
        return Err(invalid("bad validator claim signature"));
    }
    Ok(ValidatorClaim {
        key,
        evm_rpc,
        sync_only,
    })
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
                sync_only: false,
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

    const CHAIN: u64 = 713715;

    fn addr(node: &[u8; 32]) -> String {
        format!("mconn://{}@h:1", node_id(&ed25519::public(node)))
    }

    #[tokio::test]
    async fn peers_authenticate_each_other() {
        let addr = addr(&[2; 32]);
        let validator = Validator {
            seed: &[3; 32],
            evm_rpc: "ws://v:8545",
        };
        let dial = Giga::dial(
            CHAIN,
            ed25519::public(&[2; 32]),
            Some(ed25519::public(&[3; 32])),
        );
        let accept = Giga::accept(CHAIN);
        let (a, b) = tokio::io::duplex(64);
        let (a, b) = tokio::join!(
            handshake(a, &[1; 32], None, &dial),
            handshake_as_validator(b, &[2; 32], &addr, validator, &accept)
        );
        let (a, b) = (a.unwrap().1, b.unwrap().1);
        assert_eq!(a.node_key, ed25519::public(&[2; 32]));
        assert_eq!(a.self_addr.as_deref(), Some(addr.as_str()));
        let claim = a.validator.unwrap();
        assert_eq!(claim.key, ed25519::public(&[3; 32]));
        assert_eq!(claim.evm_rpc, "ws://v:8545");
        assert_eq!(b.node_key, ed25519::public(&[1; 32]));
        assert!(b.validator.is_none());
    }

    #[test]
    fn checks_the_advertised_evm_rpc_url() {
        for (url, host) in [
            ("ws://v:8545", "v"),
            ("wss://v", "v"),
            ("WS://v/path?q=a@b", "v"),
            ("ws://[::1]:1", "::1"),
            ("ws://[::1]", "::1"),
            ("ws://[fe80::1%25en0]:1", "fe80::1%25en0"),
            ("ws://[::1%25eth%30%20]:1", "::1%25eth%30%20"),
            ("ws://:8545", ""),
            ("ws://a%C3%A9b", "a%C3%A9b"),
            ("ws://a%25b", "a%25b"),
            ("ws://v?%zz", "v"),
        ] {
            assert_eq!(check_evm_rpc_url(url).unwrap(), host, "{url}");
        }
        for url in [
            "",
            "v:8545",
            "http://v",
            "https://v",
            "ws://",
            "ws:///p",
            "ws://a@v",
            "ws://v:port",
            "ws://[::1",
            "ws://[::1]1",
            "ws://[]:1",
            "ws://[v]:1",
            "ws://bad host:8545",
            "ws://a%20b",
            "ws://a\\b",
            "ws://v:1/\n",
            "ws://v/%zz",
            "ws://v#%z",
            "ws://[::1%25]:1",
            "ws://[::1%25a b]:1",
            "ws://[::1%25%C3%A9]:1",
            "ws://[::1%25eth%0A]:1",
        ] {
            assert!(check_evm_rpc_url(url).is_err(), "{url}");
        }
    }

    #[test]
    fn checks_what_a_peer_sends() {
        let (challenge, node, own) = ([5; 32], [1; 32], [2; 32]);
        let me = Local {
            node_key: ed25519::public(&own),
            validator: Some(ed25519::public(&[4; 32])),
            giga: &Giga::accept(CHAIN),
        };
        let v = Validator {
            seed: &[3; 32],
            evm_rpc: "ws://v:8545",
        };
        let dial = Giga::dial(CHAIN, me.node_key, me.validator);
        let sent = |giga: &Giga| {
            let addr = addr(&node);
            local_msg(&challenge, &node, Some(&addr), Some(&v), giga)
        };
        let check = |msg: &HandshakeMsg| verify(&challenge, &me, &msg.encode_to_vec());
        let ok = sent(&dial);
        let claim = check(&ok).unwrap().validator.unwrap();
        assert_eq!(claim.key, ed25519::public(&[3; 32]));

        fn giga(m: &mut HandshakeMsg) -> &mut GigaMsg {
            m.giga.as_mut().unwrap()
        }
        fn auth(m: &mut HandshakeMsg) -> &mut SignedChallenge {
            let v = giga(m).validator.as_mut().unwrap();
            v.auth.as_mut().unwrap()
        }
        type Edit = fn(&mut HandshakeMsg);
        let edits: [(&str, Edit); 17] = [
            ("bad node_auth_sig", |m| m.node_auth_sig = vec![0; 64]),
            ("is not for node", |m| {
                m.self_addr = Some("mconn://00@h:1".into())
            }),
            ("too many pex_addrs", |m| {
                m.pex_addrs = vec![String::new(); MAX_PEX_ADDRS + 1]
            }),
            ("not a sei giga connection", |m| m.giga = None),
            ("giga.chain_id: missing", |m| giga(m).chain_id = None),
            ("giga.chain_id: got 1,", |m| giga(m).chain_id = Some(1)),
            ("does not expect this node key", |m| {
                giga(m).expected_node_key = None
            }),
            ("does not expect this node key", |m| {
                let own = m.node_auth_key.clone();
                giga(m).expected_node_key = own
            }),
            ("expects another validator", |m| {
                giga(m).expected_validator = Some(PublicKey {
                    ed25519: Some(vec![9; 32]),
                })
            }),
            ("evm_rpc_url: missing", |m| {
                giga(m).validator.as_mut().unwrap().evm_rpc_url = None
            }),
            ("want ws or wss", |m| {
                giga(m).validator.as_mut().unwrap().evm_rpc_url = Some("http://v:8545".into())
            }),
            ("without auth", |m| {
                giga(m).validator.as_mut().unwrap().auth = None
            }),
            ("auth.chain_id: got None", |m| {
                auth(m).msg.as_mut().unwrap().chain_id = None
            }),
            ("auth.chain_id: got Some(1)", |m| {
                auth(m).msg.as_mut().unwrap().chain_id = Some(1)
            }),
            ("auth.epoch_index: unexpected Some(0)", |m| {
                auth(m).msg.as_mut().unwrap().epoch_index = Some(0)
            }),
            ("of another session", |m| {
                auth(m).msg.as_mut().unwrap().is_server = Some(true)
            }),
            ("bad validator claim signature", |m| {
                auth(m).sig.as_mut().unwrap().sig = Some(vec![0; 64])
            }),
        ];
        for (want, edit) in edits {
            let mut msg = ok.clone();
            edit(&mut msg);
            let e = check(&msg).unwrap_err().to_string();
            assert!(e.contains(want), "{e:?} for {want:?}");
        }

        // The other chain's own message, signed throughout.
        let other = sent(&Giga::dial(1, me.node_key, me.validator));
        let e = check(&other).unwrap_err().to_string();
        assert!(e.contains("giga.chain_id: got 1,"), "{e:?}");
        // A dialer that names no validator reaches any.
        assert!(check(&sent(&Giga::dial(CHAIN, me.node_key, None))).is_ok());
    }

    #[test]
    fn a_dialer_checks_who_answers() {
        let (challenge, node, validator) = ([5; 32], [1; 32], [3; 32]);
        let v = Validator {
            seed: &validator,
            evm_rpc: "ws://v:8545",
        };
        let answer = |v: Option<&Validator<'_>>| {
            local_msg(&challenge, &node, None, v, &Giga::accept(CHAIN)).encode_to_vec()
        };
        let check = |node_key, validator, raw: &[u8]| {
            let me = Local {
                node_key: ed25519::public(&[2; 32]),
                validator: None,
                giga: &Giga::dial(CHAIN, node_key, validator),
            };
            verify(&challenge, &me, raw).map(drop)
        };
        let (key, member) = (ed25519::public(&node), ed25519::public(&validator));
        check(key, Some(member), &answer(Some(&v))).unwrap();
        check(key, None, &answer(None)).unwrap();
        for (node_key, want, raw, error) in [
            ([9; 32], None, answer(None), "different node key"),
            (
                key,
                Some([9; 32]),
                answer(Some(&v)),
                "different validator key",
            ),
            (key, Some(member), answer(None), "did not prove"),
        ] {
            let e = check(node_key, want, &raw).unwrap_err().to_string();
            assert!(e.contains(error), "{e:?} for {error:?}");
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
