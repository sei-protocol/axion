//! Signed validator address announcements and SIP-9 kind 9
//! (`STREAM_VALIDATOR_ADDRS`) exchange on the Sync plane.
//!
//! Classical announcements match sei-chain. PQ announcements bind the
//! stream epoch and use its certified committee key (specs 2.11).

use std::collections::{HashMap, HashSet};
use std::io::{Error, ErrorKind, Result};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use prost::Message;
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::autobahn::{
    msg_hash, HostPort, MsgKind, NodePublicKey, PublicKey, Signature,
    SignedValidatorAddrAnnouncement, ValidatorAddr, ValidatorAddrAnnouncement, ValidatorAddrMsg,
};
use crate::ed25519;
use crate::giga::STREAM_VALIDATOR_ADDRS;
use crate::hot;
use crate::mux::{Mux, Stream};
use crate::serve::refused;

/// Maximum hostname length in bytes, matching RFC 1035 and sei-chain `tcp.MaxHostnameLen`.
pub const MAX_HOSTNAME_LEN: usize = 253;

/// Maximum committee size used for rate-limit and storage bounds.
pub const MAX_VALIDATORS: usize = 100;

/// Maximum entries retained across the two Anchor epochs.
pub const MAX_STORED_ADDRS: usize = 2 * MAX_VALIDATORS;

fn max_addr_msg_bytes() -> usize {
    STREAM_VALIDATOR_ADDRS.limits().req.size as usize
}

/// Period over which a stream's receive budget refills by one full committee table.
pub const ADDR_RATE_INTERVAL: Duration = Duration::from_secs(10);

/// Refill period for one message token on a stream (`10s / MAX_VALIDATORS`).
pub const ADDR_TOKEN_INTERVAL: Duration = Duration::from_millis(100);

/// Maximum burst admitted at once on a stream: hello plus one full committee table.
pub const ADDR_RATE_BURST: u32 = 1 + MAX_VALIDATORS as u32;

/// Minimum interval between accepted streams on one connection.
pub const STREAM_ACCEPT_INTERVAL: Duration = Duration::from_secs(10);

/// One active epoch in the validator-address anchor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorEpoch {
    pub index: u64,
    pub members: HashSet<[u8; 32]>,
}

/// The active epochs (at most two: current and next) whose members may announce
/// addresses on this chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Anchor {
    pub chain_id: u64,
    pub epochs: Vec<AnchorEpoch>,
}

impl Anchor {
    pub fn new(chain_id: u64, mut epochs: Vec<AnchorEpoch>) -> Self {
        epochs.sort_by_key(|e| e.index);
        if epochs.len() > 2 {
            let start = epochs.len() - 2;
            epochs = epochs.split_off(start);
        }
        Self { chain_id, epochs }
    }

    pub fn epoch(&self, index: u64) -> Option<&AnchorEpoch> {
        self.epochs.iter().find(|e| e.index == index)
    }

    pub fn min_epoch(&self) -> Option<u64> {
        self.epochs.first().map(|e| e.index)
    }

    pub fn contains_member(&self, key: &[u8; 32]) -> bool {
        self.epochs.iter().any(|e| e.members.contains(key))
    }

    fn includes(&self, signer: &[u8; 32], epoch: Option<u64>) -> bool {
        match epoch {
            Some(i) => self.epoch(i).is_some_and(|e| e.members.contains(signer)),
            None => self.contains_member(signer),
        }
    }
}

/// Builds an `Anchor` (current epoch plus next epoch if already known) from a
/// staking-backed `Epochs` provider at `road`.
pub fn anchor_from_epochs(
    chain_id: u64,
    epochs: &dyn crate::follow::Epochs,
    road: u64,
) -> Option<Anchor> {
    let cur = epochs.epoch(road)?;
    let mut list = vec![AnchorEpoch {
        index: cur.index,
        members: cur.committee.members().iter().map(|m| m.key).collect(),
    }];
    if let Some(next) = epochs.epoch(cur.next_road) {
        if next.index != cur.index {
            list.push(AnchorEpoch {
                index: next.index,
                members: next.committee.members().iter().map(|m| m.key).collect(),
            });
        }
    }
    Some(Anchor::new(chain_id, list))
}

/// Parses a `host:port`, `[ipv6]:port`, or `mconn://<node_id>@host:port` string
/// into `(hostname, port)`.
pub fn parse_host_port(raw: &str) -> Option<(String, u16)> {
    let s = raw.strip_prefix("mconn://").unwrap_or(raw);
    let s = s.rsplit_once('@').map_or(s, |(_, rest)| rest);
    let (host, port_str) = if let Some(rest) = s.strip_prefix('[') {
        let (h, p) = rest.split_once("]:")?;
        (h, p)
    } else {
        s.rsplit_once(':')?
    };
    let port: u16 = port_str.parse().ok()?;
    validate_host_port(host, port).ok()?;
    Some((host.to_owned(), port))
}

/// A validated dial target (node key + host:port).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DialTarget {
    pub node_key: [u8; 32],
    pub hostname: String,
    pub port: u16,
}

impl DialTarget {
    pub fn address(&self) -> String {
        if self.hostname.contains(':') && !self.hostname.starts_with('[') {
            format!("[{}]:{}", self.hostname, self.port)
        } else {
            format!("{}:{}", self.hostname, self.port)
        }
    }

    /// Tendermint-compatible 20-byte node ID (`SHA-256(ed25519_pubkey)[..20]`).
    pub fn node_id(&self) -> [u8; 20] {
        node_id_from_pubkey(&self.node_key)
    }
}

/// Tendermint-compatible 20-byte node ID (`SHA-256(ed25519_pubkey)[..20]`).
pub fn node_id_from_pubkey(node_key: &[u8; 32]) -> [u8; 20] {
    let digest = Sha256::digest(node_key);
    let mut id = [0u8; 20];
    id.copy_from_slice(&digest[..20]);
    id
}

/// A validated, signature-checked validator address announcement.
#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedAnnouncement {
    pub signer: [u8; 32],
    pub chain_id: u64,
    pub version: u64,
    pub target: DialTarget,
    pub wire: SignedValidatorAddrAnnouncement,
}

/// Classical validators reuse the same signed message across epochs.
pub fn sign_announcement(
    validator_secret: &[u8; 32],
    chain_id: u64,
    epoch: u64,
    version: u64,
    target: &DialTarget,
) -> Result<VerifiedAnnouncement> {
    validate_host_port(&target.hostname, target.port)?;
    let msg = ValidatorAddrAnnouncement {
        version: Some(version),
        addr: Some(ValidatorAddr {
            node_key: Some(NodePublicKey {
                ed25519: Some(target.node_key.to_vec()),
            }),
            host_port: Some(HostPort {
                hostname: Some(target.hostname.clone()),
                port: Some(u32::from(target.port)),
            }),
        }),
        chain_id: Some(chain_id),
        epoch_index: hot::enabled().then_some(epoch),
    };
    let hash = msg_hash(MsgKind::ValidatorAddrAnnouncement, &msg);
    let signer = ed25519::public(validator_secret);
    let sig = hot::sign(epoch, validator_secret, &hash);
    let wire = SignedValidatorAddrAnnouncement {
        msg: Some(msg),
        sig: Some(Signature {
            key: Some(PublicKey {
                ed25519: Some(signer.to_vec()),
            }),
            sig: Some(sig),
        }),
    };
    Ok(VerifiedAnnouncement {
        signer,
        chain_id,
        version,
        target: target.clone(),
        wire,
    })
}

struct DecodedAnnouncement<'a> {
    signer: [u8; 32],
    sig: &'a [u8],
    chain_id: u64,
    version: u64,
    target: DialTarget,
    msg: &'a ValidatorAddrAnnouncement,
}

/// Validates structural fields of a `SignedValidatorAddrAnnouncement` without
/// running signature verification yet.
fn decode_fields(wire: &SignedValidatorAddrAnnouncement) -> Result<DecodedAnnouncement<'_>> {
    let msg = wire
        .msg
        .as_ref()
        .ok_or_else(|| invalid("announcement msg missing"))?;
    let chain_id = msg
        .chain_id
        .ok_or_else(|| invalid("announcement chain_id missing"))?;
    let version = msg
        .version
        .ok_or_else(|| invalid("announcement version missing"))?;
    let addr = msg
        .addr
        .as_ref()
        .ok_or_else(|| invalid("announcement addr missing"))?;
    let node_key_bytes = addr
        .node_key
        .as_ref()
        .and_then(|k| k.ed25519.as_deref())
        .ok_or_else(|| invalid("announcement node_key missing"))?;
    let node_key: [u8; 32] = node_key_bytes
        .try_into()
        .map_err(|_| invalid("announcement node_key must be 32 bytes"))?;
    let host_port = addr
        .host_port
        .as_ref()
        .ok_or_else(|| invalid("announcement host_port missing"))?;
    let hostname = host_port
        .hostname
        .as_deref()
        .ok_or_else(|| invalid("announcement hostname missing"))?;
    let port_u32 = host_port
        .port
        .ok_or_else(|| invalid("announcement port missing"))?;
    let port = u16::try_from(port_u32).map_err(|_| invalid("announcement port out of range"))?;
    validate_host_port(hostname, port)?;

    let sig = wire
        .sig
        .as_ref()
        .ok_or_else(|| invalid("announcement sig missing"))?;
    let signer_bytes = sig
        .key
        .as_ref()
        .and_then(|k| k.ed25519.as_deref())
        .ok_or_else(|| invalid("announcement sig.key missing"))?;
    let signer: [u8; 32] = signer_bytes
        .try_into()
        .map_err(|_| invalid("announcement sig.key must be 32 bytes"))?;
    let sig_bytes = sig
        .sig
        .as_deref()
        .ok_or_else(|| invalid("announcement sig.sig missing"))?;
    if msg.epoch_index.is_some() != hot::enabled() {
        return Err(invalid("unexpected or missing announcement epoch"));
    }
    if sig_bytes.len() != hot::signature_len(msg.epoch_index.unwrap_or_default()) {
        return Err(invalid("wrong announcement signature length"));
    }

    let target = DialTarget {
        node_key,
        hostname: hostname.to_owned(),
        port,
    };
    Ok(DecodedAnnouncement {
        signer,
        sig: sig_bytes,
        chain_id,
        version,
        target,
        msg,
    })
}

/// Validates and verifies a `SignedValidatorAddrAnnouncement` against `expected_chain_id`.
pub fn verify_announcement(
    wire: &SignedValidatorAddrAnnouncement,
    expected_chain_id: u64,
) -> Result<VerifiedAnnouncement> {
    let dec = decode_fields(wire)?;
    verify_decoded(wire, dec, expected_chain_id)
}

fn verify_decoded(
    wire: &SignedValidatorAddrAnnouncement,
    dec: DecodedAnnouncement<'_>,
    expected_chain_id: u64,
) -> Result<VerifiedAnnouncement> {
    if dec.chain_id != expected_chain_id {
        return Err(invalid(format!(
            "announcement chain_id {} does not match {expected_chain_id}",
            dec.chain_id
        )));
    }
    let hash = msg_hash(MsgKind::ValidatorAddrAnnouncement, dec.msg);
    if !hot::verify(
        dec.msg.epoch_index.unwrap_or_default(),
        &dec.signer,
        &hash,
        dec.sig,
    ) {
        return Err(invalid("announcement signature invalid"));
    }
    Ok(VerifiedAnnouncement {
        signer: dec.signer,
        chain_id: dec.chain_id,
        version: dec.version,
        target: dec.target,
        wire: wire.clone(),
    })
}

fn validate_host_port(hostname: &str, port: u16) -> Result<()> {
    if hostname.is_empty() {
        return Err(invalid("hostname: empty"));
    }
    if hostname.len() > MAX_HOSTNAME_LEN {
        return Err(invalid(format!(
            "hostname: {} bytes exceeds {MAX_HOSTNAME_LEN}",
            hostname.len()
        )));
    }
    if hostname
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(invalid(
            "hostname: contains control or whitespace characters",
        ));
    }
    if port == 0 {
        return Err(invalid("port: zero"));
    }
    Ok(())
}

/// Maximum time a kind 9 stream waits for a peer's future epoch to enter the
/// local Anchor before closing the stream and releasing the worker.
const FUTURE_EPOCH_WAIT: Duration = Duration::from_secs(60);

/// Reports whether a resolved IP address may be dialed.
pub fn routable_ip(ip: IpAddr, allow_local: bool) -> bool {
    allow_local || !is_non_routable_ip(ip)
}

/// Reports whether `hostname` may be dialed. Rejects `localhost`, loopback,
/// unspecified, and link-local addresses (including IPv4-mapped IPv6 forms)
/// unless `allow_local` is set, matching sei-chain's `routableAddr`.
pub fn routable_addr(hostname: &str, allow_local: bool) -> bool {
    if allow_local {
        return true;
    }
    let host = hostname
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(hostname);
    if host.eq_ignore_ascii_case("localhost") {
        return false;
    }
    let Ok(ip) = host.parse::<IpAddr>() else {
        return true;
    };
    !is_non_routable_ip(ip)
}

fn is_non_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_routable_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_non_routable_v4(v4);
            }
            let segs = v6.segments();
            let is_link_local_unicast = (segs[0] & 0xffc0) == 0xfe80;
            let is_link_local_multicast = (segs[0] & 0xff0f) == 0xff02;
            v6.is_loopback()
                || v6.is_unspecified()
                || is_link_local_unicast
                || is_link_local_multicast
        }
    }
}

fn is_non_routable_v4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    let is_link_local_multicast = octets[0] == 224 && octets[1] == 0 && octets[2] == 0;
    v4.is_loopback() || v4.is_unspecified() || v4.is_link_local() || is_link_local_multicast
}

type AddressKey = ([u8; 32], Option<u64>);

struct StoredAddress {
    announcement: Arc<VerifiedAnnouncement>,
    conflicting_target: bool,
}

/// One entry per validator on classical networks or per (validator, epoch)
/// on PQ. Certified keys are immutable for the lifetime of this memory-only table.
pub struct ValidatorAddrs {
    allow_local: bool,
    anchor_tx: watch::Sender<Anchor>,
    anchor_rx: watch::Receiver<Anchor>,
    held: RwLock<HashMap<AddressKey, StoredAddress>>,
    changed_tx: watch::Sender<u64>,
    changed_rx: watch::Receiver<u64>,
}

impl ValidatorAddrs {
    pub fn new(anchor: Anchor, allow_local: bool) -> Arc<Self> {
        let (anchor_tx, anchor_rx) = watch::channel(anchor);
        let (changed_tx, changed_rx) = watch::channel(0u64);
        Arc::new(Self {
            allow_local,
            anchor_tx,
            anchor_rx,
            held: RwLock::new(HashMap::new()),
            changed_tx,
            changed_rx,
        })
    }

    pub fn anchor(&self) -> Anchor {
        self.anchor_rx.borrow().clone()
    }

    pub fn subscribe_anchor(&self) -> watch::Receiver<Anchor> {
        self.anchor_rx.clone()
    }

    pub fn subscribe_changes(&self) -> watch::Receiver<u64> {
        self.changed_rx.clone()
    }

    /// Updates the Anchor atomically if it advances past the current Anchor,
    /// and drops any entries for validators no longer in the Anchor epochs.
    pub fn set_anchor(&self, anchor: Anchor) {
        let mut held = self.held.write().unwrap_or_else(|e| e.into_inner());
        let current = self.anchor_rx.borrow().clone();
        if anchor == current
            || anchor.min_epoch() < current.min_epoch()
            || (anchor.min_epoch() == current.min_epoch()
                && anchor.epochs.len() < current.epochs.len())
        {
            return;
        }
        let _ = self.anchor_tx.send(anchor.clone());
        let before = held.len();
        held.retain(|(key, epoch), _| anchor.includes(key, *epoch));
        if held.len() != before {
            self.changed_tx.send_modify(|n| *n = n.wrapping_add(1));
        }
    }

    /// Drops entries for validators not in the current Anchor.
    pub fn drop_non_members(&self) {
        let mut held = self.held.write().unwrap_or_else(|e| e.into_inner());
        let current = self.anchor_rx.borrow().clone();
        let before = held.len();
        held.retain(|(key, epoch), _| current.includes(key, *epoch));
        if held.len() != before {
            self.changed_tx.send_modify(|n| *n = n.wrapping_add(1));
        }
    }

    /// The next key cannot redirect a current member's dials before handover.
    pub fn get(&self, validator: &[u8; 32]) -> Option<Arc<VerifiedAnnouncement>> {
        let held = self.held.read().unwrap_or_else(|e| e.into_inner());
        let anchor = self.anchor_rx.borrow();
        let epoch = anchor
            .epochs
            .iter()
            .find(|e| e.members.contains(validator))?;
        held.get(&(*validator, hot::enabled().then_some(epoch.index)))
            .map(|entry| entry.announcement.clone())
    }

    pub fn get_for_epoch(
        &self,
        validator: &[u8; 32],
        epoch: u64,
    ) -> Option<Arc<VerifiedAnnouncement>> {
        self.held
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(*validator, hot::enabled().then_some(epoch)))
            .map(|entry| entry.announcement.clone())
    }

    pub fn len(&self) -> usize {
        self.held.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Sign once for each committee we serve. Signing can span a handover.
    pub fn publish(
        &self,
        seed: &[u8; 32],
        target: &DialTarget,
        reserve: impl Fn(u64) -> Result<u64>,
    ) -> Result<()> {
        let signer = ed25519::public(seed);
        let anchor = self.anchor();
        for epoch in anchor.epochs {
            if !epoch.members.contains(&signer) {
                continue;
            }
            let key = (signer, hot::enabled().then_some(epoch.index));
            let observed = {
                let held = self.held.read().unwrap_or_else(|e| e.into_inner());
                match held.get(&key) {
                    Some(entry)
                        if !entry.conflicting_target && &entry.announcement.target == target =>
                    {
                        continue
                    }
                    Some(entry) => entry.announcement.version,
                    None => 0,
                }
            };
            let version = reserve(observed)?;
            let ann = sign_announcement(seed, anchor.chain_id, epoch.index, version, target)?;
            self.receive(&ann.wire)?;
        }
        Ok(())
    }

    /// Receives an untrusted wire announcement:
    /// 1. Drops older versions and duplicates before verification.
    /// 2. Checks chain_id and signature; returns a `refused` error on violation.
    /// 3. Ignores non-routable hosts (unless `allow_local`).
    /// 4. Under write lock, re-checks version, Anchor membership, and table cap.
    pub fn receive(&self, wire: &SignedValidatorAddrAnnouncement) -> Result<()> {
        let dec = decode_fields(wire).map_err(|e| refused(e.to_string()))?;

        let key = (dec.signer, dec.msg.epoch_index);
        let expected_chain_id = {
            let anchor = self.anchor_rx.borrow();
            if let Some(epoch) = key.1 {
                // A queued frame may win the race against stream retirement.
                if anchor.min_epoch().is_some_and(|min| epoch < min) {
                    return Ok(());
                }
                if !anchor.includes(&key.0, key.1) {
                    return Err(refused("validator addr outside committee".to_owned()));
                }
            }
            anchor.chain_id
        };
        if self
            .held
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .map(|entry| &entry.announcement)
            .is_some_and(|old| match key.1 {
                Some(_) => old.version > dec.version || old.wire == *wire,
                None => old.version >= dec.version,
            })
        {
            return Ok(());
        }
        let verified =
            verify_decoded(wire, dec, expected_chain_id).map_err(|e| refused(e.to_string()))?;
        if !routable_addr(&verified.target.hostname, self.allow_local) {
            return Ok(());
        }
        let mut held = self.held.write().unwrap_or_else(|e| e.into_inner());
        if !self.anchor_rx.borrow().includes(&key.0, key.1) {
            return Ok(());
        }
        if let Some(entry) = held.get_mut(&key) {
            let old = &entry.announcement;
            // Only the signer can resolve a tie by publishing a higher version.
            if key.1.is_some() && old.version == verified.version && old.target != verified.target {
                entry.conflicting_target = true;
            }
            if old.version >= verified.version {
                return Ok(());
            }
        } else if held.len() >= MAX_STORED_ADDRS {
            return Ok(());
        }
        held.insert(
            key,
            StoredAddress {
                announcement: Arc::new(verified),
                conflicting_target: false,
            },
        );
        self.changed_tx.send_modify(|n| *n = n.wrapping_add(1));
        Ok(())
    }

    /// Selects the dial target for `validator` matching sei-chain's
    /// `GigaRouterCommon.validatorAddr`:
    /// persistent peer pin > verified gossiped announcement > configured fallback.
    pub fn dial_addr(
        &self,
        validator: &[u8; 32],
        configured: Option<&DialTarget>,
        persistent_peer_ids: &HashSet<[u8; 20]>,
    ) -> Option<DialTarget> {
        if let Some(cfg) = configured {
            if persistent_peer_ids.contains(&cfg.node_id()) {
                return Some(cfg.clone());
            }
        }
        if let Some(ann) = self.get(validator) {
            return Some(ann.target.clone());
        }
        configured.cloned()
    }
}

/// Simple token bucket for per-stream receive rate limiting and per-connection
/// stream accept rate limiting.
pub struct RateLimiter {
    refill: Duration,
    burst: f64,
    tokens: f64,
    last: Instant,
}

impl RateLimiter {
    pub fn new(refill: Duration, burst: u32) -> Self {
        Self {
            refill,
            burst: f64::from(burst),
            tokens: f64::from(burst),
            last: Instant::now(),
        }
    }

    pub fn take_delay(&mut self, now: Instant) -> Duration {
        let elapsed = now.saturating_duration_since(self.last);
        self.last = now;
        let refill_secs = self.refill.as_secs_f64();
        if refill_secs > 0.0 {
            self.tokens = (self.tokens + elapsed.as_secs_f64() / refill_secs).min(self.burst);
        }
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Duration::ZERO
        } else {
            let need = 1.0 - self.tokens;
            // Debit the delayed token so subsequent calls wait a full refill
            // interval after this caller's scheduled execution time.
            self.tokens -= 1.0;
            Duration::from_secs_f64(need * refill_secs)
        }
    }

    pub async fn wait(&mut self) {
        let delay = self.take_delay(Instant::now());
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
    }
}

/// Serves incoming SIP-9 kind 9 (`STREAM_VALIDATOR_ADDRS`) streams on a server
/// mux. Tolerates peers that never open kind 9; closes the connection via
/// `serve::refused` only on protocol violations.
pub async fn serve_validator_addrs(mux: &Mux, addrs: Arc<ValidatorAddrs>) -> Result<()> {
    let accept_limiter = Arc::new(tokio::sync::Mutex::new(RateLimiter::new(
        STREAM_ACCEPT_INTERVAL,
        STREAM_VALIDATOR_ADDRS.concurrent as u32,
    )));
    let mut workers = JoinSet::new();
    for _ in 0..STREAM_VALIDATOR_ADDRS.concurrent {
        let (mux, addrs, accept_limiter) = (mux.clone(), addrs.clone(), accept_limiter.clone());
        workers.spawn(async move {
            loop {
                {
                    let mut limiter = accept_limiter.lock().await;
                    limiter.wait().await;
                }
                let stream = match STREAM_VALIDATOR_ADDRS.serve(&mux).await {
                    Ok(s) => s,
                    Err(e) if is_stream_closed(&e) => return Ok(()),
                    Err(e) => return Err(e),
                };
                if let Err(e) = serve_one_stream(stream, &addrs).await {
                    if crate::serve::is_refused(&e) {
                        return Err(e);
                    }
                    if is_stream_closed(&e) {
                        continue;
                    }
                    return Err(e);
                }
            }
        });
    }
    while let Some(joined) = workers.join_next().await {
        match joined {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                workers.abort_all();
                return Err(e);
            }
            Err(e) if e.is_cancelled() => {}
            Err(e) => {
                workers.abort_all();
                return Err(Error::other(e.to_string()));
            }
        }
    }
    Ok(())
}

async fn serve_one_stream(stream: Stream, addrs: &Arc<ValidatorAddrs>) -> Result<()> {
    let mut limiter = RateLimiter::new(ADDR_TOKEN_INTERVAL, ADDR_RATE_BURST);
    let hello = match recv_msg(&stream, &mut limiter).await {
        Ok(msg) => msg,
        Err(e) if is_stream_closed(&e) => return Ok(()),
        Err(e) => return Err(e),
    };
    let epoch_index = hello
        .epoch
        .ok_or_else(|| refused("validator addr hello missing epoch".to_owned()))?;
    if hello.announcement.is_some() {
        return Err(refused(
            "validator addr hello must not carry an announcement".to_owned(),
        ));
    }
    exchange_epoch(stream, addrs, epoch_index, limiter).await
}

/// Runs the client side of SIP-9 kind 9 (`STREAM_VALIDATOR_ADDRS`) on a client
/// mux: opens one stream per epoch entering the Anchor and closes it when that
/// epoch leaves. Tolerates peers that do not support kind 9.
pub async fn run_validator_addrs_client(mux: &Mux, addrs: Arc<ValidatorAddrs>) -> Result<()> {
    let mut anchor_rx = addrs.subscribe_anchor();
    let mut last_epoch = None;
    let mut tasks = JoinSet::new();

    loop {
        let epochs: Vec<u64> = anchor_rx
            .borrow_and_update()
            .epochs
            .iter()
            .map(|e| e.index)
            .collect();
        for index in epochs {
            if Some(index) <= last_epoch {
                continue;
            }
            if tasks.len() >= STREAM_VALIDATOR_ADDRS.concurrent as usize {
                break;
            }
            last_epoch = Some(index);
            let (mux, addrs) = (mux.clone(), addrs.clone());
            let mut anchor = anchor_rx.clone();
            tasks.spawn(async move {
                // A peer may never offer the stream. Retire pending opens too.
                tokio::select! {
                    _ = anchor.wait_for(|a| a.epoch(index).is_none()) => Ok(()),
                    result = open_epoch_stream(mux, addrs, index) => result,
                }
            });
        }

        tokio::select! {
            changed = anchor_rx.changed() => {
                if changed.is_err() {
                    break;
                }
            }
            Some(joined) = tasks.join_next(), if !tasks.is_empty() => {
                match joined {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) if crate::serve::is_refused(&e) => {
                        tasks.abort_all();
                        return Err(e);
                    }
                    Ok(Err(e)) if is_stream_closed(&e) => {}
                    Ok(Err(e)) => {
                        tasks.abort_all();
                        return Err(e);
                    }
                    Err(e) if e.is_cancelled() => {}
                    Err(e) => {
                        tasks.abort_all();
                        return Err(Error::other(e.to_string()));
                    }
                }
            }
        }
    }
    tasks.abort_all();
    Ok(())
}

async fn open_epoch_stream(mux: Mux, addrs: Arc<ValidatorAddrs>, epoch_index: u64) -> Result<()> {
    let stream = match STREAM_VALIDATOR_ADDRS.call(&mux).await {
        Ok(s) => s,
        Err(e) if is_stream_closed(&e) => return Ok(()),
        Err(e) => return Err(e),
    };
    let hello = ValidatorAddrMsg {
        epoch: Some(epoch_index),
        announcement: None,
    };
    if let Err(e) = send_msg(&stream, &hello).await {
        if is_stream_closed(&e) {
            return Ok(());
        }
        return Err(e);
    }
    let limiter = RateLimiter::new(ADDR_TOKEN_INTERVAL, ADDR_RATE_BURST);
    exchange_epoch(stream, &addrs, epoch_index, limiter).await
}

async fn exchange_epoch(
    stream: Stream,
    addrs: &Arc<ValidatorAddrs>,
    epoch_index: u64,
    mut limiter: RateLimiter,
) -> Result<()> {
    // Wait until our local Anchor holds `epoch_index` or has moved past it,
    // bounded by `FUTURE_EPOCH_WAIT` and releasing the worker immediately if
    // the peer closes the stream.
    let mut anchor_rx = addrs.subscribe_anchor();
    let deadline = tokio::time::Instant::now() + FUTURE_EPOCH_WAIT;
    let mut buffered: Option<Vec<u8>> = None;
    let epoch = loop {
        let current = anchor_rx.borrow_and_update().clone();
        if let Some(ep) = current.epoch(epoch_index) {
            break ep.clone();
        }
        if current.min_epoch().is_some_and(|min| min > epoch_index) {
            return Ok(());
        }
        tokio::select! {
            changed = anchor_rx.changed() => {
                if changed.is_err() {
                    return Ok(());
                }
            }
            _ = tokio::time::sleep_until(deadline) => {
                return Ok(());
            }
            res = stream.recv(), if buffered.is_none() => {
                match res {
                    Ok(bytes) => {
                        if bytes.len() > max_addr_msg_bytes() {
                            return Err(refused("validator addr message exceeds limit".to_owned()));
                        }
                        buffered = Some(bytes);
                    }
                    Err(e) if is_stream_closed(&e) => return Ok(()),
                    Err(e) => return Err(e),
                }
            }
        }
    };

    let members = epoch.members;

    if let Some(bytes) = buffered {
        limiter.wait().await;
        let msg = ValidatorAddrMsg::decode(bytes.as_slice())
            .map_err(|e| refused(format!("validator addr decode: {e}")))?;
        handle_received_msg(addrs, epoch_index, &members, msg)?;
    }

    let send_fut = send_loop(&stream, addrs, epoch_index, &members);
    let recv_fut = recv_loop(&stream, addrs, epoch_index, &members, &mut limiter);
    let leave_fut = async {
        loop {
            if anchor_rx.changed().await.is_err() {
                return;
            }
            if anchor_rx.borrow().epoch(epoch_index).is_none() {
                return;
            }
        }
    };

    let result = tokio::select! {
        _ = leave_fut => Ok(()),
        r = send_fut => r,
        r = recv_fut => r,
    };
    match result {
        Ok(()) => Ok(()),
        Err(e) if is_stream_closed(&e) => Ok(()),
        Err(e) => Err(e),
    }
}

async fn send_loop(
    stream: &Stream,
    addrs: &Arc<ValidatorAddrs>,
    epoch_index: u64,
    members: &HashSet<[u8; 32]>,
) -> Result<()> {
    let mut sent = HashMap::new();
    let mut changes = addrs.subscribe_changes();
    loop {
        let _ = *changes.borrow_and_update();
        for signer in members {
            let Some(ann) = addrs.get_for_epoch(signer, epoch_index) else {
                continue;
            };
            if sent.get(signer).is_some_and(|&v| v >= ann.version) {
                continue;
            }
            let msg = ValidatorAddrMsg {
                epoch: Some(epoch_index),
                announcement: Some(ann.wire.clone()),
            };
            send_msg(stream, &msg).await?;
            sent.insert(*signer, ann.version);
        }
        if changes.changed().await.is_err() {
            return Ok(());
        }
    }
}

fn handle_received_msg(
    addrs: &Arc<ValidatorAddrs>,
    epoch_index: u64,
    members: &HashSet<[u8; 32]>,
    msg: ValidatorAddrMsg,
) -> Result<()> {
    let ann = msg
        .announcement
        .ok_or_else(|| refused("validator addr announcement missing".to_owned()))?;
    let msg_epoch = msg
        .epoch
        .ok_or_else(|| refused("validator addr epoch missing".to_owned()))?;
    if msg_epoch != epoch_index {
        return Err(refused(format!(
            "validator addr epoch {msg_epoch} on stream of epoch {epoch_index}"
        )));
    }
    if ann.msg.as_ref().and_then(|m| m.epoch_index) != hot::enabled().then_some(epoch_index) {
        return Err(refused("validator addr signed epoch mismatch".to_owned()));
    }
    let signer_bytes = ann
        .sig
        .as_ref()
        .and_then(|s| s.key.as_ref())
        .and_then(|k| k.ed25519.as_deref())
        .ok_or_else(|| refused("validator addr signer missing".to_owned()))?;
    let signer: [u8; 32] = signer_bytes
        .try_into()
        .map_err(|_| refused("validator addr signer must be 32 bytes".to_owned()))?;
    if !members.contains(&signer) {
        return Err(refused(format!(
            "validator addr signer is not a member of epoch {epoch_index}"
        )));
    }
    addrs.receive(&ann)
}

async fn recv_loop(
    stream: &Stream,
    addrs: &Arc<ValidatorAddrs>,
    epoch_index: u64,
    members: &HashSet<[u8; 32]>,
    limiter: &mut RateLimiter,
) -> Result<()> {
    loop {
        let msg = recv_msg(stream, limiter).await?;
        handle_received_msg(addrs, epoch_index, members, msg)?;
    }
}

async fn send_msg(stream: &Stream, msg: &ValidatorAddrMsg) -> Result<()> {
    if msg.encoded_len() > max_addr_msg_bytes() {
        return Err(invalid("validator addr message exceeds limit"));
    }
    stream.send(&msg.encode_to_vec()).await
}

async fn recv_msg(stream: &Stream, limiter: &mut RateLimiter) -> Result<ValidatorAddrMsg> {
    limiter.wait().await;
    let raw = stream.recv().await?;
    if raw.len() > max_addr_msg_bytes() {
        return Err(refused("validator addr message exceeds limit".to_owned()));
    }
    ValidatorAddrMsg::decode(raw.as_slice())
        .map_err(|e| refused(format!("malformed validator addr message: {e}")))
}

fn is_stream_closed(err: &Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::UnexpectedEof
            | ErrorKind::BrokenPipe
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
    )
}

fn invalid(msg: impl Into<String>) -> Error {
    Error::new(ErrorKind::InvalidData, msg.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::giga::{client_config, server_config};
    use crate::mux::Config;
    use crate::secret::SecretConnection;
    use std::collections::BTreeMap;

    async fn duplex_mux(
        server_cfg: Config,
        client_cfg: Config,
    ) -> (
        Mux,
        Mux,
        tokio::task::JoinHandle<Result<()>>,
        tokio::task::JoinHandle<Result<()>>,
    ) {
        let (a, b) = tokio::io::duplex(1 << 16);
        let (a, b) = tokio::join!(SecretConnection::new(a), SecretConnection::new(b));
        let (a, b) = (a.unwrap(), b.unwrap());
        let (server, client) = (Mux::new(server_cfg), Mux::new(client_cfg));
        let s_run = tokio::spawn({
            let m = server.clone();
            async move { m.run(a.reader, a.writer).await }
        });
        let c_run = tokio::spawn({
            let m = client.clone();
            async move { m.run(b.reader, b.writer).await }
        });
        (server, client, s_run, c_run)
    }

    fn key(seed: u8) -> [u8; 32] {
        [seed; 32]
    }

    fn pubkey(seed: u8) -> [u8; 32] {
        ed25519::public(&key(seed))
    }

    fn target(seed: u8, hostname: &str, port: u16) -> DialTarget {
        DialTarget {
            node_key: pubkey(seed + 100),
            hostname: hostname.to_owned(),
            port,
        }
    }

    #[test]
    fn sign_and_verify_round_trip_and_rejects_tampering() {
        let secret = key(1);
        let t = target(1, "validator1.example.com", 26656);
        let signed = sign_announcement(&secret, 713_715, 0, 1, &t).unwrap();

        let encoded = signed.wire.encode_to_vec();
        assert_eq!(max_addr_msg_bytes(), 4096);
        assert!(encoded.len() <= max_addr_msg_bytes());
        let decoded = SignedValidatorAddrAnnouncement::decode(encoded.as_slice()).unwrap();
        let verified = verify_announcement(&decoded, 713_715).unwrap();
        assert_eq!(verified.signer, pubkey(1));
        assert_eq!(verified.version, 1);
        assert_eq!(verified.target, t);

        // Wrong chain ID fails.
        assert!(verify_announcement(&decoded, 999).is_err());

        let mut with_epoch = decoded.clone();
        with_epoch.msg.as_mut().unwrap().epoch_index = Some(0);
        assert!(decode_fields(&with_epoch).is_err());

        // Tampered version fails signature verification.
        let mut tampered = decoded.clone();
        tampered.msg.as_mut().unwrap().version = Some(2);
        assert!(verify_announcement(&tampered, 713_715).is_err());

        // Tampered port fails.
        let mut bad_port = decoded.clone();
        bad_port
            .msg
            .as_mut()
            .unwrap()
            .addr
            .as_mut()
            .unwrap()
            .host_port
            .as_mut()
            .unwrap()
            .port = Some(0);
        assert!(verify_announcement(&bad_port, 713_715).is_err());

        // Oversized hostname fails.
        let long = "a".repeat(MAX_HOSTNAME_LEN + 1);
        assert!(sign_announcement(&secret, 713_715, 0, 1, &target(1, &long, 26656)).is_err());
    }

    /// Vector generated by sei-chain `SignedValidatorAddrAnnouncementConv.Marshal`
    /// with `valSeed=[7;32]`, `nodeSeed=[9;32]`, `chain_id=713715`, `version=42`,
    /// `hostname="val7.sei.example"`, `port=26656`.
    #[test]
    fn sei_chain_signed_announcement_wire_and_signature_parity() {
        let sei_bytes = hex::decode(
            "0a44082a223c0a220a20fd1724385aa0c75b64fb78cd602fa1d991fdebf76b13c58ed702eac835e9f618\
             12160a1076616c372e7365692e6578616d706c6510a0d00128f3c72b12660a220a20ea4a6c63e29c520ab\
             ef5507b132ec5f9954776aebebe7b92421eea691446d22c1240a5a752b9781ba95cf07e9dc851f6e09dc1\
             ba7e8ca1b11c6acdcbaec56c28be712bf0a775b0a3e2fa70ba477e0bcbc28b489bfb32651d8288495d89\
             a5326c8303",
        )
        .unwrap();
        let decoded = SignedValidatorAddrAnnouncement::decode(sei_bytes.as_slice()).unwrap();
        let verified = verify_announcement(&decoded, 713_715).unwrap();
        assert_eq!(
            hex::encode(verified.signer),
            "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c"
        );
        assert_eq!(
            hex::encode(verified.target.node_key),
            "fd1724385aa0c75b64fb78cd602fa1d991fdebf76b13c58ed702eac835e9f618"
        );
        assert_eq!(verified.version, 42);
        assert_eq!(verified.target.hostname, "val7.sei.example");
        assert_eq!(verified.target.port, 26656);

        // Re-signing the exact same inputs in Rust reproduces sei-chain's wire bytes byte-for-byte.
        let resigned = sign_announcement(
            &[7u8; 32],
            713_715,
            0,
            42,
            &DialTarget {
                node_key: ed25519::public(&[9u8; 32]),
                hostname: "val7.sei.example".to_owned(),
                port: 26656,
            },
        )
        .unwrap();
        assert_eq!(resigned.wire.encode_to_vec(), sei_bytes);
    }

    #[test]
    fn routable_addr_matches_sei_chain_rules() {
        for blocked in [
            "localhost",
            "LOCALHOST",
            "127.0.0.1",
            "127.0.0.2",
            "0.0.0.0",
            "169.254.1.1",
            "224.0.0.1",
            "::1",
            "::",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(!routable_addr(blocked, false), "{blocked} must be blocked");
            assert!(
                routable_addr(blocked, true),
                "{blocked} allowed with allow_local"
            );
        }
        for allowed in [
            "validator.example.com",
            "8.8.8.8",
            "10.0.0.1",
            "2001:db8::1",
        ] {
            assert!(routable_addr(allowed, false), "{allowed} must be allowed");
        }
    }

    #[test]
    fn store_enforces_monotonic_versions_membership_and_dial_precedence() {
        let v1 = pubkey(1);
        let v2 = pubkey(2);
        let outsider = pubkey(3);
        let anchor = Anchor::new(
            713_715,
            vec![AnchorEpoch {
                index: 0,
                members: HashSet::from([v1, v2]),
            }],
        );
        let store = ValidatorAddrs::new(anchor, false);

        let a1 =
            sign_announcement(&key(1), 713_715, 0, 1, &target(1, "v1.example", 26656)).unwrap();
        store.receive(&a1.wire).unwrap();
        assert_eq!(store.get(&v1).unwrap().version, 1);

        // Stale version is ignored even with a corrupted signature (dropped before verify).
        let mut stale_bad_sig = a1.wire.clone();
        stale_bad_sig.sig.as_mut().unwrap().sig = Some(vec![0xff; 64]);
        store.receive(&stale_bad_sig).unwrap();
        assert_eq!(store.get(&v1).unwrap().version, 1);

        // Newer version replaces older.
        let a2 =
            sign_announcement(&key(1), 713_715, 0, 2, &target(1, "v1-new.example", 26657)).unwrap();
        store.receive(&a2.wire).unwrap();
        assert_eq!(store.get(&v1).unwrap().target.hostname, "v1-new.example");

        // Non-routable host is ignored without error.
        let local =
            sign_announcement(&key(2), 713_715, 0, 1, &target(2, "127.0.0.1", 26656)).unwrap();
        store.receive(&local.wire).unwrap();
        assert!(store.get(&v2).is_none());

        // Outsider is ignored without error.
        let out =
            sign_announcement(&key(3), 713_715, 0, 1, &target(3, "out.example", 26656)).unwrap();
        store.receive(&out.wire).unwrap();
        assert!(store.get(&outsider).is_none());

        // Dial precedence: persistent peer pin > gossiped > configured.
        let configured = target(10, "cfg.example", 26656);
        let empty_pins = HashSet::new();
        assert_eq!(
            store
                .dial_addr(&v1, Some(&configured), &empty_pins)
                .unwrap()
                .hostname,
            "v1-new.example"
        );
        let pins = HashSet::from([configured.node_id()]);
        assert_eq!(
            store
                .dial_addr(&v1, Some(&configured), &pins)
                .unwrap()
                .hostname,
            "cfg.example"
        );

        // Anchor advancement drops departed members.
        store.set_anchor(Anchor::new(
            713_715,
            vec![AnchorEpoch {
                index: 1,
                members: HashSet::from([v2]),
            }],
        ));
        assert!(store.get(&v1).is_none());
    }

    #[test]
    fn rate_limiter_enforces_burst_and_refill() {
        let start = Instant::now();
        let mut rl = RateLimiter::new(ADDR_TOKEN_INTERVAL, ADDR_RATE_BURST);
        for _ in 0..ADDR_RATE_BURST {
            assert_eq!(rl.take_delay(start), Duration::ZERO);
        }
        // Sustained traffic after burst must advance at 1 msg per refill
        // interval (100 msgs per 10s), never double-crediting the delay.
        let mut now = start;
        let mut admitted = 0u32;
        while now.duration_since(start) < ADDR_RATE_INTERVAL {
            let delay = rl.take_delay(now);
            assert!(delay > Duration::ZERO);
            now += delay;
            if now.duration_since(start) <= ADDR_RATE_INTERVAL {
                admitted += 1;
            }
        }
        assert!(
            admitted <= MAX_VALIDATORS as u32,
            "sustained rate admitted {admitted} > {MAX_VALIDATORS} in 10s"
        );
    }

    #[tokio::test]
    async fn streams_exchange_announcements_and_tolerate_unsupported_peers() {
        let v1 = pubkey(1);
        let v2 = pubkey(2);
        let anchor = Anchor::new(
            713_715,
            vec![AnchorEpoch {
                index: 0,
                members: HashSet::from([v1, v2]),
            }],
        );
        let server_addrs = ValidatorAddrs::new(anchor.clone(), true);
        let client_addrs = ValidatorAddrs::new(anchor, true);

        let a1 = sign_announcement(&key(1), 713_715, 0, 1, &target(1, "127.0.0.1", 26656)).unwrap();
        let a2 = sign_announcement(&key(2), 713_715, 0, 1, &target(2, "127.0.0.1", 26657)).unwrap();
        server_addrs.receive(&a1.wire).unwrap();
        client_addrs.receive(&a2.wire).unwrap();

        let (server, client, s_run, c_run) = duplex_mux(server_config(), client_config()).await;

        let s_task = tokio::spawn({
            let server = server.clone();
            let addrs = server_addrs.clone();
            async move { serve_validator_addrs(&server, addrs).await }
        });
        let c_task = tokio::spawn({
            let client = client.clone();
            let addrs = client_addrs.clone();
            async move { run_validator_addrs_client(&client, addrs).await }
        });

        // Wait for both sides to receive each other's announcement.
        let mut s_rx = server_addrs.subscribe_changes();
        let mut c_rx = client_addrs.subscribe_changes();
        tokio::time::timeout(Duration::from_secs(5), async {
            while server_addrs.get(&v2).is_none() {
                s_rx.changed().await.unwrap();
            }
            while client_addrs.get(&v1).is_none() {
                c_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("announcements exchanged");

        assert_eq!(server_addrs.get(&v2).unwrap().target.port, 26657);
        assert_eq!(client_addrs.get(&v1).unwrap().target.port, 26656);

        s_task.abort();
        c_task.abort();
        c_run.abort();
        s_run.abort();

        // Unsupported peer (no kind 9 in remote mux config) does not error or break connection.
        let mut legacy_server_cfg = server_config();
        legacy_server_cfg.kinds.remove(&STREAM_VALIDATOR_ADDRS.kind);
        let (_s2, c2, s2_run, c2_run) = duplex_mux(
            Config {
                frame_size: legacy_server_cfg.frame_size,
                kinds: BTreeMap::from_iter(legacy_server_cfg.kinds),
            },
            client_config(),
        )
        .await;
        let c2_task = tokio::spawn({
            let c2 = c2.clone();
            let addrs = client_addrs.clone();
            async move { run_validator_addrs_client(&c2, addrs).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!c2_run.is_finished(), "mux must stay open for legacy peer");
        assert!(!s2_run.is_finished(), "legacy server mux must stay open");
        c2_task.abort();
        c2_run.abort();
        s2_run.abort();
    }

    #[tokio::test]
    async fn server_refuses_protocol_violations() {
        let v1 = pubkey(1);
        let anchor = Anchor::new(
            713_715,
            vec![AnchorEpoch {
                index: 0,
                members: HashSet::from([v1]),
            }],
        );
        let server_addrs = ValidatorAddrs::new(anchor, true);
        let a1 = sign_announcement(&key(1), 713_715, 0, 1, &target(1, "127.0.0.1", 26656)).unwrap();

        let msg = |epoch, announcement| ValidatorAddrMsg {
            epoch: Some(epoch),
            announcement,
        };
        for frames in [
            vec![msg(0, Some(a1.wire.clone()))],
            vec![msg(0, None), msg(1, Some(a1.wire))],
            vec![msg(0, None), msg(0, None)],
        ] {
            let (server, client, s_run, c_run) = duplex_mux(server_config(), client_config()).await;
            let addrs = server_addrs.clone();
            let s_task = tokio::spawn(async move { serve_validator_addrs(&server, addrs).await });
            let stream = STREAM_VALIDATOR_ADDRS.call(&client).await.unwrap();
            assert!(stream.send(&vec![0; 4097]).await.is_err());
            for frame in frames {
                send_msg(&stream, &frame).await.unwrap();
            }
            let err = tokio::time::timeout(Duration::from_secs(5), s_task)
                .await
                .unwrap()
                .unwrap()
                .unwrap_err();
            assert!(crate::serve::is_refused(&err));
            s_run.abort();
            c_run.abort();
        }
    }
}
