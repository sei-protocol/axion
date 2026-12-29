//! SIP-9 TLS 1.3 transport under a peer connection, in place of
//! SecretConnection's own sealing, with post-quantum algorithms alone:
//! ML-KEM-1024, configurable ML-DSA-65 or ML-DSA-87 (default), and
//! AES-256-GCM with SHA-384.
//!
//! Each node derives a persistent RFC 7250 raw public key from its node seed
//! and authenticates mutually (mTLS) during a fresh, non-resumable TLS 1.3
//! handshake. Callers may pin the peer's expected raw public key so mismatches
//! fail inside the TLS handshake itself. The SIP-9 session-proof handshake runs
//! on top using the RFC 9266 `tls-exporter` channel binding.
//!
//! A peer opens three connections, one for each [`Plane`], so a lost segment
//! of a lane block never blocks a vote, and follower catch-up never contends
//! with live validator lane dissemination.

use std::collections::HashSet;
use std::io::{Error, ErrorKind, Result};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{AlwaysResolvesClientRawPublicKeys, Resumption};
use rustls::crypto::aws_lc_rs::{self, sign::any_supported_type};
use rustls::crypto::{verify_tls13_signature_with_raw_key, WebPkiSupportedAlgorithms};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer,
    UnixTime,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{AlwaysResolvesServerRawPublicKeys, NoServerSessionStorage};
use rustls::sign::CertifiedKey;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, ServerConfig,
    SignatureScheme,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, BufStream, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};

use crate::secret::{Challenge, SecretConnection};

const CHANNEL_BINDING_LABEL: &[u8] = b"EXPORTER-Channel-Binding";
const IDENTITY_DOMAIN: &[u8] = b"SEI_GIGA_TLS_IDENTITY_V1";
const SERVER_NAME: &str = "sei-giga";

const TLS_RECORD_HANDSHAKE: u8 = 0x16;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const MAX_CLIENT_HELLO_BYTES: usize = 16 * 1024;
const TLS_VERSION_13: u16 = 0x0304;
const CIPHER_AES_256_GCM_SHA384: u16 = 0x1302;
const GROUP_MLKEM1024: u16 = 0x0202;
const MLKEM1024_KEY_SHARE_LEN: usize = 1568;
const CERT_TYPE_RAW_PUBLIC_KEY: u8 = 2;

const EXT_SUPPORTED_GROUPS: u16 = 10;
const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
const EXT_ALPN: u16 = 16;
const EXT_CLIENT_CERT_TYPE: u16 = 19;
const EXT_SERVER_CERT_TYPE: u16 = 20;
const EXT_PRE_SHARED_KEY: u16 = 41;
const EXT_EARLY_DATA: u16 = 42;
const EXT_SUPPORTED_VERSIONS: u16 = 43;
const EXT_POST_HANDSHAKE_AUTH: u16 = 49;
const EXT_SIGNATURE_ALGORITHMS_CERT: u16 = 50;
const EXT_KEY_SHARE: u16 = 51;

// RFC 9881 canonical DER SPKI headers (absent AlgorithmIdentifier parameters,
// BIT STRING with 0 unused bits).
const SPKI_HEADER_ML_DSA_65: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];
const SPKI_LEN_ML_DSA_65: usize = 1974;

const SPKI_HEADER_ML_DSA_87: [u8; 22] = [
    0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x13, 0x03, 0x82, 0x0a, 0x21, 0x00,
];
const SPKI_LEN_ML_DSA_87: usize = 2614;

/// What a connection carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Plane {
    /// Votes, QCs and consensus messages.
    Control,
    /// Live validator lane blocks.
    Bulk,
    /// Follower and lagging-peer road catch-up.
    Sync,
}

impl Plane {
    /// The SIP-9 ALPN protocol identifier for this plane.
    pub fn alpn(self) -> &'static [u8] {
        match self {
            Self::Control => b"sei-giga-control/2",
            Self::Bulk => b"sei-giga-bulk/2",
            Self::Sync => b"sei-giga-sync/2",
        }
    }

    fn from_alpn(alpn: &[u8]) -> Option<Self> {
        if alpn == Self::Control.alpn() {
            Some(Self::Control)
        } else if alpn == Self::Bulk.alpn() {
            Some(Self::Bulk)
        } else if alpn == Self::Sync.alpn() {
            Some(Self::Sync)
        } else {
            None
        }
    }

    /// Axion-only (off by default, pending a future SIP-9 amendment): formats the
    /// plane-scoped ALPN identifier `sei-giga-{control,bulk,sync}/<version>`.
    #[cfg(feature = "axion-multi-alpn")]
    pub fn alpn_for_version(self, version: u32) -> Result<Vec<u8>> {
        if version == 0 {
            return Err(other("ALPN wire version must be non-zero"));
        }
        let prefix = match self {
            Self::Control => "sei-giga-control/",
            Self::Bulk => "sei-giga-bulk/",
            Self::Sync => "sei-giga-sync/",
        };
        Ok(format!("{prefix}{version}").into_bytes())
    }

    /// Axion-only (off by default, pending a future SIP-9 amendment): parses a
    /// plane-scoped ALPN identifier `sei-giga-{control,bulk,sync}/<version>`
    /// where `<version>` is a canonical positive decimal integer.
    #[cfg(feature = "axion-multi-alpn")]
    pub fn parse_alpn(alpn: &[u8]) -> Option<(Self, u32)> {
        let (plane, rest) = if let Some(rest) = alpn.strip_prefix(b"sei-giga-control/") {
            (Self::Control, rest)
        } else if let Some(rest) = alpn.strip_prefix(b"sei-giga-bulk/") {
            (Self::Bulk, rest)
        } else {
            (Self::Sync, alpn.strip_prefix(b"sei-giga-sync/")?)
        };
        if rest.is_empty() || rest[0] == b'0' || !rest.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let version: u32 = std::str::from_utf8(rest).ok()?.parse().ok()?;
        (version > 0).then_some((plane, version))
    }
}

/// Default SIP-9 wire version (`sei-giga-{plane}/2`).
#[cfg(feature = "axion-multi-alpn")]
pub const SIP9_WIRE_VERSION: u32 = 2;

/// Upper bound on ALPN wire versions offered on a single plane connection.
#[cfg(feature = "axion-multi-alpn")]
pub const MAX_ALPN_VERSIONS: usize = 8;

/// Axion-only (off by default, pending a future SIP-9 amendment): ordered list of
/// wire protocol versions offered or accepted on a single plane connection,
/// highest-preferred first.
#[cfg(feature = "axion-multi-alpn")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlpnVersions(Vec<u32>);

#[cfg(feature = "axion-multi-alpn")]
impl AlpnVersions {
    /// Validates a non-empty, duplicate-free list of positive wire versions
    /// (at most [`MAX_ALPN_VERSIONS`]) and stores them highest-version-first so
    /// ALPN negotiation always selects the highest mutually supported version.
    pub fn new(mut versions: Vec<u32>) -> Result<Self> {
        if versions.is_empty() || versions.len() > MAX_ALPN_VERSIONS {
            return Err(other(format!(
                "ALPN version list must contain 1..={MAX_ALPN_VERSIONS} entries"
            )));
        }
        let mut seen = HashSet::with_capacity(versions.len());
        for &v in &versions {
            if v == 0 || !seen.insert(v) {
                return Err(other("ALPN wire versions must be non-zero and unique"));
            }
        }
        versions.sort_unstable_by(|a, b| b.cmp(a));
        Ok(Self(versions))
    }

    /// Single-version SIP-9 default (`[2]`), wire-identical to `sei-chain`.
    pub fn sip9_default() -> Self {
        Self(vec![SIP9_WIRE_VERSION])
    }

    /// The configured wire versions in preference order.
    pub fn versions(&self) -> &[u32] {
        &self.0
    }
}

/// Post-quantum signature algorithm for TLS 1.3 raw public key mTLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SigAlg {
    /// NIST FIPS 204 ML-DSA-65 (Category 3).
    MlDsa65,
    /// NIST FIPS 204 ML-DSA-87 (Category 5, CNSA 2.0).
    MlDsa87,
}

impl SigAlg {
    /// Parses a signature algorithm name (`ml-dsa-65` or `ml-dsa-87`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ml-dsa-65" | "mldsa65" => Some(Self::MlDsa65),
            "ml-dsa-87" | "mldsa87" => Some(Self::MlDsa87),
            _ => None,
        }
    }

    fn scheme(self) -> SignatureScheme {
        match self {
            Self::MlDsa65 => SignatureScheme::ML_DSA_65,
            Self::MlDsa87 => SignatureScheme::ML_DSA_87,
        }
    }

    fn wire_code(self) -> u16 {
        match self {
            Self::MlDsa65 => 0x0905,
            Self::MlDsa87 => 0x0906,
        }
    }

    fn signing_alg(self) -> &'static ::aws_lc_rs::signature::PqdsaSigningAlgorithm {
        match self {
            Self::MlDsa65 => &::aws_lc_rs::signature::ML_DSA_65_SIGNING,
            Self::MlDsa87 => &::aws_lc_rs::signature::ML_DSA_87_SIGNING,
        }
    }

    fn domain_tag(self) -> &'static [u8] {
        match self {
            Self::MlDsa65 => b"ml-dsa-65",
            Self::MlDsa87 => b"ml-dsa-87",
        }
    }

    fn is_canonical_spki(self, spki: &[u8]) -> bool {
        match self {
            Self::MlDsa65 => {
                spki.len() == SPKI_LEN_ML_DSA_65 && spki.starts_with(&SPKI_HEADER_ML_DSA_65)
            }
            Self::MlDsa87 => {
                spki.len() == SPKI_LEN_ML_DSA_87 && spki.starts_with(&SPKI_HEADER_ML_DSA_87)
            }
        }
    }
}

static ON: OnceLock<bool> = OnceLock::new();
static ALG: OnceLock<SigAlg> = OnceLock::new();

/// Configures process-wide P2P TLS transport and signature algorithm from
/// parsed config before any connection is opened.
pub fn init(tls_enabled: bool, alg: SigAlg) -> std::result::Result<(), String> {
    if let Some(&prev) = ON.get() {
        if prev != tls_enabled {
            return Err(format!("TLS transport already initialized as {prev}"));
        }
    }
    if let Some(&prev) = ALG.get() {
        if prev != alg {
            return Err(format!(
                "TLS signature algorithm already initialized as {prev:?}"
            ));
        }
    }
    let _ = ON.set(tls_enabled);
    if ON.get() != Some(&tls_enabled) {
        return Err(format!(
            "TLS transport already initialized as {}",
            ON.get().copied().unwrap_or_default()
        ));
    }
    let _ = ALG.set(alg);
    if ALG.get() != Some(&alg) {
        return Err(format!(
            "TLS signature algorithm already initialized as {:?}",
            ALG.get()
        ));
    }
    Ok(())
}

/// Whether this process's peer connections run over TLS: `AXION_TRANSPORT`
/// is `tls`. Every node of a network must agree.
///
/// # Panics
///
/// When `AXION_TRANSPORT` is set to anything else, which would otherwise
/// leave the node on a transport its peers do not speak.
pub fn enabled() -> bool {
    *ON.get_or_init(|| match std::env::var("AXION_TRANSPORT").as_deref() {
        Ok("tls") => true,
        Ok("")
        | Ok("secret-connection")
        | Ok("secret_connection")
        | Err(std::env::VarError::NotPresent) => false,
        other => panic!("AXION_TRANSPORT is {other:?}: only `tls` or `secret-connection` is known"),
    })
}

/// The TLS raw-public-key signature algorithm configured via
/// `AXION_TLS_SIG_ALG` (`ml-dsa-65` or `ml-dsa-87`, default `ml-dsa-87`).
///
/// # Panics
///
/// When `AXION_TLS_SIG_ALG` is set to an unknown algorithm name.
pub fn sig_alg() -> SigAlg {
    *ALG.get_or_init(|| match std::env::var("AXION_TLS_SIG_ALG").as_deref() {
        Ok("") | Err(std::env::VarError::NotPresent) => SigAlg::MlDsa87,
        Ok(raw) => SigAlg::parse(raw).unwrap_or_else(|| {
            panic!("AXION_TLS_SIG_ALG is {raw:?}: expected `ml-dsa-65` or `ml-dsa-87`")
        }),
        other => panic!("AXION_TLS_SIG_ALG is {other:?}: expected `ml-dsa-65` or `ml-dsa-87`"),
    })
}

/// A `TcpStream` preceded by buffered ClientHello bytes already inspected by
/// the server before handing the stream to `rustls`.
pub struct PrefixedTcp {
    prefix: Vec<u8>,
    pos: usize,
    io: TcpStream,
}

impl PrefixedTcp {
    fn new(io: TcpStream, prefix: Vec<u8>) -> Self {
        Self { prefix, pos: 0, io }
    }
}

impl AsyncRead for PrefixedTcp {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let avail = &this.prefix[this.pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.pos += n;
            if this.pos == this.prefix.len() {
                this.prefix = Vec::new();
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedTcp {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

/// A peer socket, plain or under TLS.
pub enum Io {
    Tcp(TcpStream),
    Tls(Box<BufStream<TlsStream<PrefixedTcp>>>),
}

impl AsyncRead for Io {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<Result<()>> {
        match self.get_mut() {
            Self::Tcp(io) => Pin::new(io).poll_read(cx, buf),
            Self::Tls(io) => Pin::new(io).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Io {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<Result<usize>> {
        match self.get_mut() {
            Self::Tcp(io) => Pin::new(io).poll_write(cx, buf),
            Self::Tls(io) => Pin::new(io).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        match self.get_mut() {
            Self::Tcp(io) => Pin::new(io).poll_flush(cx),
            Self::Tls(io) => Pin::new(io).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        match self.get_mut() {
            Self::Tcp(io) => Pin::new(io).poll_shutdown(cx),
            Self::Tls(io) => Pin::new(io).poll_shutdown(cx),
        }
    }
}

fn other(e: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Error {
    Error::new(ErrorKind::InvalidData, e)
}

/// Verifies a peer's canonical RFC 7250 / RFC 9881 raw public key and optional
/// exact SPKI pin.
#[derive(Debug)]
struct RpkVerifier {
    alg: SigAlg,
    algs: WebPkiSupportedAlgorithms,
    pin: Option<Vec<u8>>,
}

impl RpkVerifier {
    fn check_rpk(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> std::result::Result<(), rustls::Error> {
        if !intermediates.is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::BadEncoding,
            ));
        }
        if !self.alg.is_canonical_spki(end_entity.as_ref()) {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::BadEncoding,
            ));
        }
        if let Some(expected) = &self.pin {
            if end_entity.as_ref() != expected.as_slice() {
                return Err(rustls::Error::InvalidCertificate(
                    CertificateError::ApplicationVerificationFailure,
                ));
            }
        }
        Ok(())
    }
}

impl ServerCertVerifier for RpkVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        self.check_rpk(end_entity, intermediates)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.3 only".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        let key = SubjectPublicKeyInfoDer::from(cert.as_ref());
        verify_tls13_signature_with_raw_key(message, &key, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

impl ClientCertVerifier for RpkVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> std::result::Result<ClientCertVerified, rustls::Error> {
        self.check_rpk(end_entity, intermediates)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.3 only".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        let key = SubjectPublicKeyInfoDer::from(cert.as_ref());
        verify_tls13_signature_with_raw_key(message, &key, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

fn provider_for(alg: SigAlg) -> Result<Arc<rustls::crypto::CryptoProvider>> {
    static ML_DSA_65: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    static ML_DSA_87: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    let slot = match alg {
        SigAlg::MlDsa65 => &ML_DSA_65,
        SigAlg::MlDsa87 => &ML_DSA_87,
    };
    if let Some(p) = slot.get() {
        return Ok(p.clone());
    }
    // Exclusive post-quantum profile with no classical fallback.
    let default = aws_lc_rs::default_provider();
    let entry = default
        .signature_verification_algorithms
        .mapping
        .iter()
        .copied()
        .find(|(scheme, _)| *scheme == alg.scheme())
        .ok_or_else(|| other(format!("no {:?} in the TLS provider", alg.scheme())))?;
    let provider = Arc::new(rustls::crypto::CryptoProvider {
        cipher_suites: vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
        kx_groups: vec![aws_lc_rs::kx_group::MLKEM1024],
        signature_verification_algorithms: WebPkiSupportedAlgorithms {
            all: entry.1,
            mapping: Box::leak(Box::new([entry])),
        },
        ..default
    });
    Ok(slot.get_or_init(|| provider).clone())
}

/// A node's persistent post-quantum TLS identity (RFC 7250 raw public key).
#[derive(Clone)]
pub struct Identity {
    alg: SigAlg,
    rpk: Vec<u8>,
    certified: Arc<CertifiedKey>,
    provider: Arc<rustls::crypto::CryptoProvider>,
    server: Arc<ServerConfig>,
}

impl Identity {
    /// Deterministically derives a persistent TLS identity from the node's
    /// 32-byte `seed` and configured signature algorithm `alg` per SIP-9 §2.
    pub fn from_seed(seed: &[u8; 32], alg: SigAlg) -> Result<Self> {
        let provider = provider_for(alg)?;
        let mut hasher = Sha256::new();
        hasher.update(IDENTITY_DOMAIN);
        hasher.update(alg.domain_tag());
        hasher.update(seed);
        let tls_seed: [u8; 32] = hasher.finalize().into();

        let pair = ::aws_lc_rs::signature::PqdsaKeyPair::from_seed(alg.signing_alg(), &tls_seed)
            .map_err(|_| other("derive the TLS key"))?
            .to_pkcs8v1()
            .map_err(|_| other("encode the TLS key"))?;
        let pkcs8 = PrivatePkcs8KeyDer::from(pair.as_ref().to_vec());
        let key = any_supported_type(&PrivateKeyDer::Pkcs8(pkcs8)).map_err(other)?;
        let public = key
            .public_key()
            .ok_or_else(|| other("no public key for the TLS key"))?;
        let rpk = public.to_vec();
        if !alg.is_canonical_spki(&rpk) {
            return Err(other("derived TLS raw public key is not canonical SPKI"));
        }
        let certified = Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(rpk.clone())],
            key,
        ));
        let server = build_server_config(&provider, alg, &certified, None)?;
        Ok(Self {
            alg,
            rpk,
            certified,
            provider,
            server,
        })
    }

    /// The signature algorithm of this identity.
    pub fn alg(&self) -> SigAlg {
        self.alg
    }

    /// The DER-encoded SubjectPublicKeyInfo (RFC 7250 raw public key).
    pub fn rpk(&self) -> &[u8] {
        &self.rpk
    }
}

fn build_server_config_with_alpns(
    provider: &Arc<rustls::crypto::CryptoProvider>,
    alg: SigAlg,
    certified: &Arc<CertifiedKey>,
    pin: Option<&[u8]>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<Arc<ServerConfig>> {
    let verifier = Arc::new(RpkVerifier {
        alg,
        algs: provider.signature_verification_algorithms,
        pin: pin.map(<[u8]>::to_vec),
    });
    let mut server = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(other)?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(
            certified.clone(),
        )));
    server.alpn_protocols = alpn_protocols;
    server.send_tls13_tickets = 0;
    server.session_storage = Arc::new(NoServerSessionStorage {});
    server.max_early_data_size = 0;
    Ok(Arc::new(server))
}

fn build_server_config(
    provider: &Arc<rustls::crypto::CryptoProvider>,
    alg: SigAlg,
    certified: &Arc<CertifiedKey>,
    pin: Option<&[u8]>,
) -> Result<Arc<ServerConfig>> {
    build_server_config_with_alpns(
        provider,
        alg,
        certified,
        pin,
        vec![
            Plane::Control.alpn().to_vec(),
            Plane::Bulk.alpn().to_vec(),
            Plane::Sync.alpn().to_vec(),
        ],
    )
}

fn build_client_config_with_alpns(
    provider: &Arc<rustls::crypto::CryptoProvider>,
    alg: SigAlg,
    certified: &Arc<CertifiedKey>,
    alpn_protocols: Vec<Vec<u8>>,
    pin: Option<&[u8]>,
) -> Result<Arc<ClientConfig>> {
    let verifier = Arc::new(RpkVerifier {
        alg,
        algs: provider.signature_verification_algorithms,
        pin: pin.map(<[u8]>::to_vec),
    });
    let mut client = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(other)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(
            certified.clone(),
        )));
    client.alpn_protocols = alpn_protocols;
    client.resumption = Resumption::disabled();
    client.enable_early_data = false;
    Ok(Arc::new(client))
}

fn build_client_config(
    provider: &Arc<rustls::crypto::CryptoProvider>,
    alg: SigAlg,
    certified: &Arc<CertifiedKey>,
    plane: Plane,
    pin: Option<&[u8]>,
) -> Result<Arc<ClientConfig>> {
    build_client_config_with_alpns(provider, alg, certified, vec![plane.alpn().to_vec()], pin)
}

/// Reads the initial TLS ClientHello record(s) from `io`, enforces SIP-9 §2
/// and §6 strict offer rules, and returns the exact raw bytes to replay into
/// `rustls`.
async fn read_and_validate_client_hello(
    io: &mut TcpStream,
    alg: SigAlg,
    allow_multi_alpn: bool,
) -> Result<Vec<u8>> {
    let mut raw = Vec::with_capacity(2048);
    let mut handshake = Vec::with_capacity(2048);
    let mut expected_msg_len: Option<usize> = None;

    loop {
        let mut hdr = [0u8; 5];
        io.read_exact(&mut hdr).await?;
        if hdr[0] != TLS_RECORD_HANDSHAKE {
            return Err(other("expected TLS handshake record"));
        }
        let rec_ver = u16::from_be_bytes([hdr[1], hdr[2]]);
        if rec_ver != 0x0301 && rec_ver != 0x0303 {
            return Err(other("unexpected TLS record legacy version"));
        }
        let rec_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
        if rec_len == 0 || raw.len() + 5 + rec_len > MAX_CLIENT_HELLO_BYTES {
            return Err(other("ClientHello record length out of range"));
        }
        raw.extend_from_slice(&hdr);
        let start = raw.len();
        raw.resize(start + rec_len, 0);
        io.read_exact(&mut raw[start..]).await?;
        handshake.extend_from_slice(&raw[start..]);

        if expected_msg_len.is_none() && handshake.len() >= 4 {
            if handshake[0] != TLS_HANDSHAKE_CLIENT_HELLO {
                return Err(other("expected TLS ClientHello"));
            }
            let len = (usize::from(handshake[1]) << 16)
                | (usize::from(handshake[2]) << 8)
                | usize::from(handshake[3]);
            if len == 0 || 4 + len > MAX_CLIENT_HELLO_BYTES {
                return Err(other("ClientHello length out of range"));
            }
            expected_msg_len = Some(4 + len);
        }
        if let Some(total) = expected_msg_len {
            if handshake.len() >= total {
                validate_client_hello_body(&handshake[4..total], alg, allow_multi_alpn)?;
                return Ok(raw);
            }
        }
    }
}

fn take_bytes<'a>(buf: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    if buf.len() < n {
        return Err(other("truncated ClientHello"));
    }
    let (head, tail) = buf.split_at(n);
    *buf = tail;
    Ok(head)
}

fn take_u8(buf: &mut &[u8]) -> Result<u8> {
    Ok(take_bytes(buf, 1)?[0])
}

fn take_u16(buf: &mut &[u8]) -> Result<u16> {
    let b = take_bytes(buf, 2)?;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

fn take_vec_u8<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8]> {
    let len = usize::from(take_u8(buf)?);
    take_bytes(buf, len)
}

fn take_vec_u16<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8]> {
    let len = usize::from(take_u16(buf)?);
    take_bytes(buf, len)
}

/// Validates a parsed ClientHello body against SIP-9 §2 and §6:
/// exact single version, cipher suite, group, key share, signature scheme,
/// raw-public-key cert types, and valid plane ALPN offer(s).
fn validate_client_hello_body(mut body: &[u8], alg: SigAlg, allow_multi_alpn: bool) -> Result<()> {
    let legacy_version = take_u16(&mut body)?;
    if legacy_version != 0x0303 {
        return Err(other("ClientHello legacy_version must be 0x0303"));
    }
    let _random = take_bytes(&mut body, 32)?;
    let _session_id = take_vec_u8(&mut body)?;

    let suites = take_vec_u16(&mut body)?;
    if suites != CIPHER_AES_256_GCM_SHA384.to_be_bytes() {
        return Err(other("ClientHello must offer only TLS_AES_256_GCM_SHA384"));
    }

    let compression = take_vec_u8(&mut body)?;
    if compression != [0x00] {
        return Err(other("ClientHello legacy_compression_methods must be [0]"));
    }

    let mut exts = take_vec_u16(&mut body)?;
    if !body.is_empty() {
        return Err(other("trailing bytes after ClientHello extensions"));
    }

    let mut seen = HashSet::new();
    let mut has_versions = false;
    let mut has_groups = false;
    let mut has_key_share = false;
    let mut has_sig_algs = false;
    let mut has_client_cert_type = false;
    let mut has_server_cert_type = false;
    let mut has_alpn = false;

    let want_sig = alg.wire_code().to_be_bytes();

    while !exts.is_empty() {
        let ext_type = take_u16(&mut exts)?;
        let mut ext_data = take_vec_u16(&mut exts)?;
        if !seen.insert(ext_type) {
            return Err(other("duplicate ClientHello extension"));
        }
        match ext_type {
            EXT_SUPPORTED_VERSIONS => {
                let list = take_vec_u8(&mut ext_data)?;
                if !ext_data.is_empty() || list != TLS_VERSION_13.to_be_bytes() {
                    return Err(other("ClientHello must offer only TLS 1.3"));
                }
                has_versions = true;
            }
            EXT_SUPPORTED_GROUPS => {
                let list = take_vec_u16(&mut ext_data)?;
                if !ext_data.is_empty() || list != GROUP_MLKEM1024.to_be_bytes() {
                    return Err(other("ClientHello must offer only MLKEM1024"));
                }
                has_groups = true;
            }
            EXT_KEY_SHARE => {
                let mut shares = take_vec_u16(&mut ext_data)?;
                if !ext_data.is_empty() {
                    return Err(other("malformed key_share extension"));
                }
                let group = take_u16(&mut shares)?;
                let share = take_vec_u16(&mut shares)?;
                if !shares.is_empty()
                    || group != GROUP_MLKEM1024
                    || share.len() != MLKEM1024_KEY_SHARE_LEN
                {
                    return Err(other("ClientHello must offer one MLKEM1024 key share"));
                }
                has_key_share = true;
            }
            EXT_SIGNATURE_ALGORITHMS => {
                let list = take_vec_u16(&mut ext_data)?;
                if !ext_data.is_empty() || list != want_sig {
                    return Err(other(
                        "ClientHello must offer only the configured ML-DSA scheme",
                    ));
                }
                has_sig_algs = true;
            }
            EXT_SIGNATURE_ALGORITHMS_CERT => {
                let list = take_vec_u16(&mut ext_data)?;
                if !ext_data.is_empty() || list != want_sig {
                    return Err(other(
                        "ClientHello signature_algorithms_cert must match configured ML-DSA scheme",
                    ));
                }
            }
            EXT_CLIENT_CERT_TYPE => {
                let list = take_vec_u8(&mut ext_data)?;
                if !ext_data.is_empty() || list != [CERT_TYPE_RAW_PUBLIC_KEY] {
                    return Err(other(
                        "ClientHello client_certificate_type must offer only RawPublicKey",
                    ));
                }
                has_client_cert_type = true;
            }
            EXT_SERVER_CERT_TYPE => {
                let list = take_vec_u8(&mut ext_data)?;
                if !ext_data.is_empty() || list != [CERT_TYPE_RAW_PUBLIC_KEY] {
                    return Err(other(
                        "ClientHello server_certificate_type must offer only RawPublicKey",
                    ));
                }
                has_server_cert_type = true;
            }
            EXT_ALPN => {
                let mut list = take_vec_u16(&mut ext_data)?;
                if !ext_data.is_empty() {
                    return Err(other("malformed ALPN extension"));
                }
                if !allow_multi_alpn {
                    let proto = take_vec_u8(&mut list)?;
                    if !list.is_empty() || Plane::from_alpn(proto).is_none() {
                        return Err(other("ClientHello must offer exactly one SIP-9 plane ALPN"));
                    }
                } else {
                    #[cfg(feature = "axion-multi-alpn")]
                    {
                        let mut plane: Option<Plane> = None;
                        let mut seen_versions = HashSet::new();
                        let mut count = 0usize;
                        while !list.is_empty() {
                            count += 1;
                            if count > MAX_ALPN_VERSIONS {
                                return Err(other("ClientHello offers too many ALPN versions"));
                            }
                            let proto = take_vec_u8(&mut list)?;
                            let Some((p, v)) = Plane::parse_alpn(proto) else {
                                return Err(other("ClientHello contains invalid plane ALPN"));
                            };
                            if let Some(first_plane) = plane {
                                if p != first_plane {
                                    return Err(other(
                                        "ClientHello ALPN versions must stay on a single plane",
                                    ));
                                }
                            } else {
                                plane = Some(p);
                            }
                            if !seen_versions.insert(v) {
                                return Err(other("ClientHello contains duplicate ALPN version"));
                            }
                        }
                        if count == 0 {
                            return Err(other("ClientHello ALPN list is empty"));
                        }
                    }
                    #[cfg(not(feature = "axion-multi-alpn"))]
                    unreachable!("allow_multi_alpn is only true under axion-multi-alpn");
                }
                has_alpn = true;
            }
            EXT_PRE_SHARED_KEY | EXT_EARLY_DATA | EXT_POST_HANDSHAKE_AUTH => {
                return Err(other(
                    "ClientHello must not offer PSK, early data, or post-handshake auth",
                ));
            }
            _ => {}
        }
    }

    if !(has_versions
        && has_groups
        && has_key_share
        && has_sig_algs
        && has_client_cert_type
        && has_server_cert_type
        && has_alpn)
    {
        return Err(other("ClientHello missing required SIP-9 extension"));
    }
    Ok(())
}

/// Opens a mutually authenticated SIP-9 TLS 1.3 session to the peer that
/// accepted `io`, for `plane`, optionally pinning the peer's expected raw
/// public key. Returns the wrapped connection (whose `challenge` is the
/// RFC 9266 `tls-exporter` channel binding) and the peer's verified raw
/// public key.
pub async fn connect(
    io: TcpStream,
    plane: Plane,
    local: &Identity,
    pin: Option<&[u8]>,
) -> Result<(SecretConnection<Io>, Vec<u8>)> {
    let config = build_client_config(&local.provider, local.alg, &local.certified, plane, pin)?;
    let name = ServerName::try_from(SERVER_NAME).map_err(other)?;
    let tls = TlsConnector::from(config)
        .connect(name, PrefixedTcp::new(io, Vec::new()))
        .await?;
    let peer_rpk = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|c| c.as_ref().to_vec())
        .ok_or_else(|| other("the peer presented no raw public key"))?;
    let challenge = tls
        .get_ref()
        .1
        .export_keying_material([0; 32], CHANNEL_BINDING_LABEL, Some(b""))
        .map_err(other)?;
    Ok((wrap(TlsStream::Client(tls), challenge), peer_rpk))
}

/// Takes a mutually authenticated SIP-9 TLS 1.3 session the peer that dialled
/// `io` opens, enforcing strict ClientHello rules, and returning the
/// connection, the plane it named, and its verified raw public key.
pub async fn accept(
    mut io: TcpStream,
    local: &Identity,
    pin: Option<&[u8]>,
) -> Result<(SecretConnection<Io>, Plane, Vec<u8>)> {
    let prefix = read_and_validate_client_hello(&mut io, local.alg, false).await?;
    let server = match pin {
        Some(expected) => {
            build_server_config(&local.provider, local.alg, &local.certified, Some(expected))?
        }
        None => local.server.clone(),
    };
    let tls = TlsAcceptor::from(server)
        .accept(PrefixedTcp::new(io, prefix))
        .await?;
    let plane = tls
        .get_ref()
        .1
        .alpn_protocol()
        .and_then(Plane::from_alpn)
        .ok_or_else(|| other("the peer names no plane"))?;
    let peer_rpk = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|c| c.as_ref().to_vec())
        .ok_or_else(|| other("the peer presented no raw public key"))?;
    let challenge = tls
        .get_ref()
        .1
        .export_keying_material([0; 32], CHANNEL_BINDING_LABEL, Some(b""))
        .map_err(other)?;
    Ok((wrap(TlsStream::Server(tls), challenge), plane, peer_rpk))
}

/// Axion-only (off by default, pending a future SIP-9 amendment): opens a
/// mutually authenticated TLS 1.3 session for `plane` offering multiple
/// plane-scoped wire versions in `versions` preference order.
///
/// Default callers should keep using [`connect`] to stay wire-identical and
/// interoperable with SIP-9 `sei-chain` peers.
#[cfg(feature = "axion-multi-alpn")]
pub async fn connect_with_versions(
    io: TcpStream,
    plane: Plane,
    local: &Identity,
    pin: Option<&[u8]>,
    versions: &AlpnVersions,
) -> Result<(SecretConnection<Io>, u32, Vec<u8>)> {
    let alpns = versions
        .versions()
        .iter()
        .map(|&v| plane.alpn_for_version(v))
        .collect::<Result<Vec<_>>>()?;
    let config =
        build_client_config_with_alpns(&local.provider, local.alg, &local.certified, alpns, pin)?;
    let name = ServerName::try_from(SERVER_NAME).map_err(other)?;
    let tls = TlsConnector::from(config)
        .connect(name, PrefixedTcp::new(io, Vec::new()))
        .await?;
    let (negotiated_plane, version) = tls
        .get_ref()
        .1
        .alpn_protocol()
        .and_then(Plane::parse_alpn)
        .ok_or_else(|| other("the peer negotiated no valid plane ALPN"))?;
    if negotiated_plane != plane || !versions.versions().contains(&version) {
        return Err(other(
            "the peer negotiated an unexpected plane or ALPN version",
        ));
    }
    let peer_rpk = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|c| c.as_ref().to_vec())
        .ok_or_else(|| other("the peer presented no raw public key"))?;
    let challenge = tls
        .get_ref()
        .1
        .export_keying_material([0; 32], CHANNEL_BINDING_LABEL, Some(b""))
        .map_err(other)?;
    Ok((wrap(TlsStream::Client(tls), challenge), version, peer_rpk))
}

/// Axion-only (off by default, pending a future SIP-9 amendment): accepts a
/// mutually authenticated TLS 1.3 session offering one or more wire versions
/// for a single plane, negotiating the highest version mutually supported in
/// `versions`.
///
/// Default callers should keep using [`accept`] to enforce strict SIP-9
/// single-ALPN offers.
#[cfg(feature = "axion-multi-alpn")]
pub async fn accept_with_versions(
    mut io: TcpStream,
    local: &Identity,
    pin: Option<&[u8]>,
    versions: &AlpnVersions,
) -> Result<(SecretConnection<Io>, Plane, u32, Vec<u8>)> {
    let prefix = read_and_validate_client_hello(&mut io, local.alg, true).await?;
    let mut alpns = Vec::with_capacity(versions.versions().len() * 3);
    for plane in [Plane::Control, Plane::Bulk, Plane::Sync] {
        for &v in versions.versions() {
            alpns.push(plane.alpn_for_version(v)?);
        }
    }
    let server =
        build_server_config_with_alpns(&local.provider, local.alg, &local.certified, pin, alpns)?;
    let tls = TlsAcceptor::from(server)
        .accept(PrefixedTcp::new(io, prefix))
        .await?;
    let (plane, version) = tls
        .get_ref()
        .1
        .alpn_protocol()
        .and_then(Plane::parse_alpn)
        .ok_or_else(|| other("the peer names no valid plane ALPN"))?;
    if !versions.versions().contains(&version) {
        return Err(other("negotiated ALPN version is not in accepted set"));
    }
    let peer_rpk = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|c| c.as_ref().to_vec())
        .ok_or_else(|| other("the peer presented no raw public key"))?;
    let challenge = tls
        .get_ref()
        .1
        .export_keying_material([0; 32], CHANNEL_BINDING_LABEL, Some(b""))
        .map_err(other)?;
    Ok((
        wrap(TlsStream::Server(tls), challenge),
        plane,
        version,
        peer_rpk,
    ))
}

fn wrap(tls: TlsStream<PrefixedTcp>, challenge: Challenge) -> SecretConnection<Io> {
    SecretConnection::sealed_below(
        Io::Tls(Box::new(BufStream::with_capacity(64 << 10, 16 << 10, tls))),
        challenge,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{CipherSuite, NamedGroup};
    use tokio::net::TcpListener;

    #[test]
    fn plane_alpns_match_sip9() {
        assert_eq!(Plane::Control.alpn(), b"sei-giga-control/2");
        assert_eq!(Plane::Bulk.alpn(), b"sei-giga-bulk/2");
        assert_eq!(Plane::Sync.alpn(), b"sei-giga-sync/2");
    }

    #[test]
    fn sip9_spki_fingerprints_match_encoding_check() {
        let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
        let id87 = Identity::from_seed(&seed, SigAlg::MlDsa87).unwrap();
        let id65 = Identity::from_seed(&seed, SigAlg::MlDsa65).unwrap();
        assert_eq!(id87.rpk().len(), SPKI_LEN_ML_DSA_87);
        assert_eq!(id65.rpk().len(), SPKI_LEN_ML_DSA_65);
        assert_eq!(
            hex::encode(Sha256::digest(id87.rpk())),
            "b4809ea6787ba2d4d58ec5d54080481865989515d578a07ea05372f9fd23a2ce"
        );
        assert_eq!(
            hex::encode(Sha256::digest(id65.rpk())),
            "605f852011ab34786070599b9dca38206aaecd79d04fea260b7485680ef7fa42"
        );
    }

    #[test]
    fn canonical_spki_check_rejects_malformed_keys() {
        let id = Identity::from_seed(&[9; 32], SigAlg::MlDsa87).unwrap();
        assert!(SigAlg::MlDsa87.is_canonical_spki(id.rpk()));
        assert!(!SigAlg::MlDsa65.is_canonical_spki(id.rpk()));

        let mut trailing = id.rpk().to_vec();
        trailing.push(0);
        assert!(!SigAlg::MlDsa87.is_canonical_spki(&trailing));

        let mut bad_unused_bits = id.rpk().to_vec();
        bad_unused_bits[21] = 1;
        assert!(!SigAlg::MlDsa87.is_canonical_spki(&bad_unused_bits));
    }

    #[test]
    fn identity_from_seed_is_persistent_and_algorithm_separated() {
        let a1 = Identity::from_seed(&[1; 32], SigAlg::MlDsa65).unwrap();
        let a2 = Identity::from_seed(&[1; 32], SigAlg::MlDsa65).unwrap();
        let b = Identity::from_seed(&[2; 32], SigAlg::MlDsa65).unwrap();
        let c = Identity::from_seed(&[1; 32], SigAlg::MlDsa87).unwrap();
        assert_eq!(a1.rpk(), a2.rpk());
        assert_ne!(a1.rpk(), b.rpk());
        assert_ne!(a1.rpk(), c.rpk());
    }

    #[tokio::test]
    async fn both_sig_algs_use_post_quantum_algorithms_alone() {
        // id-ml-dsa-65 = 2.16.840.1.101.3.4.3.18, id-ml-dsa-87 = ...19
        let cases = [
            (
                SigAlg::MlDsa65,
                [
                    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
                ],
            ),
            (
                SigAlg::MlDsa87,
                [
                    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
                ],
            ),
        ];
        for (alg, oid) in cases {
            let client_id = Identity::from_seed(&[1; 32], alg).unwrap();
            let server_id = Identity::from_seed(&[2; 32], alg).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let accepted = tokio::spawn({
                let server_id = server_id.clone();
                async move {
                    let (mut io, _) = listener.accept().await.unwrap();
                    let prefix = read_and_validate_client_hello(&mut io, alg, false)
                        .await
                        .unwrap();
                    TlsAcceptor::from(server_id.server)
                        .accept(PrefixedTcp::new(io, prefix))
                        .await
                        .unwrap()
                }
            });
            let config = build_client_config(
                &client_id.provider,
                client_id.alg,
                &client_id.certified,
                Plane::Control,
                Some(server_id.rpk()),
            )
            .unwrap();
            let io = TcpStream::connect(addr).await.unwrap();
            let name = ServerName::try_from(SERVER_NAME).unwrap();
            let tls = TlsConnector::from(config)
                .connect(name, PrefixedTcp::new(io, Vec::new()))
                .await
                .unwrap();
            let srv = accepted.await.unwrap();
            let session = tls.get_ref().1;
            assert_eq!(
                session.negotiated_cipher_suite().unwrap().suite(),
                CipherSuite::TLS13_AES_256_GCM_SHA384
            );
            assert_eq!(
                session.negotiated_key_exchange_group().unwrap().name(),
                NamedGroup::MLKEM1024
            );
            let server_key = session.peer_certificates().unwrap()[0].as_ref();
            let client_key = srv.get_ref().1.peer_certificates().unwrap()[0].as_ref();
            assert_eq!(server_key, server_id.rpk());
            assert_eq!(client_key, client_id.rpk());
            assert!(server_key.windows(oid.len()).any(|w| w == oid));
            assert!(client_key.windows(oid.len()).any(|w| w == oid));
        }
    }

    #[tokio::test]
    async fn all_three_planes_hold_distinct_challenges() {
        let client_id = Identity::from_seed(&[1; 32], SigAlg::MlDsa65).unwrap();
        let server_id = Identity::from_seed(&[2; 32], SigAlg::MlDsa65).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut challenges = Vec::new();
        for plane in [Plane::Control, Plane::Bulk, Plane::Sync] {
            let dialled = async {
                connect(
                    TcpStream::connect(addr).await.unwrap(),
                    plane,
                    &client_id,
                    Some(server_id.rpk()),
                )
                .await
            };
            let accepted = async {
                accept(
                    listener.accept().await.unwrap().0,
                    &server_id,
                    Some(client_id.rpk()),
                )
                .await
            };
            let (dialled, accepted) = tokio::join!(dialled, accepted);
            let ((dialled, s_rpk), (accepted, named, c_rpk)) =
                (dialled.unwrap(), accepted.unwrap());
            assert_eq!(named, plane);
            assert_eq!(s_rpk, server_id.rpk());
            assert_eq!(c_rpk, client_id.rpk());
            assert_eq!(dialled.challenge, accepted.challenge);
            challenges.push(dialled.challenge);
            let seeds = ([1; 32], [2; 32]);
            let c_params = crate::handshake::Sip9Params {
                role: crate::handshake::Role::Client,
                network_id: b"pacific-1",
                epoch: 0,
                plane,
                client_spki: client_id.rpk(),
                server_spki: &s_rpk,
                node_seed: &seeds.0,
                self_addr: None,
                validator: None,
                pex_addrs: &[],
            };
            let s_params = crate::handshake::Sip9Params {
                role: crate::handshake::Role::Server,
                network_id: b"pacific-1",
                epoch: 0,
                plane,
                client_spki: &c_rpk,
                server_spki: server_id.rpk(),
                node_seed: &seeds.1,
                self_addr: None,
                validator: None,
                pex_addrs: &[],
            };
            let (a, b) = tokio::join!(
                crate::handshake::handshake_tls(dialled, &c_params),
                crate::handshake::handshake_tls(accepted, &s_params)
            );
            assert_eq!(a.unwrap().1.node_key, crate::ed25519::public(&seeds.1));
            assert_eq!(b.unwrap().1.node_key, crate::ed25519::public(&seeds.0));
        }
        assert_ne!(challenges[0], challenges[1]);
        assert_ne!(challenges[1], challenges[2]);
        assert_ne!(challenges[0], challenges[2]);
    }

    #[tokio::test]
    async fn pinned_handshake_refuses_wrong_peer_key() {
        let client_id = Identity::from_seed(&[1; 32], SigAlg::MlDsa65).unwrap();
        let server_id = Identity::from_seed(&[2; 32], SigAlg::MlDsa65).unwrap();
        let wrong_id = Identity::from_seed(&[3; 32], SigAlg::MlDsa65).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Client pins the wrong server key.
        let (dialled, accepted) = tokio::join!(
            async {
                connect(
                    TcpStream::connect(addr).await.unwrap(),
                    Plane::Control,
                    &client_id,
                    Some(wrong_id.rpk()),
                )
                .await
            },
            async { accept(listener.accept().await.unwrap().0, &server_id, None).await }
        );
        assert!(dialled.is_err());
        assert!(accepted.is_err());

        // Server pins the wrong client key.
        let (dialled, accepted) = tokio::join!(
            async {
                connect(
                    TcpStream::connect(addr).await.unwrap(),
                    Plane::Control,
                    &client_id,
                    Some(server_id.rpk()),
                )
                .await
            },
            async {
                accept(
                    listener.accept().await.unwrap().0,
                    &server_id,
                    Some(wrong_id.rpk()),
                )
                .await
            }
        );
        assert!(accepted.is_err());
        // Client may observe the TLS alert on handshake or first read.
        let _ = dialled;
    }

    #[tokio::test]
    async fn strict_client_hello_rejects_extra_options_and_multiple_alpns() {
        let server_id = Identity::from_seed(&[2; 32], SigAlg::MlDsa87).unwrap();
        let client_id = Identity::from_seed(&[1; 32], SigAlg::MlDsa87).unwrap();
        let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
        let addr = listener.local_addr().unwrap();

        // 1. Multiple ALPNs offered by an otherwise valid client must be rejected.
        let accepted = tokio::spawn({
            let server_id = server_id.clone();
            let listener = listener.clone();
            async move {
                let (io, _) = listener.accept().await.unwrap();
                accept(io, &server_id, None).await.is_err()
            }
        });
        let mut multi_alpn = build_client_config(
            &client_id.provider,
            client_id.alg,
            &client_id.certified,
            Plane::Control,
            None,
        )
        .unwrap()
        .as_ref()
        .clone();
        multi_alpn.alpn_protocols =
            vec![Plane::Control.alpn().to_vec(), Plane::Bulk.alpn().to_vec()];
        let io = TcpStream::connect(addr).await.unwrap();
        let dialled = TlsConnector::from(Arc::new(multi_alpn))
            .connect(
                ServerName::try_from(SERVER_NAME).unwrap(),
                PrefixedTcp::new(io, Vec::new()),
            )
            .await;
        assert!(dialled.is_err());
        assert!(accepted.await.unwrap());

        // 2. Extra cipher suite offered alongside AES-256-GCM-SHA384 must be rejected.
        let accepted = tokio::spawn({
            let server_id = server_id.clone();
            let listener = listener.clone();
            async move {
                let (io, _) = listener.accept().await.unwrap();
                accept(io, &server_id, None).await.is_err()
            }
        });
        let mut extra_provider = (*client_id.provider).clone();
        extra_provider
            .cipher_suites
            .push(aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256);
        let extra_cfg = build_client_config(
            &Arc::new(extra_provider),
            client_id.alg,
            &client_id.certified,
            Plane::Control,
            None,
        )
        .unwrap();
        let io = TcpStream::connect(addr).await.unwrap();
        let dialled = TlsConnector::from(extra_cfg)
            .connect(
                ServerName::try_from(SERVER_NAME).unwrap(),
                PrefixedTcp::new(io, Vec::new()),
            )
            .await;
        assert!(dialled.is_err());
        assert!(accepted.await.unwrap());

        // 3. Extra classical kx group alongside MLKEM1024 must be rejected.
        let accepted = tokio::spawn({
            let server_id = server_id.clone();
            let listener = listener.clone();
            async move {
                let (io, _) = listener.accept().await.unwrap();
                accept(io, &server_id, None).await.is_err()
            }
        });
        let mut extra_kx = (*client_id.provider).clone();
        extra_kx.kx_groups.push(aws_lc_rs::kx_group::X25519);
        let extra_kx_cfg = build_client_config(
            &Arc::new(extra_kx),
            client_id.alg,
            &client_id.certified,
            Plane::Control,
            None,
        )
        .unwrap();
        let io = TcpStream::connect(addr).await.unwrap();
        let dialled = TlsConnector::from(extra_kx_cfg)
            .connect(
                ServerName::try_from(SERVER_NAME).unwrap(),
                PrefixedTcp::new(io, Vec::new()),
            )
            .await;
        assert!(dialled.is_err());
        assert!(accepted.await.unwrap());
    }

    #[tokio::test]
    async fn mismatched_sig_algs_and_classical_peers_are_refused() {
        let server_id = Identity::from_seed(&[2; 32], SigAlg::MlDsa87).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // ML-DSA-65 client against ML-DSA-87 server fails.
        let client_65 = Identity::from_seed(&[1; 32], SigAlg::MlDsa65).unwrap();
        let (dialled, accepted) = tokio::join!(
            async {
                connect(
                    TcpStream::connect(addr).await.unwrap(),
                    Plane::Control,
                    &client_65,
                    None,
                )
                .await
            },
            async { accept(listener.accept().await.unwrap().0, &server_id, None).await }
        );
        assert!(dialled.is_err());
        assert!(accepted.is_err());

        // Classical X25519 / X25519MLKEM768 client fails.
        let accepted = tokio::spawn({
            let server_id = server_id.clone();
            async move {
                let (io, _) = listener.accept().await.unwrap();
                accept(io, &server_id, None).await.is_err()
            }
        });
        let provider = Arc::new(rustls::crypto::CryptoProvider {
            kx_groups: vec![
                aws_lc_rs::kx_group::X25519,
                aws_lc_rs::kx_group::X25519MLKEM768,
            ],
            ..aws_lc_rs::default_provider()
        });
        let mut config = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(RpkVerifier {
                alg: SigAlg::MlDsa87,
                algs: provider.signature_verification_algorithms,
                pin: None,
            }))
            .with_no_client_auth();
        config.alpn_protocols = vec![Plane::Control.alpn().to_vec()];
        let io = TcpStream::connect(addr).await.unwrap();
        let name = ServerName::try_from(SERVER_NAME).unwrap();
        let dialled = TlsConnector::from(Arc::new(config))
            .connect(name, PrefixedTcp::new(io, Vec::new()))
            .await;
        assert!(dialled.is_err());
        assert!(accepted.await.unwrap());
    }

    #[cfg(feature = "axion-multi-alpn")]
    #[test]
    fn multi_alpn_parsing_and_version_list_validation() {
        assert_eq!(
            Plane::parse_alpn(b"sei-giga-control/2"),
            Some((Plane::Control, 2))
        );
        assert_eq!(
            Plane::parse_alpn(b"sei-giga-bulk/3"),
            Some((Plane::Bulk, 3))
        );
        assert_eq!(
            Plane::parse_alpn(b"sei-giga-sync/10"),
            Some((Plane::Sync, 10))
        );
        for bad in [
            &b"sei-giga-control/0"[..],
            b"sei-giga-control/02",
            b"sei-giga-control/",
            b"sei-giga-control/2a",
            b"sei-giga-other/2",
            b"sei-giga-control/99999999999999",
        ] {
            assert_eq!(Plane::parse_alpn(bad), None, "should reject {bad:?}");
        }
        assert!(Plane::Control.alpn_for_version(0).is_err());
        assert_eq!(
            Plane::Control.alpn_for_version(3).unwrap(),
            b"sei-giga-control/3"
        );

        assert!(AlpnVersions::new(vec![]).is_err());
        assert!(AlpnVersions::new(vec![0]).is_err());
        assert!(AlpnVersions::new(vec![3, 2, 3]).is_err());
        assert!(AlpnVersions::new((1..=MAX_ALPN_VERSIONS as u32 + 1).collect()).is_err());
        assert_eq!(AlpnVersions::sip9_default().versions(), &[2]);
    }

    #[cfg(feature = "axion-multi-alpn")]
    #[tokio::test]
    async fn multi_alpn_negotiates_plane_scoped_versions_and_preserves_sip9_default() {
        let server_id = Identity::from_seed(&[21; 32], SigAlg::MlDsa87).unwrap();
        let client_id = Identity::from_seed(&[22; 32], SigAlg::MlDsa87).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let v3_v2 = AlpnVersions::new(vec![3, 2]).unwrap();
        let v2_v3_reversed = AlpnVersions::new(vec![2, 3]).unwrap();
        assert_eq!(v2_v3_reversed.versions(), &[3, 2]);
        let v2_only = AlpnVersions::sip9_default();
        let v3_only = AlpnVersions::new(vec![3]).unwrap();

        // 1. Both support [3, 2] (even when server was given [2, 3]) -> negotiates 3 on Control plane.
        let (dialled, accepted) = tokio::join!(
            async {
                connect_with_versions(
                    TcpStream::connect(addr).await.unwrap(),
                    Plane::Control,
                    &client_id,
                    None,
                    &v3_v2,
                )
                .await
            },
            async {
                accept_with_versions(
                    listener.accept().await.unwrap().0,
                    &server_id,
                    None,
                    &v2_v3_reversed,
                )
                .await
            }
        );
        let (_, client_v, _) = dialled.unwrap();
        let (_, server_plane, server_v, _) = accepted.unwrap();
        assert_eq!((client_v, server_plane, server_v), (3, Plane::Control, 3));

        // 2. Client offers [3, 2], multi-ALPN server accepts [2] -> falls back to 2.
        let (dialled, accepted) = tokio::join!(
            async {
                connect_with_versions(
                    TcpStream::connect(addr).await.unwrap(),
                    Plane::Bulk,
                    &client_id,
                    None,
                    &v3_v2,
                )
                .await
            },
            async {
                accept_with_versions(
                    listener.accept().await.unwrap().0,
                    &server_id,
                    None,
                    &v2_only,
                )
                .await
            }
        );
        let (_, client_v, _) = dialled.unwrap();
        let (_, server_plane, server_v, _) = accepted.unwrap();
        assert_eq!((client_v, server_plane, server_v), (2, Plane::Bulk, 2));

        // 3. Default single-ALPN SIP-9 client interoperates with multi-ALPN server [3, 2].
        let (dialled, accepted) = tokio::join!(
            async {
                connect(
                    TcpStream::connect(addr).await.unwrap(),
                    Plane::Sync,
                    &client_id,
                    None,
                )
                .await
            },
            async {
                accept_with_versions(listener.accept().await.unwrap().0, &server_id, None, &v3_v2)
                    .await
            }
        );
        assert!(dialled.is_ok());
        let (_, server_plane, server_v, _) = accepted.unwrap();
        assert_eq!((server_plane, server_v), (Plane::Sync, 2));

        // 4. Default strict SIP-9 accept still rejects multi-ALPN offers even with feature enabled.
        let (dialled, accepted) = tokio::join!(
            async {
                connect_with_versions(
                    TcpStream::connect(addr).await.unwrap(),
                    Plane::Control,
                    &client_id,
                    None,
                    &v3_v2,
                )
                .await
            },
            async { accept(listener.accept().await.unwrap().0, &server_id, None).await }
        );
        assert!(dialled.is_err());
        assert!(accepted.is_err());

        // 5. Malformed multi-ALPN ClientHellos (cross-plane, duplicate, oversized) are rejected.
        let listener = Arc::new(listener);
        let malformed_offers: Vec<Vec<Vec<u8>>> = vec![
            vec![b"sei-giga-control/3".to_vec(), b"sei-giga-bulk/2".to_vec()],
            vec![
                b"sei-giga-control/3".to_vec(),
                b"sei-giga-control/3".to_vec(),
            ],
            (1..=MAX_ALPN_VERSIONS as u32 + 1)
                .map(|v| Plane::Control.alpn_for_version(v).unwrap())
                .collect(),
        ];
        for offer in malformed_offers {
            let accepted = tokio::spawn({
                let server_id = server_id.clone();
                let v3_v2 = v3_v2.clone();
                let l = listener.clone();
                async move {
                    let (io, _) = l.accept().await.unwrap();
                    accept_with_versions(io, &server_id, None, &v3_v2)
                        .await
                        .is_err()
                }
            });
            let bad_cfg = build_client_config_with_alpns(
                &client_id.provider,
                client_id.alg,
                &client_id.certified,
                offer,
                None,
            )
            .unwrap();
            let io = TcpStream::connect(addr).await.unwrap();
            let dialled = TlsConnector::from(bad_cfg)
                .connect(
                    ServerName::try_from(SERVER_NAME).unwrap(),
                    PrefixedTcp::new(io, Vec::new()),
                )
                .await;
            assert!(dialled.is_err());
            assert!(accepted.await.unwrap());
        }

        // 6. Disjoint version sets ([3] vs [2]) fail cleanly.
        let (dialled, accepted) = tokio::join!(
            async {
                connect_with_versions(
                    TcpStream::connect(addr).await.unwrap(),
                    Plane::Control,
                    &client_id,
                    None,
                    &v3_only,
                )
                .await
            },
            async {
                accept_with_versions(
                    listener.accept().await.unwrap().0,
                    &server_id,
                    None,
                    &v2_only,
                )
                .await
            }
        );
        assert!(dialled.is_err());
        assert!(accepted.is_err());
    }
}
