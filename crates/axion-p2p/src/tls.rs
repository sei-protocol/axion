//! TLS 1.3 under a peer connection, in place of the SecretConnection's own
//! sealing, with post-quantum algorithms alone: ML-KEM-1024, configurable
//! ML-DSA-65 or ML-DSA-87 (default), and AES-256-GCM with SHA-384.
//!
//! Each node derives a persistent RFC 7250 raw public key from its node seed
//! and authenticates mutually (mTLS) during the TLS 1.3 handshake. Callers
//! may pin the peer's expected raw public key so mismatches fail inside the
//! TLS handshake itself. The existing node/validator challenge handshake
//! still runs on top over a challenge exported from the TLS session.
//!
//! A peer opens three connections, one for each [`Plane`], so a lost segment
//! of a lane block never blocks a vote, and follower catch-up never contends
//! with live validator lane dissemination.

use std::io::{Error, ErrorKind, Result};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::AlwaysResolvesClientRawPublicKeys;
use rustls::crypto::aws_lc_rs::{self, sign::any_supported_type};
use rustls::crypto::{verify_tls13_signature_with_raw_key, WebPkiSupportedAlgorithms};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer,
    UnixTime,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::AlwaysResolvesServerRawPublicKeys;
use rustls::sign::CertifiedKey;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, ServerConfig,
    SignatureScheme,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, BufStream, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};

use crate::secret::{Challenge, SecretConnection};

// The labels and server name keep the client's former name, Seth: they are on
// the wire and under node identities, so renaming them is a protocol change.
const CHALLENGE_LABEL: &[u8] = b"SETH_GIGA_TLS_CHALLENGE_V1";
const IDENTITY_DOMAIN: &[u8] = b"SETH_GIGA_TLS_IDENTITY_V1";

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
    fn alpn(self) -> &'static [u8] {
        match self {
            Self::Control => b"sei-giga-control/2",
            Self::Bulk => b"sei-giga-bulk/2",
            Self::Sync => b"sei-giga-sync/2",
        }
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

/// A peer socket, plain or under TLS.
pub enum Io {
    Tcp(TcpStream),
    Tls(Box<BufStream<TlsStream<TcpStream>>>),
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

/// Verifies a peer's RFC 7250 raw public key and optional exact key pin.
#[derive(Debug)]
struct RpkVerifier {
    algs: WebPkiSupportedAlgorithms,
    pin: Option<Vec<u8>>,
}

impl RpkVerifier {
    fn check_pin(&self, end_entity: &CertificateDer<'_>) -> std::result::Result<(), rustls::Error> {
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
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        self.check_pin(end_entity)?;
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
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> std::result::Result<ClientCertVerified, rustls::Error> {
        self.check_pin(end_entity)?;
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
    /// 32-byte `seed` and configured signature algorithm `alg`.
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
        let certified = Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(rpk.clone())],
            key,
        ));
        let server = build_server_config(&provider, &certified, None)?;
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

fn build_server_config(
    provider: &Arc<rustls::crypto::CryptoProvider>,
    certified: &Arc<CertifiedKey>,
    pin: Option<&[u8]>,
) -> Result<Arc<ServerConfig>> {
    let verifier = Arc::new(RpkVerifier {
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
    server.alpn_protocols = vec![
        Plane::Control.alpn().to_vec(),
        Plane::Bulk.alpn().to_vec(),
        Plane::Sync.alpn().to_vec(),
    ];
    Ok(Arc::new(server))
}

fn build_client_config(
    provider: &Arc<rustls::crypto::CryptoProvider>,
    certified: &Arc<CertifiedKey>,
    plane: Plane,
    pin: Option<&[u8]>,
) -> Result<Arc<ClientConfig>> {
    let verifier = Arc::new(RpkVerifier {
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
    client.alpn_protocols = vec![plane.alpn().to_vec()];
    Ok(Arc::new(client))
}

/// Opens a mutually authenticated TLS 1.3 session to the peer that accepted
/// `io`, for `plane`, optionally pinning the peer's expected raw public key.
/// Returns the wrapped connection and the peer's verified raw public key.
pub async fn connect(
    io: TcpStream,
    plane: Plane,
    local: &Identity,
    pin: Option<&[u8]>,
) -> Result<(SecretConnection<Io>, Vec<u8>)> {
    let config = build_client_config(&local.provider, &local.certified, plane, pin)?;
    let name = ServerName::try_from("seth").map_err(other)?;
    let tls = TlsConnector::from(config).connect(name, io).await?;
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
        .export_keying_material([0; 32], CHALLENGE_LABEL, None)
        .map_err(other)?;
    Ok((wrap(TlsStream::Client(tls), challenge), peer_rpk))
}

/// Takes a mutually authenticated TLS 1.3 session the peer that dialled `io`
/// opens, returning the connection, the plane it named, and its verified raw
/// public key.
pub async fn accept(
    io: TcpStream,
    local: &Identity,
    pin: Option<&[u8]>,
) -> Result<(SecretConnection<Io>, Plane, Vec<u8>)> {
    let server = match pin {
        Some(expected) => build_server_config(&local.provider, &local.certified, Some(expected))?,
        None => local.server.clone(),
    };
    let tls = TlsAcceptor::from(server).accept(io).await?;
    let plane = match tls.get_ref().1.alpn_protocol() {
        Some(p) if p == Plane::Control.alpn() => Plane::Control,
        Some(p) if p == Plane::Bulk.alpn() => Plane::Bulk,
        Some(p) if p == Plane::Sync.alpn() => Plane::Sync,
        _ => return Err(other("the peer names no plane")),
    };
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
        .export_keying_material([0; 32], CHALLENGE_LABEL, None)
        .map_err(other)?;
    Ok((wrap(TlsStream::Server(tls), challenge), plane, peer_rpk))
}

fn wrap(tls: TlsStream<TcpStream>, challenge: Challenge) -> SecretConnection<Io> {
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
                let server = server_id.server.clone();
                async move {
                    let (io, _) = listener.accept().await.unwrap();
                    TlsAcceptor::from(server).accept(io).await.unwrap()
                }
            });
            let config = build_client_config(
                &client_id.provider,
                &client_id.certified,
                Plane::Control,
                Some(server_id.rpk()),
            )
            .unwrap();
            let io = TcpStream::connect(addr).await.unwrap();
            let name = ServerName::try_from("seth").unwrap();
            let tls = TlsConnector::from(config).connect(name, io).await.unwrap();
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
            let (a, b) = tokio::join!(
                crate::handshake::handshake_over(dialled, &seeds.0, None),
                crate::handshake::handshake_over(accepted, &seeds.1, None)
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
            let server = server_id.server.clone();
            async move {
                let (io, _) = listener.accept().await.unwrap();
                TlsAcceptor::from(server).accept(io).await.is_err()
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
                algs: provider.signature_verification_algorithms,
                pin: None,
            }))
            .with_no_client_auth();
        config.alpn_protocols = vec![Plane::Control.alpn().to_vec()];
        let io = TcpStream::connect(addr).await.unwrap();
        let name = ServerName::try_from("seth").unwrap();
        let dialled = TlsConnector::from(Arc::new(config)).connect(name, io).await;
        assert!(dialled.is_err());
        assert!(accepted.await.unwrap());
    }
}
