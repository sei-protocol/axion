//! TLS 1.3 under a peer connection, in place of the SecretConnection's own
//! sealing. Each end presents a fresh raw public key (RFC 7250) that
//! nothing checks: the peers authenticate as they do over a
//! SecretConnection, by signing a challenge, which here is exported from
//! the TLS session. A relay between them ends two sessions with two
//! challenges, so a signature for one does not pass on the other.
//!
//! A peer opens two connections, one for each [`Plane`], so that a lost
//! segment of a lane block does not hold up a vote behind it.

use std::io::{Error, ErrorKind, Result};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::{self, sign::any_eddsa_type};
use rustls::crypto::{verify_tls13_signature_with_raw_key, WebPkiSupportedAlgorithms};
use rustls::pki_types::{
    CertificateDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime,
};
use rustls::server::AlwaysResolvesServerRawPublicKeys;
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite, BufStream, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};

use crate::secret::{Challenge, SecretConnection};

const CHALLENGE_LABEL: &[u8] = b"SETH_GIGA_TLS_CHALLENGE_V1";

/// What a connection carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Plane {
    /// Votes, QCs and consensus messages.
    Control,
    /// Lane blocks, and blocks a peer asks for.
    Bulk,
}

impl Plane {
    fn alpn(self) -> &'static [u8] {
        match self {
            Self::Control => b"seth-giga-control/1",
            Self::Bulk => b"seth-giga-bulk/1",
        }
    }
}

/// Whether this process's peer connections run over TLS: `SETH_TRANSPORT`
/// is `tls`. Every node of a network must agree.
pub fn enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var("SETH_TRANSPORT").is_ok_and(|v| v == "tls"))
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

/// Takes any raw public key, and checks only that the peer holds it.
#[derive(Debug)]
struct AnyKey(WebPkiSupportedAlgorithms);

impl ServerCertVerifier for AnyKey {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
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
        verify_tls13_signature_with_raw_key(message, &key, dss, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

fn configs() -> Result<&'static (Arc<ServerConfig>, Arc<ClientConfig>)> {
    static CONFIGS: OnceLock<(Arc<ServerConfig>, Arc<ClientConfig>)> = OnceLock::new();
    if let Some(c) = CONFIGS.get() {
        return Ok(c);
    }
    let provider = Arc::new(aws_lc_rs::default_provider());
    let rng = ::aws_lc_rs::rand::SystemRandom::new();
    let pkcs8 = ::aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| other("generate the TLS key"))?;
    let key = any_eddsa_type(&PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec())).map_err(other)?;
    let public = key
        .public_key()
        .ok_or_else(|| other("no public key for the TLS key"))?;
    let certified = Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(public.to_vec())],
        key,
    ));
    let mut server = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(other)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(certified)));
    server.alpn_protocols = vec![Plane::Control.alpn().to_vec(), Plane::Bulk.alpn().to_vec()];
    let client = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyKey(
            provider.signature_verification_algorithms,
        )))
        .with_no_client_auth();
    Ok(CONFIGS.get_or_init(|| (Arc::new(server), Arc::new(client))))
}

/// Opens a TLS session to the peer that accepted `io`, for `plane`.
pub async fn connect(io: TcpStream, plane: Plane) -> Result<SecretConnection<Io>> {
    let mut config = (*configs()?.1).clone();
    config.alpn_protocols = vec![plane.alpn().to_vec()];
    let name = ServerName::try_from("seth").map_err(other)?;
    let tls = TlsConnector::from(Arc::new(config))
        .connect(name, io)
        .await?;
    let challenge = tls
        .get_ref()
        .1
        .export_keying_material([0; 32], CHALLENGE_LABEL, None)
        .map_err(other)?;
    Ok(wrap(TlsStream::Client(tls), challenge))
}

/// Takes the TLS session the peer that dialled `io` opens, and the plane
/// it is for.
pub async fn accept(io: TcpStream) -> Result<(SecretConnection<Io>, Plane)> {
    let tls = TlsAcceptor::from(configs()?.0.clone()).accept(io).await?;
    let plane = match tls.get_ref().1.alpn_protocol() {
        Some(p) if p == Plane::Control.alpn() => Plane::Control,
        Some(p) if p == Plane::Bulk.alpn() => Plane::Bulk,
        _ => return Err(other("the peer names no plane")),
    };
    let challenge = tls
        .get_ref()
        .1
        .export_keying_material([0; 32], CHALLENGE_LABEL, None)
        .map_err(other)?;
    Ok((wrap(TlsStream::Server(tls), challenge), plane))
}

fn wrap(tls: TlsStream<TcpStream>, challenge: Challenge) -> SecretConnection<Io> {
    SecretConnection::sealed_below(
        Io::Tls(Box::new(BufStream::with_capacity(64 << 10, 16 << 10, tls))),
        challenge,
    )
}
