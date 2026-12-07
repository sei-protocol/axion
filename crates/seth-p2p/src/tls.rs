//! TLS 1.3 under a peer connection, in place of the SecretConnection's own
//! sealing, with the CNSA 2.0 algorithms alone: ML-KEM-1024, ML-DSA-87 and
//! AES-256-GCM with SHA-384. Each end presents a fresh raw public key
//! (RFC 7250) that nothing checks: the peers authenticate as they do over
//! a SecretConnection, by signing a challenge, which here is exported from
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
use rustls::crypto::aws_lc_rs::{self, sign::any_supported_type};
use rustls::crypto::{verify_tls13_signature_with_raw_key, WebPkiSupportedAlgorithms};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer,
    UnixTime,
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
///
/// # Panics
///
/// When `SETH_TRANSPORT` is set to anything else, which would otherwise
/// leave the node on a transport its peers do not speak.
pub fn enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| match std::env::var("SETH_TRANSPORT").as_deref() {
        Ok("tls") => true,
        Ok("") | Err(std::env::VarError::NotPresent) => false,
        other => panic!("SETH_TRANSPORT is {other:?}: only `tls` is known"),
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
    // The CNSA 2.0 algorithms and no other: a peer that offers anything
    // else fails the handshake, as there is nothing to fall back to.
    let default = aws_lc_rs::default_provider();
    let ml_dsa_87 = default.signature_verification_algorithms.mapping.iter();
    let ml_dsa_87 = ml_dsa_87
        .copied()
        .find(|(scheme, _)| *scheme == SignatureScheme::ML_DSA_87)
        .ok_or_else(|| other("no ML-DSA-87 in the TLS provider"))?;
    let provider = Arc::new(rustls::crypto::CryptoProvider {
        cipher_suites: vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
        kx_groups: vec![aws_lc_rs::kx_group::MLKEM1024],
        signature_verification_algorithms: WebPkiSupportedAlgorithms {
            all: ml_dsa_87.1,
            mapping: Box::leak(Box::new([ml_dsa_87])),
        },
        ..default
    });
    let pair =
        ::aws_lc_rs::signature::PqdsaKeyPair::generate(&::aws_lc_rs::signature::ML_DSA_87_SIGNING)
            .and_then(|pair| pair.to_pkcs8v1())
            .map_err(|_| other("generate the TLS key"))?;
    let pkcs8 = PrivatePkcs8KeyDer::from(pair.as_ref().to_vec());
    let key = any_supported_type(&PrivateKeyDer::Pkcs8(pkcs8)).map_err(other)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{CipherSuite, NamedGroup};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn a_session_uses_the_cnsa_algorithms_alone() {
        let (server, client) = configs().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = tokio::spawn({
            let server = server.clone();
            async move {
                let (io, _) = listener.accept().await.unwrap();
                TlsAcceptor::from(server).accept(io).await.unwrap()
            }
        });
        let mut config = (**client).clone();
        config.alpn_protocols = vec![Plane::Control.alpn().to_vec()];
        let io = TcpStream::connect(addr).await.unwrap();
        let name = ServerName::try_from("seth").unwrap();
        let tls = TlsConnector::from(Arc::new(config))
            .connect(name, io)
            .await
            .unwrap();
        accepted.await.unwrap();
        let session = tls.get_ref().1;
        assert_eq!(
            session.negotiated_cipher_suite().unwrap().suite(),
            CipherSuite::TLS13_AES_256_GCM_SHA384
        );
        assert_eq!(
            session.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::MLKEM1024
        );
        let key = session.peer_certificates().unwrap()[0].as_ref();
        // id-ml-dsa-87, 2.16.840.1.101.3.4.3.19
        let oid = [
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
        ];
        assert!(key.windows(oid.len()).any(|w| w == oid));
    }

    #[tokio::test]
    async fn both_ends_of_a_session_hold_its_challenge_alone() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut challenges = Vec::new();
        for plane in [Plane::Control, Plane::Bulk] {
            let dialled = async { connect(TcpStream::connect(addr).await.unwrap(), plane).await };
            let accepted = async { accept(listener.accept().await.unwrap().0).await };
            let (dialled, accepted) = tokio::join!(dialled, accepted);
            let (dialled, (accepted, named)) = (dialled.unwrap(), accepted.unwrap());
            assert_eq!(named, plane);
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
    }

    #[tokio::test]
    async fn a_peer_with_classical_algorithms_is_refused() {
        let (server, _) = configs().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = tokio::spawn({
            let server = server.clone();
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
            .with_custom_certificate_verifier(Arc::new(AnyKey(
                provider.signature_verification_algorithms,
            )))
            .with_no_client_auth();
        config.alpn_protocols = vec![Plane::Control.alpn().to_vec()];
        let io = TcpStream::connect(addr).await.unwrap();
        let name = ServerName::try_from("seth").unwrap();
        let dialled = TlsConnector::from(Arc::new(config)).connect(name, io).await;
        assert!(dialled.is_err());
        assert!(accepted.await.unwrap());
    }
}
