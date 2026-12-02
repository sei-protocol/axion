use std::io::{Error, Result};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_87_SIGNING};
use clap::ValueEnum;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{Endpoint, TransportConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::{
    cipher_suite::{TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384},
    default_provider, kx_group, sign::any_supported_type,
};
use rustls::crypto::{
    verify_tls13_signature, verify_tls13_signature_with_raw_key, CryptoProvider,
    WebPkiSupportedAlgorithms,
};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer,
    UnixTime,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::CertifiedKey;
use rustls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName, Error as TlsError, ServerConfig,
    SignatureScheme,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, BufWriter, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::tls::Identity as EdIdentity;

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum PqcProfile {
    /// X25519 + Ed25519 X.509 mTLS + AES-256-GCM-SHA384
    Classical,
    /// X25519MLKEM768 (RFC 10024 hybrid) + Ed25519 X.509 mTLS + AES-256-GCM-SHA384
    HybridKx,
    /// ML-KEM-1024 (CNSA 2.0 KX) + Ed25519 X.509 mTLS + AES-256-GCM-SHA384
    PqKx,
    /// ML-KEM-1024 + ML-DSA-87 RFC 7250 Raw Public Key mTLS + AES-256-GCM-SHA384
    Cnsa2Rpk,
    /// ML-KEM-1024 + ML-DSA-87 self-signed X.509 mTLS + AES-256-GCM-SHA384
    Cnsa2X509,
}

impl PqcProfile {
    pub fn name(self) -> &'static str {
        match self {
            Self::Classical => "classical",
            Self::HybridKx => "hybrid-kx",
            Self::PqKx => "pq-kx",
            Self::Cnsa2Rpk => "cnsa2-rpk",
            Self::Cnsa2X509 => "cnsa2-x509",
        }
    }
}

// --- Minimal DER helpers for building a valid self-signed ML-DSA-87 X.509 v3 certificate ---

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xFF {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, (len & 0xFF) as u8]
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 3 + body.len());
    out.push(tag);
    out.extend_from_slice(&der_len(body.len()));
    out.extend_from_slice(body);
    out
}

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(0x00); // 0 unused bits
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

/// OID 2.16.840.1.101.3.4.3.19 (id-ml-dsa-87, RFC 9881) AlgorithmIdentifier SEQUENCE (no params).
fn mldsa87_alg_id() -> Vec<u8> {
    let oid = der_tlv(
        0x06,
        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13],
    );
    der_seq(&[&oid])
}

fn mldsa87_spki(raw_pubkey: &[u8]) -> Vec<u8> {
    let alg = mldsa87_alg_id();
    let pk = der_bit_string(raw_pubkey);
    der_seq(&[&alg, &pk])
}

fn build_mldsa87_self_signed_cert(kp: &PqdsaKeyPair, serial: u8) -> Vec<u8> {
    let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02])); // v3
    let serial_num = der_tlv(0x02, &[serial]);
    let sig_alg = mldsa87_alg_id();
    // CN=seth-pqc
    let cn_oid = der_tlv(0x06, &[0x55, 0x04, 0x03]);
    let cn_val = der_tlv(0x0C, b"seth-pqc");
    let rdn = der_tlv(0x31, &der_seq(&[&cn_oid, &cn_val]));
    let name = der_seq(&[&rdn]);
    // Validity: 2025-01-01 to 2035-01-01 UTCTime
    let not_before = der_tlv(0x17, b"250101000000Z");
    let not_after = der_tlv(0x17, b"350101000000Z");
    let validity = der_seq(&[&not_before, &not_after]);
    let spki = mldsa87_spki(kp.public_key().as_ref());

    let tbs = der_seq(&[
        &version,
        &serial_num,
        &sig_alg,
        &name,
        &validity,
        &name,
        &spki,
    ]);
    let mut sig = vec![0u8; ML_DSA_87_SIGNING.signature_len()];
    let sig_len = kp.sign(&tbs, &mut sig).expect("mldsa87 sign");
    sig.truncate(sig_len);
    let sig_bits = der_bit_string(&sig);
    der_seq(&[&tbs, &sig_alg, &sig_bits])
}

// --- Key / Identity bundle for any PQC profile ---

pub struct PqcIdentity {
    pub cert_or_spki: Vec<u8>,
    pub pkcs8: Vec<u8>,
    pub expected_key: Vec<u8>, // 32B Ed25519 or full SPKI DER for RPK / cert bytes for X.509
    pub is_rpk: bool,
    pub is_mldsa: bool,
}

impl PqcIdentity {
    pub fn generate(profile: PqcProfile, seed_byte: u8) -> Self {
        match profile {
            PqcProfile::Classical | PqcProfile::HybridKx | PqcProfile::PqKx => {
                let id = EdIdentity::from_seed([seed_byte; 32]);
                let cert_bytes = id.cert.as_ref().to_vec();
                let pkcs8 = id.key.secret_der().to_vec();
                Self {
                    expected_key: cert_bytes.clone(),
                    cert_or_spki: cert_bytes,
                    pkcs8,
                    is_rpk: false,
                    is_mldsa: false,
                }
            }
            PqcProfile::Cnsa2Rpk => {
                let kp = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("mldsa87 keygen");
                let pkcs8 = kp.to_pkcs8v1().expect("mldsa87 pkcs8").as_ref().to_vec();
                let spki = mldsa87_spki(kp.public_key().as_ref());
                Self {
                    expected_key: spki.clone(),
                    cert_or_spki: spki,
                    pkcs8,
                    is_rpk: true,
                    is_mldsa: true,
                }
            }
            PqcProfile::Cnsa2X509 => {
                let kp = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("mldsa87 keygen");
                let pkcs8 = kp.to_pkcs8v1().expect("mldsa87 pkcs8").as_ref().to_vec();
                let cert = build_mldsa87_self_signed_cert(&kp, seed_byte.max(1));
                Self {
                    expected_key: cert.clone(),
                    cert_or_spki: cert,
                    pkcs8,
                    is_rpk: false,
                    is_mldsa: true,
                }
            }
        }
    }
}

fn provider_for(profile: PqcProfile) -> Arc<CryptoProvider> {
    let mut p = default_provider();
    // Prefer CNSA 2.0 AES-256-GCM-SHA384; keep AES-128-GCM-SHA256 second because QUIC RFC 9001
    // requires it for Initial packet header protection (1-RTT traffic still negotiates AES-256-GCM).
    p.cipher_suites = vec![TLS13_AES_256_GCM_SHA384, TLS13_AES_128_GCM_SHA256];
    p.kx_groups = match profile {
        PqcProfile::Classical => vec![kx_group::X25519],
        PqcProfile::HybridKx => vec![kx_group::X25519MLKEM768],
        PqcProfile::PqKx | PqcProfile::Cnsa2Rpk | PqcProfile::Cnsa2X509 => {
            vec![kx_group::MLKEM1024]
        }
    };
    Arc::new(p)
}

#[derive(Debug)]
struct PinnedPqcVerifier {
    expected_key: Vec<u8>,
    is_rpk: bool,
    is_mldsa: bool,
    algs: WebPkiSupportedAlgorithms,
}

impl PinnedPqcVerifier {
    fn check_peer(&self, end_entity: &CertificateDer<'_>) -> std::result::Result<(), TlsError> {
        if end_entity.as_ref() != self.expected_key.as_slice() {
            return Err(TlsError::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(())
    }

    fn verify_sig(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        if self.is_rpk {
            verify_tls13_signature_with_raw_key(
                message,
                &SubjectPublicKeyInfoDer::from(cert.as_ref()),
                dss,
                &self.algs,
            )
        } else {
            verify_tls13_signature(message, cert, dss, &self.algs)
        }
    }

    fn schemes(&self) -> Vec<SignatureScheme> {
        if self.is_mldsa {
            vec![SignatureScheme::ML_DSA_87]
        } else {
            vec![SignatureScheme::ED25519]
        }
    }
}

impl ServerCertVerifier for PinnedPqcVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        self.check_peer(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _m: &[u8],
        _c: &CertificateDer<'_>,
        _d: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        self.verify_sig(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.is_rpk
    }
}

impl ClientCertVerifier for PinnedPqcVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, TlsError> {
        self.check_peer(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _m: &[u8],
        _c: &CertificateDer<'_>,
        _d: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        self.verify_sig(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.is_rpk
    }
}

#[derive(Debug)]
struct StaticCertResolver {
    ck: Arc<CertifiedKey>,
    is_rpk: bool,
}

impl rustls::server::ResolvesServerCert for StaticCertResolver {
    fn resolve(&self, _client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.ck.clone())
    }
    fn only_raw_public_keys(&self) -> bool {
        self.is_rpk
    }
}

impl rustls::client::ResolvesClientCert for StaticCertResolver {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        Some(self.ck.clone())
    }
    fn has_certs(&self) -> bool {
        true
    }
    fn only_raw_public_keys(&self) -> bool {
        self.is_rpk
    }
}

fn make_certified_key(id: &PqcIdentity) -> Arc<CertifiedKey> {
    let key = any_supported_type(&PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        id.pkcs8.clone(),
    )))
    .expect("load signing key");
    Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(id.cert_or_spki.clone())],
        key,
    ))
}

fn make_configs(
    profile: PqcProfile,
    srv_id: &PqcIdentity,
    cli_id: &PqcIdentity,
    alpn: &[u8],
) -> (ServerConfig, ClientConfig) {
    let provider = provider_for(profile);
    let algs = provider.signature_verification_algorithms;

    let cli_verifier = Arc::new(PinnedPqcVerifier {
        expected_key: cli_id.expected_key.clone(),
        is_rpk: cli_id.is_rpk,
        is_mldsa: cli_id.is_mldsa,
        algs,
    });
    let srv_verifier = Arc::new(PinnedPqcVerifier {
        expected_key: srv_id.expected_key.clone(),
        is_rpk: srv_id.is_rpk,
        is_mldsa: srv_id.is_mldsa,
        algs,
    });

    let srv_resolver = Arc::new(StaticCertResolver {
        ck: make_certified_key(srv_id),
        is_rpk: srv_id.is_rpk,
    });
    let cli_resolver = Arc::new(StaticCertResolver {
        ck: make_certified_key(cli_id),
        is_rpk: cli_id.is_rpk,
    });

    let mut srv_cfg = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(cli_verifier)
        .with_cert_resolver(srv_resolver);
    srv_cfg.alpn_protocols = vec![alpn.to_vec()];
    srv_cfg.max_early_data_size = 0;

    let mut cli_cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(srv_verifier)
        .with_client_cert_resolver(cli_resolver);
    cli_cfg.alpn_protocols = vec![alpn.to_vec()];
    cli_cfg.enable_early_data = false;
    cli_cfg.resumption = rustls::client::Resumption::disabled();

    (srv_cfg, cli_cfg)
}

// --- Byte-counting TcpStream wrapper for exact wire-byte measurement ---

struct CountingStream {
    inner: TcpStream,
    tx: Arc<AtomicU64>,
    rx: Arc<AtomicU64>,
}

impl AsyncRead for CountingStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let n = buf.filled().len() - before;
            self.rx.fetch_add(n as u64, Ordering::Relaxed);
        }
        res
    }
}

impl AsyncWrite for CountingStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res {
            self.tx.fetch_add(*n as u64, Ordering::Relaxed);
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub struct PqcHandshakeStats {
    pub latencies: Vec<Duration>,
    pub cert_bytes: usize,
    pub wire_tx_bytes: u64,
    pub wire_rx_bytes: u64,
    pub cpu_ms_per_hs: f64,
}

fn cpu_us_now() -> u64 {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe {
        libc::getrusage(libc::RUSAGE_SELF, &mut usage);
    }
    let u = (usage.ru_utime.tv_sec as u64) * 1_000_000 + (usage.ru_utime.tv_usec as u64);
    let s = (usage.ru_stime.tv_sec as u64) * 1_000_000 + (usage.ru_stime.tv_usec as u64);
    u + s
}

pub async fn bench_tcp_handshake(profile: PqcProfile, iters: usize) -> Result<PqcHandshakeStats> {
    let srv_id = PqcIdentity::generate(profile, 1);
    let cli_id = PqcIdentity::generate(profile, 2);
    let cert_bytes = srv_id.cert_or_spki.len();
    let (srv_cfg, cli_cfg) = make_configs(profile, &srv_id, &cli_id, b"seth-pqc/1");
    let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));
    let connector = TlsConnector::from(Arc::new(cli_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let total_iters = iters + 1; // 1 warmup iteration
    let server = tokio::spawn(async move {
        for _ in 0..total_iters {
            let (stream, _) = listener.accept().await?;
            stream.set_nodelay(true)?;
            let mut tls = acceptor.accept(stream).await?;
            tls.write_all(&[1u8]).await?;
            tls.flush().await?;
        }
        Ok::<_, Error>(())
    });

    let mut latencies = Vec::with_capacity(iters);
    let mut last_tx = 0u64;
    let mut last_rx = 0u64;
    let mut cpu0 = 0u64;
    for i in 0..total_iters {
        if i == 1 {
            cpu0 = cpu_us_now();
        }
        let tx = Arc::new(AtomicU64::new(0));
        let rx = Arc::new(AtomicU64::new(0));
        let t0 = Instant::now();
        let stream = TcpStream::connect(addr).await?;
        stream.set_nodelay(true)?;
        let counted = CountingStream {
            inner: stream,
            tx: tx.clone(),
            rx: rx.clone(),
        };
        let mut tls = connector
            .connect(ServerName::try_from("seth-pqc").unwrap(), counted)
            .await?;
        let mut b = [0u8; 1];
        tls.read_exact(&mut b).await?;
        if i >= 1 {
            latencies.push(t0.elapsed());
            last_tx = tx.load(Ordering::Relaxed);
            last_rx = rx.load(Ordering::Relaxed);
        }
    }
    let cpu_ms = (cpu_us_now().saturating_sub(cpu0)) as f64 / 1000.0;
    server.await.unwrap()?;
    Ok(PqcHandshakeStats {
        latencies,
        cert_bytes,
        wire_tx_bytes: last_tx,
        wire_rx_bytes: last_rx,
        cpu_ms_per_hs: cpu_ms / iters.max(1) as f64,
    })
}

fn make_quic_endpoints(
    profile: PqcProfile,
    srv_id: &PqcIdentity,
    cli_id: &PqcIdentity,
) -> Result<(Endpoint, Endpoint, SocketAddr)> {
    let (srv_cfg, cli_cfg) = make_configs(profile, srv_id, cli_id, b"seth-quic-pqc/1");
    let mut tc = TransportConfig::default();
    tc.max_concurrent_bidi_streams(64u32.into());
    tc.max_concurrent_uni_streams(64u32.into());
    tc.stream_receive_window((16u32 * 1024 * 1024).into());
    tc.receive_window((64u32 * 1024 * 1024).into());
    tc.send_window(64 * 1024 * 1024);
    let tc = Arc::new(tc);

    let mut q_srv =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(srv_cfg).map_err(Error::other)?));
    q_srv.transport_config(tc.clone());
    let mut q_cli =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(cli_cfg).map_err(Error::other)?));
    q_cli.transport_config(tc);

    let srv_ep = Endpoint::server(q_srv, "127.0.0.1:0".parse().unwrap())?;
    let addr = srv_ep.local_addr()?;
    let mut cli_ep = Endpoint::client("127.0.0.1:0".parse().unwrap())?;
    cli_ep.set_default_client_config(q_cli);
    Ok((srv_ep, cli_ep, addr))
}

pub async fn bench_quic_handshake(profile: PqcProfile, iters: usize) -> Result<PqcHandshakeStats> {
    let srv_id = PqcIdentity::generate(profile, 1);
    let cli_id = PqcIdentity::generate(profile, 2);
    let cert_bytes = srv_id.cert_or_spki.len();
    let (srv_ep, cli_ep, addr) = make_quic_endpoints(profile, &srv_id, &cli_id)?;

    let total_iters = iters + 1;
    let server = tokio::spawn(async move {
        for _ in 0..total_iters {
            if let Some(inc) = srv_ep.accept().await {
                let conn = inc.await.map_err(Error::other)?;
                let mut send = conn.open_uni().await.map_err(Error::other)?;
                send.write_all(&[1u8]).await.map_err(Error::other)?;
                send.finish().map_err(Error::other)?;
                let _ = conn.closed().await;
            }
        }
        Ok::<_, Error>(())
    });

    let mut latencies = Vec::with_capacity(iters);
    let mut last_tx = 0u64;
    let mut last_rx = 0u64;
    let mut cpu0 = 0u64;
    for i in 0..total_iters {
        if i == 1 {
            cpu0 = cpu_us_now();
        }
        let t0 = Instant::now();
        let conn = cli_ep
            .connect(addr, "seth-pqc")
            .map_err(Error::other)?
            .await
            .map_err(Error::other)?;
        let mut recv = conn.accept_uni().await.map_err(Error::other)?;
        let mut b = [0u8; 1];
        recv.read_exact(&mut b).await.map_err(Error::other)?;
        if i >= 1 {
            latencies.push(t0.elapsed());
            let st = conn.stats();
            last_tx = st.udp_tx.bytes;
            last_rx = st.udp_rx.bytes;
        }
        conn.close(0u32.into(), b"");
    }
    let cpu_ms = (cpu_us_now().saturating_sub(cpu0)) as f64 / 1000.0;
    server.await.unwrap()?;
    Ok(PqcHandshakeStats {
        latencies,
        cert_bytes,
        wire_tx_bytes: last_tx,
        wire_rx_bytes: last_rx,
        cpu_ms_per_hs: cpu_ms / iters.max(1) as f64,
    })
}

/// Concurrent reconnect storm: N peers connect + complete mTLS + receive 1-byte ack simultaneously.
pub async fn bench_tcp_storm(profile: PqcProfile, peers: usize) -> Result<Duration> {
    let srv_id = PqcIdentity::generate(profile, 1);
    let cli_id = PqcIdentity::generate(profile, 2);
    let (srv_cfg, cli_cfg) = make_configs(profile, &srv_id, &cli_id, b"seth-pqc/1");
    let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));
    let connector = TlsConnector::from(Arc::new(cli_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let server = tokio::spawn(async move {
        let mut tasks = Vec::with_capacity(peers);
        for _ in 0..peers {
            let (stream, _) = listener.accept().await?;
            let acc = acceptor.clone();
            tasks.push(tokio::spawn(async move {
                stream.set_nodelay(true)?;
                let mut tls = acc.accept(stream).await?;
                tls.write_all(&[1u8]).await?;
                tls.flush().await?;
                Ok::<_, Error>(())
            }));
        }
        for t in tasks {
            t.await.unwrap()?;
        }
        Ok::<_, Error>(())
    });

    let t0 = Instant::now();
    let mut clients = Vec::with_capacity(peers);
    for _ in 0..peers {
        let conn = connector.clone();
        clients.push(tokio::spawn(async move {
            let stream = TcpStream::connect(addr).await?;
            stream.set_nodelay(true)?;
            let mut tls = conn
                .connect(ServerName::try_from("seth-pqc").unwrap(), stream)
                .await?;
            let mut b = [0u8; 1];
            tls.read_exact(&mut b).await?;
            Ok::<_, Error>(())
        }));
    }
    for c in clients {
        c.await.unwrap()?;
    }
    let elapsed = t0.elapsed();
    server.await.unwrap()?;
    Ok(elapsed)
}

pub async fn bench_quic_storm(profile: PqcProfile, peers: usize) -> Result<Duration> {
    let srv_id = PqcIdentity::generate(profile, 1);
    let cli_id = PqcIdentity::generate(profile, 2);
    let (srv_ep, cli_ep, addr) = make_quic_endpoints(profile, &srv_id, &cli_id)?;

    let server = tokio::spawn(async move {
        let mut tasks = Vec::with_capacity(peers);
        for _ in 0..peers {
            if let Some(inc) = srv_ep.accept().await {
                tasks.push(tokio::spawn(async move {
                    let conn = inc.await.map_err(Error::other)?;
                    let mut send = conn.open_uni().await.map_err(Error::other)?;
                    send.write_all(&[1u8]).await.map_err(Error::other)?;
                    send.finish().map_err(Error::other)?;
                    let _ = conn.closed().await;
                    Ok::<_, Error>(())
                }));
            }
        }
        for t in tasks {
            t.await.unwrap()?;
        }
        Ok::<_, Error>(())
    });

    let t0 = Instant::now();
    let mut clients = Vec::with_capacity(peers);
    for _ in 0..peers {
        let ep = cli_ep.clone();
        clients.push(tokio::spawn(async move {
            let conn = ep
                .connect(addr, "seth-pqc")
                .map_err(Error::other)?
                .await
                .map_err(Error::other)?;
            let mut recv = conn.accept_uni().await.map_err(Error::other)?;
            let mut b = [0u8; 1];
            recv.read_exact(&mut b).await.map_err(Error::other)?;
            conn.close(0u32.into(), b"");
            Ok::<_, Error>(())
        }));
    }
    for c in clients {
        c.await.unwrap()?;
    }
    let elapsed = t0.elapsed();
    server.await.unwrap()?;
    Ok(elapsed)
}

pub async fn bench_tcp_fanout(
    profile: PqcProfile,
    peers: usize,
    block_size: usize,
    blocks: usize,
) -> Result<(u64, Duration)> {
    let srv_id = PqcIdentity::generate(profile, 1);
    let cli_id = PqcIdentity::generate(profile, 2);
    let (srv_cfg, cli_cfg) = make_configs(profile, &srv_id, &cli_id, b"seth-pqc/1");
    let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));
    let connector = TlsConnector::from(Arc::new(cli_cfg));

    let mut addrs = Vec::with_capacity(peers);
    let mut server_tasks = Vec::with_capacity(peers);
    for _ in 0..peers {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        addrs.push(listener.local_addr()?);
        let acc = acceptor.clone();
        server_tasks.push(tokio::spawn(async move {
            let (stream, _) = listener.accept().await?;
            stream.set_nodelay(true)?;
            let mut tls = BufReader::with_capacity(64 * 1024, acc.accept(stream).await?);
            let mut buf = vec![0u8; block_size];
            let mut total = 0u64;
            for _ in 0..blocks {
                tls.read_exact(&mut buf).await?;
                total += block_size as u64;
            }
            Ok::<_, Error>(total)
        }));
    }

    let mut writers = Vec::with_capacity(peers);
    for addr in addrs {
        let stream = TcpStream::connect(addr).await?;
        stream.set_nodelay(true)?;
        let tls = connector
            .connect(ServerName::try_from("seth-pqc").unwrap(), stream)
            .await?;
        writers.push(BufWriter::with_capacity(64 * 1024, tls));
    }

    let payload = Arc::new(vec![0xABu8; block_size]);
    let t0 = Instant::now();
    let mut senders = Vec::with_capacity(peers);
    for mut w in writers {
        let p = payload.clone();
        senders.push(tokio::spawn(async move {
            for _ in 0..blocks {
                w.write_all(&p).await?;
            }
            w.flush().await?;
            Ok::<_, Error>(w)
        }));
    }
    let mut kept = Vec::with_capacity(peers);
    for s in senders {
        kept.push(s.await.unwrap()?);
    }
    let mut total = 0u64;
    for srv in server_tasks {
        total += srv.await.unwrap()?;
    }
    let elapsed = t0.elapsed();
    drop(kept);
    Ok((total, elapsed))
}
