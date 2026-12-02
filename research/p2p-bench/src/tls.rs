use std::sync::Arc;

use rcgen::{CertificateParams, KeyPair, PKCS_ED25519};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{ClientConfig, DigitallySignedStruct, DistinguishedName, Error, ServerConfig, SignatureScheme};

/// Builds a minimal PKCS#8 v1 DER wrapper around a 32-byte Ed25519 seed.
/// RFC 8410 OID 1.3.101.112 (id-Ed25519).
fn ed25519_seed_to_pkcs8(seed: &[u8; 32]) -> Vec<u8> {
    const PREFIX: &[u8] = &[
        0x30, 0x2e, // SEQUENCE (46 bytes)
        0x02, 0x01, 0x00, // INTEGER 0 (v1)
        0x30, 0x05, // SEQUENCE (5 bytes)
        0x06, 0x03, 0x2b, 0x65, 0x70, // OID 1.3.101.112
        0x04, 0x22, // OCTET STRING (34 bytes)
        0x04, 0x20, // OCTET STRING (32 bytes)
    ];
    let mut der = Vec::with_capacity(PREFIX.len() + 32);
    der.extend_from_slice(PREFIX);
    der.extend_from_slice(seed);
    der
}

/// Extracts the 32-byte raw Ed25519 public key from a self-signed X.509 cert
/// by locating the Ed25519 SubjectPublicKeyInfo prefix.
fn extract_ed25519_pubkey(cert_der: &[u8]) -> Result<[u8; 32], Error> {
    // SPKI for Ed25519: 30 2a 30 05 06 03 2b 65 70 03 21 00 <32-byte key>
    const SPKI_PREFIX: &[u8] = &[
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    let pos = cert_der
        .windows(SPKI_PREFIX.len())
        .position(|w| w == SPKI_PREFIX)
        .ok_or_else(|| Error::General("certificate does not contain Ed25519 SPKI".into()))?;
    let start = pos + SPKI_PREFIX.len();
    let end = start + 32;
    if cert_der.len() < end {
        return Err(Error::General("truncated Ed25519 SPKI".into()));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&cert_der[start..end]);
    Ok(key)
}

pub struct Identity {
    pub pubkey: [u8; 32],
    pub cert: CertificateDer<'static>,
    pub key: PrivateKeyDer<'static>,
}

impl Identity {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let pkcs8 = ed25519_seed_to_pkcs8(&seed);
        let key_pair = KeyPair::from_der_and_sign_algo(
            &PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.clone())),
            &PKCS_ED25519,
        )
        .expect("valid Ed25519 PKCS#8");
        let params = CertificateParams::new(vec!["seth-p2p".to_string()]).expect("cert params");
        let cert = params.self_signed(&key_pair).expect("self-signed cert");
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let pubkey = extract_ed25519_pubkey(cert_der.as_ref()).expect("extract pubkey");
        Self {
            pubkey,
            cert: cert_der,
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8)),
        }
    }
}

#[derive(Debug)]
struct PinnedEd25519Verifier {
    expected_key: Option<[u8; 32]>,
    provider: Arc<CryptoProvider>,
}

impl PinnedEd25519Verifier {
    fn new(expected_key: Option<[u8; 32]>, provider: Arc<CryptoProvider>) -> Self {
        Self {
            expected_key,
            provider,
        }
    }

    fn check_key(&self, cert: &CertificateDer<'_>) -> Result<(), Error> {
        let got = extract_ed25519_pubkey(cert.as_ref())?;
        if let Some(want) = self.expected_key {
            if got != want {
                return Err(Error::General("peer Ed25519 key mismatch".into()));
            }
        }
        Ok(())
    }
}

impl ServerCertVerifier for PinnedEd25519Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.check_key(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.2 disabled".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

impl ClientCertVerifier for PinnedEd25519Verifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.check_key(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.2 disabled".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

pub fn make_server_config(
    id: &Identity,
    expected_client: Option<[u8; 32]>,
    alpn: &[u8],
) -> ServerConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = Arc::new(PinnedEd25519Verifier::new(expected_client, provider.clone()));
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![id.cert.clone()], id.key.clone_key())
        .expect("server cert");
    cfg.alpn_protocols = vec![alpn.to_vec()];
    cfg.max_early_data_size = 0; // Explicitly disable 0-RTT (replay protection)
    cfg
}

pub fn make_client_config(
    id: &Identity,
    expected_server: Option<[u8; 32]>,
    alpn: &[u8],
) -> ClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = Arc::new(PinnedEd25519Verifier::new(expected_server, provider.clone()));
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![id.cert.clone()], id.key.clone_key())
        .expect("client cert");
    cfg.alpn_protocols = vec![alpn.to_vec()];
    cfg.enable_early_data = false; // Explicitly disable 0-RTT
    cfg
}
