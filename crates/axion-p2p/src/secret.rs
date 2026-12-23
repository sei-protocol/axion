//! Tendermint SecretConnection: station-to-station key agreement over
//! ephemeral X25519 keys, then ChaCha20-Poly1305 frames of up to 1024 bytes.
//!
//! On a network whose committee signs post-quantum the agreement is hybrid:
//! each peer also sends an ephemeral ML-KEM-768 key and encapsulates to the
//! other's, and the session keys and the challenge derive from the X25519
//! secret and both ML-KEM secrets, so reading the session needs X25519 and
//! ML-KEM both broken. A peer offers exactly one of the two agreements and
//! refuses the other, so there is nothing to downgrade to.

use std::io::{Error, ErrorKind, Result};

#[cfg(feature = "pq")]
use axion_pq::kem;
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use hkdf::Hkdf;
use merlin::Transcript;
use prost::Message;
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use x25519_dalek::{EphemeralSecret, PublicKey};

const LEN_SIZE: usize = 4;
const DATA_MAX: usize = 1024;
const FRAME: usize = LEN_SIZE + DATA_MAX;
const TAG: usize = 16;
const SEALED: usize = FRAME + TAG;
const PREFACE_MAX: u64 = 2048;
const MAX_VARINT: usize = 10;

/// The value both peers sign to authenticate a connection.
pub type Challenge = [u8; 32];

#[derive(Clone, PartialEq, Message)]
struct Preface {
    #[prost(bytes = "vec", tag = "1")]
    sts_public_key: Vec<u8>,
    /// The ephemeral ML-KEM-768 key of a hybrid agreement.
    #[prost(bytes = "vec", tag = "2")]
    mlkem_public_key: Vec<u8>,
}

/// One peer's ML-KEM half of a hybrid agreement.
#[cfg(feature = "pq")]
struct Kem {
    public: Vec<u8>,
    /// What this peer encapsulated to the other's key.
    sent: Vec<u8>,
    /// The secret this peer encapsulated.
    secret: [u8; 32],
}

/// An established SecretConnection, split into its two directions.
pub struct SecretConnection<S> {
    pub challenge: Challenge,
    pub reader: Reader<ReadHalf<S>>,
    pub writer: Writer<WriteHalf<S>>,
}

impl<S: AsyncRead + AsyncWrite> SecretConnection<S> {
    /// Exchanges ephemeral keys over `io` and derives the session keys,
    /// with the hybrid agreement if this process's committee signs
    /// post-quantum.
    pub async fn new(io: S) -> Result<Self>
    where
        S: Unpin,
    {
        Self::agree(io, crate::hot::enabled()).await
    }

    /// A connection over `io`, which already seals and authenticates what
    /// it carries and buffers writes until flushed, with the `challenge`
    /// that names its session.
    pub fn sealed_below(io: S, challenge: Challenge) -> Self {
        let (r, w) = tokio::io::split(io);
        Self {
            challenge,
            reader: Reader::with(r, None),
            writer: Writer::with(w, None),
        }
    }

    /// Exchanges ephemeral keys over `io` and derives the session keys.
    pub async fn agree(mut io: S, hybrid: bool) -> Result<Self>
    where
        S: Unpin,
    {
        #[cfg(not(feature = "pq"))]
        if hybrid {
            return Err(invalid("hybrid agreement requires --features pq"));
        }
        let local = EphemeralSecret::random();
        let local_public = PublicKey::from(&local).to_bytes();
        #[cfg(feature = "pq")]
        let kem = hybrid.then(kem::Secret::new);
        let preface = Preface {
            sts_public_key: local_public.to_vec(),
            #[cfg(not(feature = "pq"))]
            mlkem_public_key: Vec::new(),
            #[cfg(feature = "pq")]
            mlkem_public_key: kem.as_ref().map(kem::Secret::public).unwrap_or_default(),
        };
        write_sized(&mut io, &preface.encode_to_vec()).await?;

        let remote = read_sized(&mut io, PREFACE_MAX).await?;
        let remote_preface = Preface::decode(remote.as_slice()).map_err(invalid)?;
        let remote: [u8; 32] = remote_preface
            .sts_public_key
            .try_into()
            .map_err(|_| invalid("bad ephemeral key size"))?;
        let dh = local.diffie_hellman(&PublicKey::from(remote));
        if !dh.was_contributory() {
            return Err(invalid("low-order ephemeral key"));
        }
        #[cfg(feature = "pq")]
        let (local_kem, remote_kem) = match kem {
            None if remote_preface.mlkem_public_key.is_empty() => (None, None),
            None => return Err(invalid("the peer offers a hybrid agreement")),
            Some(kem) => {
                let remote_public = remote_preface.mlkem_public_key;
                let (sent, secret) =
                    kem::encapsulate(&remote_public).ok_or_else(|| invalid("bad ML-KEM key"))?;
                write_sized(&mut io, &sent).await?;
                let received = read_sized(&mut io, kem::CIPHERTEXT_LEN as u64).await?;
                let remote_secret = kem
                    .decapsulate(&received)
                    .ok_or_else(|| invalid("bad ML-KEM ciphertext"))?;
                let local = Kem {
                    public: preface.mlkem_public_key,
                    sent,
                    secret,
                };
                let remote = Kem {
                    public: remote_public,
                    sent: received,
                    secret: remote_secret,
                };
                (Some(local), Some(remote))
            }
        };
        #[cfg(not(feature = "pq"))]
        if !remote_preface.mlkem_public_key.is_empty() {
            return Err(invalid("the peer offers a hybrid agreement"));
        }
        let keys = derive(
            &local_public,
            &remote,
            dh.as_bytes(),
            #[cfg(feature = "pq")]
            local_kem.as_ref().zip(remote_kem.as_ref()),
        );
        let (r, w) = tokio::io::split(io);
        Ok(Self {
            challenge: keys.challenge,
            reader: Reader::new(r, &keys.recv),
            writer: Writer::new(w, &keys.send),
        })
    }
}

struct Keys {
    send: [u8; 32],
    recv: [u8; 32],
    challenge: Challenge,
}

/// The session keys of the peers with X25519 keys `local` and `remote` and
/// shared secret `dh`, and with the ML-KEM halves `kem` (local, remote) of
/// a hybrid agreement.
fn derive(
    local: &[u8; 32],
    remote: &[u8; 32],
    dh: &[u8; 32],
    #[cfg(feature = "pq")] kem: Option<(&Kem, &Kem)>,
) -> Keys {
    let local_is_least = local <= remote;
    let (lo, hi) = if local_is_least {
        (local, remote)
    } else {
        (remote, local)
    };
    let mut transcript = Transcript::new(b"TENDERMINT_SECRET_CONNECTION_TRANSCRIPT_HASH");
    transcript.append_message(b"EPHEMERAL_LOWER_PUBLIC_KEY", lo);
    transcript.append_message(b"EPHEMERAL_UPPER_PUBLIC_KEY", hi);
    transcript.append_message(b"DH_SECRET", dh);
    #[cfg(not(feature = "pq"))]
    let secret = dh;
    #[cfg(feature = "pq")]
    let mut secret = dh.to_vec();
    #[cfg(feature = "pq")]
    if let Some((local, remote)) = kem {
        let (lo, hi) = if local_is_least {
            (local, remote)
        } else {
            (remote, local)
        };
        for (label, kem) in [(&b"LOWER"[..], lo), (b"UPPER", hi)] {
            transcript.append_message(b"MLKEM_SIDE", label);
            transcript.append_message(b"MLKEM_PUBLIC_KEY", &kem.public);
            transcript.append_message(b"MLKEM_CIPHERTEXT", &kem.sent);
            transcript.append_message(b"MLKEM_SECRET", &kem.secret);
            secret.extend_from_slice(&kem.secret);
        }
    }
    let mut challenge = [0; 32];
    transcript.challenge_bytes(b"SECRET_CONNECTION_MAC", &mut challenge);
    let (send, recv) = aead_secrets(secret.as_slice(), local_is_least);
    Keys {
        send,
        recv,
        challenge,
    }
}

fn aead_secrets(dh: &[u8], local_is_least: bool) -> ([u8; 32], [u8; 32]) {
    let mut okm = [0; 64];
    Hkdf::<Sha256>::new(None, dh)
        .expand(
            b"TENDERMINT_SECRET_CONNECTION_KEY_AND_CHALLENGE_GEN",
            &mut okm,
        )
        .expect("64 bytes is a valid HKDF-SHA256 length");
    let (a, b) = okm.split_at(32);
    let (a, b) = (a.try_into().unwrap(), b.try_into().unwrap());
    if local_is_least {
        (b, a)
    } else {
        (a, b)
    }
}

/// Writes `bytes` behind their uvarint length.
async fn write_sized(io: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> Result<()> {
    let mut out = Vec::with_capacity(bytes.len() + MAX_VARINT);
    put_uvarint(&mut out, bytes.len() as u64);
    out.extend_from_slice(bytes);
    io.write_all(&out).await?;
    io.flush().await
}

fn nonce(counter: u64) -> Nonce {
    let mut n = Nonce::default();
    n[4..].copy_from_slice(&counter.to_le_bytes());
    n
}

fn invalid(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Error {
    Error::new(ErrorKind::InvalidData, error)
}

/// The sending direction. Writes are buffered into frames until `flush`.
/// Without a cipher the transport below seals, and takes the writes as
/// they come.
pub struct Writer<W> {
    io: W,
    cipher: Option<ChaCha20Poly1305>,
    nonce: u64,
    frame: Box<[u8; SEALED]>,
    len: usize,
}

impl<W: AsyncWrite + Unpin> Writer<W> {
    fn new(io: W, key: &[u8; 32]) -> Self {
        Self::with(io, Some(ChaCha20Poly1305::new(key.into())))
    }

    fn with(io: W, cipher: Option<ChaCha20Poly1305>) -> Self {
        Self {
            io,
            cipher,
            nonce: 0,
            frame: Box::new([0; SEALED]),
            len: 0,
        }
    }

    pub async fn write(&mut self, mut data: &[u8]) -> Result<()> {
        if self.cipher.is_none() {
            return self.io.write_all(data).await;
        }
        loop {
            let n = data.len().min(DATA_MAX - self.len);
            self.frame[LEN_SIZE + self.len..][..n].copy_from_slice(&data[..n]);
            self.len += n;
            data = &data[n..];
            if data.is_empty() {
                return Ok(());
            }
            self.seal().await?;
        }
    }

    /// Sends the buffered partial frame, if any.
    pub async fn flush(&mut self) -> Result<()> {
        if self.len > 0 {
            self.seal().await?;
        }
        self.io.flush().await
    }

    async fn seal(&mut self) -> Result<()> {
        if self.nonce == u64::MAX {
            return Err(Error::other("nonce overflow"));
        }
        self.frame[..LEN_SIZE].copy_from_slice(&(self.len as u32).to_le_bytes());
        let cipher = self.cipher.as_ref().ok_or_else(|| Error::other("seal"))?;
        let tag = cipher
            .encrypt_in_place_detached(&nonce(self.nonce), &[], &mut self.frame[..FRAME])
            .map_err(|_| Error::other("seal"))?;
        self.nonce += 1;
        self.frame[FRAME..].copy_from_slice(&tag);
        self.io.write_all(&self.frame[..]).await?;
        self.frame.fill(0);
        self.len = 0;
        Ok(())
    }
}

/// The receiving direction. Without a cipher the transport below opens.
pub struct Reader<R> {
    io: R,
    cipher: Option<ChaCha20Poly1305>,
    nonce: u64,
    frame: Box<[u8; SEALED]>,
    start: usize,
    end: usize,
}

impl<R: AsyncRead + Unpin> Reader<R> {
    fn new(io: R, key: &[u8; 32]) -> Self {
        Self::with(io, Some(ChaCha20Poly1305::new(key.into())))
    }

    fn with(io: R, cipher: Option<ChaCha20Poly1305>) -> Self {
        Self {
            io,
            cipher,
            nonce: 0,
            frame: Box::new([0; SEALED]),
            start: 0,
            end: 0,
        }
    }

    pub async fn read_exact(&mut self, mut buf: &mut [u8]) -> Result<()> {
        if self.cipher.is_none() {
            return self.io.read_exact(buf).await.map(drop);
        }
        while !buf.is_empty() {
            if self.start == self.end {
                self.open().await?;
                continue;
            }
            let n = buf.len().min(self.end - self.start);
            buf[..n].copy_from_slice(&self.frame[self.start..][..n]);
            self.start += n;
            buf = &mut buf[n..];
        }
        Ok(())
    }

    async fn open(&mut self) -> Result<()> {
        self.io.read_exact(&mut self.frame[..]).await?;
        if self.nonce == u64::MAX {
            return Err(Error::other("nonce overflow"));
        }
        let cipher = self.cipher.as_ref().ok_or_else(|| Error::other("open"))?;
        let (frame, tag) = self.frame.split_at_mut(FRAME);
        cipher
            .decrypt_in_place_detached(
                &nonce(self.nonce),
                &[],
                frame,
                &Tag::from(<[u8; TAG]>::try_from(&tag[..]).unwrap()),
            )
            .map_err(|_| invalid("frame authentication failed"))?;
        self.nonce += 1;
        let size = u32::from_le_bytes(frame[..LEN_SIZE].try_into().unwrap()) as usize;
        if size > DATA_MAX {
            return Err(invalid("frame data size above 1024"));
        }
        self.start = LEN_SIZE;
        self.end = LEN_SIZE + size;
        Ok(())
    }
}

pub(crate) fn put_uvarint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// Something bytes can be read from exactly, plain or encrypted.
pub(crate) trait ReadExact {
    async fn read_exact_bytes(&mut self, buf: &mut [u8]) -> Result<()>;
}

impl<R: AsyncRead + Unpin> ReadExact for R {
    async fn read_exact_bytes(&mut self, buf: &mut [u8]) -> Result<()> {
        self.read_exact(buf).await.map(|_| ())
    }
}

/// Reads a uvarint length-prefixed message of at most `max` bytes.
pub(crate) async fn read_sized(r: &mut impl ReadExact, max: u64) -> Result<Vec<u8>> {
    let mut size = 0u64;
    for i in 0..MAX_VARINT {
        let mut b = [0];
        r.read_exact_bytes(&mut b).await?;
        if i == MAX_VARINT - 1 && b[0] > 1 {
            return Err(invalid("varint overflow"));
        }
        size |= u64::from(b[0] & 0x7f) << (7 * i);
        if b[0] < 0x80 {
            if size > max {
                return Err(invalid(format!("message size {size} above {max}")));
            }
            let mut msg = vec![0; size as usize];
            r.read_exact_bytes(&mut msg).await?;
            return Ok(msg);
        }
    }
    Err(invalid("varint overflow"))
}

impl<R: AsyncRead + Unpin> Reader<R> {
    /// Reads a uvarint length-prefixed message of at most `max` bytes.
    pub async fn read_sized(&mut self, max: u64) -> Result<Vec<u8>> {
        read_sized(&mut Decrypting(self), max).await
    }
}

struct Decrypting<'a, R>(&'a mut Reader<R>);

impl<R: AsyncRead + Unpin> ReadExact for Decrypting<'_, R> {
    async fn read_exact_bytes(&mut self, buf: &mut [u8]) -> Result<()> {
        self.0.read_exact(buf).await
    }
}

impl<W: AsyncWrite + Unpin> Writer<W> {
    /// Writes `msg` with a uvarint length prefix.
    pub async fn write_sized(&mut self, msg: &[u8]) -> Result<()> {
        let mut size = Vec::with_capacity(MAX_VARINT);
        put_uvarint(&mut size, msg.len() as u64);
        self.write(&size).await?;
        self.write(msg).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aead_secrets_match_tendermint_golden_vectors() {
        let golden = include_str!("../testdata/secret_connection_golden.csv");
        for line in golden.lines() {
            let cols: Vec<&str> = line.split(',').collect();
            let dh: [u8; 32] = hex::decode(cols[0]).unwrap().try_into().unwrap();
            let (send, recv) = aead_secrets(&dh, cols[1].parse().unwrap());
            assert_eq!(hex::encode(recv), cols[2]);
            assert_eq!(hex::encode(send), cols[3]);
        }
    }

    #[tokio::test]
    async fn peers_agree_and_exchange_messages() {
        let (a, b) = tokio::io::duplex(64);
        let (a, b) = tokio::join!(SecretConnection::new(a), SecretConnection::new(b));
        let (mut a, mut b) = (a.unwrap(), b.unwrap());
        assert_eq!(a.challenge, b.challenge);
        let big = vec![7u8; 5000];
        let send = async {
            a.writer.write_sized(b"hello").await.unwrap();
            a.writer.write_sized(&big).await.unwrap();
            a.writer.flush().await.unwrap();
        };
        let recv = async {
            assert_eq!(b.reader.read_sized(16).await.unwrap(), b"hello");
            assert_eq!(b.reader.read_sized(5000).await.unwrap(), big);
        };
        tokio::join!(send, recv);
    }

    #[cfg(not(feature = "pq"))]
    #[tokio::test]
    async fn classical_peers_refuse_hybrid_agreement() {
        let (a, b) = tokio::io::duplex(4096);
        assert!(SecretConnection::agree(a, true).await.is_err());
        drop(b);

        let (mut a, b) = tokio::io::duplex(4096);
        let hybrid = Preface {
            sts_public_key: PublicKey::from(&EphemeralSecret::random())
                .as_bytes()
                .to_vec(),
            mlkem_public_key: vec![1],
        };
        write_sized(&mut a, &hybrid.encode_to_vec()).await.unwrap();
        let err = SecretConnection::new(b).await.err().unwrap();
        assert!(err.to_string().contains("hybrid"));
    }

    #[cfg(feature = "pq")]
    #[tokio::test]
    async fn hybrid_peers_agree_and_refuse_a_classical_peer() {
        let (a, b) = tokio::io::duplex(4096);
        let (a, b) = tokio::join!(
            SecretConnection::agree(a, true),
            SecretConnection::agree(b, true)
        );
        let (mut a, mut b) = (a.unwrap(), b.unwrap());
        assert_eq!(a.challenge, b.challenge);
        a.writer.write_sized(b"hello").await.unwrap();
        a.writer.flush().await.unwrap();
        assert_eq!(b.reader.read_sized(16).await.unwrap(), b"hello");

        for (first, second) in [(true, false), (false, true)] {
            let (a, b) = tokio::io::duplex(4096);
            let (a, b) = tokio::join!(
                SecretConnection::agree(a, first),
                SecretConnection::agree(b, second)
            );
            assert!(a.is_err() && b.is_err());
        }
    }

    #[test]
    #[cfg(feature = "pq")]
    fn a_hybrid_session_depends_on_every_secret() {
        let kem = |secret: u8| Kem {
            public: vec![1],
            sent: vec![2],
            secret: [secret; 32],
        };
        let keys = |dh: u8, lo: u8, hi: u8| {
            let keys = derive(&[1; 32], &[2; 32], &[dh; 32], Some((&kem(lo), &kem(hi))));
            (keys.send, keys.recv, keys.challenge)
        };
        let base = keys(3, 4, 5);
        for other in [keys(9, 4, 5), keys(3, 9, 5), keys(3, 4, 9)] {
            assert_ne!(base.0, other.0);
            assert_ne!(base.1, other.1);
            assert_ne!(base.2, other.2);
        }
        let classical = derive(&[1; 32], &[2; 32], &[3; 32], None);
        assert_ne!(base.0, classical.send);
    }

    #[tokio::test]
    async fn rejects_tampered_frames_and_oversized_messages() {
        let (a, b) = tokio::io::duplex(4096);
        let (a, b) = tokio::join!(SecretConnection::new(a), SecretConnection::new(b));
        let (mut a, mut b) = (a.unwrap(), b.unwrap());
        a.writer.write_sized(&[1; 100]).await.unwrap();
        a.writer.flush().await.unwrap();
        assert!(b.reader.read_sized(99).await.is_err());

        let (mut raw, peer) = tokio::io::duplex(4096);
        let mut reader = Reader::new(peer, &[0; 32]);
        raw.write_all(&[0; SEALED]).await.unwrap();
        assert!(reader.read_exact(&mut [0]).await.is_err());
    }
}
