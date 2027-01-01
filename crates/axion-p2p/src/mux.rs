//! The sei-tendermint stream multiplexer. Each stream carries whole
//! messages in both directions, with credit-based flow control: a receiver
//! advertises how many messages it can buffer (`window_end`) and the largest
//! it accepts (`max_msg_size`). Frames are `[header size: u8][Header][payload]`.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{Error, ErrorKind, Result};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard};

use prost::bytes::Bytes;
use prost::Message;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Notify;

use crate::secret::{Reader, Writer};

const HANDSHAKE_MAX: u32 = 10 * 1024;

/// A stream kind identifies a protocol, such as one RPC.
pub type Kind = u64;

/// The stream kinds whose traffic [`sent`] and [`received`] tell apart; a
/// higher kind counts as the last.
pub const COUNTED_KINDS: usize = 16;

/// The messages and message bytes on streams of each kind.
type Counts = [[AtomicU64; 2]; COUNTED_KINDS];

#[allow(clippy::declare_interior_mutable_const)]
const ZERO: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
static SENT: Counts = [ZERO; COUNTED_KINDS];
static RECEIVED: Counts = [ZERO; COUNTED_KINDS];

fn count(counts: &Counts, kind: Kind, len: usize) {
    let slot = &counts[(kind as usize).min(COUNTED_KINDS - 1)];
    slot[0].fetch_add(1, Relaxed);
    slot[1].fetch_add(len as u64, Relaxed);
}

fn load(counts: &Counts) -> [(u64, u64); COUNTED_KINDS] {
    std::array::from_fn(|k| (counts[k][0].load(Relaxed), counts[k][1].load(Relaxed)))
}

/// The messages and message bytes this process has queued to send on
/// streams of each kind, before framing and encryption.
pub fn sent() -> [(u64, u64); COUNTED_KINDS] {
    load(&SENT)
}

/// The messages and message bytes this process has read from streams of
/// each kind, after decryption and reassembly.
pub fn received() -> [(u64, u64); COUNTED_KINDS] {
    load(&RECEIVED)
}

/// How many streams of one kind each side may open.
#[derive(Debug, Clone, Copy, Default)]
pub struct KindConfig {
    pub max_connects: u64,
    pub max_accepts: u64,
}

#[derive(Debug, Clone)]
pub struct Config {
    /// The largest payload sent in one frame, so big messages interleave.
    pub frame_size: usize,
    pub kinds: BTreeMap<Kind, KindConfig>,
}

#[derive(Clone, PartialEq, Message)]
struct StreamKindConfig {
    #[prost(uint64, tag = "1")]
    kind: u64,
    #[prost(uint64, tag = "2")]
    max_connects: u64,
    #[prost(uint64, tag = "3")]
    max_accepts: u64,
}

#[derive(Clone, PartialEq, Message)]
struct Handshake {
    #[prost(message, repeated, tag = "1")]
    kinds: Vec<StreamKindConfig>,
}

#[derive(Clone, PartialEq, Message)]
struct Header {
    #[prost(uint64, tag = "1")]
    id: u64,
    #[prost(uint64, optional, tag = "2")]
    kind: Option<u64>,
    #[prost(uint64, optional, tag = "3")]
    max_msg_size: Option<u64>,
    #[prost(uint64, optional, tag = "4")]
    window_end: Option<u64>,
    #[prost(uint64, optional, tag = "5")]
    payload_size: Option<u64>,
    #[prost(bool, optional, tag = "6")]
    msg_end: Option<bool>,
    #[prost(bool, optional, tag = "7")]
    close: Option<bool>,
}

impl Header {
    // Only the final chunk can make a message readable, free a send
    // slot or finish a close. OPEN and window updates act on receipt.
    fn completes_message_or_closes(&self) -> bool {
        self.msg_end == Some(true) || self.close == Some(true)
    }
}

#[derive(Default)]
struct Frame {
    header: Header,
    payload: Bytes,
}

#[derive(Default)]
struct StreamState {
    kind: Kind,
    recv_opened: bool,
    recv_max: u64,
    recv_begin: u64,
    recv_used: u64,
    recv_end: u64,
    recv_msgs: Vec<Vec<u8>>,
    send_opened: bool,
    send_max: u64,
    send_begin: u64,
    send_end: u64,
    send_buf_begin: u64,
    closed_local: bool,
    /// The local CLOSE frame has left the send queue.
    close_sent: bool,
    closed_remote: bool,
    /// The [`Stream`] handle is gone, so nothing will read what is left.
    dropped: bool,
}

impl StreamState {
    /// The buffer of the message being received.
    fn receiving(&mut self) -> Result<&mut Vec<u8>> {
        let window = self.recv_msgs.len() as u64;
        let i = self
            .recv_used
            .checked_rem(window)
            .ok_or_else(|| invalid("stream not open"))?;
        Ok(&mut self.recv_msgs[i as usize])
    }
}

#[derive(Default)]
struct Inner {
    streams: HashMap<u64, StreamState>,
    next_id: u64,
    accepts_left: HashMap<Kind, u64>,
    connects_left: HashMap<Kind, u64>,
    accepted: HashMap<Kind, VecDeque<u64>>,
    queue: BTreeMap<u64, Frame>,
    /// Pruned streams whose received messages the caller has not read yet.
    draining: HashMap<u64, StreamState>,
    failed: Option<String>,
}

impl Inner {
    fn frame(&mut self, id: u64) -> &mut Frame {
        self.queue.entry(id).or_insert_with(|| Frame {
            header: Header {
                id,
                ..Default::default()
            },
            ..Default::default()
        })
    }

    fn try_prune(&mut self, id: u64) {
        let Some(s) = self.streams.get(&id) else {
            return;
        };
        if !(s.close_sent && s.closed_remote) {
            return;
        }
        let kind = s.kind;
        let s = self.streams.remove(&id).expect("stream");
        if s.recv_begin < s.recv_used && !s.dropped {
            self.draining.insert(id, s);
        }
        let left = if is_connect(id) {
            &mut self.connects_left
        } else {
            &mut self.accepts_left
        };
        *left.entry(kind).or_default() += 1;
    }

    /// Records that `f` left the send queue. A stream reusing a slot freed here
    /// is written in a later batch, so the peer sees this CLOSE first.
    fn sent(&mut self, f: &Frame) {
        let id = f.header.id;
        let Some(s) = self.streams.get_mut(&id) else {
            return;
        };
        if f.header.msg_end == Some(true) {
            s.send_buf_begin += 1;
        }
        if f.header.close == Some(true) {
            s.close_sent = true;
            self.try_prune(id);
        }
    }

    /// Takes the next frame of stream `id`, splitting payloads above `frame_size`.
    fn pop(&mut self, id: u64, frame_size: usize) -> Frame {
        let f = self.queue.get_mut(&id).expect("queued stream");
        if f.payload.len() <= frame_size {
            return self.queue.remove(&id).unwrap();
        }
        let payload = f.payload.split_to(frame_size);
        f.header.payload_size = Some(f.payload.len() as u64);
        Frame {
            header: Header {
                id,
                kind: f.header.kind.take(),
                max_msg_size: f.header.max_msg_size.take(),
                window_end: f.header.window_end.take(),
                payload_size: Some(frame_size as u64),
                ..Default::default()
            },
            payload,
        }
    }
}

fn is_connect(id: u64) -> bool {
    id & 1 == 0
}

pub(crate) fn invalid(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Error {
    Error::new(ErrorKind::InvalidData, error)
}

fn closed() -> Error {
    Error::new(ErrorKind::BrokenPipe, "stream closed")
}

struct Shared {
    cfg: Config,
    inner: Mutex<Inner>,
    changed: Notify,
}

/// One multiplexed connection. Cloning shares it.
#[derive(Clone)]
pub struct Mux(Arc<Shared>);

impl Mux {
    pub fn new(cfg: Config) -> Self {
        Self(Arc::new(Shared {
            cfg,
            inner: Mutex::default(),
            changed: Notify::new(),
        }))
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.0.inner.lock().unwrap()
    }

    fn changed(&self) {
        self.0.changed.notify_waiters();
    }

    /// Waits until `f` returns a result, re-checking after every state change.
    async fn wait<T>(&self, mut f: impl FnMut(&mut Inner) -> Option<Result<T>>) -> Result<T> {
        loop {
            let notified = self.0.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut inner = self.lock();
                if let Some(error) = &inner.failed {
                    return Err(Error::new(ErrorKind::ConnectionAborted, error.clone()));
                }
                if let Some(result) = f(&mut inner) {
                    return result;
                }
            }
            notified.await;
        }
    }

    /// Runs the connection until it fails. Streams fail once this returns.
    pub async fn run<R, W>(&self, mut reader: Reader<R>, mut writer: Writer<W>) -> Result<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let result = async {
            self.handshake(&mut reader, &mut writer).await?;
            tokio::try_join!(self.run_recv(&mut reader), self.run_send(&mut writer)).map(|_| ())
        }
        .await;
        self.fail(&result);
        result
    }

    /// Runs the connection over two sockets until either fails: streams of
    /// the kinds in `bulk_kinds` travel on `bulk`, and the handshake and
    /// every other stream on `control`. Each stream keeps to one socket,
    /// so its frames stay in order.
    pub async fn run_planes<R, W>(
        &self,
        control: (Reader<R>, Writer<W>),
        bulk: (Reader<R>, Writer<W>),
        bulk_kinds: &[Kind],
    ) -> Result<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let (mut reader, mut writer) = control;
        let (mut bulk_reader, mut bulk_writer) = bulk;
        let is_bulk = |kind: Option<Kind>| kind.is_some_and(|k| bulk_kinds.contains(&k));
        let result = async {
            self.handshake(&mut reader, &mut writer).await?;
            tokio::try_join!(
                self.run_recv_some(&mut reader, |kind| !is_bulk(Some(kind))),
                self.run_recv_some(&mut bulk_reader, |kind| is_bulk(Some(kind))),
                self.run_send_some(&mut writer, |kind| !is_bulk(kind)),
                self.run_send_some(&mut bulk_writer, is_bulk),
            )
            .map(|_| ())
        }
        .await;
        self.fail(&result);
        result
    }

    /// Runs the connection over three sockets until any fails: streams of
    /// the kinds in `bulk_kinds` travel on `bulk`, streams in `sync_kinds`
    /// travel on `sync`, and the handshake and every other stream on
    /// `control`. Each stream keeps to one socket, so its frames stay in
    /// order.
    pub async fn run_three_planes<R, W>(
        &self,
        control: (Reader<R>, Writer<W>),
        bulk: (Reader<R>, Writer<W>),
        sync: (Reader<R>, Writer<W>),
        bulk_kinds: &[Kind],
        sync_kinds: &[Kind],
    ) -> Result<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let (mut reader, mut writer) = control;
        let (mut bulk_reader, mut bulk_writer) = bulk;
        let (mut sync_reader, mut sync_writer) = sync;
        let is_bulk = |kind: Option<Kind>| kind.is_some_and(|k| bulk_kinds.contains(&k));
        let is_sync = |kind: Option<Kind>| kind.is_some_and(|k| sync_kinds.contains(&k));
        let result = async {
            self.handshake(&mut reader, &mut writer).await?;
            tokio::try_join!(
                self.run_recv_some(&mut reader, |kind| !is_bulk(Some(kind))
                    && !is_sync(Some(kind))),
                self.run_recv_some(&mut bulk_reader, |kind| is_bulk(Some(kind))),
                self.run_recv_some(&mut sync_reader, |kind| is_sync(Some(kind))),
                self.run_send_some(&mut writer, |kind| !is_bulk(kind) && !is_sync(kind)),
                self.run_send_some(&mut bulk_writer, is_bulk),
                self.run_send_some(&mut sync_writer, is_sync),
            )
            .map(|_| ())
        }
        .await;
        self.fail(&result);
        result
    }

    fn fail(&self, result: &Result<()>) {
        let error = result
            .as_ref()
            .err()
            .map_or("connection closed".to_owned(), Error::to_string);
        self.lock().failed = Some(error);
        self.changed();
    }

    async fn handshake<R, W>(&self, reader: &mut Reader<R>, writer: &mut Writer<W>) -> Result<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let local = &self.0.cfg.kinds;
        let msg = Handshake {
            kinds: local
                .iter()
                .map(|(&kind, c)| StreamKindConfig {
                    kind,
                    max_connects: c.max_connects,
                    max_accepts: c.max_accepts,
                })
                .collect(),
        }
        .encode_to_vec();
        let send = async {
            writer.write(&(msg.len() as u32).to_le_bytes()).await?;
            writer.write(&msg).await?;
            writer.flush().await
        };
        let recv = async {
            let mut size = [0; 4];
            reader.read_exact(&mut size).await?;
            let size = u32::from_le_bytes(size);
            if size > HANDSHAKE_MAX {
                return Err(invalid("mux handshake too large"));
            }
            let mut raw = vec![0; size as usize];
            reader.read_exact(&mut raw).await?;
            Handshake::decode(raw.as_slice()).map_err(invalid)
        };
        let (sent, remote) = tokio::join!(send, recv);
        sent?;
        let remote: HashMap<Kind, StreamKindConfig> =
            remote?.kinds.into_iter().map(|k| (k.kind, k)).collect();
        let mut inner = self.lock();
        for (&kind, c) in local {
            let r = remote.get(&kind).cloned().unwrap_or_default();
            inner
                .accepts_left
                .insert(kind, c.max_accepts.min(r.max_connects));
            inner
                .connects_left
                .insert(kind, c.max_connects.min(r.max_accepts));
        }
        drop(inner);
        self.changed();
        Ok(())
    }

    async fn run_recv<R: AsyncRead + Unpin>(&self, reader: &mut Reader<R>) -> Result<()> {
        self.run_recv_some(reader, |_| true).await
    }

    async fn run_recv_some<R: AsyncRead + Unpin>(
        &self,
        reader: &mut Reader<R>,
        allowed: impl Fn(Kind) -> bool,
    ) -> Result<()> {
        let mut header = [0; u8::MAX as usize];
        loop {
            let mut size = [0];
            reader.read_exact(&mut size).await?;
            let raw = &mut header[..usize::from(size[0])];
            reader.read_exact(raw).await?;
            let h = Header::decode(&*raw).map_err(invalid)?;
            let id = h.id ^ 1;
            let payload_size = h.payload_size.unwrap_or(0);
            self.recv_header(id, &h, payload_size, &allowed)?;
            let mut payload = vec![0; payload_size as usize];
            if !payload.is_empty() {
                reader.read_exact(&mut payload).await?;
            }
            let mut inner = self.lock();
            let s = inner
                .streams
                .get_mut(&id)
                .ok_or_else(|| invalid("stream pruned mid-frame"))?;
            if !payload.is_empty() {
                let buf = s.receiving()?;
                if buf.is_empty() {
                    *buf = payload;
                } else {
                    buf.extend_from_slice(&payload);
                }
            }
            if h.msg_end == Some(true) {
                if s.recv_used == s.recv_end {
                    return Err(invalid("receive buffer full"));
                }
                s.recv_used += 1;
            }
            if h.close == Some(true) {
                s.closed_remote = true;
                inner.try_prune(id);
            }
            drop(inner);
            if h.completes_message_or_closes() {
                self.changed();
            }
        }
    }

    /// Applies a frame's OPEN and RESIZE parts and checks its payload fits.
    fn recv_header(
        &self,
        id: u64,
        h: &Header,
        payload_size: u64,
        allowed: &impl Fn(Kind) -> bool,
    ) -> Result<()> {
        let mut guard = self.lock();
        let inner = &mut *guard;
        let kind = h.kind.unwrap_or_default();
        if !inner.streams.contains_key(&id) {
            if is_connect(id) || h.kind.is_none() || inner.draining.contains_key(&id) {
                return Err(invalid(format!("frame for unknown stream {id}")));
            }
            if !allowed(kind) {
                return Err(invalid(format!("stream kind {kind} on wrong plane")));
            }
            let left = inner
                .accepts_left
                .get_mut(&kind)
                .filter(|n| **n > 0)
                .ok_or_else(|| invalid(format!("too many streams of kind {kind}")))?;
            *left -= 1;
            inner.streams.insert(
                id,
                StreamState {
                    kind,
                    ..Default::default()
                },
            );
        }
        let s = inner.streams.get_mut(&id).unwrap();
        if !allowed(s.kind) {
            return Err(invalid(format!("stream kind {} on wrong plane", s.kind)));
        }
        if h.kind.is_some() && s.kind != kind {
            return Err(invalid("stream kind mismatch"));
        }
        if s.closed_remote {
            return Err(invalid("frame after close"));
        }
        if h.kind.is_some() {
            if s.send_opened || (is_connect(id) && !s.recv_opened) {
                return Err(invalid("unexpected stream open"));
            }
            s.send_opened = true;
            s.send_max = h.max_msg_size.unwrap_or(0);
            if !is_connect(id) {
                inner.accepted.entry(kind).or_default().push_back(id);
            }
        }
        if let Some(end) = h.window_end {
            s.send_end = s.send_end.max(end);
        }
        if payload_size > 0 {
            if s.recv_used == s.recv_end {
                return Err(invalid("too many messages"));
            }
            let current = s.receiving()?.len() as u64;
            if s.recv_max - current < payload_size {
                return Err(invalid("message too large"));
            }
        }
        drop(guard);
        if h.kind.is_some() || h.window_end.is_some() {
            self.changed();
        }
        Ok(())
    }

    async fn run_send<W: AsyncWrite + Unpin>(&self, writer: &mut Writer<W>) -> Result<()> {
        self.run_send_some(writer, |_| true).await
    }

    /// Sends the queued frames of the streams whose kind `mine` takes; a
    /// frame queued for a stream since pruned has no kind.
    async fn run_send_some<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut Writer<W>,
        mine: impl Fn(Option<Kind>) -> bool,
    ) -> Result<()> {
        loop {
            let (frames, flush) = self
                .wait(|inner| {
                    let taken = |id: &u64| mine(inner.streams.get(id).map(|s| s.kind));
                    let ids: Vec<u64> = inner.queue.keys().copied().filter(taken).collect();
                    if ids.is_empty() {
                        return None;
                    }
                    let frames: Vec<Frame> = ids
                        .into_iter()
                        .map(|id| inner.pop(id, self.0.cfg.frame_size))
                        .collect();
                    for f in &frames {
                        inner.sent(f);
                    }
                    let taken = |id: &u64| mine(inner.streams.get(id).map(|s| s.kind));
                    Some(Ok((frames, !inner.queue.keys().any(taken))))
                })
                .await?;
            if frames
                .iter()
                .any(|f| f.header.completes_message_or_closes())
            {
                self.changed();
            }
            for f in frames {
                let header = f.header.encode_to_vec();
                let size = u8::try_from(header.len())
                    .map_err(|_| invalid("frame header above 255 bytes"))?;
                writer.write(&[size]).await?;
                writer.write(&header).await?;
                writer.write(&f.payload).await?;
            }
            if flush {
                writer.flush().await?;
            }
        }
    }

    /// Opens a stream of `kind`, once the peer has capacity for one.
    pub async fn connect(&self, kind: Kind, max_msg_size: u64, window: u64) -> Result<Stream> {
        self.known(kind, window)?;
        let id = self
            .wait(|inner| {
                let left = inner.connects_left.get_mut(&kind).filter(|n| **n > 0)?;
                *left -= 1;
                let id = inner.next_id;
                inner.next_id += 2;
                inner.streams.insert(
                    id,
                    StreamState {
                        kind,
                        ..Default::default()
                    },
                );
                Some(Ok(id))
            })
            .await?;
        self.open(id, max_msg_size, window).await
    }

    /// Waits for the peer to open a stream of `kind`.
    pub async fn accept(&self, kind: Kind, max_msg_size: u64, window: u64) -> Result<Stream> {
        self.known(kind, window)?;
        let id = self
            .wait(|inner| inner.accepted.get_mut(&kind)?.pop_front().map(Ok))
            .await?;
        self.open(id, max_msg_size, window).await
    }

    fn known(&self, kind: Kind, window: u64) -> Result<()> {
        if window == 0 {
            Err(Error::new(ErrorKind::InvalidInput, "zero window"))
        } else if self.0.cfg.kinds.contains_key(&kind) {
            Ok(())
        } else {
            Err(Error::new(
                ErrorKind::InvalidInput,
                format!("unknown stream kind {kind}"),
            ))
        }
    }

    async fn open(&self, id: u64, max_msg_size: u64, window: u64) -> Result<Stream> {
        {
            let mut inner = self.lock();
            let s = inner.streams.get_mut(&id).ok_or_else(closed)?;
            let kind = s.kind;
            s.recv_opened = true;
            s.recv_max = max_msg_size;
            s.recv_end = window;
            s.recv_msgs = vec![Vec::new(); window as usize];
            let h = &mut inner.frame(id).header;
            h.kind = Some(kind);
            h.max_msg_size = Some(max_msg_size);
            h.window_end = Some(window);
        }
        self.changed();
        let stream = Stream {
            mux: self.clone(),
            id,
        };
        self.wait(|inner| match inner.streams.get(&id) {
            Some(s) if s.send_opened => Some(Ok(())),
            Some(s) if !s.closed_remote => None,
            _ => Some(Err(closed())),
        })
        .await?;
        Ok(stream)
    }
}

/// One stream of a [`Mux`]. Dropping it closes it.
pub struct Stream {
    mux: Mux,
    id: u64,
}

impl Stream {
    /// Sends one message, waiting for the peer to have room for it.
    pub async fn send(&self, msg: &[u8]) -> Result<()> {
        self.send_payload(msg.len(), || Bytes::copy_from_slice(msg))
            .await
    }

    /// Queue immutable bytes shared by the streams carrying the same proposal.
    pub(crate) async fn send_bytes(&self, mut msg: Bytes) -> Result<()> {
        self.send_payload(msg.len(), || std::mem::take(&mut msg))
            .await
    }

    async fn send_payload(&self, len: usize, mut take: impl FnMut() -> Bytes) -> Result<()> {
        let id = self.id;
        self.mux
            .wait(|inner| {
                let Some(s) = inner.streams.get_mut(&id).filter(|s| !s.closed_local) else {
                    return Some(Err(closed()));
                };
                if s.send_buf_begin == s.send_begin && s.send_begin < s.send_end {
                    if len as u64 > s.send_max {
                        return Some(Err(Error::new(
                            ErrorKind::InvalidInput,
                            "message above the peer's limit",
                        )));
                    }
                    s.send_begin += 1;
                    count(&SENT, s.kind, len);
                    let f = inner.frame(id);
                    f.header.payload_size = Some(len as u64);
                    f.header.msg_end = Some(true);
                    f.payload = take();
                    return Some(Ok(()));
                }
                s.closed_remote.then(|| Err(closed()))
            })
            .await?;
        self.mux.changed();
        Ok(())
    }

    /// Receives the next message, and gives its buffer slot back to the peer.
    pub async fn recv(&self) -> Result<Vec<u8>> {
        let id = self.id;
        let msg = self
            .mux
            .wait(|inner| {
                let Some(s) = inner.streams.get_mut(&id) else {
                    let Some(s) = inner.draining.get_mut(&id) else {
                        return Some(Err(closed()));
                    };
                    let window = s.recv_msgs.len() as u64;
                    let msg = std::mem::take(&mut s.recv_msgs[(s.recv_begin % window) as usize]);
                    count(&RECEIVED, s.kind, msg.len());
                    s.recv_begin += 1;
                    if s.recv_begin == s.recv_used {
                        inner.draining.remove(&id);
                    }
                    return Some(Ok(msg));
                };
                if s.recv_begin == s.recv_used {
                    return s.closed_remote.then(|| Err(closed()));
                }
                let window = s.recv_msgs.len() as u64;
                let msg = std::mem::take(&mut s.recv_msgs[(s.recv_begin % window) as usize]);
                count(&RECEIVED, s.kind, msg.len());
                s.recv_begin += 1;
                if !s.closed_local {
                    s.recv_end = s.recv_begin + window;
                    let end = s.recv_end;
                    inner.frame(id).header.window_end = Some(end);
                }
                Some(Ok(msg))
            })
            .await?;
        self.mux.changed();
        Ok(msg)
    }

    pub async fn send_msg(&self, msg: &impl Message) -> Result<()> {
        self.send_bytes(msg.encode_to_vec().into()).await
    }

    pub async fn recv_msg<M: Message + Default>(&self) -> Result<M> {
        M::decode(self.recv().await?.as_slice()).map_err(invalid)
    }

    /// Tells the peer this side sends nothing more.
    pub fn close(&self) {
        let mut inner = self.mux.lock();
        if let Some(s) = inner.streams.get_mut(&self.id).filter(|s| !s.closed_local) {
            s.closed_local = true;
            inner.frame(self.id).header.close = Some(true);
            drop(inner);
            self.mux.changed();
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.close();
        let mut inner = self.mux.lock();
        inner.draining.remove(&self.id);
        if let Some(s) = inner.streams.get_mut(&self.id) {
            s.dropped = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::SecretConnection;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn config(max_connects: u64, max_accepts: u64) -> Config {
        Config {
            frame_size: 10 * 1024,
            kinds: BTreeMap::from([(
                7,
                KindConfig {
                    max_connects,
                    max_accepts,
                },
            )]),
        }
    }

    #[test]
    fn splitting_a_shared_message_keeps_its_storage_and_final_flags() {
        let wire = Bytes::from(vec![7; 23]);
        let mut inner = Inner::default();
        let f = inner.frame(3);
        f.payload = wire.clone();
        f.header.payload_size = Some(23);
        f.header.msg_end = Some(true);
        f.header.close = Some(true);
        for (start, end) in [(0, 10), (10, 20), (20, 23)] {
            let frame = inner.pop(3, 10);
            assert_eq!(frame.payload.as_ptr(), wire[start..end].as_ptr());
            assert_eq!(frame.payload.len(), end - start);
            assert_eq!(frame.header.payload_size, Some((end - start) as u64));
            let last = (end == wire.len()).then_some(true);
            assert_eq!(frame.header.msg_end, last);
            assert_eq!(frame.header.close, last);
            assert_eq!(
                frame.header.completes_message_or_closes(),
                end == wire.len()
            );
        }
        assert!(inner.queue.is_empty());
    }

    async fn pair() -> (Mux, Mux) {
        let (a, b) = tokio::io::duplex(1 << 16);
        let (a, b) = tokio::join!(SecretConnection::new(a), SecretConnection::new(b));
        let (a, b) = (a.unwrap(), b.unwrap());
        let (server, client) = (Mux::new(config(2, 0)), Mux::new(config(0, 2)));
        tokio::spawn({
            let m = server.clone();
            async move { m.run(a.reader, a.writer).await }
        });
        tokio::spawn({
            let m = client.clone();
            async move { m.run(b.reader, b.writer).await }
        });
        (server, client)
    }

    /// Two members whose control and bulk sockets each pass through a relay
    /// that counts the bytes the first member sends: the members, the tasks
    /// running them, and the control and the bulk relay.
    #[allow(clippy::type_complexity)]
    fn over_planes() -> (
        [Mux; 2],
        [tokio::task::JoinHandle<Result<()>>; 2],
        [(tokio::task::JoinHandle<()>, Arc<AtomicUsize>); 2],
    ) {
        let both = |connects, accepts| {
            let kind = KindConfig {
                max_connects: connects,
                max_accepts: accepts,
            };
            Mux::new(Config {
                frame_size: 10 * 1024,
                kinds: BTreeMap::from([(7, kind), (8, kind)]),
            })
        };
        let ends = || {
            let ((a, mut from_a), (mut to_b, b)) =
                (tokio::io::duplex(1 << 16), tokio::io::duplex(1 << 16));
            let sent = Arc::new(AtomicUsize::new(0));
            let count = sent.clone();
            let relay = tokio::spawn(async move {
                let (mut buf, mut back) = ([0; 4096], [0; 4096]);
                loop {
                    tokio::select! {
                        n = from_a.read(&mut buf) => {
                            let Ok(n @ 1..) = n else { return };
                            count.fetch_add(n, Ordering::Relaxed);
                            if to_b.write_all(&buf[..n]).await.is_err() { return }
                        }
                        n = to_b.read(&mut back) => {
                            let Ok(n @ 1..) = n else { return };
                            if from_a.write_all(&back[..n]).await.is_err() { return }
                        }
                    }
                }
            });
            let (a, b) = (
                SecretConnection::sealed_below(a, [0; 32]),
                SecretConnection::sealed_below(b, [0; 32]),
            );
            (((a.reader, a.writer), (b.reader, b.writer)), (relay, sent))
        };
        let (((control_a, control_b), control), ((bulk_a, bulk_b), bulk)) = (ends(), ends());
        let (server, client) = (both(1, 0), both(0, 1));
        let serving = tokio::spawn({
            let m = server.clone();
            async move { m.run_planes(control_a, bulk_a, &[8]).await }
        });
        let running = tokio::spawn({
            let m = client.clone();
            async move { m.run_planes(control_b, bulk_b, &[8]).await }
        });
        ([server, client], [serving, running], [control, bulk])
    }

    #[tokio::test]
    async fn a_bulk_stream_travels_on_the_bulk_socket_alone() {
        let ([server, client], _, [(_, control), (_, bulk)]) = over_planes();
        let sent = || {
            (
                control.load(Ordering::Relaxed),
                bulk.load(Ordering::Relaxed),
            )
        };
        // Kept open, since closing a stream sends a frame.
        let mut open = Vec::new();
        for kind in [7, 8] {
            let before = sent();
            let (s, c) = tokio::join!(server.connect(kind, 1000, 1), client.accept(kind, 1000, 1));
            let (s, c) = (s.unwrap(), c.unwrap());
            s.send(&[kind as u8; 500]).await.unwrap();
            assert_eq!(c.recv().await.unwrap(), [kind as u8; 500]);
            let (control, bulk) = (sent().0 - before.0, sent().1 - before.1);
            match kind {
                8 => assert!(control == 0 && bulk >= 500, "{control} {bulk}"),
                _ => assert!(control >= 500 && bulk == 0, "{control} {bulk}"),
            }
            open.push((s, c));
        }
    }

    #[tokio::test]
    async fn two_sockets_carry_one_connection_until_either_fails() {
        for lost in [0, 1] {
            let ([server, client], [serving, running], relays) = over_planes();
            let (s, c) = tokio::join!(server.connect(7, 100, 1), client.accept(7, 100, 1));
            let (s, c) = (s.unwrap(), c.unwrap());
            relays[lost].0.abort();
            assert!(serving.await.unwrap().is_err(), "socket {lost} lost");
            assert!(running.await.unwrap().is_err(), "socket {lost} lost");
            assert!(s.send(&[0; 50]).await.is_err());
            assert!(c.recv().await.is_err());
        }
    }

    #[tokio::test]
    async fn three_planes_isolate_control_bulk_and_sync() {
        let make = |connects, accepts| {
            let kind = KindConfig {
                max_connects: connects,
                max_accepts: accepts,
            };
            Mux::new(Config {
                frame_size: 10 * 1024,
                kinds: BTreeMap::from([(7, kind), (8, kind), (9, kind)]),
            })
        };
        let ends = || {
            let ((a, mut from_a), (mut to_b, b)) =
                (tokio::io::duplex(1 << 16), tokio::io::duplex(1 << 16));
            let sent = Arc::new(AtomicUsize::new(0));
            let count = sent.clone();
            let relay = tokio::spawn(async move {
                let (mut buf, mut back) = ([0; 4096], [0; 4096]);
                loop {
                    tokio::select! {
                        n = from_a.read(&mut buf) => {
                            let Ok(n @ 1..) = n else { return };
                            count.fetch_add(n, Ordering::Relaxed);
                            if to_b.write_all(&buf[..n]).await.is_err() { return }
                        }
                        n = to_b.read(&mut back) => {
                            let Ok(n @ 1..) = n else { return };
                            if from_a.write_all(&back[..n]).await.is_err() { return }
                        }
                    }
                }
            });
            let (a, b) = (
                SecretConnection::sealed_below(a, [0; 32]),
                SecretConnection::sealed_below(b, [0; 32]),
            );
            (((a.reader, a.writer), (b.reader, b.writer)), (relay, sent))
        };
        let (((ca, cb), (_rc, sc)), ((ba, bb), (_rb, sb)), ((sa, sb2), (rs, ss))) =
            (ends(), ends(), ends());
        let (server, client) = (make(1, 0), make(0, 1));
        let serving = tokio::spawn({
            let m = server.clone();
            async move { m.run_three_planes(ca, ba, sa, &[8], &[9]).await }
        });
        let running = tokio::spawn({
            let m = client.clone();
            async move { m.run_three_planes(cb, bb, sb2, &[8], &[9]).await }
        });
        let sent = || {
            (
                sc.load(Ordering::Relaxed),
                sb.load(Ordering::Relaxed),
                ss.load(Ordering::Relaxed),
            )
        };
        let mut open = Vec::new();
        for kind in [7, 8, 9] {
            let before = sent();
            let (s, c) = tokio::join!(server.connect(kind, 1000, 1), client.accept(kind, 1000, 1));
            let (s, c) = (s.unwrap(), c.unwrap());
            s.send(&[kind as u8; 500]).await.unwrap();
            assert_eq!(c.recv().await.unwrap(), [kind as u8; 500]);
            let (dc, db, ds) = (
                sent().0 - before.0,
                sent().1 - before.1,
                sent().2 - before.2,
            );
            match kind {
                7 => assert!(dc >= 500 && db == 0 && ds == 0, "{dc} {db} {ds}"),
                8 => assert!(dc == 0 && db >= 500 && ds == 0, "{dc} {db} {ds}"),
                9 => assert!(dc == 0 && db == 0 && ds >= 500, "{dc} {db} {ds}"),
                _ => unreachable!(),
            }
            open.push((s, c));
        }
        rs.abort();
        assert!(serving.await.unwrap().is_err());
        assert!(running.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn split_messages_and_empty_messages_share_a_single_window_in_both_directions() {
        let (server, client) = pair().await;
        let (s, c) = tokio::join!(server.connect(7, 1 << 20, 1), client.accept(7, 1 << 20, 1));
        let (s, c) = (s.unwrap(), c.unwrap());
        let msgs = [
            vec![],
            vec![1; 32769],
            vec![2; 1 << 20],
            vec![],
            vec![3; 17],
        ];
        let send = async |stream: &Stream| {
            for msg in &msgs {
                stream.send(msg).await.unwrap();
            }
        };
        let recv = async |stream: &Stream| {
            for msg in &msgs {
                assert_eq!(&stream.recv().await.unwrap(), msg);
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(20), async {
            tokio::join!(send(&s), send(&c), recv(&s), recv(&c));
            s.close();
            c.close();
            assert!(s.recv().await.is_err());
            assert!(c.recv().await.is_err());
        })
        .await
        .expect("flow control stalled");
    }

    #[tokio::test]
    async fn streams_carry_large_messages_under_flow_control() {
        let (server, client) = pair().await;
        let (s, c) = tokio::join!(server.connect(7, 100, 1), client.accept(7, 50_000, 2));
        let (s, c) = (s.unwrap(), c.unwrap());
        let msgs: Vec<Vec<u8>> = (0..10u8)
            .map(|i| vec![i; 25_000 + usize::from(i)])
            .collect();
        let send = async {
            for m in &msgs {
                s.send(m).await.unwrap();
            }
            s.close();
        };
        let recv = async {
            for m in &msgs {
                assert_eq!(&c.recv().await.unwrap(), m);
            }
            assert!(c.recv().await.is_err(), "closed after the last message");
            c.send(b"ok").await.unwrap();
        };
        tokio::join!(send, recv);
        assert!(s.send(&[0; 101]).await.is_err());
    }

    #[tokio::test]
    async fn counts_messages_sent_and_read_by_kind() {
        let (server, client) = pair().await;
        let before = (sent()[7], received()[7]);
        let (s, c) = tokio::join!(server.connect(7, 100, 1), client.accept(7, 100, 1));
        let (s, c) = (s.unwrap(), c.unwrap());
        s.send(b"hello").await.unwrap();
        assert_eq!(c.recv().await.unwrap(), b"hello");
        // Other tests share the counters, so they only grow by at least this.
        for (was, now) in [(before.0, sent()[7]), (before.1, received()[7])] {
            assert!(now.0 > was.0 && now.1 >= was.1 + 5);
        }
    }

    #[tokio::test]
    async fn limits_streams_to_negotiated_capacity() {
        let (server, client) = pair().await;
        let (a, c1) = tokio::join!(server.connect(7, 10, 1), client.accept(7, 10, 1));
        let (b, c2) = tokio::join!(server.connect(7, 10, 1), client.accept(7, 10, 1));
        let (_a, _c1, b, c2) = (a.unwrap(), c1.unwrap(), b.unwrap(), c2.unwrap());
        let third = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            server.connect(7, 10, 1),
        );
        assert!(
            third.await.is_err(),
            "a third stream must wait for a free slot"
        );
        drop((b, c2));
        let (third, accepted) = tokio::join!(server.connect(7, 10, 1), client.accept(7, 10, 1));
        third.unwrap();
        accepted.unwrap();
        assert!(server.connect(8, 10, 1).await.is_err(), "unknown kind");
        assert!(server.connect(7, 10, 0).await.is_err(), "zero window");
    }

    #[tokio::test]
    async fn forgets_messages_that_arrive_after_the_stream_is_dropped() {
        let (server, client) = pair().await;
        let (s, c) = tokio::join!(server.connect(7, 10, 2), client.accept(7, 10, 2));
        let (s, c) = (s.unwrap(), c.unwrap());
        drop(s);
        c.send(b"late").await.unwrap();
        c.close();
        let cleared = async {
            loop {
                {
                    let inner = server.lock();
                    if inner.streams.is_empty() && inner.draining.is_empty() {
                        break;
                    }
                }
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), cleared)
            .await
            .expect("dropped stream clears");
    }

    #[tokio::test]
    async fn reads_messages_buffered_before_both_sides_close() {
        let (server, client) = pair().await;
        let (s, c) = tokio::join!(server.connect(7, 10, 2), client.accept(7, 10, 2));
        let (s, c) = (s.unwrap(), c.unwrap());
        c.send(b"one").await.unwrap();
        c.send(b"two").await.unwrap();
        c.close();
        s.close();
        let drained = async {
            while !server.lock().draining.contains_key(&s.id) {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), drained)
            .await
            .expect("stream drains");
        assert_eq!(s.recv().await.unwrap(), b"one");
        assert_eq!(s.recv().await.unwrap(), b"two");
        assert!(s.recv().await.is_err());
    }

    #[tokio::test]
    async fn refuses_a_new_stream_reusing_a_draining_id() {
        let (server, client) = pair().await;
        let (s, c) = tokio::join!(server.connect(7, 10, 2), client.accept(7, 10, 2));
        let (s, c) = (s.unwrap(), c.unwrap());
        s.send(b"unread").await.unwrap();
        s.close();
        c.close();
        let drained = async {
            while !client.lock().draining.contains_key(&c.id) {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), drained)
            .await
            .expect("stream drains");
        let open = Header {
            id: c.id ^ 1,
            kind: Some(7),
            ..Default::default()
        };
        assert!(client.recv_header(c.id, &open, 0, &|_| true).is_err());
        assert_eq!(c.recv().await.unwrap(), b"unread");
    }

    #[test]
    fn recv_header_rejects_stream_kind_on_wrong_plane() {
        let mux = Mux::new(Config {
            frame_size: 1024,
            kinds: BTreeMap::from([
                (
                    1,
                    KindConfig {
                        max_connects: 1,
                        max_accepts: 1,
                    },
                ),
                (
                    9,
                    KindConfig {
                        max_connects: 2,
                        max_accepts: 2,
                    },
                ),
            ]),
        });
        mux.lock().accepts_left.insert(1, 1);
        mux.lock().accepts_left.insert(9, 2);

        let bulk_open = Header {
            id: 0,
            kind: Some(1),
            max_msg_size: Some(1024),
            ..Default::default()
        };
        // Control plane rejects Bulk kind 1.
        assert!(mux
            .recv_header(1, &bulk_open, 0, &|k| !crate::giga::BULK_KINDS.contains(&k)
                && !crate::giga::SYNC_KINDS.contains(&k))
            .is_err());

        let sync9_open = Header {
            id: 2,
            kind: Some(9),
            max_msg_size: Some(1024),
            ..Default::default()
        };
        // Control and Bulk reject Sync kind 9; Sync accepts it.
        assert!(mux
            .recv_header(3, &sync9_open, 0, &|k| !crate::giga::BULK_KINDS
                .contains(&k)
                && !crate::giga::SYNC_KINDS.contains(&k))
            .is_err());
        assert!(mux
            .recv_header(3, &sync9_open, 0, &|k| crate::giga::BULK_KINDS.contains(&k))
            .is_err());
        assert!(mux
            .recv_header(3, &sync9_open, 0, &|k| crate::giga::SYNC_KINDS.contains(&k))
            .is_ok());
    }

    #[test]
    fn frees_a_stream_slot_only_after_its_close_is_sent() {
        let mut inner = Inner::default();
        inner.connects_left.insert(7, 0);
        inner.streams.insert(
            0,
            StreamState {
                kind: 7,
                closed_local: true,
                closed_remote: true,
                ..Default::default()
            },
        );
        inner.frame(0).header.close = Some(true);
        inner.try_prune(0);
        assert!(inner.streams.contains_key(&0), "close still queued");
        let f = inner.pop(0, 1);
        inner.sent(&f);
        assert!(inner.streams.is_empty());
        assert_eq!(inner.connects_left[&7], 1);
    }

    #[test]
    fn a_stream_not_yet_open_has_no_receive_buffer() {
        assert!(StreamState::default().receiving().is_err());
    }
}
