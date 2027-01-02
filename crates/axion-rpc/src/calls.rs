//! The calls the server answers on each method, the time they take, and
//! the load on it: calls in flight, connections and subscriptions.

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use jsonrpsee::server::middleware::rpc::{
    Batch, BatchEntry, MethodResponse, Notification, Request, RpcServiceT,
};
use jsonrpsee::server::{BatchResponseBuilder, ConnectionGuard};

use crate::MAX_BATCH_RESPONSE;

/// The calls of the methods served, from when the first server starts.
pub static CALLS: OnceLock<Calls> = OnceLock::new();

#[cfg(feature = "sedna")]
static SEDNA_BUSY: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "sedna")]
pub(crate) fn record_sedna_busy() {
    SEDNA_BUSY.fetch_add(1, Relaxed);
}

/// Sedna RPC calls rejected because all verification slots were busy.
#[cfg(feature = "sedna")]
pub fn sedna_busy() -> u64 {
    SEDNA_BUSY.load(Relaxed)
}

#[derive(Default)]
pub struct Count {
    pub calls: AtomicU64,
    pub errors: AtomicU64,
    pub nanos: AtomicU64,
}

pub struct Calls {
    /// Sorted by method name.
    methods: Box<[(&'static str, Count)]>,
    /// Calls of methods not served, kept apart from their names because
    /// clients choose those freely.
    other: Count,
    in_flight: AtomicU64,
    subscriptions: AtomicU64,
    /// The first server's connection limit, taken from its first call.
    connections: OnceLock<ConnectionGuard>,
    /// Calls answered with a block's shared JSON as the response body.
    bodies: AtomicU64,
}

/// A server's connection limit, known once it has served a call: the server
/// hands it out only with a call.
pub(crate) type Connections = Arc<OnceLock<ConnectionGuard>>;

/// Adds one to its counter until dropped.
pub(crate) struct Live<'a>(&'a AtomicU64);

impl<'a> Live<'a> {
    fn new(n: &'a AtomicU64) -> Self {
        n.fetch_add(1, Relaxed);
        Self(n)
    }
}

impl Drop for Live<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

impl Calls {
    pub fn new(names: impl Iterator<Item = &'static str>) -> Self {
        let mut methods: Vec<_> = names.map(|name| (name, Count::default())).collect();
        methods.sort_unstable_by_key(|(name, _)| *name);
        Self {
            methods: methods.into(),
            other: Count::default(),
            in_flight: AtomicU64::new(0),
            subscriptions: AtomicU64::new(0),
            connections: OnceLock::new(),
            bodies: AtomicU64::new(0),
        }
    }

    fn count(&self, method: &str) -> &Count {
        match self.methods.binary_search_by_key(&method, |(name, _)| name) {
            Ok(i) => &self.methods[i].1,
            Err(_) => &self.other,
        }
    }

    /// Each method's calls, then those of methods not served, as `other`.
    pub fn iter(&self) -> impl Iterator<Item = (&'static str, &Count)> {
        let methods = self.methods.iter().map(|(name, count)| (*name, count));
        methods.chain([("other", &self.other)])
    }

    /// Calls started and not yet answered.
    pub fn in_flight(&self) -> u64 {
        self.in_flight.load(Relaxed)
    }

    /// Subscriptions open.
    pub fn subscriptions(&self) -> u64 {
        self.subscriptions.load(Relaxed)
    }

    /// HTTP requests and WebSocket connections being served, which the
    /// connection limit caps, once a call has been served.
    pub fn connections(&self) -> Option<usize> {
        let guard = self.connections.get()?;
        Some(guard.max_connections() - guard.available_connections())
    }

    /// Counts a call until dropped as one in flight.
    pub(crate) fn live(&self) -> Live<'_> {
        Live::new(&self.in_flight)
    }

    /// Calls answered with a block's shared JSON as the response body
    /// rather than by the server.
    pub fn bodies(&self) -> u64 {
        self.bodies.load(Relaxed)
    }

    /// Counts a call of `method` answered with a body made here, without
    /// error, since `start`.
    pub(crate) fn answered(&self, method: &str, start: Instant) {
        self.bodies.fetch_add(1, Relaxed);
        let count = self.count(method);
        count.calls.fetch_add(1, Relaxed);
        count
            .nanos
            .fetch_add(start.elapsed().as_nanos() as u64, Relaxed);
    }

    pub(crate) fn subscribed(&self) -> Live<'_> {
        Live::new(&self.subscriptions)
    }
}

/// Counts each call `service` answers, including each call in a batch.
#[derive(Clone)]
pub(crate) struct Counted<S> {
    pub service: S,
    pub calls: &'static Calls,
    /// This server's connection limit, for what answers ahead of it.
    pub connections: Connections,
}

impl<S> RpcServiceT for Counted<S>
where
    S: RpcServiceT<
            MethodResponse = MethodResponse,
            BatchResponse = MethodResponse,
            NotificationResponse = MethodResponse,
        > + Clone
        + Send
        + Sync
        + 'static,
{
    type MethodResponse = MethodResponse;
    type BatchResponse = MethodResponse;
    type NotificationResponse = MethodResponse;

    fn call<'a>(&self, request: Request<'a>) -> impl Future<Output = MethodResponse> + Send + 'a {
        if self.connections.get().is_none() {
            if let Some(guard) = request.extensions().get::<ConnectionGuard>() {
                let _ = self.connections.set(guard.clone());
                let _ = self.calls.connections.set(guard.clone());
            }
        }
        let count = self.calls.count(request.method_name());
        let live = Live::new(&self.calls.in_flight);
        let start = Instant::now();
        let response = self.service.call(request);
        async move {
            let response = response.await;
            drop(live);
            count.calls.fetch_add(1, Relaxed);
            if response.is_error() {
                count.errors.fetch_add(1, Relaxed);
            }
            count
                .nanos
                .fetch_add(start.elapsed().as_nanos() as u64, Relaxed);
            response
        }
    }

    /// Answers the calls in `batch` one by one, as the server does, so that
    /// each is counted.
    fn batch<'a>(&self, batch: Batch<'a>) -> impl Future<Output = MethodResponse> + Send + 'a {
        let this = self.clone();
        async move {
            let mut responses = BatchResponseBuilder::new_with_limit(MAX_BATCH_RESPONSE as usize);
            let mut notified = false;
            for entry in batch {
                let response = match entry {
                    Ok(BatchEntry::Call(request)) => this.call(request).await,
                    Ok(BatchEntry::Notification(n)) => {
                        notified = true;
                        this.notification(n).await;
                        continue;
                    }
                    Err(err) => {
                        let (err, id) = err.into_parts();
                        MethodResponse::error(id, err)
                    }
                };
                if let Err(too_big) = responses.append(response) {
                    return too_big;
                }
            }
            if responses.is_empty() && notified {
                MethodResponse::notification()
            } else {
                MethodResponse::from_batch(responses.finish())
            }
        }
    }

    fn notification<'a>(
        &self,
        n: Notification<'a>,
    ) -> impl Future<Output = MethodResponse> + Send + 'a {
        self.service.notification(n)
    }
}
