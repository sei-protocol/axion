//! Answers a lone `eth_getBlockReceipts` over HTTP with the block's shared
//! JSON as the response body. The server otherwise copies each result into
//! a response of its own and parses it again, which on a road of thousands
//! of receipts costs each reader tens of megabytes and most of its call.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt as _, Full};
use jsonrpsee::core::BoxError;
use jsonrpsee::server::http::content_type_is_json;
use jsonrpsee::server::{ConnectionPermit, HttpBody, HttpRequest, HttpResponse};
use jsonrpsee::types::{Params, Request};

use crate::calls::{Calls, Connections};
use crate::encoding::{args, Written};
use crate::eth::block_receipts;
use crate::{Chain, Rpc};

/// The method answered here.
pub(crate) const METHOD: &str = "eth_getBlockReceipts";

/// The longest request body read here. A call for one block's receipts is
/// about a hundred bytes, and a longer body goes to the server unread.
const MAX_BODY: u64 = 1024;

/// Wraps the server's HTTP service in [`Receipts`].
pub(crate) struct Layer<C> {
    pub rpc: Arc<Rpc<C>>,
    pub calls: &'static Calls,
    pub connections: Connections,
}

impl<C> Clone for Layer<C> {
    fn clone(&self) -> Self {
        Self {
            rpc: self.rpc.clone(),
            calls: self.calls,
            connections: self.connections.clone(),
        }
    }
}

impl<S, C> tower::Layer<S> for Layer<C> {
    type Service = Receipts<S, C>;

    fn layer(&self, server: S) -> Self::Service {
        Receipts {
            server,
            layer: self.clone(),
        }
    }
}

/// Answers the calls for a block's receipts that find them, and passes
/// every other request on to `server` as it came.
pub(crate) struct Receipts<S, C> {
    server: S,
    layer: Layer<C>,
}

impl<S: Clone, C> Clone for Receipts<S, C> {
    fn clone(&self) -> Self {
        Self {
            server: self.server.clone(),
            layer: self.layer.clone(),
        }
    }
}

impl<S, C, B> tower::Service<HttpRequest<B>> for Receipts<S, C>
where
    S: tower::Service<HttpRequest<HttpBody>, Response = HttpResponse, Error = BoxError>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
    C: Chain,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    type Response = HttpResponse;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse, BoxError>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        self.server.poll_ready(cx)
    }

    fn call(&mut self, request: HttpRequest<B>) -> Self::Future {
        let length = request.body().size_hint().upper();
        let short = length.is_some_and(|length| length <= MAX_BODY);
        if !(short && request.method().as_str() == "POST" && content_type_is_json(&request)) {
            return Box::pin(self.server.call(request.map(HttpBody::new)));
        }
        let (parts, body) = request.into_parts();
        let mut server = self.server.clone();
        let Layer {
            rpc,
            calls,
            connections,
        } = self.layer.clone();
        Box::pin(async move {
            let body = body.collect().await.map_err(Into::into)?.to_bytes();
            let start = Instant::now();
            // An answer made here counts against the server's limit as one
            // of its own does. Until the limit is known, and once it is
            // reached, the server answers.
            let call = lone(&body).and_then(|call| Some((call, connections.get()?.try_acquire()?)));
            if let Some((call, permit)) = call {
                if let Some(response) = answer(rpc, calls, call, permit).await {
                    calls.answered(METHOD, start);
                    return Ok(response);
                }
            }
            let body = HttpBody::new(Full::new(body));
            server.call(HttpRequest::from_parts(parts, body)).await
        })
    }
}

/// The call `body` makes if it is one call, a JSON object, for the receipts
/// of a block.
fn lone(body: &[u8]) -> Option<Request<'_>> {
    // serde reads an array as a call's fields in order; the server reads it
    // as a batch.
    let object = body.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{');
    let request: Request<'_> = serde_json::from_slice(body).ok().filter(|_| object)?;
    (request.method == METHOD).then_some(request)
}

/// The response to `request` if it finds the receipts of a block, held or
/// not, which is all this answers: the server words every refusal. The
/// response holds `permit` until it is sent.
async fn answer<C: Chain>(
    rpc: Arc<Rpc<C>>,
    calls: &Calls,
    request: Request<'_>,
    permit: ConnectionPermit,
) -> Option<HttpResponse> {
    let args = args(&Params::new(request.params.as_ref().map(|p| p.get())));
    let _live = calls.live();
    let receipts = match block_receipts(rpc, args).await.ok()? {
        Some(receipts) => receipts.bytes(),
        None => Bytes::from_static(b"null"),
    };
    let id = serde_json::to_string(&request.id).ok()?;
    let frames = [
        Bytes::from(format!(r#"{{"jsonrpc":"2.0","id":{id},"result":"#)),
        receipts,
        Bytes::from_static(b"}"),
    ];
    HttpResponse::builder()
        .header("content-type", "application/json; charset=utf-8")
        .body(HttpBody::new(Frames {
            frames: frames.into(),
            _permit: permit,
        }))
        .ok()
}

impl Written {
    /// The JSON, shared rather than copied.
    fn bytes(&self) -> Bytes {
        struct Held(Arc<str>);
        impl AsRef<[u8]> for Held {
            fn as_ref(&self) -> &[u8] {
                self.0.as_bytes()
            }
        }
        Bytes::from_owner(Held(self.0.clone()))
    }
}

/// A body of the frames queued, holding a connection of the server's limit
/// until dropped.
struct Frames {
    frames: VecDeque<Bytes>,
    _permit: ConnectionPermit,
}

impl Body for Frames {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        Poll::Ready(self.frames.pop_front().map(|frame| Ok(Frame::data(frame))))
    }

    fn is_end_stream(&self) -> bool {
        self.frames.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.frames.iter().map(|frame| frame.len() as u64).sum())
    }
}
