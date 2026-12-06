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
use jsonrpsee::server::{HttpBody, HttpRequest, HttpResponse};
use jsonrpsee::types::{Params, Request};

use crate::calls::Calls;
use crate::{args, block_receipts, Chain, Rpc, Written};

/// The method answered here.
pub(crate) const METHOD: &str = "eth_getBlockReceipts";

/// The longest request body read here. A call for one block's receipts is
/// about a hundred bytes, and a longer body goes to the server unread.
const MAX_BODY: u64 = 1024;

/// Wraps the server's HTTP service in [`Receipts`].
pub(crate) struct Layer<C> {
    pub rpc: Arc<Rpc<C>>,
    pub calls: &'static Calls,
}

impl<C> Clone for Layer<C> {
    fn clone(&self) -> Self {
        Self {
            rpc: self.rpc.clone(),
            calls: self.calls,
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
        let Layer { rpc, calls } = self.layer.clone();
        Box::pin(async move {
            let body = body.collect().await.map_err(Into::into)?.to_bytes();
            let start = Instant::now();
            if let Some(response) = answer(rpc, calls, &body).await {
                calls.answered(METHOD, start);
                return Ok(response);
            }
            let body = HttpBody::new(Full::new(body));
            server.call(HttpRequest::from_parts(parts, body)).await
        })
    }
}

/// The response to `body` if it is one call for the receipts of a block
/// held, which is all this answers: the server words every refusal.
async fn answer<C: Chain>(rpc: Arc<Rpc<C>>, calls: &Calls, body: &[u8]) -> Option<HttpResponse> {
    let request: Request<'_> = serde_json::from_slice(body).ok()?;
    if request.method != METHOD {
        return None;
    }
    let args = args(&Params::new(request.params.as_ref().map(|p| p.get())));
    let _live = calls.live();
    let receipts = block_receipts(rpc, args).await.ok()??;
    let id = serde_json::to_string(&request.id).ok()?;
    let frames = [
        Bytes::from(format!(r#"{{"jsonrpc":"2.0","id":{id},"result":"#)),
        receipts.bytes(),
        Bytes::from_static(b"}"),
    ];
    HttpResponse::builder()
        .header("content-type", "application/json; charset=utf-8")
        .body(HttpBody::new(Frames(frames.into())))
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

/// A body of the frames queued.
struct Frames(VecDeque<Bytes>);

impl Body for Frames {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        Poll::Ready(self.0.pop_front().map(|frame| Ok(Frame::data(frame))))
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.0.iter().map(|frame| frame.len() as u64).sum())
    }
}
