//! JSON-RPC 2.0 over HTTP and WebSocket for `seth`.
//!
//! Middleware order matches sei-chain `evmrpc/AGENTS.md`, outermost first:
//!
//! ```text
//! requestSizeLimiter → rateLimit → gzip → vhost → cors → rpc
//! ```
//!
//! Every request is dispatched per method: [`native::Native`] answers what it can, the rest is
//! forwarded verbatim to the upstream `seid` through [`seth_proxy::Upstream`].

pub mod jsonrpc;
pub mod middleware;
pub mod native;

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response as HttpResponse};
use axum::routing::{any, get};
use axum::Router;
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use tower_http::compression::CompressionLayer;
use tower_http::cors::{Any, CorsLayer};
use tower_http::decompression::RequestDecompressionLayer;
use tower_http::limit::RequestBodyLimitLayer;

use jsonrpc::{Request, Response, RpcError, INVALID_REQUEST, PARSE_ERROR};
use native::Native;
use seth_proxy::Upstream;

#[derive(Clone)]
pub struct AppState {
    pub upstream: Upstream,
    pub native: Option<Arc<Native>>,
    /// Cap applied to HTTP bodies and WebSocket messages alike.
    pub max_request_bytes: usize,
}

/// Tunables for the middleware stack.
#[derive(Clone, Debug)]
pub struct ServerConfig {
    /// Maximum accepted request body, bytes.
    pub max_request_bytes: usize,
    /// Sustained requests per second (token bucket refill); `0` disables rate limiting.
    pub rate_limit_rps: u32,
    /// Burst capacity of the token bucket.
    pub rate_limit_burst: u32,
    /// Allowed `Host` header values; `["*"]` accepts everything.
    pub vhosts: Vec<String>,
    /// Allowed CORS origins; `["*"]` accepts everything.
    pub cors_origins: Vec<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            max_request_bytes: 10 << 20,
            rate_limit_rps: 0,
            rate_limit_burst: 0,
            vhosts: vec!["*".into()],
            cors_origins: vec!["*".into()],
        }
    }
}

pub fn router(state: AppState, cfg: &ServerConfig) -> Router {
    let cors = if cfg.cors_origins.iter().any(|o| o == "*") {
        CorsLayer::new()
            .allow_origin(Any)
            .allow_methods(Any)
            .allow_headers(Any)
    } else {
        let origins: Vec<_> = cfg
            .cors_origins
            .iter()
            .filter_map(|o| o.parse().ok())
            .collect();
        CorsLayer::new()
            .allow_origin(origins)
            .allow_methods(Any)
            .allow_headers(Any)
    };
    let vhost = middleware::VhostLayer::new(cfg.vhosts.clone());
    let rate = middleware::RateLimitLayer::new(cfg.rate_limit_rps, cfg.rate_limit_burst);

    // axum applies `.layer` calls inside-out, so the innermost (closest to the handler) is added
    // first: cors → vhost → gzip → rateLimit → requestSizeLimiter (outermost). The inner body
    // limit re-applies the cap to the decompressed stream.
    Router::new()
        .route("/", any(http_rpc))
        .route("/ws", get(ws_upgrade))
        .layer(DefaultBodyLimit::max(cfg.max_request_bytes))
        .layer(cors)
        .layer(vhost)
        .layer(RequestBodyLimitLayer::new(cfg.max_request_bytes))
        .layer(RequestDecompressionLayer::new())
        .layer(CompressionLayer::new())
        .layer(rate)
        .layer(RequestBodyLimitLayer::new(cfg.max_request_bytes))
        .with_state(state)
}

async fn http_rpc(State(state): State<AppState>, body: Bytes) -> HttpResponse {
    if body.is_empty() {
        // go-ethereum answers an empty POST/GET with 200 and no body (health probe behaviour).
        return StatusCode::OK.into_response();
    }
    let Some(out) = handle_payload(&state, &body).await else {
        return StatusCode::OK.into_response();
    };
    let mut resp = axum::Json(out).into_response();
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    resp
}

async fn ws_upgrade(State(state): State<AppState>, ws: WebSocketUpgrade) -> HttpResponse {
    ws.max_message_size(state.max_request_bytes)
        .max_frame_size(state.max_request_bytes)
        .on_upgrade(move |socket| ws_session(state, socket))
}

async fn ws_session(state: AppState, socket: WebSocket) {
    let (mut tx, mut rx) = socket.split();
    while let Some(Ok(msg)) = rx.next().await {
        let payload = match msg {
            Message::Text(t) => Bytes::from(t.as_bytes().to_vec()),
            Message::Binary(b) => b,
            Message::Ping(p) => {
                let _ = tx.send(Message::Pong(p)).await;
                continue;
            }
            Message::Close(_) => break,
            Message::Pong(_) => continue,
        };
        let Some(out) = handle_payload(&state, &payload).await else {
            continue;
        };
        if tx
            .send(Message::Text(out.to_string().into()))
            .await
            .is_err()
        {
            break;
        }
    }
}

/// Handles a raw JSON-RPC payload: a single request or a batch. Returns `None` when nothing is
/// owed to the client (a notification, or a batch consisting only of notifications).
pub async fn handle_payload(state: &AppState, raw: &[u8]) -> Option<Value> {
    let parsed: Value = match serde_json::from_slice(raw) {
        Ok(v) => v,
        Err(e) => {
            return Some(
                serde_json::to_value(Response::err(
                    Value::Null,
                    RpcError::new(PARSE_ERROR, e.to_string()),
                ))
                .unwrap(),
            )
        }
    };
    match parsed {
        Value::Array(items) => {
            if items.is_empty() {
                return Some(
                    serde_json::to_value(Response::err(
                        Value::Null,
                        RpcError::new(INVALID_REQUEST, "empty batch"),
                    ))
                    .unwrap(),
                );
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                if let Some(v) = handle_one(state, item).await {
                    out.push(v);
                }
            }
            (!out.is_empty()).then_some(Value::Array(out))
        }
        other => handle_one(state, other).await,
    }
}

/// Handles one request object. Notifications (no `id` member) are executed but yield `None`.
async fn handle_one(state: &AppState, raw: Value) -> Option<Value> {
    let is_notification = raw.is_object() && raw.get("id").is_none();
    let resp = handle_request(state, raw).await;
    (!is_notification).then_some(resp)
}

async fn handle_request(state: &AppState, raw: Value) -> Value {
    let req: Request = match serde_json::from_value(raw.clone()) {
        Ok(r) => r,
        Err(e) => {
            let id = raw.get("id").cloned().unwrap_or(Value::Null);
            return serde_json::to_value(Response::err(
                id,
                RpcError::new(INVALID_REQUEST, e.to_string()),
            ))
            .unwrap();
        }
    };
    let id = req.id.clone().unwrap_or(Value::Null);

    if let Some(native) = &state.native {
        if Native::is_native(&req.method) {
            let result = req
                .params_array()
                .and_then(|p| native.call(&req.method, &p));
            tracing::debug!(method = %req.method, native = true, ok = result.is_ok());
            return serde_json::to_value(Response::from_result(id, result)).unwrap();
        }
    }

    tracing::debug!(method = %req.method, native = false);
    match state.upstream.forward(&raw).await {
        Ok(v) => v,
        Err(e) => serde_json::to_value(Response::err(
            id,
            RpcError::server(format!("upstream: {e}")),
        ))
        .unwrap(),
    }
}
