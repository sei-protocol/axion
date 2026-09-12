//! Tower layers without a `tower-http` equivalent: virtual-host filtering and rate limiting.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Instant;

use axum::body::Body;
use axum::http::{header, Request, Response, StatusCode};
use tower::{Layer, Service};

type BoxFut<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// Rejects requests whose `Host` header is not in the allowlist (go-ethereum `--http.vhosts`).
#[derive(Clone)]
pub struct VhostLayer {
    allowed: Arc<Vec<String>>,
}

impl VhostLayer {
    pub fn new(allowed: Vec<String>) -> Self {
        Self {
            allowed: Arc::new(
                allowed
                    .into_iter()
                    .map(|h| h.to_ascii_lowercase())
                    .collect(),
            ),
        }
    }
}

impl<S> Layer<S> for VhostLayer {
    type Service = Vhost<S>;
    fn layer(&self, inner: S) -> Vhost<S> {
        Vhost {
            inner,
            allowed: self.allowed.clone(),
        }
    }
}

#[derive(Clone)]
pub struct Vhost<S> {
    inner: S,
    allowed: Arc<Vec<String>>,
}

impl<S> Service<Request<Body>> for Vhost<S>
where
    S: Service<Request<Body>, Response = Response<Body>> + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = Response<Body>;
    type Error = S::Error;
    type Future = BoxFut<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        if self.allowed.iter().any(|h| h == "*") {
            return Box::pin(self.inner.call(req));
        }
        let host = req
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(|h| h.split(':').next().unwrap_or(h).to_ascii_lowercase())
            .unwrap_or_default();
        if self.allowed.contains(&host) {
            return Box::pin(self.inner.call(req));
        }
        Box::pin(async move {
            Ok(Response::builder()
                .status(StatusCode::FORBIDDEN)
                .body(Body::from("invalid host specified"))
                .unwrap())
        })
    }
}

/// A process-wide token bucket; `rps == 0` disables limiting and `burst == 0` means `rps`.
#[derive(Clone)]
pub struct RateLimitLayer {
    bucket: Option<Arc<Mutex<Bucket>>>,
}

struct Bucket {
    tokens: f64,
    capacity: f64,
    refill_per_sec: f64,
    last: Instant,
}

impl Bucket {
    fn try_take(&mut self) -> bool {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

impl RateLimitLayer {
    pub fn new(rps: u32, burst: u32) -> Self {
        if rps == 0 {
            return Self { bucket: None };
        }
        let capacity = if burst == 0 { rps } else { burst } as f64;
        Self {
            bucket: Some(Arc::new(Mutex::new(Bucket {
                tokens: capacity,
                capacity,
                refill_per_sec: rps as f64,
                last: Instant::now(),
            }))),
        }
    }
}

impl<S> Layer<S> for RateLimitLayer {
    type Service = RateLimit<S>;
    fn layer(&self, inner: S) -> RateLimit<S> {
        RateLimit {
            inner,
            bucket: self.bucket.clone(),
        }
    }
}

#[derive(Clone)]
pub struct RateLimit<S> {
    inner: S,
    bucket: Option<Arc<Mutex<Bucket>>>,
}

impl<S> Service<Request<Body>> for RateLimit<S>
where
    S: Service<Request<Body>, Response = Response<Body>> + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = Response<Body>;
    type Error = S::Error;
    type Future = BoxFut<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        let allowed = match &self.bucket {
            None => true,
            Some(b) => b.lock().unwrap().try_take(),
        };
        if allowed {
            return Box::pin(self.inner.call(req));
        }
        Box::pin(async move {
            Ok(Response::builder()
                .status(StatusCode::TOO_MANY_REQUESTS)
                .body(Body::from("rate limit exceeded"))
                .unwrap())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_refills() {
        let mut b = Bucket {
            tokens: 1.0,
            capacity: 1.0,
            refill_per_sec: 1000.0,
            last: Instant::now(),
        };
        assert!(b.try_take());
        assert!(!b.try_take());
        std::thread::sleep(std::time::Duration::from_millis(5));
        assert!(b.try_take());
    }
}
