//! Forwards JSON-RPC payloads to an upstream EVM-only `seid`.
//!
//! Payloads are relayed byte-for-byte as parsed JSON, so anything `seth` does not (yet) serve
//! natively behaves exactly as the upstream does, including its error codes and messages.

use std::time::Duration;

use serde_json::Value;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("upstream transport: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("upstream returned HTTP {status}: {body}")]
    Status { status: u16, body: String },
}

/// A JSON-RPC HTTP upstream.
#[derive(Clone, Debug)]
pub struct Upstream {
    client: reqwest::Client,
    url: String,
}

impl Upstream {
    pub fn new(url: impl Into<String>) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .pool_max_idle_per_host(64)
            .build()
            .expect("reqwest client");
        Self {
            client,
            url: url.into(),
        }
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    /// Sends `payload` (a single request or a batch) and returns the upstream's JSON reply.
    pub async fn forward(&self, payload: &Value) -> Result<Value, Error> {
        let resp = self.client.post(&self.url).json(payload).send().await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(Error::Status {
                status: status.as_u16(),
                body,
            });
        }
        Ok(resp.json().await?)
    }
}
