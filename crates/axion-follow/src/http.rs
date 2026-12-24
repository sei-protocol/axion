//! Read-only HTTP/1.1, JSON-RPC 2.0, and Prometheus text exposition helpers
//! shared across `axion` operational CLI subcommands.

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Maximum text HTTP response size read by CLI inspection commands (4 MiB).
pub(crate) const MAX_HTTP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// A single parsed Prometheus sample.
#[derive(Debug, Clone)]
pub(crate) struct MetricSample {
    pub labels: BTreeMap<String, String>,
    pub value: f64,
}

/// Parsed Prometheus text exposition snapshot.
#[derive(Debug, Default, Clone)]
pub(crate) struct PrometheusMetrics {
    series: BTreeMap<String, Vec<MetricSample>>,
}

impl PrometheusMetrics {
    pub(crate) fn parse(body: &str) -> Self {
        let mut series: BTreeMap<String, Vec<MetricSample>> = BTreeMap::new();
        for raw_line in body.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((name, sample)) = parse_prometheus_line(line) {
                series.entry(name).or_default().push(sample);
            }
        }
        Self { series }
    }

    pub(crate) fn get(&self, name: &str) -> Option<f64> {
        let samples = self.series.get(name)?;
        samples
            .iter()
            .find(|s| s.labels.is_empty())
            .or_else(|| samples.first())
            .map(|s| s.value)
    }

    pub(crate) fn get_u64(&self, name: &str) -> Option<u64> {
        let v = self.get(name)?;
        if v.is_finite() && v >= 0.0 {
            Some(v as u64)
        } else {
            None
        }
    }

    pub(crate) fn sum(&self, name: &str) -> Option<f64> {
        let samples = self.series.get(name)?;
        if samples.is_empty() {
            return None;
        }
        Some(samples.iter().map(|s| s.value).sum())
    }

    pub(crate) fn samples(&self, name: &str) -> &[MetricSample] {
        self.series.get(name).map(Vec::as_slice).unwrap_or(&[])
    }

    pub(crate) fn get_labeled(&self, name: &str, key: &str, val: &str) -> Option<f64> {
        self.samples(name)
            .iter()
            .find(|s| s.labels.get(key).map(String::as_str) == Some(val))
            .map(|s| s.value)
    }

    /// Standard Prometheus `histogram_quantile(q, ...)` over `{base_name}_bucket`
    /// samples matching every `(k, v)` pair in `filter`.
    pub(crate) fn histogram_quantile(
        &self,
        base_name: &str,
        filter: &[(&str, &str)],
        q: f64,
    ) -> Option<f64> {
        if !(0.0..=1.0).contains(&q) {
            return None;
        }
        let bucket_name = format!("{base_name}_bucket");
        let mut buckets: Vec<(f64, f64)> = Vec::new();
        for sample in self.samples(&bucket_name) {
            if !filter
                .iter()
                .all(|(k, v)| sample.labels.get(*k).map(String::as_str) == Some(*v))
            {
                continue;
            }
            let Some(le_str) = sample.labels.get("le") else {
                continue;
            };
            let le = if le_str == "+Inf" {
                f64::INFINITY
            } else if let Ok(v) = le_str.parse::<f64>() {
                v
            } else {
                continue;
            };
            buckets.push((le, sample.value));
        }
        if buckets.is_empty() {
            return None;
        }
        buckets.sort_by(|a, b| a.0.total_cmp(&b.0));
        // Sum counts across matching series sharing the same `le` upper bound
        // so aggregate quantiles across multi-label histograms stay accurate.
        let mut merged: Vec<(f64, f64)> = Vec::with_capacity(buckets.len());
        for (le, count) in buckets {
            if let Some(last) = merged.last_mut() {
                if last.0.total_cmp(&le).is_eq() {
                    last.1 += count;
                    continue;
                }
            }
            merged.push((le, count));
        }
        let total = merged.last()?.1;
        if !total.is_finite() || total <= 0.0 {
            return None;
        }
        let rank = q * total;
        let mut prev_bound = 0.0_f64;
        let mut prev_count = 0.0_f64;
        for (bound, count) in merged {
            if count >= rank {
                if !bound.is_finite() {
                    return Some(prev_bound);
                }
                let bucket_count = count - prev_count;
                if bucket_count <= 0.0 {
                    return Some(bound);
                }
                let frac = ((rank - prev_count) / bucket_count).clamp(0.0, 1.0);
                return Some(prev_bound + (bound - prev_bound) * frac);
            }
            if bound.is_finite() {
                prev_bound = bound;
            }
            prev_count = count;
        }
        Some(prev_bound)
    }
}

fn parse_prometheus_line(line: &str) -> Option<(String, MetricSample)> {
    let (name, rest) = if let Some(brace) = line.find('{') {
        let name = line[..brace].trim();
        let after_open = &line[brace + 1..];
        let (labels, after_close) = parse_labels(after_open)?;
        return parse_value(after_close)
            .map(|value| (name.to_owned(), MetricSample { labels, value }));
    } else {
        let mut parts = line.split_whitespace();
        let name = parts.next()?;
        let val = parts.next()?;
        (name, val)
    };
    let value = parse_prom_f64(rest)?;
    Some((
        name.to_owned(),
        MetricSample {
            labels: BTreeMap::new(),
            value,
        },
    ))
}

fn parse_labels(mut s: &str) -> Option<(BTreeMap<String, String>, &str)> {
    let mut labels = BTreeMap::new();
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix('}') {
            return Some((labels, rest));
        }
        let eq = s.find('=')?;
        let key = s[..eq].trim();
        if key.is_empty() {
            return None;
        }
        s = s[eq + 1..].trim_start();
        let mut chars = s.chars();
        if chars.next()? != '"' {
            return None;
        }
        let mut val = String::new();
        let mut escaped = false;
        let mut consumed = 1;
        let mut closed = false;
        for ch in chars {
            consumed += ch.len_utf8();
            if escaped {
                match ch {
                    'n' => val.push('\n'),
                    '\\' => val.push('\\'),
                    '"' => val.push('"'),
                    other => {
                        val.push('\\');
                        val.push(other);
                    }
                }
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                closed = true;
                break;
            } else {
                val.push(ch);
            }
        }
        if !closed {
            return None;
        }
        labels.insert(key.to_owned(), val);
        s = s[consumed..].trim_start();
        if let Some(rest) = s.strip_prefix(',') {
            s = rest;
        } else {
            let rest = s.strip_prefix('}')?;
            return Some((labels, rest));
        }
    }
}

fn parse_value(after_close: &str) -> Option<f64> {
    let token = after_close.split_whitespace().next()?;
    parse_prom_f64(token)
}

fn parse_prom_f64(token: &str) -> Option<f64> {
    if token.eq_ignore_ascii_case("nan") {
        return None;
    }
    let v = token.parse::<f64>().ok()?;
    v.is_finite().then_some(v)
}

/// Issues a bounded HTTP/1.1 `GET` request and returns `(status_code, body_utf8)`.
pub(crate) async fn http_get(
    addr: &str,
    path: &str,
    timeout: Duration,
) -> Result<(u16, String), String> {
    let (status, bytes) = http_get_bytes(addr, path, timeout, MAX_HTTP_RESPONSE_BYTES).await?;
    Ok((status, String::from_utf8_lossy(&bytes).into_owned()))
}

/// Issues a bounded HTTP/1.1 `GET` request and returns raw response body bytes.
pub(crate) async fn http_get_bytes(
    addr: &str,
    path: &str,
    timeout: Duration,
    max_bytes: usize,
) -> Result<(u16, Vec<u8>), String> {
    let (host, base_path) = parse_http_endpoint(addr)?;
    if path.contains('\r') || path.contains('\n') {
        return Err("invalid HTTP request path".into());
    }
    let full_path = if base_path.is_empty() || base_path == "/" {
        path.to_owned()
    } else {
        format!("{}{path}", base_path.trim_end_matches('/'))
    };
    let req = format!("GET {full_path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    http_exchange(&host, req.as_bytes(), timeout, max_bytes).await
}

/// Issues a JSON-RPC 2.0 batch request in a single HTTP round-trip, returning
/// results in the same order as `calls`.
pub(crate) async fn json_rpc_batch(
    addr: &str,
    calls: &[(&str, Value)],
    timeout: Duration,
) -> Result<Vec<Result<Value, String>>, String> {
    if calls.is_empty() {
        return Ok(Vec::new());
    }
    let (host, base_path) = parse_http_endpoint(addr)?;
    let path = if base_path.is_empty() {
        "/"
    } else {
        &base_path
    };
    let single = calls.len() == 1;
    let payload = if single {
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1u64,
            "method": calls[0].0,
            "params": calls[0].1,
        })
        .to_string()
    } else {
        let req_items: Vec<Value> = calls
            .iter()
            .enumerate()
            .map(|(idx, (method, params))| {
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": (idx + 1) as u64,
                    "method": method,
                    "params": params,
                })
            })
            .collect();
        Value::Array(req_items).to_string()
    };
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    let (status, bytes) =
        http_exchange(&host, req.as_bytes(), timeout, MAX_HTTP_RESPONSE_BYTES).await?;
    if status != 200 {
        return Err(format!("HTTP {status}"));
    }
    let parsed: Value =
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid JSON-RPC response: {e}"))?;
    let single_vec;
    let items: &[Value] = if single && parsed.is_object() {
        single_vec = [parsed];
        &single_vec
    } else {
        parsed
            .as_array()
            .ok_or_else(|| "JSON-RPC batch response was not an array".to_owned())?
    };
    let mut out: Vec<Result<Value, String>> = (0..calls.len())
        .map(|_| Err("missing item in JSON-RPC batch response".to_owned()))
        .collect();
    for item in items {
        if let Some(id) = item.get("id").and_then(Value::as_u64) {
            if let Some(slot) = id.checked_sub(1).and_then(|i| out.get_mut(i as usize)) {
                *slot = extract_rpc_result(item);
            }
        }
    }
    Ok(out)
}

fn extract_rpc_result(item: &Value) -> Result<Value, String> {
    if let Some(err) = item.get("error") {
        let msg = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("JSON-RPC error");
        let code = err.get("code").and_then(Value::as_i64);
        return match code {
            Some(c) => Err(format!("{msg} (code {c})")),
            None => Err(msg.to_owned()),
        };
    }
    item.get("result")
        .cloned()
        .ok_or_else(|| "missing JSON-RPC result".to_owned())
}

fn parse_http_endpoint(addr: &str) -> Result<(String, String), String> {
    let trimmed = addr.trim();
    if trimmed.contains('\r') || trimmed.contains('\n') {
        return Err("invalid HTTP endpoint".into());
    }
    if trimmed.starts_with("https://") {
        return Err(format!(
            "unsupported https:// endpoint ({trimmed}); use plain http:// or host:port"
        ));
    }
    let without_scheme = trimmed.strip_prefix("http://").unwrap_or(trimmed);
    let (host, path) = match without_scheme.find('/') {
        Some(idx) => (&without_scheme[..idx], &without_scheme[idx..]),
        None => (without_scheme, ""),
    };
    if host.is_empty() {
        return Err(format!("empty host in endpoint {addr:?}"));
    }
    Ok((host.to_owned(), path.to_owned()))
}

async fn http_exchange(
    host: &str,
    req: &[u8],
    timeout: Duration,
    max_bytes: usize,
) -> Result<(u16, Vec<u8>), String> {
    tokio::time::timeout(timeout, async {
        let mut stream = TcpStream::connect(host).await.map_err(|e| e.to_string())?;
        stream.write_all(req).await.map_err(|e| e.to_string())?;
        let mut buf = Vec::new();
        stream
            .take((max_bytes + 1) as u64)
            .read_to_end(&mut buf)
            .await
            .map_err(|e| e.to_string())?;
        if buf.len() > max_bytes {
            return Err(format!(
                "HTTP response exceeded {} MiB limit",
                max_bytes / (1024 * 1024)
            ));
        }
        let header_end = buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| "malformed HTTP response".to_owned())?;
        let head = std::str::from_utf8(&buf[..header_end])
            .map_err(|_| "non-UTF-8 HTTP response headers".to_owned())?;
        let status_line = head.lines().next().unwrap_or("");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("invalid HTTP status line: {status_line:?}"))?;
        let is_chunked = head.lines().skip(1).any(|line| {
            line.split_once(':').is_some_and(|(k, v)| {
                k.trim().eq_ignore_ascii_case("transfer-encoding")
                    && v.to_ascii_lowercase().contains("chunked")
            })
        });
        let content_length = if is_chunked {
            None
        } else {
            let mut cl: Option<usize> = None;
            for line in head.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        let parsed = v.trim().parse::<usize>().map_err(|_| {
                            format!("invalid Content-Length header: {:?}", v.trim())
                        })?;
                        if let Some(prev) = cl {
                            if prev != parsed {
                                return Err("conflicting Content-Length headers".to_owned());
                            }
                        }
                        cl = Some(parsed);
                    }
                }
            }
            cl
        };
        let raw_body = &buf[header_end + 4..];
        let body = if is_chunked {
            decode_chunked(raw_body)?
        } else if let Some(expected) = content_length {
            if raw_body.len() < expected {
                return Err(format!(
                    "truncated HTTP response: expected {expected} bytes, got {}",
                    raw_body.len()
                ));
            }
            raw_body[..expected].to_vec()
        } else {
            raw_body.to_vec()
        };
        Ok((status, body))
    })
    .await
    .map_err(|_| "request timed out".to_owned())?
}

fn decode_chunked(mut input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let crlf = input
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| "truncated chunked HTTP body".to_owned())?;
        let size_line = std::str::from_utf8(&input[..crlf])
            .map_err(|_| "invalid chunk size header".to_owned())?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("invalid chunk length: {size_hex:?}"))?;
        input = &input[crlf + 2..];
        if chunk_len == 0 {
            break;
        }
        let needed = chunk_len
            .checked_add(2)
            .ok_or_else(|| "chunk length overflow".to_owned())?;
        if input.len() < needed {
            return Err("truncated chunked HTTP body".to_owned());
        }
        out.extend_from_slice(&input[..chunk_len]);
        input = &input[needed..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_prometheus_unlabeled_labeled_and_quantiles() {
        let body = r#"
# HELP axion_next_road Next road to execute
# TYPE axion_next_road gauge
axion_next_road 42
axion_build_info{version="0.1.0",commit="abc\"123"} 1
axion_road_latency_seconds_bucket{le="0.01"} 10
axion_road_latency_seconds_bucket{le="0.05"} 50
axion_road_latency_seconds_bucket{le="0.1"} 90
axion_road_latency_seconds_bucket{le="+Inf"} 100
"#;
        let m = PrometheusMetrics::parse(body);
        assert_eq!(m.get_u64("axion_next_road"), Some(42));
        let bi = &m.samples("axion_build_info")[0];
        assert_eq!(bi.labels.get("version").map(String::as_str), Some("0.1.0"));
        assert_eq!(
            bi.labels.get("commit").map(String::as_str),
            Some("abc\"123")
        );
        let p50 = m
            .histogram_quantile("axion_road_latency_seconds", &[], 0.50)
            .unwrap();
        assert!((p50 - 0.05).abs() < 1e-9, "p50={p50}");
        let p95 = m
            .histogram_quantile("axion_road_latency_seconds", &[], 0.95)
            .unwrap();
        assert!((p95 - 0.1).abs() < 1e-9, "p95={p95}");
    }

    #[test]
    fn decodes_chunked_body() {
        let body = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(body).unwrap(), b"hello world");
        assert!(decode_chunked(b"ffffffffffffffff\r\nabc\r\n").is_err());
    }

    #[test]
    fn rejects_https_and_crlf() {
        assert!(parse_http_endpoint("https://127.0.0.1:8545").is_err());
        assert!(parse_http_endpoint("127.0.0.1:8545\r\nEvil: 1").is_err());
        assert_eq!(
            parse_http_endpoint("http://127.0.0.1:8545/rpc").unwrap(),
            ("127.0.0.1:8545".to_owned(), "/rpc".to_owned())
        );
    }

    #[test]
    fn rejects_truncated_content_length_body() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut req = [0u8; 512];
                let _ = stream.read(&mut req);
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort");
            }
        });
        let rt = tokio::runtime::Runtime::new().unwrap();
        let res = rt.block_on(http_get(
            &addr.to_string(),
            "/metrics",
            Duration::from_secs(2),
        ));
        srv.join().unwrap();
        let err = res.expect_err("truncated body must error");
        assert!(err.contains("truncated"), "got: {err}");
    }
}
