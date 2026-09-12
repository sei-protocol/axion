//! Differential JSON-RPC harness.
//!
//! * `record`  — send a request list to a running reference node, store each request/response pair as a
//!   golden vector (`source: "recorded"`). Requests may carry a precomputed `expected` value for
//!   methods the reference node does not serve (`source: "derived"`); when `--fallback` is given
//!   and the reference node answers `-32601`, the fallback endpoint's answer is stored
//!   (`source: "<name>"`).
//! * `replay`  — send every vector in a corpus to a target and diff the reply against the vector.
//! * `diff`    — send a request list to two endpoints and diff their live replies.
//!
//! Comparison is exact on the JSON `result` / `error` value after re-serialisation (key order is
//! ignored, everything else is significant).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Parser)]
#[command(
    version,
    about = "Record, replay and diff JSON-RPC corpora against a reference node and a client"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Record golden vectors from a live endpoint.
    Record {
        /// JSON Lines file of `{"name", "method", "params", ["expected"]}` requests.
        #[arg(long)]
        requests: PathBuf,
        /// Endpoint of the reference node.
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        reference: String,
        /// Endpoint consulted when the reference node answers "method not found", recorded as
        /// `source=<name>`.
        #[arg(long)]
        fallback: Option<String>,
        #[arg(long, default_value = "seth")]
        fallback_name: String,
        /// Corpus directory; one `<method>/<name>.json` per vector.
        #[arg(long)]
        out: PathBuf,
    },
    /// Replay a corpus against a target and fail on any divergence.
    Replay {
        #[arg(long)]
        corpus: PathBuf,
        #[arg(long)]
        target: String,
        /// Only replay vectors from these sources (comma-separated), e.g. `recorded,derived`.
        #[arg(long, value_delimiter = ',')]
        sources: Option<Vec<String>>,
        /// Only replay these methods (comma-separated).
        #[arg(long, value_delimiter = ',')]
        methods: Option<Vec<String>>,
    },
    /// Send the same requests to two endpoints and diff the live replies.
    Diff {
        #[arg(long)]
        requests: PathBuf,
        #[arg(long)]
        a: String,
        #[arg(long)]
        b: String,
        /// Treat a `-32601 method not found` from `a` as "no oracle" rather than a mismatch.
        #[arg(long)]
        skip_unsupported: bool,
    },
}

#[derive(Debug, Deserialize)]
struct RequestSpec {
    name: String,
    method: String,
    #[serde(default)]
    params: Value,
    /// Precomputed expectation for methods the reference does not serve.
    #[serde(default)]
    expected: Option<Expected>,
    #[serde(default)]
    note: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
enum Expected {
    Result { result: Value },
    Error { error: Value },
}

#[derive(Debug, Serialize, Deserialize)]
struct Vector {
    method: String,
    params: Value,
    #[serde(flatten)]
    expected: Expected,
    source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<String>,
}

async fn call(
    client: &reqwest::Client,
    url: &str,
    method: &str,
    params: &Value,
) -> Result<Expected> {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let resp: Value = client
        .post(url)
        .json(&body)
        .send()
        .await
        .with_context(|| format!("POST {url}"))?
        .error_for_status()?
        .json()
        .await?;
    if let Some(err) = resp.get("error") {
        return Ok(Expected::Error { error: err.clone() });
    }
    Ok(Expected::Result {
        result: resp.get("result").cloned().unwrap_or(Value::Null),
    })
}

fn is_method_not_found(e: &Expected) -> bool {
    matches!(e, Expected::Error { error } if error.get("code").and_then(Value::as_i64) == Some(-32601))
}

fn read_requests(path: &Path) -> Result<Vec<RequestSpec>> {
    let text = fs::read_to_string(path)?;
    text.lines()
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .enumerate()
        .map(|(i, l)| {
            serde_json::from_str(l).with_context(|| format!("{}:{}", path.display(), i + 1))
        })
        .collect()
}

fn canon(v: &Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.iter()
                .collect::<BTreeMap<_, _>>()
                .into_iter()
                .map(|(k, v)| (k.clone(), canon(v)))
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(canon).collect()),
        o => o.clone(),
    }
}

fn same(a: &Expected, b: &Expected) -> bool {
    canon(&serde_json::to_value(a).unwrap()) == canon(&serde_json::to_value(b).unwrap())
}

fn show(e: &Expected) -> String {
    serde_json::to_string_pretty(&canon(&serde_json::to_value(e).unwrap())).unwrap()
}

fn load_corpus(dir: &Path) -> Result<Vec<(PathBuf, Vector)>> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in fs::read_dir(&d).with_context(|| d.display().to_string())? {
            let p = entry?.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|e| e == "json") {
                let v: Vector = serde_json::from_slice(&fs::read(&p)?)
                    .with_context(|| p.display().to_string())?;
                out.push((p, v));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let client = reqwest::Client::new();
    match cli.cmd {
        Cmd::Record {
            requests,
            reference,
            fallback,
            fallback_name,
            out,
        } => {
            let specs = read_requests(&requests)?;
            let mut n = 0;
            for spec in specs {
                let (expected, source) = match &spec.expected {
                    Some(e) => (e.clone(), "derived".to_string()),
                    None => {
                        let got = call(&client, &reference, &spec.method, &spec.params).await?;
                        match (&fallback, is_method_not_found(&got)) {
                            (Some(fb), true) => (
                                call(&client, fb, &spec.method, &spec.params).await?,
                                fallback_name.clone(),
                            ),
                            _ => (got, "recorded".to_string()),
                        }
                    }
                };
                let vector = Vector {
                    method: spec.method.clone(),
                    params: spec.params,
                    expected,
                    source,
                    note: spec.note,
                };
                let dir = out.join(&spec.method);
                fs::create_dir_all(&dir)?;
                let path = dir.join(format!("{}.json", spec.name));
                fs::write(&path, serde_json::to_string_pretty(&vector)? + "\n")?;
                println!("recorded {} [{}]", path.display(), vector.source);
                n += 1;
            }
            println!("{n} vectors written to {}", out.display());
        }
        Cmd::Replay {
            corpus,
            target,
            sources,
            methods,
        } => {
            let mut failures = 0;
            let mut ran = 0;
            for (path, v) in load_corpus(&corpus)? {
                if sources.as_ref().is_some_and(|s| !s.contains(&v.source)) {
                    continue;
                }
                if methods.as_ref().is_some_and(|m| !m.contains(&v.method)) {
                    continue;
                }
                ran += 1;
                let got = call(&client, &target, &v.method, &v.params).await?;
                if same(&got, &v.expected) {
                    println!("ok    {}", path.display());
                } else {
                    failures += 1;
                    println!(
                        "FAIL  {}\n--- expected ({})\n{}\n--- got\n{}",
                        path.display(),
                        v.source,
                        show(&v.expected),
                        show(&got)
                    );
                }
            }
            println!("{ran} vectors, {failures} failures");
            if failures > 0 {
                bail!("{failures} vectors diverged");
            }
        }
        Cmd::Diff {
            requests,
            a,
            b,
            skip_unsupported,
        } => {
            let mut failures = 0;
            let mut skipped = 0;
            for spec in read_requests(&requests)? {
                let ra = call(&client, &a, &spec.method, &spec.params).await?;
                let rb = call(&client, &b, &spec.method, &spec.params).await?;
                if skip_unsupported && is_method_not_found(&ra) {
                    skipped += 1;
                    println!("skip  {} ({}): not served by {a}", spec.name, spec.method);
                    continue;
                }
                if same(&ra, &rb) {
                    println!("ok    {} ({})", spec.name, spec.method);
                } else {
                    failures += 1;
                    println!(
                        "FAIL  {} ({})\n--- {a}\n{}\n--- {b}\n{}",
                        spec.name,
                        spec.method,
                        show(&ra),
                        show(&rb)
                    );
                }
            }
            println!("{failures} failures, {skipped} skipped");
            if failures > 0 {
                bail!("{failures} requests diverged");
            }
        }
    }
    Ok(())
}
