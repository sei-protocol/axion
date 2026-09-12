use std::net::SocketAddr;
use std::path::PathBuf;

use alloy_primitives::U256;
use anyhow::Context;
use clap::Parser;
use seth_proxy::Upstream;
use seth_rpc_server::native::{default_base_balance, Native};
use seth_rpc_server::{router, AppState, ServerConfig};
use seth_storage::layout::DataDirs;

/// seth — a JSON-RPC server for an EVM-only Sei network.
#[derive(Parser, Debug)]
#[command(version, about)]
struct Args {
    /// Address to listen on.
    #[arg(long, env = "SETH_LISTEN", default_value = "127.0.0.1:8546")]
    listen: SocketAddr,

    /// Reference node JSON-RPC endpoint; every non-native method is forwarded here.
    #[arg(long, env = "SETH_UPSTREAM", default_value = "http://127.0.0.1:8545")]
    upstream: String,

    /// Node data directory in the reference layout. When set, point queries are served natively
    /// from the state, receipt and block tables; when unset, everything is forwarded.
    #[arg(long, env = "SETH_DATA_DIR")]
    data_dir: Option<PathBuf>,

    /// Override the directory holding the `account/ code/ storage/ misc/` state tables.
    #[arg(long, env = "SETH_STATE_DIR")]
    state_dir: Option<PathBuf>,

    #[arg(long, env = "SETH_CHAIN_ID", default_value_t = 713715)]
    chain_id: u64,

    /// Value returned by eth_gasPrice, in wei (the network's minimum gas price).
    #[arg(long, env = "SETH_GAS_PRICE", default_value_t = 1_000_000_000)]
    gas_price: u64,

    /// Balance reported for addresses with no account row (hex or decimal wei). Defaults to the
    /// specified base balance, 2^200.
    #[arg(long, env = "SETH_BASE_BALANCE", value_parser = parse_u256)]
    base_balance: Option<U256>,

    #[arg(long, default_value_t = 10 << 20)]
    max_request_bytes: usize,
    /// Sustained requests/second; 0 disables.
    #[arg(long, default_value_t = 0)]
    rate_limit_rps: u32,
    #[arg(long, default_value_t = 0)]
    rate_limit_burst: u32,
    /// Comma-separated allowed Host headers.
    #[arg(long, default_value = "*", value_delimiter = ',')]
    vhosts: Vec<String>,
    /// Comma-separated allowed CORS origins.
    #[arg(long, default_value = "*", value_delimiter = ',')]
    cors_origins: Vec<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let args = Args::parse();

    let native = match &args.data_dir {
        None => None,
        Some(root) => {
            let mut dirs =
                DataDirs::from_reference_root(root).context("resolve node data directory")?;
            if let Some(s) = &args.state_dir {
                dirs.state = s.clone();
            }
            let base = args.base_balance.unwrap_or_else(default_base_balance);
            Some(
                Native::open(args.chain_id, args.gas_price, base, &dirs)
                    .context("open state, receipt and block tables")?,
            )
        }
    };
    if let Some(n) = &native {
        tracing::info!(snapshot_height = n.snapshot_height(), methods = ?seth_rpc_server::native::NATIVE_METHODS, "native point queries enabled");
    } else {
        tracing::info!(
            "no --data-dir: forwarding every method to {}",
            args.upstream
        );
    }

    let cfg = ServerConfig {
        max_request_bytes: args.max_request_bytes,
        rate_limit_rps: args.rate_limit_rps,
        rate_limit_burst: args.rate_limit_burst,
        vhosts: args.vhosts.clone(),
        cors_origins: args.cors_origins.clone(),
    };
    let app = router(
        AppState {
            upstream: Upstream::new(args.upstream.clone()),
            native,
            max_request_bytes: cfg.max_request_bytes,
        },
        &cfg,
    );
    let listener = tokio::net::TcpListener::bind(args.listen).await?;
    tracing::info!(listen = %args.listen, upstream = %args.upstream, "seth listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown())
        .await?;
    Ok(())
}

fn parse_u256(s: &str) -> Result<U256, String> {
    let r = match s.strip_prefix("0x") {
        Some(h) => U256::from_str_radix(h, 16),
        None => U256::from_str_radix(s, 10),
    };
    r.map_err(|e| e.to_string())
}

async fn shutdown() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutting down");
}
