#![forbid(unsafe_code)]

//! `lemmascan`: Headless Archive DA Explorer API Server.
//!
//! Runs alongside a `lemmarium-node` Archive DA instance (`--rpc http://127.0.0.1:31416`),
//! indexes blocks, transactions, goals, active stubs, and validator/archive roster into a
//! dedicated WAL SQLite database, caches immutable `lmr_getSource` payloads in a bounded LRU,
//! and exposes a CORS-enabled, rate-limited `/api/v1/*` JSON API for decoupled frontends
//! (`lemmascan` static web app, researcher tools, and AI agents).

mod api;
mod config;
mod db;
mod faucet;
mod indexer;
mod rpc_upstream;
mod source_cache;
#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::{Parser, ValueEnum};
use lemmarium_common::strict_json::parse_hash32_str;
use lemmarium_protocol::types::Network;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::api::{ApiRateLimiter, ApiState, build_router};
use crate::config::{resolve_lemmascan_config, write_starter_config};
use crate::db::ExplorerDb;
use crate::faucet::DevnetFaucet;
use crate::indexer::{IndexerConfig, IndexerRuntime, UpstreamStatusCache};
use crate::rpc_upstream::UpstreamRpcClient;
use crate::source_cache::SourceLruCache;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum NetworkArg {
    Devnet,
    Testnet,
    Mainnet,
}

impl From<NetworkArg> for Network {
    fn from(v: NetworkArg) -> Self {
        match v {
            NetworkArg::Devnet => Network::Devnet,
            NetworkArg::Testnet => Network::Testnet,
            NetworkArg::Mainnet => Network::Mainnet,
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "lemmascan",
    version,
    about = "Headless Archive DA Explorer API server for LemmaScan"
)]
pub(crate) struct Cli {
    /// Path to declarative `lemmascan.json` configuration (auto-loads `<data_dir>/lemmascan.json` if omitted)
    #[arg(short = 'c', long)]
    pub(crate) config: Option<PathBuf>,

    /// Write a starter `lemmascan.json` configuration file to `<PATH>` and exit
    #[arg(long)]
    pub(crate) init_config: Option<PathBuf>,

    /// Upstream `lemmarium-node` Public RPC URL (default `http://127.0.0.1:31416`)
    #[arg(long)]
    pub(crate) rpc: Option<String>,

    /// HTTP listen address for `/api/v1/*` JSON API (default `127.0.0.1:8080`)
    #[arg(long)]
    pub(crate) listen: Option<SocketAddr>,

    /// Persistent data directory for the sidecar SQLite index (`explorer.sqlite`; default `./lemmascan-data`)
    #[arg(long)]
    pub(crate) data_dir: Option<PathBuf>,

    /// `Access-Control-Allow-Origin` header value (`*` for public explorer APIs, or explicit origin URL)
    #[arg(long)]
    pub(crate) cors_allow_origin: Option<String>,

    /// Optional pinned expected network (`devnet`, `testnet`, `mainnet`)
    #[arg(long, value_enum)]
    pub(crate) network: Option<NetworkArg>,

    /// Optional pinned expected 64-hex `genesis_hash`
    #[arg(long)]
    pub(crate) genesis_hash: Option<String>,

    /// Optional `genesis.cbor` for seeding height-0 roster when upstream bundles are disabled
    #[arg(long)]
    pub(crate) genesis_file: Option<PathBuf>,

    /// Optional `genesis-goals.cbor.zst` for seeding height-0 goals when upstream bundles are disabled
    #[arg(long)]
    pub(crate) genesis_goals_file: Option<PathBuf>,

    /// Enable `POST /api/v1/faucet` (`0xF0` Devnet Airdrop); strictly refused unless upstream network == devnet
    #[arg(long)]
    pub(crate) enable_devnet_faucet: bool,
}

#[tokio::main]
async fn main() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    if let Err(e) = run().await {
        eprintln!("[lemmascan][ERROR] {e}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let cli = Cli::parse();
    if let Some(ref out_path) = cli.init_config {
        write_starter_config(out_path)?;
        println!("Wrote starter lemmascan config: {}", out_path.display());
        return Ok(());
    }

    let cfg = resolve_lemmascan_config(&cli)?;
    let expected_genesis_hash = match cfg.genesis_hash.as_deref() {
        Some(h) => Some(parse_hash32_str(h, "--genesis-hash")?),
        None => None,
    };

    let db_path = cfg.data_dir.join("explorer.sqlite");
    let db = Arc::new(Mutex::new(ExplorerDb::open(&db_path)?));
    let status = Arc::new(Mutex::new(UpstreamStatusCache::default()));
    let upstream = UpstreamRpcClient::new(&cfg.rpc)?;
    let source_cache = SourceLruCache::new(cfg.source_cache_mb.saturating_mul(1024 * 1024));
    let faucet = DevnetFaucet::new(cfg.enable_devnet_faucet, cfg.faucet_cooldown_secs)?;
    let rate_limiter = ApiRateLimiter::new(cfg.rate_limit_rps);

    let indexer = Arc::new(IndexerRuntime {
        upstream: upstream.clone(),
        db: db.clone(),
        status: status.clone(),
        cfg: IndexerConfig {
            expected_network: cfg.network.map(Into::into),
            expected_genesis_hash,
            genesis_file: cfg.genesis_file.clone(),
            genesis_goals_file: cfg.genesis_goals_file.clone(),
            poll_interval: Duration::from_millis(cfg.poll_interval_ms.max(250)),
        },
    });

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let idx_task = tokio::spawn(indexer.run_forever(shutdown_rx.clone()));

    let app = build_router(ApiState {
        db,
        status,
        upstream,
        source_cache,
        faucet,
        rate_limiter,
        cors_allow_origin: cfg.cors_allow_origin.clone(),
    });

    let listener = TcpListener::bind(cfg.listen)
        .await
        .map_err(|e| format!("bind lemmascan on {}: {e}", cfg.listen))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("local_addr: {e}"))?;

    eprintln!(
        "[lemmascan] Listening on http://{local_addr}/api/v1/status (upstream={}, db={}, cors={}, faucet={}, cache={}MiB, rps={})",
        cfg.rpc,
        db_path.display(),
        cfg.cors_allow_origin,
        cfg.enable_devnet_faucet,
        cfg.source_cache_mb,
        cfg.rate_limit_rps
    );

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        wait_for_shutdown_signal().await;
        eprintln!("[lemmascan] Shutdown signal received, stopping gracefully...");
        let _ = shutdown_tx.send(true);
    })
    .await
    .map_err(|e| format!("HTTP server error: {e}"))?;

    let _ = tokio::time::timeout(Duration::from_secs(3), idx_task).await;
    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = term {
                    let _ = s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
