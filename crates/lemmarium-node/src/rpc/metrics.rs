//! Standalone Prometheus / OpenMetrics exporter (`--metrics-listen`, default loopback-only).
//!
//! Exposes two lightweight, zero-allocation-heavy read-only endpoints on a separate listener so
//! operators can scrape node telemetry without touching the `SPEC-05` 4-route public RPC surface:
//! - `GET /metrics` — Prometheus text exposition format (`text/plain; version=0.0.4; charset=utf-8`)
//! - `GET /health`  — `200 OK` JSON `{ "ok": true }`

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use crate::p2p::rpc_bridge::{LiveNodeHandle, PrometheusMetricsSnapshot};
use crate::rpc::codec::network_to_str;

const METRICS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

#[derive(Clone)]
struct MetricsAppState {
    node: LiveNodeHandle,
}

/// Running Prometheus metrics HTTP server handle.
pub struct MetricsServerHandle {
    addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl MetricsServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = tokio::time::timeout(Duration::from_secs(3), self.task).await;
    }
}

/// Start the Prometheus metrics HTTP server bound to `bind`.
pub async fn start_metrics_server(
    bind: SocketAddr,
    node: LiveNodeHandle,
) -> Result<MetricsServerHandle, String> {
    let listener = TcpListener::bind(bind)
        .await
        .map_err(|e| format!("bind metrics server on {bind}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("metrics local_addr: {e}"))?;

    let app = Router::new()
        .route("/metrics", get(handle_metrics))
        .route("/health", get(handle_metrics_health))
        .with_state(MetricsAppState { node });

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    Ok(MetricsServerHandle {
        addr: local_addr,
        shutdown_tx: Some(shutdown_tx),
        task,
    })
}

async fn handle_metrics(State(state): State<MetricsAppState>) -> Response {
    let snap = state.node.prometheus_snapshot().await;
    let body = render_prometheus_metrics(&snap);
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(METRICS_CONTENT_TYPE),
    );
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    resp
}

async fn handle_metrics_health() -> Response {
    (
        StatusCode::OK,
        axum::Json(json!({ "ok": true, "service": "lemmarium-metrics" })),
    )
        .into_response()
}

fn push_gauge(out: &mut String, name: &str, help: &str, value: u64) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} gauge");
    let _ = writeln!(out, "{name} {value}");
}

fn push_counter(out: &mut String, name: &str, help: &str, value: u64) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} counter");
    let _ = writeln!(out, "{name} {value}");
}

/// Render a `PrometheusMetricsSnapshot` into standard Prometheus text exposition format 0.0.4.
pub fn render_prometheus_metrics(s: &PrometheusMetricsSnapshot) -> String {
    let mut out = String::with_capacity(8192);
    let net = network_to_str(s.network);

    let _ = writeln!(
        out,
        "# HELP lemmarium_node_info Static node build and role metadata"
    );
    let _ = writeln!(out, "# TYPE lemmarium_node_info gauge");
    let _ = writeln!(
        out,
        "lemmarium_node_info{{network=\"{net}\",version=\"{}\",is_archive=\"{}\"}} 1",
        env!("CARGO_PKG_VERSION"),
        s.is_archive
    );

    // Chain & Consensus
    push_gauge(
        &mut out,
        "lemmarium_chain_height",
        "Latest finalized block height",
        s.latest_height,
    );
    push_gauge(
        &mut out,
        "lemmarium_chain_epoch",
        "Current protocol epoch index",
        s.current_epoch,
    );
    push_gauge(
        &mut out,
        "lemmarium_chain_halted",
        "1 if chain quorum/foundations are halted, 0 otherwise",
        u64::from(s.chain_halted),
    );
    push_gauge(
        &mut out,
        "lemmarium_safety_halted",
        "1 if local BFT engine triggered safety halt, 0 otherwise",
        u64::from(s.safety_halted),
    );
    push_gauge(
        &mut out,
        "lemmarium_bft_round",
        "Current BFT consensus round for next height",
        u64::from(s.bft_round),
    );
    push_gauge(
        &mut out,
        "lemmarium_active_roster_count",
        "Number of active nodes in on-chain Roster",
        s.active_roster_count as u64,
    );
    push_gauge(
        &mut out,
        "lemmarium_active_archive_count",
        "Number of active archive nodes in on-chain Roster",
        s.active_archive_count as u64,
    );
    push_gauge(
        &mut out,
        "lemmarium_unknown_lip_alerts",
        "Count of active unknown LIP governance alerts",
        s.unknown_lip_alerts_count as u64,
    );

    // Economics / Fee Rates
    push_gauge(
        &mut out,
        "lemmarium_base_rate_lemma",
        "Current compile channel base rate in lemma per CU",
        s.base_rate_lemma,
    );
    push_gauge(
        &mut out,
        "lemmarium_ema_base_rate_lemma",
        "Current EMA base rate in lemma per CU",
        s.ema_base_rate_lemma,
    );
    push_gauge(
        &mut out,
        "lemmarium_transfer_fee_lemma",
        "Current transfer channel flat fee in lemma",
        s.transfer_fee_lemma,
    );

    // P2P & PeerScore
    push_gauge(
        &mut out,
        "lemmarium_p2p_connected_peers",
        "Number of active QUIC P2P peer connections",
        s.connected_peers as u64,
    );
    push_gauge(
        &mut out,
        "lemmarium_p2p_peerscore_tracked",
        "Total peers tracked in PeerScoreTable",
        s.peer_scores.tracked as u64,
    );
    push_gauge(
        &mut out,
        "lemmarium_p2p_peerscore_healthy",
        "Healthy peers in PeerScoreTable",
        s.peer_scores.healthy as u64,
    );
    push_gauge(
        &mut out,
        "lemmarium_p2p_peerscore_soft_isolated",
        "Soft-isolated peers in PeerScoreTable",
        s.peer_scores.soft_isolated as u64,
    );
    push_gauge(
        &mut out,
        "lemmarium_p2p_peerscore_hard_banned",
        "Hard-banned peers in PeerScoreTable",
        s.peer_scores.hard_banned as u64,
    );

    if !s.roster_peer_versions.is_empty() {
        let _ = writeln!(
            out,
            "# HELP lemmarium_p2p_peer_version_nodes Advisory SemVer distribution across bonded roster nodes discovered via peerdir"
        );
        let _ = writeln!(out, "# TYPE lemmarium_p2p_peer_version_nodes gauge");
        let mut by_count: Vec<(&str, usize)> = s
            .roster_peer_versions
            .iter()
            .filter(|(ver, _)| crate::p2p::peer_dir::is_valid_software_version(ver))
            .map(|(ver, &cnt)| (ver.as_str(), cnt))
            .collect();
        by_count.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        let mut other_count = 0usize;
        for (idx, (ver, cnt)) in by_count.into_iter().enumerate() {
            if idx < 32 {
                let _ = writeln!(
                    out,
                    "lemmarium_p2p_peer_version_nodes{{version=\"{ver}\"}} {cnt}"
                );
            } else {
                other_count = other_count.saturating_add(cnt);
            }
        }
        if other_count > 0 {
            let _ = writeln!(
                out,
                "lemmarium_p2p_peer_version_nodes{{version=\"other\"}} {other_count}"
            );
        }
    }

    // Mempool / Committee Queues
    push_gauge(
        &mut out,
        "lemmarium_mempool_pending_ledger_txs",
        "Pending direct ledger transactions in local pool",
        s.pending_ledger_txs as u64,
    );
    push_gauge(
        &mut out,
        "lemmarium_mempool_pending_records",
        "Pending sealed committee TxExecutionRecords awaiting inclusion",
        s.pending_records as u64,
    );
    push_gauge(
        &mut out,
        "lemmarium_mempool_pending_disputes",
        "Pending dispute challenge transactions in local pool",
        s.pending_disputes as u64,
    );
    push_gauge(
        &mut out,
        "lemmarium_committee_in_flight_verifies",
        "Currently running local Lean ProofVerifier tasks",
        s.in_flight_verifies as u64,
    );

    // Archive DA Storage
    push_gauge(
        &mut out,
        "lemmarium_archive_sealed_sectors",
        "Locally sealed 32 MiB DRG/Sloth-256 archive sectors",
        s.sealed_sectors,
    );
    push_gauge(
        &mut out,
        "lemmarium_archive_pack_files",
        "Number of 256 MiB pack_*.sealed files on disk",
        s.pack_files as u64,
    );
    push_gauge(
        &mut out,
        "lemmarium_archive_tail_zst_bytes",
        "Current unsealed tail.zst size in bytes",
        s.tail_zst_bytes,
    );
    push_gauge(
        &mut out,
        "lemmarium_archive_hot_cache_bytes",
        "Current hot-node LRU source cache usage in bytes",
        s.hot_cache_bytes as u64,
    );
    push_gauge(
        &mut out,
        "lemmarium_archive_staging_bytes",
        "Current archive staging directory bytes",
        s.staging_bytes as u64,
    );

    // Cumulative Counters
    push_counter(
        &mut out,
        "lemmarium_blocks_committed_total",
        "Total finalized blocks committed locally",
        s.blocks_committed,
    );
    push_counter(
        &mut out,
        "lemmarium_p2p_handshakes_ok_total",
        "Total successful 0x40 peer handshakes",
        s.handshakes_ok,
    );
    push_counter(
        &mut out,
        "lemmarium_p2p_handshakes_rejected_total",
        "Total rejected 0x40 peer handshakes",
        s.handshakes_rejected,
    );
    push_counter(
        &mut out,
        "lemmarium_p2p_relay_only_rejected_total",
        "Total P2P connections rejected or closed for failing direct-path-only enforcement",
        s.relay_only_rejected,
    );
    push_counter(
        &mut out,
        "lemmarium_s2d_shards_pushed_ok_total",
        "Total valid S2d RS-FEC shards ingested",
        s.shards_pushed_ok,
    );
    push_counter(
        &mut out,
        "lemmarium_s2d_shards_rejected_invalid_total",
        "Total invalid S2d RS-FEC shards rejected",
        s.shards_rejected_invalid,
    );
    push_counter(
        &mut out,
        "lemmarium_s2d_shard_pulls_sent_total",
        "Total S2d 0x7A shard pulls sent",
        s.shard_pulls_sent,
    );
    push_counter(
        &mut out,
        "lemmarium_s2d_shard_pulls_timeout_total",
        "Total S2d 0x7A shard pull timeouts",
        s.shard_pulls_timeout,
    );
    push_counter(
        &mut out,
        "lemmarium_s2d_block_fallbacks_0x74_total",
        "Total 0x74 fallback block fetches triggered",
        s.block_fallbacks_0x74,
    );
    push_counter(
        &mut out,
        "lemmarium_gossip_blk_received_total",
        "Total TopicId_blk gossip messages received",
        s.gossip_blk_received,
    );
    push_counter(
        &mut out,
        "lemmarium_gossip_blk_lagged_total",
        "Total TopicId_blk gossip subscription lag events",
        s.gossip_blk_lagged,
    );
    push_counter(
        &mut out,
        "lemmarium_gossip_tx_received_total",
        "Total TopicId_tx gossip messages received",
        s.gossip_tx_received,
    );
    push_counter(
        &mut out,
        "lemmarium_gossip_tx_lagged_total",
        "Total TopicId_tx gossip subscription lag events",
        s.gossip_tx_lagged,
    );
    push_counter(
        &mut out,
        "lemmarium_committee_proposes_handled_total",
        "Total 0x50 committee proposals handled",
        s.committee_proposes_handled,
    );
    push_counter(
        &mut out,
        "lemmarium_committee_records_sealed_total",
        "Total 0x80/0x81 committee records sealed",
        s.committee_records_sealed,
    );
    push_counter(
        &mut out,
        "lemmarium_committee_attempt_escalations_total",
        "Total automatic committee attempt escalations",
        s.committee_attempt_escalations,
    );
    push_counter(
        &mut out,
        "lemmarium_da_pushes_received_total",
        "Total 0x77 DA source pushes received",
        s.da_pushes_received,
    );
    push_counter(
        &mut out,
        "lemmarium_da_receipts_signed_total",
        "Total 0x78 DA receipts signed by this archive",
        s.da_receipts_signed,
    );
    push_counter(
        &mut out,
        "lemmarium_archive_audits_sent_total",
        "Total 0x76 archive audit proofs emitted",
        s.archive_audits_sent,
    );
    push_counter(
        &mut out,
        "lemmarium_archive_audits_verified_total",
        "Total 0x76 archive audit proofs verified",
        s.archive_audits_verified,
    );
    push_counter(
        &mut out,
        "lemmarium_source_pulls_0x72_total",
        "Total 0x72 archive source pull responses served",
        s.source_pulls_0x72,
    );
    push_counter(
        &mut out,
        "lemmarium_double_signs_detected_total",
        "Total BFT equivocations detected",
        s.double_signs_detected,
    );
    push_counter(
        &mut out,
        "lemmarium_heartbeats_sent_total",
        "Total 0x32 node heartbeats emitted",
        s.heartbeats_sent,
    );

    out
}
