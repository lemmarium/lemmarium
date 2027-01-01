//! Headless versioned JSON REST API (`/api/v1/*`) for `lemmascan`.
//!
//! Designed specifically for decoupled frontends (`lemmascan` static React SPA hosted on CDN/Pages,
//! CLI scripts, and AI agents):
//! - Configurable CORS (`--cors-allow-origin`, default `*`) with full `OPTIONS` preflight support
//! - Per-IP token-bucket rate limiter protecting the sidecar and upstream Archive DA node
//! - Strict pagination caps (`limit <= 100`) and immutable `lmr_getSource` LRU cache proxy

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::Router;
use axum::extract::{ConnectInfo, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use lemmarium_common::strict_json::parse_hash32_str;
use serde::Deserialize;
use serde_json::json;

use crate::db::ExplorerDb;
use crate::faucet::DevnetFaucet;
use crate::indexer::UpstreamStatusCache;
use crate::rpc_upstream::UpstreamRpcClient;
use crate::source_cache::SourceLruCache;

const MAX_PAGE_LIMIT: usize = 100;
const MAX_TRACKED_IPS: usize = 8192;

// Tiered HTTP Cache-Control policies for browsers + Cloudflare CDN edge caching.
// Hard ceiling is strictly 1 hour (3600s) across all endpoints so Devnet resets never leave
// stale low-height blocks or artifacts pinned for days on edge POPs.
const CACHE_NO_STORE: &str = "no-store";
const CACHE_SOURCE_MAX_1H: &str = "public, max-age=3600, s-maxage=3600";
const CACHE_BLOCK_DETAIL: &str = "public, max-age=300, s-maxage=3600, stale-while-revalidate=60";
const CACHE_LIST_MEDIUM: &str = "public, max-age=15, s-maxage=60, stale-while-revalidate=60";
const CACHE_DETAIL_MEDIUM: &str = "public, max-age=10, s-maxage=30, stale-while-revalidate=30";
const CACHE_TX_DETAIL: &str = "public, max-age=5, s-maxage=10, stale-while-revalidate=20";
const CACHE_FEED_SHORT: &str = "public, max-age=5, s-maxage=10, stale-while-revalidate=15";
const CACHE_SEARCH: &str = "public, max-age=10, s-maxage=15";
const CACHE_ACCOUNT: &str = "public, max-age=2, s-maxage=5";

fn with_cache_control(mut resp: Response, policy: &'static str) -> Response {
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static(policy));
    resp
}

fn json_cached(val: serde_json::Value, policy: &'static str) -> Response {
    with_cache_control(axum::Json(val).into_response(), policy)
}

#[derive(Clone)]
pub(crate) struct ApiRateLimiter {
    burst: f64,
    refill_per_sec: f64,
    buckets: Arc<Mutex<HashMap<IpAddr, (f64, Instant)>>>,
}

impl ApiRateLimiter {
    pub(crate) fn new(rps: u32) -> Self {
        let refill = f64::from(rps.max(1));
        Self {
            burst: (refill * 2.0).max(20.0),
            refill_per_sec: refill,
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub(crate) fn allow(&self, ip: IpAddr, cost: f64) -> bool {
        let now = Instant::now();
        let mut g = self.buckets.lock().unwrap();
        if g.len() > MAX_TRACKED_IPS {
            g.retain(|_, (_, last)| now.duration_since(*last).as_secs() < 60);
        }
        let (tokens, last) = g.entry(ip).or_insert((self.burst, now));
        let elapsed = now.duration_since(*last).as_secs_f64();
        *tokens = (*tokens + elapsed * self.refill_per_sec).min(self.burst);
        *last = now;
        if *tokens >= cost {
            *tokens -= cost;
            true
        } else {
            false
        }
    }
}

#[derive(Clone)]
pub(crate) struct ApiState {
    pub db: Arc<Mutex<ExplorerDb>>,
    pub status: Arc<Mutex<UpstreamStatusCache>>,
    pub upstream: UpstreamRpcClient,
    pub source_cache: SourceLruCache,
    pub faucet: DevnetFaucet,
    pub rate_limiter: ApiRateLimiter,
    pub cors_allow_origin: String,
}

pub(crate) fn build_router(state: ApiState) -> Router {
    let cors_origin = state.cors_allow_origin.clone();
    Router::new()
        .route("/api/v1/health", get(handle_health))
        .route("/api/v1/status", get(handle_status))
        .route("/api/v1/blocks", get(handle_list_blocks))
        .route("/api/v1/blocks/{height}", get(handle_get_block))
        .route("/api/v1/txs", get(handle_list_txs))
        .route("/api/v1/tx/{tx_cid}", get(handle_get_tx))
        .route("/api/v1/goals", get(handle_list_goals))
        .route("/api/v1/goals/{*goal_id}", get(handle_get_goal))
        .route("/api/v1/stubs", get(handle_list_stubs))
        .route("/api/v1/stubs/{key}", get(handle_get_stub))
        .route("/api/v1/roster", get(handle_list_roster))
        .route("/api/v1/account/{wallet_id}", get(handle_get_account))
        .route("/api/v1/source/{tx_cid}", get(handle_get_source_default))
        .route(
            "/api/v1/source/{tx_cid}/{blob_index}",
            get(handle_get_source_idx),
        )
        .route("/api/v1/search", get(handle_search))
        .route("/api/v1/metrics/fees", get(handle_fee_series))
        .route("/api/v1/faucet", post(handle_faucet))
        .with_state(state)
        .layer(middleware::from_fn(move |req, next| {
            cors_middleware(cors_origin.clone(), req, next)
        }))
}

async fn cors_middleware(
    allow_origin: String,
    req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let is_preflight = req.method() == Method::OPTIONS;
    let mut resp = if is_preflight {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(req).await
    };
    let headers = resp.headers_mut();
    if let Ok(origin_val) = HeaderValue::from_str(&allow_origin) {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin_val);
    }
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Content-Type, Accept"),
    );
    headers.insert(
        header::ACCESS_CONTROL_MAX_AGE,
        HeaderValue::from_static("86400"),
    );
    resp
}

fn is_loopback_peer(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// Extract the effective client IP for per-IP rate limiting and Devnet faucet cooldowns (`I3`).
///
/// Honors `CF-Connecting-IP` (preferred if valid IP) or the rightmost valid IP in
/// `X-Forwarded-For` ONLY when the direct TCP peer (`ConnectInfo<SocketAddr>`) is loopback.
/// For any non-loopback TCP peer, proxy headers are ALWAYS ignored to prevent IP spoofing.
pub(crate) fn extract_client_ip(peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
    let peer_ip = peer.ip();
    if !is_loopback_peer(peer_ip) {
        return peer_ip;
    }
    let mut cf_last_valid: Option<IpAddr> = None;
    for val in headers.get_all("cf-connecting-ip") {
        if let Ok(s) = val.to_str()
            && let Ok(ip) = s.trim().parse::<IpAddr>()
        {
            cf_last_valid = Some(ip);
        }
    }
    if let Some(ip) = cf_last_valid {
        return ip;
    }
    let mut xff_last_valid: Option<IpAddr> = None;
    for val in headers.get_all("x-forwarded-for") {
        if let Ok(s) = val.to_str() {
            for part in s.split(',') {
                if let Ok(ip) = part.trim().parse::<IpAddr>() {
                    xff_last_valid = Some(ip);
                }
            }
        }
    }
    xff_last_valid.unwrap_or(peer_ip)
}

fn check_rate_ip(state: &ApiState, client_ip: IpAddr, cost: f64) -> Option<Response> {
    if !state.rate_limiter.allow(client_ip, cost) {
        return Some(err_json(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded"));
    }
    None
}

fn check_rate(
    state: &ApiState,
    peer: SocketAddr,
    headers: &HeaderMap,
    cost: f64,
) -> Option<Response> {
    check_rate_ip(state, extract_client_ip(peer, headers), cost)
}

fn err_json(code: StatusCode, msg: impl Into<String>) -> Response {
    with_cache_control(
        (
            code,
            axum::Json(json!({ "ok": false, "error": msg.into() })),
        )
            .into_response(),
        CACHE_NO_STORE,
    )
}

async fn handle_health(State(state): State<ApiState>) -> Response {
    let synced_height = state.db.lock().unwrap().synced_height().unwrap_or(0);
    let st = state.status.lock().unwrap().clone();
    let lag = st.upstream_height.saturating_sub(synced_height);
    let ok = st.reachable && !st.chain_halted;
    let code = if ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    with_cache_control(
        (
            code,
            axum::Json(json!({
                "ok": ok,
                "service": "lemmascan",
                "version": env!("CARGO_PKG_VERSION"),
                "upstream_reachable": st.reachable,
                "chain_halted": st.chain_halted,
                "network": st.network,
                "synced_height": synced_height.to_string(),
                "upstream_height": st.upstream_height.to_string(),
                "lag_blocks": lag.to_string(),
                "last_error": st.last_error,
            })),
        )
            .into_response(),
        CACHE_NO_STORE,
    )
}

async fn handle_status(
    State(state): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Some(r) = check_rate(&state, peer, &headers, 1.0) {
        return r;
    }
    let (synced_height, latest_header_hash, counts) = {
        let db = state.db.lock().unwrap();
        let sh = db.synced_height().unwrap_or(0);
        let lh = db.get_meta("latest_header_hash").ok().flatten();
        let c = db.query_summary_counts().unwrap_or_else(|_| json!({}));
        (sh, lh, c)
    };
    let st = state.status.lock().unwrap().clone();
    let faucet_active = state.faucet.is_enabled() && st.network.as_deref() == Some("devnet");
    json_cached(
        json!({
            "service": "lemmascan",
            "version": env!("CARGO_PKG_VERSION"),
            "network": st.network,
            "genesis_hash": st.genesis_hash,
            "upstream_reachable": st.reachable,
            "upstream_is_archive": st.is_archive,
            "chain_halted": st.chain_halted,
            "synced_height": synced_height.to_string(),
            "upstream_height": st.upstream_height.to_string(),
            "lag_blocks": st.upstream_height.saturating_sub(synced_height).to_string(),
            "latest_header_hash": latest_header_hash,
            "connected_peers": st.connected_peers,
            "active_roster_count": st.active_roster_count,
            "active_archive_count": st.active_archive_count,
            "base_rate_lemma": st.base_rate_lemma,
            "ema_base_rate_lemma": st.ema_base_rate_lemma,
            "transfer_fee_lemma": st.transfer_fee_lemma,
            "faucet_enabled": faucet_active,
            "counts": counts,
            "source_cache": state.source_cache.stats(),
            "last_sync_ok_unix": st.last_sync_ok_unix.to_string(),
        }),
        CACHE_FEED_SHORT,
    )
}

#[derive(Deserialize)]
struct BlocksQuery {
    limit: Option<usize>,
    before_height: Option<u64>,
}

async fn handle_list_blocks(
    State(state): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<BlocksQuery>,
) -> Response {
    if let Some(r) = check_rate(&state, peer, &headers, 1.0) {
        return r;
    }
    let limit = q.limit.unwrap_or(20).clamp(1, MAX_PAGE_LIMIT);
    let res = state.db.lock().unwrap().list_blocks(limit, q.before_height);
    match res {
        Ok(blocks) => json_cached(json!({ "blocks": blocks, "limit": limit }), CACHE_FEED_SHORT),
        Err(e) => err_json(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn handle_get_block(
    State(state): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(height): AxumPath<u64>,
) -> Response {
    if let Some(r) = check_rate(&state, peer, &headers, 1.0) {
        return r;
    }
    match state.db.lock().unwrap().get_block(height) {
        Ok(Some(b)) => json_cached(b, CACHE_BLOCK_DETAIL),
        Ok(None) => err_json(StatusCode::NOT_FOUND, format!("block {height} not found")),
        Err(e) => err_json(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

#[derive(Deserialize)]
struct TxsQuery {
    limit: Option<usize>,
    offset: Option<usize>,
    kind: Option<u8>,
    sender: Option<String>,
    include_summary: Option<bool>,
}

async fn handle_list_txs(
    State(state): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<TxsQuery>,
) -> Response {
    if let Some(r) = check_rate(&state, peer, &headers, 1.0) {
        return r;
    }
    let limit = q.limit.unwrap_or(20).clamp(1, MAX_PAGE_LIMIT);
    let offset = q.offset.unwrap_or(0).min(100_000);
    let include_summary = q.include_summary.unwrap_or(false);
    let res = state.db.lock().unwrap().list_txs(
        limit,
        offset,
        q.kind,
        q.sender.as_deref(),
        include_summary,
    );
    match res {
        Ok(txs) => json_cached(
            json!({ "txs": txs, "limit": limit, "offset": offset }),
            CACHE_FEED_SHORT,
        ),
        Err(e) => err_json(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn handle_get_tx(
    State(state): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(tx_cid): AxumPath<String>,
) -> Response {
    if let Some(r) = check_rate(&state, peer, &headers, 1.0) {
        return r;
    }
    if let Err(e) = parse_hash32_str(&tx_cid, "tx_cid") {
        return err_json(StatusCode::BAD_REQUEST, e);
    }
    let lower = tx_cid.to_ascii_lowercase();
    let indexed = match state.db.lock().unwrap().get_tx(&lower) {
        Ok(v) => v,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let mut live = state
        .upstream
        .call("lmr_getTx", json!({ "tx_cid": lower }))
        .await
        .ok();
    if indexed.is_none() && live.is_none() {
        return err_json(StatusCode::NOT_FOUND, format!("tx {tx_cid} not found"));
    }
    // Avoid sending the multi-KB PQ signature bundle twice when `indexed.summary` already carries it.
    if indexed.is_some()
        && let Some(serde_json::Value::Object(obj)) = live.as_mut()
    {
        obj.remove("execution_record_opt");
    }
    json_cached(
        json!({
            "tx_cid": lower,
            "indexed": indexed,
            "live": live,
        }),
        CACHE_TX_DETAIL,
    )
}

#[derive(Deserialize)]
struct GoalsQuery {
    status: Option<String>,
    sort: Option<String>,
    q: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
    include_statement: Option<bool>,
}

async fn handle_list_goals(
    State(state): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<GoalsQuery>,
) -> Response {
    if let Some(r) = check_rate(&state, peer, &headers, 1.0) {
        return r;
    }
    let limit = q.limit.unwrap_or(25).clamp(1, MAX_PAGE_LIMIT);
    let offset = q.offset.unwrap_or(0).min(100_000);
    let status = q.status.as_deref().unwrap_or("open");
    let sort = q.sort.as_deref().unwrap_or("bounty");
    let include_statement = q.include_statement.unwrap_or(false);
    match state.db.lock().unwrap().list_goals(
        status,
        sort,
        q.q.as_deref(),
        limit,
        offset,
        include_statement,
    ) {
        Ok(goals) => json_cached(
            json!({
                "goals": goals,
                "status": status,
                "sort": sort,
                "limit": limit,
                "offset": offset,
            }),
            CACHE_LIST_MEDIUM,
        ),
        Err(e) => err_json(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn handle_get_goal(
    State(state): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(goal_id): AxumPath<String>,
) -> Response {
    if let Some(r) = check_rate(&state, peer, &headers, 1.0) {
        return r;
    }
    let gid = goal_id.trim_start_matches('/');
    let indexed = match state.db.lock().unwrap().get_goal(gid) {
        Ok(v) => v,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let mut live = state
        .upstream
        .call("lmr_getGoal", json!({ "goal_id": gid }))
        .await
        .ok();
    if indexed.is_none() && live.is_none() {
        return err_json(StatusCode::NOT_FOUND, format!("goal '{gid}' not found"));
    }
    let indexed_has_stmt = indexed
        .as_ref()
        .and_then(|v| v.get("statement_utf8"))
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.is_empty());
    if indexed_has_stmt
        && let Some(serde_json::Value::Object(obj)) = live.as_mut()
    {
        obj.remove("statement_utf8_opt");
    }
    json_cached(
        json!({
            "goal_id": gid,
            "indexed": indexed,
            "live": live,
        }),
        CACHE_DETAIL_MEDIUM,
    )
}

#[derive(Deserialize)]
struct StubsQuery {
    status: Option<String>,
    q: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
    include_stub: Option<bool>,
}

async fn handle_list_stubs(
    State(state): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<StubsQuery>,
) -> Response {
    if let Some(r) = check_rate(&state, peer, &headers, 1.0) {
        return r;
    }
    let limit = q.limit.unwrap_or(25).clamp(1, MAX_PAGE_LIMIT);
    let offset = q.offset.unwrap_or(0).min(100_000);
    let status = q.status.as_deref().unwrap_or("active");
    let include_stub = q.include_stub.unwrap_or(false);
    match state
        .db
        .lock()
        .unwrap()
        .list_stubs(status, q.q.as_deref(), limit, offset, include_stub)
    {
        Ok(stubs) => json_cached(
            json!({
                "stubs": stubs,
                "status": status,
                "limit": limit,
                "offset": offset,
            }),
            CACHE_LIST_MEDIUM,
        ),
        Err(e) => err_json(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn handle_get_stub(
    State(state): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(key): AxumPath<String>,
) -> Response {
    if let Some(r) = check_rate(&state, peer, &headers, 1.0) {
        return r;
    }
    let indexed = match state.db.lock().unwrap().get_stub(&key) {
        Ok(v) => v,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let indexed_has_stub = indexed
        .as_ref()
        .and_then(|v| v.get("stub_lean_utf8"))
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.is_empty());
    let live_params = if parse_hash32_str(&key, "tx_cid").is_ok() {
        json!({ "tx_cid": key.to_ascii_lowercase(), "include_stub": !indexed_has_stub, "include_proof": false })
    } else {
        json!({ "module_name": key, "include_stub": !indexed_has_stub, "include_proof": false })
    };
    let live = state.upstream.call("lmr_getStub", live_params).await.ok();
    if indexed.is_none() && live.is_none() {
        return err_json(StatusCode::NOT_FOUND, format!("stub '{key}' not found"));
    }
    json_cached(
        json!({
            "key": key,
            "indexed": indexed,
            "live": live,
        }),
        CACHE_DETAIL_MEDIUM,
    )
}

#[derive(Deserialize)]
struct RosterQuery {
    archive_only: Option<bool>,
}

async fn handle_list_roster(
    State(state): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<RosterQuery>,
) -> Response {
    if let Some(r) = check_rate(&state, peer, &headers, 1.0) {
        return r;
    }
    let nodes = match state
        .db
        .lock()
        .unwrap()
        .list_roster(q.archive_only.unwrap_or(false))
    {
        Ok(nodes) => nodes,
        Err(e) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let peers_by_node = state.status.lock().unwrap().peers_by_node.clone();
    let mut version_counts: BTreeMap<String, usize> = BTreeMap::new();
    let enriched: Vec<serde_json::Value> = nodes
        .into_iter()
        .map(|mut row| {
            if let Some(obj) = row.as_object_mut() {
                let live = obj
                    .get("node_id")
                    .and_then(|v| v.as_str())
                    .and_then(|nid| peers_by_node.get(nid));
                let sw_ver = live.and_then(|p| p.software_version.clone());
                if let Some(ref v) = sw_ver {
                    *version_counts.entry(v.clone()).or_insert(0) += 1;
                }
                obj.insert("software_version".into(), json!(sw_ver));
                obj.insert("connected".into(), json!(live.is_some_and(|p| p.connected)));
                obj.insert(
                    "last_seen_unix_ms".into(),
                    json!(live.map(|p| p.last_seen_unix_ms.clone())),
                );
            }
            row
        })
        .collect();
    json_cached(
        json!({
            "roster": enriched,
            "version_counts": version_counts,
        }),
        CACHE_FEED_SHORT,
    )
}

async fn handle_get_account(
    State(state): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(wallet_id): AxumPath<String>,
) -> Response {
    if let Some(r) = check_rate(&state, peer, &headers, 1.0) {
        return r;
    }
    if let Err(e) = parse_hash32_str(&wallet_id, "wallet_id") {
        return err_json(StatusCode::BAD_REQUEST, e);
    }
    let lower = wallet_id.to_ascii_lowercase();
    let live = match state
        .upstream
        .call("lmr_getAccount", json!({ "wallet": lower }))
        .await
    {
        Ok(v) => v,
        Err(e) => return err_json(StatusCode::BAD_GATEWAY, e),
    };
    let recent_txs = state
        .db
        .lock()
        .unwrap()
        .list_txs(25, 0, None, Some(&lower), false)
        .unwrap_or_default();
    json_cached(
        json!({
            "wallet": lower,
            "account": live,
            "recent_txs": recent_txs,
        }),
        CACHE_ACCOUNT,
    )
}

async fn handle_get_source_default(
    State(state): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(tx_cid): AxumPath<String>,
) -> Response {
    serve_source(&state, peer, &headers, &tx_cid, 0).await
}

async fn handle_get_source_idx(
    State(state): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath((tx_cid, blob_index)): AxumPath<(String, u16)>,
) -> Response {
    serve_source(&state, peer, &headers, &tx_cid, blob_index).await
}

async fn serve_source(
    state: &ApiState,
    peer: SocketAddr,
    headers: &HeaderMap,
    tx_cid: &str,
    blob_index: u16,
) -> Response {
    // Heavier rate-limit cost for source reads to protect Archive DA node
    if let Some(r) = check_rate(state, peer, headers, 3.0) {
        return r;
    }
    if let Err(e) = parse_hash32_str(tx_cid, "tx_cid") {
        return err_json(StatusCode::BAD_REQUEST, e);
    }
    match state
        .source_cache
        .fetch_verified(&state.upstream, tx_cid, blob_index)
        .await
    {
        Ok((item, hit)) => {
            let policy = if item.evicted {
                CACHE_NO_STORE
            } else {
                CACHE_SOURCE_MAX_1H
            };
            json_cached(item.to_json(hit), policy)
        }
        Err(e) if e.contains("not found") || e.contains("-32004") => {
            err_json(StatusCode::NOT_FOUND, e)
        }
        Err(e) => err_json(StatusCode::BAD_GATEWAY, e),
    }
}

#[derive(Deserialize)]
struct SearchQuery {
    q: Option<String>,
}

async fn handle_search(
    State(state): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<SearchQuery>,
) -> Response {
    if let Some(r) = check_rate(&state, peer, &headers, 2.0) {
        return r;
    }
    let term = q.q.unwrap_or_default();
    if term.len() > 256 {
        return err_json(StatusCode::BAD_REQUEST, "search query too long (max 256)");
    }
    match state.db.lock().unwrap().unified_search(&term) {
        Ok(res) => json_cached(res, CACHE_SEARCH),
        Err(e) => err_json(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

#[derive(Deserialize)]
struct FeesQuery {
    limit: Option<usize>,
}

async fn handle_fee_series(
    State(state): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<FeesQuery>,
) -> Response {
    if let Some(r) = check_rate(&state, peer, &headers, 1.0) {
        return r;
    }
    let limit = q.limit.unwrap_or(64).clamp(1, 256);
    match state.db.lock().unwrap().fee_series(limit) {
        Ok(series) => json_cached(json!({ "series": series }), CACHE_LIST_MEDIUM),
        Err(e) => err_json(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

#[derive(Deserialize)]
struct FaucetRequest {
    wallet_id: String,
}

async fn handle_faucet(
    State(state): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<FaucetRequest>,
) -> Response {
    let client_ip = extract_client_ip(peer, &headers);
    if let Some(r) = check_rate_ip(&state, client_ip, 5.0) {
        return r;
    }
    match state
        .faucet
        .request_airdrop(&state.upstream, client_ip, &req.wallet_id)
        .await
    {
        Ok(val) => with_cache_control((StatusCode::OK, axum::Json(val)).into_response(), CACHE_NO_STORE),
        Err((code, msg)) => {
            let status = StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            err_json(status, msg)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::header::HeaderName;

    #[test]
    fn extract_client_ip_honors_loopback_proxy_headers_and_ignores_non_loopback_spoofing() {
        let cf_hdr = HeaderName::from_static("cf-connecting-ip");
        let xff_hdr = HeaderName::from_static("x-forwarded-for");

        let loopback_v4: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let loopback_v6: SocketAddr = "[::1]:50000".parse().unwrap();
        let loopback_v4_mapped: SocketAddr = "[::ffff:127.0.0.1]:50000".parse().unwrap();
        let remote_v4: SocketAddr = "198.51.100.9:44444".parse().unwrap();
        let remote_v6: SocketAddr = "[2001:db8::99]:44444".parse().unwrap();

        // 1. Loopback peer: CF-Connecting-IP preferred over X-Forwarded-For when valid
        let mut h = HeaderMap::new();
        h.insert(cf_hdr.clone(), HeaderValue::from_static("203.0.113.10"));
        h.insert(
            xff_hdr.clone(),
            HeaderValue::from_static("198.51.100.1, 198.51.100.2"),
        );
        assert_eq!(
            extract_client_ip(loopback_v4, &h),
            "203.0.113.10".parse::<IpAddr>().unwrap()
        );

        // 2. Loopback peer: invalid CF-Connecting-IP falls back to rightmost valid X-Forwarded-For
        let mut h_bad_cf = HeaderMap::new();
        h_bad_cf.insert(cf_hdr.clone(), HeaderValue::from_static("not-an-ip"));
        h_bad_cf.insert(
            xff_hdr.clone(),
            HeaderValue::from_static("10.0.0.1, 198.51.100.22, bogus"),
        );
        assert_eq!(
            extract_client_ip(loopback_v4, &h_bad_cf),
            "198.51.100.22".parse::<IpAddr>().unwrap()
        );

        // 3. Loopback IPv6 peer with multiple X-Forwarded-For header lines -> picks rightmost valid IP
        let mut h_multi_xff = HeaderMap::new();
        h_multi_xff.append(
            xff_hdr.clone(),
            HeaderValue::from_static("1.2.3.4, 5.6.7.8"),
        );
        h_multi_xff.append(
            xff_hdr.clone(),
            HeaderValue::from_static("203.0.113.77, invalid"),
        );
        assert_eq!(
            extract_client_ip(loopback_v6, &h_multi_xff),
            "203.0.113.77".parse::<IpAddr>().unwrap()
        );

        // 4. Loopback IPv4-mapped IPv6 peer honors IPv6 CF-Connecting-IP
        let mut h_v6 = HeaderMap::new();
        h_v6.insert(
            cf_hdr.clone(),
            HeaderValue::from_static("2001:db8:abcd:1234::7"),
        );
        assert_eq!(
            extract_client_ip(loopback_v4_mapped, &h_v6),
            "2001:db8:abcd:1234::7".parse::<IpAddr>().unwrap()
        );

        // 5. Loopback peer with no proxy headers falls back to peer.ip()
        assert_eq!(
            extract_client_ip(loopback_v4, &HeaderMap::new()),
            loopback_v4.ip()
        );

        // 6. Non-loopback IPv4 peer MUST IGNORE spoofed CF-Connecting-IP & X-Forwarded-For!
        assert_eq!(extract_client_ip(remote_v4, &h), remote_v4.ip());
        assert_eq!(extract_client_ip(remote_v4, &h_multi_xff), remote_v4.ip());

        // 7. Non-loopback IPv6 peer MUST IGNORE spoofed CF-Connecting-IP & X-Forwarded-For!
        assert_eq!(extract_client_ip(remote_v6, &h), remote_v6.ip());
        assert_eq!(extract_client_ip(remote_v6, &h_multi_xff), remote_v6.ip());
    }
}
