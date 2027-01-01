//! Hardened HTTP Checkpoint Snapshot Downloader & Pre-Startup Atomic Bootstrap (`SPEC-03 §4.1`, `SPEC-05 §2.1`).
//!
//! Security invariants enforced fail-closed:
//! - Transport guard (`I11` / `Audit #33`): `Mainnet | Testnet` strictly require `https://`;
//!   `Devnet` allows `https://` or plaintext `http://` ONLY for local loopback (`127.0.0.1`,
//!   `localhost`, `[::1]`).
//! - Redirects are strictly refused (`Policy::none()`), response bodies are stream-capped BEFORE
//!   buffering (`P3C-07`), and loopback URLs bypass ambient `HTTP(S)_PROXY` (`Audit #33`).
//! - Every downloaded manifest MUST match `--trusted-checkpoint <height>:<manifest_sha256>`,
//!   `network`, and `genesis_hash` BEFORE a single chunk is downloaded.
//! - Every chunk MUST match exact byte boundary length and `SHA256(chunk_i) == chunk_hashes[i]`
//!   immediately upon download.
//! - Before writing SQLite, `import_checkpoint_snapshot_with_floor` recomputes all 4 JMT roots,
//!   verifies the full `certified_lookback_window` (`BlockHeader` + `FinalityCert` Q(W) signatures
//!   + historical roster roots), and enforces monotonic `max(latest_height, wal.max_signed_height)`.
//! - Never falls back silently to `--sync-mode full` on failure.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::{Duration, Instant};

use futures_util::stream::{self, StreamExt};
use lemmarium_common::rpc_codec::{parse_state_snapshot_manifest, parse_stub_bundle_manifest};
use lemmarium_crypto::{Hash32, NodeId, sha256};
use lemmarium_protocol::bundles::{StubBundlePayload, verify_stub_bundle};
use lemmarium_protocol::executor::{BlockHistoryView, LipRegistry};
use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, ProtocolParams};
use lemmarium_protocol::snapshot::{MAX_SNAPSHOT_CHUNK_BYTES, StateSnapshotManifest};
use lemmarium_protocol::types::Network;
use serde_json::{Value, json};

use crate::archive::{ArchiveDaStore, DEFAULT_HOT_CACHE_MAX_BYTES};
use crate::bundles::{decompress_bundle_zstd, import_stub_bundle};
use crate::snapshot::import_checkpoint_snapshot_with_floor;
use crate::storage::SqliteChainStore;
use crate::wal::{ConsensusWal, WalContext};

const HTTP_CONNECT_TIMEOUT_SECS: u64 = 15;
const HTTP_MANIFEST_TIMEOUT_SECS: u64 = 30;
const HTTP_CHUNK_TIMEOUT_SECS: u64 = 90;
const MAX_MANIFEST_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_CHECKPOINT_PAYLOAD_BYTES: u64 = 256 * 1024 * 1024;
const MAX_STUB_BUNDLE_PAYLOAD_BYTES: u64 = 64 * 1024 * 1024;
const CHUNK_DOWNLOAD_CONCURRENCY: usize = 4;
const CHUNK_MAX_RETRIES: usize = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckpointBootstrapOutcome {
    /// Local SQLite DB is already at or past the trusted checkpoint height; skipped remote fetch.
    AlreadyAtOrPast { local_height: u64 },
    /// Successfully downloaded, cryptographically verified, and atomically imported snapshot.
    Imported {
        height: u64,
        source_url: String,
        payload_bytes: u64,
        chunks: usize,
        stubs_imported: usize,
        elapsed_ms: u64,
    },
}

fn is_loopback_parsed_url(parsed: &reqwest::Url) -> bool {
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        return v4.is_loopback();
    }
    if let Some(v6_str) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return v6_str.parse::<Ipv6Addr>().is_ok_and(|v6| {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        });
    }
    let trimmed_root_dot = host.strip_suffix('.').unwrap_or(host);
    trimmed_root_dot.eq_ignore_ascii_case("localhost")
}

/// Validate a checkpoint RPC base URL against network transport security policy (`I11`, `Audit #33`):
/// - Production networks (`Mainnet | Testnet`) strictly require `https://`.
/// - `Devnet` allows `https://` anywhere and plaintext `http://` ONLY for local loopback
///   (`127.0.0.0/8`, `[::1]`, `localhost`).
/// - Rejects embedded userinfo (`user:pass@host`), query strings, and fragments.
pub fn validate_checkpoint_base_url(base_url: &str, network: Network) -> Result<String, String> {
    let trimmed = base_url.trim().trim_end_matches('/');
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|e| format!("invalid checkpoint URL '{base_url}': {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!(
            "SECURITY VIOLATION: checkpoint URL '{base_url}' must not contain userinfo credentials"
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(format!(
            "invalid checkpoint URL '{base_url}': must not contain query or fragment"
        ));
    }
    if parsed.host_str().is_none() {
        return Err(format!("invalid checkpoint URL '{base_url}': missing host"));
    }
    match parsed.scheme() {
        "https" => Ok(trimmed.to_string()),
        "http" => {
            if network.is_production() {
                return Err(format!(
                    "SECURITY VIOLATION: plaintext http:// checkpoint URL '{base_url}' is forbidden on {network:?}; use https://"
                ));
            }
            if !is_loopback_parsed_url(&parsed) {
                return Err(format!(
                    "SECURITY VIOLATION: plaintext http:// checkpoint URL '{base_url}' is only permitted for loopback Devnet testing (127.0.0.1 / localhost / [::1]); use https://"
                ));
            }
            Ok(trimmed.to_string())
        }
        other => Err(format!(
            "invalid checkpoint URL '{base_url}': unsupported scheme '{other}' (expected https://)"
        )),
    }
}

fn build_checkpoint_http_client(base_url: &str, timeout_secs: u64) -> Result<reqwest::Client, String> {
    let parsed = reqwest::Url::parse(base_url)
        .map_err(|e| format!("invalid checkpoint URL '{base_url}': {e}"))?;
    let mut builder = reqwest::Client::builder()
        .user_agent("lemmarium-node/1.0")
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(HTTP_CONNECT_TIMEOUT_SECS))
        .timeout(Duration::from_secs(timeout_secs));
    if is_loopback_parsed_url(&parsed) {
        builder = builder.no_proxy();
    }
    builder
        .build()
        .map_err(|e| format!("failed to build hardened HTTP client: {e}"))
}

async fn read_bounded_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, String> {
    if let Some(cl) = resp.content_length()
        && cl > max_bytes as u64
    {
        return Err(format!(
            "{label} Content-Length {cl} exceeds hard cap of {max_bytes} bytes"
        ));
    }
    let init_cap = resp
        .content_length()
        .map_or(0, |n| (n as usize).min(max_bytes).min(64 * 1024));
    let mut buf = Vec::with_capacity(init_cap);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("{label} read body failed: {e}"))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!(
                "{label} response body exceeds hard cap of {max_bytes} bytes"
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn post_rpc_manifest(
    client: &reqwest::Client,
    base_url: &str,
    kind: &str,
    height: u64,
) -> Result<Value, String> {
    let url = format!("{base_url}/");
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "lmr_getBundleManifest",
        "params": {
            "kind": kind,
            "height": height.to_string(),
        }
    });
    let resp = client
        .post(&url)
        .header("content-type", "application/json")
        .body(req.to_string())
        .send()
        .await
        .map_err(|e| format!("POST {url} lmr_getBundleManifest({kind}, {height}) failed: {e}"))?;
    let status = resp.status();
    if status.is_redirection() {
        return Err(format!(
            "SECURITY VIOLATION: POST {url} refused HTTP redirect ({status})"
        ));
    }
    let bytes = read_bounded_body(
        resp,
        MAX_MANIFEST_RESPONSE_BYTES,
        &format!("lmr_getBundleManifest({kind}, {height})"),
    )
    .await?;
    let text = String::from_utf8(bytes)
        .map_err(|e| format!("lmr_getBundleManifest({kind}, {height}) non-UTF8 response: {e}"))?;
    if !status.is_success() {
        return Err(format!(
            "lmr_getBundleManifest({kind}, {height}) HTTP {status}: {text}"
        ));
    }
    let body: Value = serde_json::from_str(&text)
        .map_err(|e| format!("lmr_getBundleManifest({kind}, {height}) invalid JSON: {e}"))?;
    if let Some(err) = body.get("error") {
        let code = err.get("code").and_then(Value::as_i64).unwrap_or(0);
        let msg = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unknown error");
        let ecode = err
            .get("data")
            .and_then(|d| d.get("error_code"))
            .and_then(Value::as_str)
            .unwrap_or("ERROR");
        return Err(format!(
            "lmr_getBundleManifest({kind}, {height}) RPC error [{code} {ecode}]: {msg}"
        ));
    }
    body.get("result")
        .cloned()
        .ok_or_else(|| format!("lmr_getBundleManifest({kind}, {height}) missing 'result' field"))
}

fn expected_chunk_len(
    chunk_size_bytes: u32,
    total_payload_bytes: u64,
    total_chunks: usize,
    index: usize,
) -> Result<usize, String> {
    if chunk_size_bytes == 0 || chunk_size_bytes > MAX_SNAPSHOT_CHUNK_BYTES {
        return Err(format!("invalid chunk_size_bytes {chunk_size_bytes}"));
    }
    if total_chunks == 0 || index >= total_chunks {
        return Err(format!("chunk index {index} out of range (len={total_chunks})"));
    }
    let cs = chunk_size_bytes as u64;
    let expected_chunks = total_payload_bytes.div_ceil(cs);
    if expected_chunks != total_chunks as u64 {
        return Err(format!(
            "manifest chunk count {total_chunks} mismatches ceil({total_payload_bytes}/{cs})={expected_chunks}"
        ));
    }
    let len_u64 = if index + 1 < total_chunks {
        cs
    } else {
        total_payload_bytes - (index as u64) * cs
    };
    if len_u64 == 0 || len_u64 > cs {
        return Err(format!("computed invalid length {len_u64} for chunk {index}"));
    }
    Ok(len_u64 as usize)
}

async fn download_and_verify_single_chunk(
    client: &reqwest::Client,
    base_url: &str,
    kind: &str,
    height: u64,
    index: usize,
    expected_len: usize,
    expected_hash: Hash32,
) -> Result<Vec<u8>, String> {
    let url = format!("{base_url}/bundles/{kind}/{height}/chunk/{index}");
    let cap = expected_len.min(MAX_SNAPSHOT_CHUNK_BYTES as usize);
    let mut last_err = String::new();
    for attempt in 0..CHUNK_MAX_RETRIES {
        match client.get(&url).send().await {
            Ok(resp) => {
                let status = resp.status();
                if status.is_redirection() {
                    return Err(format!(
                        "SECURITY VIOLATION: GET {url} refused HTTP redirect ({status})"
                    ));
                }
                if !status.is_success() {
                    last_err = format!("GET {url} returned HTTP {status}");
                    if status.is_client_error() {
                        // Do not spin retrying 404/400/403
                        return Err(last_err);
                    }
                } else {
                    match read_bounded_body(
                        resp,
                        cap,
                        &format!("GET /bundles/{kind}/{height}/chunk/{index}"),
                    )
                    .await
                    {
                        Ok(bytes) => {
                            if bytes.len() != expected_len {
                                return Err(format!(
                                    "SECURITY VIOLATION: chunk {kind}/{height}/{index} length {} != expected {expected_len}",
                                    bytes.len()
                                ));
                            }
                            let actual_hash = sha256(&bytes);
                            if actual_hash != expected_hash {
                                return Err(format!(
                                    "SECURITY VIOLATION: chunk {kind}/{height}/{index} SHA-256 {} != manifest {}",
                                    hex::encode(actual_hash),
                                    hex::encode(expected_hash)
                                ));
                            }
                            return Ok(bytes);
                        }
                        Err(e) => {
                            last_err = e;
                        }
                    }
                }
            }
            Err(e) => {
                last_err = format!("GET {url} transport error: {e}");
            }
        }
        if attempt + 1 < CHUNK_MAX_RETRIES {
            tokio::time::sleep(Duration::from_millis(250 * (attempt as u64 + 1))).await;
        }
    }
    Err(last_err)
}

async fn download_and_verify_chunks(
    base_url: &str,
    kind: &str,
    height: u64,
    chunk_size_bytes: u32,
    total_payload_bytes: u64,
    chunk_hashes: &[Hash32],
    max_total_bytes: u64,
) -> Result<Vec<Vec<u8>>, String> {
    if total_payload_bytes == 0 || total_payload_bytes > max_total_bytes {
        return Err(format!(
            "SECURITY VIOLATION: bundle {kind}/{height} total_payload_bytes={total_payload_bytes} outside 1..={max_total_bytes}"
        ));
    }
    let total_chunks = chunk_hashes.len();
    let mut specs = Vec::with_capacity(total_chunks);
    for (idx, &hash) in chunk_hashes.iter().enumerate() {
        let len = expected_chunk_len(chunk_size_bytes, total_payload_bytes, total_chunks, idx)?;
        specs.push((idx, len, hash));
    }

    let client = build_checkpoint_http_client(base_url, HTTP_CHUNK_TIMEOUT_SECS)?;
    let mut results: Vec<Option<Vec<u8>>> = vec![None; total_chunks];
    let mut stream = stream::iter(specs.into_iter().map(|(idx, len, hash)| {
        let client = client.clone();
        let base = base_url.to_string();
        let kind_s = kind.to_string();
        async move {
            let bytes =
                download_and_verify_single_chunk(&client, &base, &kind_s, height, idx, len, hash)
                    .await?;
            Ok::<(usize, Vec<u8>), String>((idx, bytes))
        }
    }))
    .buffer_unordered(CHUNK_DOWNLOAD_CONCURRENCY);

    while let Some(res) = stream.next().await {
        let (idx, bytes) = res?;
        results[idx] = Some(bytes);
    }

    results
        .into_iter()
        .enumerate()
        .map(|(i, opt)| opt.ok_or_else(|| format!("missing downloaded chunk {i}")))
        .collect()
}

/// Download and verify `StateSnapshotManifest` + all raw chunks from a single HTTP RPC base URL.
pub async fn fetch_verified_state_snapshot(
    base_url: &str,
    network: Network,
    genesis_hash: &Hash32,
    cp_height: u64,
    expected_manifest_sha256: &Hash32,
) -> Result<(StateSnapshotManifest, Vec<Vec<u8>>), String> {
    let base = validate_checkpoint_base_url(base_url, network)?;
    let manifest_client = build_checkpoint_http_client(&base, HTTP_MANIFEST_TIMEOUT_SECS)?;
    let mval = post_rpc_manifest(&manifest_client, &base, "state", cp_height).await?;
    let manifest = parse_state_snapshot_manifest(&mval)?;

    if manifest.height != cp_height {
        return Err(format!(
            "SECURITY VIOLATION: StateSnapshotManifest height {} != --trusted-checkpoint height {cp_height}",
            manifest.height
        ));
    }
    if manifest.network != network {
        return Err(format!(
            "SECURITY VIOLATION: StateSnapshotManifest network {:?} != configured {:?}",
            manifest.network, network
        ));
    }
    if &manifest.genesis_hash != genesis_hash {
        return Err(format!(
            "SECURITY VIOLATION: StateSnapshotManifest genesis_hash {} != local {}",
            hex::encode(manifest.genesis_hash),
            hex::encode(genesis_hash)
        ));
    }
    let actual_sha = manifest.manifest_sha256();
    if &actual_sha != expected_manifest_sha256 {
        return Err(format!(
            "SECURITY VIOLATION: StateSnapshotManifest SHA-256 {} != --trusted-checkpoint {}",
            hex::encode(actual_sha),
            hex::encode(expected_manifest_sha256)
        ));
    }

    let chunks = download_and_verify_chunks(
        &base,
        "state",
        cp_height,
        manifest.chunk_size_bytes,
        manifest.total_payload_bytes,
        &manifest.chunk_hashes,
        MAX_CHECKPOINT_PAYLOAD_BYTES,
    )
    .await?;

    Ok((manifest, chunks))
}

async fn fetch_verified_stub_bundle_at_checkpoint(
    base_url: &str,
    network: Network,
    genesis_hash: &Hash32,
    manifest: &StateSnapshotManifest,
) -> Result<StubBundlePayload, String> {
    let base = validate_checkpoint_base_url(base_url, network)?;
    let manifest_client = build_checkpoint_http_client(&base, HTTP_MANIFEST_TIMEOUT_SECS)?;
    let mval = post_rpc_manifest(&manifest_client, &base, "stubs", manifest.height).await?;
    let stub_man = parse_stub_bundle_manifest(&mval)?;
    if stub_man.height != manifest.height
        || stub_man.block_header_hash != manifest.block_header_hash
        || stub_man.stubs_merkle_root != manifest.state_roots[1]
    {
        return Err(format!(
            "StubBundleManifest at height {} does not match verified StateSnapshot anchor",
            stub_man.height
        ));
    }
    let chunks = download_and_verify_chunks(
        &base,
        "stubs",
        manifest.height,
        stub_man.chunk_size_bytes,
        stub_man.total_payload_bytes,
        &stub_man.chunk_hashes,
        MAX_STUB_BUNDLE_PAYLOAD_BYTES,
    )
    .await?;
    verify_stub_bundle(
        &stub_man,
        network,
        genesis_hash,
        manifest.height,
        &manifest.block_header_hash,
        &manifest.state_roots[1],
        &chunks,
        |raw| decompress_bundle_zstd(raw, MAX_STUB_BUNDLE_PAYLOAD_BYTES as usize),
    )
    .map_err(|e| format!("StubBundle zero-trust verification failed: {e}"))
}

/// Pre-startup checkpoint snapshot bootstrap executed while holding `DataDirLock`, strictly BEFORE
/// opening P2P QUIC sockets (`SPEC-03 §4.1`, `#06`, `#15`, `#16`).
///
/// - If local SQLite is already at `>= cp_height`, skips network I/O cleanly (restart-idempotent).
/// - Fails closed if local WAL has signed above `cp_height` or if every candidate URL fails.
/// - Atomically commits the verified snapshot into `state.sqlite`, seeds verified active case
///   evidence into `ArchiveDaStore`, best-effort imports the zero-trust verified `StubBundle` at
///   `cp_height`, and reconciles any existing `consensus.wal` through `cp_height`.
#[allow(clippy::too_many_arguments)]
pub async fn bootstrap_checkpoint_into_data_dir(
    data_dir: &Path,
    genesis: &GenesisConfig,
    genesis_goals: &[GenesisGoalEntry],
    params: &ProtocolParams,
    node_id: NodeId,
    hot_cache_bytes: Option<usize>,
    cp_height: u64,
    cp_manifest_sha256: Hash32,
    candidate_urls: &[String],
) -> Result<CheckpointBootstrapOutcome, String> {
    if candidate_urls.is_empty() {
        return Err(
            "--sync-mode checkpoint has no snapshot RPC URL configured: pass --checkpoint-url <URL> \
             or set `default_rpc_urls` in `<home>/config/bootstrap.toml`"
                .into(),
        );
    }
    let validated_urls: Vec<String> = candidate_urls
        .iter()
        .map(|u| validate_checkpoint_base_url(u, genesis.network))
        .collect::<Result<Vec<_>, _>>()?;

    let genesis_hash = genesis.genesis_hash();
    let db_path = data_dir.join("state.sqlite");
    let wal_path = data_dir.join("consensus.wal");

    let mut store = SqliteChainStore::open(
        &db_path,
        genesis,
        genesis_goals,
        params.clone(),
        LipRegistry::new(),
    )
    .map_err(|e| format!("checkpoint bootstrap failed to open SQLite store: {e}"))?;
    let cache_bytes = hot_cache_bytes.unwrap_or(DEFAULT_HOT_CACHE_MAX_BYTES);
    store
        .set_hot_storage_policy(false, cache_bytes)
        .map_err(|e| format!("checkpoint bootstrap failed to set hot storage policy: {e}"))?;

    let h_db = store.latest_height();
    if h_db >= cp_height {
        return Ok(CheckpointBootstrapOutcome::AlreadyAtOrPast {
            local_height: h_db,
        });
    }

    // Open any existing WAL strictly before downloading so a monotonic floor violation fails
    // immediately without wasting bandwidth (`#15`).
    let mut existing_wal = if wal_path.is_file() {
        let pre_ctx = store.active_chain_hash(h_db + 1);
        let wal = ConsensusWal::open_and_recover_bound(
            &wal_path,
            h_db,
            WalContext {
                network: genesis.network,
                genesis_hash,
                chain_context_hash: pre_ctx,
                node_id,
            },
        )
        .map_err(|e| format!("checkpoint bootstrap failed to open existing WAL: {e}"))?;
        let wal_max = wal.max_signed_height();
        if cp_height < wal_max {
            return Err(format!(
                "SECURITY VIOLATION: trusted checkpoint height {cp_height} < local WAL max_signed_height {wal_max}; refusing rollback"
            ));
        }
        Some(wal)
    } else {
        None
    };
    let min_floor = h_db.max(existing_wal.as_ref().map_or(0, ConsensusWal::max_signed_height));

    let started = Instant::now();
    let mut fetched: Option<(String, StateSnapshotManifest, Vec<Vec<u8>>)> = None;
    let mut errors: Vec<String> = Vec::new();
    for url in &validated_urls {
        eprintln!(
            "[lemmarium-node][checkpoint] Fetching state snapshot height={cp_height} sha256={} from {url}...",
            hex::encode(cp_manifest_sha256)
        );
        match fetch_verified_state_snapshot(
            url,
            genesis.network,
            &genesis_hash,
            cp_height,
            &cp_manifest_sha256,
        )
        .await
        {
            Ok((manifest, chunks)) => {
                fetched = Some((url.clone(), manifest, chunks));
                break;
            }
            Err(e) => {
                eprintln!("[WARN][lemmarium-node][checkpoint] source {url} failed: {e}");
                errors.push(format!("{url}: {e}"));
            }
        }
    }

    let Some((source_url, manifest, chunks)) = fetched else {
        return Err(format!(
            "checkpoint bootstrap failed across all {} configured source(s) (refusing fallback to full sync): {}",
            validated_urls.len(),
            errors.join(" | ")
        ));
    };

    let mut archive = ArchiveDaStore::open(data_dir, false, cache_bytes)
        .map_err(|e| format!("checkpoint bootstrap failed to open ArchiveDaStore: {e}"))?;

    import_checkpoint_snapshot_with_floor(
        &mut store,
        Some(&mut archive),
        &manifest,
        &cp_manifest_sha256,
        &chunks,
        min_floor,
    )
    .map_err(|e| format!("checkpoint snapshot verification/import failed: {e}"))?;

    // Best-effort zero-trust StubBundle import from the same verified source so `active_stubs`
    // is populated immediately upon entering consensus at `cp_height + 1`.
    let stubs_imported = match fetch_verified_stub_bundle_at_checkpoint(
        &source_url,
        genesis.network,
        &genesis_hash,
        &manifest,
    )
    .await
    {
        Ok(stub_payload) => match import_stub_bundle(&mut store, &stub_payload) {
            Ok(count) => count,
            Err(e) => {
                eprintln!(
                    "[WARN][lemmarium-node][checkpoint] verified StubBundle persist failed (continuing): {e}"
                );
                0
            }
        },
        Err(e) => {
            eprintln!(
                "[WARN][lemmarium-node][checkpoint] optional StubBundle at height={cp_height} unavailable from {source_url} ({e}); continuing with verified StateSnapshot"
            );
            0
        }
    };

    // Reconcile any pre-existing WAL cleanly through `cp_height` before handing off to LiveP2pNode.
    if let Some(ref mut wal) = existing_wal {
        let next_ctx = store.active_chain_hash(cp_height + 1);
        if wal
            .context()
            .is_some_and(|c| c.chain_context_hash != next_ctx)
        {
            wal.rotate_domain_for_recovery(
                WalContext {
                    network: genesis.network,
                    genesis_hash,
                    chain_context_hash: next_ctx,
                    node_id,
                },
                cp_height,
            )
            .map_err(|e| format!("checkpoint committed h={cp_height} but WAL rotation failed: {e}"))?;
        } else {
            wal.truncate_committed_through(cp_height)
                .map_err(|e| format!("checkpoint committed h={cp_height} but WAL truncate failed: {e}"))?;
        }
    }

    Ok(CheckpointBootstrapOutcome::Imported {
        height: cp_height,
        source_url,
        payload_bytes: manifest.total_payload_bytes,
        chunks: chunks.len(),
        stubs_imported,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use axum::extract::{Path as AxumPath, State};
    use axum::http::StatusCode;
    use axum::response::{IntoResponse, Redirect};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use lemmarium_common::BundleManifest;
    use lemmarium_common::rpc_codec::bundle_manifest_to_json;
    use lemmarium_crypto::{AuthKeypair, BlsSecretKey, SIG_ALG_ED25519};
    use lemmarium_protocol::cbor::CanonicalCbor;
    use lemmarium_protocol::executor::{
        BlockHistoryView, LipRegistry, apply_block, bls_seed_reveal_digest, build_candidate_block,
        compute_archive_audit_slice,
    };
    use lemmarium_protocol::merkle::merkle_root;
    use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, GenesisSeed, ProtocolParams};
    use lemmarium_protocol::types::{Block, BlockBody, FinalityCert, Network, Vote};

    use crate::bundles::{BundleConfig, BundleKind, BundleStore};
    use crate::storage::SqliteChainStore;

    use super::*;

    static FETCH_TEST_CTR: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let n = FETCH_TEST_CTR.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "lemmarium_cp_fetch_test_{tag}_{}_{}",
            std::process::id(),
            n
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn build_chain_fixture(
        blocks_to_produce: u64,
    ) -> (
        GenesisConfig,
        Vec<GenesisGoalEntry>,
        ProtocolParams,
        SqliteChainStore,
        BundleStore,
        StateSnapshotManifest,
        Hash32,
    ) {
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x41; 32]).unwrap();
        let bls = BlsSecretKey::keygen_ietf(&[0x42; 32], b"cp-fetch-test").unwrap();
        let mut params = ProtocolParams::devnet_v1();
        params.allow_single_node_bootstrap = true;
        let lips = LipRegistry::new();
        let g_entry = GenesisGoalEntry {
            goal_id: "cp/goal-0".into(),
            title: "Checkpoint Fetch Test Goal".into(),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            escrow_lemma: 1_000_000_000,
            statement_raw_bytes: b"module\n@[expose] public def GoalStatement : Prop := True\n"
                .to_vec(),
        };
        let enc = g_entry.encode_canonical();
        let groot = merkle_root(&[(b"cp/goal-0".as_slice(), enc.as_slice())]);
        let genesis = GenesisConfig {
            version: 1,
            network: Network::Devnet,
            genesis_seed: [0x11; 32],
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: [0x22; 32],
            genesis_seeds: vec![GenesisSeed {
                auth_pubkey: kp.public_key(),
                seed_pubkey: bls.public_key(),
                reward_wallet: [0x33; 32],
                is_archive: true,
            }],
            genesis_goals_merkle_root: groot,
            devnet_overrides: None,
        };
        let goals = vec![g_entry];
        let mut store =
            SqliteChainStore::open_in_memory(&genesis, &goals, params.clone(), lips.clone())
                .unwrap();
        let nid = kp.public_key().derive_node_id();
        for _ in 0..blocks_to_produce {
            let h = store.latest_height() + 1;
            let mut body = BlockBody::default();
            if h.is_multiple_of(store.params_at(h).archive_audit_interval_blocks)
                && store.archivable_list_len(h - 1) == 0
            {
                body.passed_archive_nodes =
                    compute_archive_audit_slice(&store, &store, h, &BTreeSet::new());
            }
            let prev_meta = store.block_meta(h - 1).unwrap();
            let ctx = store.active_chain_hash(h);
            let reveal = bls.sign_pop(&bls_seed_reveal_digest(
                Network::Devnet,
                &ctx,
                h,
                &prev_meta.next_block_seed,
            ));
            let empty_recs = BTreeMap::new();
            let (hdr, built_body, _) = build_candidate_block(
                &store,
                &store,
                &lips,
                h,
                nid,
                0,
                1_700_000_000 + h * 60,
                reveal,
                body,
                &empty_recs,
                false,
            )
            .unwrap();
            let apply_res =
                apply_block(&store, &store, &lips, &hdr, &built_body, &empty_recs).unwrap();
            let hh = hdr.header_hash();
            let vote = Vote {
                block_height: h,
                round: 0,
                header_hash_opt: Some(hh),
                witness_id: nid,
                sig: kp.sign_deterministic(&[0u8; 32]).unwrap(),
            };
            let sig = kp
                .sign_deterministic(&vote.precommit_digest(Network::Devnet, &ctx))
                .unwrap();
            let block = Block {
                header: hdr,
                body: built_body,
                finality_cert: FinalityCert {
                    round: 0,
                    precommits: vec![(nid, sig)],
                },
            };
            store
                .commit_block_atomic(&block, &empty_recs, &apply_res)
                .unwrap();
        }

        let mut bundles = BundleStore::new(
            None,
            BundleConfig {
                serve_snapshots: true,
                serve_catalog: true,
                bundle_interval: 360,
                chunk_size_bytes: 16 * 1024, // multi-chunk exercise!
                max_retained_checkpoints: 2,
            },
        );
        let state_man = match bundles.export_bundle(BundleKind::State, &store, None).unwrap() {
            BundleManifest::State(m) => m,
            _ => unreachable!(),
        };
        let _ = bundles.export_bundle(BundleKind::Stubs, &store, None).unwrap();
        let state_sha = state_man.manifest_sha256();
        (genesis, goals, params, store, bundles, state_man, state_sha)
    }

    struct MockBundleServer {
        bundles: Arc<BundleStore>,
        corrupt_chunk_0: bool,
        redirect_all: bool,
    }

    async fn spawn_mock_server(state: MockBundleServer) -> String {
        let shared = Arc::new(state);
        let app = Router::new()
            .route(
                "/",
                post(
                    |State(st): State<Arc<MockBundleServer>>, Json(req): Json<Value>| async move {
                        if st.redirect_all {
                            return Redirect::temporary("https://example.invalid/").into_response();
                        }
                        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                        if method != "lmr_getBundleManifest" {
                            return (StatusCode::BAD_REQUEST, "bad method").into_response();
                        }
                        let kind = req
                            .pointer("/params/kind")
                            .and_then(Value::as_str)
                            .and_then(BundleKind::parse)
                            .unwrap();
                        let h = req
                            .pointer("/params/height")
                            .and_then(Value::as_str)
                            .and_then(|s| s.parse::<u64>().ok());
                        match st.bundles.get_manifest(kind, h) {
                            Ok(m) => Json(json!({
                                "jsonrpc": "2.0",
                                "id": 1,
                                "result": bundle_manifest_to_json(&m),
                            }))
                            .into_response(),
                            Err(_) => Json(json!({
                                "jsonrpc": "2.0",
                                "id": 1,
                                "error": {
                                    "code": -32004,
                                    "message": "not found",
                                    "data": { "error_code": "NOT_FOUND" }
                                }
                            }))
                            .into_response(),
                        }
                    },
                ),
            )
            .route(
                "/bundles/{kind}/{height}/chunk/{index}",
                get(
                    |State(st): State<Arc<MockBundleServer>>,
                     AxumPath((kind_s, height, index)): AxumPath<(String, u64, usize)>| async move {
                        if st.redirect_all {
                            return Redirect::temporary("https://example.invalid/").into_response();
                        }
                        let Some(kind) = BundleKind::parse(&kind_s) else {
                            return StatusCode::BAD_REQUEST.into_response();
                        };
                        match st.bundles.get_chunk(kind, height, index) {
                            Ok(mut bytes) => {
                                if st.corrupt_chunk_0 && kind == BundleKind::State && index == 0 {
                                    bytes[0] ^= 0xFF;
                                }
                                (StatusCode::OK, bytes).into_response()
                            }
                            Err(_) => StatusCode::NOT_FOUND.into_response(),
                        }
                    },
                ),
            )
            .with_state(shared);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    #[test]
    fn checkpoint_url_validation_enforces_https_and_loopback_guards() {
        assert!(
            validate_checkpoint_base_url("https://devnet-api.lemmarium.org/", Network::Mainnet)
                .is_ok()
        );
        assert!(
            validate_checkpoint_base_url("http://127.0.0.1:31416", Network::Devnet).is_ok()
        );
        assert!(
            validate_checkpoint_base_url("http://[::1]:31416", Network::Devnet).is_ok()
        );
        assert!(
            validate_checkpoint_base_url("http://localhost:31416", Network::Devnet).is_ok()
        );
        // Non-loopback plaintext HTTP rejected on Devnet
        assert!(
            validate_checkpoint_base_url("http://192.168.1.10:31416", Network::Devnet).is_err()
        );
        // Loopback plaintext HTTP rejected on Mainnet/Testnet
        assert!(
            validate_checkpoint_base_url("http://127.0.0.1:31416", Network::Mainnet).is_err()
        );
        assert!(
            validate_checkpoint_base_url("http://127.0.0.1:31416", Network::Testnet).is_err()
        );
        // Userinfo spoofing rejected
        assert!(
            validate_checkpoint_base_url("http://127.0.0.1@evil.com:31416", Network::Devnet)
                .is_err()
        );
    }

    #[tokio::test]
    async fn checkpoint_bootstrap_e2e_verifies_imports_reopens_and_rejects_tamper() {
        let (genesis, goals, params, src_store, bundles, state_man, state_sha) =
            build_chain_fixture(8);
        let bundles = Arc::new(bundles);
        assert_eq!(state_man.height, 8);
        let expected_roots = src_store.current_roots();

        // 1. Happy path: multi-chunk download, strict verify, atomic import, reopen, idempotent skip
        let ok_url = spawn_mock_server(MockBundleServer {
            bundles: Arc::clone(&bundles),
            corrupt_chunk_0: false,
            redirect_all: false,
        })
        .await;
        let data_dir = temp_dir("ok");
        let out = bootstrap_checkpoint_into_data_dir(
            &data_dir,
            &genesis,
            &goals,
            &params,
            [0x55; 32],
            None,
            8,
            state_sha,
            std::slice::from_ref(&ok_url),
        )
        .await
        .expect("checkpoint bootstrap must succeed");
        match out {
            CheckpointBootstrapOutcome::Imported {
                height,
                chunks,
                payload_bytes,
                ..
            } => {
                assert_eq!(height, 8);
                assert!(chunks >= 1);
                assert_eq!(payload_bytes, state_man.total_payload_bytes);
            }
            other => panic!("expected Imported, got {other:?}"),
        }

        // Reopening SQLite passes full `verify_startup_db_integrity` at height 8 with exact 4 roots!
        let reopened = SqliteChainStore::open(
            &data_dir.join("state.sqlite"),
            &genesis,
            &goals,
            params.clone(),
            LipRegistry::new(),
        )
        .expect("checkpoint-bootstrapped SQLite DB must reopen cleanly");
        assert_eq!(reopened.latest_height(), 8);
        assert_eq!(reopened.current_roots(), expected_roots);
        drop(reopened);

        // Second startup at height 8 is an instant idempotent no-op even if the URL is unreachable
        let out2 = bootstrap_checkpoint_into_data_dir(
            &data_dir,
            &genesis,
            &goals,
            &params,
            [0x55; 32],
            None,
            8,
            state_sha,
            &["http://127.0.0.1:1".to_string()],
        )
        .await
        .expect("restart at >= cp_height must skip remote download");
        assert_eq!(
            out2,
            CheckpointBootstrapOutcome::AlreadyAtOrPast { local_height: 8 }
        );
        let _ = std::fs::remove_dir_all(&data_dir);

        // 2. Wrong trusted manifest hash -> fail closed, DB stays at height 0
        let bad_sha_dir = temp_dir("bad_sha");
        let mut wrong_sha = state_sha;
        wrong_sha[0] ^= 0x01;
        let err = bootstrap_checkpoint_into_data_dir(
            &bad_sha_dir,
            &genesis,
            &goals,
            &params,
            [0x55; 32],
            None,
            8,
            wrong_sha,
            std::slice::from_ref(&ok_url),
        )
        .await
        .unwrap_err();
        assert!(err.contains("SECURITY VIOLATION"), "unexpected err: {err}");
        let untouched = SqliteChainStore::open(
            &bad_sha_dir.join("state.sqlite"),
            &genesis,
            &goals,
            params.clone(),
            LipRegistry::new(),
        )
        .unwrap();
        assert_eq!(untouched.latest_height(), 0);
        drop(untouched);
        let _ = std::fs::remove_dir_all(&bad_sha_dir);

        // 3. Corrupted chunk byte -> fail closed
        let corrupt_url = spawn_mock_server(MockBundleServer {
            bundles: Arc::clone(&bundles),
            corrupt_chunk_0: true,
            redirect_all: false,
        })
        .await;
        let corrupt_dir = temp_dir("corrupt_chunk");
        let err_c = bootstrap_checkpoint_into_data_dir(
            &corrupt_dir,
            &genesis,
            &goals,
            &params,
            [0x55; 32],
            None,
            8,
            state_sha,
            &[corrupt_url],
        )
        .await
        .unwrap_err();
        assert!(err_c.contains("SECURITY VIOLATION"), "unexpected err: {err_c}");
        let _ = std::fs::remove_dir_all(&corrupt_dir);

        // 4. HTTP 302 redirect -> refused fail closed
        let redir_url = spawn_mock_server(MockBundleServer {
            bundles,
            corrupt_chunk_0: false,
            redirect_all: true,
        })
        .await;
        let redir_dir = temp_dir("redir");
        let err_r = bootstrap_checkpoint_into_data_dir(
            &redir_dir,
            &genesis,
            &goals,
            &params,
            [0x55; 32],
            None,
            8,
            state_sha,
            &[redir_url],
        )
        .await
        .unwrap_err();
        assert!(
            err_r.contains("refused HTTP redirect"),
            "unexpected err: {err_r}"
        );
        let _ = std::fs::remove_dir_all(&redir_dir);
    }
}
