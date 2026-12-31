//! Background chain indexer for `lemmascan`.
//!
//! Synchronizes structured chain state from an upstream `lemmarium-node` Archive DA RPC endpoint:
//! 1. Validates optional chain pinning (`network` / `genesis_hash`) via `lmr_getStatus`.
//! 2. On cold start (`synced_height == 0`), attempts to seed initial Roster/Goals/Stubs from
//!    upstream `StateSnapshot` / `GoalBundle` / `StubBundle` (when `--serve-catalog` or
//!    `--serve-snapshots` is enabled on the node) or optional `--genesis` / `--genesis-goals`.
//! 3. Replays all blocks `synced_height + 1 ..= latest_height` via bounded batches of
//!    `lmr_getBlocks(detail = "full")`, decoding every ledger tx, dispute, executed compile
//!    record, and 4-tree state leaf mutation into `ExplorerDb`.
//! 4. Subscribes to `WS /ws` `lmr_subscribeHeaders` for instant sub-second live updates with
//!    automatic reconnect and periodic poll fallback.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use lemmarium_crypto::{Hash32, sha256};
use lemmarium_common::rpc_codec::{
    network_to_str, parse_block_header, parse_goal_bundle_manifest, parse_network,
    parse_state_snapshot_manifest, parse_stub_bundle_manifest, parse_tx_header,
};
use lemmarium_common::strict_json::{parse_hash32_str, parse_u64_dec_str};
use lemmarium_common::zstd_codec::{decode_genesis_goals_zstd, decompress_bundle_zstd};
use lemmarium_protocol::bundles::{GoalBundlePayload, StubBundlePayload};
use lemmarium_protocol::cbor::{CanonicalCbor, decode_strict_cbor};
use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, ProtocolParams};
use lemmarium_protocol::snapshot::StateSnapshotPayload;
use lemmarium_protocol::state_leaves::{
    ArchiveSealLeaf, GasSingletonLeaf, GoalLeaf, PREFIX_ARCHIVE_SEAL, PREFIX_GOAL,
    PREFIX_ROSTER_NODE, PREFIX_STUB, RosterNodeLeaf, StubLeaf,
};
use lemmarium_protocol::types::{Network, TxHeader, TxPayloadHead};
use serde_json::{Value, json};
use tokio::sync::watch;
use tokio_tungstenite::tungstenite::Message;

use crate::db::{
    BlockInsertRow, BlockMutationBatch, ExplorerDb, GoalUpsertRow, RosterUpsertRow, StubUpsertRow,
    TxInsertRow,
};
use crate::rpc_upstream::UpstreamRpcClient;

const BLOCK_SYNC_BATCH_SIZE: u64 = 32;
const MAX_DECOMPRESSED_SEED_BUNDLE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PeerTelemetryRow {
    pub node_id: String,
    pub role: String,
    pub software_version: Option<String>,
    pub connected: bool,
    pub last_seen_unix_ms: String,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct UpstreamStatusCache {
    pub reachable: bool,
    pub network: Option<String>,
    pub genesis_hash: Option<String>,
    pub upstream_height: u64,
    pub chain_halted: bool,
    pub is_archive: bool,
    pub connected_peers: u64,
    pub active_roster_count: u64,
    pub active_archive_count: u64,
    pub base_rate_lemma: String,
    pub ema_base_rate_lemma: String,
    pub transfer_fee_lemma: String,
    pub peers: Vec<PeerTelemetryRow>,
    pub peers_by_node: BTreeMap<String, PeerTelemetryRow>,
    pub last_error: Option<String>,
    pub last_sync_ok_unix: u64,
    pub warned_non_archive: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct IndexerConfig {
    pub expected_network: Option<Network>,
    pub expected_genesis_hash: Option<Hash32>,
    pub genesis_file: Option<std::path::PathBuf>,
    pub genesis_goals_file: Option<std::path::PathBuf>,
    pub poll_interval: Duration,
}

pub(crate) struct IndexerRuntime {
    pub upstream: UpstreamRpcClient,
    pub db: Arc<Mutex<ExplorerDb>>,
    pub status: Arc<Mutex<UpstreamStatusCache>>,
    pub cfg: IndexerConfig,
}

impl IndexerRuntime {
    pub(crate) async fn sync_once(&self) -> Result<u64, String> {
        let status_val = self.upstream.call("lmr_getStatus", json!({})).await?;
        let (network, genesis_hash, upstream_height, status_snap) =
            parse_upstream_status(&status_val)?;

        if !status_snap.is_archive {
            let mut st = self.status.lock().unwrap();
            if !st.warned_non_archive {
                st.warned_non_archive = true;
                eprintln!(
                    "[lemmascan][WARN] Upstream RPC ({}) reports is_archive=false (hot node); \
                     historical blocks and lmr_getSource queries may return evicted/incomplete data. \
                     Pair public explorers with an --archive DA node.",
                    self.upstream.base_url()
                );
            }
        }

        if let Some(exp_net) = self.cfg.expected_network
            && exp_net != network
        {
            return Err(format!(
                "upstream network mismatch: expected {}, got {}",
                network_to_str(exp_net),
                network_to_str(network)
            ));
        }
        if let Some(exp_gh) = self.cfg.expected_genesis_hash
            && exp_gh != genesis_hash
        {
            return Err(format!(
                "upstream genesis_hash mismatch: expected {}, got {}",
                hex::encode(exp_gh),
                hex::encode(genesis_hash)
            ));
        }

        // Enforce persisted chain pin across restarts so DB never silently mixes chains
        let gh_hex = hex::encode(genesis_hash);
        let net_str = network_to_str(network);
        {
            let db = self.db.lock().unwrap();
            if let Some(prev_net) = db.get_meta("network")?
                && prev_net != net_str
            {
                return Err(format!(
                    "explorer DB pinned to network '{prev_net}', refusing upstream '{net_str}'"
                ));
            }
            if let Some(prev_gh) = db.get_meta("genesis_hash")?
                && prev_gh != gh_hex
            {
                return Err(format!(
                    "explorer DB pinned to genesis '{prev_gh}', refusing upstream '{gh_hex}'"
                ));
            }
            db.set_meta("network", net_str)?;
            db.set_meta("genesis_hash", &gh_hex)?;
        }

        // Cold-start seeding for height-0 genesis roster & goals (retries until upstream exports
        // initial checkpoint bundles or local --genesis / --genesis-goals files provide seed rows)
        let already_seeded = {
            let db = self.db.lock().unwrap();
            db.get_meta("genesis_seeded")?.as_deref() == Some("1")
        };
        if !already_seeded && self.seed_initial_state().await {
            let db = self.db.lock().unwrap();
            let _ = db.set_meta("genesis_seeded", "1");
        }

        // Catch up all finalized blocks `synced_height + 1 ..= upstream_height`
        let mut cursor = { self.db.lock().unwrap().synced_height()? };
        while cursor < upstream_height {
            let from_h = cursor.saturating_add(1);
            let count = (upstream_height - cursor).min(BLOCK_SYNC_BATCH_SIZE);
            let page = self
                .upstream
                .call(
                    "lmr_getBlocks",
                    json!({
                        "from_height": from_h.to_string(),
                        "count": count,
                        "detail": "full",
                    }),
                )
                .await?;
            let blocks = page
                .get("blocks")
                .and_then(Value::as_array)
                .ok_or_else(|| "upstream lmr_getBlocks missing blocks array".to_string())?;
            if blocks.is_empty() {
                break;
            }
            let mut missing_stmt_goals: Vec<String> = Vec::new();
            for blk_val in blocks {
                let (batch, enrich_goals) = decode_block_page_item(blk_val, network)?;
                let bh = batch.block.height;
                {
                    let mut db = self.db.lock().unwrap();
                    db.apply_block_batch(&batch)?;
                }
                for gid in enrich_goals {
                    if !missing_stmt_goals.contains(&gid) {
                        missing_stmt_goals.push(gid);
                    }
                }
                cursor = bh;
            }
            // Best-effort enrich any goal statement_utf8 not present in inline execution records
            for gid in missing_stmt_goals {
                if let Ok(gval) = self
                    .upstream
                    .call("lmr_getGoal", json!({ "goal_id": gid }))
                    .await
                    && let Some(stmt) = gval.get("statement_utf8_opt").and_then(Value::as_str)
                {
                    let db = self.db.lock().unwrap();
                    let _ = db.update_goal_statement(&gid, stmt);
                }
            }
        }

        let fetched_peers_opt = match self
            .upstream
            .call("lmr_getPeers", json!({ "limit": 512 }))
            .await
        {
            Ok(peers_val) => parse_upstream_peers(&peers_val).ok(),
            Err(_) => None,
        };

        {
            let mut st = self.status.lock().unwrap();
            let prev_warned = st.warned_non_archive;
            let prev_peers = std::mem::take(&mut st.peers);
            let prev_peers_by_node = std::mem::take(&mut st.peers_by_node);
            *st = status_snap;
            if let Some(peers) = fetched_peers_opt {
                st.peers_by_node = peers
                    .iter()
                    .map(|p| (p.node_id.clone(), p.clone()))
                    .collect();
                st.peers = peers;
            } else {
                st.peers = prev_peers;
                st.peers_by_node = prev_peers_by_node;
            }
            st.warned_non_archive = prev_warned;
            st.reachable = true;
            st.last_error = None;
            st.last_sync_ok_unix = unix_now_secs();
        }
        Ok(cursor)
    }

    async fn seed_initial_state(&self) -> bool {
        let mut roster_rows = Vec::new();
        let mut goal_rows = Vec::new();
        let mut stub_rows = Vec::new();
        let mut bundle_or_file_loaded = false;

        // 1. Optional local --genesis / --genesis-goals files
        if let Some(ref gpath) = self.cfg.genesis_file
            && let Ok(cfg) = load_genesis_config(gpath)
        {
            bundle_or_file_loaded = true;
            let init_params = cfg
                .derive_protocol_params()
                .unwrap_or_else(|_| match cfg.network {
                    Network::Devnet => ProtocolParams::devnet_v1(),
                    Network::Testnet | Network::Mainnet => ProtocolParams::mainnet_v1(),
                });
            for seed in &cfg.genesis_seeds {
                let nid = seed.auth_pubkey.derive_node_id();
                let mut foundations = vec![cfg.initial_foundation.clone()];
                foundations.sort();
                roster_rows.push(RosterUpsertRow {
                    node_id: hex::encode(nid),
                    reward_wallet: hex::encode(seed.reward_wallet),
                    is_archive: seed.is_archive,
                    joined_block: 0,
                    lease_until_block: init_params.lease_expiry_blocks,
                    kernel_stack: "lean-cpp-4.36.0".to_string(),
                    foundations_json: serde_json::to_string(&foundations)
                        .unwrap_or_else(|_| "[]".into()),
                    leave_deferred: false,
                    updated_height: 0,
                });
            }
        }
        if let Some(ref ggpath) = self.cfg.genesis_goals_file
            && let Ok(raw) = std::fs::read(ggpath)
            && let Ok(cbor_bytes) = decode_genesis_goals_zstd(&raw)
            && let Ok(cval) = decode_strict_cbor(&cbor_bytes)
            && let Ok(arr) = cval.as_array()
        {
            bundle_or_file_loaded = true;
            for item in arr {
                if let Ok(e) = GenesisGoalEntry::from_cbor(item) {
                    let stmt = String::from_utf8(e.statement_raw_bytes.clone()).ok();
                    let deps_hex: BTreeMap<String, String> = e
                        .deps_lock
                        .iter()
                        .map(|(k, v)| (k.clone(), hex::encode(v)))
                        .collect();
                    goal_rows.push(GoalUpsertRow {
                        goal_id: e.goal_id,
                        parent_id_opt: None,
                        foundation: e.foundation,
                        statement_cid: hex::encode(sha256(&e.statement_raw_bytes)),
                        status: GoalLeaf::STATUS_OPEN,
                        escrow_lemma: e.escrow_lemma,
                        closed_by_tx_opt: None,
                        winning_route_opt: None,
                        deps_lock_json: serde_json::to_string(&deps_hex)
                            .unwrap_or_else(|_| "{}".into()),
                        statement_utf8_opt: stmt,
                        updated_height: 0,
                    });
                }
            }
        }

        // 2. Best-effort upstream rolling bundles (`state` -> `goals` -> `stubs`)
        if let Ok(mval) = self
            .upstream
            .call("lmr_getBundleManifest", json!({ "kind": "state" }))
            .await
            && let Ok(manifest) = parse_state_snapshot_manifest(&mval)
            && let Ok(payload_bytes) = download_bundle_payload(
                &self.upstream,
                "state",
                manifest.height,
                &manifest.chunk_hashes,
            )
            .await
            && let Ok(snap) = StateSnapshotPayload::decode_canonical(&payload_bytes)
        {
            bundle_or_file_loaded = true;
            let stmt_map: BTreeMap<&str, String> = snap
                .active_auxiliary_payloads
                .open_goal_statements
                .iter()
                .filter_map(|(gid, b)| {
                    std::str::from_utf8(b)
                        .ok()
                        .map(|s| (gid.as_str(), s.to_string()))
                })
                .collect();
            for (k, v) in &snap.state_trees.trees[0] {
                if k.first().copied() == Some(PREFIX_ROSTER_NODE)
                    && k.len() == 33
                    && let Ok(leaf) = RosterNodeLeaf::decode_canonical(v)
                {
                    roster_rows.push(roster_leaf_to_row(&k[1..], &leaf, manifest.height));
                }
            }
            for (k, v) in &snap.state_trees.trees[2] {
                if k.first().copied() == Some(PREFIX_GOAL)
                    && let Ok(gid) = std::str::from_utf8(&k[1..])
                    && let Ok(leaf) = GoalLeaf::decode_canonical(v)
                {
                    let stmt = stmt_map.get(gid).cloned();
                    goal_rows.push(goal_leaf_to_row(gid, &leaf, stmt, manifest.height));
                }
            }
            for (k, v) in &snap.state_trees.trees[1] {
                if k.first().copied() == Some(PREFIX_STUB)
                    && k.len() == 33
                    && let Ok(leaf) = StubLeaf::decode_canonical(v)
                {
                    let cid_hex = hex::encode(&k[1..]);
                    stub_rows.push(stub_leaf_to_row(
                        &cid_hex,
                        &leaf,
                        None,
                        None,
                        None,
                        None,
                        manifest.height,
                    ));
                }
            }
        } else {
            if let Ok(mval) = self
                .upstream
                .call("lmr_getBundleManifest", json!({ "kind": "goals" }))
                .await
                && let Ok(manifest) = parse_goal_bundle_manifest(&mval)
                && let Ok(bytes) = download_bundle_payload(
                    &self.upstream,
                    "goals",
                    manifest.height,
                    &manifest.chunk_hashes,
                )
                .await
                && let Ok(gb) = GoalBundlePayload::decode_canonical(&bytes)
            {
                bundle_or_file_loaded = true;
                let stmt_map: BTreeMap<&str, String> = gb
                    .open_goal_statements_sorted
                    .iter()
                    .filter_map(|(gid, b)| {
                        std::str::from_utf8(b)
                            .ok()
                            .map(|s| (gid.as_str(), s.to_string()))
                    })
                    .collect();
                for (k, v) in &gb.tree2_leaves_sorted {
                    if k.first().copied() == Some(PREFIX_GOAL)
                        && let Ok(gid) = std::str::from_utf8(&k[1..])
                        && let Ok(leaf) = GoalLeaf::decode_canonical(v)
                    {
                        let stmt = stmt_map.get(gid).cloned();
                        goal_rows.push(goal_leaf_to_row(gid, &leaf, stmt, manifest.height));
                    }
                }
            }
            if let Ok(mval) = self
                .upstream
                .call("lmr_getBundleManifest", json!({ "kind": "stubs" }))
                .await
                && let Ok(manifest) = parse_stub_bundle_manifest(&mval)
                && let Ok(bytes) = download_bundle_payload(
                    &self.upstream,
                    "stubs",
                    manifest.height,
                    &manifest.chunk_hashes,
                )
                .await
                && let Ok(sb) = StubBundlePayload::decode_canonical(&bytes)
            {
                bundle_or_file_loaded = true;
                let stub_map: BTreeMap<Hash32, String> = sb
                    .active_stubs_sorted
                    .iter()
                    .filter_map(|(cid, b)| {
                        std::str::from_utf8(b).ok().map(|s| (*cid, s.to_string()))
                    })
                    .collect();
                let ax_map: BTreeMap<Hash32, String> = sb
                    .active_stub_axioms_sorted
                    .iter()
                    .filter_map(|(cid, axs)| {
                        serde_json::to_string(axs).ok().map(|s| (*cid, s))
                    })
                    .collect();
                for (k, v) in &sb.tree1_leaves_sorted {
                    if k.first().copied() == Some(PREFIX_STUB)
                        && k.len() == 33
                        && let Ok(leaf) = StubLeaf::decode_canonical(v)
                    {
                        let cid_hex = hex::encode(&k[1..]);
                        let mut orig_cid = [0u8; 32];
                        orig_cid.copy_from_slice(&k[1..]);
                        let active_cid = leaf.active_patch_cid_opt.unwrap_or(orig_cid);
                        let stub_lean = stub_map.get(&active_cid).cloned();
                        let axioms = ax_map.get(&active_cid).cloned();
                        stub_rows.push(stub_leaf_to_row(
                            &cid_hex,
                            &leaf,
                            None,
                            None,
                            axioms,
                            stub_lean,
                            manifest.height,
                        ));
                    }
                }
            }
        }

        if !roster_rows.is_empty() || !goal_rows.is_empty() || !stub_rows.is_empty() {
            let mut db = self.db.lock().unwrap();
            let _ = db.upsert_genesis_seed_data(&roster_rows, &goal_rows, &stub_rows);
            return true;
        }
        bundle_or_file_loaded
    }

    pub(crate) async fn run_forever(self: Arc<Self>, mut shutdown_rx: watch::Receiver<bool>) {
        // Initial catch-up
        if let Err(e) = self.sync_once().await {
            eprintln!("[lemmascan][WARN] initial sync failed: {e}");
            let mut st = self.status.lock().unwrap();
            st.reachable = false;
            st.last_error = Some(e);
        }

        let mut backoff = Duration::from_secs(1);
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            match self.upstream.subscribe_headers().await {
                Ok(mut ws) => {
                    backoff = Duration::from_secs(1);
                    let mut poll_tick = tokio::time::interval(self.cfg.poll_interval);
                    poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    loop {
                        tokio::select! {
                            _ = shutdown_rx.changed() => {
                                if *shutdown_rx.borrow() {
                                    return;
                                }
                            }
                            _ = poll_tick.tick() => {
                                if let Err(e) = self.sync_once().await {
                                    let mut st = self.status.lock().unwrap();
                                    st.reachable = false;
                                    st.last_error = Some(e);
                                }
                            }
                            msg_opt = ws.next() => {
                                match msg_opt {
                                    Some(Ok(Message::Text(_))) => {
                                        if let Err(e) = self.sync_once().await {
                                            let mut st = self.status.lock().unwrap();
                                            st.reachable = false;
                                            st.last_error = Some(e);
                                        }
                                    }
                                    Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => {}
                                    _ => break,
                                }
                            }
                        }
                    }
                }
                Err(ws_err) => {
                    let started = Instant::now();
                    if let Err(e) = self.sync_once().await {
                        let mut st = self.status.lock().unwrap();
                        st.reachable = false;
                        st.last_error = Some(format!("{e} (ws: {ws_err})"));
                    }
                    let wait = backoff.saturating_sub(started.elapsed());
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                return;
                            }
                        }
                        _ = tokio::time::sleep(wait.max(self.cfg.poll_interval)) => {}
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(15));
                }
            }
        }
    }
}

async fn download_bundle_payload(
    upstream: &UpstreamRpcClient,
    kind: &str,
    height: u64,
    chunk_hashes: &[Hash32],
) -> Result<Vec<u8>, String> {
    let mut compressed = Vec::new();
    for (idx, exp_hash) in chunk_hashes.iter().enumerate() {
        let chunk = upstream.get_bundle_chunk(kind, height, idx as u32).await?;
        if &sha256(&chunk) != exp_hash {
            return Err(format!("bundle {kind}@{height} chunk {idx} sha256 mismatch"));
        }
        compressed.extend_from_slice(&chunk);
    }
    decompress_bundle_zstd(&compressed, MAX_DECOMPRESSED_SEED_BUNDLE_BYTES)
        .map_err(|e| format!("decompress bundle {kind}@{height}: {e}"))
}

fn load_genesis_config(path: &Path) -> Result<GenesisConfig, String> {
    let raw = std::fs::read(path).map_err(|e| e.to_string())?;
    GenesisConfig::decode_canonical(&raw).map_err(|e| e.to_string())
}

fn parse_upstream_status(
    val: &Value,
) -> Result<(Network, Hash32, u64, UpstreamStatusCache), String> {
    let node = val
        .get("node")
        .ok_or_else(|| "lmr_getStatus missing node".to_string())?;
    let chain = val
        .get("chain")
        .ok_or_else(|| "lmr_getStatus missing chain".to_string())?;
    let fees = val
        .get("fees")
        .ok_or_else(|| "lmr_getStatus missing fees".to_string())?;
    let network = parse_network(
        chain
            .get("network")
            .ok_or_else(|| "lmr_getStatus missing chain.network".to_string())?,
        "chain.network",
    )
    .map_err(|e| e.message)?;
    let gh_str = chain
        .get("genesis_hash")
        .and_then(Value::as_str)
        .ok_or_else(|| "lmr_getStatus missing chain.genesis_hash".to_string())?;
    let genesis_hash = parse_hash32_str(gh_str, "genesis_hash")?;
    let latest_height = parse_u64_dec_str(
        chain
            .get("latest_height")
            .ok_or_else(|| "lmr_getStatus missing chain.latest_height".to_string())?,
        "latest_height",
    )
    .map_err(|e| e.message)?;

    let snap = UpstreamStatusCache {
        reachable: true,
        network: Some(network_to_str(network).to_string()),
        genesis_hash: Some(hex::encode(genesis_hash)),
        upstream_height: latest_height,
        chain_halted: node
            .get("chain_halted")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        is_archive: node
            .get("is_archive")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        connected_peers: node
            .get("connected_peers")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        active_roster_count: chain
            .get("active_roster_count")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        active_archive_count: chain
            .get("active_archive_count")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        base_rate_lemma: fees
            .get("base_rate")
            .and_then(Value::as_str)
            .unwrap_or("0")
            .to_string(),
        ema_base_rate_lemma: fees
            .get("ema_base_rate")
            .and_then(Value::as_str)
            .unwrap_or("0")
            .to_string(),
        transfer_fee_lemma: fees
            .get("transfer_fee")
            .and_then(Value::as_str)
            .unwrap_or("0")
            .to_string(),
        peers: Vec::new(),
        peers_by_node: BTreeMap::new(),
        last_error: None,
        last_sync_ok_unix: unix_now_secs(),
        warned_non_archive: false,
    };
    Ok((network, genesis_hash, latest_height, snap))
}

fn parse_upstream_peers(val: &Value) -> Result<Vec<PeerTelemetryRow>, String> {
    let arr = val
        .get("peers")
        .and_then(Value::as_array)
        .ok_or_else(|| "lmr_getPeers missing peers array".to_string())?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(node_id_raw) = item.get("node_id").and_then(Value::as_str) else {
            continue;
        };
        let Ok(nid) = parse_hash32_str(node_id_raw, "node_id") else {
            continue;
        };
        let role = item
            .get("role")
            .and_then(Value::as_str)
            .unwrap_or("observer")
            .to_string();
        let software_version = item
            .get("software_version")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let connected = item
            .get("connected")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let last_seen_unix_ms = item
            .get("last_seen_unix_ms")
            .and_then(|v| parse_u64_dec_str(v, "last_seen_unix_ms").ok())
            .unwrap_or(0)
            .to_string();
        out.push(PeerTelemetryRow {
            node_id: hex::encode(nid),
            role,
            software_version,
            connected,
            last_seen_unix_ms,
        });
    }
    Ok(out)
}

pub(crate) fn decode_block_page_item(
    blk_val: &Value,
    network: Network,
) -> Result<(BlockMutationBatch, Vec<String>), String> {
    let height = parse_u64_dec_str(
        blk_val
            .get("height")
            .ok_or_else(|| "block missing height".to_string())?,
        "height",
    )
    .map_err(|e| e.message)?;
    let header_hash = blk_val
        .get("header_hash")
        .and_then(Value::as_str)
        .ok_or_else(|| "block missing header_hash".to_string())?
        .to_ascii_lowercase();
    let header_val = blk_val
        .get("header")
        .ok_or_else(|| "block missing header".to_string())?;
    let header = parse_block_header(header_val).map_err(|e| e.message)?;
    let finality_signers = blk_val
        .get("finality_cert")
        .and_then(|fc| fc.get("precommits"))
        .and_then(Value::as_array)
        .map_or(0, Vec::len) as u32;

    let mut txs = Vec::new();
    let mut tx_idx: u32 = 0;
    let mut ledger_tx_count: u32 = 0;
    let mut compile_tx_count: u32 = 0;
    let mut dispute_tx_count: u32 = 0;

    type StubEnrichTuple = (
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    // Track compile record enrichments (stub_lean_utf8, exported_decls, module_name, goal statements)
    let mut stub_enrich: BTreeMap<String, StubEnrichTuple> = BTreeMap::new();
    let mut goal_stmt_enrich: BTreeMap<String, String> = BTreeMap::new();

    if let Some(body) = blk_val.get("body") {
        if let Some(arr) = body.get("ledger_txs").and_then(Value::as_array) {
            for hdr_val in arr {
                if let Ok(hdr) = parse_tx_header(hdr_val, false) {
                    txs.push(tx_header_to_row(&hdr, height, tx_idx, None, None, hdr_val));
                    tx_idx = tx_idx.saturating_add(1);
                    ledger_tx_count = ledger_tx_count.saturating_add(1);
                }
            }
        }
        if let Some(arr) = body.get("filed_disputes").and_then(Value::as_array) {
            for hdr_val in arr {
                if let Ok(hdr) = parse_tx_header(hdr_val, false) {
                    txs.push(tx_header_to_row(&hdr, height, tx_idx, None, None, hdr_val));
                    tx_idx = tx_idx.saturating_add(1);
                    dispute_tx_count = dispute_tx_count.saturating_add(1);
                }
            }
        }
    }

    if let Some(recs) = blk_val.get("executed_records").and_then(Value::as_array) {
        for rec_val in recs {
            let Some(hdr_val) = rec_val.get("tx_header") else {
                continue;
            };
            let Ok(hdr) = parse_tx_header(hdr_val, false) else {
                continue;
            };
            let tx_cid_hex = hex::encode(hdr.tx_cid());
            let outcome = rec_val.get("outcome_cert").and_then(|c| c.get("outcome"));
            let verdict_kind = outcome
                .and_then(|o| o.get("verdict_kind"))
                .and_then(Value::as_u64)
                .map(|v| v as u8);
            let billed_cu = hdr.payload_head.compute_units_opt().map(|c| c as u16);
            let stub_lean = rec_val
                .get("stub_lean_utf8_opt")
                .and_then(Value::as_str)
                .map(str::to_string);
            let exported_decls = outcome
                .and_then(|o| o.get("exported_decls"))
                .map(|v| v.to_string());
            let axioms = outcome
                .and_then(|o| o.get("transitive_axioms"))
                .map(|v| v.to_string());

            match &hdr.payload_head {
                TxPayloadHead::ProofSubmit { module_name, .. } => {
                    stub_enrich.insert(
                        tx_cid_hex.clone(),
                        (Some(module_name.clone()), exported_decls, axioms, stub_lean),
                    );
                }
                TxPayloadHead::ProofPatch { target_tx_cid, .. } => {
                    stub_enrich.insert(
                        hex::encode(target_tx_cid),
                        (None, exported_decls.clone(), axioms.clone(), stub_lean.clone()),
                    );
                    stub_enrich.insert(tx_cid_hex.clone(), (None, exported_decls, axioms, stub_lean));
                }
                TxPayloadHead::GoalCreate { goal_id, .. } => {
                    if let Some(stmt) = rec_val
                        .get("goal_statements_utf8")
                        .and_then(Value::as_array)
                        .and_then(|a| a.first())
                        .and_then(Value::as_str)
                    {
                        goal_stmt_enrich.insert(goal_id.clone(), stmt.to_string());
                    }
                }
                TxPayloadHead::GoalDecompose { subgoals, .. } => {
                    if let Some(stmts) = rec_val
                        .get("goal_statements_utf8")
                        .and_then(Value::as_array)
                    {
                        for (sg, st_val) in subgoals.iter().zip(stmts.iter()) {
                            if let Some(s) = st_val.as_str() {
                                goal_stmt_enrich.insert(sg.goal_id.clone(), s.to_string());
                            }
                        }
                    }
                }
                _ => {}
            }

            txs.push(tx_header_to_row(
                &hdr,
                height,
                tx_idx,
                verdict_kind,
                billed_cu,
                rec_val,
            ));
            tx_idx = tx_idx.saturating_add(1);
            compile_tx_count = compile_tx_count.saturating_add(1);
        }
    }

    // Parse 4-tree state deltas
    let mut roster_upserts = Vec::new();
    let mut roster_deletes = Vec::new();
    let mut archive_seals = Vec::new();
    let mut stub_upserts = Vec::new();
    let mut stub_deletes = Vec::new();
    let mut goal_upserts = Vec::new();
    let mut goal_deletes = Vec::new();
    let mut enrich_goals = Vec::new();

    let mut base_rate_lemma: u64 = 0;
    let mut ema_base_rate_lemma: u64 = 0;
    let mut transfer_fee_lemma: u64 = 0;
    let mut total_supply_lemma: u64 = 0;

    if let Some(deltas) = blk_val.get("state_deltas") {
        // Tree 0: Roster + ArchiveSeal
        if let Some(arr) = deltas.get("tree0_roster_changes").and_then(Value::as_array) {
            for item in arr {
                let Some((k, v_opt)) = parse_delta_entry(item) else {
                    continue;
                };
                match k.first().copied() {
                    Some(PREFIX_ROSTER_NODE) if k.len() == 33 => {
                        let nid_hex = hex::encode(&k[1..]);
                        if let Some(raw) = v_opt {
                            if let Ok(leaf) = RosterNodeLeaf::decode_canonical(&raw) {
                                roster_upserts.push(roster_leaf_to_row(&k[1..], &leaf, height));
                            }
                        } else {
                            roster_deletes.push(nid_hex);
                        }
                    }
                    Some(PREFIX_ARCHIVE_SEAL) if k.len() == 33 => {
                        let nid_hex = hex::encode(&k[1..]);
                        if let Some(raw) = v_opt
                            && let Ok(seal) = ArchiveSealLeaf::decode_canonical(&raw)
                        {
                            archive_seals.push((
                                nid_hex,
                                seal.sealed_sectors,
                                hex::encode(seal.replica_super_root),
                            ));
                        }
                    }
                    _ => {}
                }
            }
        }

        // Tree 1: Stubs
        if let Some(arr) = deltas
            .get("tree1_stub_and_name_changes")
            .and_then(Value::as_array)
        {
            for item in arr {
                let Some((k, v_opt)) = parse_delta_entry(item) else {
                    continue;
                };
                if k.first().copied() == Some(PREFIX_STUB) && k.len() == 33 {
                    let cid_hex = hex::encode(&k[1..]);
                    if let Some(raw) = v_opt {
                        if let Ok(leaf) = StubLeaf::decode_canonical(&raw) {
                            let (mod_name, decls, axioms, lean) = stub_enrich
                                .get(&cid_hex)
                                .cloned()
                                .unwrap_or((None, None, None, None));
                            stub_upserts.push(stub_leaf_to_row(
                                &cid_hex, &leaf, mod_name, decls, axioms, lean, height,
                            ));
                        }
                    } else {
                        stub_deletes.push(cid_hex);
                    }
                }
            }
        }

        // Tree 2: Goals
        if let Some(arr) = deltas.get("tree2_goal_changes").and_then(Value::as_array) {
            for item in arr {
                let Some((k, v_opt)) = parse_delta_entry(item) else {
                    continue;
                };
                if k.first().copied() == Some(PREFIX_GOAL)
                    && let Ok(gid) = std::str::from_utf8(&k[1..])
                {
                    if let Some(raw) = v_opt {
                        if let Ok(leaf) = GoalLeaf::decode_canonical(&raw) {
                            let stmt = goal_stmt_enrich.get(gid).cloned();
                            if stmt.is_none() && leaf.is_open() {
                                enrich_goals.push(gid.to_string());
                            }
                            goal_upserts.push(goal_leaf_to_row(gid, &leaf, stmt, height));
                        }
                    } else {
                        goal_deletes.push(gid.to_string());
                    }
                }
            }
        }

        // Tree 3: GasSingleton
        if let Some(arr) = deltas.get("tree3_account_changes").and_then(Value::as_array) {
            for item in arr {
                if let Some((k, Some(raw))) = parse_delta_entry(item)
                    && k.as_slice() == [lemmarium_protocol::state_leaves::PREFIX_GAS_SINGLETON]
                    && let Ok(g) = GasSingletonLeaf::decode_canonical(&raw)
                {
                    base_rate_lemma = g.base_rate;
                    ema_base_rate_lemma = g.ema_base_rate;
                    let base_transfer_fee = match network {
                        Network::Devnet => ProtocolParams::devnet_v1().transfer_base_fee_lemma,
                        Network::Testnet | Network::Mainnet => {
                            ProtocolParams::mainnet_v1().transfer_base_fee_lemma
                        }
                    };
                    transfer_fee_lemma = lemmarium_protocol::economics::calc_transfer_fee_lemma(
                        base_transfer_fee,
                        g.transfer_mult_bps,
                    );
                    total_supply_lemma = g.total_supply;
                }
            }
        }
    }

    let block = BlockInsertRow {
        height,
        header_hash,
        prev_block_hash: hex::encode(header.prev_block_hash),
        timestamp_utc: header.timestamp_utc,
        proposer_id: hex::encode(header.orig_proposer_id),
        orig_round: header.orig_round,
        tx_count: ledger_tx_count
            .saturating_add(compile_tx_count)
            .saturating_add(dispute_tx_count),
        ledger_tx_count,
        compile_tx_count,
        dispute_tx_count,
        base_rate_lemma,
        ema_base_rate_lemma,
        transfer_fee_lemma,
        total_supply_lemma,
        finality_signers,
        header_json: header_val.to_string(),
    };

    Ok((
        BlockMutationBatch {
            block,
            txs,
            roster_upserts,
            roster_deletes,
            archive_seals,
            stub_upserts,
            stub_deletes,
            goal_upserts,
            goal_deletes,
        },
        enrich_goals,
    ))
}

fn parse_delta_entry(item: &Value) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
    let k_hex = item.get("leaf_key_hex").and_then(Value::as_str)?;
    let k = hex::decode(k_hex).ok()?;
    let v_opt = match item.get("leaf_value_cbor_hex") {
        None | Some(Value::Null) => None,
        Some(v) => Some(hex::decode(v.as_str()?).ok()?),
    };
    Some((k, v_opt))
}

fn tx_header_to_row(
    hdr: &TxHeader,
    block_height: u64,
    tx_index: u32,
    verdict_kind: Option<u8>,
    billed_cu: Option<u16>,
    raw_summary: &Value,
) -> TxInsertRow {
    let (tx_kind_name, fee_lemma, module_name, goal_id) = match &hdr.payload_head {
        TxPayloadHead::ProofSubmit {
            module_name,
            priority_tip_lemma,
            goal_close,
            ..
        } => (
            "proof_submit",
            *priority_tip_lemma,
            Some(module_name.clone()),
            goal_close.as_ref().map(|g| g.goal_id.clone()),
        ),
        TxPayloadHead::ProofChallenge { max_fee_lemma, .. } => {
            ("proof_challenge", *max_fee_lemma, None, None)
        }
        TxPayloadHead::ProofPatch {
            priority_tip_lemma, ..
        } => ("proof_patch", *priority_tip_lemma, None, None),
        TxPayloadHead::QedTransfer { max_fee_lemma, .. } => {
            ("qed_transfer", *max_fee_lemma, None, None)
        }
        TxPayloadHead::NodeBond { max_fee_lemma, .. } => ("node_bond", *max_fee_lemma, None, None),
        TxPayloadHead::GoalCreate {
            goal_id,
            priority_tip_lemma,
            ..
        } => ("goal_create", *priority_tip_lemma, None, Some(goal_id.clone())),
        TxPayloadHead::GoalSponsor {
            goal_id,
            max_fee_lemma,
            ..
        } => ("goal_sponsor", *max_fee_lemma, None, Some(goal_id.clone())),
        TxPayloadHead::GoalDecompose {
            parent_goal_id,
            priority_tip_lemma,
            ..
        } => (
            "goal_decompose",
            *priority_tip_lemma,
            None,
            Some(parent_goal_id.clone()),
        ),
        TxPayloadHead::GoalCommit {
            goal_id,
            max_fee_lemma,
            ..
        } => ("goal_commit", *max_fee_lemma, None, Some(goal_id.clone())),
        TxPayloadHead::DevnetAirdrop { .. } => ("devnet_airdrop", 0, None, None),
    };

    TxInsertRow {
        tx_cid: hex::encode(hdr.tx_cid()),
        block_height,
        tx_index,
        tx_kind: hdr.payload_head.tag(),
        tx_kind_name: tx_kind_name.to_string(),
        sender: hex::encode(hdr.sender),
        fee_lemma,
        verdict_kind,
        billed_cu,
        module_name,
        goal_id,
        summary_json: raw_summary.to_string(),
    }
}

fn roster_leaf_to_row(nid_bytes: &[u8], leaf: &RosterNodeLeaf, h: u64) -> RosterUpsertRow {
    RosterUpsertRow {
        node_id: hex::encode(nid_bytes),
        reward_wallet: hex::encode(leaf.reward_wallet),
        is_archive: leaf.is_archive,
        joined_block: leaf.joined_block,
        lease_until_block: leaf.lease_until_block,
        kernel_stack: leaf.kernel_stack.clone(),
        foundations_json: serde_json::to_string(&leaf.supported_foundations_sorted)
            .unwrap_or_else(|_| "[]".into()),
        leave_deferred: leaf.leave_deferred,
        updated_height: h,
    }
}

fn goal_leaf_to_row(
    goal_id: &str,
    leaf: &GoalLeaf,
    statement_utf8_opt: Option<String>,
    h: u64,
) -> GoalUpsertRow {
    let deps_hex: BTreeMap<String, String> = leaf
        .deps_lock
        .iter()
        .map(|(k, v)| (k.clone(), hex::encode(v)))
        .collect();
    GoalUpsertRow {
        goal_id: goal_id.to_string(),
        parent_id_opt: leaf.parent_id_opt.clone(),
        foundation: leaf.foundation.clone(),
        statement_cid: hex::encode(leaf.statement_cid),
        status: leaf.status,
        escrow_lemma: leaf.escrow_lemma,
        closed_by_tx_opt: leaf.closed_by_tx_opt.map(hex::encode),
        winning_route_opt: leaf.winning_route_opt.map(hex::encode),
        deps_lock_json: serde_json::to_string(&deps_hex).unwrap_or_else(|_| "{}".into()),
        statement_utf8_opt,
        updated_height: h,
    }
}

fn stub_leaf_to_row(
    orig_tx_cid: &str,
    leaf: &StubLeaf,
    module_name_opt: Option<String>,
    exported_decls_json: Option<String>,
    transitive_axioms_json: Option<String>,
    stub_lean_utf8_opt: Option<String>,
    h: u64,
) -> StubUpsertRow {
    let active_tx_cid = leaf
        .active_patch_cid_opt
        .map(hex::encode)
        .unwrap_or_else(|| orig_tx_cid.to_string());
    StubUpsertRow {
        orig_tx_cid: orig_tx_cid.to_string(),
        active_tx_cid,
        tx_kind: leaf.tx_kind,
        status: leaf.status,
        foundation: leaf.foundation.clone(),
        sender: hex::encode(leaf.sender),
        cu_declared: leaf.cu_declared,
        module_name_opt,
        exported_decls_json,
        transitive_axioms_json,
        stub_lean_utf8_opt,
        orig_revoked: leaf.orig_revoked,
        updated_height: h,
    }
}

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
