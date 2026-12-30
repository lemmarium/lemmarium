//! Full 3-step `SPEC-05 §4.3` catalog sync orchestrator: cold-boot bundle anchoring, intraday
//! `lmr_getBlocks(detail = "results")` catch-up, and hardened WS `lmr_subscribeHeaders` watch.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use lemmarium_crypto::Hash32;
use lemmarium_node::bundles::decompress_bundle_zstd;
use lemmarium_node::rpc::codec::{
    block_header_to_json, parse_network, parse_state_snapshot_manifest, parse_stub_bundle_manifest,
};
use lemmarium_node::rpc::strict_json::{parse_hash32_hex, parse_u64_dec_str};
use lemmarium_protocol::bundles::verify_stub_bundle;
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::LipRegistry;
use lemmarium_protocol::merkle::{JmtTree, merkle_root};
use lemmarium_protocol::snapshot::{SnapshotAnchorHeader, verify_snapshot_payload};
use lemmarium_protocol::state_leaves::MemStateStore;
use lemmarium_protocol::types::{BlockHeader, Network};
use rusqlite::{Connection, TransactionBehavior, params};
use serde_json::{Value, json};

use crate::rpc_client::{
    RpcClient, WS_CONNECT_TIMEOUT_SECS, WS_READ_TIMEOUT_SECS, WS_SEND_TIMEOUT_SECS,
    connect_hardened_ws, read_next_ws_json, send_ws_text_timeout,
};
use crate::verify_helpers::{
    build_genesis_roster_leaves_and_root, load_genesis_file, load_genesis_goals_file,
    params_for_network_and_roster, validate_chain_pin,
};

use super::bundles::{bridge_lagging_bundle_tree, download_and_verify_bundle_chunks};
use super::db::{
    load_and_verify_tip_state, open_catalog_db, persist_roster_history_entry, persist_tip_meta,
};
use super::delta::{active_chain_hash_at, apply_result_block_to_db, count_required_active_stubs};
use super::{
    ArchivedStubMap, CatalogSyncOptions, CatalogSyncReport, CatalogTipState,
    MAX_DECOMPRESSED_BUNDLE_BYTES, RosterHistoryEntry,
};

pub(super) async fn catch_up_result_blocks(
    client: &RpcClient,
    conn: &mut Connection,
    state: &mut CatalogTipState,
    blocks_applied: &mut u64,
) -> Result<(), String> {
    loop {
        let next_from = state
            .height
            .checked_add(1)
            .ok_or_else(|| "catalog height overflow".to_string())?;
        let page = client
            .call(
                "lmr_getBlocks",
                json!({
                    "from_height": next_from.to_string(),
                    "count": 32,
                    "detail": "results"
                }),
            )
            .await?;
        let blocks = page
            .get("blocks")
            .and_then(Value::as_array)
            .ok_or("lmr_getBlocks missing blocks array")?;
        if blocks.is_empty() {
            break;
        }
        for blk in blocks {
            let _ = apply_result_block_to_db(conn, state, blk)?;
            *blocks_applied += 1;
        }
        match page.get("next_height_opt") {
            None | Some(Value::Null) => break,
            Some(nh_val) => {
                let next_h = parse_u64_dec_str(nh_val, "next_height_opt").map_err(|e| e.message)?;
                if next_h != state.height.saturating_add(1) {
                    return Err(format!(
                        "SECURITY VIOLATION: lmr_getBlocks next_height_opt={next_h} != expected {}",
                        state.height.saturating_add(1)
                    ));
                }
            }
        }
    }
    Ok(())
}


/// Extract target block height from a `WS lmr_subscribeHeaders` notification, handling BOTH
/// `event == "header"` (`data.height`) AND `event == "lagged"` (`data.latest_height`) and
/// failing closed on JSON-RPC `error` envelopes (`R2C-09`).
pub(crate) fn extract_watch_notification_height(
    val: &Value,
    expected_sub_id: Option<&str>,
) -> Result<Option<u64>, String> {
    if let Some(err) = val.get("error") {
        return Err(format!("WS lmr_subscribeHeaders error: {err}"));
    }
    if val.get("method").and_then(Value::as_str) != Some("lmr_subscription") {
        return Ok(None);
    }
    let Some(p) = val.get("params") else {
        return Ok(None);
    };
    if let Some(exp_sid) = expected_sub_id
        && p.get("subscription_id").and_then(Value::as_str) != Some(exp_sid)
    {
        return Ok(None);
    }
    let Some(data) = p.get("data") else {
        return Ok(None);
    };
    let event = p.get("event").and_then(Value::as_str);
    let height_val_opt = match event {
        Some("lagged") => data.get("latest_height").or_else(|| data.get("height")),
        _ => data.get("height").or_else(|| data.get("latest_height")),
    };
    match height_val_opt {
        Some(v) if !v.is_null() => {
            let h = parse_u64_dec_str(v, "ws_notification.height").map_err(|e| e.message)?;
            Ok(Some(h))
        }
        _ => Ok(None),
    }
}

pub(super) async fn watch_catalog_headers_with_timeouts(
    client: &RpcClient,
    conn: &mut Connection,
    state: &mut CatalogTipState,
    blocks_applied: &mut u64,
    connect_timeout: Duration,
    read_timeout: Duration,
) -> Result<(), String> {
    let ws_url = client.ws_url();
    let mut ws = connect_hardened_ws(&ws_url, connect_timeout).await?;
    let sub_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "lmr_subscribeHeaders",
        "params": {},
    });
    send_ws_text_timeout(
        &mut ws,
        sub_req.to_string(),
        Duration::from_secs(WS_SEND_TIMEOUT_SECS),
    )
    .await?;

    let mut sub_id: Option<String> = None;
    loop {
        let val = read_next_ws_json(&mut ws, read_timeout, None).await?;
        if let Some(err) = val.get("error") {
            return Err(format!("WS lmr_subscribeHeaders error: {err}"));
        }
        if val.get("id").is_some() {
            let sid = val
                .get("result")
                .and_then(|r| r.get("subscription_id"))
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    "WS lmr_subscribeHeaders response missing result.subscription_id".to_string()
                })?;
            sub_id = Some(sid.to_string());
            continue;
        }
        if let Some(h) = extract_watch_notification_height(&val, sub_id.as_deref())?
            && h > state.height
        {
            catch_up_result_blocks(client, conn, state, blocks_applied).await?;
        }
    }
}

/// Run the 3-step `SPEC-05 §4.3` Zero-Trust Catalog Sync pipeline (`--genesis` /
/// `--trusted-checkpoint` anchored cold boot -> intraday `results` catch-up -> optional hardened
/// WS `--watch`) (`R2C-01`, `R2C-02`, `R2C-03`, `R2C-09`, `R2D-08`).
pub async fn run_catalog_sync(
    client: &RpcClient,
    out_dir: &Path,
    opts: CatalogSyncOptions,
) -> Result<CatalogSyncReport, String> {
    if opts.genesis_goals_path.is_some() && opts.genesis_path.is_none() {
        return Err("--genesis-goals requires --genesis <path>".into());
    }

    let mut conn = open_catalog_db(out_dir)?;
    let status = client.call("lmr_getStatus", json!({})).await?;
    let chain = status
        .get("chain")
        .and_then(Value::as_object)
        .ok_or("lmr_getStatus missing chain")?;
    let network: Network = parse_network(chain.get("network").ok_or("network")?, "network")
        .map_err(|e| e.message)?;
    let genesis_hash =
        parse_hash32_hex(chain.get("genesis_hash").ok_or("genesis_hash")?, "genesis_hash")
            .map_err(|e| e.message)?;
    let chain_context_hash = parse_hash32_hex(
        chain
            .get("chain_context_hash")
            .ok_or("chain_context_hash")?,
        "chain_context_hash",
    )
    .map_err(|e| e.message)?;
    let rpc_latest_height = parse_u64_dec_str(
        chain.get("latest_height").ok_or("latest_height")?,
        "latest_height",
    )
    .map_err(|e| e.message)?;

    let genesis_opt = match opts.genesis_path.as_deref() {
        Some(p) => {
            let g = load_genesis_file(p)?;
            validate_chain_pin(g.network, &g.genesis_hash(), Some(network), Some(&genesis_hash))?;
            Some(g)
        }
        None => None,
    };
    let genesis_goals_opt = match opts.genesis_goals_path.as_deref() {
        Some(p) => Some(load_genesis_goals_file(p)?),
        None => None,
    };

    let mut state = load_and_verify_tip_state(
        &conn,
        network,
        genesis_hash,
        chain_context_hash,
        opts.expected_network,
        opts.expected_genesis_hash.as_ref(),
    )?;
    if let Some(ref g) = genesis_opt {
        let derived_bp = g
            .derive_protocol_params()
            .map_err(|e| format!("invalid protocol params in --genesis: {e}"))?;
        if state.base_params.is_none() {
            conn.execute(
                "INSERT OR REPLACE INTO meta (k, v) VALUES ('genesis_cbor_hex', ?1)",
                params![hex::encode(g.encode_canonical())],
            )
            .map_err(|e| e.to_string())?;
        }
        state.base_params = Some(derived_bp);
    }
    if rpc_latest_height < state.height {
        return Err(format!(
            "SECURITY VIOLATION: RPC latest_height {rpc_latest_height} lags pinned local catalog synced_height {}",
            state.height
        ));
    }

    let mut cold_boot_height = None;
    let mut goals_verified = 0usize;
    let mut stubs_verified = 0usize;

    let needs_cold_boot = state.height == 0
        && (state.tree1_jmt.is_none()
            || state.tree2_jmt.is_none()
            || state.roster_leaves.is_none());

    // Step 1: Anchored cold boot (`--trusted-checkpoint` OR `--genesis [--genesis-goals]`).
    // NEVER bypass JMT or Tree 0 Roster anchoring (`R2C-01`, `R2C-02`)!
    if needs_cold_boot {
        if let Some((cp_height, cp_manifest_sha256)) = opts.trusted_checkpoint {
            if rpc_latest_height < cp_height {
                return Err(format!(
                    "SECURITY VIOLATION: RPC latest_height {rpc_latest_height} < --trusted-checkpoint height {cp_height}"
                ));
            }
            let snap_man_json = client
                .call(
                    "lmr_getBundleManifest",
                    json!({ "kind": "state", "height": cp_height.to_string() }),
                )
                .await
                .map_err(|e| {
                    format!(
                        "cold-boot StateSnapshot manifest unavailable at checkpoint height {cp_height}: {e}"
                    )
                })?;
            let snap_man = parse_state_snapshot_manifest(&snap_man_json)?;
            if snap_man.height != cp_height {
                return Err(format!(
                    "SECURITY VIOLATION: StateSnapshotManifest height {} != --trusted-checkpoint height {cp_height}",
                    snap_man.height
                ));
            }
            if snap_man.manifest_sha256() != cp_manifest_sha256 {
                return Err(format!(
                    "SECURITY VIOLATION: StateSnapshotManifest SHA-256 {} != --trusted-checkpoint {}",
                    hex::encode(snap_man.manifest_sha256()),
                    hex::encode(cp_manifest_sha256)
                ));
            }
            validate_chain_pin(
                snap_man.network,
                &snap_man.genesis_hash,
                Some(network),
                Some(&genesis_hash),
            )?;

            let snap_chunks = download_and_verify_bundle_chunks(
                client,
                "state",
                cp_height,
                snap_man.chunk_size_bytes,
                snap_man.total_payload_bytes,
                &snap_man.chunk_hashes,
            )
            .await?;

            let (genesis_seed, expected_genesis_roster_root, base_params) =
                if let Some(ref g) = genesis_opt {
                    let bp = g
                        .derive_protocol_params()
                        .unwrap_or_else(|_| params_for_network_and_roster(network, g.genesis_seeds.len()));
                    let (_, r0_root) = build_genesis_roster_leaves_and_root(g, &bp)?;
                    (g.genesis_seed, r0_root, bp)
                } else {
                    (
                        [0u8; 32],
                        [0u8; 32],
                        params_for_network_and_roster(network, 0),
                    )
                };

            let snap_payload = verify_snapshot_payload(
                &snap_man,
                &cp_manifest_sha256,
                network,
                &genesis_hash,
                &genesis_seed,
                &expected_genesis_roster_root,
                &snap_chunks,
                &base_params,
                &LipRegistry::new(),
            )
            .map_err(|e| {
                if genesis_opt.is_none() {
                    format!(
                        "SECURITY VIOLATION: StateSnapshot verification failed at height {cp_height}: {e} (if checkpoint lookback reaches height 0/1, supply --genesis <path>)"
                    )
                } else {
                    format!(
                        "SECURITY VIOLATION: StateSnapshot verification failed at height {cp_height}: {e}"
                    )
                }
            })?;

            let SnapshotAnchorHeader::Block {
                header: cp_hdr,
                recovery_bundle,
                ..
            } = snap_payload.anchor_header
            else {
                return Err(
                    "SECURITY VIOLATION: checkpoint StateSnapshot at height >= 1 must carry Block anchor header"
                        .into(),
                );
            };
            let cp_hh = cp_hdr.header_hash();
            let cp_chain_ctx = active_chain_hash_at(&genesis_hash, &recovery_bundle, cp_height);
            if rpc_latest_height == cp_height && cp_chain_ctx != chain_context_hash {
                return Err(format!(
                    "SECURITY VIOLATION: RPC chain_context_hash {} mismatches verified StateSnapshot chain context {}",
                    hex::encode(chain_context_hash),
                    hex::encode(cp_chain_ctx)
                ));
            }

            // Build verified Tree 0, Tree 1, Tree 2 + lookback `headers` & `roster_history`
            let [t0_leaves, t1_leaves, t2_leaves, _t3_leaves] = snap_payload.state_trees.trees;
            let cp_roster_leaves: BTreeMap<Vec<u8>, Vec<u8>> = t0_leaves.into_iter().collect();
            let mut tree1_map: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
            let mut tree1_jmt = JmtTree::new();
            for (k, v) in t1_leaves {
                tree1_jmt.insert_raw(&k, &v);
                tree1_map.insert(k, v);
            }
            let mut tree2_map: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
            let mut tree2_jmt = JmtTree::new();
            for (k, v) in t2_leaves {
                tree2_jmt.insert_raw(&k, &v);
                tree2_map.insert(k, v);
            }
            let mut goals_map: BTreeMap<String, String> = snap_payload
                .active_auxiliary_payloads
                .open_goal_statements
                .into_iter()
                .map(|(gid, raw)| (gid, String::from_utf8_lossy(&raw).into_owned()))
                .collect();
            goals_verified = goals_map.len();

            let mut lookback_headers_by_h: BTreeMap<u64, BlockHeader> = BTreeMap::new();
            for (lh, _) in &snap_payload.certified_lookback_window.headers_sorted {
                lookback_headers_by_h.insert(lh.block_height, lh.clone());
            }
            let mut lookback_rosters_by_h: BTreeMap<u64, BTreeMap<Vec<u8>, Vec<u8>>> =
                BTreeMap::new();
            let mut roster_history_entries: Vec<RosterHistoryEntry> = Vec::new();
            for (rh, raw_leaves) in snap_payload.certified_lookback_window.rosters_sorted {
                let rmap: BTreeMap<Vec<u8>, Vec<u8>> = raw_leaves.into_iter().collect();
                let (seed_at_rh, hh_at_rh) = if rh == 0 {
                    let gsh = lookback_headers_by_h
                        .get(&1)
                        .map(|h1| h1.prev_block_hash)
                        .unwrap_or([0u8; 32]);
                    (genesis_seed, gsh)
                } else if let Some(lh) = lookback_headers_by_h.get(&rh) {
                    (lh.next_block_seed, lh.header_hash())
                } else {
                    continue;
                };
                lookback_rosters_by_h.insert(rh, rmap.clone());
                if seed_at_rh != [0u8; 32] {
                    roster_history_entries.push((rh, rmap, seed_at_rh, hh_at_rh));
                }
            }

            // Populate verified `active_stubs` + `transitive_axioms_json` from `StubBundle` (`R2D-08`)
            let required_active_stubs = count_required_active_stubs(&tree1_map)?;
            let mut stubs_map: BTreeMap<String, String> = BTreeMap::new();
            let mut stub_axioms_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
            let mut archived_stubs_map: ArchivedStubMap = BTreeMap::new();
            let mut archived_goals_map: BTreeMap<String, String> = BTreeMap::new();
            let mut extra_bridged_headers: Vec<(u64, Hash32, Value)> = Vec::new();

            let exact_stub_man_res = client
                .call(
                    "lmr_getBundleManifest",
                    json!({ "kind": "stubs", "height": cp_height.to_string() }),
                )
                .await;
            match exact_stub_man_res {
                Ok(s_man_json) => {
                    let s_man = parse_stub_bundle_manifest(&s_man_json)?;
                    let s_chunks = download_and_verify_bundle_chunks(
                        client,
                        "stubs",
                        s_man.height,
                        s_man.chunk_size_bytes,
                        s_man.total_payload_bytes,
                        &s_man.chunk_hashes,
                    )
                    .await?;
                    let s_payload = verify_stub_bundle(
                        &s_man,
                        network,
                        &genesis_hash,
                        cp_height,
                        &cp_hh,
                        &cp_hdr.stubs_merkle_root,
                        &s_chunks,
                        |z| decompress_bundle_zstd(z, MAX_DECOMPRESSED_BUNDLE_BYTES),
                    )
                    .map_err(|e| format!("ZERO-TRUST StubBundle verification failed: {e}"))?;
                    for (cid, raw) in s_payload.active_stubs_sorted {
                        stubs_map.insert(hex::encode(cid), String::from_utf8_lossy(&raw).into_owned());
                    }
                    for (cid, axioms) in s_payload.active_stub_axioms_sorted {
                        stub_axioms_map.insert(hex::encode(cid), axioms);
                    }
                    stubs_verified = stubs_map.len();
                }
                Err(exact_err) if required_active_stubs > 0 => {
                    // Fallback: check if latest StubBundle sits at a verified lookback height `H_s < cp_height`
                    let latest_s_json = client
                        .call("lmr_getBundleManifest", json!({ "kind": "stubs" }))
                        .await
                        .map_err(|e| {
                            format!(
                                "SECURITY VIOLATION: StateSnapshot at height {cp_height} has {required_active_stubs} active stub(s) but StubBundle is unavailable (at {cp_height}: {exact_err}; latest: {e})"
                            )
                        })?;
                    let s_man = parse_stub_bundle_manifest(&latest_s_json)?;
                    let Some(s_hdr) = lookback_headers_by_h.get(&s_man.height) else {
                        return Err(format!(
                            "SECURITY VIOLATION: StateSnapshot at height {cp_height} requires StubBundle at {cp_height} or within verified lookback window, got StubBundle height {}",
                            s_man.height
                        ));
                    };
                    let Some(s_roster_leaves) = lookback_rosters_by_h.get(&s_man.height) else {
                        return Err(format!(
                            "SECURITY VIOLATION: missing verified lookback roster at StubBundle height {}",
                            s_man.height
                        ));
                    };
                    let s_hh = s_hdr.header_hash();
                    let s_chunks = download_and_verify_bundle_chunks(
                        client,
                        "stubs",
                        s_man.height,
                        s_man.chunk_size_bytes,
                        s_man.total_payload_bytes,
                        &s_man.chunk_hashes,
                    )
                    .await?;
                    let s_payload = verify_stub_bundle(
                        &s_man,
                        network,
                        &genesis_hash,
                        s_man.height,
                        &s_hh,
                        &s_hdr.stubs_merkle_root,
                        &s_chunks,
                        |z| decompress_bundle_zstd(z, MAX_DECOMPRESSED_BUNDLE_BYTES),
                    )
                    .map_err(|e| format!("ZERO-TRUST StubBundle verification failed: {e}"))?;

                    let mut bridge_t1_map: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
                    let mut bridge_t1_jmt = JmtTree::new();
                    for (k, v) in s_payload.tree1_leaves_sorted {
                        bridge_t1_jmt.insert_raw(&k, &v);
                        bridge_t1_map.insert(k, v);
                    }
                    for (cid, raw) in s_payload.active_stubs_sorted {
                        stubs_map.insert(hex::encode(cid), String::from_utf8_lossy(&raw).into_owned());
                    }
                    for (cid, axioms) in s_payload.active_stub_axioms_sorted {
                        stub_axioms_map.insert(hex::encode(cid), axioms);
                    }
                    bridge_lagging_bundle_tree(
                        client,
                        network,
                        &genesis_hash,
                        &cp_chain_ctx,
                        Some(&base_params),
                        s_man.height,
                        s_hh,
                        s_hdr.next_block_seed,
                        s_roster_leaves.clone(),
                        cp_height,
                        cp_hh,
                        true,
                        &mut bridge_t1_map,
                        &mut bridge_t1_jmt,
                        &mut stubs_map,
                        &mut stub_axioms_map,
                        &mut archived_stubs_map,
                        &mut tree2_map,
                        &mut tree2_jmt,
                        &mut goals_map,
                        &mut archived_goals_map,
                        &mut extra_bridged_headers,
                    )
                    .await?;
                    if bridge_t1_jmt.root() != cp_hdr.stubs_merkle_root {
                        return Err(
                            "SECURITY VIOLATION: bridged StubBundle Tree 1 root mismatches StateSnapshot stubs_merkle_root"
                                .into(),
                        );
                    }
                    tree1_map = bridge_t1_map;
                    tree1_jmt = bridge_t1_jmt;
                    stubs_verified = stubs_map.len();
                }
                Err(_) => {
                    // 0 required active stubs at cp_height: empty active_stubs is exact!
                    stubs_verified = 0;
                }
            }

            if tree1_jmt.root() != cp_hdr.stubs_merkle_root
                || tree2_jmt.root() != cp_hdr.goals_state_merkle_root
            {
                return Err(
                    "SECURITY VIOLATION: cold-boot Tree 1 / Tree 2 roots mismatch verified checkpoint header"
                        .into(),
                );
            }

            let cp_hh_hex = hex::encode(cp_hh);
            let cp_seed_hex = hex::encode(cp_hdr.next_block_seed);

            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| e.to_string())?;
            for lh in lookback_headers_by_h.values() {
                tx.execute(
                    "INSERT OR REPLACE INTO headers (height, header_hash, header_json) VALUES (?1, ?2, ?3)",
                    params![
                        lh.block_height as i64,
                        hex::encode(lh.header_hash()),
                        block_header_to_json(lh).to_string()
                    ],
                )
                .map_err(|e| e.to_string())?;
            }
            for (h, hh, hdr_j) in &extra_bridged_headers {
                tx.execute(
                    "INSERT OR REPLACE INTO headers (height, header_hash, header_json) VALUES (?1, ?2, ?3)",
                    params![*h as i64, hex::encode(hh), hdr_j.to_string()],
                )
                .map_err(|e| e.to_string())?;
            }
            for (rh, rleaves, rseed, rhh) in &roster_history_entries {
                persist_roster_history_entry(
                    &tx,
                    *rh,
                    rleaves,
                    &hex::encode(rseed),
                    &hex::encode(rhh),
                    None,
                )?;
            }
            persist_roster_history_entry(
                &tx,
                cp_height,
                &cp_roster_leaves,
                &cp_seed_hex,
                &cp_hh_hex,
                None,
            )?;
            for (k, v) in &tree2_map {
                tx.execute(
                    "INSERT OR REPLACE INTO tree2_leaves (key_hex, val_cbor_hex) VALUES (?1, ?2)",
                    params![hex::encode(k), hex::encode(v)],
                )
                .map_err(|e| e.to_string())?;
            }
            for (gid, stmt) in &goals_map {
                tx.execute(
                    "INSERT OR REPLACE INTO open_goal_statements (goal_id, statement_utf8) VALUES (?1, ?2)",
                    params![gid, stmt],
                )
                .map_err(|e| e.to_string())?;
            }
            for (k, v) in &tree1_map {
                tx.execute(
                    "INSERT OR REPLACE INTO tree1_leaves (key_hex, val_cbor_hex) VALUES (?1, ?2)",
                    params![hex::encode(k), hex::encode(v)],
                )
                .map_err(|e| e.to_string())?;
            }
            for (cid_hex, stub_utf8) in &stubs_map {
                let axioms_json = stub_axioms_map
                    .get(cid_hex)
                    .map(serde_json::to_string)
                    .transpose()
                    .map_err(|e| e.to_string())?;
                tx.execute(
                    "INSERT OR REPLACE INTO active_stubs (tx_cid, stub_lean_utf8, transitive_axioms_json) VALUES (?1, ?2, ?3)",
                    params![cid_hex, stub_utf8, axioms_json],
                )
                .map_err(|e| e.to_string())?;
            }
            for (cid_hex, (stub_utf8, axioms_json)) in &archived_stubs_map {
                tx.execute(
                    "INSERT OR REPLACE INTO archived_stubs (tx_cid, stub_lean_utf8, transitive_axioms_json) VALUES (?1, ?2, ?3)",
                    params![cid_hex, stub_utf8, axioms_json.as_deref()],
                )
                .map_err(|e| e.to_string())?;
            }
            for (gid, stmt) in &archived_goals_map {
                tx.execute(
                    "INSERT OR REPLACE INTO archived_goal_statements (goal_id, statement_utf8) VALUES (?1, ?2)",
                    params![gid, stmt],
                )
                .map_err(|e| e.to_string())?;
            }
            persist_tip_meta(
                &tx,
                network,
                &genesis_hash,
                cp_height,
                &cp_hh_hex,
                &cp_seed_hex,
                true,
                Some(&cp_roster_leaves),
            )?;
            tx.commit().map_err(|e| e.to_string())?;

            cold_boot_height = Some(cp_height);
            state.height = cp_height;
            state.header_hash = cp_hh;
            state.next_block_seed = cp_hdr.next_block_seed;
            state.tree1_jmt = Some(tree1_jmt);
            state.tree2_jmt = Some(tree2_jmt);
            state.roster_leaves = Some(cp_roster_leaves);
        } else if let Some(genesis) = genesis_opt {
            let goals_opt = match genesis_goals_opt {
                Some(gg) => Some(gg),
                None if genesis.genesis_goals_merkle_root == merkle_root(&[]) => Some(Vec::new()),
                None => None,
            };
            if let Some(goals) = goals_opt {
                let params0 = genesis
                    .derive_protocol_params()
                    .unwrap_or_else(|_| params_for_network_and_roster(network, genesis.genesis_seeds.len()));
                let (mem0, roots0) = MemStateStore::from_genesis(&genesis, &goals, &params0)
                    .map_err(|e| {
                        format!(
                            "SECURITY VIOLATION: failed to derive State[0] from --genesis / --genesis-goals: {e}"
                        )
                    })?;
                let roster0_leaves = mem0.trees()[0].clone();
                let tree1_jmt = JmtTree::new();
                let tree2_map = mem0.trees()[2].clone();
                let mut tree2_jmt = JmtTree::new();
                for (k, v) in &tree2_map {
                    tree2_jmt.insert_raw(k, v);
                }
                let gsh_hex = hex::encode(roots0.genesis_state_hash);
                let gseed_hex = hex::encode(genesis.genesis_seed);

                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(|e| e.to_string())?;
                for (k, v) in &tree2_map {
                    tx.execute(
                        "INSERT OR REPLACE INTO tree2_leaves (key_hex, val_cbor_hex) VALUES (?1, ?2)",
                        params![hex::encode(k), hex::encode(v)],
                    )
                    .map_err(|e| e.to_string())?;
                }
                for g in &goals {
                    tx.execute(
                        "INSERT OR REPLACE INTO open_goal_statements (goal_id, statement_utf8) VALUES (?1, ?2)",
                        params![
                            g.goal_id.as_str(),
                            String::from_utf8_lossy(&g.statement_raw_bytes).into_owned()
                        ],
                    )
                    .map_err(|e| e.to_string())?;
                }
                persist_roster_history_entry(&tx, 0, &roster0_leaves, &gseed_hex, &gsh_hex, None)?;
                persist_tip_meta(
                    &tx,
                    network,
                    &genesis_hash,
                    0,
                    &gsh_hex,
                    &gseed_hex,
                    true,
                    Some(&roster0_leaves),
                )?;
                tx.commit().map_err(|e| e.to_string())?;

                cold_boot_height = Some(0);
                goals_verified = goals.len();
                state.height = 0;
                state.header_hash = roots0.genesis_state_hash;
                state.next_block_seed = genesis.genesis_seed;
                state.tree1_jmt = Some(tree1_jmt);
                state.tree2_jmt = Some(tree2_jmt);
                state.roster_leaves = Some(roster0_leaves);
            } else if rpc_latest_height == 0 {
                // R2C-02: Do NOT write `verified_jmt_trees = "0"` and do NOT enter Step 2!
                if opts.watch {
                    return Err(
                        "SECURITY VIOLATION: cannot --watch at height 0 without --genesis-goals matching genesis_goals_merkle_root"
                            .into(),
                    );
                }
                return Ok(CatalogSyncReport {
                    cold_boot_height: None,
                    goals_verified: 0,
                    stubs_verified: 0,
                    blocks_applied: 0,
                    synced_height: 0,
                });
            } else {
                return Err(
                    "SECURITY VIOLATION: --genesis has non-empty genesis_goals_merkle_root; pass --genesis-goals <path> for height-0 replay or --trusted-checkpoint <height>:<manifest_sha256>"
                        .into(),
                );
            }
        } else if rpc_latest_height == 0 {
            // R2C-02: Never write `verified_jmt_trees = "0"` and never enter Step 2 without verified JMT/Roster!
            if opts.watch {
                return Err(
                    "SECURITY VIOLATION: cannot --watch at height 0 without initialized genesis state (--genesis [--genesis-goals])"
                        .into(),
                );
            }
            return Ok(CatalogSyncReport {
                cold_boot_height: None,
                goals_verified: 0,
                stubs_verified: 0,
                blocks_applied: 0,
                synced_height: 0,
            });
        } else {
            // R2C-01: Fail closed when cold-booting at height > 0 without cryptographic anchor!
            return Err(format!(
                "SECURITY VIOLATION: cold-booting catalog at height {rpc_latest_height} requires a cryptographic trust anchor (--genesis <path> [--genesis-goals <path>] or --trusted-checkpoint <height>:<manifest_sha256>)"
            ));
        }
    }

    // Step 2: Intraday delta catch-up via `lmr_getBlocks(detail = "results", count = 32)`
    let mut blocks_applied = 0u64;
    catch_up_result_blocks(client, &mut conn, &mut state, &mut blocks_applied).await?;

    // Step 3: Optional `--watch` live hardened WebSocket incremental header merge (`R2C-09`)
    if opts.watch {
        watch_catalog_headers_with_timeouts(
            client,
            &mut conn,
            &mut state,
            &mut blocks_applied,
            Duration::from_secs(WS_CONNECT_TIMEOUT_SECS),
            Duration::from_secs(WS_READ_TIMEOUT_SECS),
        )
        .await?;
    }

    Ok(CatalogSyncReport {
        cold_boot_height,
        goals_verified,
        stubs_verified,
        blocks_applied,
        synced_height: state.height,
    })
}
