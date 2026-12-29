//! `SPEC-05 §4.3`: Zero-Trust Local Catalog Synchronizer (`GoalBundle` + `StubBundle` cold boot
//! -> `lmr_getBlocks(detail = "results")` intraday catch-up -> `WS lmr_subscribeHeaders` live merge).

use std::fs;
use std::path::Path;

use futures_util::{SinkExt, StreamExt};
use lemmarium_crypto::Hash32;
use lemmarium_node::bundles::decompress_bundle_zstd;
use lemmarium_node::rpc::codec::{parse_block_header, parse_network};
use lemmarium_node::rpc::strict_json::{parse_hash32_hex, parse_u8_int, parse_u32_int, parse_u64_dec_str};
use lemmarium_protocol::bundles::{
    GoalBundleManifest, StubBundleManifest, verify_goal_bundle, verify_stub_bundle,
};
use lemmarium_protocol::types::Network;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;

use crate::rpc_client::RpcClient;

const MAX_DECOMPRESSED_BUNDLE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct CatalogSyncReport {
    pub cold_boot_height: Option<u64>,
    pub goals_verified: usize,
    pub stubs_verified: usize,
    pub blocks_applied: u64,
    pub synced_height: u64,
}

fn open_catalog_db(out_dir: &Path) -> Result<Connection, String> {
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    let db_path = out_dir.join("catalog.sqlite");
    let conn = Connection::open(&db_path).map_err(|e| e.to_string())?;
    conn.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;
        CREATE TABLE IF NOT EXISTS meta (
            k TEXT PRIMARY KEY,
            v TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS headers (
            height INTEGER PRIMARY KEY,
            header_hash TEXT NOT NULL,
            header_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS tree1_leaves (
            key_hex TEXT PRIMARY KEY,
            val_cbor_hex TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS tree2_leaves (
            key_hex TEXT PRIMARY KEY,
            val_cbor_hex TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS active_stubs (
            tx_cid TEXT PRIMARY KEY,
            stub_lean_utf8 TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS open_goal_statements (
            goal_id TEXT PRIMARY KEY,
            statement_utf8 TEXT NOT NULL
        );
        ",
    )
    .map_err(|e| e.to_string())?;
    Ok(conn)
}

fn get_synced_height(conn: &Connection) -> u64 {
    conn.query_row("SELECT v FROM meta WHERE k = 'synced_height'", [], |r| {
        r.get::<_, String>(0)
    })
    .optional()
    .ok()
    .flatten()
    .and_then(|s| s.parse::<u64>().ok())
    .unwrap_or(0)
}

fn parse_goal_manifest_json(val: &Value) -> Result<GoalBundleManifest, String> {
    let o = val.as_object().ok_or("GoalBundleManifest must be object")?;
    let hashes_arr = o
        .get("chunk_hashes")
        .and_then(Value::as_array)
        .ok_or("missing chunk_hashes")?;
    let mut chunk_hashes = Vec::with_capacity(hashes_arr.len());
    for h in hashes_arr {
        chunk_hashes.push(parse_hash32_hex(h, "chunk_hashes").map_err(|e| e.message)?);
    }
    Ok(GoalBundleManifest {
        version: parse_u8_int(o.get("version").ok_or("version")?, "version").map_err(|e| e.message)?,
        network: parse_network(o.get("network").ok_or("network")?, "network")
            .map_err(|e| e.message)?,
        genesis_hash: parse_hash32_hex(o.get("genesis_hash").ok_or("genesis_hash")?, "genesis_hash")
            .map_err(|e| e.message)?,
        height: parse_u64_dec_str(o.get("height").ok_or("height")?, "height")
            .map_err(|e| e.message)?,
        block_header_hash: parse_hash32_hex(
            o.get("block_header_hash").ok_or("block_header_hash")?,
            "block_header_hash",
        )
        .map_err(|e| e.message)?,
        goals_state_merkle_root: parse_hash32_hex(
            o.get("goals_state_merkle_root")
                .ok_or("goals_state_merkle_root")?,
            "goals_state_merkle_root",
        )
        .map_err(|e| e.message)?,
        goal_count: parse_u64_dec_str(o.get("goal_count").ok_or("goal_count")?, "goal_count")
            .map_err(|e| e.message)?,
        open_goal_count: parse_u64_dec_str(
            o.get("open_goal_count").ok_or("open_goal_count")?,
            "open_goal_count",
        )
        .map_err(|e| e.message)?,
        chunk_size_bytes: parse_u32_int(
            o.get("chunk_size_bytes").ok_or("chunk_size_bytes")?,
            "chunk_size_bytes",
        )
        .map_err(|e| e.message)?,
        total_payload_bytes: parse_u64_dec_str(
            o.get("total_payload_bytes").ok_or("total_payload_bytes")?,
            "total_payload_bytes",
        )
        .map_err(|e| e.message)?,
        chunk_hashes,
    })
}

fn parse_stub_manifest_json(val: &Value) -> Result<StubBundleManifest, String> {
    let o = val.as_object().ok_or("StubBundleManifest must be object")?;
    let hashes_arr = o
        .get("chunk_hashes")
        .and_then(Value::as_array)
        .ok_or("missing chunk_hashes")?;
    let mut chunk_hashes = Vec::with_capacity(hashes_arr.len());
    for h in hashes_arr {
        chunk_hashes.push(parse_hash32_hex(h, "chunk_hashes").map_err(|e| e.message)?);
    }
    Ok(StubBundleManifest {
        version: parse_u8_int(o.get("version").ok_or("version")?, "version").map_err(|e| e.message)?,
        network: parse_network(o.get("network").ok_or("network")?, "network")
            .map_err(|e| e.message)?,
        genesis_hash: parse_hash32_hex(o.get("genesis_hash").ok_or("genesis_hash")?, "genesis_hash")
            .map_err(|e| e.message)?,
        height: parse_u64_dec_str(o.get("height").ok_or("height")?, "height")
            .map_err(|e| e.message)?,
        block_header_hash: parse_hash32_hex(
            o.get("block_header_hash").ok_or("block_header_hash")?,
            "block_header_hash",
        )
        .map_err(|e| e.message)?,
        stubs_merkle_root: parse_hash32_hex(
            o.get("stubs_merkle_root").ok_or("stubs_merkle_root")?,
            "stubs_merkle_root",
        )
        .map_err(|e| e.message)?,
        active_stub_count: parse_u64_dec_str(
            o.get("active_stub_count").ok_or("active_stub_count")?,
            "active_stub_count",
        )
        .map_err(|e| e.message)?,
        chunk_size_bytes: parse_u32_int(
            o.get("chunk_size_bytes").ok_or("chunk_size_bytes")?,
            "chunk_size_bytes",
        )
        .map_err(|e| e.message)?,
        total_payload_bytes: parse_u64_dec_str(
            o.get("total_payload_bytes").ok_or("total_payload_bytes")?,
            "total_payload_bytes",
        )
        .map_err(|e| e.message)?,
        chunk_hashes,
    })
}

async fn fetch_verified_header(
    client: &RpcClient,
    height: u64,
) -> Result<(Hash32, lemmarium_protocol::types::BlockHeader, Value), String> {
    let page = client
        .call(
            "lmr_getBlocks",
            json!({ "from_height": height.to_string(), "count": 1, "detail": "headers" }),
        )
        .await?;
    let blk = page
        .get("blocks")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .ok_or_else(|| format!("BlockHeader #{height} not returned by RPC"))?;
    let hdr_json = blk.get("header").ok_or("missing header field")?;
    let hdr = parse_block_header(hdr_json).map_err(|e| e.message)?;
    let hh = hdr.header_hash();
    Ok((hh, hdr, hdr_json.clone()))
}

fn apply_result_block_to_db(conn: &mut Connection, blk: &Value) -> Result<u64, String> {
    let height = parse_u64_dec_str(blk.get("height").ok_or("missing height")?, "height")
        .map_err(|e| e.message)?;
    let hdr_json = blk.get("header").ok_or("missing header")?;
    let hdr = parse_block_header(hdr_json).map_err(|e| e.message)?;
    let hh_hex = hex::encode(hdr.header_hash());

    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| e.to_string())?;
    tx.execute(
        "INSERT OR REPLACE INTO headers (height, header_hash, header_json) VALUES (?1, ?2, ?3)",
        params![height as i64, hh_hex, hdr_json.to_string()],
    )
    .map_err(|e| e.to_string())?;

    if let Some(deltas) = blk.get("state_deltas").and_then(Value::as_object) {
        if let Some(t1) = deltas
            .get("tree1_stub_and_name_changes")
            .and_then(Value::as_array)
        {
            for item in t1 {
                if let Some(kh) = item.get("leaf_key_hex").and_then(Value::as_str) {
                    match item.get("leaf_value_cbor_hex").and_then(Value::as_str) {
                        Some(vh) => {
                            tx.execute(
                                "INSERT OR REPLACE INTO tree1_leaves (key_hex, val_cbor_hex) VALUES (?1, ?2)",
                                params![kh, vh],
                            )
                            .map_err(|e| e.to_string())?;
                        }
                        None => {
                            tx.execute("DELETE FROM tree1_leaves WHERE key_hex = ?1", params![kh])
                                .map_err(|e| e.to_string())?;
                        }
                    }
                }
            }
        }
        if let Some(t2) = deltas.get("tree2_goal_changes").and_then(Value::as_array) {
            for item in t2 {
                if let Some(kh) = item.get("leaf_key_hex").and_then(Value::as_str) {
                    match item.get("leaf_value_cbor_hex").and_then(Value::as_str) {
                        Some(vh) => {
                            tx.execute(
                                "INSERT OR REPLACE INTO tree2_leaves (key_hex, val_cbor_hex) VALUES (?1, ?2)",
                                params![kh, vh],
                            )
                            .map_err(|e| e.to_string())?;
                        }
                        None => {
                            tx.execute("DELETE FROM tree2_leaves WHERE key_hex = ?1", params![kh])
                                .map_err(|e| e.to_string())?;
                        }
                    }
                }
            }
        }
    }

    if let Some(recs) = blk.get("executed_records").and_then(Value::as_array) {
        for rec in recs {
            let cid = rec.get("tx_cid").and_then(Value::as_str).unwrap_or("");
            if let Some(stub_utf8) = rec.get("stub_lean_utf8_opt").and_then(Value::as_str)
                && !cid.is_empty()
            {
                tx.execute(
                    "INSERT OR REPLACE INTO active_stubs (tx_cid, stub_lean_utf8) VALUES (?1, ?2)",
                    params![cid, stub_utf8],
                )
                .map_err(|e| e.to_string())?;
            }
            if let Some(stmts) = rec.get("goal_statements_utf8").and_then(Value::as_array)
                && let Some(ph) = rec
                    .get("tx_header")
                    .and_then(|h| h.get("payload_head"))
                    .and_then(Value::as_object)
            {
                match ph.get("type").and_then(Value::as_str) {
                    Some("goal_create") => {
                        if let (Some(gid), Some(s)) = (
                            ph.get("goal_id").and_then(Value::as_str),
                            stmts.first().and_then(Value::as_str),
                        ) {
                            tx.execute(
                                "INSERT OR REPLACE INTO open_goal_statements (goal_id, statement_utf8) VALUES (?1, ?2)",
                                params![gid, s],
                            )
                            .map_err(|e| e.to_string())?;
                        }
                    }
                    Some("goal_decompose") => {
                        if let Some(subs) = ph.get("subgoals").and_then(Value::as_array) {
                            for (sub, s_val) in subs.iter().zip(stmts.iter()) {
                                if let (Some(gid), Some(s)) = (
                                    sub.get("goal_id").and_then(Value::as_str),
                                    s_val.as_str(),
                                ) {
                                    tx.execute(
                                        "INSERT OR REPLACE INTO open_goal_statements (goal_id, statement_utf8) VALUES (?1, ?2)",
                                        params![gid, s],
                                    )
                                    .map_err(|e| e.to_string())?;
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    tx.execute(
        "INSERT OR REPLACE INTO meta (k, v) VALUES ('synced_height', ?1)",
        params![height.to_string()],
    )
    .map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())?;
    Ok(height)
}

/// Run the 3-step `SPEC-05 §4.3` Zero-Trust Catalog Sync pipeline (`cold bundles -> intraday results -> optional WS watch`).
pub async fn run_catalog_sync(
    client: &RpcClient,
    out_dir: &Path,
    watch: bool,
) -> Result<CatalogSyncReport, String> {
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

    let mut cur_height = get_synced_height(&conn);
    let mut cold_boot_height = None;
    let mut goals_verified = 0usize;
    let mut stubs_verified = 0usize;

    // Step 1: Cold boot from zero-trust verified `GoalBundle` + `StubBundle` when DB is fresh!
    if cur_height == 0 {
        let g_man_res = client
            .call("lmr_getBundleManifest", json!({ "kind": "goals" }))
            .await;
        let s_man_res = client
            .call("lmr_getBundleManifest", json!({ "kind": "stubs" }))
            .await;

        if let (Ok(g_man_json), Ok(s_man_json)) = (g_man_res, s_man_res) {
            let g_man = parse_goal_manifest_json(&g_man_json)?;
            let s_man = parse_stub_manifest_json(&s_man_json)?;

            let mut g_chunks = Vec::with_capacity(g_man.chunk_hashes.len());
            for i in 0..g_man.chunk_hashes.len() {
                g_chunks.push(client.get_bundle_chunk("goals", g_man.height, i).await?);
            }
            let (g_hh, g_hdr, g_hdr_json) = fetch_verified_header(client, g_man.height).await?;
            let g_payload = verify_goal_bundle(
                &g_man,
                network,
                &genesis_hash,
                &g_hh,
                &g_hdr.goals_state_merkle_root,
                &g_chunks,
                |z| decompress_bundle_zstd(z, MAX_DECOMPRESSED_BUNDLE_BYTES),
            )
            .map_err(|e| format!("ZERO-TRUST GoalBundle verification failed: {e}"))?;

            let mut s_chunks = Vec::with_capacity(s_man.chunk_hashes.len());
            for i in 0..s_man.chunk_hashes.len() {
                s_chunks.push(client.get_bundle_chunk("stubs", s_man.height, i).await?);
            }
            let (s_hh, s_hdr, s_hdr_json) = if s_man.height == g_man.height {
                (g_hh, g_hdr, g_hdr_json.clone())
            } else {
                fetch_verified_header(client, s_man.height).await?
            };
            let s_payload = verify_stub_bundle(
                &s_man,
                network,
                &genesis_hash,
                &s_hh,
                &s_hdr.stubs_merkle_root,
                &s_chunks,
                |z| decompress_bundle_zstd(z, MAX_DECOMPRESSED_BUNDLE_BYTES),
            )
            .map_err(|e| format!("ZERO-TRUST StubBundle verification failed: {e}"))?;

            goals_verified = g_payload.open_goal_statements_sorted.len();
            stubs_verified = s_payload.active_stubs_sorted.len();
            let boot_h = g_man.height.min(s_man.height);

            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| e.to_string())?;
            tx.execute(
                "INSERT OR REPLACE INTO headers (height, header_hash, header_json) VALUES (?1, ?2, ?3)",
                params![g_man.height as i64, hex::encode(g_hh), g_hdr_json.to_string()],
            )
            .map_err(|e| e.to_string())?;
            tx.execute(
                "INSERT OR REPLACE INTO headers (height, header_hash, header_json) VALUES (?1, ?2, ?3)",
                params![s_man.height as i64, hex::encode(s_hh), s_hdr_json.to_string()],
            )
            .map_err(|e| e.to_string())?;
            for (k, v) in &g_payload.tree2_leaves_sorted {
                tx.execute(
                    "INSERT OR REPLACE INTO tree2_leaves (key_hex, val_cbor_hex) VALUES (?1, ?2)",
                    params![hex::encode(k), hex::encode(v)],
                )
                .map_err(|e| e.to_string())?;
            }
            for (gid, stmt) in &g_payload.open_goal_statements_sorted {
                tx.execute(
                    "INSERT OR REPLACE INTO open_goal_statements (goal_id, statement_utf8) VALUES (?1, ?2)",
                    params![gid, String::from_utf8_lossy(stmt).as_ref()],
                )
                .map_err(|e| e.to_string())?;
            }
            for (k, v) in &s_payload.tree1_leaves_sorted {
                tx.execute(
                    "INSERT OR REPLACE INTO tree1_leaves (key_hex, val_cbor_hex) VALUES (?1, ?2)",
                    params![hex::encode(k), hex::encode(v)],
                )
                .map_err(|e| e.to_string())?;
            }
            for (cid, stub_raw) in &s_payload.active_stubs_sorted {
                tx.execute(
                    "INSERT OR REPLACE INTO active_stubs (tx_cid, stub_lean_utf8) VALUES (?1, ?2)",
                    params![hex::encode(cid), String::from_utf8_lossy(stub_raw).as_ref()],
                )
                .map_err(|e| e.to_string())?;
            }
            tx.execute(
                "INSERT OR REPLACE INTO meta (k, v) VALUES ('synced_height', ?1)",
                params![boot_h.to_string()],
            )
            .map_err(|e| e.to_string())?;
            tx.commit().map_err(|e| e.to_string())?;

            cold_boot_height = Some(boot_h);
            cur_height = boot_h;
        }
    }

    // Step 2: Intraday delta catch-up via `lmr_getBlocks(detail = "results", count = 64)`
    let mut blocks_applied = 0u64;
    loop {
        let next_from = cur_height + 1;
        let page = client
            .call(
                "lmr_getBlocks",
                json!({
                    "from_height": next_from.to_string(),
                    "count": 64,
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
            cur_height = apply_result_block_to_db(&mut conn, blk)?;
            blocks_applied += 1;
        }
        if page
            .get("next_height_opt")
            .is_none_or(|v| v.is_null())
        {
            break;
        }
    }

    // Step 3: Optional `--watch` live WebSocket incremental header merge
    if watch {
        let ws_url = client.ws_url();
        let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url)
            .await
            .map_err(|e| format!("WS connect {ws_url} failed: {e}"))?;
        let sub_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "lmr_subscribeHeaders",
            "params": {},
        });
        ws.send(Message::Text(sub_req.to_string().into()))
            .await
            .map_err(|e| e.to_string())?;
        while let Some(msg_res) = ws.next().await {
            let Ok(Message::Text(txt)) = msg_res else {
                continue;
            };
            let Ok(val) = serde_json::from_str::<Value>(&txt) else {
                continue;
            };
            if val.get("method").and_then(Value::as_str) == Some("lmr_subscription")
                && let Some(h_str) = val
                    .get("params")
                    .and_then(|p| p.get("data"))
                    .and_then(|d| d.get("height"))
                    .and_then(Value::as_str)
                && let Ok(h) = h_str.parse::<u64>()
                && h > cur_height
            {
                let page = client
                    .call(
                        "lmr_getBlocks",
                        json!({
                            "from_height": (cur_height + 1).to_string(),
                            "count": 64,
                            "detail": "results"
                        }),
                    )
                    .await?;
                if let Some(blocks) = page.get("blocks").and_then(Value::as_array) {
                    for blk in blocks {
                        cur_height = apply_result_block_to_db(&mut conn, blk)?;
                        blocks_applied += 1;
                    }
                }
            }
        }
    }

    Ok(CatalogSyncReport {
        cold_boot_height,
        goals_verified,
        stubs_verified,
        blocks_applied,
        synced_height: cur_height,
    })
}
