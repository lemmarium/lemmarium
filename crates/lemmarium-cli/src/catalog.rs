//! `SPEC-05 §4.3`: Zero-Trust Local Catalog Synchronizer (`GoalBundle` + `StubBundle` cold boot
//! -> `lmr_getBlocks(detail = "results")` intraday catch-up -> `WS lmr_subscribeHeaders` live merge),
//! hardened with chain pinning, streaming chunk SHA-256 verification, contiguous hash-chain /
//! `FinalityCert` verification, incremental 256-bit JMT verification, and content-hash binding
//! (`P3C-01`, `P3C-07`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use futures_util::{SinkExt, StreamExt};
use lemmarium_crypto::{Hash32, NodeId, sha256};
use lemmarium_node::bundles::decompress_bundle_zstd;
use lemmarium_node::rpc::codec::{
    network_to_str, parse_block_header, parse_goal_bundle_manifest, parse_network,
    parse_stub_bundle_manifest, parse_tx_header,
};
use lemmarium_node::rpc::strict_json::{parse_hash32_hex, parse_hash32_str, parse_u64_dec_str};
use lemmarium_protocol::bundles::{verify_goal_bundle, verify_stub_bundle};
use lemmarium_protocol::cbor::{CanonicalCbor, decode_strict_cbor};
use lemmarium_protocol::merkle::JmtTree;
use lemmarium_protocol::snapshot::MAX_SNAPSHOT_CHUNK_BYTES;
use lemmarium_protocol::state_leaves::{
    GoalLeaf, PREFIX_GOAL, PREFIX_STUB, RosterNodeLeaf, StubLeaf, key_hash32, key_str,
};
use lemmarium_protocol::types::{BlockHeader, Network, TxPayloadHead};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;

use crate::rpc_client::{MAX_WS_TEXT_FRAME_BYTES, RpcClient};
use crate::verify_helpers::{
    params_for_network_and_roster, parse_finality_cert, parse_roster_map_from_leaves,
    validate_chain_pin, verify_finality_cert_quorum, verify_finality_cert_structure,
};

const MAX_DECOMPRESSED_BUNDLE_BYTES: usize = 64 * 1024 * 1024;
/// Hard total compressed payload ceiling per bundle (`256 MiB`, `P3C-07`).
pub(crate) const MAX_BUNDLE_TOTAL_PAYLOAD_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum height gap bridged between a mismatched `GoalBundle` and `StubBundle`.
const MAX_BUNDLE_BRIDGE_GAP: u64 = 1_024;

#[derive(Clone, Debug)]
pub struct CatalogSyncReport {
    pub cold_boot_height: Option<u64>,
    pub goals_verified: usize,
    pub stubs_verified: usize,
    pub blocks_applied: u64,
    pub synced_height: u64,
}

/// Read-only trust anchor loaded from an existing `catalog.sqlite` for `stub --verify --catalog`.
#[derive(Clone, Debug)]
pub(crate) struct CatalogTrustContext {
    pub network: Network,
    pub genesis_hash: Hash32,
    pub header_hash_at_target: Option<Hash32>,
    pub prev_seed_at_target: Option<Hash32>,
    pub prev_roster_for_target: Option<BTreeMap<NodeId, RosterNodeLeaf>>,
    pub roster_and_seed_at_ref: Option<(BTreeMap<NodeId, RosterNodeLeaf>, Hash32)>,
}

/// Live verified tip state maintained across Step 1/2/3 of `sync-catalog`.
struct CatalogTipState {
    network: Network,
    genesis_hash: Hash32,
    chain_context_hash: Hash32,
    height: u64,
    header_hash: Hash32,
    next_block_seed: Hash32,
    tree1_jmt: Option<JmtTree>,
    tree2_jmt: Option<JmtTree>,
    roster_leaves: Option<BTreeMap<Vec<u8>, Vec<u8>>>,
}

fn open_catalog_db(out_dir: &Path) -> Result<Connection, String> {
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    let db_path = out_dir.join("catalog.sqlite");
    let conn = Connection::open(&db_path).map_err(|e| e.to_string())?;
    init_catalog_schema(&conn)?;
    Ok(conn)
}

fn init_catalog_schema(conn: &Connection) -> Result<(), String> {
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
    .map_err(|e| e.to_string())
}

fn get_meta_str(conn: &Connection, key: &str) -> Result<Option<String>, String> {
    conn.query_row("SELECT v FROM meta WHERE k = ?1", params![key], |r| {
        r.get::<_, String>(0)
    })
    .optional()
    .map_err(|e| format!("failed to read meta['{key}']: {e}"))
}

fn encode_roster_leaves_json(leaves: &BTreeMap<Vec<u8>, Vec<u8>>) -> String {
    let entries: Vec<[String; 2]> = leaves
        .iter()
        .map(|(k, v)| [hex::encode(k), hex::encode(v)])
        .collect();
    serde_json::to_string(&entries).expect("roster leaves JSON encode")
}

fn decode_roster_leaves_json(raw: &str) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, String> {
    let pairs: Vec<[String; 2]> = serde_json::from_str(raw)
        .map_err(|e| format!("corrupt meta['synced_roster_leaves_json']: {e}"))?;
    let mut map = BTreeMap::new();
    for [k_hex, v_hex] in pairs {
        let k = hex::decode(&k_hex).map_err(|e| format!("corrupt roster leaf key hex: {e}"))?;
        let v = hex::decode(&v_hex).map_err(|e| format!("corrupt roster leaf val hex: {e}"))?;
        map.insert(k, v);
    }
    Ok(map)
}

fn load_jmt_from_table(conn: &Connection, table: &str) -> Result<JmtTree, String> {
    let mut stmt = conn
        .prepare(&format!("SELECT key_hex, val_cbor_hex FROM {table}"))
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .map_err(|e| e.to_string())?;
    let mut jmt = JmtTree::new();
    for row in rows {
        let (kh, vh) = row.map_err(|e| e.to_string())?;
        let k = hex::decode(&kh).map_err(|e| format!("corrupt {table}.key_hex: {e}"))?;
        let v = hex::decode(&vh).map_err(|e| format!("corrupt {table}.val_cbor_hex: {e}"))?;
        jmt.insert_raw(&k, &v);
    }
    Ok(jmt)
}

/// Load read-only pinned chain identity, headers, and optional tracked roster from `catalog.sqlite`.
pub(crate) fn load_catalog_trust_context(
    catalog_dir: &Path,
    target_height: u64,
    block_ref_opt: Option<u64>,
) -> Result<CatalogTrustContext, String> {
    let db_path = catalog_dir.join("catalog.sqlite");
    let conn = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| format!("failed to open catalog '{}': {e}", db_path.display()))?;

    let net_str = get_meta_str(&conn, "network")?
        .ok_or_else(|| "local catalog missing pinned 'network' in meta".to_string())?;
    let network = parse_network(&Value::String(net_str), "meta.network").map_err(|e| e.message)?;
    let gh_str = get_meta_str(&conn, "genesis_hash")?
        .ok_or_else(|| "local catalog missing pinned 'genesis_hash' in meta".to_string())?;
    let genesis_hash = parse_hash32_str(&gh_str, "meta.genesis_hash")?;

    let header_hash_at_target = conn
        .query_row(
            "SELECT header_hash FROM headers WHERE height = ?1",
            params![target_height as i64],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(|e| e.to_string())?
        .map(|s| parse_hash32_str(&s, "headers.header_hash"))
        .transpose()?;

    let prev_seed_at_target = if target_height > 1 {
        conn.query_row(
            "SELECT header_json FROM headers WHERE height = ?1",
            params![(target_height - 1) as i64],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(|e| e.to_string())?
        .map(|raw| {
            let v: Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
            parse_block_header(&v)
                .map(|h| h.next_block_seed)
                .map_err(|e| e.message)
        })
        .transpose()?
    } else {
        None
    };

    let synced_height = get_meta_str(&conn, "synced_height")?
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let synced_roster_map = match get_meta_str(&conn, "synced_roster_leaves_json")? {
        Some(raw) if !raw.is_empty() => {
            let leaves = decode_roster_leaves_json(&raw)?;
            let map = parse_roster_map_from_leaves(&leaves)?;
            if map.is_empty() { None } else { Some(map) }
        }
        _ => None,
    };

    let prev_roster_for_target = if target_height > 0 && synced_height == target_height - 1 {
        synced_roster_map.clone()
    } else {
        None
    };

    let roster_and_seed_at_ref = if let Some(ref_h) = block_ref_opt
        && ref_h == synced_height
        && let Some(rmap) = synced_roster_map
        && let Some(seed_hex) = get_meta_str(&conn, "synced_next_block_seed")?
        && let Ok(seed) = parse_hash32_str(&seed_hex, "meta.synced_next_block_seed")
        && seed != [0u8; 32]
    {
        Some((rmap, seed))
    } else {
        None
    };

    Ok(CatalogTrustContext {
        network,
        genesis_hash,
        header_hash_at_target,
        prev_seed_at_target,
        prev_roster_for_target,
        roster_and_seed_at_ref,
    })
}

/// Load & verify persisted SQLite pins against CLI flags and RPC-reported chain identity.
fn load_and_verify_tip_state(
    conn: &Connection,
    rpc_network: Network,
    rpc_genesis_hash: Hash32,
    rpc_chain_context_hash: Hash32,
    expected_network: Option<Network>,
    expected_genesis_hash: Option<&Hash32>,
) -> Result<CatalogTipState, String> {
    validate_chain_pin(
        rpc_network,
        &rpc_genesis_hash,
        expected_network,
        expected_genesis_hash,
    )?;

    let stored_net_opt = get_meta_str(conn, "network")?;
    let stored_gh_opt = get_meta_str(conn, "genesis_hash")?;
    let stored_height = get_meta_str(conn, "synced_height")?
        .map(|s| {
            s.parse::<u64>()
                .map_err(|_| format!("corrupt meta['synced_height']: '{s}'"))
        })
        .transpose()?
        .unwrap_or(0);

    if stored_net_opt.is_some() || stored_gh_opt.is_some() {
        let pinned_net_str = stored_net_opt
            .ok_or_else(|| "catalog.sqlite meta has genesis_hash without network".to_string())?;
        let pinned_net =
            parse_network(&Value::String(pinned_net_str), "meta.network").map_err(|e| e.message)?;
        let pinned_gh_str = stored_gh_opt
            .ok_or_else(|| "catalog.sqlite meta has network without genesis_hash".to_string())?;
        let pinned_gh = parse_hash32_str(&pinned_gh_str, "meta.genesis_hash")?;
        validate_chain_pin(
            rpc_network,
            &rpc_genesis_hash,
            Some(pinned_net),
            Some(&pinned_gh),
        )?;
    }

    let (header_hash, next_block_seed) = if stored_height > 0 {
        let hh_hex = match get_meta_str(conn, "synced_header_hash")? {
            Some(s) => s,
            None => conn
                .query_row(
                    "SELECT header_hash FROM headers WHERE height = ?1",
                    params![stored_height as i64],
                    |r| r.get::<_, String>(0),
                )
                .optional()
                .map_err(|e| e.to_string())?
                .ok_or_else(|| {
                    format!(
                        "catalog.sqlite missing trusted header_hash for synced_height={stored_height}"
                    )
                })?,
        };
        let hh = parse_hash32_str(&hh_hex, "meta.synced_header_hash")?;
        let seed = match get_meta_str(conn, "synced_next_block_seed")? {
            Some(s) => parse_hash32_str(&s, "meta.synced_next_block_seed")?,
            None => match conn
                .query_row(
                    "SELECT header_json FROM headers WHERE height = ?1",
                    params![stored_height as i64],
                    |r| r.get::<_, String>(0),
                )
                .optional()
                .map_err(|e| e.to_string())?
            {
                Some(raw) => {
                    let v: Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
                    parse_block_header(&v)
                        .map_err(|e| e.message)?
                        .next_block_seed
                }
                None => [0u8; 32],
            },
        };
        (hh, seed)
    } else {
        ([0u8; 32], [0u8; 32])
    };

    let has_verified_trees = get_meta_str(conn, "verified_jmt_trees")?.as_deref() == Some("1");
    let (tree1_jmt, tree2_jmt) = if stored_height > 0 && has_verified_trees {
        (
            Some(load_jmt_from_table(conn, "tree1_leaves")?),
            Some(load_jmt_from_table(conn, "tree2_leaves")?),
        )
    } else {
        (None, None)
    };

    let roster_leaves = match get_meta_str(conn, "synced_roster_leaves_json")? {
        Some(raw) if !raw.is_empty() => Some(decode_roster_leaves_json(&raw)?),
        _ => None,
    };

    Ok(CatalogTipState {
        network: rpc_network,
        genesis_hash: rpc_genesis_hash,
        chain_context_hash: rpc_chain_context_hash,
        height: stored_height,
        header_hash,
        next_block_seed,
        tree1_jmt,
        tree2_jmt,
        roster_leaves,
    })
}

/// Validate bundle manifest size & chunk bounds BEFORE downloading ANY chunk (`P3C-07`).
pub(crate) fn validate_bundle_manifest_limits(
    chunk_size_bytes: u32,
    total_payload_bytes: u64,
    chunk_hashes_len: usize,
) -> Result<(), String> {
    if chunk_size_bytes == 0 || chunk_size_bytes > MAX_SNAPSHOT_CHUNK_BYTES {
        return Err(format!(
            "bundle manifest chunk_size_bytes {chunk_size_bytes} outside 1..={MAX_SNAPSHOT_CHUNK_BYTES}"
        ));
    }
    if total_payload_bytes == 0 || total_payload_bytes > MAX_BUNDLE_TOTAL_PAYLOAD_BYTES {
        return Err(format!(
            "bundle manifest total_payload_bytes {total_payload_bytes} outside 1..={MAX_BUNDLE_TOTAL_PAYLOAD_BYTES}"
        ));
    }
    let expected_chunks = total_payload_bytes.div_ceil(chunk_size_bytes as u64);
    if expected_chunks != chunk_hashes_len as u64 {
        return Err(format!(
            "bundle manifest chunk_hashes len {chunk_hashes_len} != expected {expected_chunks}"
        ));
    }
    Ok(())
}

/// Compute exact expected byte length of bundle chunk `idx`.
pub(crate) fn expected_bundle_chunk_len(
    idx: usize,
    total_chunks: usize,
    chunk_size_bytes: u32,
    total_payload_bytes: u64,
) -> Result<usize, String> {
    if total_chunks == 0 || idx >= total_chunks {
        return Err(format!("chunk index {idx} out of bounds ({total_chunks})"));
    }
    let cs = chunk_size_bytes as u64;
    let last_idx = total_chunks - 1;
    let expected_u64 = if idx < last_idx {
        cs
    } else {
        total_payload_bytes
            .checked_sub((idx as u64).saturating_mul(cs))
            .ok_or_else(|| format!("chunk {idx} offset underflow"))?
    };
    if expected_u64 == 0 || expected_u64 > cs {
        return Err(format!(
            "chunk {idx} expected length {expected_u64} outside 1..={cs}"
        ));
    }
    Ok(expected_u64 as usize)
}

/// Stream-verify a single downloaded bundle chunk's exact length and SHA-256 immediately upon receipt (`P3C-07`).
pub(crate) fn verify_single_bundle_chunk(
    chunk: &[u8],
    idx: usize,
    expected_len: usize,
    expected_hash: &Hash32,
) -> Result<(), String> {
    if chunk.len() != expected_len {
        return Err(format!(
            "bundle chunk {idx} size mismatch: expected {expected_len} B, got {} B",
            chunk.len()
        ));
    }
    let actual_hash = sha256(chunk);
    if &actual_hash != expected_hash {
        return Err(format!(
            "bundle chunk {idx} SHA-256 mismatch: expected {}, got {}",
            hex::encode(expected_hash),
            hex::encode(actual_hash)
        ));
    }
    Ok(())
}

async fn download_and_verify_bundle_chunks(
    client: &RpcClient,
    kind: &str,
    height: u64,
    chunk_size_bytes: u32,
    total_payload_bytes: u64,
    chunk_hashes: &[Hash32],
) -> Result<Vec<Vec<u8>>, String> {
    validate_bundle_manifest_limits(chunk_size_bytes, total_payload_bytes, chunk_hashes.len())?;
    let mut chunks = Vec::with_capacity(chunk_hashes.len());
    let mut received_total = 0u64;
    for (idx, exp_hash) in chunk_hashes.iter().enumerate() {
        let exp_len =
            expected_bundle_chunk_len(idx, chunk_hashes.len(), chunk_size_bytes, total_payload_bytes)?;
        let chunk = client
            .get_bundle_chunk(kind, height, idx, exp_len)
            .await?;
        verify_single_bundle_chunk(&chunk, idx, exp_len, exp_hash)?;
        received_total = received_total
            .checked_add(chunk.len() as u64)
            .ok_or_else(|| "bundle total payload overflow".to_string())?;
        if received_total > total_payload_bytes {
            return Err(format!(
                "bundle '{kind}' received bytes {received_total} exceeds manifest total_payload_bytes {total_payload_bytes}"
            ));
        }
        chunks.push(chunk);
    }
    if received_total != total_payload_bytes {
        return Err(format!(
            "bundle '{kind}' received bytes {received_total} != manifest total_payload_bytes {total_payload_bytes}"
        ));
    }
    Ok(chunks)
}

async fn fetch_verified_header(
    client: &RpcClient,
    height: u64,
    expected_genesis_hash: &Hash32,
) -> Result<(Hash32, BlockHeader, Value), String> {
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
    if hdr.block_height != height {
        return Err(format!(
            "RPC returned header height {} != requested {height}",
            hdr.block_height
        ));
    }
    if &hdr.genesis_hash != expected_genesis_hash {
        return Err(format!(
            "SECURITY VIOLATION: BlockHeader #{height} genesis_hash {} != pinned {}",
            hex::encode(hdr.genesis_hash),
            hex::encode(expected_genesis_hash)
        ));
    }
    let hh = hdr.header_hash();
    if let Some(claimed_hh_val) = blk.get("header_hash") {
        let claimed_hh = parse_hash32_hex(claimed_hh_val, "header_hash").map_err(|e| e.message)?;
        if claimed_hh != hh {
            return Err(format!(
                "BlockHeader #{height} header_hash mismatch: RPC claimed {}, derived {}",
                hex::encode(claimed_hh),
                hex::encode(hh)
            ));
        }
    }
    let fc_val = blk
        .get("finality_cert")
        .ok_or_else(|| format!("Block #{height} missing finality_cert"))?;
    let fc = parse_finality_cert(fc_val)?;
    verify_finality_cert_structure(&hdr, &fc)?;
    Ok((hh, hdr, hdr_json.clone()))
}

type LeafChange = (Vec<u8>, Option<Vec<u8>>);

fn parse_leaf_changes(items: &[Value]) -> Result<Vec<LeafChange>, String> {
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let kh = item
            .get("leaf_key_hex")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("state_deltas[{idx}] missing leaf_key_hex"))?;
        let k = hex::decode(kh).map_err(|e| format!("state_deltas[{idx}] invalid key hex: {e}"))?;
        let v_opt = match item.get("leaf_value_cbor_hex") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let vh = v
                    .as_str()
                    .ok_or_else(|| format!("state_deltas[{idx}] leaf_value_cbor_hex not string"))?;
                Some(
                    hex::decode(vh)
                        .map_err(|e| format!("state_deltas[{idx}] invalid value hex: {e}"))?,
                )
            }
        };
        out.push((k, v_opt));
    }
    Ok(out)
}

fn apply_tree_leaf_changes_sql(
    tx: &Transaction<'_>,
    table: &str,
    changes: &[LeafChange],
) -> Result<(), String> {
    let upsert_sql =
        format!("INSERT OR REPLACE INTO {table} (key_hex, val_cbor_hex) VALUES (?1, ?2)");
    let delete_sql = format!("DELETE FROM {table} WHERE key_hex = ?1");
    for (k, v_opt) in changes {
        let kh = hex::encode(k);
        match v_opt {
            Some(v) => {
                tx.execute(&upsert_sql, params![kh, hex::encode(v)])
                    .map_err(|e| e.to_string())?;
            }
            None => {
                tx.execute(&delete_sql, params![kh])
                    .map_err(|e| e.to_string())?;
            }
        }
    }
    Ok(())
}

type VerifiedRecordPayloads = (Vec<(String, String)>, Vec<(String, String)>);

fn verify_and_extract_block_records<FStub, FGoal>(
    recs: &[Value],
    verify_stubs: bool,
    verify_goals: bool,
    lookup_stub_leaf: FStub,
    lookup_goal_leaf: FGoal,
) -> Result<VerifiedRecordPayloads, String>
where
    FStub: Fn(&Hash32) -> Result<Option<StubLeaf>, String>,
    FGoal: Fn(&str) -> Result<Option<GoalLeaf>, String>,
{
    let mut verified_stubs = Vec::new();
    let mut verified_goals = Vec::new();

    for (idx, rec) in recs.iter().enumerate() {
        let tx_cid = parse_hash32_hex(
            rec.get("tx_cid")
                .ok_or_else(|| format!("executed_records[{idx}] missing tx_cid"))?,
            "tx_cid",
        )
        .map_err(|e| e.message)?;

        let stub_utf8_opt = match rec.get("stub_lean_utf8_opt") {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                v.as_str()
                    .ok_or_else(|| format!("executed_records[{idx}] stub_lean_utf8_opt not string"))?,
            ),
        };
        let stmts_arr = rec
            .get("goal_statements_utf8")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        let needs_header = (verify_stubs && stub_utf8_opt.is_some())
            || (verify_goals && !stmts_arr.is_empty());
        let tx_hdr_opt = if needs_header || rec.get("tx_header").is_some_and(|v| !v.is_null()) {
            let hdr_val = rec
                .get("tx_header")
                .ok_or_else(|| format!("executed_records[{idx}] missing tx_header"))?;
            let tx_hdr = parse_tx_header(hdr_val, false).map_err(|e| e.message)?;
            if tx_hdr.tx_cid() != tx_cid {
                return Err(format!(
                    "executed_records[{idx}] tx_header.tx_cid() != tx_cid {}",
                    hex::encode(tx_cid)
                ));
            }
            Some(tx_hdr)
        } else {
            None
        };

        if verify_stubs && let Some(stub_utf8) = stub_utf8_opt {
            let outcome_scid_val = rec
                .get("outcome_cert")
                .and_then(|c| c.get("outcome"))
                .and_then(|o| o.get("stub_cid"))
                .filter(|v| !v.is_null())
                .ok_or_else(|| {
                    format!(
                        "executed_records[{idx}] carries stub_lean_utf8_opt without outcome.stub_cid"
                    )
                })?;
            let expected_scid =
                parse_hash32_hex(outcome_scid_val, "outcome.stub_cid").map_err(|e| e.message)?;
            let actual_scid = sha256(stub_utf8.as_bytes());
            if actual_scid != expected_scid {
                return Err(format!(
                    "SECURITY VIOLATION: SHA256(stub_lean_utf8) {} != outcome.stub_cid {} for tx {}",
                    hex::encode(actual_scid),
                    hex::encode(expected_scid),
                    hex::encode(tx_cid)
                ));
            }
            let stub_leaf = lookup_stub_leaf(&tx_cid)?.ok_or_else(|| {
                format!(
                    "SECURITY VIOLATION: stub_lean_utf8_opt for tx {} has no committed 0x11 StubLeaf",
                    hex::encode(tx_cid)
                )
            })?;
            if stub_leaf.stub_cid_opt != Some(expected_scid) {
                return Err(format!(
                    "SECURITY VIOLATION: 0x11 StubLeaf.stub_cid_opt mismatch for tx {}",
                    hex::encode(tx_cid)
                ));
            }
            verified_stubs.push((hex::encode(tx_cid), stub_utf8.to_string()));
        }

        if verify_goals && !stmts_arr.is_empty() {
            let tx_hdr = tx_hdr_opt
                .as_ref()
                .ok_or_else(|| format!("executed_records[{idx}] missing tx_header for goals"))?;
            match &tx_hdr.payload_head {
                TxPayloadHead::GoalCreate {
                    goal_id,
                    content_manifest,
                    ..
                } => {
                    if stmts_arr.len() != 1 || content_manifest.len() != 1 {
                        return Err(format!(
                            "executed_records[{idx}] goal_create goal_statements_utf8 len mismatch"
                        ));
                    }
                    let stmt = stmts_arr[0].as_str().ok_or_else(|| {
                        format!("executed_records[{idx}] goal_create statement not string")
                    })?;
                    let actual_cid = sha256(stmt.as_bytes());
                    if actual_cid != content_manifest[0].cid {
                        return Err(format!(
                            "SECURITY VIOLATION: SHA256(goal_statement) {} != content_manifest[0].cid {} for goal '{goal_id}'",
                            hex::encode(actual_cid),
                            hex::encode(content_manifest[0].cid)
                        ));
                    }
                    let gl = lookup_goal_leaf(goal_id)?.ok_or_else(|| {
                        format!(
                            "SECURITY VIOLATION: goal_create statement for '{goal_id}' has no committed 0x21 GoalLeaf"
                        )
                    })?;
                    if gl.statement_cid != actual_cid {
                        return Err(format!(
                            "SECURITY VIOLATION: SHA256(goal_statement) != 0x21 GoalLeaf.statement_cid for goal '{goal_id}'"
                        ));
                    }
                    verified_goals.push((goal_id.clone(), stmt.to_string()));
                }
                TxPayloadHead::GoalDecompose {
                    subgoals,
                    content_manifest,
                    ..
                } => {
                    if stmts_arr.len() != subgoals.len()
                        || content_manifest.len() != 1 + subgoals.len()
                    {
                        return Err(format!(
                            "executed_records[{idx}] goal_decompose goal_statements_utf8 len mismatch"
                        ));
                    }
                    for (sub_idx, (sg, s_val)) in subgoals.iter().zip(stmts_arr.iter()).enumerate() {
                        let stmt = s_val.as_str().ok_or_else(|| {
                            format!(
                                "executed_records[{idx}] goal_decompose statement[{sub_idx}] not string"
                            )
                        })?;
                        let actual_cid = sha256(stmt.as_bytes());
                        if actual_cid != content_manifest[1 + sub_idx].cid {
                            return Err(format!(
                                "SECURITY VIOLATION: SHA256(subgoal_statement) {} != content_manifest[{}].cid for goal '{}'",
                                hex::encode(actual_cid),
                                1 + sub_idx,
                                sg.goal_id
                            ));
                        }
                        let gl = lookup_goal_leaf(&sg.goal_id)?.ok_or_else(|| {
                            format!(
                                "SECURITY VIOLATION: subgoal statement for '{}' has no committed 0x21 GoalLeaf",
                                sg.goal_id
                            )
                        })?;
                        if gl.statement_cid != actual_cid {
                            return Err(format!(
                                "SECURITY VIOLATION: SHA256(subgoal_statement) != 0x21 GoalLeaf.statement_cid for goal '{}'",
                                sg.goal_id
                            ));
                        }
                        verified_goals.push((sg.goal_id.clone(), stmt.to_string()));
                    }
                }
                _ => {
                    return Err(format!(
                        "executed_records[{idx}] non-goal tx carries unexpected goal_statements_utf8"
                    ));
                }
            }
        }
    }

    Ok((verified_stubs, verified_goals))
}

fn apply_result_block_to_db(
    conn: &mut Connection,
    state: &mut CatalogTipState,
    blk: &Value,
) -> Result<u64, String> {
    let height = parse_u64_dec_str(blk.get("height").ok_or("missing height")?, "height")
        .map_err(|e| e.message)?;
    let expected_height = state
        .height
        .checked_add(1)
        .ok_or_else(|| "catalog height overflow".to_string())?;
    if height != expected_height {
        return Err(format!(
            "SECURITY VIOLATION: non-contiguous block height {height} (expected {expected_height})"
        ));
    }

    let hdr_json = blk.get("header").ok_or("missing header")?;
    let hdr = parse_block_header(hdr_json).map_err(|e| e.message)?;
    if hdr.block_height != height {
        return Err(format!(
            "SECURITY VIOLATION: block.height {height} != header.block_height {}",
            hdr.block_height
        ));
    }
    if hdr.genesis_hash != state.genesis_hash {
        return Err(format!(
            "SECURITY VIOLATION: Block #{height} genesis_hash {} != pinned {}",
            hex::encode(hdr.genesis_hash),
            hex::encode(state.genesis_hash)
        ));
    }
    if state.height > 0 && hdr.prev_block_hash != state.header_hash {
        return Err(format!(
            "SECURITY VIOLATION: broken hash chain at Block #{height}: prev_block_hash {} != trusted tip {}",
            hex::encode(hdr.prev_block_hash),
            hex::encode(state.header_hash)
        ));
    }
    let hh = hdr.header_hash();
    if let Some(claimed_hh_val) = blk.get("header_hash") {
        let claimed_hh = parse_hash32_hex(claimed_hh_val, "header_hash").map_err(|e| e.message)?;
        if claimed_hh != hh {
            return Err(format!(
                "SECURITY VIOLATION: Block #{height} header_hash mismatch"
            ));
        }
    }

    // Verify FinalityCert structure ALWAYS, and full Q(W) quorum signatures whenever roster is tracked!
    let fc_val = blk
        .get("finality_cert")
        .ok_or_else(|| format!("Block #{height} missing finality_cert"))?;
    let fc = parse_finality_cert(fc_val)?;
    verify_finality_cert_structure(&hdr, &fc)?;

    let mut next_roster_leaves = state.roster_leaves.clone();
    if let Some(ref prev_leaves) = state.roster_leaves
        && state.next_block_seed != [0u8; 32]
    {
        let prev_roster = parse_roster_map_from_leaves(prev_leaves)?;
        let params = params_for_network_and_roster(state.network, prev_roster.len());
        verify_finality_cert_quorum(
            state.network,
            &state.chain_context_hash,
            &hdr,
            &fc,
            &prev_roster,
            &state.next_block_seed,
            &params,
        )?;
    }

    // Parse 4-tree state deltas strictly
    let deltas_obj = blk.get("state_deltas").and_then(Value::as_object);
    let tree0_changes = match deltas_obj
        .and_then(|d| d.get("tree0_roster_changes"))
        .and_then(Value::as_array)
    {
        Some(arr) => parse_leaf_changes(arr)?,
        None => Vec::new(),
    };
    let tree1_changes = match deltas_obj
        .and_then(|d| d.get("tree1_stub_and_name_changes"))
        .and_then(Value::as_array)
    {
        Some(arr) => parse_leaf_changes(arr)?,
        None => Vec::new(),
    };
    let tree2_changes = match deltas_obj
        .and_then(|d| d.get("tree2_goal_changes"))
        .and_then(Value::as_array)
    {
        Some(arr) => parse_leaf_changes(arr)?,
        None => Vec::new(),
    };

    // If Tree 0 roster leaves are tracked, apply deltas and verify `roster_merkle_root`!
    if let Some(ref mut r_leaves) = next_roster_leaves {
        for (k, v_opt) in &tree0_changes {
            match v_opt {
                Some(v) => {
                    r_leaves.insert(k.clone(), v.clone());
                }
                None => {
                    r_leaves.remove(k);
                }
            }
        }
        let mut r_jmt = JmtTree::new();
        for (k, v) in r_leaves.iter() {
            r_jmt.insert_raw(k, v);
        }
        if r_jmt.root() != hdr.roster_merkle_root {
            return Err(format!(
                "SECURITY VIOLATION: Block #{height} Tree 0 JMT root mismatch with header.roster_merkle_root"
            ));
        }
    }

    // Verify incremental Tree 1 & Tree 2 256-bit JMT roots against `BlockHeader` BEFORE touching SQLite!
    let mut next_tree1_jmt = state.tree1_jmt.clone();
    if let Some(ref mut jmt1) = next_tree1_jmt {
        for (k, v_opt) in &tree1_changes {
            match v_opt {
                Some(v) => jmt1.insert_raw(k, v),
                None => jmt1.remove_raw(k),
            }
        }
        if jmt1.root() != hdr.stubs_merkle_root {
            return Err(format!(
                "SECURITY VIOLATION: Block #{height} Tree 1 JMT root mismatch with header.stubs_merkle_root"
            ));
        }
    }
    let mut next_tree2_jmt = state.tree2_jmt.clone();
    if let Some(ref mut jmt2) = next_tree2_jmt {
        for (k, v_opt) in &tree2_changes {
            match v_opt {
                Some(v) => jmt2.insert_raw(k, v),
                None => jmt2.remove_raw(k),
            }
        }
        if jmt2.root() != hdr.goals_state_merkle_root {
            return Err(format!(
                "SECURITY VIOLATION: Block #{height} Tree 2 JMT root mismatch with header.goals_state_merkle_root"
            ));
        }
    }

    // Build lookup maps combining this block's delta with existing SQLite leaves so we can verify
    // EVERY `stub_lean_utf8` against `0x11.stub_cid_opt` and EVERY `goal_statement` against `0x21.statement_cid`!
    let tree1_overlay: BTreeMap<Vec<u8>, Option<Vec<u8>>> = tree1_changes.iter().cloned().collect();
    let tree2_overlay: BTreeMap<Vec<u8>, Option<Vec<u8>>> = tree2_changes.iter().cloned().collect();

    let recs = blk
        .get("executed_records")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let (verified_stubs, verified_goals) = verify_and_extract_block_records(
        recs,
        true,
        true,
        |tx_cid| {
            let key = key_hash32(PREFIX_STUB, tx_cid);
            let raw_opt = if let Some(ov) = tree1_overlay.get(&key) {
                ov.clone()
            } else {
                conn.query_row(
                    "SELECT val_cbor_hex FROM tree1_leaves WHERE key_hex = ?1",
                    params![hex::encode(&key)],
                    |r| r.get::<_, String>(0),
                )
                .optional()
                .map_err(|e| e.to_string())?
                .map(|vh| hex::decode(&vh).map_err(|e| e.to_string()))
                .transpose()?
            };
            match raw_opt {
                None => Ok(None),
                Some(raw) => {
                    let cv = decode_strict_cbor(&raw).map_err(|e| e.to_string())?;
                    let leaf = StubLeaf::from_cbor(&cv).map_err(|e| e.to_string())?;
                    Ok(Some(leaf))
                }
            }
        },
        |goal_id| {
            let key = key_str(PREFIX_GOAL, goal_id);
            let raw_opt = if let Some(ov) = tree2_overlay.get(&key) {
                ov.clone()
            } else {
                conn.query_row(
                    "SELECT val_cbor_hex FROM tree2_leaves WHERE key_hex = ?1",
                    params![hex::encode(&key)],
                    |r| r.get::<_, String>(0),
                )
                .optional()
                .map_err(|e| e.to_string())?
                .map(|vh| hex::decode(&vh).map_err(|e| e.to_string()))
                .transpose()?
            };
            match raw_opt {
                None => Ok(None),
                Some(raw) => {
                    let cv = decode_strict_cbor(&raw).map_err(|e| e.to_string())?;
                    let leaf = GoalLeaf::from_cbor(&cv).map_err(|e| e.to_string())?;
                    Ok(Some(leaf))
                }
            }
        },
    )?;

    // Determine any revoked / patch-superseded `0x11` stubs to prune from `active_stubs`
    let mut pruned_stub_cids: Vec<String> = Vec::new();
    for (k, v_opt) in &tree1_changes {
        if k.len() == 33
            && k[0] == PREFIX_STUB
            && let Some(raw) = v_opt
            && let Ok(cv) = decode_strict_cbor(raw)
            && let Ok(leaf) = StubLeaf::from_cbor(&cv)
            && (leaf.status == StubLeaf::STATUS_REVOKED_UNSOUND
                || leaf.active_patch_cid_opt.is_some())
        {
            pruned_stub_cids.push(hex::encode(&k[1..33]));
        }
    }

    let hh_hex = hex::encode(hh);
    let seed_hex = hex::encode(hdr.next_block_seed);

    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| e.to_string())?;
    tx.execute(
        "INSERT OR REPLACE INTO headers (height, header_hash, header_json) VALUES (?1, ?2, ?3)",
        params![height as i64, &hh_hex, hdr_json.to_string()],
    )
    .map_err(|e| e.to_string())?;

    apply_tree_leaf_changes_sql(&tx, "tree1_leaves", &tree1_changes)?;
    apply_tree_leaf_changes_sql(&tx, "tree2_leaves", &tree2_changes)?;

    for cid_hex in &pruned_stub_cids {
        tx.execute("DELETE FROM active_stubs WHERE tx_cid = ?1", params![cid_hex])
            .map_err(|e| e.to_string())?;
    }
    for (cid_hex, stub_utf8) in &verified_stubs {
        tx.execute(
            "INSERT OR REPLACE INTO active_stubs (tx_cid, stub_lean_utf8) VALUES (?1, ?2)",
            params![cid_hex, stub_utf8],
        )
        .map_err(|e| e.to_string())?;
    }
    for (gid, stmt_utf8) in &verified_goals {
        tx.execute(
            "INSERT OR REPLACE INTO open_goal_statements (goal_id, statement_utf8) VALUES (?1, ?2)",
            params![gid, stmt_utf8],
        )
        .map_err(|e| e.to_string())?;
    }

    persist_tip_meta(
        &tx,
        state.network,
        &state.genesis_hash,
        height,
        &hh_hex,
        &seed_hex,
        next_tree1_jmt.is_some() && next_tree2_jmt.is_some(),
        next_roster_leaves.as_ref(),
    )?;
    tx.commit().map_err(|e| e.to_string())?;

    state.height = height;
    state.header_hash = hh;
    state.next_block_seed = hdr.next_block_seed;
    state.tree1_jmt = next_tree1_jmt;
    state.tree2_jmt = next_tree2_jmt;
    state.roster_leaves = next_roster_leaves;
    Ok(height)
}

#[allow(clippy::too_many_arguments)]
fn persist_tip_meta(
    tx: &Transaction<'_>,
    network: Network,
    genesis_hash: &Hash32,
    height: u64,
    header_hash_hex: &str,
    next_block_seed_hex: &str,
    verified_jmt_trees: bool,
    roster_leaves_opt: Option<&BTreeMap<Vec<u8>, Vec<u8>>>,
) -> Result<(), String> {
    tx.execute(
        "INSERT OR REPLACE INTO meta (k, v) VALUES ('network', ?1)",
        params![network_to_str(network)],
    )
    .map_err(|e| e.to_string())?;
    tx.execute(
        "INSERT OR REPLACE INTO meta (k, v) VALUES ('genesis_hash', ?1)",
        params![hex::encode(genesis_hash)],
    )
    .map_err(|e| e.to_string())?;
    tx.execute(
        "INSERT OR REPLACE INTO meta (k, v) VALUES ('synced_height', ?1)",
        params![height.to_string()],
    )
    .map_err(|e| e.to_string())?;
    tx.execute(
        "INSERT OR REPLACE INTO meta (k, v) VALUES ('synced_header_hash', ?1)",
        params![header_hash_hex],
    )
    .map_err(|e| e.to_string())?;
    tx.execute(
        "INSERT OR REPLACE INTO meta (k, v) VALUES ('synced_next_block_seed', ?1)",
        params![next_block_seed_hex],
    )
    .map_err(|e| e.to_string())?;
    tx.execute(
        "INSERT OR REPLACE INTO meta (k, v) VALUES ('verified_jmt_trees', ?1)",
        params![if verified_jmt_trees { "1" } else { "0" }],
    )
    .map_err(|e| e.to_string())?;
    if let Some(r_leaves) = roster_leaves_opt {
        tx.execute(
            "INSERT OR REPLACE INTO meta (k, v) VALUES ('synced_roster_leaves_json', ?1)",
            params![encode_roster_leaves_json(r_leaves)],
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

async fn catch_up_result_blocks(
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

/// Bridge ONLY the lagging tree (`Tree 1` when `stubs` lags `goals`, or `Tree 2` when `goals` lags `stubs`)
/// from `from_h + 1 ..= target_h` with full contiguous `prev_block_hash` chain, `FinalityCert` structure,
/// `stub_cid`/`statement_cid`, and 256-bit JMT root verification so ZERO stale deltas are ever replayed!
#[allow(clippy::too_many_arguments)]
async fn bridge_lagging_bundle_tree(
    client: &RpcClient,
    genesis_hash: &Hash32,
    from_h: u64,
    from_hh: Hash32,
    target_h: u64,
    target_hh: Hash32,
    bridge_tree1: bool,
    tree1_map: &mut BTreeMap<Vec<u8>, Vec<u8>>,
    tree1_jmt: &mut JmtTree,
    stubs_map: &mut BTreeMap<String, String>,
    tree2_map: &mut BTreeMap<Vec<u8>, Vec<u8>>,
    tree2_jmt: &mut JmtTree,
    goals_map: &mut BTreeMap<String, String>,
    bridged_headers: &mut Vec<(u64, Hash32, Value)>,
) -> Result<(), String> {
    if target_h <= from_h {
        return Ok(());
    }
    let gap = target_h - from_h;
    if gap > MAX_BUNDLE_BRIDGE_GAP {
        return Err(format!(
            "GoalBundle/StubBundle height mismatch gap {gap} exceeds maximum bridge cap {MAX_BUNDLE_BRIDGE_GAP}"
        ));
    }
    let mut cur_h = from_h;
    let mut cur_hh = from_hh;

    while cur_h < target_h {
        let remaining = (target_h - cur_h).min(32);
        let page = client
            .call(
                "lmr_getBlocks",
                json!({
                    "from_height": (cur_h + 1).to_string(),
                    "count": remaining,
                    "detail": "results"
                }),
            )
            .await?;
        let blocks = page
            .get("blocks")
            .and_then(Value::as_array)
            .ok_or("bridge lmr_getBlocks missing blocks array")?;
        if blocks.is_empty() {
            return Err(format!(
                "bridge lmr_getBlocks returned empty before reaching common target height {target_h} (stuck at {cur_h})"
            ));
        }

        for blk in blocks {
            if cur_h >= target_h {
                break;
            }
            let h = parse_u64_dec_str(blk.get("height").ok_or("missing height")?, "height")
                .map_err(|e| e.message)?;
            if h != cur_h + 1 {
                return Err(format!(
                    "SECURITY VIOLATION: non-contiguous bridge block height {h} (expected {})",
                    cur_h + 1
                ));
            }
            let hdr_json = blk.get("header").ok_or("missing header")?;
            let hdr = parse_block_header(hdr_json).map_err(|e| e.message)?;
            if hdr.block_height != h
                || &hdr.genesis_hash != genesis_hash
                || hdr.prev_block_hash != cur_hh
            {
                return Err(format!(
                    "SECURITY VIOLATION: broken hash chain while bridging bundles at Block #{h}"
                ));
            }
            let hh = hdr.header_hash();
            let fc = parse_finality_cert(
                blk.get("finality_cert")
                    .ok_or_else(|| format!("bridge Block #{h} missing finality_cert"))?,
            )?;
            verify_finality_cert_structure(&hdr, &fc)?;

            let deltas = blk.get("state_deltas").and_then(Value::as_object);
            let recs = blk
                .get("executed_records")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or(&[]);

            if bridge_tree1 {
                let changes = match deltas
                    .and_then(|d| d.get("tree1_stub_and_name_changes"))
                    .and_then(Value::as_array)
                {
                    Some(arr) => parse_leaf_changes(arr)?,
                    None => Vec::new(),
                };
                for (k, v_opt) in &changes {
                    match v_opt {
                        Some(v) => {
                            tree1_map.insert(k.clone(), v.clone());
                            tree1_jmt.insert_raw(k, v);
                            if k.len() == 33
                                && k[0] == PREFIX_STUB
                                && let Ok(cv) = decode_strict_cbor(v)
                                && let Ok(leaf) = StubLeaf::from_cbor(&cv)
                                && (leaf.status == StubLeaf::STATUS_REVOKED_UNSOUND
                                    || leaf.active_patch_cid_opt.is_some())
                            {
                                stubs_map.remove(&hex::encode(&k[1..33]));
                            }
                        }
                        None => {
                            tree1_map.remove(k);
                            tree1_jmt.remove_raw(k);
                        }
                    }
                }
                if tree1_jmt.root() != hdr.stubs_merkle_root {
                    return Err(format!(
                        "SECURITY VIOLATION: bridged Tree 1 JMT root mismatch at Block #{h}"
                    ));
                }
                let (new_stubs, _) = verify_and_extract_block_records(
                    recs,
                    true,
                    false,
                    |tx_cid| match tree1_map.get(&key_hash32(PREFIX_STUB, tx_cid)) {
                        None => Ok(None),
                        Some(raw) => {
                            let cv = decode_strict_cbor(raw).map_err(|e| e.to_string())?;
                            Ok(Some(StubLeaf::from_cbor(&cv).map_err(|e| e.to_string())?))
                        }
                    },
                    |_| Ok(None),
                )?;
                for (cid_hex, body) in new_stubs {
                    stubs_map.insert(cid_hex, body);
                }
            } else {
                let changes = match deltas
                    .and_then(|d| d.get("tree2_goal_changes"))
                    .and_then(Value::as_array)
                {
                    Some(arr) => parse_leaf_changes(arr)?,
                    None => Vec::new(),
                };
                for (k, v_opt) in &changes {
                    match v_opt {
                        Some(v) => {
                            tree2_map.insert(k.clone(), v.clone());
                            tree2_jmt.insert_raw(k, v);
                        }
                        None => {
                            tree2_map.remove(k);
                            tree2_jmt.remove_raw(k);
                        }
                    }
                }
                if tree2_jmt.root() != hdr.goals_state_merkle_root {
                    return Err(format!(
                        "SECURITY VIOLATION: bridged Tree 2 JMT root mismatch at Block #{h}"
                    ));
                }
                let (_, new_goals) = verify_and_extract_block_records(
                    recs,
                    false,
                    true,
                    |_| Ok(None),
                    |gid| match tree2_map.get(&key_str(PREFIX_GOAL, gid)) {
                        None => Ok(None),
                        Some(raw) => {
                            let cv = decode_strict_cbor(raw).map_err(|e| e.to_string())?;
                            Ok(Some(GoalLeaf::from_cbor(&cv).map_err(|e| e.to_string())?))
                        }
                    },
                )?;
                for (gid, stmt) in new_goals {
                    goals_map.insert(gid, stmt);
                }
            }

            bridged_headers.push((h, hh, hdr_json.clone()));
            cur_h = h;
            cur_hh = hh;
        }
    }

    if cur_h != target_h || cur_hh != target_hh {
        return Err(format!(
            "SECURITY VIOLATION: bridged header at #{cur_h} ({}) did not link to target bundle header #{target_h} ({})",
            hex::encode(cur_hh),
            hex::encode(target_hh)
        ));
    }
    Ok(())
}

/// Run the 3-step `SPEC-05 §4.3` Zero-Trust Catalog Sync pipeline (`cold bundles -> intraday results -> optional WS watch`).
pub async fn run_catalog_sync(
    client: &RpcClient,
    out_dir: &Path,
    watch: bool,
    expected_network: Option<Network>,
    expected_genesis_hash: Option<Hash32>,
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

    let mut state = load_and_verify_tip_state(
        &conn,
        network,
        genesis_hash,
        chain_context_hash,
        expected_network,
        expected_genesis_hash.as_ref(),
    )?;
    if rpc_latest_height < state.height {
        return Err(format!(
            "SECURITY VIOLATION: RPC latest_height {rpc_latest_height} lags pinned local catalog synced_height {}",
            state.height
        ));
    }

    let mut cold_boot_height = None;
    let mut goals_verified = 0usize;
    let mut stubs_verified = 0usize;

    // Step 1: Cold boot from zero-trust verified `GoalBundle` + `StubBundle` when DB is fresh!
    // NEVER silently skip Step 1 when `rpc_latest_height > 0` (`P3C-01`)!
    if state.height == 0 {
        if rpc_latest_height == 0 {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| e.to_string())?;
            persist_tip_meta(
                &tx,
                network,
                &genesis_hash,
                0,
                &hex::encode([0u8; 32]),
                &hex::encode([0u8; 32]),
                false,
                None,
            )?;
            tx.commit().map_err(|e| e.to_string())?;
        } else {
            let g_man_json = client
                .call("lmr_getBundleManifest", json!({ "kind": "goals" }))
                .await
                .map_err(|e| {
                    format!(
                        "cold-boot GoalBundle manifest required at height {rpc_latest_height} (fail-closed): {e}"
                    )
                })?;
            let s_man_json = client
                .call("lmr_getBundleManifest", json!({ "kind": "stubs" }))
                .await
                .map_err(|e| {
                    format!(
                        "cold-boot StubBundle manifest required at height {rpc_latest_height} (fail-closed): {e}"
                    )
                })?;

            let mut g_man = parse_goal_bundle_manifest(&g_man_json)?;
            let mut s_man = parse_stub_bundle_manifest(&s_man_json)?;

            // Attempt common-height alignment first when GoalBundle & StubBundle heights differ
            if g_man.height != s_man.height {
                if g_man.height > s_man.height {
                    if let Ok(s2) = client
                        .call(
                            "lmr_getBundleManifest",
                            json!({ "kind": "stubs", "height": g_man.height.to_string() }),
                        )
                        .await
                    {
                        s_man = parse_stub_bundle_manifest(&s2)?;
                    } else if let Ok(g2) = client
                        .call(
                            "lmr_getBundleManifest",
                            json!({ "kind": "goals", "height": s_man.height.to_string() }),
                        )
                        .await
                    {
                        g_man = parse_goal_bundle_manifest(&g2)?;
                    }
                } else if let Ok(g2) = client
                    .call(
                        "lmr_getBundleManifest",
                        json!({ "kind": "goals", "height": s_man.height.to_string() }),
                    )
                    .await
                {
                    g_man = parse_goal_bundle_manifest(&g2)?;
                } else if let Ok(s2) = client
                    .call(
                        "lmr_getBundleManifest",
                        json!({ "kind": "stubs", "height": g_man.height.to_string() }),
                    )
                    .await
                {
                    s_man = parse_stub_bundle_manifest(&s2)?;
                }
            }

            if g_man.height == 0 || s_man.height == 0 {
                return Err("cold-boot bundle manifest height must be >= 1".into());
            }
            if g_man.height.abs_diff(s_man.height) > MAX_BUNDLE_BRIDGE_GAP {
                return Err(format!(
                    "GoalBundle height {} and StubBundle height {} diverge by > {MAX_BUNDLE_BRIDGE_GAP} blocks (fail-closed)",
                    g_man.height, s_man.height
                ));
            }

            // Stream-verify EVERY chunk against manifest bounds + SHA-256 BEFORE assembling (`P3C-07`)
            let g_chunks = download_and_verify_bundle_chunks(
                client,
                "goals",
                g_man.height,
                g_man.chunk_size_bytes,
                g_man.total_payload_bytes,
                &g_man.chunk_hashes,
            )
            .await?;
            let (g_hh, g_hdr, g_hdr_json) =
                fetch_verified_header(client, g_man.height, &genesis_hash).await?;
            let g_payload = verify_goal_bundle(
                &g_man,
                network,
                &genesis_hash,
                g_man.height,
                &g_hh,
                &g_hdr.goals_state_merkle_root,
                &g_chunks,
                |z| decompress_bundle_zstd(z, MAX_DECOMPRESSED_BUNDLE_BYTES),
            )
            .map_err(|e| format!("ZERO-TRUST GoalBundle verification failed: {e}"))?;

            let s_chunks = download_and_verify_bundle_chunks(
                client,
                "stubs",
                s_man.height,
                s_man.chunk_size_bytes,
                s_man.total_payload_bytes,
                &s_man.chunk_hashes,
            )
            .await?;
            let (s_hh, s_hdr, s_hdr_json) = if s_man.height == g_man.height {
                (g_hh, g_hdr.clone(), g_hdr_json.clone())
            } else {
                fetch_verified_header(client, s_man.height, &genesis_hash).await?
            };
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

            goals_verified = g_payload.open_goal_statements_sorted.len();
            stubs_verified = s_payload.active_stubs_sorted.len();

            // Build verified in-memory Tree 1 & Tree 2 + JMTs at their verified heights
            let mut tree1_map: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
            let mut tree1_jmt = JmtTree::new();
            for (k, v) in s_payload.tree1_leaves_sorted {
                tree1_jmt.insert_raw(&k, &v);
                tree1_map.insert(k, v);
            }
            let mut stubs_map: BTreeMap<String, String> = s_payload
                .active_stubs_sorted
                .into_iter()
                .map(|(cid, raw)| (hex::encode(cid), String::from_utf8_lossy(&raw).into_owned()))
                .collect();

            let mut tree2_map: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
            let mut tree2_jmt = JmtTree::new();
            for (k, v) in g_payload.tree2_leaves_sorted {
                tree2_jmt.insert_raw(&k, &v);
                tree2_map.insert(k, v);
            }
            let mut goals_map: BTreeMap<String, String> = g_payload
                .open_goal_statements_sorted
                .into_iter()
                .map(|(gid, raw)| (gid, String::from_utf8_lossy(&raw).into_owned()))
                .collect();

            // If bundle heights still differ, bridge ONLY the lagging tree cleanly to `max(H_g, H_s)`
            // verifying contiguous hash chain + JMT root at every step (NEVER replaying stale deltas!)
            let mut bridged_headers: Vec<(u64, Hash32, Value)> = Vec::new();
            let (boot_h, boot_hh, boot_hdr) = if g_man.height > s_man.height {
                bridge_lagging_bundle_tree(
                    client,
                    &genesis_hash,
                    s_man.height,
                    s_hh,
                    g_man.height,
                    g_hh,
                    true,
                    &mut tree1_map,
                    &mut tree1_jmt,
                    &mut stubs_map,
                    &mut tree2_map,
                    &mut tree2_jmt,
                    &mut goals_map,
                    &mut bridged_headers,
                )
                .await?;
                (g_man.height, g_hh, g_hdr)
            } else if s_man.height > g_man.height {
                bridge_lagging_bundle_tree(
                    client,
                    &genesis_hash,
                    g_man.height,
                    g_hh,
                    s_man.height,
                    s_hh,
                    false,
                    &mut tree1_map,
                    &mut tree1_jmt,
                    &mut stubs_map,
                    &mut tree2_map,
                    &mut tree2_jmt,
                    &mut goals_map,
                    &mut bridged_headers,
                )
                .await?;
                (s_man.height, s_hh, s_hdr)
            } else {
                (g_man.height, g_hh, g_hdr)
            };

            if tree1_jmt.root() != boot_hdr.stubs_merkle_root
                || tree2_jmt.root() != boot_hdr.goals_state_merkle_root
            {
                return Err(
                    "SECURITY VIOLATION: cold-boot Tree 1 / Tree 2 roots mismatch aligned BlockHeader"
                        .into(),
                );
            }

            let boot_hh_hex = hex::encode(boot_hh);
            let boot_seed_hex = hex::encode(boot_hdr.next_block_seed);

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
            for (h, hh, hdr_j) in &bridged_headers {
                tx.execute(
                    "INSERT OR REPLACE INTO headers (height, header_hash, header_json) VALUES (?1, ?2, ?3)",
                    params![*h as i64, hex::encode(hh), hdr_j.to_string()],
                )
                .map_err(|e| e.to_string())?;
            }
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
                tx.execute(
                    "INSERT OR REPLACE INTO active_stubs (tx_cid, stub_lean_utf8) VALUES (?1, ?2)",
                    params![cid_hex, stub_utf8],
                )
                .map_err(|e| e.to_string())?;
            }
            persist_tip_meta(
                &tx,
                network,
                &genesis_hash,
                boot_h,
                &boot_hh_hex,
                &boot_seed_hex,
                true,
                None,
            )?;
            tx.commit().map_err(|e| e.to_string())?;

            cold_boot_height = Some(boot_h);
            state.height = boot_h;
            state.header_hash = boot_hh;
            state.next_block_seed = boot_hdr.next_block_seed;
            state.tree1_jmt = Some(tree1_jmt);
            state.tree2_jmt = Some(tree2_jmt);
        }
    }

    // Step 2: Intraday delta catch-up via `lmr_getBlocks(detail = "results", count = 32)`
    let mut blocks_applied = 0u64;
    catch_up_result_blocks(client, &mut conn, &mut state, &mut blocks_applied).await?;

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
            if txt.len() > MAX_WS_TEXT_FRAME_BYTES {
                return Err(format!(
                    "WS lmr_subscribeHeaders frame exceeds {MAX_WS_TEXT_FRAME_BYTES} bytes"
                ));
            }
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
                && h > state.height
            {
                catch_up_result_blocks(client, &mut conn, &mut state, &mut blocks_applied).await?;
            }
        }
    }

    Ok(CatalogSyncReport {
        cold_boot_height,
        goals_verified,
        stubs_verified,
        blocks_applied,
        synced_height: state.height,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use lemmarium_crypto::{AuthKeypair, AuthSig, BlsSecretKey, SIG_ALG_ED25519};
    use lemmarium_node::rpc::codec::{
        block_header_to_json, finality_cert_to_json, tx_execution_record_to_json,
    };
    use lemmarium_protocol::merkle::chunk_root;
    use lemmarium_protocol::state_leaves::PREFIX_ROSTER_NODE;
    use lemmarium_protocol::types::{
        CommitteeOutcome, CommitteeOutcomeCert, ContentBlobRef, ExportedDecl, FinalityCert,
        TAG_TX_PROOF_SUBMIT, TxExecutionRecord, TxHeader, Vote,
    };

    type TestRosterAndKeys = (
        BTreeMap<Vec<u8>, Vec<u8>>,
        Vec<(NodeId, AuthKeypair, BlsSecretKey)>,
    );

    fn make_roster_and_kps() -> TestRosterAndKeys {
        let mut leaves = BTreeMap::new();
        let mut kps = Vec::new();
        for i in 0..4u8 {
            let mut s = [0u8; 32];
            s[0] = i + 10;
            let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &s).unwrap();
            let bls = BlsSecretKey::keygen_ietf(&s, b"cat-test").unwrap();
            let nid = kp.node_id();
            let leaf = RosterNodeLeaf {
                auth_pubkey: kp.public_key(),
                seed_pubkey: bls.public_key(),
                reward_wallet: sha256(&[i]),
                is_archive: true,
                joined_block: 0,
                lease_until_block: 100,
                kernel_stack: "lean-cpp-4.36.0".into(),
                supported_foundations_sorted: vec!["mathlib-v4.36.0".into()],
                supported_features_sorted: vec![],
                leave_deferred: false,
            };
            leaves.insert(key_hash32(PREFIX_ROSTER_NODE, &nid), leaf.encode_canonical());
            kps.push((nid, kp, bls));
        }
        (leaves, kps)
    }

    fn sign_fc(
        network: Network,
        ctx: &Hash32,
        hdr: &BlockHeader,
        kps: &[(NodeId, AuthKeypair, BlsSecretKey)],
        count: usize,
    ) -> FinalityCert {
        let hh = hdr.header_hash();
        let mut precommits = Vec::new();
        for (nid, kp, _) in kps.iter().take(count) {
            let vote = Vote {
                block_height: hdr.block_height,
                round: 0,
                header_hash_opt: Some(hh),
                witness_id: *nid,
                sig: AuthSig {
                    alg_id: SIG_ALG_ED25519,
                    sig_bytes: vec![0u8; 64],
                },
            };
            let dig = vote.precommit_digest(network, ctx);
            precommits.push((*nid, kp.sign_deterministic(&dig).unwrap()));
        }
        precommits.sort_by_key(|(nid, _)| *nid);
        FinalityCert {
            round: 0,
            precommits,
        }
    }

    #[test]
    fn stream_bundle_chunk_verifier_rejects_bad_sha256_oversized_chunk_and_oversized_total() {
        let good = vec![0x42u8; 1024];
        let good_hash = sha256(&good);
        assert!(verify_single_bundle_chunk(&good, 0, 1024, &good_hash).is_ok());

        // 1-bit SHA-256 tamper rejected immediately!
        let mut bad = good.clone();
        bad[17] ^= 0x01;
        let err = verify_single_bundle_chunk(&bad, 0, 1024, &good_hash).unwrap_err();
        assert!(err.contains("SHA-256 mismatch"), "got: {err}");

        // Wrong length rejected!
        let err = verify_single_bundle_chunk(&good[..512], 0, 1024, &good_hash).unwrap_err();
        assert!(err.contains("size mismatch"), "got: {err}");

        // Manifest chunk_size > 1 MiB or total_payload > 256 MiB rejected BEFORE downloading!
        assert!(validate_bundle_manifest_limits(MAX_SNAPSHOT_CHUNK_BYTES + 1, 1024, 1).is_err());
        assert!(
            validate_bundle_manifest_limits(1024, MAX_BUNDLE_TOTAL_PAYLOAD_BYTES + 1, 262_145)
                .is_err()
        );
    }

    #[test]
    fn catalog_rejects_non_contiguous_header_tampered_stub_bad_fc_and_pin_mismatch() {
        let mut conn = Connection::open_in_memory().unwrap();
        init_catalog_schema(&conn).unwrap();

        let (roster_leaves, kps) = make_roster_and_kps();
        let gh = sha256(b"cat-gen");
        let prev_hh = sha256(b"block-1-hh");
        let prev_seed = sha256(b"block-1-seed");

        let mut roster_jmt = JmtTree::new();
        for (k, v) in &roster_leaves {
            roster_jmt.insert_raw(k, v);
        }
        let roster_root = roster_jmt.root();

        let mut state = CatalogTipState {
            network: Network::Devnet,
            genesis_hash: gh,
            chain_context_hash: gh,
            height: 1,
            header_hash: prev_hh,
            next_block_seed: prev_seed,
            tree1_jmt: Some(JmtTree::new()),
            tree2_jmt: Some(JmtTree::new()),
            roster_leaves: Some(roster_leaves.clone()),
        };

        // Build a valid Block #2 containing 1 proof stub
        let wallet_kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x99; 32]).unwrap();
        let src = b"theorem t : True := trivial\n";
        let bref = ContentBlobRef {
            role: 1,
            cid: sha256(src),
            raw_bytes: src.len() as u32,
            chunk_root: chunk_root(src).unwrap(),
        };
        let mut tx_hdr = TxHeader {
            version: 1,
            network: Network::Devnet,
            chain_context_hash: gh,
            sender: wallet_kp.wallet_id(),
            sender_pubkey_opt: Some(wallet_kp.public_key()),
            seq_num: 1,
            block_ref: 1,
            payload_head: TxPayloadHead::ProofSubmit {
                module_name: "Demo.Cat".into(),
                foundation: "mathlib-v4.36.0".into(),
                compute_units: 1,
                priority_tip_lemma: 0,
                deps_lock: BTreeMap::new(),
                tags: vec![],
                goal_close: None,
                content_manifest: vec![bref],
            },
            sig: AuthSig {
                alg_id: SIG_ALG_ED25519,
                sig_bytes: vec![0u8; 64],
            },
        };
        let tx_cid = tx_hdr.tx_cid();
        tx_hdr.sig = wallet_kp.sign_deterministic(&tx_cid).unwrap();

        let stub_text = "-- stub\naxiom t : Prop\n";
        let stub_cid = sha256(stub_text.as_bytes());
        let stub_leaf = StubLeaf {
            tx_kind: TAG_TX_PROOF_SUBMIT,
            status: StubLeaf::STATUS_CONFIRMED,
            foundation: "mathlib-v4.36.0".into(),
            stub_cid_opt: Some(stub_cid),
            exported_decls_hash: sha256(b"decls"),
            used_dep_cids_sorted: vec![],
            taint_reasons_sorted: vec![],
            active_patch_cid_opt: None,
            orig_revoked: false,
            sender: wallet_kp.wallet_id(),
            cu_declared: 1,
            signers_sorted: vec![kps[0].0],
        };
        let stub_key = key_hash32(PREFIX_STUB, &tx_cid);
        let stub_val = stub_leaf.encode_canonical();
        let mut t1 = JmtTree::new();
        t1.insert_raw(&stub_key, &stub_val);

        let mut outcome = CommitteeOutcome {
            tx_cid,
            block_ref: 1,
            verdict_kind: CommitteeOutcome::VERDICT_PASS,
            reject_kind: CommitteeOutcome::REJECT_NONE,
            verdict_hash: [0u8; 32],
            stub_cid: Some(stub_cid),
            goal_match: CommitteeOutcome::GOAL_MATCH_NONE,
            matched_decl: None,
            used_dep_cids: vec![],
            transitive_axioms: vec![],
            exported_decls: vec![ExportedDecl {
                name: "t".into(),
                kind: 1,
                type_hash: sha256(b"t"),
            }],
        };
        outcome.verdict_hash = outcome.calc_verdict_hash(Network::Devnet, &gh, "mathlib-v4.36.0");
        let rec = TxExecutionRecord {
            tx_header: tx_hdr,
            outcome_cert: CommitteeOutcomeCert {
                attempt: 0,
                outcome,
                attestations: vec![],
            },
            stub_lean_zstd: Some(lemmarium_node::archive::encode_wire_zstd(stub_text.as_bytes()).unwrap()),
            goal_statements_zstd: vec![],
        };

        let hdr2 = BlockHeader {
            genesis_hash: gh,
            block_height: 2,
            prev_block_hash: prev_hh,
            orig_proposer_id: kps[0].0,
            orig_round: 0,
            timestamp_utc: 1_700_000_120,
            body_hash: sha256(b"b2"),
            proposer_bls_reveal: kps[0].2.sign_pop(&prev_seed),
            roster_merkle_root: roster_root,
            stubs_merkle_root: t1.root(),
            goals_state_merkle_root: JmtTree::new().root(),
            gas_state_merkle_root: sha256(b"gas2"),
            next_block_seed: sha256(b"seed-2"),
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        };
        let fc2 = sign_fc(Network::Devnet, &gh, &hdr2, &kps, 3);
        let valid_blk = json!({
            "height": "2",
            "header_hash": hex::encode(hdr2.header_hash()),
            "header": block_header_to_json(&hdr2),
            "finality_cert": finality_cert_to_json(&fc2),
            "state_deltas": {
                "tree0_roster_changes": [],
                "tree1_stub_and_name_changes": [{
                    "leaf_key_hex": hex::encode(&stub_key),
                    "leaf_value_cbor_hex": hex::encode(&stub_val),
                }],
                "tree2_goal_changes": [],
            },
            "executed_records": [tx_execution_record_to_json(&rec)],
        });

        // 1. Non-contiguous height jump (height=3 while at 1) MUST be rejected!
        let mut jump_blk = valid_blk.clone();
        jump_blk["height"] = json!("3");
        assert!(
            apply_result_block_to_db(&mut conn, &mut state, &jump_blk)
                .unwrap_err()
                .contains("non-contiguous")
        );

        // 2. Broken prev_block_hash MUST be rejected!
        let mut bad_prev_hdr = hdr2.clone();
        bad_prev_hdr.prev_block_hash = sha256(b"wrong-prev");
        let bad_prev_fc = sign_fc(Network::Devnet, &gh, &bad_prev_hdr, &kps, 3);
        let mut bad_prev_blk = valid_blk.clone();
        bad_prev_blk["header"] = block_header_to_json(&bad_prev_hdr);
        bad_prev_blk["header_hash"] = json!(hex::encode(bad_prev_hdr.header_hash()));
        bad_prev_blk["finality_cert"] = finality_cert_to_json(&bad_prev_fc);
        assert!(
            apply_result_block_to_db(&mut conn, &mut state, &bad_prev_blk)
                .unwrap_err()
                .contains("broken hash chain")
        );

        // 3. Insufficient FinalityCert quorum (2 of 4 < 3) MUST be rejected!
        let short_fc = sign_fc(Network::Devnet, &gh, &hdr2, &kps, 2);
        let mut bad_fc_blk = valid_blk.clone();
        bad_fc_blk["finality_cert"] = finality_cert_to_json(&short_fc);
        assert!(
            apply_result_block_to_db(&mut conn, &mut state, &bad_fc_blk)
                .unwrap_err()
                .contains("quorum failure")
        );

        // 4. Tampered stub_lean_utf8 (SHA-256 != stub_cid) MUST be rejected BEFORE writing to SQLite!
        let mut bad_stub_blk = valid_blk.clone();
        bad_stub_blk["executed_records"][0]["stub_lean_utf8_opt"] =
            json!("-- maliciously altered stub\naxiom evil : False\n");
        assert!(
            apply_result_block_to_db(&mut conn, &mut state, &bad_stub_blk)
                .unwrap_err()
                .contains("SHA256(stub_lean_utf8)")
        );
        let stub_rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM active_stubs", [], |r| r.get(0))
            .unwrap();
        assert_eq!(stub_rows, 0, "tampered stub MUST NOT be written to SQLite");

        // 4b. Tampered goal_statement_utf8 (SHA-256 != statement_cid) MUST be rejected!
        let goal_stmt = b"def GoalTest : Prop := True\n";
        let goal_cid_hash = sha256(goal_stmt);
        let goal_bref = ContentBlobRef {
            role: 2,
            cid: goal_cid_hash,
            raw_bytes: goal_stmt.len() as u32,
            chunk_root: chunk_root(goal_stmt).unwrap(),
        };
        let mut g_tx_hdr = TxHeader {
            version: 1,
            network: Network::Devnet,
            chain_context_hash: gh,
            sender: wallet_kp.wallet_id(),
            sender_pubkey_opt: Some(wallet_kp.public_key()),
            seq_num: 2,
            block_ref: 1,
            payload_head: TxPayloadHead::GoalCreate {
                goal_id: "g-tamper".into(),
                title: "Tamper Test".into(),
                foundation: "mathlib-v4.36.0".into(),
                deps_lock: BTreeMap::new(),
                compute_units: 1,
                priority_tip_lemma: 0,
                initial_escrow_lemma: 10_000_000_000,
                content_manifest: vec![goal_bref],
            },
            sig: AuthSig {
                alg_id: SIG_ALG_ED25519,
                sig_bytes: vec![0u8; 64],
            },
        };
        let g_tx_cid = g_tx_hdr.tx_cid();
        g_tx_hdr.sig = wallet_kp.sign_deterministic(&g_tx_cid).unwrap();
        let g_leaf = GoalLeaf {
            parent_id_opt: None,
            foundation: "mathlib-v4.36.0".into(),
            statement_cid: goal_cid_hash,
            deps_lock: BTreeMap::new(),
            status: GoalLeaf::STATUS_OPEN,
            reopen_epoch: 0,
            escrow_lemma: 10_000_000_000,
            winning_route_opt: None,
            closed_by_tx_opt: None,
            blocking_case_ids_sorted: vec![],
            deferred_direct_closes_sorted: vec![],
        };
        let g_rec_json = json!({
            "tx_cid": hex::encode(g_tx_cid),
            "tx_header": lemmarium_node::rpc::codec::tx_header_to_json(&g_tx_hdr),
            "outcome_cert": {},
            "stub_lean_utf8_opt": null,
            "goal_statements_utf8": ["def TamperedGoal : Prop := False\n"],
        });
        let g_err = verify_and_extract_block_records(
            &[g_rec_json],
            false,
            true,
            |_| Ok(None),
            |_| Ok(Some(g_leaf.clone())),
        )
        .unwrap_err();
        assert!(g_err.contains("SHA256(goal_statement)"), "got: {g_err}");

        // 5. Valid block commits cleanly and pins tip metadata!
        let applied_h = apply_result_block_to_db(&mut conn, &mut state, &valid_blk).unwrap();
        assert_eq!(applied_h, 2);
        assert_eq!(state.height, 2);
        assert_eq!(get_meta_str(&conn, "synced_height").unwrap().as_deref(), Some("2"));
        assert_eq!(get_meta_str(&conn, "network").unwrap().as_deref(), Some("devnet"));
        let gh_hex = hex::encode(gh);
        assert_eq!(
            get_meta_str(&conn, "genesis_hash").unwrap().as_deref(),
            Some(gh_hex.as_str())
        );

        // 6. Re-opening DB with mismatched network or genesis_hash MUST fail-closed!
        assert!(
            load_and_verify_tip_state(&conn, Network::Mainnet, gh, gh, None, None).is_err()
        );
        assert!(
            load_and_verify_tip_state(&conn, Network::Devnet, sha256(b"other-gen"), gh, None, None)
                .is_err()
        );
        assert!(
            load_and_verify_tip_state(&conn, Network::Devnet, gh, gh, Some(Network::Devnet), Some(&gh))
                .is_ok()
        );
    }
}
