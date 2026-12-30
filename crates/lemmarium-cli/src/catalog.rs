//! `SPEC-05 §4.3`: Zero-Trust Local Catalog Synchronizer (`--genesis` / `--trusted-checkpoint`
//! anchored cold boot -> `lmr_getBlocks(detail = "results")` intraday catch-up -> hardened
//! `WS lmr_subscribeHeaders` live merge), enforcing chain pinning, streaming chunk SHA-256
//! verification, fail-closed `FinalityCert` Q(W) quorum & Tree 0/1/2 JMT root verification,
//! duplicate-delta rejection, completeness & archive-backed revocation/closure/restore lifecycle,
//! and `active_stub_axioms_sorted` persistence (`P3C-01`, `P3C-07`, `R2C-01`, `R2C-02`, `R2C-03`,
//! `R2C-09`, `R2D-08`, `R3C-01`, `R3C-02`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use lemmarium_crypto::{Hash32, NodeId, sha256};
use lemmarium_node::bundles::decompress_bundle_zstd;
use lemmarium_node::rpc::codec::{
    block_header_to_json, network_to_str, parse_block_header, parse_network,
    parse_state_snapshot_manifest, parse_stub_bundle_manifest, parse_tx_header,
};
use lemmarium_node::rpc::strict_json::{parse_hash32_hex, parse_hash32_str, parse_u64_dec_str};
use lemmarium_protocol::bundles::verify_stub_bundle;
use lemmarium_protocol::cbor::{CanonicalCbor, decode_strict_cbor};
use lemmarium_protocol::executor::LipRegistry;
use lemmarium_protocol::merkle::{JmtTree, merkle_root};
use lemmarium_protocol::params::{GenesisConfig, ProtocolParams};
use lemmarium_protocol::snapshot::{
    MAX_SNAPSHOT_CHUNK_BYTES, SnapshotAnchorHeader, verify_snapshot_payload,
};
use lemmarium_protocol::state_leaves::{
    GoalLeaf, MemStateStore, PREFIX_GOAL, PREFIX_STUB, RosterNodeLeaf, StubLeaf, key_hash32,
    key_str,
};
use lemmarium_protocol::types::{
    BlockHeader, Network, RecoveryTuple, TAG_TX_PROOF_PATCH, TAG_TX_PROOF_SUBMIT, TxPayloadHead,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params};
use serde_json::{Value, json};

use crate::rpc_client::{
    RpcClient, WS_CONNECT_TIMEOUT_SECS, WS_READ_TIMEOUT_SECS, WS_SEND_TIMEOUT_SECS,
    connect_hardened_ws, read_next_ws_json, send_ws_text_timeout,
};
use crate::verify_helpers::{
    build_genesis_roster_leaves_and_root, effective_params_for_roster, load_genesis_file,
    load_genesis_goals_file, params_for_network_and_roster, parse_finality_cert,
    parse_roster_map_from_leaves, validate_chain_pin, verify_finality_cert_quorum,
    verify_finality_cert_structure,
};

const MAX_DECOMPRESSED_BUNDLE_BYTES: usize = 64 * 1024 * 1024;
/// Hard total compressed payload ceiling per bundle (`256 MiB`, `P3C-07`).
pub(crate) const MAX_BUNDLE_TOTAL_PAYLOAD_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum height gap bridged between a verified `StateSnapshot` and a lagging `StubBundle`.
const MAX_BUNDLE_BRIDGE_GAP: u64 = 1_024;
/// Minimum historical block snapshots retained in `roster_history` (covers `[tip - 64 ..= tip]`, `R2C-01`).
pub(crate) const ROSTER_HISTORY_RETENTION_BLOCKS: u64 = 64;

/// Configuration options for `run_catalog_sync` (`SPEC-05 §4.3`, `R2C-01`).
#[derive(Clone, Debug, Default)]
pub struct CatalogSyncOptions {
    pub watch: bool,
    pub expected_network: Option<Network>,
    pub expected_genesis_hash: Option<Hash32>,
    pub genesis_path: Option<PathBuf>,
    pub genesis_goals_path: Option<PathBuf>,
    pub trusted_checkpoint: Option<(u64, Hash32)>,
}

#[derive(Clone, Debug)]
pub struct CatalogSyncReport {
    pub cold_boot_height: Option<u64>,
    pub goals_verified: usize,
    pub stubs_verified: usize,
    pub blocks_applied: u64,
    pub synced_height: u64,
}

/// Read-only trust anchor loaded from an existing `catalog.sqlite` for `stub --verify --catalog`
/// and `submit-proof --catalog` (`R2C-01`, `R2C-05`).
#[derive(Clone, Debug)]
pub(crate) struct CatalogTrustContext {
    pub network: Network,
    pub genesis_hash: Hash32,
    pub base_params: Option<ProtocolParams>,
    pub header_hash_at_target: Option<Hash32>,
    pub header_at_target: Option<BlockHeader>,
    pub prev_seed_at_target: Option<Hash32>,
    pub prev_roster_for_target: Option<BTreeMap<NodeId, RosterNodeLeaf>>,
    pub roster_and_seed_at_ref: Option<(BTreeMap<NodeId, RosterNodeLeaf>, Hash32)>,
}

impl CatalogTrustContext {
    pub(crate) fn effective_params(&self, roster_len: usize) -> ProtocolParams {
        match &self.base_params {
            Some(bp) => effective_params_for_roster(self.network, bp, roster_len),
            None => params_for_network_and_roster(self.network, roster_len),
        }
    }
}

/// Live verified tip state maintained across Step 1/2/3 of `sync-catalog`.
struct CatalogTipState {
    network: Network,
    genesis_hash: Hash32,
    chain_context_hash: Hash32,
    base_params: Option<ProtocolParams>,
    height: u64,
    header_hash: Hash32,
    next_block_seed: Hash32,
    tree1_jmt: Option<JmtTree>,
    tree2_jmt: Option<JmtTree>,
    roster_leaves: Option<BTreeMap<Vec<u8>, Vec<u8>>>,
}

impl CatalogTipState {
    fn effective_params(&self, roster_len: usize) -> ProtocolParams {
        match &self.base_params {
            Some(bp) => effective_params_for_roster(self.network, bp, roster_len),
            None => params_for_network_and_roster(self.network, roster_len),
        }
    }
}

#[derive(Clone, Debug)]
struct VerifiedStubRecord {
    tx_cid: Hash32,
    tx_cid_hex: String,
    stub_utf8: String,
    transitive_axioms: Vec<String>,
}

/// SHA-256-verified archived stub payload eligible for restoration into `active_stubs` (`R3C-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
struct ArchivedStubPayload {
    tx_cid_hex: String,
    stub_utf8: String,
    transitive_axioms_json: Option<String>,
}

#[derive(Clone, Debug, Default)]
struct VerifiedRecordPayloads {
    stubs: Vec<VerifiedStubRecord>,
    open_goals: Vec<(String, String)>,
    archived_goals: Vec<(String, String)>,
}

#[derive(Clone, Debug, Default)]
struct Tree1DeltaPlan {
    pruned_cids: Vec<String>,
    restored_stubs: Vec<ArchivedStubPayload>,
}

#[derive(Clone, Debug, Default)]
struct Tree2DeltaPlan {
    pruned_gids: Vec<String>,
    restored_goals: Vec<(String, String)>,
}

type ArchivedStubRow = (String, Option<String>);
type ArchivedStubMap = BTreeMap<String, ArchivedStubRow>;
type RosterHistoryEntry = (u64, BTreeMap<Vec<u8>, Vec<u8>>, Hash32, Hash32);
type RosterHistoryLookup = (BTreeMap<NodeId, RosterNodeLeaf>, Hash32, Hash32);

/// Consistent with `StateSnapshot` (`snapshot.rs`): goals in `OPEN`, `REOPENED`, or
/// `PENDING_SUPERSEDE` retain their verified statement in `open_goal_statements` (`R3C-02`).
fn goal_requires_open_statement(gl: &GoalLeaf) -> bool {
    gl.is_open() || gl.status == GoalLeaf::STATUS_PENDING_SUPERSEDE
}

fn open_catalog_db(out_dir: &Path) -> Result<Connection, String> {
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    let db_path = out_dir.join("catalog.sqlite");
    let conn = Connection::open(&db_path).map_err(|e| e.to_string())?;
    init_catalog_schema(&conn)?;
    Ok(conn)
}

fn ensure_column_exists(
    conn: &Connection,
    table: &str,
    column: &str,
    col_def: &str,
) -> Result<(), String> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .map_err(|e| e.to_string())?;
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    if !cols.iter().any(|c| c == column) {
        conn.execute(
            &format!("ALTER TABLE {table} ADD COLUMN {column} {col_def}"),
            [],
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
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
        CREATE TABLE IF NOT EXISTS roster_history (
            height INTEGER PRIMARY KEY,
            roster_leaves_json TEXT NOT NULL,
            next_block_seed_hex TEXT NOT NULL,
            header_hash_hex TEXT NOT NULL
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
            stub_lean_utf8 TEXT NOT NULL,
            transitive_axioms_json TEXT
        );
        CREATE TABLE IF NOT EXISTS open_goal_statements (
            goal_id TEXT PRIMARY KEY,
            statement_utf8 TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS archived_stubs (
            tx_cid TEXT PRIMARY KEY,
            stub_lean_utf8 TEXT NOT NULL,
            transitive_axioms_json TEXT
        );
        CREATE TABLE IF NOT EXISTS archived_goal_statements (
            goal_id TEXT PRIMARY KEY,
            statement_utf8 TEXT NOT NULL
        );
        ",
    )
    .map_err(|e| e.to_string())?;

    // Backward-compatible migration for existing catalog.sqlite databases (`R2D-08`)
    ensure_column_exists(conn, "active_stubs", "transitive_axioms_json", "TEXT")?;
    Ok(())
}

fn get_meta_str(conn: &Connection, key: &str) -> Result<Option<String>, String> {
    conn.query_row("SELECT v FROM meta WHERE k = ?1", params![key], |r| {
        r.get::<_, String>(0)
    })
    .optional()
    .map_err(|e| format!("failed to read meta['{key}']: {e}"))
}

fn load_persisted_base_params(
    conn: &Connection,
    expected_network: Network,
    expected_genesis_hash: &Hash32,
) -> Result<Option<ProtocolParams>, String> {
    let Some(hex_str) = get_meta_str(conn, "genesis_cbor_hex")? else {
        return Ok(None);
    };
    let raw = hex::decode(hex_str.trim())
        .map_err(|e| format!("corrupt meta['genesis_cbor_hex']: {e}"))?;
    let genesis = GenesisConfig::decode_canonical_checked(&raw)
        .map_err(|e| format!("corrupt GenesisConfig in meta['genesis_cbor_hex']: {e}"))?;
    validate_chain_pin(
        genesis.network,
        &genesis.genesis_hash(),
        Some(expected_network),
        Some(expected_genesis_hash),
    )?;
    let bp = genesis
        .derive_protocol_params()
        .map_err(|e| format!("invalid protocol params in meta['genesis_cbor_hex']: {e}"))?;
    Ok(Some(bp))
}

fn table_exists(conn: &Connection, table_name: &str) -> Result<bool, String> {
    let found: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
            params![table_name],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    Ok(found.is_some())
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
        .map_err(|e| format!("corrupt roster_leaves_json: {e}"))?;
    let mut map = BTreeMap::new();
    for [k_hex, v_hex] in pairs {
        let k = hex::decode(&k_hex).map_err(|e| format!("corrupt roster leaf key hex: {e}"))?;
        let v = hex::decode(&v_hex).map_err(|e| format!("corrupt roster leaf val hex: {e}"))?;
        map.insert(k, v);
    }
    Ok(map)
}

fn persist_roster_history_entry(
    tx: &Transaction<'_>,
    height: u64,
    roster_leaves: &BTreeMap<Vec<u8>, Vec<u8>>,
    next_block_seed_hex: &str,
    header_hash_hex: &str,
    prune_relative_to_tip: Option<u64>,
) -> Result<(), String> {
    tx.execute(
        "INSERT OR REPLACE INTO roster_history (
            height, roster_leaves_json, next_block_seed_hex, header_hash_hex
         ) VALUES (?1, ?2, ?3, ?4)",
        params![
            height as i64,
            encode_roster_leaves_json(roster_leaves),
            next_block_seed_hex,
            header_hash_hex,
        ],
    )
    .map_err(|e| e.to_string())?;
    if let Some(tip) = prune_relative_to_tip {
        let min_keep = tip.saturating_sub(ROSTER_HISTORY_RETENTION_BLOCKS);
        tx.execute(
            "DELETE FROM roster_history WHERE height < ?1",
            params![min_keep as i64],
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn load_roster_history_row(
    conn: &Connection,
    has_table: bool,
    height: u64,
) -> Result<Option<RosterHistoryLookup>, String> {
    if !has_table {
        return Ok(None);
    }
    let row_opt: Option<(String, String, String)> = conn
        .query_row(
            "SELECT roster_leaves_json, next_block_seed_hex, header_hash_hex FROM roster_history WHERE height = ?1",
            params![height as i64],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    let Some((leaves_raw, seed_hex, hh_hex)) = row_opt else {
        return Ok(None);
    };
    let leaves = decode_roster_leaves_json(&leaves_raw)?;
    let rmap = parse_roster_map_from_leaves(&leaves)?;
    if rmap.is_empty() {
        return Ok(None);
    }
    let seed = parse_hash32_str(&seed_hex, "roster_history.next_block_seed_hex")?;
    let hh = parse_hash32_str(&hh_hex, "roster_history.header_hash_hex")?;
    if seed == [0u8; 32] {
        return Ok(None);
    }
    Ok(Some((rmap, seed, hh)))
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

/// Load read-only pinned chain identity, verified headers, and anchored `roster_history` from
/// `catalog.sqlite` (`R2C-01`, `R2C-05`).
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

    let synced_height = get_meta_str(&conn, "synced_height")?
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let verified_jmt = get_meta_str(&conn, "verified_jmt_trees")?.as_deref() == Some("1");
    if synced_height > 0 && !verified_jmt {
        return Err(format!(
            "SECURITY VIOLATION: local catalog '{}' at synced_height={synced_height} lacks verified_jmt_trees='1'",
            db_path.display()
        ));
    }

    let has_roster_history = table_exists(&conn, "roster_history")?;

    let (mut header_hash_at_target, header_at_target) = match conn
        .query_row(
            "SELECT header_hash, header_json FROM headers WHERE height = ?1",
            params![target_height as i64],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()
        .map_err(|e| e.to_string())?
    {
        Some((hh_str, hdr_raw)) => {
            let hh = parse_hash32_str(&hh_str, "headers.header_hash")?;
            let v: Value = serde_json::from_str(&hdr_raw)
                .map_err(|e| format!("corrupt headers.header_json at #{target_height}: {e}"))?;
            let hdr = parse_block_header(&v).map_err(|e| e.message)?;
            if hdr.header_hash() != hh {
                return Err(format!(
                    "SECURITY VIOLATION: corrupt local catalog header at #{target_height} (header_hash mismatch)"
                ));
            }
            (Some(hh), Some(hdr))
        }
        None => (None, None),
    };
    if header_hash_at_target.is_none()
        && let Some((_, _, hh)) = load_roster_history_row(&conn, has_roster_history, target_height)?
        && hh != [0u8; 32]
    {
        header_hash_at_target = Some(hh);
    }

    let synced_roster_map = match get_meta_str(&conn, "synced_roster_leaves_json")? {
        Some(raw) if !raw.is_empty() => {
            let leaves = decode_roster_leaves_json(&raw)?;
            let map = parse_roster_map_from_leaves(&leaves)?;
            if map.is_empty() { None } else { Some(map) }
        }
        _ => None,
    };
    let synced_seed_opt = get_meta_str(&conn, "synced_next_block_seed")?
        .and_then(|s| parse_hash32_str(&s, "meta.synced_next_block_seed").ok())
        .filter(|s| *s != [0u8; 32]);

    // Resolve `(prev_roster, prev_seed)` at `target_height - 1` (works across the 64-block rolling
    // window AND at height 1 using `roster_history[0]`!)
    let (prev_roster_for_target, prev_seed_at_target) = if target_height >= 1 {
        let prev_h = target_height - 1;
        if let Some((rmap, seed, _)) = load_roster_history_row(&conn, has_roster_history, prev_h)? {
            (Some(rmap), Some(seed))
        } else if synced_height == prev_h {
            let fallback_seed = synced_seed_opt.or_else(|| {
                if prev_h >= 1 {
                    conn.query_row(
                        "SELECT header_json FROM headers WHERE height = ?1",
                        params![prev_h as i64],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()
                    .ok()
                    .flatten()
                    .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
                    .and_then(|v| parse_block_header(&v).ok())
                    .map(|h| h.next_block_seed)
                } else {
                    None
                }
            });
            (synced_roster_map.clone(), fallback_seed)
        } else {
            (None, None)
        }
    } else {
        (None, None)
    };

    // Resolve `(roster_at_ref, seed_at_ref)` at `block_ref` for `PRECONFIRMED` `PreconfirmAnchor`!
    let roster_and_seed_at_ref = if let Some(ref_h) = block_ref_opt {
        if let Some((rmap, seed, _)) = load_roster_history_row(&conn, has_roster_history, ref_h)? {
            Some((rmap, seed))
        } else if ref_h == synced_height
            && let (Some(rmap), Some(seed)) = (synced_roster_map, synced_seed_opt)
        {
            Some((rmap, seed))
        } else {
            None
        }
    } else {
        None
    };

    let base_params = load_persisted_base_params(&conn, network, &genesis_hash)?;
    Ok(CatalogTrustContext {
        network,
        genesis_hash,
        base_params,
        header_hash_at_target,
        header_at_target,
        prev_seed_at_target,
        prev_roster_for_target,
        roster_and_seed_at_ref,
    })
}

/// Read-only lookup of an active stub (`(active_cid, stub_lean_utf8, transitive_axioms)`) from a
/// synced local `catalog.sqlite`, following `active_patch_cid_opt` if the root `0x01` stub was healed.
pub(crate) fn lookup_catalog_active_stub(
    catalog_dir: &Path,
    root_tx_cid: &Hash32,
) -> Result<Option<(Hash32, String, Vec<String>)>, String> {
    let db_path = catalog_dir.join("catalog.sqlite");
    if !db_path.is_file() {
        return Ok(None);
    }
    let conn = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| format!("failed to open catalog '{}': {e}", db_path.display()))?;

    // Check `tree1_leaves` for `0x11 || root_tx_cid` to resolve any `active_patch_cid_opt`
    let leaf_key_hex = hex::encode(key_hash32(PREFIX_STUB, root_tx_cid));
    let mut effective_cid = *root_tx_cid;
    if let Some(val_hex) = conn
        .query_row(
            "SELECT val_cbor_hex FROM tree1_leaves WHERE key_hex = ?1",
            params![leaf_key_hex],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(|e| e.to_string())?
        && let Ok(raw) = hex::decode(val_hex.trim())
        && let Ok(cv) = decode_strict_cbor(&raw)
        && let Ok(leaf) = StubLeaf::from_cbor(&cv)
        && let Some(patch_cid) = leaf.active_patch_cid_opt
    {
        effective_cid = patch_cid;
    }

    let eff_hex = hex::encode(effective_cid);
    let row: Option<(String, Option<String>)> = conn
        .query_row(
            "SELECT stub_lean_utf8, transitive_axioms_json FROM active_stubs WHERE tx_cid = ?1",
            params![eff_hex],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    let Some((stub_utf8, axs_json)) = row else {
        return Ok(None);
    };
    let axioms: Vec<String> = match axs_json {
        Some(raw) if !raw.trim().is_empty() => serde_json::from_str(&raw).unwrap_or_default(),
        _ => Vec::new(),
    };
    Ok(Some((effective_cid, stub_utf8, axioms)))
}

/// Read-only lookup of an open goal's canonical Lean `GoalStatement` from a synced `catalog.sqlite`.
pub(crate) fn lookup_catalog_open_goal(
    catalog_dir: &Path,
    goal_id: &str,
) -> Result<Option<String>, String> {
    let db_path = catalog_dir.join("catalog.sqlite");
    if !db_path.is_file() {
        return Ok(None);
    }
    let conn = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| format!("failed to open catalog '{}': {e}", db_path.display()))?;
    conn.query_row(
        "SELECT statement_utf8 FROM open_goal_statements WHERE goal_id = ?1",
        params![goal_id],
        |r| r.get::<_, String>(0),
    )
    .optional()
    .map_err(|e| e.to_string())
}

/// Load & verify persisted SQLite pins against CLI flags and RPC-reported chain identity (`R2C-01`, `R2C-02`).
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

    let has_verified_trees = get_meta_str(conn, "verified_jmt_trees")?.as_deref() == Some("1");
    if stored_height > 0 && !has_verified_trees {
        return Err(format!(
            "SECURITY VIOLATION: existing catalog.sqlite at synced_height={stored_height} lacks verified_jmt_trees='1'; refusing unverified incremental sync"
        ));
    }

    let persisted_base_params = load_persisted_base_params(conn, rpc_network, &rpc_genesis_hash)?;
    let roster_leaves = match get_meta_str(conn, "synced_roster_leaves_json")? {
        Some(raw) if !raw.is_empty() => Some(decode_roster_leaves_json(&raw)?),
        _ => None,
    };

    if has_verified_trees {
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
                        "SECURITY VIOLATION: catalog.sqlite missing trusted header_hash for synced_height={stored_height}"
                    )
                })?,
        };
        let header_hash = parse_hash32_str(&hh_hex, "meta.synced_header_hash")?;
        if header_hash == [0u8; 32] {
            return Err(format!(
                "SECURITY VIOLATION: catalog.sqlite has zero synced_header_hash at synced_height={stored_height}"
            ));
        }
        let next_block_seed = match get_meta_str(conn, "synced_next_block_seed")? {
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
        if next_block_seed == [0u8; 32] {
            return Err(format!(
                "SECURITY VIOLATION: catalog.sqlite missing anchored synced_next_block_seed at synced_height={stored_height}"
            ));
        }
        if roster_leaves.is_none() {
            return Err(format!(
                "SECURITY VIOLATION: catalog.sqlite at synced_height={stored_height} missing anchored Tree 0 Roster; re-initialize with --genesis or --trusted-checkpoint"
            ));
        }
        let tree1_jmt = load_jmt_from_table(conn, "tree1_leaves")?;
        let tree2_jmt = load_jmt_from_table(conn, "tree2_leaves")?;
        Ok(CatalogTipState {
            network: rpc_network,
            genesis_hash: rpc_genesis_hash,
            chain_context_hash: rpc_chain_context_hash,
            base_params: persisted_base_params,
            height: stored_height,
            header_hash,
            next_block_seed,
            tree1_jmt: Some(tree1_jmt),
            tree2_jmt: Some(tree2_jmt),
            roster_leaves,
        })
    } else {
        Ok(CatalogTipState {
            network: rpc_network,
            genesis_hash: rpc_genesis_hash,
            chain_context_hash: rpc_chain_context_hash,
            base_params: persisted_base_params,
            height: 0,
            header_hash: [0u8; 32],
            next_block_seed: [0u8; 32],
            tree1_jmt: None,
            tree2_jmt: None,
            roster_leaves: None,
        })
    }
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

type LeafChange = (Vec<u8>, Option<Vec<u8>>);

fn parse_leaf_changes(items: &[Value]) -> Result<Vec<LeafChange>, String> {
    let mut out = Vec::with_capacity(items.len());
    let mut seen_keys: BTreeSet<Vec<u8>> = BTreeSet::new();
    for (idx, item) in items.iter().enumerate() {
        let kh = item
            .get("leaf_key_hex")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("state_deltas[{idx}] missing leaf_key_hex"))?;
        let k = hex::decode(kh).map_err(|e| format!("state_deltas[{idx}] invalid key hex: {e}"))?;
        if !seen_keys.insert(k.clone()) {
            return Err(format!(
                "SECURITY VIOLATION: duplicate leaf_key_hex in state_deltas[{idx}] ({})",
                hex::encode(&k)
            ));
        }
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

fn parse_transitive_axioms_from_record(rec: &Value, idx: usize) -> Result<Vec<String>, String> {
    let ax_arr = rec
        .get("outcome_cert")
        .and_then(|c| c.get("outcome"))
        .and_then(|o| o.get("transitive_axioms"))
        .and_then(Value::as_array)
        .ok_or_else(|| {
            format!("executed_records[{idx}] missing outcome_cert.outcome.transitive_axioms array")
        })?;
    if ax_arr.len() > 16 {
        return Err(format!(
            "executed_records[{idx}] transitive_axioms exceeds 16 entries"
        ));
    }
    let mut axioms: Vec<String> = Vec::with_capacity(ax_arr.len());
    for ax_v in ax_arr {
        let ax = ax_v.as_str().ok_or_else(|| {
            format!("executed_records[{idx}] transitive_axioms entry must be string")
        })?;
        if ax.is_empty() || ax.len() > 128 {
            return Err(format!(
                "executed_records[{idx}] transitive_axioms name must be 1..=128 B"
            ));
        }
        if let Some(prev) = axioms.last()
            && prev.as_bytes() >= ax.as_bytes()
        {
            return Err(format!(
                "executed_records[{idx}] transitive_axioms not strictly ascending deduplicated"
            ));
        }
        axioms.push(ax.to_string());
    }
    Ok(axioms)
}

/// Strictly verify `executed_records` stubs & goal statements against committed Tree 1 / Tree 2
/// leaves, rejecting tampered payloads, revoked/tainted/superseded stubs, unreferenced `0x03`
/// patches, and pre-existing non-open goals while cleanly archiving same-block created+closed
/// goals (`R2C-03`, `R2D-08`, `R3C-02`).
fn verify_and_extract_block_records<FStub, FGoal, FPrevGoal>(
    recs: &[Value],
    verify_stubs: bool,
    verify_goals: bool,
    lookup_stub_leaf: FStub,
    lookup_goal_leaf: FGoal,
    lookup_prev_goal_leaf: FPrevGoal,
) -> Result<VerifiedRecordPayloads, String>
where
    FStub: Fn(&Hash32) -> Result<Option<StubLeaf>, String>,
    FGoal: Fn(&str) -> Result<Option<GoalLeaf>, String>,
    FPrevGoal: Fn(&str) -> Result<Option<GoalLeaf>, String>,
{
    let mut verified_stubs = Vec::new();
    let mut open_goals = Vec::new();
    let mut archived_goals = Vec::new();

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
            let transitive_axioms = parse_transitive_axioms_from_record(rec, idx)?;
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
            // R2C-03: Strictly reject unhealthy (REVOKED/TAINTED) or patch-superseded stubs!
            if !stub_leaf.is_healthy() || stub_leaf.active_patch_cid_opt.is_some() {
                return Err(format!(
                    "SECURITY VIOLATION: executed_records[{idx}] attempts to inject unhealthy or patch-superseded stub {} (status={}, patched={})",
                    hex::encode(tx_cid),
                    stub_leaf.status,
                    stub_leaf.active_patch_cid_opt.is_some()
                ));
            }
            let tx_hdr = tx_hdr_opt
                .as_ref()
                .ok_or_else(|| format!("executed_records[{idx}] missing tx_header for stub"))?;
            match stub_leaf.tx_kind {
                TAG_TX_PROOF_SUBMIT => {
                    if !matches!(tx_hdr.payload_head, TxPayloadHead::ProofSubmit { .. }) {
                        return Err(format!(
                            "SECURITY VIOLATION: executed_records[{idx}] tx_header kind mismatch with 0x01 StubLeaf {}",
                            hex::encode(tx_cid)
                        ));
                    }
                }
                TAG_TX_PROOF_PATCH => {
                    let TxPayloadHead::ProofPatch { target_tx_cid, .. } = &tx_hdr.payload_head
                    else {
                        return Err(format!(
                            "SECURITY VIOLATION: executed_records[{idx}] tx_header kind mismatch with 0x03 StubLeaf {}",
                            hex::encode(tx_cid)
                        ));
                    };
                    let root_leaf = lookup_stub_leaf(target_tx_cid)?.ok_or_else(|| {
                        format!(
                            "SECURITY VIOLATION: executed_records[{idx}] 0x03 patch {} targets missing 0x01 root {}",
                            hex::encode(tx_cid),
                            hex::encode(target_tx_cid)
                        )
                    })?;
                    if root_leaf.tx_kind != TAG_TX_PROOF_SUBMIT
                        || !root_leaf.is_healthy()
                        || root_leaf.active_patch_cid_opt != Some(tx_cid)
                    {
                        return Err(format!(
                            "SECURITY VIOLATION: executed_records[{idx}] 0x03 patch {} is not actively referenced by healthy 0x01 root {}",
                            hex::encode(tx_cid),
                            hex::encode(target_tx_cid)
                        ));
                    }
                }
                other => {
                    return Err(format!(
                        "SECURITY VIOLATION: executed_records[{idx}] stub payload has non-proof tx_kind {other}"
                    ));
                }
            }
            verified_stubs.push(VerifiedStubRecord {
                tx_cid,
                tx_cid_hex: hex::encode(tx_cid),
                stub_utf8: stub_utf8.to_string(),
                transitive_axioms,
            });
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
                    if gl.is_open() {
                        open_goals.push((goal_id.clone(), stmt.to_string()));
                    } else if lookup_prev_goal_leaf(goal_id)?.is_none() {
                        // R3C-02: Goal genuinely created AND transitioned in the SAME block:
                        // keep `STATUS_PENDING_SUPERSEDE` open (matching `StateSnapshot`) and
                        // archive same-block closed/superseded goals without inserting into
                        // `open_goal_statements`.
                        if goal_requires_open_statement(&gl) {
                            open_goals.push((goal_id.clone(), stmt.to_string()));
                        } else {
                            archived_goals.push((goal_id.clone(), stmt.to_string()));
                        }
                    } else {
                        return Err(format!(
                            "SECURITY VIOLATION: executed_records[{idx}] attempts to inject statement for non-open goal '{goal_id}' (status={})",
                            gl.status
                        ));
                    }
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
                        if gl.is_open() {
                            open_goals.push((sg.goal_id.clone(), stmt.to_string()));
                        } else if lookup_prev_goal_leaf(&sg.goal_id)?.is_none() {
                            // R3C-02: Subgoal genuinely created AND closed/rolled-up in the SAME block
                            if goal_requires_open_statement(&gl) {
                                open_goals.push((sg.goal_id.clone(), stmt.to_string()));
                            } else {
                                archived_goals.push((sg.goal_id.clone(), stmt.to_string()));
                            }
                        } else {
                            return Err(format!(
                                "SECURITY VIOLATION: executed_records[{idx}] attempts to inject statement for non-open subgoal '{}' (status={})",
                                sg.goal_id, gl.status
                            ));
                        }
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

    Ok(VerifiedRecordPayloads {
        stubs: verified_stubs,
        open_goals,
        archived_goals,
    })
}

/// Enforce Tree 1 active stub completeness (blocking RPC censorship/omission), auto-restore
/// SHA-256-verified archived stubs on un-taint / patch-revocation revert, and collect every
/// unhealthy, deleted, or patch-superseded stub CID to archive & prune AFTER inserts (`R2C-03`, `R3C-02`).
fn verify_tree1_completeness_and_compute_prunes<
    FCurLeaf,
    FPrevLeaf,
    FActiveStub,
    FArchivedStub,
>(
    tree1_changes: &[LeafChange],
    verified_stubs: &[VerifiedStubRecord],
    lookup_current_stub_leaf: FCurLeaf,
    lookup_prev_stub_leaf: FPrevLeaf,
    lookup_existing_active_stub: FActiveStub,
    lookup_archived_stub: FArchivedStub,
) -> Result<Tree1DeltaPlan, String>
where
    FCurLeaf: Fn(&Hash32) -> Result<Option<StubLeaf>, String>,
    FPrevLeaf: Fn(&Hash32) -> Result<Option<StubLeaf>, String>,
    FActiveStub: Fn(&str) -> Result<Option<String>, String>,
    FArchivedStub: Fn(&str) -> Result<Option<ArchivedStubRow>, String>,
{
    let delivered: BTreeMap<Hash32, Hash32> = verified_stubs
        .iter()
        .map(|rec| (rec.tx_cid, sha256(rec.stub_utf8.as_bytes())))
        .collect();

    let mut restored_map: BTreeMap<String, ArchivedStubPayload> = BTreeMap::new();
    let mut ensure_stub_present =
        |target_cid: &Hash32, expected_scid: &Hash32, label: &str| -> Result<(), String> {
            if delivered.get(target_cid) == Some(expected_scid) {
                return Ok(());
            }
            let cid_hex = hex::encode(target_cid);
            if lookup_existing_active_stub(&cid_hex)?
                .is_some_and(|existing| sha256(existing.as_bytes()) == *expected_scid)
            {
                return Ok(());
            }
            if let Some((archived_utf8, archived_axioms_json)) = lookup_archived_stub(&cid_hex)?
                && sha256(archived_utf8.as_bytes()) == *expected_scid
            {
                restored_map.insert(
                    cid_hex.clone(),
                    ArchivedStubPayload {
                        tx_cid_hex: cid_hex,
                        stub_utf8: archived_utf8,
                        transitive_axioms_json: archived_axioms_json,
                    },
                );
                return Ok(());
            }
            Err(format!(
                "SECURITY VIOLATION: RPC omitted active Stub.lean payload for {label} {cid_hex} (expected stub_cid {})",
                hex::encode(expected_scid)
            ))
        };

    let mut pruned_cids: BTreeSet<String> = BTreeSet::new();
    for (k, v_opt) in tree1_changes {
        if k.len() != 33 || k[0] != PREFIX_STUB {
            continue;
        }
        let mut cid = [0u8; 32];
        cid.copy_from_slice(&k[1..33]);
        let cid_hex = hex::encode(cid);

        let prev_patch_opt = lookup_prev_stub_leaf(&cid)?.and_then(|l| l.active_patch_cid_opt);

        match v_opt {
            None => {
                pruned_cids.insert(cid_hex);
                if let Some(old_patch) = prev_patch_opt {
                    pruned_cids.insert(hex::encode(old_patch));
                }
            }
            Some(raw) => {
                let cv = decode_strict_cbor(raw)
                    .map_err(|e| format!("corrupt CBOR in 0x11 StubLeaf {cid_hex}: {e}"))?;
                let leaf = StubLeaf::from_cbor(&cv)
                    .map_err(|e| format!("invalid 0x11 StubLeaf {cid_hex}: {e}"))?;

                // If a 0x01 root switched patches or became unhealthy, prune any previously active patch
                if let Some(old_patch) = prev_patch_opt
                    && (!leaf.is_healthy() || leaf.active_patch_cid_opt != Some(old_patch))
                {
                    pruned_cids.insert(hex::encode(old_patch));
                }

                if !leaf.is_healthy() || leaf.active_patch_cid_opt.is_some() {
                    pruned_cids.insert(cid_hex.clone());
                }

                // Completeness check for healthy un-superseded 0x01 root
                if leaf.tx_kind == TAG_TX_PROOF_SUBMIT
                    && leaf.is_healthy()
                    && leaf.active_patch_cid_opt.is_none()
                    && let Some(scid) = leaf.stub_cid_opt
                {
                    ensure_stub_present(&cid, &scid, "healthy 0x01 stub")?;
                }

                // Completeness check for healthy 0x01 root with active 0x03 patch
                if leaf.tx_kind == TAG_TX_PROOF_SUBMIT
                    && leaf.is_healthy()
                    && let Some(patch_cid) = leaf.active_patch_cid_opt
                {
                    let patch_leaf = lookup_current_stub_leaf(&patch_cid)?.ok_or_else(|| {
                        format!(
                            "SECURITY VIOLATION: healthy 0x01 root {cid_hex} references missing 0x03 patch {}",
                            hex::encode(patch_cid)
                        )
                    })?;
                    if !patch_leaf.is_healthy() {
                        return Err(format!(
                            "SECURITY VIOLATION: healthy 0x01 root {cid_hex} references unhealthy 0x03 patch {}",
                            hex::encode(patch_cid)
                        ));
                    }
                    if let Some(patch_scid) = patch_leaf.stub_cid_opt {
                        ensure_stub_present(&patch_cid, &patch_scid, "active 0x03 patch")?;
                    }
                }
            }
        }
    }

    Ok(Tree1DeltaPlan {
        pruned_cids: pruned_cids.into_iter().collect(),
        restored_stubs: restored_map.into_values().collect(),
    })
}

/// Enforce Tree 2 open (`OPEN | REOPENED | PENDING_SUPERSEDE`) goal completeness (blocking RPC
/// censorship/omission), auto-restore SHA-256-verified archived goal statements on reopen, and
/// collect every closed/superseded/deleted goal ID to archive & prune AFTER inserts (`R2C-03`, `R3C-02`).
fn verify_tree2_completeness_and_compute_prunes<FOpenGoal, FArchivedGoal>(
    tree2_changes: &[LeafChange],
    verified_goals: &[(String, String)],
    lookup_existing_open_goal: FOpenGoal,
    lookup_archived_goal: FArchivedGoal,
) -> Result<Tree2DeltaPlan, String>
where
    FOpenGoal: Fn(&str) -> Result<Option<String>, String>,
    FArchivedGoal: Fn(&str) -> Result<Option<String>, String>,
{
    let delivered: BTreeMap<&str, Hash32> = verified_goals
        .iter()
        .map(|(gid, stmt)| (gid.as_str(), sha256(stmt.as_bytes())))
        .collect();

    let mut pruned_gids: BTreeSet<String> = BTreeSet::new();
    let mut restored_goals: BTreeMap<String, String> = BTreeMap::new();
    for (k, v_opt) in tree2_changes {
        if k.len() <= 1 || k[0] != PREFIX_GOAL {
            continue;
        }
        let gid = String::from_utf8(k[1..].to_vec())
            .map_err(|e| format!("corrupt non-UTF8 0x21 goal key: {e}"))?;
        match v_opt {
            None => {
                pruned_gids.insert(gid);
            }
            Some(raw) => {
                let cv = decode_strict_cbor(raw)
                    .map_err(|e| format!("corrupt CBOR in 0x21 GoalLeaf '{gid}': {e}"))?;
                let gl = GoalLeaf::from_cbor(&cv)
                    .map_err(|e| format!("invalid 0x21 GoalLeaf '{gid}': {e}"))?;
                if goal_requires_open_statement(&gl) {
                    let has_delivered = delivered.get(gid.as_str()) == Some(&gl.statement_cid);
                    let has_existing = !has_delivered
                        && lookup_existing_open_goal(&gid)?
                            .is_some_and(|existing| sha256(existing.as_bytes()) == gl.statement_cid);
                    if !has_delivered && !has_existing {
                        if let Some(archived_stmt) = lookup_archived_goal(&gid)?
                            && sha256(archived_stmt.as_bytes()) == gl.statement_cid
                        {
                            restored_goals.insert(gid, archived_stmt);
                        } else {
                            return Err(format!(
                                "SECURITY VIOLATION: RPC omitted open goal statement for goal '{gid}' (expected statement_cid {})",
                                hex::encode(gl.statement_cid)
                            ));
                        }
                    }
                } else {
                    pruned_gids.insert(gid);
                }
            }
        }
    }

    Ok(Tree2DeltaPlan {
        pruned_gids: pruned_gids.into_iter().collect(),
        restored_goals: restored_goals.into_iter().collect(),
    })
}

fn count_required_active_stubs(tree1_map: &BTreeMap<Vec<u8>, Vec<u8>>) -> Result<usize, String> {
    let mut stubs: BTreeMap<Hash32, StubLeaf> = BTreeMap::new();
    let mut referenced_patches: BTreeSet<Hash32> = BTreeSet::new();
    for (k, v) in tree1_map {
        if k.len() == 33 && k[0] == PREFIX_STUB {
            let mut cid = [0u8; 32];
            cid.copy_from_slice(&k[1..33]);
            let cv = decode_strict_cbor(v).map_err(|e| e.to_string())?;
            let leaf = StubLeaf::from_cbor(&cv).map_err(|e| e.to_string())?;
            if leaf.tx_kind == TAG_TX_PROOF_SUBMIT
                && leaf.is_healthy()
                && let Some(patch_cid) = leaf.active_patch_cid_opt
            {
                referenced_patches.insert(patch_cid);
            }
            stubs.insert(cid, leaf);
        }
    }
    let mut count = 0usize;
    for (cid, leaf) in &stubs {
        if !leaf.is_healthy() || leaf.active_patch_cid_opt.is_some() || leaf.stub_cid_opt.is_none()
        {
            continue;
        }
        match leaf.tx_kind {
            TAG_TX_PROOF_SUBMIT => count += 1,
            TAG_TX_PROOF_PATCH if referenced_patches.contains(cid) => count += 1,
            _ => {}
        }
    }
    Ok(count)
}

fn active_chain_hash_at(genesis_hash: &Hash32, recoveries: &[RecoveryTuple], height: u64) -> Hash32 {
    let mut cur = *genesis_hash;
    for rec in recoveries {
        if height > rec.halt_block {
            cur = rec.recovery_hash();
        }
    }
    cur
}

fn apply_result_block_to_db(
    conn: &mut Connection,
    state: &mut CatalogTipState,
    blk: &Value,
) -> Result<u64, String> {
    // R2C-01 & R2C-02: FAIL CLOSED if Tree 0 Roster or Tree 1/2 JMT state is uninitialized!
    let Some(ref prev_leaves) = state.roster_leaves else {
        return Err(
            "SECURITY VIOLATION: cannot verify FinalityCert quorum without anchored Tree 0 Roster; initialize catalog with --genesis or --trusted-checkpoint"
                .into(),
        );
    };
    let (Some(prev_tree1), Some(prev_tree2)) = (&state.tree1_jmt, &state.tree2_jmt) else {
        return Err(
            "SECURITY VIOLATION: Tree 1/2 JMT state not initialized; refusing unverified incremental sync"
                .into(),
        );
    };
    if state.header_hash == [0u8; 32] {
        return Err(format!(
            "SECURITY VIOLATION: cannot verify hash chain without anchored prev_block_hash at height {}",
            state.height
        ));
    }
    if state.next_block_seed == [0u8; 32] {
        return Err(format!(
            "SECURITY VIOLATION: cannot verify FinalityCert quorum without anchored next_block_seed at height {}",
            state.height
        ));
    }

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
    if hdr.prev_block_hash != state.header_hash {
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

    // R2C-01: ALWAYS verify full cryptographic `FinalityCert` Q(W) quorum against anchored Roster!
    let fc_val = blk
        .get("finality_cert")
        .ok_or_else(|| format!("Block #{height} missing finality_cert"))?;
    let fc = parse_finality_cert(fc_val)?;
    verify_finality_cert_structure(&hdr, &fc)?;

    let prev_roster = parse_roster_map_from_leaves(prev_leaves)?;
    let params = state.effective_params(prev_roster.len());
    verify_finality_cert_quorum(
        state.network,
        &state.chain_context_hash,
        &hdr,
        &fc,
        &prev_roster,
        &state.next_block_seed,
        &params,
    )?;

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

    // R2C-01: ALWAYS apply Tree 0 deltas and verify exact `header.roster_merkle_root`!
    let mut next_roster_leaves = prev_leaves.clone();
    for (k, v_opt) in &tree0_changes {
        match v_opt {
            Some(v) => {
                next_roster_leaves.insert(k.clone(), v.clone());
            }
            None => {
                next_roster_leaves.remove(k);
            }
        }
    }
    let mut r_jmt = JmtTree::new();
    for (k, v) in &next_roster_leaves {
        r_jmt.insert_raw(k, v);
    }
    if r_jmt.root() != hdr.roster_merkle_root {
        return Err(format!(
            "SECURITY VIOLATION: Block #{height} Tree 0 JMT root mismatch with header.roster_merkle_root"
        ));
    }

    // R2C-02: ALWAYS verify incremental Tree 1 & Tree 2 256-bit JMT roots BEFORE touching SQLite!
    let mut next_tree1_jmt = prev_tree1.clone();
    for (k, v_opt) in &tree1_changes {
        match v_opt {
            Some(v) => next_tree1_jmt.insert_raw(k, v),
            None => next_tree1_jmt.remove_raw(k),
        }
    }
    if next_tree1_jmt.root() != hdr.stubs_merkle_root {
        return Err(format!(
            "SECURITY VIOLATION: Block #{height} Tree 1 JMT root mismatch with header.stubs_merkle_root"
        ));
    }

    let mut next_tree2_jmt = prev_tree2.clone();
    for (k, v_opt) in &tree2_changes {
        match v_opt {
            Some(v) => next_tree2_jmt.insert_raw(k, v),
            None => next_tree2_jmt.remove_raw(k),
        }
    }
    if next_tree2_jmt.root() != hdr.goals_state_merkle_root {
        return Err(format!(
            "SECURITY VIOLATION: Block #{height} Tree 2 JMT root mismatch with header.goals_state_merkle_root"
        ));
    }

    // Build lookup maps combining this block's delta with existing SQLite leaves
    let tree1_overlay: BTreeMap<Vec<u8>, Option<Vec<u8>>> = tree1_changes.iter().cloned().collect();
    let tree2_overlay: BTreeMap<Vec<u8>, Option<Vec<u8>>> = tree2_changes.iter().cloned().collect();

    let lookup_prev_stub_leaf = |tx_cid: &Hash32| -> Result<Option<StubLeaf>, String> {
        let key = key_hash32(PREFIX_STUB, tx_cid);
        let raw_opt = conn
            .query_row(
                "SELECT val_cbor_hex FROM tree1_leaves WHERE key_hex = ?1",
                params![hex::encode(&key)],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| e.to_string())?
            .map(|vh| hex::decode(&vh).map_err(|e| e.to_string()))
            .transpose()?;
        match raw_opt {
            None => Ok(None),
            Some(raw) => {
                let cv = decode_strict_cbor(&raw).map_err(|e| e.to_string())?;
                Ok(Some(StubLeaf::from_cbor(&cv).map_err(|e| e.to_string())?))
            }
        }
    };

    let lookup_cur_stub_leaf = |tx_cid: &Hash32| -> Result<Option<StubLeaf>, String> {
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
                Ok(Some(StubLeaf::from_cbor(&cv).map_err(|e| e.to_string())?))
            }
        }
    };

    let lookup_prev_goal_leaf = |goal_id: &str| -> Result<Option<GoalLeaf>, String> {
        let key = key_str(PREFIX_GOAL, goal_id);
        let raw_opt = conn
            .query_row(
                "SELECT val_cbor_hex FROM tree2_leaves WHERE key_hex = ?1",
                params![hex::encode(&key)],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| e.to_string())?
            .map(|vh| hex::decode(&vh).map_err(|e| e.to_string()))
            .transpose()?;
        match raw_opt {
            None => Ok(None),
            Some(raw) => {
                let cv = decode_strict_cbor(&raw).map_err(|e| e.to_string())?;
                Ok(Some(GoalLeaf::from_cbor(&cv).map_err(|e| e.to_string())?))
            }
        }
    };

    let lookup_cur_goal_leaf = |goal_id: &str| -> Result<Option<GoalLeaf>, String> {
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
                Ok(Some(GoalLeaf::from_cbor(&cv).map_err(|e| e.to_string())?))
            }
        }
    };

    let recs = blk
        .get("executed_records")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    // R2C-03 & R3C-02: Strictly verify extracted records (blocking unhealthy/superseded stubs &
    // pre-existing non-open goals while cleanly archiving same-block created+closed goals)
    let extracted = verify_and_extract_block_records(
        recs,
        true,
        true,
        lookup_cur_stub_leaf,
        lookup_cur_goal_leaf,
        lookup_prev_goal_leaf,
    )?;

    // R2C-03 & R3C-02: Enforce completeness (blocking RPC censorship/omission), restore
    // SHA-256-verified archived payloads on un-taint / patch-revert / reopen, and compute
    // post-insert archive+prunes!
    let t1_plan = verify_tree1_completeness_and_compute_prunes(
        &tree1_changes,
        &extracted.stubs,
        lookup_cur_stub_leaf,
        lookup_prev_stub_leaf,
        |cid_hex| {
            conn.query_row(
                "SELECT stub_lean_utf8 FROM active_stubs WHERE tx_cid = ?1",
                params![cid_hex],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| e.to_string())
        },
        |cid_hex| {
            conn.query_row(
                "SELECT stub_lean_utf8, transitive_axioms_json FROM archived_stubs WHERE tx_cid = ?1",
                params![cid_hex],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
            )
            .optional()
            .map_err(|e| e.to_string())
        },
    )?;

    let t2_plan = verify_tree2_completeness_and_compute_prunes(
        &tree2_changes,
        &extracted.open_goals,
        |gid| {
            conn.query_row(
                "SELECT statement_utf8 FROM open_goal_statements WHERE goal_id = ?1",
                params![gid],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| e.to_string())
        },
        |gid| {
            conn.query_row(
                "SELECT statement_utf8 FROM archived_goal_statements WHERE goal_id = ?1",
                params![gid],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| e.to_string())
        },
    )?;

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

    // R2C-03, R2D-08 & R3C-02: Run INSERTs/restores FIRST, then archive BEFORE DELETE so
    // `active_stubs` and `open_goal_statements` stay strictly clean while verified payloads
    // remain available for future un-taint / patch-revert / reopen!
    for rec in &extracted.stubs {
        let axioms_json =
            serde_json::to_string(&rec.transitive_axioms).map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT OR REPLACE INTO active_stubs (tx_cid, stub_lean_utf8, transitive_axioms_json) VALUES (?1, ?2, ?3)",
            params![&rec.tx_cid_hex, &rec.stub_utf8, &axioms_json],
        )
        .map_err(|e| e.to_string())?;
    }
    for restored in &t1_plan.restored_stubs {
        tx.execute(
            "INSERT OR REPLACE INTO active_stubs (tx_cid, stub_lean_utf8, transitive_axioms_json) VALUES (?1, ?2, ?3)",
            params![
                &restored.tx_cid_hex,
                &restored.stub_utf8,
                restored.transitive_axioms_json.as_deref()
            ],
        )
        .map_err(|e| e.to_string())?;
    }
    for (gid, stmt_utf8) in &extracted.open_goals {
        tx.execute(
            "INSERT OR REPLACE INTO open_goal_statements (goal_id, statement_utf8) VALUES (?1, ?2)",
            params![gid, stmt_utf8],
        )
        .map_err(|e| e.to_string())?;
    }
    for (gid, stmt_utf8) in &t2_plan.restored_goals {
        tx.execute(
            "INSERT OR REPLACE INTO open_goal_statements (goal_id, statement_utf8) VALUES (?1, ?2)",
            params![gid, stmt_utf8],
        )
        .map_err(|e| e.to_string())?;
    }
    for (gid, stmt_utf8) in &extracted.archived_goals {
        tx.execute(
            "INSERT OR REPLACE INTO archived_goal_statements (goal_id, statement_utf8) VALUES (?1, ?2)",
            params![gid, stmt_utf8],
        )
        .map_err(|e| e.to_string())?;
    }
    for cid_hex in &t1_plan.pruned_cids {
        tx.execute(
            "INSERT OR REPLACE INTO archived_stubs (tx_cid, stub_lean_utf8, transitive_axioms_json)
             SELECT tx_cid, stub_lean_utf8, transitive_axioms_json FROM active_stubs WHERE tx_cid = ?1",
            params![cid_hex],
        )
        .map_err(|e| e.to_string())?;
        tx.execute("DELETE FROM active_stubs WHERE tx_cid = ?1", params![cid_hex])
            .map_err(|e| e.to_string())?;
    }
    for gid in &t2_plan.pruned_gids {
        tx.execute(
            "INSERT OR REPLACE INTO archived_goal_statements (goal_id, statement_utf8)
             SELECT goal_id, statement_utf8 FROM open_goal_statements WHERE goal_id = ?1",
            params![gid],
        )
        .map_err(|e| e.to_string())?;
        tx.execute(
            "DELETE FROM open_goal_statements WHERE goal_id = ?1",
            params![gid],
        )
        .map_err(|e| e.to_string())?;
    }

    // R2C-01: Maintain rolling 64-block + tip `roster_history`!
    persist_roster_history_entry(
        &tx,
        height,
        &next_roster_leaves,
        &seed_hex,
        &hh_hex,
        Some(height),
    )?;

    persist_tip_meta(
        &tx,
        state.network,
        &state.genesis_hash,
        height,
        &hh_hex,
        &seed_hex,
        true,
        Some(&next_roster_leaves),
    )?;
    tx.commit().map_err(|e| e.to_string())?;

    state.height = height;
    state.header_hash = hh;
    state.next_block_seed = hdr.next_block_seed;
    state.tree1_jmt = Some(next_tree1_jmt);
    state.tree2_jmt = Some(next_tree2_jmt);
    state.roster_leaves = Some(next_roster_leaves);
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

/// Bridge ONLY the lagging tree (`Tree 1` when `stubs` lags, or `Tree 2` when `goals` lags)
/// from `from_h + 1 ..= target_h` with full contiguous `prev_block_hash` chain, `FinalityCert`
/// Q(W) quorum against anchored `Tree 0` roster, `stub_cid`/`statement_cid`, completeness,
/// archive-backed post-insert pruning/restore, `transitive_axioms`, and 256-bit JMT root
/// verification (`R2C-01`, `R2C-03`, `R2D-08`, `R3C-01`, `R3C-02`).
#[allow(clippy::too_many_arguments)]
async fn bridge_lagging_bundle_tree(
    client: &RpcClient,
    network: Network,
    genesis_hash: &Hash32,
    chain_context_hash: &Hash32,
    base_params_opt: Option<&ProtocolParams>,
    from_h: u64,
    from_hh: Hash32,
    from_seed: Hash32,
    from_roster_leaves: BTreeMap<Vec<u8>, Vec<u8>>,
    target_h: u64,
    target_hh: Hash32,
    bridge_tree1: bool,
    tree1_map: &mut BTreeMap<Vec<u8>, Vec<u8>>,
    tree1_jmt: &mut JmtTree,
    stubs_map: &mut BTreeMap<String, String>,
    stub_axioms_map: &mut BTreeMap<String, Vec<String>>,
    archived_stubs_map: &mut ArchivedStubMap,
    tree2_map: &mut BTreeMap<Vec<u8>, Vec<u8>>,
    tree2_jmt: &mut JmtTree,
    goals_map: &mut BTreeMap<String, String>,
    archived_goals_map: &mut BTreeMap<String, String>,
    bridged_headers: &mut Vec<(u64, Hash32, Value)>,
) -> Result<(), String> {
    if target_h <= from_h {
        return Ok(());
    }
    let gap = target_h - from_h;
    if gap > MAX_BUNDLE_BRIDGE_GAP {
        return Err(format!(
            "bundle height mismatch gap {gap} exceeds maximum bridge cap {MAX_BUNDLE_BRIDGE_GAP}"
        ));
    }
    if from_seed == [0u8; 32] {
        return Err(
            "SECURITY VIOLATION: cannot bridge bundle without anchored prev next_block_seed".into(),
        );
    }
    let mut cur_h = from_h;
    let mut cur_hh = from_hh;
    let mut cur_seed = from_seed;
    let mut cur_roster_leaves = from_roster_leaves;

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

            // R2C-01: Verify full cryptographic FinalityCert Q(W) quorum & Tree 0 roster root!
            let prev_roster = parse_roster_map_from_leaves(&cur_roster_leaves)?;
            let params = match base_params_opt {
                Some(bp) => effective_params_for_roster(network, bp, prev_roster.len()),
                None => params_for_network_and_roster(network, prev_roster.len()),
            };
            verify_finality_cert_quorum(
                network,
                chain_context_hash,
                &hdr,
                &fc,
                &prev_roster,
                &cur_seed,
                &params,
            )?;

            let deltas = blk.get("state_deltas").and_then(Value::as_object);
            let tree0_changes = match deltas
                .and_then(|d| d.get("tree0_roster_changes"))
                .and_then(Value::as_array)
            {
                Some(arr) => parse_leaf_changes(arr)?,
                None => Vec::new(),
            };
            for (k, v_opt) in &tree0_changes {
                match v_opt {
                    Some(v) => {
                        cur_roster_leaves.insert(k.clone(), v.clone());
                    }
                    None => {
                        cur_roster_leaves.remove(k);
                    }
                }
            }
            let mut r_jmt = JmtTree::new();
            for (k, v) in &cur_roster_leaves {
                r_jmt.insert_raw(k, v);
            }
            if r_jmt.root() != hdr.roster_merkle_root {
                return Err(format!(
                    "SECURITY VIOLATION: bridged Tree 0 roster JMT root mismatch at Block #{h}"
                ));
            }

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
                let prev_tree1_snapshot = tree1_map.clone();
                for (k, v_opt) in &changes {
                    match v_opt {
                        Some(v) => {
                            tree1_map.insert(k.clone(), v.clone());
                            tree1_jmt.insert_raw(k, v);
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
                let lookup_cur = |tx_cid: &Hash32| -> Result<Option<StubLeaf>, String> {
                    match tree1_map.get(&key_hash32(PREFIX_STUB, tx_cid)) {
                        None => Ok(None),
                        Some(raw) => {
                            let cv = decode_strict_cbor(raw).map_err(|e| e.to_string())?;
                            Ok(Some(StubLeaf::from_cbor(&cv).map_err(|e| e.to_string())?))
                        }
                    }
                };
                let lookup_prev = |tx_cid: &Hash32| -> Result<Option<StubLeaf>, String> {
                    match prev_tree1_snapshot.get(&key_hash32(PREFIX_STUB, tx_cid)) {
                        None => Ok(None),
                        Some(raw) => {
                            let cv = decode_strict_cbor(raw).map_err(|e| e.to_string())?;
                            Ok(Some(StubLeaf::from_cbor(&cv).map_err(|e| e.to_string())?))
                        }
                    }
                };
                let extracted = verify_and_extract_block_records(
                    recs,
                    true,
                    false,
                    lookup_cur,
                    |_| Ok(None),
                    |_| Ok(None),
                )?;
                let t1_plan = verify_tree1_completeness_and_compute_prunes(
                    &changes,
                    &extracted.stubs,
                    lookup_cur,
                    lookup_prev,
                    |cid_hex| Ok(stubs_map.get(cid_hex).cloned()),
                    |cid_hex| Ok(archived_stubs_map.get(cid_hex).cloned()),
                )?;
                // INSERTs/restores first, then archive BEFORE DELETE (`R2C-03`, `R2D-08`, `R3C-02`)
                for rec in extracted.stubs {
                    stubs_map.insert(rec.tx_cid_hex.clone(), rec.stub_utf8);
                    stub_axioms_map.insert(rec.tx_cid_hex, rec.transitive_axioms);
                }
                for restored in t1_plan.restored_stubs {
                    stubs_map.insert(restored.tx_cid_hex.clone(), restored.stub_utf8);
                    if let Some(ax_json) = restored.transitive_axioms_json {
                        let axioms: Vec<String> = serde_json::from_str(&ax_json)
                            .map_err(|e| format!("corrupt archived transitive_axioms_json: {e}"))?;
                        stub_axioms_map.insert(restored.tx_cid_hex, axioms);
                    }
                }
                for cid_hex in &t1_plan.pruned_cids {
                    if let Some(stub_utf8) = stubs_map.remove(cid_hex) {
                        let axioms_json = stub_axioms_map
                            .remove(cid_hex)
                            .map(|ax| serde_json::to_string(&ax))
                            .transpose()
                            .map_err(|e| e.to_string())?;
                        archived_stubs_map.insert(cid_hex.clone(), (stub_utf8, axioms_json));
                    } else {
                        stub_axioms_map.remove(cid_hex);
                    }
                }
            } else {
                let changes = match deltas
                    .and_then(|d| d.get("tree2_goal_changes"))
                    .and_then(Value::as_array)
                {
                    Some(arr) => parse_leaf_changes(arr)?,
                    None => Vec::new(),
                };
                let prev_tree2_snapshot = tree2_map.clone();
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
                let lookup_cur_goal = |gid: &str| -> Result<Option<GoalLeaf>, String> {
                    match tree2_map.get(&key_str(PREFIX_GOAL, gid)) {
                        None => Ok(None),
                        Some(raw) => {
                            let cv = decode_strict_cbor(raw).map_err(|e| e.to_string())?;
                            Ok(Some(GoalLeaf::from_cbor(&cv).map_err(|e| e.to_string())?))
                        }
                    }
                };
                let lookup_prev_goal = |gid: &str| -> Result<Option<GoalLeaf>, String> {
                    match prev_tree2_snapshot.get(&key_str(PREFIX_GOAL, gid)) {
                        None => Ok(None),
                        Some(raw) => {
                            let cv = decode_strict_cbor(raw).map_err(|e| e.to_string())?;
                            Ok(Some(GoalLeaf::from_cbor(&cv).map_err(|e| e.to_string())?))
                        }
                    }
                };
                let extracted = verify_and_extract_block_records(
                    recs,
                    false,
                    true,
                    |_| Ok(None),
                    lookup_cur_goal,
                    lookup_prev_goal,
                )?;
                let t2_plan = verify_tree2_completeness_and_compute_prunes(
                    &changes,
                    &extracted.open_goals,
                    |gid| Ok(goals_map.get(gid).cloned()),
                    |gid| Ok(archived_goals_map.get(gid).cloned()),
                )?;
                // INSERTs/restores first, then archive BEFORE DELETE (`R2C-03`, `R3C-02`)
                for (gid, stmt) in extracted.open_goals {
                    goals_map.insert(gid, stmt);
                }
                for (gid, stmt) in t2_plan.restored_goals {
                    goals_map.insert(gid, stmt);
                }
                for (gid, stmt) in extracted.archived_goals {
                    archived_goals_map.insert(gid, stmt);
                }
                for gid in &t2_plan.pruned_gids {
                    if let Some(stmt) = goals_map.remove(gid) {
                        archived_goals_map.insert(gid.clone(), stmt);
                    }
                }
            }

            bridged_headers.push((h, hh, hdr_json.clone()));
            cur_h = h;
            cur_hh = hh;
            cur_seed = hdr.next_block_seed;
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

async fn watch_catalog_headers_with_timeouts(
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    use futures_util::{SinkExt, StreamExt};
    use lemmarium_crypto::{AuthKeypair, AuthSig, BlsSecretKey, SIG_ALG_ED25519};
    use lemmarium_node::archive::encode_wire_zstd;
    use lemmarium_node::bundles::compress_bundle_zstd;
    use lemmarium_node::rpc::codec::{
        finality_cert_to_json, state_snapshot_manifest_to_json, stub_bundle_manifest_to_json,
        tx_execution_record_to_json, tx_header_to_json,
    };
    use lemmarium_protocol::bundles::{StubBundleManifest, StubBundlePayload};
    use lemmarium_protocol::merkle::chunk_root;
    use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, GenesisSeed, ProtocolParams};
    use lemmarium_protocol::snapshot::{
        SNAPSHOT_VERSION_V1, SnapshotAuxiliaryPayloads, SnapshotLookbackWindow, SnapshotStateTrees,
        StateSnapshotManifest, StateSnapshotPayload, split_snapshot_chunks,
    };
    use lemmarium_protocol::state_leaves::PREFIX_ROSTER_NODE;
    use lemmarium_protocol::types::{
        CommitteeOutcome, CommitteeOutcomeCert, ContentBlobRef, ExportedDecl, FinalityCert,
        TxExecutionRecord, TxHeader, Vote,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::Message;

    static CAT_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_cat_dir(tag: &str) -> PathBuf {
        let n = CAT_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "lemmarium_cli_cat_{tag}_{}_{}",
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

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

    fn make_test_genesis_and_kps(
        goals: &[GenesisGoalEntry],
    ) -> (GenesisConfig, Vec<(NodeId, AuthKeypair, BlsSecretKey)>) {
        let mut seeds = Vec::new();
        let mut kps = Vec::new();
        for i in 0..4u8 {
            let mut s = [0u8; 32];
            s[0] = i + 30;
            let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &s).unwrap();
            let bls = BlsSecretKey::keygen_ietf(&s, b"cat-gen").unwrap();
            let nid = kp.node_id();
            seeds.push(GenesisSeed {
                auth_pubkey: kp.public_key(),
                seed_pubkey: bls.public_key(),
                reward_wallet: sha256(&[i + 200]),
                is_archive: true,
            });
            kps.push((nid, kp, bls));
        }
        seeds.sort_by_key(GenesisSeed::node_id);
        kps.sort_by_key(|(nid, _, _)| *nid);
        let g_encoded: Vec<(Vec<u8>, Vec<u8>)> = goals
            .iter()
            .map(|g| (g.goal_id.as_bytes().to_vec(), g.encode_canonical()))
            .collect();
        let g_refs: Vec<(&[u8], &[u8])> = g_encoded
            .iter()
            .map(|(k, v)| (k.as_slice(), v.as_slice()))
            .collect();
        let genesis = GenesisConfig {
            version: 1,
            network: Network::Devnet,
            genesis_seed: sha256(b"test-genesis-seed"),
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: sha256(b"mathlib-manifest"),
            genesis_seeds: seeds,
            genesis_goals_merkle_root: merkle_root(&g_refs),
            devnet_overrides: None,
        };
        (genesis, kps)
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

    fn make_proof_tx_and_record(
        gh: Hash32,
        wallet_kp: &AuthKeypair,
        seq_num: u64,
        module_name: &str,
        stub_text: &str,
        axioms: Vec<String>,
        signer_id: NodeId,
    ) -> (Hash32, StubLeaf, TxExecutionRecord) {
        let src = format!("theorem t_{seq_num} : True := trivial\n");
        let bref = ContentBlobRef {
            role: 1,
            cid: sha256(src.as_bytes()),
            raw_bytes: src.len() as u32,
            chunk_root: chunk_root(src.as_bytes()).unwrap(),
        };
        let mut tx_hdr = TxHeader {
            version: 1,
            network: Network::Devnet,
            chain_context_hash: gh,
            sender: wallet_kp.wallet_id(),
            sender_pubkey_opt: Some(wallet_kp.public_key()),
            seq_num,
            block_ref: 1,
            payload_head: TxPayloadHead::ProofSubmit {
                module_name: module_name.into(),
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
            signers_sorted: vec![signer_id],
        };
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
            transitive_axioms: axioms,
            exported_decls: vec![ExportedDecl {
                name: format!("decl_{seq_num}"),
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
            stub_lean_zstd: Some(encode_wire_zstd(stub_text.as_bytes()).unwrap()),
            goal_statements_zstd: vec![],
        };
        (tx_cid, stub_leaf, rec)
    }

    #[test]
    fn stream_bundle_chunk_verifier_rejects_bad_sha256_oversized_chunk_and_oversized_total() {
        let good = vec![0x42u8; 1024];
        let good_hash = sha256(&good);
        assert!(verify_single_bundle_chunk(&good, 0, 1024, &good_hash).is_ok());

        let mut bad = good.clone();
        bad[17] ^= 0x01;
        let err = verify_single_bundle_chunk(&bad, 0, 1024, &good_hash).unwrap_err();
        assert!(err.contains("SHA-256 mismatch"), "got: {err}");

        let err = verify_single_bundle_chunk(&good[..512], 0, 1024, &good_hash).unwrap_err();
        assert!(err.contains("size mismatch"), "got: {err}");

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
            base_params: None,
            height: 1,
            header_hash: prev_hh,
            next_block_seed: prev_seed,
            tree1_jmt: Some(JmtTree::new()),
            tree2_jmt: Some(JmtTree::new()),
            roster_leaves: Some(roster_leaves.clone()),
        };

        let wallet_kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x99; 32]).unwrap();
        let stub_text = "-- stub\naxiom t : Prop\n";
        let axioms = vec!["Classical.choice".to_string(), "propext".to_string()];
        let (tx_cid, stub_leaf, rec) = make_proof_tx_and_record(
            gh,
            &wallet_kp,
            1,
            "Demo.Cat",
            stub_text,
            axioms.clone(),
            kps[0].0,
        );
        let stub_key = key_hash32(PREFIX_STUB, &tx_cid);
        let stub_val = stub_leaf.encode_canonical();
        let mut t1 = JmtTree::new();
        t1.insert_raw(&stub_key, &stub_val);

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

        // 1. Non-contiguous height jump rejected
        let mut jump_blk = valid_blk.clone();
        jump_blk["height"] = json!("3");
        assert!(
            apply_result_block_to_db(&mut conn, &mut state, &jump_blk)
                .unwrap_err()
                .contains("non-contiguous")
        );

        // 2. Broken prev_block_hash rejected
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

        // 3. Insufficient FinalityCert quorum rejected
        let short_fc = sign_fc(Network::Devnet, &gh, &hdr2, &kps, 2);
        let mut bad_fc_blk = valid_blk.clone();
        bad_fc_blk["finality_cert"] = finality_cert_to_json(&short_fc);
        assert!(
            apply_result_block_to_db(&mut conn, &mut state, &bad_fc_blk)
                .unwrap_err()
                .contains("quorum failure")
        );

        // 4. Tampered stub_lean_utf8 rejected BEFORE SQLite writes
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
        assert_eq!(stub_rows, 0);

        // 4b. Tampered goal_statement_utf8 rejected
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
            "tx_header": tx_header_to_json(&g_tx_hdr),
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
            |_| Ok(None),
        )
        .unwrap_err();
        assert!(g_err.contains("SHA256(goal_statement)"), "got: {g_err}");

        // 5. Valid block commits cleanly, persists transitive_axioms_json (`R2D-08`) & roster_history (`R2C-01`)!
        let applied_h = apply_result_block_to_db(&mut conn, &mut state, &valid_blk).unwrap();
        assert_eq!(applied_h, 2);
        assert_eq!(state.height, 2);
        let saved_axioms: Option<String> = conn
            .query_row(
                "SELECT transitive_axioms_json FROM active_stubs WHERE tx_cid = ?1",
                params![hex::encode(tx_cid)],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            saved_axioms.as_deref(),
            Some("[\"Classical.choice\",\"propext\"]")
        );
        let rh_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM roster_history WHERE height = 2",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(rh_count, 1);

        // 6. Re-opening DB with mismatched network or genesis_hash fails closed
        assert!(load_and_verify_tip_state(&conn, Network::Mainnet, gh, gh, None, None).is_err());
        assert!(
            load_and_verify_tip_state(&conn, Network::Devnet, sha256(b"other-gen"), gh, None, None)
                .is_err()
        );
        assert!(
            load_and_verify_tip_state(&conn, Network::Devnet, gh, gh, Some(Network::Devnet), Some(&gh))
                .is_ok()
        );
    }

    #[test]
    fn r2c01_and_r2c02_fail_closed_without_roster_or_jmt_trees_and_on_unverified_reopen() {
        let mut conn = Connection::open_in_memory().unwrap();
        init_catalog_schema(&conn).unwrap();
        let (roster_leaves, _) = make_roster_and_kps();
        let gh = sha256(b"fc-guard-gen");
        let dummy_blk = json!({ "height": "2" });

        // 1. Missing Tree 0 Roster MUST fail closed (`R2C-01`)
        let mut no_roster_state = CatalogTipState {
            network: Network::Devnet,
            genesis_hash: gh,
            chain_context_hash: gh,
            base_params: None,
            height: 1,
            header_hash: sha256(b"hh1"),
            next_block_seed: sha256(b"s1"),
            tree1_jmt: Some(JmtTree::new()),
            tree2_jmt: Some(JmtTree::new()),
            roster_leaves: None,
        };
        let err = apply_result_block_to_db(&mut conn, &mut no_roster_state, &dummy_blk).unwrap_err();
        assert!(
            err.contains("SECURITY VIOLATION") && err.contains("Tree 0 Roster"),
            "got: {err}"
        );

        // 2. Missing Tree 1/2 JMT state MUST fail closed (`R2C-02`)
        let mut no_jmt_state = CatalogTipState {
            network: Network::Devnet,
            genesis_hash: gh,
            chain_context_hash: gh,
            base_params: None,
            height: 1,
            header_hash: sha256(b"hh1"),
            next_block_seed: sha256(b"s1"),
            tree1_jmt: None,
            tree2_jmt: Some(JmtTree::new()),
            roster_leaves: Some(roster_leaves.clone()),
        };
        let err = apply_result_block_to_db(&mut conn, &mut no_jmt_state, &dummy_blk).unwrap_err();
        assert!(
            err.contains("SECURITY VIOLATION") && err.contains("Tree 1/2 JMT"),
            "got: {err}"
        );

        // 3. Reopening catalog.sqlite at synced_height > 0 with verified_jmt_trees='0' MUST fail closed (`R2C-02`)
        let tx = conn.transaction().unwrap();
        persist_tip_meta(
            &tx,
            Network::Devnet,
            &gh,
            5,
            &hex::encode(sha256(b"hh5")),
            &hex::encode(sha256(b"s5")),
            false,
            Some(&roster_leaves),
        )
        .unwrap();
        tx.commit().unwrap();
        let err = load_and_verify_tip_state(&conn, Network::Devnet, gh, gh, None, None)
            .err()
            .expect("reopen with verified_jmt_trees='0' at height 5 MUST fail closed");
        assert!(
            err.contains("SECURITY VIOLATION") && err.contains("verified_jmt_trees"),
            "got: {err}"
        );
    }

    #[test]
    fn r2c03_blocks_reinjection_censorship_omission_and_prunes_tainted_revoked_and_closed() {
        let mut conn = Connection::open_in_memory().unwrap();
        init_catalog_schema(&conn).unwrap();

        let (roster_leaves, kps) = make_roster_and_kps();
        let gh = sha256(b"r2c03-gen");
        let prev_hh = sha256(b"h1");
        let prev_seed = sha256(b"s1");
        let mut r_jmt = JmtTree::new();
        for (k, v) in &roster_leaves {
            r_jmt.insert_raw(k, v);
        }
        let roster_root = r_jmt.root();

        let mut state = CatalogTipState {
            network: Network::Devnet,
            genesis_hash: gh,
            chain_context_hash: gh,
            base_params: None,
            height: 1,
            header_hash: prev_hh,
            next_block_seed: prev_seed,
            tree1_jmt: Some(JmtTree::new()),
            tree2_jmt: Some(JmtTree::new()),
            roster_leaves: Some(roster_leaves.clone()),
        };

        let wallet_kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x55; 32]).unwrap();
        let stub_text = "-- stub\naxiom a : Prop\n";
        let (tx_cid, stub_leaf, rec) =
            make_proof_tx_and_record(gh, &wallet_kp, 1, "Demo.A", stub_text, vec![], kps[0].0);
        let stub_key = key_hash32(PREFIX_STUB, &tx_cid);
        let stub_val = stub_leaf.encode_canonical();

        // Goal creation in Block #2 as well
        let goal_stmt = "def OpenGoal : Prop := True\n";
        let goal_stmt_cid = sha256(goal_stmt.as_bytes());
        let goal_bref = ContentBlobRef {
            role: 2,
            cid: goal_stmt_cid,
            raw_bytes: goal_stmt.len() as u32,
            chunk_root: chunk_root(goal_stmt.as_bytes()).unwrap(),
        };
        let mut g_hdr = TxHeader {
            version: 1,
            network: Network::Devnet,
            chain_context_hash: gh,
            sender: wallet_kp.wallet_id(),
            sender_pubkey_opt: Some(wallet_kp.public_key()),
            seq_num: 2,
            block_ref: 1,
            payload_head: TxPayloadHead::GoalCreate {
                goal_id: "g/open".into(),
                title: "Open Goal".into(),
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
        let g_cid = g_hdr.tx_cid();
        g_hdr.sig = wallet_kp.sign_deterministic(&g_cid).unwrap();
        let g_leaf = GoalLeaf {
            parent_id_opt: None,
            foundation: "mathlib-v4.36.0".into(),
            statement_cid: goal_stmt_cid,
            deps_lock: BTreeMap::new(),
            status: GoalLeaf::STATUS_OPEN,
            reopen_epoch: 0,
            escrow_lemma: 10_000_000_000,
            winning_route_opt: None,
            closed_by_tx_opt: None,
            blocking_case_ids_sorted: vec![],
            deferred_direct_closes_sorted: vec![],
        };
        let g_key = key_str(PREFIX_GOAL, "g/open");
        let g_val = g_leaf.encode_canonical();
        let g_rec_json = json!({
            "tx_cid": hex::encode(g_cid),
            "tx_header": tx_header_to_json(&g_hdr),
            "outcome_cert": {},
            "stub_lean_utf8_opt": null,
            "goal_statements_utf8": [goal_stmt],
        });

        let mut t1 = JmtTree::new();
        t1.insert_raw(&stub_key, &stub_val);
        let mut t2 = JmtTree::new();
        t2.insert_raw(&g_key, &g_val);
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
            goals_state_merkle_root: t2.root(),
            gas_state_merkle_root: sha256(b"gas2"),
            next_block_seed: sha256(b"seed-2"),
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        };
        let fc2 = sign_fc(Network::Devnet, &gh, &hdr2, &kps, 3);

        // 1. Omitting active stub from executed_records (censorship) MUST fail closed!
        let omitted_stub_blk = json!({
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
                "tree2_goal_changes": [{
                    "leaf_key_hex": hex::encode(&g_key),
                    "leaf_value_cbor_hex": hex::encode(&g_val),
                }],
            },
            "executed_records": [g_rec_json],
        });
        let err = apply_result_block_to_db(&mut conn, &mut state, &omitted_stub_blk).unwrap_err();
        assert!(
            err.contains("omitted active Stub.lean"),
            "expected stub omission error, got: {err}"
        );

        // 2. Omitting open goal statement from executed_records MUST fail closed!
        let omitted_goal_blk = json!({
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
                "tree2_goal_changes": [{
                    "leaf_key_hex": hex::encode(&g_key),
                    "leaf_value_cbor_hex": hex::encode(&g_val),
                }],
            },
            "executed_records": [tx_execution_record_to_json(&rec)],
        });
        let err = apply_result_block_to_db(&mut conn, &mut state, &omitted_goal_blk).unwrap_err();
        assert!(
            err.contains("omitted open goal statement"),
            "expected goal omission error, got: {err}"
        );

        // 3. Valid Block #2 with both records commits cleanly!
        let valid_blk2 = json!({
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
                "tree2_goal_changes": [{
                    "leaf_key_hex": hex::encode(&g_key),
                    "leaf_value_cbor_hex": hex::encode(&g_val),
                }],
            },
            "executed_records": [tx_execution_record_to_json(&rec), g_rec_json],
        });
        apply_result_block_to_db(&mut conn, &mut state, &valid_blk2).unwrap();

        // 4. Block #3 taints the stub (STATUS_TAINTED) AND closes the goal (STATUS_PROVED)!
        let mut tainted_leaf = stub_leaf.clone();
        tainted_leaf.status = StubLeaf::STATUS_TAINTED;
        tainted_leaf.taint_reasons_sorted = vec![sha256(b"upstream-bad")];
        let tainted_val = tainted_leaf.encode_canonical();

        let mut closed_goal = g_leaf.clone();
        closed_goal.status = GoalLeaf::STATUS_PROVED;
        let closed_goal_val = closed_goal.encode_canonical();

        t1.insert_raw(&stub_key, &tainted_val);
        t2.insert_raw(&g_key, &closed_goal_val);
        let hdr3 = BlockHeader {
            genesis_hash: gh,
            block_height: 3,
            prev_block_hash: hdr2.header_hash(),
            orig_proposer_id: kps[0].0,
            orig_round: 0,
            timestamp_utc: 1_700_000_180,
            body_hash: sha256(b"b3"),
            proposer_bls_reveal: kps[0].2.sign_pop(&hdr2.next_block_seed),
            roster_merkle_root: roster_root,
            stubs_merkle_root: t1.root(),
            goals_state_merkle_root: t2.root(),
            gas_state_merkle_root: sha256(b"gas3"),
            next_block_seed: sha256(b"seed-3"),
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        };
        let fc3 = sign_fc(Network::Devnet, &gh, &hdr3, &kps, 3);

        // 4a. Malicious RPC trying to re-inject the tainted stub in Block #3 MUST FAIL CLOSED!
        let reinject_stub_blk3 = json!({
            "height": "3",
            "header_hash": hex::encode(hdr3.header_hash()),
            "header": block_header_to_json(&hdr3),
            "finality_cert": finality_cert_to_json(&fc3),
            "state_deltas": {
                "tree0_roster_changes": [],
                "tree1_stub_and_name_changes": [{
                    "leaf_key_hex": hex::encode(&stub_key),
                    "leaf_value_cbor_hex": hex::encode(&tainted_val),
                }],
                "tree2_goal_changes": [{
                    "leaf_key_hex": hex::encode(&g_key),
                    "leaf_value_cbor_hex": hex::encode(&closed_goal_val),
                }],
            },
            "executed_records": [tx_execution_record_to_json(&rec)],
        });
        let err = apply_result_block_to_db(&mut conn, &mut state, &reinject_stub_blk3).unwrap_err();
        assert!(
            err.contains("unhealthy or patch-superseded"),
            "expected tainted stub re-injection error, got: {err}"
        );

        // 4b. Malicious RPC trying to re-inject the closed goal statement in Block #3 MUST FAIL CLOSED!
        let reinject_goal_blk3 = json!({
            "height": "3",
            "header_hash": hex::encode(hdr3.header_hash()),
            "header": block_header_to_json(&hdr3),
            "finality_cert": finality_cert_to_json(&fc3),
            "state_deltas": {
                "tree0_roster_changes": [],
                "tree1_stub_and_name_changes": [{
                    "leaf_key_hex": hex::encode(&stub_key),
                    "leaf_value_cbor_hex": hex::encode(&tainted_val),
                }],
                "tree2_goal_changes": [{
                    "leaf_key_hex": hex::encode(&g_key),
                    "leaf_value_cbor_hex": hex::encode(&closed_goal_val),
                }],
            },
            "executed_records": [g_rec_json],
        });
        let err = apply_result_block_to_db(&mut conn, &mut state, &reinject_goal_blk3).unwrap_err();
        assert!(
            err.contains("non-open goal"),
            "expected closed goal re-injection error, got: {err}"
        );

        // 4c. Clean Block #3 prunes BOTH the tainted stub AND the closed goal!
        let valid_blk3 = json!({
            "height": "3",
            "header_hash": hex::encode(hdr3.header_hash()),
            "header": block_header_to_json(&hdr3),
            "finality_cert": finality_cert_to_json(&fc3),
            "state_deltas": {
                "tree0_roster_changes": [],
                "tree1_stub_and_name_changes": [{
                    "leaf_key_hex": hex::encode(&stub_key),
                    "leaf_value_cbor_hex": hex::encode(&tainted_val),
                }],
                "tree2_goal_changes": [{
                    "leaf_key_hex": hex::encode(&g_key),
                    "leaf_value_cbor_hex": hex::encode(&closed_goal_val),
                }],
            },
            "executed_records": [],
        });
        apply_result_block_to_db(&mut conn, &mut state, &valid_blk3).unwrap();
        let active_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM active_stubs", [], |r| r.get(0))
            .unwrap();
        let goal_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM open_goal_statements", [], |r| r.get(0))
            .unwrap();
        assert_eq!(active_cnt, 0, "tainted stub MUST be pruned from active_stubs");
        assert_eq!(goal_cnt, 0, "closed goal MUST be pruned from open_goal_statements");
    }

    #[test]
    fn r2d08_legacy_active_stubs_table_migrates_transitive_axioms_column() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE active_stubs (tx_cid TEXT PRIMARY KEY, stub_lean_utf8 TEXT NOT NULL);
             INSERT INTO active_stubs (tx_cid, stub_lean_utf8) VALUES ('aa', '-- legacy');",
        )
        .unwrap();
        init_catalog_schema(&conn).unwrap();
        let row: (String, Option<String>) = conn
            .query_row(
                "SELECT stub_lean_utf8, transitive_axioms_json FROM active_stubs WHERE tx_cid = 'aa'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(row.0, "-- legacy");
        assert_eq!(row.1, None);
    }

    #[tokio::test]
    async fn r2c01_and_r2d08_trusted_checkpoint_cold_boot_populates_roster_history_and_axioms() {
        let dir = temp_cat_dir("checkpoint");
        let goals = vec![GenesisGoalEntry {
            goal_id: "g/init".into(),
            title: "Init".into(),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            escrow_lemma: 10_000_000_000,
            statement_raw_bytes: b"def InitGoal : Prop := True\n".to_vec(),
        }];
        let (genesis, kps) = make_test_genesis_and_kps(&goals);
        let gh = genesis.genesis_hash();
        let params = ProtocolParams::devnet_v1();
        let (mem0, roots0) = MemStateStore::from_genesis(&genesis, &goals, &params).unwrap();
        let roster0_vec: Vec<(Vec<u8>, Vec<u8>)> =
            mem0.trees()[0].iter().map(|(k, v)| (k.clone(), v.clone())).collect();

        // Write genesis CBOR file (needed since checkpoint height=1 lookback reaches height 0/1)
        let gen_path = dir.join("genesis.cbor");
        fs::write(&gen_path, genesis.encode_canonical()).unwrap();

        // Build Block #1 with 1 active stub + transitive_axioms
        let wallet_kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x88; 32]).unwrap();
        let stub_body = "-- certified stub\naxiom cp_ok : Prop\n";
        let axioms = vec![
            "Classical.choice".to_string(),
            "Quot.sound".to_string(),
            "propext".to_string(),
        ];
        let (tx_cid, stub_leaf, _rec) = make_proof_tx_and_record(
            gh,
            &wallet_kp,
            1,
            "Demo.Cp",
            stub_body,
            axioms.clone(),
            kps[0].0,
        );
        let stub_key = key_hash32(PREFIX_STUB, &tx_cid);
        let stub_val = stub_leaf.encode_canonical();
        let mut t1 = JmtTree::new();
        t1.insert_raw(&stub_key, &stub_val);

        let hdr1 = BlockHeader {
            genesis_hash: gh,
            block_height: 1,
            prev_block_hash: roots0.genesis_state_hash,
            orig_proposer_id: kps[0].0,
            orig_round: 0,
            timestamp_utc: 1_700_000_060,
            body_hash: sha256(b"b1"),
            proposer_bls_reveal: kps[0].2.sign_pop(&genesis.genesis_seed),
            roster_merkle_root: roots0.roster_merkle_root_0,
            stubs_merkle_root: t1.root(),
            goals_state_merkle_root: roots0.goals_merkle_root_0,
            gas_state_merkle_root: roots0.gas_merkle_root_0,
            next_block_seed: sha256(b"seed-1"),
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        };
        let fc1 = sign_fc(Network::Devnet, &gh, &hdr1, &kps, 3);

        let snap_payload = StateSnapshotPayload {
            anchor_header: SnapshotAnchorHeader::Block {
                header: hdr1.clone(),
                finality_cert: fc1.clone(),
                recovery_bundle: vec![],
            },
            state_trees: SnapshotStateTrees {
                trees: [
                    roster0_vec.clone(),
                    vec![(stub_key.clone(), stub_val.clone())],
                    mem0.trees()[2]
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect(),
                    mem0.trees()[3]
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect(),
                ],
            },
            certified_lookback_window: SnapshotLookbackWindow {
                headers_sorted: vec![(hdr1.clone(), fc1)],
                rosters_sorted: vec![(0, roster0_vec.clone()), (1, roster0_vec)],
            },
            active_auxiliary_payloads: SnapshotAuxiliaryPayloads {
                open_goal_statements: vec![(
                    "g/init".into(),
                    b"def InitGoal : Prop := True\n".to_vec(),
                )],
                active_case_evidence: vec![],
            },
            archivable_metadata_index: vec![],
        };
        let snap_cbor = snap_payload.encode_canonical();
        let (snap_chunks, snap_hashes) = split_snapshot_chunks(&snap_cbor, 65_536);
        let snap_manifest = StateSnapshotManifest {
            version: SNAPSHOT_VERSION_V1,
            network: Network::Devnet,
            genesis_hash: gh,
            height: 1,
            block_header_hash: hdr1.header_hash(),
            state_roots: [
                hdr1.roster_merkle_root,
                hdr1.stubs_merkle_root,
                hdr1.goals_state_merkle_root,
                hdr1.gas_state_merkle_root,
            ],
            chunk_size_bytes: 65_536,
            total_payload_bytes: snap_cbor.len() as u64,
            chunk_hashes: snap_hashes,
        };
        let snap_sha = snap_manifest.manifest_sha256();
        let snap_man_json =
            state_snapshot_manifest_to_json(&snap_manifest, &hex::encode(snap_sha));

        let stub_bundle_payload = StubBundlePayload {
            tree1_leaves_sorted: vec![(stub_key, stub_val)],
            active_stubs_sorted: vec![(tx_cid, stub_body.as_bytes().to_vec())],
            active_stub_axioms_sorted: vec![(tx_cid, axioms.clone())],
        };
        let stub_bundle_zstd =
            compress_bundle_zstd(&stub_bundle_payload.encode_canonical()).unwrap();
        let (stub_chunks, stub_hashes) = split_snapshot_chunks(&stub_bundle_zstd, 65_536);
        let stub_manifest = StubBundleManifest {
            version: SNAPSHOT_VERSION_V1,
            network: Network::Devnet,
            genesis_hash: gh,
            height: 1,
            block_header_hash: hdr1.header_hash(),
            stubs_merkle_root: hdr1.stubs_merkle_root,
            active_stub_count: 1,
            chunk_size_bytes: 65_536,
            total_payload_bytes: stub_bundle_zstd.len() as u64,
            chunk_hashes: stub_hashes,
        };
        let stub_man_json = stub_bundle_manifest_to_json(
            &stub_manifest,
            &hex::encode(stub_manifest.manifest_sha256()),
        );

        // Spawn loopback HTTP mock serving status, manifests, chunks, and empty catch-up
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let gh_hex = hex::encode(gh);
        let hh1_hex = hex::encode(hdr1.header_hash());
        let snap_chunks_srv = snap_chunks.clone();
        let stub_chunks_srv = stub_chunks.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 16_384];
                let n = s.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req_txt = String::from_utf8_lossy(&buf[..n]);
                let first_line = req_txt.lines().next().unwrap_or("");
                if first_line.starts_with("GET /bundles/state/1/chunk/0 ") {
                    let body = &snap_chunks_srv[0];
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(hdr.as_bytes()).await;
                    let _ = s.write_all(body).await;
                } else if first_line.starts_with("GET /bundles/stubs/1/chunk/0 ") {
                    let body = &stub_chunks_srv[0];
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(hdr.as_bytes()).await;
                    let _ = s.write_all(body).await;
                } else if let Some((_, body_str)) = req_txt.split_once("\r\n\r\n") {
                    let req_v: Value = serde_json::from_str(body_str).unwrap_or(Value::Null);
                    let method = req_v.get("method").and_then(Value::as_str).unwrap_or("");
                    let result = match method {
                        "lmr_getStatus" => json!({
                            "chain": {
                                "network": "devnet",
                                "genesis_hash": gh_hex,
                                "chain_context_hash": gh_hex,
                                "latest_height": "1",
                                "latest_header_hash": hh1_hex,
                            }
                        }),
                        "lmr_getBundleManifest" => {
                            match req_v["params"]["kind"].as_str().unwrap_or("") {
                                "state" => snap_man_json.clone(),
                                "stubs" => stub_man_json.clone(),
                                _ => Value::Null,
                            }
                        }
                        "lmr_getBlocks" => json!({ "blocks": [], "next_height_opt": null }),
                        _ => Value::Null,
                    };
                    let resp_body = json!({ "jsonrpc": "2.0", "id": 1, "result": result }).to_string();
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = s.write_all(hdr.as_bytes()).await;
                }
                let _ = s.shutdown().await;
            }
        });

        let client = RpcClient::new(&format!("http://{addr}"));
        let cat_out = dir.join("cat_out");

        // 1. Cold-boot WITHOUT --genesis or --trusted-checkpoint at height 1 MUST fail closed (`R2C-01`)!
        let err = run_catalog_sync(&client, &cat_out, CatalogSyncOptions::default())
            .await
            .unwrap_err();
        assert!(
            err.contains("SECURITY VIOLATION") && err.contains("trust anchor"),
            "expected unanchored cold-boot rejection, got: {err}"
        );

        // 2. Cold-boot WITH --trusted-checkpoint + --genesis SUCCEEDS and populates roster_history + axioms!
        let rep = run_catalog_sync(
            &client,
            &cat_out,
            CatalogSyncOptions {
                genesis_path: Some(gen_path),
                trusted_checkpoint: Some((1, snap_sha)),
                ..CatalogSyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(rep.cold_boot_height, Some(1));
        assert_eq!(rep.synced_height, 1);
        assert_eq!(rep.stubs_verified, 1);
        assert_eq!(rep.goals_verified, 1);

        // Verify `transitive_axioms_json` persisted from `StubBundlePayload.active_stub_axioms_sorted` (`R2D-08`)!
        let conn = Connection::open(cat_out.join("catalog.sqlite")).unwrap();
        let saved_ax: String = conn
            .query_row(
                "SELECT transitive_axioms_json FROM active_stubs WHERE tx_cid = ?1",
                params![hex::encode(tx_cid)],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            saved_ax,
            "[\"Classical.choice\",\"Quot.sound\",\"propext\"]"
        );

        // Verify `load_catalog_trust_context` resolves `prev_roster_for_target` at height 1 AND `roster_and_seed_at_ref`!
        let ctx = load_catalog_trust_context(&cat_out, 1, Some(1)).unwrap();
        assert_eq!(ctx.header_hash_at_target, Some(hdr1.header_hash()));
        assert!(ctx.prev_roster_for_target.is_some());
        assert_eq!(ctx.prev_seed_at_target, Some(genesis.genesis_seed));
        let (ref_roster, ref_seed) = ctx.roster_and_seed_at_ref.unwrap();
        assert_eq!(ref_roster.len(), 4);
        assert_eq!(ref_seed, hdr1.next_block_seed);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn r2c02_malicious_latest_height_zero_cannot_bypass_jmt_verification() {
        let dir = temp_cat_dir("h0_bypass");
        let gh = sha256(b"h0-bypass-gen");
        let gh_hex = hex::encode(gh);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8_192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req_txt = String::from_utf8_lossy(&buf[..n]);
                if let Some((_, body_str)) = req_txt.split_once("\r\n\r\n") {
                    let req_v: Value = serde_json::from_str(body_str).unwrap_or(Value::Null);
                    let method = req_v.get("method").and_then(Value::as_str).unwrap_or("");
                    let result = match method {
                        "lmr_getStatus" => json!({
                            "chain": {
                                "network": "devnet",
                                "genesis_hash": gh_hex,
                                "chain_context_hash": gh_hex,
                                "latest_height": "0",
                                "latest_header_hash": hex::encode([0u8; 32]),
                            }
                        }),
                        // Malicious RPC would try to serve forged block #1 if Step 2 ran!
                        "lmr_getBlocks" => json!({
                            "blocks": [{ "height": "1", "header": {} }],
                            "next_height_opt": null,
                        }),
                        _ => Value::Null,
                    };
                    let resp_body =
                        json!({ "jsonrpc": "2.0", "id": 1, "result": result }).to_string();
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = s.write_all(hdr.as_bytes()).await;
                }
                let _ = s.shutdown().await;
            }
        });

        let client = RpcClient::new(&format!("http://{addr}"));
        let rep = run_catalog_sync(&client, &dir, CatalogSyncOptions::default())
            .await
            .unwrap();
        assert_eq!(rep.synced_height, 0);
        assert_eq!(rep.blocks_applied, 0);
        let conn = Connection::open(dir.join("catalog.sqlite")).unwrap();
        // Must NOT have poisoned meta with verified_jmt_trees='0'
        assert_eq!(get_meta_str(&conn, "verified_jmt_trees").unwrap(), None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn r2c09_watch_handles_lagged_latest_height_and_propagates_disconnect() {
        // 1. Unit-check notification height extraction for BOTH `header` and `lagged` events
        let hdr_ev = json!({
            "jsonrpc": "2.0",
            "method": "lmr_subscription",
            "params": {
                "subscription_id": "sub-1",
                "event": "header",
                "data": { "height": "42" }
            }
        });
        assert_eq!(
            extract_watch_notification_height(&hdr_ev, Some("sub-1")).unwrap(),
            Some(42)
        );
        let lag_ev = json!({
            "jsonrpc": "2.0",
            "method": "lmr_subscription",
            "params": {
                "subscription_id": "sub-1",
                "event": "lagged",
                "data": { "skipped": "50", "from_height": "10", "latest_height": "99" }
            }
        });
        assert_eq!(
            extract_watch_notification_height(&lag_ev, Some("sub-1")).unwrap(),
            Some(99)
        );
        let err_ev = json!({
            "jsonrpc": "2.0",
            "id": null,
            "error": { "code": -32000, "message": "rate limited" }
        });
        assert!(extract_watch_notification_height(&err_ev, Some("sub-1")).is_err());

        // 2. Disconnecting WS server MUST return Err (never Ok(()) / exit 0!)
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await
                && let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await
            {
                let _ = ws.next().await;
                let ack = json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": { "subscription_id": "sub-1" }
                });
                let _ = ws.send(Message::Text(ack.to_string().into())).await;
                let _ = ws.close(None).await;
            }
        });
        let client = RpcClient::new(&format!("http://{addr}"));
        let mut conn = Connection::open_in_memory().unwrap();
        init_catalog_schema(&conn).unwrap();
        let mut state = CatalogTipState {
            network: Network::Devnet,
            genesis_hash: sha256(b"w-gen"),
            chain_context_hash: sha256(b"w-gen"),
            base_params: None,
            height: 1,
            header_hash: sha256(b"w-hh"),
            next_block_seed: sha256(b"w-seed"),
            tree1_jmt: Some(JmtTree::new()),
            tree2_jmt: Some(JmtTree::new()),
            roster_leaves: Some(BTreeMap::new()),
        };
        let mut applied = 0u64;
        let err = watch_catalog_headers_with_timeouts(
            &client,
            &mut conn,
            &mut state,
            &mut applied,
            Duration::from_secs(2),
            Duration::from_secs(2),
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("WS closed") || err.contains("WS connection closed"),
            "expected WS disconnect error propagation, got: {err}"
        );
    }

    #[tokio::test]
    async fn r2c01_genesis_cold_boot_replays_block_one_with_quorum_and_jmt_and_rejects_bad_patch() {
        let dir = temp_cat_dir("genesis_boot");
        let goals = vec![GenesisGoalEntry {
            goal_id: "g/genesis".into(),
            title: "Genesis Goal".into(),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            escrow_lemma: 10_000_000_000,
            statement_raw_bytes: b"def GenGoal : Prop := True\n".to_vec(),
        }];
        let (genesis, kps) = make_test_genesis_and_kps(&goals);
        let gh = genesis.genesis_hash();
        let params = ProtocolParams::devnet_v1();
        let (mem0, roots0) = MemStateStore::from_genesis(&genesis, &goals, &params).unwrap();

        let gen_path = dir.join("genesis.cbor");
        fs::write(&gen_path, genesis.encode_canonical()).unwrap();
        let gg_cbor = lemmarium_protocol::cbor::encode_cbor(
            &lemmarium_protocol::cbor::CborValue::Array(
                goals.iter().map(CanonicalCbor::to_cbor).collect(),
            ),
        );
        let gg_path = dir.join("genesis-goals.cbor.zst");
        fs::write(&gg_path, encode_wire_zstd(&gg_cbor).unwrap()).unwrap();

        // Build Block #1 linking to `roots0.genesis_state_hash` and signed by 3-of-4 genesis seeds!
        let wallet_kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x66; 32]).unwrap();
        let stub_body = "-- block 1 stub\naxiom b1 : Prop\n";
        let (tx_cid, stub_leaf, rec) = make_proof_tx_and_record(
            gh,
            &wallet_kp,
            1,
            "Demo.B1",
            stub_body,
            vec!["propext".into()],
            kps[0].0,
        );
        let stub_key = key_hash32(PREFIX_STUB, &tx_cid);
        let stub_val = stub_leaf.encode_canonical();
        let mut t1 = JmtTree::new();
        t1.insert_raw(&stub_key, &stub_val);

        let hdr1 = BlockHeader {
            genesis_hash: gh,
            block_height: 1,
            prev_block_hash: roots0.genesis_state_hash,
            orig_proposer_id: kps[0].0,
            orig_round: 0,
            timestamp_utc: 1_700_000_060,
            body_hash: sha256(b"gb1"),
            proposer_bls_reveal: kps[0].2.sign_pop(&genesis.genesis_seed),
            roster_merkle_root: roots0.roster_merkle_root_0,
            stubs_merkle_root: t1.root(),
            goals_state_merkle_root: roots0.goals_merkle_root_0,
            gas_state_merkle_root: roots0.gas_merkle_root_0,
            next_block_seed: sha256(b"g-seed-1"),
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        };
        let fc1 = sign_fc(Network::Devnet, &gh, &hdr1, &kps, 3);
        let blk1_json = json!({
            "height": "1",
            "header_hash": hex::encode(hdr1.header_hash()),
            "header": block_header_to_json(&hdr1),
            "finality_cert": finality_cert_to_json(&fc1),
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

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let gh_hex = hex::encode(gh);
        let hh1_hex = hex::encode(hdr1.header_hash());
        let blk1_srv = blk1_json.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 16_384];
                let n = s.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req_txt = String::from_utf8_lossy(&buf[..n]);
                if let Some((_, body_str)) = req_txt.split_once("\r\n\r\n") {
                    let req_v: Value = serde_json::from_str(body_str).unwrap_or(Value::Null);
                    let method = req_v.get("method").and_then(Value::as_str).unwrap_or("");
                    let result = match method {
                        "lmr_getStatus" => json!({
                            "chain": {
                                "network": "devnet",
                                "genesis_hash": gh_hex,
                                "chain_context_hash": gh_hex,
                                "latest_height": "1",
                                "latest_header_hash": hh1_hex,
                            }
                        }),
                        "lmr_getBlocks" => {
                            if req_v["params"]["from_height"].as_str() == Some("1") {
                                json!({ "blocks": [blk1_srv], "next_height_opt": null })
                            } else {
                                json!({ "blocks": [], "next_height_opt": null })
                            }
                        }
                        _ => Value::Null,
                    };
                    let resp_body =
                        json!({ "jsonrpc": "2.0", "id": 1, "result": result }).to_string();
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = s.write_all(hdr.as_bytes()).await;
                }
                let _ = s.shutdown().await;
            }
        });

        let client = RpcClient::new(&format!("http://{addr}"));
        let cat_out = dir.join("cat");
        let rep = run_catalog_sync(
            &client,
            &cat_out,
            CatalogSyncOptions {
                genesis_path: Some(gen_path),
                genesis_goals_path: Some(gg_path),
                ..CatalogSyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(rep.cold_boot_height, Some(0));
        assert_eq!(rep.blocks_applied, 1);
        assert_eq!(rep.synced_height, 1);
        assert_eq!(rep.goals_verified, 1);

        // Verify unreferenced `0x03 ProofPatch` injection is rejected by `verify_and_extract_block_records` (`R2C-03`)!
        let patch_src = b"theorem patched : True := trivial\n";
        let patch_bref = ContentBlobRef {
            role: 1,
            cid: sha256(patch_src),
            raw_bytes: patch_src.len() as u32,
            chunk_root: chunk_root(patch_src).unwrap(),
        };
        let mut p_hdr = TxHeader {
            version: 1,
            network: Network::Devnet,
            chain_context_hash: gh,
            sender: wallet_kp.wallet_id(),
            sender_pubkey_opt: Some(wallet_kp.public_key()),
            seq_num: 9,
            block_ref: 1,
            payload_head: TxPayloadHead::ProofPatch {
                target_tx_cid: tx_cid,
                foundation: "mathlib-v4.36.0".into(),
                compute_units: 1,
                priority_tip_lemma: 0,
                deps_lock: BTreeMap::new(),
                content_manifest: vec![patch_bref],
            },
            sig: AuthSig {
                alg_id: SIG_ALG_ED25519,
                sig_bytes: vec![0u8; 64],
            },
        };
        let patch_cid = p_hdr.tx_cid();
        p_hdr.sig = wallet_kp.sign_deterministic(&patch_cid).unwrap();
        let patch_stub = "-- patch stub\naxiom b1 : Prop\n";
        let patch_scid = sha256(patch_stub.as_bytes());
        let patch_leaf = StubLeaf {
            tx_kind: TAG_TX_PROOF_PATCH,
            status: StubLeaf::STATUS_CONFIRMED,
            foundation: "mathlib-v4.36.0".into(),
            stub_cid_opt: Some(patch_scid),
            exported_decls_hash: stub_leaf.exported_decls_hash,
            used_dep_cids_sorted: vec![],
            taint_reasons_sorted: vec![],
            active_patch_cid_opt: None,
            orig_revoked: false,
            sender: wallet_kp.wallet_id(),
            cu_declared: 1,
            signers_sorted: vec![kps[0].0],
        };
        let mut p_outcome = CommitteeOutcome {
            tx_cid: patch_cid,
            block_ref: 1,
            verdict_kind: CommitteeOutcome::VERDICT_PASS,
            reject_kind: CommitteeOutcome::REJECT_NONE,
            verdict_hash: [0u8; 32],
            stub_cid: Some(patch_scid),
            goal_match: CommitteeOutcome::GOAL_MATCH_NONE,
            matched_decl: None,
            used_dep_cids: vec![],
            transitive_axioms: vec!["propext".into()],
            exported_decls: vec![],
        };
        p_outcome.verdict_hash = p_outcome.calc_verdict_hash(Network::Devnet, &gh, "mathlib-v4.36.0");
        let p_rec = TxExecutionRecord {
            tx_header: p_hdr,
            outcome_cert: CommitteeOutcomeCert {
                attempt: 0,
                outcome: p_outcome,
                attestations: vec![],
            },
            stub_lean_zstd: Some(encode_wire_zstd(patch_stub.as_bytes()).unwrap()),
            goal_statements_zstd: vec![],
        };
        let p_rec_json = tx_execution_record_to_json(&p_rec);

        // Root does NOT point `active_patch_cid_opt` to `patch_cid` -> MUST REJECT!
        let err = verify_and_extract_block_records(
            std::slice::from_ref(&p_rec_json),
            true,
            false,
            |cid| {
                if *cid == patch_cid {
                    Ok(Some(patch_leaf.clone()))
                } else if *cid == tx_cid {
                    Ok(Some(stub_leaf.clone()))
                } else {
                    Ok(None)
                }
            },
            |_| Ok(None),
            |_| Ok(None),
        )
        .unwrap_err();
        assert!(
            err.contains("not actively referenced"),
            "expected unreferenced 0x03 patch rejection, got: {err}"
        );

        // When healthy 0x01 root points `active_patch_cid_opt = Some(patch_cid)` -> ACCEPTS!
        let mut healed_root = stub_leaf.clone();
        healed_root.status = StubLeaf::STATUS_HEALED;
        healed_root.active_patch_cid_opt = Some(patch_cid);
        let extracted = verify_and_extract_block_records(
            &[p_rec_json],
            true,
            false,
            |cid| {
                if *cid == patch_cid {
                    Ok(Some(patch_leaf.clone()))
                } else if *cid == tx_cid {
                    Ok(Some(healed_root.clone()))
                } else {
                    Ok(None)
                }
            },
            |_| Ok(None),
            |_| Ok(None),
        )
        .unwrap();
        assert_eq!(extracted.stubs.len(), 1);
        assert_eq!(extracted.stubs[0].tx_cid, patch_cid);

        // Also test `bridge_lagging_bundle_tree` rejecting an omitted active stub (`R2C-03`)!
        let omit_blk1 = json!({
            "height": "1",
            "header_hash": hex::encode(hdr1.header_hash()),
            "header": block_header_to_json(&hdr1),
            "finality_cert": finality_cert_to_json(&fc1),
            "state_deltas": {
                "tree0_roster_changes": [],
                "tree1_stub_and_name_changes": [{
                    "leaf_key_hex": hex::encode(&stub_key),
                    "leaf_value_cbor_hex": hex::encode(&stub_val),
                }],
                "tree2_goal_changes": [],
            },
            "executed_records": [],
        });
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener2.accept().await {
                let mut buf = vec![0u8; 8_192];
                let _ = s.read(&mut buf).await;
                let resp_body = json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": { "blocks": [omit_blk1], "next_height_opt": null }
                })
                .to_string();
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = s.write_all(hdr.as_bytes()).await;
                let _ = s.shutdown().await;
            }
        });
        let client2 = RpcClient::new(&format!("http://{addr2}"));
        let mut t1_map = BTreeMap::new();
        let mut t1_jmt = JmtTree::new();
        let mut s_map = BTreeMap::new();
        let mut ax_map = BTreeMap::new();
        let mut arch_s_map = BTreeMap::new();
        let mut t2_map = BTreeMap::new();
        let mut t2_jmt = JmtTree::new();
        let mut g_map = BTreeMap::new();
        let mut arch_g_map = BTreeMap::new();
        let mut b_hdrs = Vec::new();
        let err = bridge_lagging_bundle_tree(
            &client2,
            Network::Devnet,
            &gh,
            &gh,
            None,
            0,
            roots0.genesis_state_hash,
            genesis.genesis_seed,
            mem0.trees()[0].clone(),
            1,
            hdr1.header_hash(),
            true,
            &mut t1_map,
            &mut t1_jmt,
            &mut s_map,
            &mut ax_map,
            &mut arch_s_map,
            &mut t2_map,
            &mut t2_jmt,
            &mut g_map,
            &mut arch_g_map,
            &mut b_hdrs,
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("omitted active Stub.lean"),
            "expected bridge completeness rejection, got: {err}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    fn make_goal_create_rec_and_leaf(
        gh: Hash32,
        wallet_kp: &AuthKeypair,
        seq_num: u64,
        goal_id: &str,
        stmt: &str,
        status: u8,
    ) -> (Vec<u8>, GoalLeaf, Value) {
        let stmt_cid = sha256(stmt.as_bytes());
        let bref = ContentBlobRef {
            role: 2,
            cid: stmt_cid,
            raw_bytes: stmt.len() as u32,
            chunk_root: chunk_root(stmt.as_bytes()).unwrap(),
        };
        let mut hdr = TxHeader {
            version: 1,
            network: Network::Devnet,
            chain_context_hash: gh,
            sender: wallet_kp.wallet_id(),
            sender_pubkey_opt: Some(wallet_kp.public_key()),
            seq_num,
            block_ref: 1,
            payload_head: TxPayloadHead::GoalCreate {
                goal_id: goal_id.into(),
                title: format!("Title {goal_id}"),
                foundation: "mathlib-v4.36.0".into(),
                deps_lock: BTreeMap::new(),
                compute_units: 1,
                priority_tip_lemma: 0,
                initial_escrow_lemma: 10_000_000_000,
                content_manifest: vec![bref],
            },
            sig: AuthSig {
                alg_id: SIG_ALG_ED25519,
                sig_bytes: vec![0u8; 64],
            },
        };
        let tx_cid = hdr.tx_cid();
        hdr.sig = wallet_kp.sign_deterministic(&tx_cid).unwrap();
        let leaf = GoalLeaf {
            parent_id_opt: None,
            foundation: "mathlib-v4.36.0".into(),
            statement_cid: stmt_cid,
            deps_lock: BTreeMap::new(),
            status,
            reopen_epoch: 0,
            escrow_lemma: 10_000_000_000,
            winning_route_opt: None,
            closed_by_tx_opt: None,
            blocking_case_ids_sorted: vec![],
            deferred_direct_closes_sorted: vec![],
        };
        let rec_json = json!({
            "tx_cid": hex::encode(tx_cid),
            "tx_header": tx_header_to_json(&hdr),
            "outcome_cert": {},
            "stub_lean_utf8_opt": null,
            "goal_statements_utf8": [stmt],
        });
        (key_str(PREFIX_GOAL, goal_id), leaf, rec_json)
    }

    #[test]
    fn r3c01_rejects_duplicate_leaf_key_hex_null_and_reinsert_before_modifying_sqlite() {
        // 1. Direct `parse_leaf_changes` rejects exact AND case-variant hex duplicate keys
        let dup_items = vec![
            json!({ "leaf_key_hex": "11aabb", "leaf_value_cbor_hex": null }),
            json!({ "leaf_key_hex": "11AABB", "leaf_value_cbor_hex": "01" }),
        ];
        let err = parse_leaf_changes(&dup_items).unwrap_err();
        assert!(
            err.contains("SECURITY VIOLATION: duplicate leaf_key_hex in state_deltas"),
            "expected duplicate leaf_key_hex violation, got: {err}"
        );

        // 2. Full block attack: `null` + re-insert unchanged stub/goal keeps JMT root equal,
        //    but MUST be rejected BEFORE any SQLite write!
        let mut conn = Connection::open_in_memory().unwrap();
        init_catalog_schema(&conn).unwrap();

        let (roster_leaves, kps) = make_roster_and_kps();
        let gh = sha256(b"r3c01-gen");
        let prev_hh = sha256(b"r3c01-h1");
        let prev_seed = sha256(b"r3c01-s1");
        let mut r_jmt = JmtTree::new();
        for (k, v) in &roster_leaves {
            r_jmt.insert_raw(k, v);
        }
        let roster_root = r_jmt.root();

        let mut state = CatalogTipState {
            network: Network::Devnet,
            genesis_hash: gh,
            chain_context_hash: gh,
            base_params: None,
            height: 1,
            header_hash: prev_hh,
            next_block_seed: prev_seed,
            tree1_jmt: Some(JmtTree::new()),
            tree2_jmt: Some(JmtTree::new()),
            roster_leaves: Some(roster_leaves),
        };

        let wallet_kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x41; 32]).unwrap();
        let stub_text = "-- stub\naxiom keep_me : Prop\n";
        let (tx_cid, stub_leaf, rec) = make_proof_tx_and_record(
            gh,
            &wallet_kp,
            1,
            "Demo.Keep",
            stub_text,
            vec!["propext".into()],
            kps[0].0,
        );
        let stub_key = key_hash32(PREFIX_STUB, &tx_cid);
        let stub_val = stub_leaf.encode_canonical();

        let (g_key, g_leaf, g_rec) = make_goal_create_rec_and_leaf(
            gh,
            &wallet_kp,
            2,
            "g/keep",
            "def KeepGoal : Prop := True\n",
            GoalLeaf::STATUS_OPEN,
        );
        let g_val = g_leaf.encode_canonical();

        let mut t1 = JmtTree::new();
        t1.insert_raw(&stub_key, &stub_val);
        let mut t2 = JmtTree::new();
        t2.insert_raw(&g_key, &g_val);
        let hdr2 = BlockHeader {
            genesis_hash: gh,
            block_height: 2,
            prev_block_hash: prev_hh,
            orig_proposer_id: kps[0].0,
            orig_round: 0,
            timestamp_utc: 1_700_000_120,
            body_hash: sha256(b"r3c01-b2"),
            proposer_bls_reveal: kps[0].2.sign_pop(&prev_seed),
            roster_merkle_root: roster_root,
            stubs_merkle_root: t1.root(),
            goals_state_merkle_root: t2.root(),
            gas_state_merkle_root: sha256(b"r3c01-gas2"),
            next_block_seed: sha256(b"r3c01-s2"),
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        };
        let fc2 = sign_fc(Network::Devnet, &gh, &hdr2, &kps, 3);
        let blk2 = json!({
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
                "tree2_goal_changes": [{
                    "leaf_key_hex": hex::encode(&g_key),
                    "leaf_value_cbor_hex": hex::encode(&g_val),
                }],
            },
            "executed_records": [tx_execution_record_to_json(&rec), g_rec],
        });
        apply_result_block_to_db(&mut conn, &mut state, &blk2).unwrap();

        // Craft Block #3 with identical JMT roots (`null` + re-insert unchanged leaf) on Tree 1
        let hdr3 = BlockHeader {
            genesis_hash: gh,
            block_height: 3,
            prev_block_hash: hdr2.header_hash(),
            orig_proposer_id: kps[0].0,
            orig_round: 0,
            timestamp_utc: 1_700_000_180,
            body_hash: sha256(b"r3c01-b3"),
            proposer_bls_reveal: kps[0].2.sign_pop(&hdr2.next_block_seed),
            roster_merkle_root: roster_root,
            stubs_merkle_root: t1.root(),
            goals_state_merkle_root: t2.root(),
            gas_state_merkle_root: sha256(b"r3c01-gas3"),
            next_block_seed: sha256(b"r3c01-s3"),
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        };
        let fc3 = sign_fc(Network::Devnet, &gh, &hdr3, &kps, 3);
        let dup_tree1_blk3 = json!({
            "height": "3",
            "header_hash": hex::encode(hdr3.header_hash()),
            "header": block_header_to_json(&hdr3),
            "finality_cert": finality_cert_to_json(&fc3),
            "state_deltas": {
                "tree0_roster_changes": [],
                "tree1_stub_and_name_changes": [
                    { "leaf_key_hex": hex::encode(&stub_key), "leaf_value_cbor_hex": null },
                    { "leaf_key_hex": hex::encode(&stub_key), "leaf_value_cbor_hex": hex::encode(&stub_val) },
                ],
                "tree2_goal_changes": [],
            },
            "executed_records": [],
        });
        let err = apply_result_block_to_db(&mut conn, &mut state, &dup_tree1_blk3).unwrap_err();
        assert!(
            err.contains("SECURITY VIOLATION: duplicate leaf_key_hex in state_deltas"),
            "expected duplicate tree1 leaf_key_hex rejection, got: {err}"
        );

        // Also test duplicate `null` + re-insert on Tree 2!
        let dup_tree2_blk3 = json!({
            "height": "3",
            "header_hash": hex::encode(hdr3.header_hash()),
            "header": block_header_to_json(&hdr3),
            "finality_cert": finality_cert_to_json(&fc3),
            "state_deltas": {
                "tree0_roster_changes": [],
                "tree1_stub_and_name_changes": [],
                "tree2_goal_changes": [
                    { "leaf_key_hex": hex::encode(&g_key), "leaf_value_cbor_hex": null },
                    { "leaf_key_hex": hex::encode(&g_key), "leaf_value_cbor_hex": hex::encode(&g_val) },
                ],
            },
            "executed_records": [],
        });
        let err = apply_result_block_to_db(&mut conn, &mut state, &dup_tree2_blk3).unwrap_err();
        assert!(
            err.contains("SECURITY VIOLATION: duplicate leaf_key_hex in state_deltas"),
            "expected duplicate tree2 leaf_key_hex rejection, got: {err}"
        );

        // SQLite and tip state MUST remain completely untouched at height 2!
        assert_eq!(state.height, 2);
        let active_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM active_stubs", [], |r| r.get(0))
            .unwrap();
        let goal_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM open_goal_statements", [], |r| r.get(0))
            .unwrap();
        let hdr3_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM headers WHERE height = 3", [], |r| r.get(0))
            .unwrap();
        assert_eq!(active_cnt, 1, "active_stubs MUST NOT be modified on duplicate delta rejection");
        assert_eq!(goal_cnt, 1, "open_goal_statements MUST NOT be modified on duplicate delta rejection");
        assert_eq!(hdr3_cnt, 0, "headers table MUST NOT contain rejected block #3");
    }

    #[test]
    fn r3c02_archives_and_restores_untainted_stubs_reopened_goals_and_pending_supersede() {
        let mut conn = Connection::open_in_memory().unwrap();
        init_catalog_schema(&conn).unwrap();

        let (roster_leaves, kps) = make_roster_and_kps();
        let gh = sha256(b"r3c02-gen");
        let prev_hh = sha256(b"r3c02-h1");
        let prev_seed = sha256(b"r3c02-s1");
        let mut r_jmt = JmtTree::new();
        for (k, v) in &roster_leaves {
            r_jmt.insert_raw(k, v);
        }
        let roster_root = r_jmt.root();

        let mut state = CatalogTipState {
            network: Network::Devnet,
            genesis_hash: gh,
            chain_context_hash: gh,
            base_params: None,
            height: 1,
            header_hash: prev_hh,
            next_block_seed: prev_seed,
            tree1_jmt: Some(JmtTree::new()),
            tree2_jmt: Some(JmtTree::new()),
            roster_leaves: Some(roster_leaves),
        };

        let wallet_kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x42; 32]).unwrap();
        let stub_text = "-- downstream stub\naxiom downstream : Prop\n";
        let axioms = vec!["Classical.choice".to_string(), "propext".to_string()];
        let (tx_cid, stub_leaf, rec) = make_proof_tx_and_record(
            gh,
            &wallet_kp,
            1,
            "Demo.Downstream",
            stub_text,
            axioms,
            kps[0].0,
        );
        let tx_cid_hex = hex::encode(tx_cid);
        let stub_key = key_hash32(PREFIX_STUB, &tx_cid);
        let stub_val = stub_leaf.encode_canonical();

        let reopen_stmt = "def ReopenGoal : Prop := True\n";
        let (g_reopen_key, g_reopen_leaf, g_reopen_rec) = make_goal_create_rec_and_leaf(
            gh,
            &wallet_kp,
            2,
            "g/reopen",
            reopen_stmt,
            GoalLeaf::STATUS_OPEN,
        );
        let g_reopen_val = g_reopen_leaf.encode_canonical();

        let ps_stmt = "def PendingSupersedeGoal : Prop := True\n";
        let (g_ps_key, g_ps_leaf, g_ps_rec) = make_goal_create_rec_and_leaf(
            gh,
            &wallet_kp,
            3,
            "g/pending",
            ps_stmt,
            GoalLeaf::STATUS_OPEN,
        );
        let g_ps_val = g_ps_leaf.encode_canonical();

        // Block #2: Create active stub + two open goals
        let mut t1 = JmtTree::new();
        t1.insert_raw(&stub_key, &stub_val);
        let mut t2 = JmtTree::new();
        t2.insert_raw(&g_reopen_key, &g_reopen_val);
        t2.insert_raw(&g_ps_key, &g_ps_val);

        let hdr2 = BlockHeader {
            genesis_hash: gh,
            block_height: 2,
            prev_block_hash: prev_hh,
            orig_proposer_id: kps[0].0,
            orig_round: 0,
            timestamp_utc: 1_700_000_120,
            body_hash: sha256(b"r3c02-b2"),
            proposer_bls_reveal: kps[0].2.sign_pop(&prev_seed),
            roster_merkle_root: roster_root,
            stubs_merkle_root: t1.root(),
            goals_state_merkle_root: t2.root(),
            gas_state_merkle_root: sha256(b"r3c02-gas2"),
            next_block_seed: sha256(b"r3c02-s2"),
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        };
        let fc2 = sign_fc(Network::Devnet, &gh, &hdr2, &kps, 3);
        let blk2 = json!({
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
                "tree2_goal_changes": [
                    { "leaf_key_hex": hex::encode(&g_reopen_key), "leaf_value_cbor_hex": hex::encode(&g_reopen_val) },
                    { "leaf_key_hex": hex::encode(&g_ps_key), "leaf_value_cbor_hex": hex::encode(&g_ps_val) },
                ],
            },
            "executed_records": [tx_execution_record_to_json(&rec), g_reopen_rec, g_ps_rec],
        });
        apply_result_block_to_db(&mut conn, &mut state, &blk2).unwrap();

        // Block #3: Transitively taint stub, close `g/reopen` (`STATUS_PROVED`), and move
        // `g/pending` to `STATUS_PENDING_SUPERSEDE`!
        let mut tainted_leaf = stub_leaf;
        tainted_leaf.status = StubLeaf::STATUS_TAINTED;
        tainted_leaf.taint_reasons_sorted = vec![sha256(b"upstream-dep")];
        let tainted_val = tainted_leaf.encode_canonical();

        let mut proved_goal = g_reopen_leaf.clone();
        proved_goal.status = GoalLeaf::STATUS_PROVED;
        let proved_val = proved_goal.encode_canonical();

        let mut ps_goal = g_ps_leaf.clone();
        ps_goal.status = GoalLeaf::STATUS_PENDING_SUPERSEDE;
        let ps_val = ps_goal.encode_canonical();

        t1.insert_raw(&stub_key, &tainted_val);
        t2.insert_raw(&g_reopen_key, &proved_val);
        t2.insert_raw(&g_ps_key, &ps_val);
        let hdr3 = BlockHeader {
            genesis_hash: gh,
            block_height: 3,
            prev_block_hash: hdr2.header_hash(),
            orig_proposer_id: kps[0].0,
            orig_round: 0,
            timestamp_utc: 1_700_000_180,
            body_hash: sha256(b"r3c02-b3"),
            proposer_bls_reveal: kps[0].2.sign_pop(&hdr2.next_block_seed),
            roster_merkle_root: roster_root,
            stubs_merkle_root: t1.root(),
            goals_state_merkle_root: t2.root(),
            gas_state_merkle_root: sha256(b"r3c02-gas3"),
            next_block_seed: sha256(b"r3c02-s3"),
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        };
        let fc3 = sign_fc(Network::Devnet, &gh, &hdr3, &kps, 3);
        let blk3 = json!({
            "height": "3",
            "header_hash": hex::encode(hdr3.header_hash()),
            "header": block_header_to_json(&hdr3),
            "finality_cert": finality_cert_to_json(&fc3),
            "state_deltas": {
                "tree0_roster_changes": [],
                "tree1_stub_and_name_changes": [{
                    "leaf_key_hex": hex::encode(&stub_key),
                    "leaf_value_cbor_hex": hex::encode(&tainted_val),
                }],
                "tree2_goal_changes": [
                    { "leaf_key_hex": hex::encode(&g_reopen_key), "leaf_value_cbor_hex": hex::encode(&proved_val) },
                    { "leaf_key_hex": hex::encode(&g_ps_key), "leaf_value_cbor_hex": hex::encode(&ps_val) },
                ],
            },
            "executed_records": [],
        });
        apply_result_block_to_db(&mut conn, &mut state, &blk3).unwrap();

        // Active tables stay clean (tainted stub & proved goal pruned; PENDING_SUPERSEDE kept!)
        let active_stubs_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM active_stubs", [], |r| r.get(0))
            .unwrap();
        assert_eq!(active_stubs_cnt, 0);
        let open_reopen: Option<String> = conn
            .query_row(
                "SELECT statement_utf8 FROM open_goal_statements WHERE goal_id = 'g/reopen'",
                [],
                |r| r.get(0),
            )
            .optional()
            .unwrap();
        assert_eq!(open_reopen, None);
        let open_ps: Option<String> = conn
            .query_row(
                "SELECT statement_utf8 FROM open_goal_statements WHERE goal_id = 'g/pending'",
                [],
                |r| r.get(0),
            )
            .optional()
            .unwrap();
        assert_eq!(open_ps.as_deref(), Some(ps_stmt));

        // Archive tables hold verified copies before deletion
        let (arch_stub, arch_ax): (String, Option<String>) = conn
            .query_row(
                "SELECT stub_lean_utf8, transitive_axioms_json FROM archived_stubs WHERE tx_cid = ?1",
                params![&tx_cid_hex],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(arch_stub, stub_text);
        assert_eq!(arch_ax.as_deref(), Some("[\"Classical.choice\",\"propext\"]"));
        let arch_goal: String = conn
            .query_row(
                "SELECT statement_utf8 FROM archived_goal_statements WHERE goal_id = 'g/reopen'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(arch_goal, reopen_stmt);

        // Block #4: Upstream heals -> downstream stub un-tainted (`STATUS_CONFIRMED`), `g/reopen`
        // reopened via dispute uphold (`STATUS_REOPENED`), and `g/pending` finalized as
        // `STATUS_SUPERSEDED` — all with EMPTY `executed_records`!
        let mut reopened_goal = g_reopen_leaf;
        reopened_goal.status = GoalLeaf::STATUS_REOPENED;
        reopened_goal.reopen_epoch = 1;
        let reopened_val = reopened_goal.encode_canonical();

        let mut superseded_goal = g_ps_leaf;
        superseded_goal.status = GoalLeaf::STATUS_SUPERSEDED;
        let superseded_val = superseded_goal.encode_canonical();

        t1.insert_raw(&stub_key, &stub_val);
        t2.insert_raw(&g_reopen_key, &reopened_val);
        t2.insert_raw(&g_ps_key, &superseded_val);
        let hdr4 = BlockHeader {
            genesis_hash: gh,
            block_height: 4,
            prev_block_hash: hdr3.header_hash(),
            orig_proposer_id: kps[0].0,
            orig_round: 0,
            timestamp_utc: 1_700_000_240,
            body_hash: sha256(b"r3c02-b4"),
            proposer_bls_reveal: kps[0].2.sign_pop(&hdr3.next_block_seed),
            roster_merkle_root: roster_root,
            stubs_merkle_root: t1.root(),
            goals_state_merkle_root: t2.root(),
            gas_state_merkle_root: sha256(b"r3c02-gas4"),
            next_block_seed: sha256(b"r3c02-s4"),
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        };
        let fc4 = sign_fc(Network::Devnet, &gh, &hdr4, &kps, 3);
        let blk4 = json!({
            "height": "4",
            "header_hash": hex::encode(hdr4.header_hash()),
            "header": block_header_to_json(&hdr4),
            "finality_cert": finality_cert_to_json(&fc4),
            "state_deltas": {
                "tree0_roster_changes": [],
                "tree1_stub_and_name_changes": [{
                    "leaf_key_hex": hex::encode(&stub_key),
                    "leaf_value_cbor_hex": hex::encode(&stub_val),
                }],
                "tree2_goal_changes": [
                    { "leaf_key_hex": hex::encode(&g_reopen_key), "leaf_value_cbor_hex": hex::encode(&reopened_val) },
                    { "leaf_key_hex": hex::encode(&g_ps_key), "leaf_value_cbor_hex": hex::encode(&superseded_val) },
                ],
            },
            "executed_records": [],
        });
        apply_result_block_to_db(&mut conn, &mut state, &blk4).unwrap();

        // Un-tainted stub + preserved transitive_axioms_json auto-restored into `active_stubs`!
        let (restored_stub, restored_ax): (String, Option<String>) = conn
            .query_row(
                "SELECT stub_lean_utf8, transitive_axioms_json FROM active_stubs WHERE tx_cid = ?1",
                params![&tx_cid_hex],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(restored_stub, stub_text);
        assert_eq!(restored_ax.as_deref(), Some("[\"Classical.choice\",\"propext\"]"));

        // Reopened goal auto-restored into `open_goal_statements`, while `g/pending` (`SUPERSEDED`)
        // is archived and pruned from `open_goal_statements`!
        let restored_goal: String = conn
            .query_row(
                "SELECT statement_utf8 FROM open_goal_statements WHERE goal_id = 'g/reopen'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(restored_goal, reopen_stmt);
        let open_ps_after: Option<String> = conn
            .query_row(
                "SELECT statement_utf8 FROM open_goal_statements WHERE goal_id = 'g/pending'",
                [],
                |r| r.get(0),
            )
            .optional()
            .unwrap();
        assert_eq!(open_ps_after, None);
        let arch_ps: String = conn
            .query_row(
                "SELECT statement_utf8 FROM archived_goal_statements WHERE goal_id = 'g/pending'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(arch_ps, ps_stmt);

        // Block #5 taints stub again; corrupting `archived_stubs` MUST cause Block #6 heal to FAIL CLOSED!
        t1.insert_raw(&stub_key, &tainted_val);
        let hdr5 = BlockHeader {
            genesis_hash: gh,
            block_height: 5,
            prev_block_hash: hdr4.header_hash(),
            orig_proposer_id: kps[0].0,
            orig_round: 0,
            timestamp_utc: 1_700_000_300,
            body_hash: sha256(b"r3c02-b5"),
            proposer_bls_reveal: kps[0].2.sign_pop(&hdr4.next_block_seed),
            roster_merkle_root: roster_root,
            stubs_merkle_root: t1.root(),
            goals_state_merkle_root: t2.root(),
            gas_state_merkle_root: sha256(b"r3c02-gas5"),
            next_block_seed: sha256(b"r3c02-s5"),
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        };
        let fc5 = sign_fc(Network::Devnet, &gh, &hdr5, &kps, 3);
        let blk5 = json!({
            "height": "5",
            "header_hash": hex::encode(hdr5.header_hash()),
            "header": block_header_to_json(&hdr5),
            "finality_cert": finality_cert_to_json(&fc5),
            "state_deltas": {
                "tree0_roster_changes": [],
                "tree1_stub_and_name_changes": [{
                    "leaf_key_hex": hex::encode(&stub_key),
                    "leaf_value_cbor_hex": hex::encode(&tainted_val),
                }],
                "tree2_goal_changes": [],
            },
            "executed_records": [],
        });
        apply_result_block_to_db(&mut conn, &mut state, &blk5).unwrap();

        conn.execute(
            "UPDATE archived_stubs SET stub_lean_utf8 = '-- corrupted archive' WHERE tx_cid = ?1",
            params![&tx_cid_hex],
        )
        .unwrap();

        t1.insert_raw(&stub_key, &stub_val);
        let hdr6 = BlockHeader {
            genesis_hash: gh,
            block_height: 6,
            prev_block_hash: hdr5.header_hash(),
            orig_proposer_id: kps[0].0,
            orig_round: 0,
            timestamp_utc: 1_700_000_360,
            body_hash: sha256(b"r3c02-b6"),
            proposer_bls_reveal: kps[0].2.sign_pop(&hdr5.next_block_seed),
            roster_merkle_root: roster_root,
            stubs_merkle_root: t1.root(),
            goals_state_merkle_root: t2.root(),
            gas_state_merkle_root: sha256(b"r3c02-gas6"),
            next_block_seed: sha256(b"r3c02-s6"),
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        };
        let fc6 = sign_fc(Network::Devnet, &gh, &hdr6, &kps, 3);
        let blk6 = json!({
            "height": "6",
            "header_hash": hex::encode(hdr6.header_hash()),
            "header": block_header_to_json(&hdr6),
            "finality_cert": finality_cert_to_json(&fc6),
            "state_deltas": {
                "tree0_roster_changes": [],
                "tree1_stub_and_name_changes": [{
                    "leaf_key_hex": hex::encode(&stub_key),
                    "leaf_value_cbor_hex": hex::encode(&stub_val),
                }],
                "tree2_goal_changes": [],
            },
            "executed_records": [],
        });
        let err = apply_result_block_to_db(&mut conn, &mut state, &blk6).unwrap_err();
        assert!(
            err.contains("SECURITY VIOLATION") && err.contains("omitted active Stub.lean"),
            "corrupted archived_stubs row MUST fail closed on restore, got: {err}"
        );
    }

    #[test]
    fn r3c02_same_block_goal_create_and_close_archives_while_rejecting_preexisting_closed_injection()
    {
        let mut conn = Connection::open_in_memory().unwrap();
        init_catalog_schema(&conn).unwrap();

        let (roster_leaves, kps) = make_roster_and_kps();
        let gh = sha256(b"r3c02-sameblk-gen");
        let prev_hh = sha256(b"r3c02-sameblk-h1");
        let prev_seed = sha256(b"r3c02-sameblk-s1");
        let mut r_jmt = JmtTree::new();
        for (k, v) in &roster_leaves {
            r_jmt.insert_raw(k, v);
        }
        let roster_root = r_jmt.root();

        let mut state = CatalogTipState {
            network: Network::Devnet,
            genesis_hash: gh,
            chain_context_hash: gh,
            base_params: None,
            height: 1,
            header_hash: prev_hh,
            next_block_seed: prev_seed,
            tree1_jmt: Some(JmtTree::new()),
            tree2_jmt: Some(JmtTree::new()),
            roster_leaves: Some(roster_leaves),
        };

        let wallet_kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x43; 32]).unwrap();
        let old_stmt = "def OldGoal : Prop := True\n";
        let (old_key, old_open_leaf, old_rec) = make_goal_create_rec_and_leaf(
            gh,
            &wallet_kp,
            1,
            "g/old",
            old_stmt,
            GoalLeaf::STATUS_OPEN,
        );
        let old_open_val = old_open_leaf.encode_canonical();

        // Block #2: Create pre-existing goal `g/old` (OPEN)
        let t1 = JmtTree::new();
        let mut t2 = JmtTree::new();
        t2.insert_raw(&old_key, &old_open_val);
        let hdr2 = BlockHeader {
            genesis_hash: gh,
            block_height: 2,
            prev_block_hash: prev_hh,
            orig_proposer_id: kps[0].0,
            orig_round: 0,
            timestamp_utc: 1_700_000_120,
            body_hash: sha256(b"sb-b2"),
            proposer_bls_reveal: kps[0].2.sign_pop(&prev_seed),
            roster_merkle_root: roster_root,
            stubs_merkle_root: t1.root(),
            goals_state_merkle_root: t2.root(),
            gas_state_merkle_root: sha256(b"sb-gas2"),
            next_block_seed: sha256(b"sb-s2"),
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        };
        let fc2 = sign_fc(Network::Devnet, &gh, &hdr2, &kps, 3);
        let blk2 = json!({
            "height": "2",
            "header_hash": hex::encode(hdr2.header_hash()),
            "header": block_header_to_json(&hdr2),
            "finality_cert": finality_cert_to_json(&fc2),
            "state_deltas": {
                "tree0_roster_changes": [],
                "tree1_stub_and_name_changes": [],
                "tree2_goal_changes": [{
                    "leaf_key_hex": hex::encode(&old_key),
                    "leaf_value_cbor_hex": hex::encode(&old_open_val),
                }],
            },
            "executed_records": [old_rec.clone()],
        });
        apply_result_block_to_db(&mut conn, &mut state, &blk2).unwrap();

        // Block #3: Close pre-existing `g/old` (`STATUS_PROVED`) AND create+close brand-new
        // `g/instant` (`STATUS_PROVED`) in the SAME block!
        let mut old_closed_leaf = old_open_leaf;
        old_closed_leaf.status = GoalLeaf::STATUS_PROVED;
        let old_closed_val = old_closed_leaf.encode_canonical();

        let instant_stmt = "def InstantGoal : Prop := True\n";
        let (inst_key, inst_closed_leaf, inst_rec) = make_goal_create_rec_and_leaf(
            gh,
            &wallet_kp,
            2,
            "g/instant",
            instant_stmt,
            GoalLeaf::STATUS_PROVED,
        );
        let inst_closed_val = inst_closed_leaf.encode_canonical();

        t2.insert_raw(&old_key, &old_closed_val);
        t2.insert_raw(&inst_key, &inst_closed_val);
        let hdr3 = BlockHeader {
            genesis_hash: gh,
            block_height: 3,
            prev_block_hash: hdr2.header_hash(),
            orig_proposer_id: kps[0].0,
            orig_round: 0,
            timestamp_utc: 1_700_000_180,
            body_hash: sha256(b"sb-b3"),
            proposer_bls_reveal: kps[0].2.sign_pop(&hdr2.next_block_seed),
            roster_merkle_root: roster_root,
            stubs_merkle_root: t1.root(),
            goals_state_merkle_root: t2.root(),
            gas_state_merkle_root: sha256(b"sb-gas3"),
            next_block_seed: sha256(b"sb-s3"),
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        };
        let fc3 = sign_fc(Network::Devnet, &gh, &hdr3, &kps, 3);

        // 1. Malicious RPC trying to re-inject pre-existing closed goal `g/old` MUST STILL REJECT!
        let bad_blk3 = json!({
            "height": "3",
            "header_hash": hex::encode(hdr3.header_hash()),
            "header": block_header_to_json(&hdr3),
            "finality_cert": finality_cert_to_json(&fc3),
            "state_deltas": {
                "tree0_roster_changes": [],
                "tree1_stub_and_name_changes": [],
                "tree2_goal_changes": [
                    { "leaf_key_hex": hex::encode(&old_key), "leaf_value_cbor_hex": hex::encode(&old_closed_val) },
                    { "leaf_key_hex": hex::encode(&inst_key), "leaf_value_cbor_hex": hex::encode(&inst_closed_val) },
                ],
            },
            "executed_records": [old_rec, inst_rec.clone()],
        });
        let err = apply_result_block_to_db(&mut conn, &mut state, &bad_blk3).unwrap_err();
        assert!(
            err.contains("SECURITY VIOLATION") && err.contains("non-open goal 'g/old'"),
            "pre-existing closed goal injection MUST be rejected, got: {err}"
        );

        // 2. Legitimate Block #3 carrying ONLY the brand-new same-block create+close `g/instant` SUCCEEDS!
        let ok_blk3 = json!({
            "height": "3",
            "header_hash": hex::encode(hdr3.header_hash()),
            "header": block_header_to_json(&hdr3),
            "finality_cert": finality_cert_to_json(&fc3),
            "state_deltas": {
                "tree0_roster_changes": [],
                "tree1_stub_and_name_changes": [],
                "tree2_goal_changes": [
                    { "leaf_key_hex": hex::encode(&old_key), "leaf_value_cbor_hex": hex::encode(&old_closed_val) },
                    { "leaf_key_hex": hex::encode(&inst_key), "leaf_value_cbor_hex": hex::encode(&inst_closed_val) },
                ],
            },
            "executed_records": [inst_rec],
        });
        apply_result_block_to_db(&mut conn, &mut state, &ok_blk3).unwrap();

        // `open_goal_statements` stays 100% clean; BOTH `g/old` and `g/instant` are archived!
        let open_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM open_goal_statements", [], |r| r.get(0))
            .unwrap();
        assert_eq!(open_cnt, 0);
        let arch_inst: String = conn
            .query_row(
                "SELECT statement_utf8 FROM archived_goal_statements WHERE goal_id = 'g/instant'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(arch_inst, instant_stmt);

        // 3. Block #4 reopens `g/instant` (`STATUS_REOPENED`) with empty `executed_records` ->
        //    auto-restores from `archived_goal_statements` into `open_goal_statements`!
        let mut inst_reopened = inst_closed_leaf;
        inst_reopened.status = GoalLeaf::STATUS_REOPENED;
        inst_reopened.reopen_epoch = 1;
        let inst_reopened_val = inst_reopened.encode_canonical();
        t2.insert_raw(&inst_key, &inst_reopened_val);
        let hdr4 = BlockHeader {
            genesis_hash: gh,
            block_height: 4,
            prev_block_hash: hdr3.header_hash(),
            orig_proposer_id: kps[0].0,
            orig_round: 0,
            timestamp_utc: 1_700_000_240,
            body_hash: sha256(b"sb-b4"),
            proposer_bls_reveal: kps[0].2.sign_pop(&hdr3.next_block_seed),
            roster_merkle_root: roster_root,
            stubs_merkle_root: t1.root(),
            goals_state_merkle_root: t2.root(),
            gas_state_merkle_root: sha256(b"sb-gas4"),
            next_block_seed: sha256(b"sb-s4"),
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        };
        let fc4 = sign_fc(Network::Devnet, &gh, &hdr4, &kps, 3);
        let blk4 = json!({
            "height": "4",
            "header_hash": hex::encode(hdr4.header_hash()),
            "header": block_header_to_json(&hdr4),
            "finality_cert": finality_cert_to_json(&fc4),
            "state_deltas": {
                "tree0_roster_changes": [],
                "tree1_stub_and_name_changes": [],
                "tree2_goal_changes": [{
                    "leaf_key_hex": hex::encode(&inst_key),
                    "leaf_value_cbor_hex": hex::encode(&inst_reopened_val),
                }],
            },
            "executed_records": [],
        });
        apply_result_block_to_db(&mut conn, &mut state, &blk4).unwrap();
        let restored_inst: String = conn
            .query_row(
                "SELECT statement_utf8 FROM open_goal_statements WHERE goal_id = 'g/instant'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(restored_inst, instant_stmt);
    }

    #[tokio::test]
    async fn r3c02_bridge_lagging_bundle_tree_archives_and_restores_untainted_stub() {
        let (roster_leaves, kps) = make_roster_and_kps();
        let gh = sha256(b"r3c02-bridge-gen");
        let h0_hh = sha256(b"r3c02-bridge-h0");
        let s0 = sha256(b"r3c02-bridge-s0");
        let mut r_jmt = JmtTree::new();
        for (k, v) in &roster_leaves {
            r_jmt.insert_raw(k, v);
        }
        let roster_root = r_jmt.root();

        let wallet_kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x44; 32]).unwrap();
        let stub_text = "-- bridged stub\naxiom br : Prop\n";
        let axioms = vec!["propext".to_string()];
        let (tx_cid, stub_leaf, _rec) = make_proof_tx_and_record(
            gh,
            &wallet_kp,
            1,
            "Demo.Br",
            stub_text,
            axioms.clone(),
            kps[0].0,
        );
        let tx_cid_hex = hex::encode(tx_cid);
        let stub_key = key_hash32(PREFIX_STUB, &tx_cid);
        let stub_val = stub_leaf.encode_canonical();

        let mut tainted_leaf = stub_leaf;
        tainted_leaf.status = StubLeaf::STATUS_TAINTED;
        tainted_leaf.taint_reasons_sorted = vec![sha256(b"bad-up")];
        let tainted_val = tainted_leaf.encode_canonical();

        let mut t1_map = BTreeMap::new();
        let mut t1_jmt = JmtTree::new();
        t1_map.insert(stub_key.clone(), stub_val.clone());
        t1_jmt.insert_raw(&stub_key, &stub_val);

        // Block #1 taints stub, Block #2 un-taints stub (both with empty `executed_records`)
        let mut t1_h1 = t1_jmt.clone();
        t1_h1.insert_raw(&stub_key, &tainted_val);
        let hdr1 = BlockHeader {
            genesis_hash: gh,
            block_height: 1,
            prev_block_hash: h0_hh,
            orig_proposer_id: kps[0].0,
            orig_round: 0,
            timestamp_utc: 1_700_000_060,
            body_hash: sha256(b"br-b1"),
            proposer_bls_reveal: kps[0].2.sign_pop(&s0),
            roster_merkle_root: roster_root,
            stubs_merkle_root: t1_h1.root(),
            goals_state_merkle_root: JmtTree::new().root(),
            gas_state_merkle_root: sha256(b"br-g1"),
            next_block_seed: sha256(b"br-s1"),
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        };
        let fc1 = sign_fc(Network::Devnet, &gh, &hdr1, &kps, 3);
        let blk1 = json!({
            "height": "1",
            "header_hash": hex::encode(hdr1.header_hash()),
            "header": block_header_to_json(&hdr1),
            "finality_cert": finality_cert_to_json(&fc1),
            "state_deltas": {
                "tree0_roster_changes": [],
                "tree1_stub_and_name_changes": [{
                    "leaf_key_hex": hex::encode(&stub_key),
                    "leaf_value_cbor_hex": hex::encode(&tainted_val),
                }],
                "tree2_goal_changes": [],
            },
            "executed_records": [],
        });

        let mut t1_h2 = t1_h1;
        t1_h2.insert_raw(&stub_key, &stub_val);
        let hdr2 = BlockHeader {
            genesis_hash: gh,
            block_height: 2,
            prev_block_hash: hdr1.header_hash(),
            orig_proposer_id: kps[0].0,
            orig_round: 0,
            timestamp_utc: 1_700_000_120,
            body_hash: sha256(b"br-b2"),
            proposer_bls_reveal: kps[0].2.sign_pop(&hdr1.next_block_seed),
            roster_merkle_root: roster_root,
            stubs_merkle_root: t1_h2.root(),
            goals_state_merkle_root: JmtTree::new().root(),
            gas_state_merkle_root: sha256(b"br-g2"),
            next_block_seed: sha256(b"br-s2"),
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        };
        let fc2 = sign_fc(Network::Devnet, &gh, &hdr2, &kps, 3);
        let blk2 = json!({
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
            "executed_records": [],
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = vec![0u8; 8_192];
                let _ = s.read(&mut buf).await;
                let resp_body = json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": { "blocks": [blk1, blk2], "next_height_opt": null }
                })
                .to_string();
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = s.write_all(hdr.as_bytes()).await;
                let _ = s.shutdown().await;
            }
        });

        let client = RpcClient::new(&format!("http://{addr}"));
        let mut s_map = BTreeMap::from([(tx_cid_hex.clone(), stub_text.to_string())]);
        let mut ax_map = BTreeMap::from([(tx_cid_hex.clone(), axioms.clone())]);
        let mut arch_s_map = BTreeMap::new();
        let mut t2_map = BTreeMap::new();
        let mut t2_jmt = JmtTree::new();
        let mut g_map = BTreeMap::new();
        let mut arch_g_map = BTreeMap::new();
        let mut b_hdrs = Vec::new();
        bridge_lagging_bundle_tree(
            &client,
            Network::Devnet,
            &gh,
            &gh,
            None,
            0,
            h0_hh,
            s0,
            roster_leaves,
            2,
            hdr2.header_hash(),
            true,
            &mut t1_map,
            &mut t1_jmt,
            &mut s_map,
            &mut ax_map,
            &mut arch_s_map,
            &mut t2_map,
            &mut t2_jmt,
            &mut g_map,
            &mut arch_g_map,
            &mut b_hdrs,
        )
        .await
        .unwrap();
        assert_eq!(s_map.get(&tx_cid_hex).map(String::as_str), Some(stub_text));
        assert_eq!(ax_map.get(&tx_cid_hex), Some(&axioms));
        assert!(arch_s_map.contains_key(&tx_cid_hex));
    }

    #[test]
    fn devnet_overrides_blocks_per_epoch_persisted_and_applied_to_witness_quorum() {
        use lemmarium_crypto::BlsSecretKey;
        use lemmarium_protocol::params::{DevnetOverrides, GenesisSeed};

        let conn = Connection::open_in_memory().unwrap();
        init_catalog_schema(&conn).unwrap();

        let mut seeds = Vec::new();
        for i in 0u8..4 {
            let auth = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0xA0 + i; 32]).unwrap();
            let bls = BlsSecretKey::keygen_ietf(&[0xB0 + i; 32], b"dev-ovr-test").unwrap();
            seeds.push(GenesisSeed {
                auth_pubkey: auth.public_key(),
                seed_pubkey: bls.public_key(),
                reward_wallet: [0xC0 + i; 32],
                is_archive: i == 0,
            });
        }
        seeds.sort_by_key(GenesisSeed::node_id);
        let genesis = GenesisConfig {
            version: 1,
            network: Network::Devnet,
            genesis_seed: sha256(b"dev-ovr-seed"),
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: sha256(b"dev-ovr-manifest"),
            genesis_seeds: seeds,
            genesis_goals_merkle_root: merkle_root(&[]),
            devnet_overrides: Some(DevnetOverrides {
                block_duration_sec: Some(3),
                blocks_per_epoch: Some(12),
                lease_expiry_blocks: Some(30),
                ..Default::default()
            }),
        };
        let gh = genesis.genesis_hash();
        let params0 = genesis.derive_protocol_params().unwrap();
        assert_eq!(params0.blocks_per_epoch, 12);

        conn.execute(
            "INSERT OR REPLACE INTO meta (k, v) VALUES ('genesis_cbor_hex', ?1)",
            params![hex::encode(genesis.encode_canonical())],
        )
        .unwrap();

        // Reloading tip state MUST restore `blocks_per_epoch = 12` from persisted genesis!
        let state = load_and_verify_tip_state(&conn, Network::Devnet, gh, gh, None, None).unwrap();
        let eff = state.effective_params(8);
        assert_eq!(
            eff.blocks_per_epoch, 12,
            "persisted devnet_overrides.blocks_per_epoch must survive catalog reopen"
        );
        assert_eq!(eff.lease_expiry_blocks, 30);
    }
}
