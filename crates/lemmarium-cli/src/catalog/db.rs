//! SQLite schema, read-only trust/lookup queries, roster history, and tip state persistence for
//! the local zero-trust catalog (`SPEC-05 §4.3`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use lemmarium_crypto::Hash32;
use lemmarium_node::rpc::codec::{network_to_str, parse_block_header, parse_network};
use lemmarium_node::rpc::strict_json::parse_hash32_str;
use lemmarium_protocol::cbor::{CanonicalCbor, decode_strict_cbor};
use lemmarium_protocol::merkle::JmtTree;
use lemmarium_protocol::params::{GenesisConfig, ProtocolParams};
use lemmarium_protocol::state_leaves::{GoalLeaf, PREFIX_STUB, StubLeaf, key_hash32};
use lemmarium_protocol::types::Network;
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, params};
use serde_json::Value;

use crate::verify_helpers::{parse_roster_map_from_leaves, validate_chain_pin};

use super::{
    CatalogTipState, CatalogTrustContext, ROSTER_HISTORY_RETENTION_BLOCKS, RosterHistoryLookup,
};

/// Consistent with `StateSnapshot` (`snapshot.rs`): goals in `OPEN`, `REOPENED`, or
/// `PENDING_SUPERSEDE` retain their verified statement in `open_goal_statements` (`R3C-02`).
pub(super) fn goal_requires_open_statement(gl: &GoalLeaf) -> bool {
    gl.is_open() || gl.status == GoalLeaf::STATUS_PENDING_SUPERSEDE
}

pub(super) fn open_catalog_db(out_dir: &Path) -> Result<Connection, String> {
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

pub(super) fn init_catalog_schema(conn: &Connection) -> Result<(), String> {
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

pub(super) fn get_meta_str(conn: &Connection, key: &str) -> Result<Option<String>, String> {
    conn.query_row("SELECT v FROM meta WHERE k = ?1", params![key], |r| {
        r.get::<_, String>(0)
    })
    .optional()
    .map_err(|e| format!("failed to read meta['{key}']: {e}"))
}

pub(super) fn load_persisted_base_params(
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

pub(super) fn table_exists(conn: &Connection, table_name: &str) -> Result<bool, String> {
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

pub(super) fn encode_roster_leaves_json(leaves: &BTreeMap<Vec<u8>, Vec<u8>>) -> String {
    let entries: Vec<[String; 2]> = leaves
        .iter()
        .map(|(k, v)| [hex::encode(k), hex::encode(v)])
        .collect();
    serde_json::to_string(&entries).expect("roster leaves JSON encode")
}

pub(super) fn decode_roster_leaves_json(raw: &str) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, String> {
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

pub(super) fn persist_roster_history_entry(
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

pub(super) fn load_roster_history_row(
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

pub(super) fn load_jmt_from_table(conn: &Connection, table: &str) -> Result<JmtTree, String> {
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
pub(super) fn load_and_verify_tip_state(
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

#[allow(clippy::too_many_arguments)]
pub(super) fn persist_tip_meta(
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
