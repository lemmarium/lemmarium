//! Startup SQLite integrity verification, incremental 4-tree JMT reconstruction,
//! genesis pin checks, and immutable `genesis_goals_zstd` helpers.

use std::collections::BTreeMap;

use lemmarium_crypto::{Hash32, sha256};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue, decode_strict_cbor, encode_cbor};
use lemmarium_protocol::merkle::JmtTree;
use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, validate_genesis_goals};
use lemmarium_protocol::types::{BlockHeader, Network, RecoveryTuple};
use rusqlite::{Connection, OptionalExtension, params};

use crate::archive::decode_genesis_goals_zstd;

use super::roster_history::compute_roster_root_at;
use super::{SqliteChainStore, StorageError};

impl SqliteChainStore {
    /// Return the immutable validated `genesis_goals_zstd` persisted in SQLite `meta` (`#24`).
    pub fn genesis_goals_zstd(&self) -> Option<Vec<u8>> {
        self.conn
            .query_row(
                "SELECT v FROM meta WHERE k = 'genesis_goals_zstd'",
                [],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()
    }
}

pub(super) fn verify_existing_genesis_pins(
    conn: &Connection,
    existing_gh: &[u8],
    genesis_hash: &Hash32,
    genesis: &GenesisConfig,
    goals: &[GenesisGoalEntry],
) -> Result<Hash32, StorageError> {
    if existing_gh != genesis_hash.as_slice() {
        return Err(StorageError::Protocol("SQLite DB genesis_hash mismatch".into()));
    }
    // #24: Verify immutable persisted `genesis_goals_zstd` on DB reopen (fail closed if missing).
    let stored_zstd: Vec<u8> = conn
        .query_row(
            "SELECT v FROM meta WHERE k = 'genesis_goals_zstd'",
            [],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(|| {
            StorageError::Protocol(
                "CORRUPT_DB_INTEGRITY: missing meta['genesis_goals_zstd'] on reopen".into(),
            )
        })?;
    verify_persisted_genesis_goals_zstd(&stored_zstd, &genesis.genesis_goals_merkle_root)?;
    if !goals.is_empty() {
        validate_genesis_goals(goals, &genesis.genesis_goals_merkle_root).map_err(|e| {
            StorageError::Protocol(format!("genesis goals mismatch on reopen: {e}"))
        })?;
    }
    let grr_bytes: Vec<u8> = conn
        .query_row(
            "SELECT v FROM meta WHERE k = 'genesis_roster_root'",
            [],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(|| {
            StorageError::Protocol(
                "CORRUPT_DB_INTEGRITY: missing meta['genesis_roster_root'] on reopen".into(),
            )
        })?;
    grr_bytes.try_into().map_err(|_| {
        StorageError::Protocol(
            "CORRUPT_DB_INTEGRITY: genesis_roster_root in meta is not 32 bytes".into(),
        )
    })
}

pub(super) fn load_and_verify_startup_state(
    conn: &Connection,
    network: Network,
    genesis_hash: &Hash32,
    genesis_roster_root: &Hash32,
) -> Result<(BTreeMap<u64, RecoveryTuple>, [JmtTree; 4]), StorageError> {
    // Read and validate `latest_height` from `meta` without panicking
    let latest_height_raw: Vec<u8> = conn
        .query_row("SELECT v FROM meta WHERE k = 'latest_height'", [], |r| r.get(0))
        .optional()?
        .ok_or_else(|| {
            StorageError::Protocol("CORRUPT_DB_INTEGRITY: missing latest_height in meta".into())
        })?;
    let latest_height_arr: [u8; 8] = latest_height_raw.try_into().map_err(|_| {
        StorageError::Protocol(
            "CORRUPT_DB_INTEGRITY: latest_height in meta is not 8 bytes".into(),
        )
    })?;
    let latest_height = u64::from_be_bytes(latest_height_arr);
    if latest_height > i64::MAX as u64 {
        return Err(StorageError::Protocol(
            "CORRUPT_DB_INTEGRITY: latest_height exceeds i64::MAX".into(),
        ));
    }

    // Reload any saved recoveries in strictly ascending halt_block order
    let mut recoveries = BTreeMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT halt_block, recovery_cbor FROM recoveries ORDER BY halt_block ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let hb: i64 = r.get(0)?;
            let raw: Vec<u8> = r.get(1)?;
            Ok((hb, raw))
        })?;
        for row in rows {
            let (hb_i64, raw) = row?;
            if hb_i64 < 0 {
                return Err(StorageError::Protocol(format!(
                    "CORRUPT_DB_INTEGRITY: negative recovery halt_block {hb_i64}"
                )));
            }
            let hb = hb_i64 as u64;
            let rec = RecoveryTuple::decode_canonical(&raw).map_err(|e| {
                StorageError::Protocol(format!(
                    "CORRUPT_DB_INTEGRITY: invalid recovery_cbor at halt_block {hb}: {e}"
                ))
            })?;
            if rec.halt_block != hb {
                return Err(StorageError::Protocol(format!(
                    "CORRUPT_DB_INTEGRITY: recovery key halt_block {hb} != tuple halt_block {}",
                    rec.halt_block
                )));
            }
            recoveries.insert(hb, rec);
        }
    }

    // Populate incremental JMT caches once on open/startup from committed `state_leaves`
    let mut jmt_trees: [JmtTree; 4] = Default::default();
    {
        let mut stmt = conn.prepare("SELECT tree_id, key_bytes, val_cbor FROM state_leaves")?;
        let rows = stmt.query_map([], |r| {
            let tid: i64 = r.get(0)?;
            let k: Vec<u8> = r.get(1)?;
            let v: Vec<u8> = r.get(2)?;
            Ok((tid, k, v))
        })?;
        for row in rows {
            let (tid, k, v) = row?;
            if !(0..4).contains(&tid) {
                return Err(StorageError::Protocol(format!(
                    "CORRUPT_DB_INTEGRITY: invalid state_leaves tree_id {tid}"
                )));
            }
            jmt_trees[tid as usize].insert_raw(&k, &v);
        }
    }

    // Startup 4-tree JMT root, finalized header, historical roster, and recovery chain
    // integrity verification: refuse to open ANY corrupted database so the node can never
    // serve or sign over inconsistent state.
    verify_startup_db_integrity(
        conn,
        network,
        genesis_hash,
        genesis_roster_root,
        latest_height,
        &recoveries,
        &jmt_trees,
    )?;

    Ok((recoveries, jmt_trees))
}

fn compute_genesis_state_hash(genesis_hash: &Hash32, roots: &[Hash32; 4]) -> Hash32 {
    sha256(&encode_cbor(&CborValue::Array(vec![
        CborValue::text("LMR_GENESIS_STATE_V1"),
        CborValue::hash32(genesis_hash),
        CborValue::hash32(&roots[0]),
        CborValue::hash32(&roots[1]),
        CborValue::hash32(&roots[2]),
        CborValue::hash32(&roots[3]),
    ])))
}

pub(super) fn active_chain_hash_from(
    genesis_hash: &Hash32,
    recoveries: &BTreeMap<u64, RecoveryTuple>,
    height: u64,
) -> Hash32 {
    let mut cur = *genesis_hash;
    for (&halt_block, rec) in recoveries {
        if height > halt_block {
            cur = rec.recovery_hash();
        }
    }
    cur
}

fn verify_blocks_active_chain_hashes(
    conn: &Connection,
    genesis_hash: &Hash32,
    recoveries: &BTreeMap<u64, RecoveryTuple>,
) -> Result<(), StorageError> {
    let mut lower_exclusive: Option<i64> = None;
    let mut expected_ctx = *genesis_hash;
    for (&hb, rec) in recoveries {
        let upper_inclusive = hb as i64;
        let mismatch_h: Option<i64> = match lower_exclusive {
            None => conn
                .query_row(
                    "SELECT height FROM blocks WHERE height <= ?1 AND active_chain_hash != ?2 LIMIT 1",
                    params![upper_inclusive, expected_ctx.as_slice()],
                    |r| r.get(0),
                )
                .optional()?,
            Some(lo) => conn
                .query_row(
                    "SELECT height FROM blocks WHERE height > ?1 AND height <= ?2 AND active_chain_hash != ?3 LIMIT 1",
                    params![lo, upper_inclusive, expected_ctx.as_slice()],
                    |r| r.get(0),
                )
                .optional()?,
        };
        if let Some(h) = mismatch_h {
            return Err(StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: blocks[{h}].active_chain_hash mismatches expected chain context"
            )));
        }
        lower_exclusive = Some(upper_inclusive);
        expected_ctx = rec.recovery_hash();
    }
    let mismatch_h: Option<i64> = match lower_exclusive {
        None => conn
            .query_row(
                "SELECT height FROM blocks WHERE active_chain_hash != ?1 LIMIT 1",
                params![expected_ctx.as_slice()],
                |r| r.get(0),
            )
            .optional()?,
        Some(lo) => conn
            .query_row(
                "SELECT height FROM blocks WHERE height > ?1 AND active_chain_hash != ?2 LIMIT 1",
                params![lo, expected_ctx.as_slice()],
                |r| r.get(0),
            )
            .optional()?,
    };
    if let Some(h) = mismatch_h {
        return Err(StorageError::Protocol(format!(
            "CORRUPT_DB_INTEGRITY: blocks[{h}].active_chain_hash mismatches expected chain context"
        )));
    }
    Ok(())
}

fn verify_startup_db_integrity(
    conn: &Connection,
    network: Network,
    genesis_hash: &Hash32,
    genesis_roster_root: &Hash32,
    latest_height: u64,
    recoveries: &BTreeMap<u64, RecoveryTuple>,
    jmt_trees: &[JmtTree; 4],
) -> Result<(), StorageError> {
    // 1. Validate recovery chain ordering, prev_chain_hash chaining, halt_block bounds/hashes,
    //    and every committed block's active_chain_hash consistency.
    let mut expected_prev_chain = *genesis_hash;
    let mut prev_halt: Option<u64> = None;
    for (&hb, rec) in recoveries {
        if rec.version != 1 || rec.network != network {
            return Err(StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: recovery at halt_block {hb} has invalid version or network"
            )));
        }
        if hb > latest_height {
            return Err(StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: recovery halt_block {hb} exceeds latest_height {latest_height}"
            )));
        }
        if let Some(prev) = prev_halt
            && hb <= prev
        {
            return Err(StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: non-monotonic recovery halt_block {hb} <= {prev}"
            )));
        }
        if rec.prev_chain_hash != expected_prev_chain {
            return Err(StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: recovery at halt_block {hb} prev_chain_hash mismatch"
            )));
        }
        if let Some(stored_halt_hh) = conn
            .query_row(
                "SELECT header_hash FROM blocks WHERE height = ?1",
                params![hb as i64],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()?
            && stored_halt_hh.as_slice() != rec.halt_block_hash.as_slice()
        {
            return Err(StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: recovery at halt_block {hb} halt_block_hash mismatch"
            )));
        }
        prev_halt = Some(hb);
        expected_prev_chain = rec.recovery_hash();
    }

    let out_of_range_h: Option<i64> = conn
        .query_row(
            "SELECT height FROM blocks WHERE height < 0 OR height > ?1 LIMIT 1",
            params![latest_height as i64],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(bad_h) = out_of_range_h {
        return Err(StorageError::Protocol(format!(
            "CORRUPT_DB_INTEGRITY: blocks row height {bad_h} outside 0..={latest_height}"
        )));
    }

    verify_blocks_active_chain_hashes(conn, genesis_hash, recoveries)?;

    // 2. Verify 4-tree JMT roots, tip block header/hash/context, and tip historical roster snapshot.
    let current_roots: [Hash32; 4] = [
        jmt_trees[0].root(),
        jmt_trees[1].root(),
        jmt_trees[2].root(),
        jmt_trees[3].root(),
    ];
    let expected_tip_ctx = active_chain_hash_from(genesis_hash, recoveries, latest_height);

    if latest_height == 0 {
        let row: Option<(Vec<u8>, Vec<u8>)> = conn
            .query_row(
                "SELECT header_hash, active_chain_hash FROM blocks WHERE height = 0",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((stored_hh, stored_ctx)) = row else {
            return Err(StorageError::Protocol(
                "CORRUPT_DB_INTEGRITY: missing blocks row at height 0".into(),
            ));
        };
        if stored_hh.len() != 32 || stored_ctx.len() != 32 {
            return Err(StorageError::Protocol(
                "CORRUPT_DB_INTEGRITY: malformed blocks[0] hash length".into(),
            ));
        }
        if current_roots[0] != *genesis_roster_root {
            return Err(StorageError::Protocol(
                "CORRUPT_DB_INTEGRITY: Tree 0 JMT root mismatches genesis_roster_root at height 0"
                    .into(),
            ));
        }
        let expected_gsh = compute_genesis_state_hash(genesis_hash, &current_roots);
        if stored_hh.as_slice() != expected_gsh.as_slice() {
            return Err(StorageError::Protocol(
                "CORRUPT_DB_INTEGRITY: genesis_state_hash mismatches blocks[0].header_hash".into(),
            ));
        }
        if stored_ctx.as_slice() != expected_tip_ctx.as_slice() {
            return Err(StorageError::Protocol(
                "CORRUPT_DB_INTEGRITY: blocks[0].active_chain_hash mismatch".into(),
            ));
        }
        let roster0_root = compute_roster_root_at(conn, 0).ok_or_else(|| {
            StorageError::Protocol(
                "CORRUPT_DB_INTEGRITY: missing or corrupt historical_rosters[0]".into(),
            )
        })?;
        if roster0_root != *genesis_roster_root {
            return Err(StorageError::Protocol(
                "CORRUPT_DB_INTEGRITY: historical_rosters[0] JMT root mismatches genesis_roster_root"
                    .into(),
            ));
        }
    } else {
        type TipBlockRow = (Vec<u8>, Vec<u8>, Vec<u8>);
        let row: Option<TipBlockRow> = conn
            .query_row(
                "SELECT header_hash, header_cbor, active_chain_hash FROM blocks WHERE height = ?1",
                params![latest_height as i64],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((stored_hh, header_cbor, stored_ctx)) = row else {
            return Err(StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: missing blocks row at latest_height {latest_height}"
            )));
        };
        if stored_hh.len() != 32 || stored_ctx.len() != 32 || header_cbor.is_empty() {
            return Err(StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: malformed blocks[{latest_height}] row"
            )));
        }
        let header = BlockHeader::decode_canonical(&header_cbor).map_err(|e| {
            StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: corrupt BlockHeader CBOR at height {latest_height}: {e}"
            ))
        })?;
        if header.genesis_hash != *genesis_hash {
            return Err(StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: blocks[{latest_height}] header genesis_hash mismatch"
            )));
        }
        if header.block_height != latest_height {
            return Err(StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: blocks[{latest_height}] header.block_height={} != latest_height",
                header.block_height
            )));
        }
        if header.header_hash().as_slice() != stored_hh.as_slice() {
            return Err(StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: blocks[{latest_height}] header_hash mismatch"
            )));
        }
        let header_roots = [
            header.roster_merkle_root,
            header.stubs_merkle_root,
            header.goals_state_merkle_root,
            header.gas_state_merkle_root,
        ];
        if header_roots != current_roots {
            return Err(StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: 4-tree JMT state roots mismatch BlockHeader at height {latest_height}"
            )));
        }
        if stored_ctx.as_slice() != expected_tip_ctx.as_slice() {
            return Err(StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: blocks[{latest_height}].active_chain_hash mismatch"
            )));
        }
        let roster_tip_root = compute_roster_root_at(conn, latest_height).ok_or_else(|| {
            StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: missing or corrupt historical_rosters[{latest_height}]"
            ))
        })?;
        if roster_tip_root != header.roster_merkle_root {
            return Err(StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: historical_rosters[{latest_height}] JMT root mismatches header.roster_merkle_root"
            )));
        }
    }

    Ok(())
}

fn verify_persisted_genesis_goals_zstd(
    zstd_bytes: &[u8],
    expected_root: &Hash32,
) -> Result<(), StorageError> {
    let raw = decode_genesis_goals_zstd(zstd_bytes).map_err(|e| {
        StorageError::Protocol(format!(
            "CORRUPT_DB_INTEGRITY: persisted genesis_goals_zstd decode failed: {e}"
        ))
    })?;
    let cv = decode_strict_cbor(&raw).map_err(|e| {
        StorageError::Protocol(format!(
            "CORRUPT_DB_INTEGRITY: persisted genesis_goals CBOR invalid: {e}"
        ))
    })?;
    let arr = cv.as_array().map_err(|e| {
        StorageError::Protocol(format!(
            "CORRUPT_DB_INTEGRITY: persisted genesis_goals not CBOR array: {e}"
        ))
    })?;
    let mut parsed = Vec::with_capacity(arr.len());
    for item in arr {
        parsed.push(GenesisGoalEntry::from_cbor(item).map_err(|e| {
            StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: invalid persisted GenesisGoalEntry: {e}"
            ))
        })?);
    }
    validate_genesis_goals(&parsed, expected_root).map_err(|e| {
        StorageError::Protocol(format!(
            "CORRUPT_DB_INTEGRITY: persisted genesis_goals validation failed: {e}"
        ))
    })?;
    Ok(())
}
