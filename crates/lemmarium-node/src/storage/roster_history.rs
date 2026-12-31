//! Content-addressed Tree 0 (`historical_rosters` / `roster_blobs`) checkpointing,
//! compact delta encoding, chain resolution, and storage statistics (`#25`).

use std::collections::{BTreeMap, BTreeSet};

use lemmarium_crypto::{Hash32, sha256};
use lemmarium_protocol::cbor::{CborValue, decode_strict_cbor, encode_cbor};
use lemmarium_protocol::merkle::JmtTree;
use rusqlite::{Connection, OptionalExtension, Transaction, params};

use super::{
    MAX_ROSTER_DELTA_DEPTH, ROSTER_CHECKPOINT_INTERVAL, ROSTER_DELTA_MAGIC, ROSTER_PTR_MAGIC,
    SqliteChainStore, StorageError,
};

impl SqliteChainStore {
    /// Return `(historical_rosters_rows, unique_roster_blobs_rows, total_roster_storage_bytes)` (`#25`).
    pub fn historical_roster_storage_stats(&self) -> Result<(usize, usize, u64), StorageError> {
        let (ref_rows, ref_bytes): (i64, i64) = self.conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(roster_cbor)), 0) FROM historical_rosters",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let (blob_rows, blob_bytes): (i64, i64) = self.conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(roster_cbor)), 0) FROM roster_blobs",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok((
            ref_rows.max(0) as usize,
            blob_rows.max(0) as usize,
            (ref_bytes.max(0) as u64).saturating_add(blob_bytes.max(0) as u64),
        ))
    }
}

/// Store a content-addressed full Tree 0 checkpoint into `roster_blobs` + a 33-byte `[0xFF || hash]`
/// pointer row in `historical_rosters` (`#25`).
pub(crate) fn store_roster_checkpoint_tx(
    tx: &Transaction<'_>,
    height: u64,
    entries: &[(Vec<u8>, Vec<u8>)],
) -> Result<(), StorageError> {
    let full_cbor = encode_roster_snapshot(entries);
    let blob_hash = sha256(&full_cbor);
    tx.execute(
        "INSERT OR IGNORE INTO roster_blobs (blob_hash, roster_cbor) VALUES (?1, ?2)",
        params![blob_hash.as_slice(), full_cbor.as_slice()],
    )?;
    let mut ptr = [0u8; 33];
    ptr[0] = ROSTER_PTR_MAGIC;
    ptr[1..33].copy_from_slice(&blob_hash);
    tx.execute(
        "INSERT OR REPLACE INTO historical_rosters (height, roster_cbor) VALUES (?1, ?2)",
        params![height as i64, ptr.as_slice()],
    )?;
    Ok(())
}

/// Store Tree 0 snapshot at `height` using either:
/// - a full content-addressed checkpoint (`[0xFF || hash]` in `roster_blobs`) at height 0 / every
///   `ROSTER_CHECKPOINT_INTERVAL` blocks / when delta is not smaller;
/// - identical 33-byte pointer reuse when Tree 0 had zero mutations; or
/// - compact delta encoding (`[0xFE || (height-1)_be || delta_cbor]`) when only a subset of Tree 0
///   leaves changed (`#25`).
pub(crate) fn store_roster_delta_or_checkpoint_tx(
    tx: &Transaction<'_>,
    height: u64,
    tree0_mutations: &[(Vec<u8>, Option<Vec<u8>>)],
    full_entries: &[(Vec<u8>, Vec<u8>)],
) -> Result<(), StorageError> {
    if height == 0 || height.is_multiple_of(ROSTER_CHECKPOINT_INTERVAL) {
        return store_roster_checkpoint_tx(tx, height, full_entries);
    }
    let prev_h = height - 1;
    let prev_raw: Option<Vec<u8>> = tx
        .query_row(
            "SELECT roster_cbor FROM historical_rosters WHERE height = ?1",
            params![prev_h as i64],
            |r| r.get(0),
        )
        .optional()?;
    let Some(prev_bytes) = prev_raw else {
        return store_roster_checkpoint_tx(tx, height, full_entries);
    };
    if tree0_mutations.is_empty() && prev_bytes.len() == 33 && prev_bytes[0] == ROSTER_PTR_MAGIC {
        tx.execute(
            "INSERT OR REPLACE INTO historical_rosters (height, roster_cbor) VALUES (?1, ?2)",
            params![height as i64, prev_bytes.as_slice()],
        )?;
        return Ok(());
    }
    let delta_cbor = encode_cbor(&CborValue::Array(
        tree0_mutations
            .iter()
            .map(|(k, v_opt)| {
                CborValue::Array(vec![
                    CborValue::bytes(k.clone()),
                    CborValue::opt(v_opt.as_deref(), |b| CborValue::bytes(b.to_vec())),
                ])
            })
            .collect(),
    ));
    let mut delta_blob = Vec::with_capacity(9 + delta_cbor.len());
    delta_blob.push(ROSTER_DELTA_MAGIC);
    delta_blob.extend_from_slice(&prev_h.to_be_bytes());
    delta_blob.extend_from_slice(&delta_cbor);
    let est_full_len: usize = full_entries.iter().map(|(k, v)| k.len() + v.len() + 6).sum();
    if delta_blob.len().saturating_mul(2) < est_full_len {
        tx.execute(
            "INSERT OR REPLACE INTO historical_rosters (height, roster_cbor) VALUES (?1, ?2)",
            params![height as i64, delta_blob.as_slice()],
        )?;
        Ok(())
    } else {
        store_roster_checkpoint_tx(tx, height, full_entries)
    }
}

pub(super) fn roster_chain_touches_unprotected(
    conn: &Connection,
    mut h: u64,
    protected: &BTreeSet<u64>,
    already_materialized: &BTreeSet<u64>,
) -> bool {
    for _ in 0..MAX_ROSTER_DELTA_DEPTH {
        if already_materialized.contains(&h) {
            return false;
        }
        let Ok(Some(raw)) = conn
            .query_row(
                "SELECT roster_cbor FROM historical_rosters WHERE height = ?1",
                params![h as i64],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()
        else {
            return true;
        };
        if raw.len() >= 9 && raw[0] == ROSTER_DELTA_MAGIC {
            let base_h = u64::from_be_bytes(raw[1..9].try_into().unwrap());
            if already_materialized.contains(&base_h) {
                return false;
            }
            if !protected.contains(&base_h) {
                return true;
            }
            if base_h >= h {
                return true;
            }
            h = base_h;
        } else {
            return false;
        }
    }
    true
}

fn decode_raw_roster_entries(raw: &[u8]) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
    let val = decode_strict_cbor(raw).ok()?;
    let arr = val.as_array().ok()?;
    let mut out = Vec::with_capacity(arr.len());
    let mut seen_keys: BTreeSet<&[u8]> = BTreeSet::new();
    for item in arr {
        let pair = item.as_array_exact(2).ok()?;
        let k = pair[0].as_bytes().ok()?;
        let v = pair[1].as_bytes().ok()?;
        if !seen_keys.insert(k) {
            return None;
        }
        out.push((k.to_vec(), v.to_vec()));
    }
    Some(out)
}

/// Resolve the full sorted Tree 0 `(key_bytes, val_cbor)` entries at `height` from
/// `[0xFF || blob_hash]` content-addressed checkpoints and `[0xFE || base_h || delta]` chains (`#25`).
pub(crate) fn resolve_roster_entries(
    conn: &Connection,
    height: u64,
) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
    type RosterDelta = Vec<(Vec<u8>, Option<Vec<u8>>)>;
    let mut cur_h = height;
    let mut deltas: Vec<RosterDelta> = Vec::new();
    let base_entries = loop {
        if deltas.len() >= MAX_ROSTER_DELTA_DEPTH {
            return None;
        }
        let raw: Vec<u8> = conn
            .query_row(
                "SELECT roster_cbor FROM historical_rosters WHERE height = ?1",
                params![cur_h as i64],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()?;
        if raw.len() == 33 && raw[0] == ROSTER_PTR_MAGIC {
            let blob_raw: Vec<u8> = conn
                .query_row(
                    "SELECT roster_cbor FROM roster_blobs WHERE blob_hash = ?1",
                    params![&raw[1..33]],
                    |r| r.get(0),
                )
                .optional()
                .ok()
                .flatten()?;
            break decode_raw_roster_entries(&blob_raw)?;
        } else if raw.len() >= 9 && raw[0] == ROSTER_DELTA_MAGIC {
            let base_h = u64::from_be_bytes(raw[1..9].try_into().ok()?);
            if base_h >= cur_h {
                return None;
            }
            let val = decode_strict_cbor(&raw[9..]).ok()?;
            let arr = val.as_array().ok()?;
            let mut muts = Vec::with_capacity(arr.len());
            for item in arr {
                let pair = item.as_array_exact(2).ok()?;
                let k = pair[0].as_bytes().ok()?.to_vec();
                let v_opt = pair[1]
                    .as_opt(|x| Ok(x.as_bytes()?.to_vec()))
                    .ok()?;
                muts.push((k, v_opt));
            }
            deltas.push(muts);
            cur_h = base_h;
        } else {
            return None;
        }
    };

    if deltas.is_empty() {
        return Some(base_entries);
    }
    let mut map: BTreeMap<Vec<u8>, Vec<u8>> = base_entries.into_iter().collect();
    for muts in deltas.into_iter().rev() {
        for (k, v_opt) in muts {
            match v_opt {
                Some(v) => {
                    map.insert(k, v);
                }
                None => {
                    map.remove(&k);
                }
            }
        }
    }
    Some(map.into_iter().collect())
}

pub(super) fn compute_roster_root_at(conn: &Connection, height: u64) -> Option<Hash32> {
    let entries = resolve_roster_entries(conn, height)?;
    let mut jmt = JmtTree::new();
    for (k, v) in &entries {
        jmt.insert_raw(k, v);
    }
    Some(jmt.root())
}

pub(super) fn encode_roster_snapshot(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    encode_cbor(&CborValue::Array(
        entries
            .iter()
            .map(|(k, v)| CborValue::Array(vec![CborValue::bytes(k.clone()), CborValue::bytes(v.clone())]))
            .collect(),
    ))
}
