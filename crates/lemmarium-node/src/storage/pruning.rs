//! Hot-node vs archive-node SQLite retention policy and disk-budget pruning (`#25`, `SPEC-03 §3.1:100`).

use std::collections::BTreeSet;

use lemmarium_crypto::Hash32;
use lemmarium_protocol::cbor::{CanonicalCbor, decode_strict_cbor};
use lemmarium_protocol::state_leaves::{CaseLeaf, PREFIX_CASE};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use rusqlite::{OptionalExtension, TransactionBehavior, params};

use super::roster_history::{
    resolve_roster_entries, roster_chain_touches_unprotected, store_roster_checkpoint_tx,
};
use super::{ROSTER_DELTA_MAGIC, ROSTER_PTR_MAGIC, SqliteChainStore, StorageError};

impl SqliteChainStore {
    /// Configure hot-node vs archive-node SQLite retention policy (`#25`, `SPEC-03 §3.1:100`).
    ///
    /// Hot nodes (`!is_archive`) enforce `hot_cache_max_bytes` over evictable SQLite history
    /// (`blocks.body_cbor`, `tx_records`, `block_state_deltas`) and prune non-lookback
    /// `historical_rosters` / orphan `roster_blobs`, while ALWAYS preserving headers, 4 JMT trees,
    /// `active_stubs`, `open_goal_statements`, `archivable_items`, and protocol lookback windows.
    pub fn set_hot_storage_policy(
        &mut self,
        is_archive: bool,
        hot_cache_max_bytes: usize,
    ) -> Result<(), StorageError> {
        self.is_archive = is_archive;
        self.hot_cache_max_bytes = hot_cache_max_bytes;
        if !self.is_archive {
            self.prune_hot_storage_if_needed()?;
        }
        Ok(())
    }

    /// Total bytes currently occupied by evictable hot-node SQLite history
    /// (`blocks.body_cbor` where `has_body = 1`, `tx_records.record_cbor`, and `block_state_deltas`).
    pub fn evictable_hot_bytes(&self) -> Result<u64, StorageError> {
        let body_bytes: i64 = self.conn.query_row(
            "SELECT COALESCE(SUM(LENGTH(body_cbor)), 0) FROM blocks WHERE has_body = 1",
            [],
            |r| r.get(0),
        )?;
        let tx_rec_bytes: i64 = self.conn.query_row(
            "SELECT COALESCE(SUM(LENGTH(record_cbor)), 0) FROM tx_records",
            [],
            |r| r.get(0),
        )?;
        let delta_bytes: i64 = self.conn.query_row(
            "SELECT COALESCE(SUM(LENGTH(key_bytes) + COALESCE(LENGTH(val_cbor), 0)), 0) FROM block_state_deltas",
            [],
            |r| r.get(0),
        )?;
        Ok((body_bytes.max(0) as u64)
            .saturating_add(tx_rec_bytes.max(0) as u64)
            .saturating_add(delta_bytes.max(0) as u64))
    }

    /// Earliest positive block height whose full `body_cbor` is still retained locally (`has_body = 1`).
    pub fn earliest_block_body_height(&self) -> Option<u64> {
        self.conn
            .query_row(
                "SELECT MIN(height) FROM blocks WHERE height > 0 AND has_body = 1",
                [],
                |r| r.get::<_, Option<i64>>(0),
            )
            .ok()
            .flatten()
            .and_then(|h| u64::try_from(h).ok())
    }

    /// Enforce hot-node SQLite disk budget & prune non-lookback `historical_rosters` (`#25`).
    pub(crate) fn prune_hot_storage_if_needed(&mut self) -> Result<(), StorageError> {
        if self.is_archive {
            return Ok(());
        }
        let tip = self.latest_height();
        if tip == 0 {
            return Ok(());
        }

        // 1. Collect all heights whose Tree 0 roster snapshots MUST remain intact:
        //    height 0, recent lookback window (covering `tx_inclusion_window_blocks` & 30-block
        //    `StateSnapshot` lookback), active dispute `panel_height`s, and social-recovery `halt_block`s.
        let roster_lookback = self.base_params.tx_inclusion_window_blocks.max(30).saturating_add(2);
        let roster_min_keep = tip.saturating_sub(roster_lookback);
        let mut protected_rosters: BTreeSet<u64> = BTreeSet::new();
        protected_rosters.insert(0);
        for h in roster_min_keep..=tip {
            protected_rosters.insert(h);
        }
        for &hb in self.recoveries.keys() {
            protected_rosters.insert(hb);
        }
        for (_, raw_case) in self.scan_prefix(StateTreeId::Goals, &[PREFIX_CASE]) {
            if let Ok(cv) = decode_strict_cbor(&raw_case)
                && let Ok(case_leaf) = CaseLeaf::from_cbor(&cv)
                && matches!(
                    case_leaf.status,
                    CaseLeaf::STATUS_PENDING_PANEL | CaseLeaf::STATUS_IN_REVIEW
                )
                && case_leaf.panel_height > 0
            {
                protected_rosters.insert(case_leaf.panel_height);
            }
        }

        let existing_roster_rows: Vec<(u64, Vec<u8>)> = {
            let mut stmt = self.conn.prepare(
                "SELECT height, roster_cbor FROM historical_rosters ORDER BY height ASC",
            )?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, Vec<u8>>(1)?)))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        let to_delete_rosters: Vec<u64> = existing_roster_rows
            .iter()
            .filter_map(|(h, _)| (!protected_rosters.contains(h)).then_some(*h))
            .collect();

        // Materialize ONLY the minimal protected delta boundary rows whose base chain touches an
        // unprotected height being deleted (ascending order: once height `b` is scheduled to be
        // materialized into a full `[0xFF]` checkpoint in the same transaction, descendants `> b`
        // chaining through `b` stay compact deltas!).
        type RosterEntries = Vec<(Vec<u8>, Vec<u8>)>;
        let mut materialize: Vec<(u64, RosterEntries)> = Vec::new();
        let mut materialized_heights: BTreeSet<u64> = BTreeSet::new();
        if !to_delete_rosters.is_empty() {
            for (h, raw) in &existing_roster_rows {
                if protected_rosters.contains(h)
                    && raw.first() == Some(&ROSTER_DELTA_MAGIC)
                    && roster_chain_touches_unprotected(
                        &self.conn,
                        *h,
                        &protected_rosters,
                        &materialized_heights,
                    )
                    && let Some(entries) = resolve_roster_entries(&self.conn, *h)
                {
                    materialize.push((*h, entries));
                    materialized_heights.insert(*h);
                }
            }
        }

        let mut evictable = self.evictable_hot_bytes()?;
        let cap = self.hot_cache_max_bytes as u64;
        if to_delete_rosters.is_empty() && evictable <= cap {
            return Ok(());
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        if !to_delete_rosters.is_empty() {
            for (h, entries) in &materialize {
                store_roster_checkpoint_tx(&tx, *h, entries)?;
            }
            for h in &to_delete_rosters {
                tx.execute(
                    "DELETE FROM historical_rosters WHERE height = ?1",
                    params![*h as i64],
                )?;
            }
            // Garbage-collect `roster_blobs` no longer referenced by any surviving `[0xFF || hash]` row
            let mut live_hashes: BTreeSet<Hash32> = BTreeSet::new();
            {
                let mut stmt = tx.prepare("SELECT roster_cbor FROM historical_rosters")?;
                let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
                for row in rows {
                    let raw = row?;
                    if raw.len() == 33 && raw[0] == ROSTER_PTR_MAGIC {
                        let mut bh = [0u8; 32];
                        bh.copy_from_slice(&raw[1..33]);
                        live_hashes.insert(bh);
                    }
                }
            }
            let existing_blobs: Vec<Vec<u8>> = {
                let mut stmt = tx.prepare("SELECT blob_hash FROM roster_blobs")?;
                let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
                rows.collect::<Result<Vec<_>, _>>()?
            };
            for bh_raw in existing_blobs {
                let keep = bh_raw
                    .as_slice()
                    .try_into()
                    .ok()
                    .is_some_and(|h: Hash32| live_hashes.contains(&h));
                if !keep {
                    tx.execute(
                        "DELETE FROM roster_blobs WHERE blob_hash = ?1",
                        params![bh_raw.as_slice()],
                    )?;
                }
            }
        }

        // 2. Evict oldest positive block bodies, `tx_records`, and `block_state_deltas` (< tip)
        //    until evictable hot bytes <= `hot_cache_max_bytes` (preserving all headers, 4 JMT trees,
        //    `active_stubs`, `open_goal_statements`, `archivable_items`, and at least tip block!).
        if evictable > cap {
            let candidate_heights: Vec<u64> = {
                let mut stmt = tx.prepare(
                    "SELECT height FROM (
                        SELECT height FROM blocks WHERE height > 0 AND height < ?1 AND has_body = 1
                        UNION
                        SELECT DISTINCT included_height AS height FROM tx_records WHERE included_height > 0 AND included_height < ?1
                        UNION
                        SELECT DISTINCT height FROM block_state_deltas WHERE height > 0 AND height < ?1
                     ) ORDER BY height ASC",
                )?;
                let rows = stmt.query_map(params![tip as i64], |r| Ok(r.get::<_, i64>(0)? as u64))?;
                rows.collect::<Result<Vec<_>, _>>()?
            };
            for h in candidate_heights {
                if evictable <= cap {
                    break;
                }
                let freed_body: i64 = tx.query_row(
                    "SELECT COALESCE(LENGTH(body_cbor), 0) FROM blocks WHERE height = ?1 AND has_body = 1",
                    params![h as i64],
                    |r| r.get(0),
                ).optional()?.unwrap_or(0);
                let freed_tx: i64 = tx.query_row(
                    "SELECT COALESCE(SUM(LENGTH(record_cbor)), 0) FROM tx_records WHERE included_height = ?1",
                    params![h as i64],
                    |r| r.get(0),
                )?;
                let freed_delta: i64 = tx.query_row(
                    "SELECT COALESCE(SUM(LENGTH(key_bytes) + COALESCE(LENGTH(val_cbor), 0)), 0) FROM block_state_deltas WHERE height = ?1",
                    params![h as i64],
                    |r| r.get(0),
                )?;
                tx.execute(
                    "UPDATE blocks SET body_cbor = X'', has_body = 0 WHERE height = ?1",
                    params![h as i64],
                )?;
                tx.execute(
                    "DELETE FROM tx_records WHERE included_height = ?1",
                    params![h as i64],
                )?;
                tx.execute(
                    "DELETE FROM block_state_deltas WHERE height = ?1",
                    params![h as i64],
                )?;
                let freed = (freed_body.max(0) as u64)
                    .saturating_add(freed_tx.max(0) as u64)
                    .saturating_add(freed_delta.max(0) as u64);
                evictable = evictable.saturating_sub(freed);
            }
        }

        tx.commit()?;
        Ok(())
    }
}
