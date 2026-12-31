//! `StateView` and `BlockHistoryView` trait implementations for `SqliteChainStore`.

use std::collections::BTreeMap;

use lemmarium_crypto::{Hash32, NodeId};
use lemmarium_protocol::cbor::{CanonicalCbor, decode_strict_cbor};
use lemmarium_protocol::executor::{BlockHistoryView, HistoricalBlockMeta};
use lemmarium_protocol::params::ProtocolParams;
use lemmarium_protocol::state_leaves::{
    LipStateLeaf, PREFIX_LIP_STATE, PREFIX_ROSTER_NODE, RosterNodeLeaf,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{ArchivableItem, Network, RecoveryTuple};
use rusqlite::{OptionalExtension, params};

use super::SqliteChainStore;
use super::integrity::active_chain_hash_from;
use super::queries;
use super::roster_history::resolve_roster_entries;

impl StateView for SqliteChainStore {
    fn get_leaf(&self, tree: StateTreeId, key_bytes: &[u8]) -> Option<Vec<u8>> {
        self.conn
            .query_row(
                "SELECT val_cbor FROM state_leaves WHERE tree_id = ?1 AND key_bytes = ?2",
                params![tree as i64, key_bytes],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()
    }

    fn scan_prefix(&self, tree: StateTreeId, prefix: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut stmt = if prefix.is_empty() {
            self.conn
                .prepare(
                    "SELECT key_bytes, val_cbor FROM state_leaves WHERE tree_id = ?1 ORDER BY key_bytes ASC",
                )
                .unwrap()
        } else {
            self.conn
                .prepare(
                    "SELECT key_bytes, val_cbor FROM state_leaves WHERE tree_id = ?1 AND substr(key_bytes, 1, ?2) = ?3 ORDER BY key_bytes ASC",
                )
                .unwrap()
        };
        if prefix.is_empty() {
            stmt.query_map(params![tree as i64], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .filter_map(Result::ok)
                .collect()
        } else {
            stmt.query_map(params![tree as i64, prefix.len() as i64, prefix], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap()
            .filter_map(Result::ok)
            .collect()
        }
    }

    fn compute_updated_root(
        &self,
        tree: StateTreeId,
        mutations: &[(&[u8], Option<&[u8]>)],
    ) -> Option<Hash32> {
        Some(self.jmt_trees[tree as usize].preview_root_with_mutations(mutations))
    }
}

impl BlockHistoryView for SqliteChainStore {
    fn network(&self) -> Network {
        self.network
    }

    fn genesis_hash(&self) -> Hash32 {
        self.genesis_hash
    }

    fn active_chain_hash(&self, height: u64) -> Hash32 {
        active_chain_hash_from(&self.genesis_hash, &self.recoveries, height)
    }

    fn block_meta(&self, height: u64) -> Option<HistoricalBlockMeta> {
        type MetaRow = (Vec<u8>, i64, Vec<u8>, i64, i64, i64);
        let row: Option<MetaRow> = self
            .conn
            .query_row(
                "SELECT header_hash, timestamp_utc, next_block_seed, next_base_rate, next_ema_base_rate, next_transfer_fee_lemma
                 FROM blocks WHERE height = ?1",
                params![height as i64],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()
            .ok()
            .flatten();
        let (hh, ts, seed, br, ema, tf) = row?;
        Some(HistoricalBlockMeta {
            header_hash: hh.try_into().ok()?,
            timestamp_utc: ts as u64,
            next_block_seed: seed.try_into().ok()?,
            next_base_rate: br as u64,
            next_ema_base_rate: ema as u64,
            next_transfer_fee_lemma: tf as u64,
        })
    }

    fn roster_at(&self, height: u64) -> Option<BTreeMap<NodeId, RosterNodeLeaf>> {
        let entries = resolve_roster_entries(&self.conn, height)?;
        let mut map = BTreeMap::new();
        for (k, v) in entries {
            if k.len() == 33 && k[0] == PREFIX_ROSTER_NODE {
                let mut nid = [0u8; 32];
                nid.copy_from_slice(&k[1..33]);
                let leaf_val = decode_strict_cbor(&v).ok()?;
                let leaf = RosterNodeLeaf::from_cbor(&leaf_val).ok()?;
                map.insert(nid, leaf);
            }
        }
        Some(map)
    }

    fn archivable_list_len(&self, height: u64) -> u64 {
        self.conn
            .query_row(
                "SELECT COUNT(*) FROM archivable_items WHERE included_height <= ?1",
                params![height as i64],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0) as u64
    }

    fn archivable_item_at(&self, height: u64, index: u64) -> Option<ArchivableItem> {
        self.conn
            .query_row(
                "SELECT tx_cid, blob_index, content_role, raw_bytes, chunk_root
                 FROM archivable_items WHERE included_height <= ?1
                 ORDER BY seq_id ASC LIMIT 1 OFFSET ?2",
                params![height as i64, index as i64],
                |r| queries::row_to_archivable_item(r, 0),
            )
            .optional()
            .ok()
            .flatten()
    }

    fn archivable_total_chunks(&self, height: u64) -> u64 {
        self.conn
            .query_row(
                "SELECT COALESCE(MAX(chunk_end), 0) FROM archivable_items WHERE included_height <= ?1",
                params![height as i64],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0) as u64
    }

    fn archivable_item_by_global_chunk(
        &self,
        height: u64,
        global_chunk_idx: u64,
    ) -> Option<(ArchivableItem, u32)> {
        let (item, c_start) = self
            .conn
            .query_row(
                "SELECT tx_cid, blob_index, content_role, raw_bytes, chunk_root, chunk_start
                 FROM archivable_items
                 WHERE included_height <= ?1 AND chunk_end > ?2
                 ORDER BY seq_id ASC LIMIT 1",
                params![height as i64, global_chunk_idx as i64],
                |r| Ok((queries::row_to_archivable_item(r, 0)?, r.get::<_, i64>(5)?)),
            )
            .optional()
            .ok()
            .flatten()?;
        let local_chunk = global_chunk_idx.checked_sub(c_start as u64)? as u32;
        Some((item, local_chunk))
    }

    fn recovery_for_block(&self, height: u64) -> Option<&RecoveryTuple> {
        if height == 0 {
            return None;
        }
        self.recoveries.get(&(height - 1))
    }

    fn params_at(&self, height: u64) -> ProtocolParams {
        let mut p = self.base_params.clone();
        let latest_h = self.latest_height();
        let eff_h = height.min(latest_h);
        let mut stmt = self
            .conn
            .prepare("SELECT lip_id FROM active_lips_history WHERE height = ?1 ORDER BY lip_id ASC")
            .unwrap();
        let ids: Vec<u32> = stmt
            .query_map(params![eff_h as i64], |r| Ok(r.get::<_, i64>(0)? as u32))
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        for id in ids {
            if let Some(ov) = self.lips.known.get(&id) {
                ov.apply_to(&mut p);
            }
        }
        // When querying uncommitted `h_next = latest_h + 1` at an exact epoch boundary, also
        // project any `STATUS_LOCKED_IN` Track-2 LIP activating at `epoch_h = height / blocks_per_epoch`
        // so BFT/pool checks at `h_next` match `apply_block` Phase 1 (`P3D-17`).
        if height > latest_h
            && height == latest_h.saturating_add(1)
            && p.blocks_per_epoch > 0
            && height.is_multiple_of(p.blocks_per_epoch)
        {
            let epoch_h = height / p.blocks_per_epoch;
            let mut activating: Vec<u32> = Vec::new();
            for (k, raw) in self.scan_prefix(StateTreeId::Roster, &[PREFIX_LIP_STATE]) {
                if k.len() == 5
                    && let Ok(cv) = decode_strict_cbor(&raw)
                    && let Ok(lip) = LipStateLeaf::from_cbor(&cv)
                    && lip.status == LipStateLeaf::STATUS_LOCKED_IN
                    && lip.activate_at_epoch == epoch_h
                {
                    activating.push(u32::from_be_bytes(k[1..5].try_into().unwrap()));
                }
            }
            activating.sort_unstable();
            for id in activating {
                if let Some(ov) = self.lips.known.get(&id) {
                    ov.apply_to(&mut p);
                }
            }
        }
        p
    }

    fn active_foundations_at(&self, _height: u64) -> Vec<String> {
        vec![self.initial_foundation.clone()]
    }
}
