//! Read-only SQLite queries for blocks, state deltas, tx records/index, active stubs,
//! open goal statements, lock lookups, archivable items, and historical roster snapshots.

use std::collections::{BTreeMap, BTreeSet};

use lemmarium_crypto::Hash32;
use lemmarium_protocol::cbor::{CanonicalCbor, decode_strict_cbor};
use lemmarium_protocol::snapshot::RawKvLeaf;
use lemmarium_protocol::state_leaves::{
    CaseLeaf, CommitLeaf, GoalLeaf, Hash32Leaf, PREFIX_CASE, PREFIX_COMMIT, PREFIX_DA_CONFIRMED,
    PREFIX_DECL_LOCK, PREFIX_GOAL, PREFIX_MODULE_LOCK, PREFIX_PAYOUT_PLAN, PREFIX_ROUTE,
    PREFIX_STUB, PayoutPlanLeaf, RouteLeaf, StubLeaf, key_hash32, key_str,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{
    ArchivableItem, Block, BlockBody, BlockHeader, FinalityCert, RecoveryTuple,
    TAG_TX_PROOF_PATCH, TAG_TX_PROOF_SUBMIT, TxExecutionRecord,
};
use rusqlite::{OptionalExtension, params};

use crate::archive::decode_wire_zstd;

use super::{SqliteChainStore, StateLeafMutation, StorageError};

impl SqliteChainStore {
    pub fn get_block(&self, height: u64) -> Result<Option<Block>, StorageError> {
        if height == 0 {
            return Ok(None);
        }
        type BlockRow = (Vec<u8>, Option<Vec<u8>>, Vec<u8>, i64);
        let row: Option<BlockRow> = self
            .conn
            .query_row(
                "SELECT header_cbor, body_cbor, finality_cert_cbor, has_body FROM blocks WHERE height = ?1",
                params![height as i64],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((h_raw, b_raw_opt, fc_raw, has_body)) = row else {
            return Ok(None);
        };
        let Some(b_raw) = b_raw_opt else {
            return Ok(None);
        };
        if has_body == 0 || h_raw.is_empty() || b_raw.is_empty() || fc_raw.is_empty() {
            return Ok(None);
        }
        let header = BlockHeader::decode_canonical(&h_raw)
            .map_err(|e| StorageError::Protocol(e.to_string()))?;
        let body = BlockBody::decode_canonical(&b_raw)
            .map_err(|e| StorageError::Protocol(e.to_string()))?;
        let finality_cert = FinalityCert::decode_canonical(&fc_raw)
            .map_err(|e| StorageError::Protocol(e.to_string()))?;
        Ok(Some(Block {
            header,
            body,
            finality_cert,
        }))
    }

    /// Look up the deterministic `(chunk_start, chunk_end)` global `4 KiB` slot span for a committed
    /// `ArchivableList` entry (`rc17` Sector sealing alignment).
    pub fn get_archivable_chunk_span(
        &self,
        tx_cid: &Hash32,
        blob_index: u16,
    ) -> Option<(u64, u64)> {
        self.conn
            .query_row(
                "SELECT chunk_start, chunk_end FROM archivable_items
                 WHERE tx_cid = ?1 AND blob_index = ?2 ORDER BY seq_id ASC LIMIT 1",
                params![tx_cid.as_slice(), blob_index as i64],
                |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64)),
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn get_archivable_items_through(&self, height: u64) -> Result<Vec<ArchivableItem>, StorageError> {
        Ok(self
            .get_archivable_items_with_height_through(height)?
            .into_iter()
            .map(|(_, item)| item)
            .collect())
    }

    /// Return `(included_height, ArchivableItem)` pairs through `height` in exact canonical `seq_id` order
    /// (`SPEC-03 §4.1 rc17`: preserves `seal_grace_blocks` boundary alignment across checkpoint snapshots!).
    pub fn get_archivable_items_with_height_through(
        &self,
        height: u64,
    ) -> Result<Vec<(u64, ArchivableItem)>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT included_height, tx_cid, blob_index, content_role, raw_bytes, chunk_root
             FROM archivable_items WHERE included_height <= ?1 ORDER BY seq_id ASC",
        )?;
        let rows = stmt.query_map(params![height as i64], |r| {
            Ok((r.get::<_, i64>(0)? as u64, row_to_archivable_item(r, 1)?))
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn has_archivable_item(&self, tx_cid: &Hash32, blob_index: u16) -> Result<bool, StorageError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM archivable_items WHERE tx_cid = ?1 AND blob_index = ?2",
            params![tx_cid.as_slice(), blob_index as i64],
            |r| r.get(0),
        )?;
        Ok(count > 0)
    }

    pub fn get_archivable_items_for_tx(&self, tx_cid: &Hash32) -> Result<Vec<ArchivableItem>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT tx_cid, blob_index, content_role, raw_bytes, chunk_root
             FROM archivable_items WHERE tx_cid = ?1 ORDER BY blob_index ASC",
        )?;
        let rows = stmt.query_map(params![tx_cid.as_slice()], |r| row_to_archivable_item(r, 0))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Return `(included_height, TxExecutionRecord)` for `tx_cid` in O(1).
    pub fn get_tx_record_with_height(
        &self,
        tx_cid: &Hash32,
    ) -> Result<Option<(u64, TxExecutionRecord)>, StorageError> {
        let row: Option<(i64, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT included_height, record_cbor FROM tx_records WHERE tx_cid = ?1",
                params![tx_cid.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((h, bytes)) = row else {
            return Ok(None);
        };
        let rec = TxExecutionRecord::decode_canonical(&bytes)
            .map_err(|e| StorageError::Protocol(e.to_string()))?;
        Ok(Some((h as u64, rec)))
    }

    /// O(1) lookup of `(included_height, tx_kind)` for ANY committed transaction (ledger, dispute, or compile).
    pub fn get_tx_index(&self, tx_cid: &Hash32) -> Result<Option<(u64, u8)>, StorageError> {
        let row: Option<(i64, i64)> = self
            .conn
            .query_row(
                "SELECT included_height, tx_kind FROM tx_index WHERE tx_cid = ?1",
                params![tx_cid.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(row.map(|(h, k)| (h as u64, k as u8)))
    }

    /// Return all persisted `TxExecutionRecord`s included at `height`, ordered by `BlockBody.executed_tx_refs`.
    pub fn get_block_tx_records(
        &self,
        height: u64,
    ) -> Result<Vec<TxExecutionRecord>, StorageError> {
        let Some(blk) = self.get_block(height)? else {
            return Ok(Vec::new());
        };
        let mut out = Vec::with_capacity(blk.body.executed_tx_refs.len());
        for (cid, _) in &blk.body.executed_tx_refs {
            if let Some(rec) = self.get_tx_record(cid)? {
                out.push(rec);
            }
        }
        Ok(out)
    }

    /// Return all 4-tree state leaf mutations persisted at `height` (`SPEC-05 §3.4 detail="results"|"full"`).
    pub fn get_block_state_deltas(
        &self,
        height: u64,
    ) -> Result<Vec<StateLeafMutation>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT tree_id, key_bytes, val_cbor FROM block_state_deltas
             WHERE height = ?1 ORDER BY tree_id ASC, key_bytes ASC",
        )?;
        let rows = stmt.query_map(params![height as i64], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Option<Vec<u8>>>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (tid, k, v) = row?;
            let tree = match tid {
                0 => StateTreeId::Roster,
                1 => StateTreeId::Stubs,
                2 => StateTreeId::Goals,
                3 => StateTreeId::Gas,
                _ => continue,
            };
            out.push((tree, k, v));
        }
        Ok(out)
    }

    /// Fetch compressed active `Stub.lean` bytes for `tx_cid` (falling back to `tx_records`).
    pub fn get_active_stub_zstd(&self, tx_cid: &Hash32) -> Result<Option<Vec<u8>>, StorageError> {
        if let Some(z) = self
            .conn
            .query_row(
                "SELECT stub_lean_zstd FROM active_stubs WHERE tx_cid = ?1",
                params![tx_cid.as_slice()],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()?
        {
            return Ok(Some(z));
        }
        Ok(self
            .get_tx_record(tx_cid)?
            .and_then(|rec| rec.stub_lean_zstd))
    }

    /// Fetch decompressed UTF-8 `Stub.lean` bytes for `tx_cid`.
    pub fn get_active_stub_utf8(&self, tx_cid: &Hash32) -> Result<Option<Vec<u8>>, StorageError> {
        let Some(z) = self.get_active_stub_zstd(tx_cid)? else {
            return Ok(None);
        };
        let raw = decode_wire_zstd(&z, 65_536)
            .map_err(|e| StorageError::Protocol(format!("stub zstd decode failed: {e}")))?;
        Ok(Some(raw))
    }

    /// Fetch persisted `transitive_axioms` for an active stub `tx_cid` (reads optional
    /// `transitive_axioms_json` stored in `active_stubs`, serving as fallback when `tx_records` is pruned).
    pub fn get_active_stub_axioms(&self, tx_cid: &Hash32) -> Option<Vec<String>> {
        let json: String = self
            .conn
            .query_row(
                "SELECT transitive_axioms_json FROM active_stubs WHERE tx_cid = ?1",
                params![tx_cid.as_slice()],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()
            .ok()
            .flatten()
            .flatten()?;
        serde_json::from_str::<Vec<String>>(&json).ok()
    }

    /// Return all healthy active un-superseded `(tx_cid, stub_lean_utf8_bytes)` strictly ascending
    /// by `tx_cid` (`SPEC-05 §4.2 #2 StubBundle`, `R2D-03c`):
    /// - Includes healthy unpatched `0x01 PROOF_SUBMIT` roots (`is_healthy() && active_patch_cid_opt.is_none()`)
    /// - Includes healthy `0x03 PROOF_PATCH` stubs actively referenced by a healthy `0x01` root
    /// - Strictly excludes revoked/tainted/superseded roots (even though `active_stubs` retains
    ///   immutable `0x01` root rows for `0x03` patching) and superseded historical `0x03` patches!
    pub fn get_all_active_stubs_raw_sorted(&self) -> Result<Vec<(Hash32, Vec<u8>)>, StorageError> {
        let mut stubs: BTreeMap<Hash32, StubLeaf> = BTreeMap::new();
        let mut referenced_patches: BTreeSet<Hash32> = BTreeSet::new();
        for (k, v) in self.scan_prefix(StateTreeId::Stubs, &[PREFIX_STUB]) {
            if k.len() != 33 {
                continue;
            }
            let mut cid = [0u8; 32];
            cid.copy_from_slice(&k[1..33]);
            let cv = decode_strict_cbor(&v).map_err(|e| StorageError::Protocol(e.to_string()))?;
            let leaf = StubLeaf::from_cbor(&cv).map_err(|e| StorageError::Protocol(e.to_string()))?;
            if leaf.tx_kind == TAG_TX_PROOF_SUBMIT
                && leaf.is_healthy()
                && let Some(patch_cid) = leaf.active_patch_cid_opt
            {
                referenced_patches.insert(patch_cid);
            }
            stubs.insert(cid, leaf);
        }

        let mut out = Vec::new();
        for (cid, leaf) in &stubs {
            if !leaf.is_healthy() || leaf.active_patch_cid_opt.is_some() || leaf.stub_cid_opt.is_none() {
                continue;
            }
            let is_active_bundle_stub = match leaf.tx_kind {
                TAG_TX_PROOF_SUBMIT => true,
                TAG_TX_PROOF_PATCH => referenced_patches.contains(cid),
                _ => false,
            };
            if is_active_bundle_stub && let Some(raw) = self.get_active_stub_utf8(cid)? {
                out.push((*cid, raw));
            }
        }
        out.sort_by_key(|a| a.0);
        out.dedup_by(|a, b| a.0 == b.0);
        Ok(out)
    }

    /// Fetch persisted raw UTF-8 statement bytes for `goal_id` in O(1).
    pub fn get_goal_statement_raw(&self, goal_id: &str) -> Result<Option<Vec<u8>>, StorageError> {
        let row: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT statement_raw FROM open_goal_statements WHERE goal_id = ?1",
                params![goal_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(row)
    }

    /// Return all open (`OPEN | REOPENED | PENDING_SUPERSEDE`) `(goal_id, statement_raw)` sorted ascending
    /// by UTF-8 bytes (`SPEC-05 §4.2 #1 GoalBundle` & `SPEC-03 §4.1 StateSnapshot`).
    pub fn get_all_open_goal_statements_sorted(
        &self,
    ) -> Result<Vec<(String, Vec<u8>)>, StorageError> {
        let mut out = Vec::new();
        for (k, v) in self.scan_prefix(StateTreeId::Goals, &[PREFIX_GOAL]) {
            if k.len() <= 1 {
                continue;
            }
            if let Ok(cv) = decode_strict_cbor(&v)
                && let Ok(gl) = GoalLeaf::from_cbor(&cv)
                && matches!(
                    gl.status,
                    GoalLeaf::STATUS_OPEN
                        | GoalLeaf::STATUS_REOPENED
                        | GoalLeaf::STATUS_PENDING_SUPERSEDE
                )
            {
                let gid = String::from_utf8_lossy(&k[1..]).into_owned();
                if let Some(raw) = self.get_goal_statement_raw(&gid)?
                    && lemmarium_crypto::sha256(&raw) == gl.statement_cid
                {
                    out.push((gid, raw));
                }
            }
        }
        out.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        out.dedup_by(|a, b| a.0 == b.0);
        Ok(out)
    }

    /// O(1) lookup of `0x12 || module_name` lock -> `tx_cid`.
    pub fn resolve_module_lock(&self, module_name: &str) -> Option<Hash32> {
        let raw = self.get_leaf(StateTreeId::Stubs, &key_str(PREFIX_MODULE_LOCK, module_name))?;
        let cv = decode_strict_cbor(&raw).ok()?;
        Some(Hash32Leaf::from_cbor(&cv).ok()?.0)
    }

    /// O(1) lookup of `0x13 || decl_fqn` lock -> `tx_cid`.
    pub fn resolve_decl_lock(&self, decl_fqn: &str) -> Option<Hash32> {
        let raw = self.get_leaf(StateTreeId::Stubs, &key_str(PREFIX_DECL_LOCK, decl_fqn))?;
        let cv = decode_strict_cbor(&raw).ok()?;
        Some(Hash32Leaf::from_cbor(&cv).ok()?.0)
    }

    /// Lookup a single Goal (`0x21`) plus its statement, decomposition routes (`0x22`),
    /// active blind commits (`0x23`), blocking dispute cases (`0x24`), and payout plans (`0x25`).
    #[allow(clippy::type_complexity)]
    pub fn get_goal_details(
        &self,
        goal_id: &str,
    ) -> Result<
        Option<(
            GoalLeaf,
            Option<Vec<u8>>,
            Vec<(Hash32, RouteLeaf)>,
            Vec<(Hash32, CommitLeaf)>,
            Vec<(Hash32, CaseLeaf)>,
            Vec<(Hash32, PayoutPlanLeaf)>,
        )>,
        StorageError,
    > {
        let Some(raw) = self.get_leaf(StateTreeId::Goals, &key_str(PREFIX_GOAL, goal_id)) else {
            return Ok(None);
        };
        let cv = decode_strict_cbor(&raw).map_err(|e| StorageError::Protocol(e.to_string()))?;
        let goal_leaf = GoalLeaf::from_cbor(&cv).map_err(|e| StorageError::Protocol(e.to_string()))?;
        let stmt = self.get_goal_statement_raw(goal_id)?;

        let mut routes = Vec::new();
        for (k, v) in self.scan_prefix(StateTreeId::Goals, &[PREFIX_ROUTE]) {
            if k.len() == 33
                && let Ok(cv) = decode_strict_cbor(&v)
                && let Ok(r) = RouteLeaf::from_cbor(&cv)
                && r.parent_id == goal_id
            {
                let mut rid = [0u8; 32];
                rid.copy_from_slice(&k[1..33]);
                routes.push((rid, r));
            }
        }
        let mut commits = Vec::new();
        for (k, v) in self.scan_prefix(StateTreeId::Goals, &[PREFIX_COMMIT]) {
            if k.len() == 33
                && let Ok(cv) = decode_strict_cbor(&v)
                && let Ok(c) = CommitLeaf::from_cbor(&cv)
                && c.goal_id == goal_id
            {
                let mut cid = [0u8; 32];
                cid.copy_from_slice(&k[1..33]);
                commits.push((cid, c));
            }
        }
        let mut cases = Vec::new();
        for cid in &goal_leaf.blocking_case_ids_sorted {
            if let Some(v) = self.get_leaf(StateTreeId::Goals, &key_hash32(PREFIX_CASE, cid))
                && let Ok(cv) = decode_strict_cbor(&v)
                && let Ok(c) = CaseLeaf::from_cbor(&cv)
            {
                cases.push((*cid, c));
            }
        }
        let mut payouts = Vec::new();
        for (k, v) in self.scan_prefix(StateTreeId::Goals, &[PREFIX_PAYOUT_PLAN]) {
            if k.len() == 33
                && let Ok(cv) = decode_strict_cbor(&v)
                && let Ok(p) = PayoutPlanLeaf::from_cbor(&cv)
                && p.goal_id == goal_id
            {
                let mut pid = [0u8; 32];
                pid.copy_from_slice(&k[1..33]);
                payouts.push((pid, p));
            }
        }
        Ok(Some((goal_leaf, stmt, routes, commits, cases, payouts)))
    }

    /// Return the single `ArchivableItem` matching `(tx_cid, blob_index)` if committed in `ArchivableList`.
    pub fn get_archivable_item_by_key(
        &self,
        tx_cid: &Hash32,
        blob_index: u16,
    ) -> Result<Option<ArchivableItem>, StorageError> {
        let item = self
            .conn
            .query_row(
                "SELECT tx_cid, blob_index, content_role, raw_bytes, chunk_root
                 FROM archivable_items WHERE tx_cid = ?1 AND blob_index = ?2 ORDER BY seq_id ASC LIMIT 1",
                params![tx_cid.as_slice(), blob_index as i64],
                |r| row_to_archivable_item(r, 0),
            )
            .optional()?;
        Ok(item)
    }

    /// Fetch raw `(cert_hash, record_cbor)` directly from `tx_records` without decoding CBOR (`R2D-05`).
    pub fn get_tx_record_raw_cbor(
        &self,
        tx_cid: &Hash32,
    ) -> Result<Option<(Hash32, Vec<u8>)>, StorageError> {
        let row: Option<(Vec<u8>, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT cert_hash, record_cbor FROM tx_records WHERE tx_cid = ?1",
                params![tx_cid.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((ch_bytes, raw)) = row else {
            return Ok(None);
        };
        let Ok(ch) = ch_bytes.try_into() else {
            return Ok(None);
        };
        Ok(Some((ch, raw)))
    }

    pub fn get_tx_record(&self, tx_cid: &Hash32) -> Result<Option<TxExecutionRecord>, StorageError> {
        let raw: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT record_cbor FROM tx_records WHERE tx_cid = ?1",
                params![tx_cid.as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        let Some(bytes) = raw else {
            return Ok(None);
        };
        let rec = TxExecutionRecord::decode_canonical(&bytes)
            .map_err(|e| StorageError::Protocol(e.to_string()))?;
        Ok(Some(rec))
    }

    /// Persistent `manifest_hash` lookup across witness restarts (`SPEC-01 §3.4`).
    pub fn get_tx_manifest_hash(&self, tx_cid: &Hash32) -> Option<Hash32> {
        self.get_tx_record(tx_cid)
            .ok()
            .flatten()
            .map(|rec| rec.tx_header.manifest_hash())
    }

    /// Return confirmed `0x11` stub `tx_cid`s that still lack `0x14` DA confirmation (bounded to `limit`).
    pub fn get_unconfirmed_da_tx_cids(&self, limit: usize) -> Vec<Hash32> {
        let mut out = Vec::new();
        for (k, _) in self.scan_prefix(StateTreeId::Stubs, &[PREFIX_STUB]) {
            if k.len() != 33 {
                continue;
            }
            let mut cid = [0u8; 32];
            cid.copy_from_slice(&k[1..33]);
            let da_key = key_hash32(PREFIX_DA_CONFIRMED, &cid);
            if self.get_leaf(StateTreeId::Stubs, &da_key).is_none()
                && self.has_archivable_item(&cid, 0).unwrap_or(false)
            {
                out.push(cid);
                if out.len() >= limit {
                    break;
                }
            }
        }
        out
    }

    pub fn get_header_and_cert(
        &self,
        height: u64,
    ) -> Result<Option<(BlockHeader, FinalityCert)>, StorageError> {
        if height == 0 {
            return Ok(None);
        }
        let row: Option<(Vec<u8>, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT header_cbor, finality_cert_cbor FROM blocks WHERE height = ?1",
                params![height as i64],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((h_raw, fc_raw)) = row else {
            return Ok(None);
        };
        if h_raw.is_empty() || fc_raw.is_empty() {
            return Ok(None);
        }
        let hdr = BlockHeader::decode_canonical(&h_raw)
            .map_err(|e| StorageError::Protocol(e.to_string()))?;
        let fc = FinalityCert::decode_canonical(&fc_raw)
            .map_err(|e| StorageError::Protocol(e.to_string()))?;
        Ok(Some((hdr, fc)))
    }

    pub fn get_raw_tree0_snapshot(
        &self,
        height: u64,
    ) -> Result<Option<Vec<RawKvLeaf>>, StorageError> {
        let raw: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT roster_cbor FROM historical_rosters WHERE height = ?1",
                params![height as i64],
                |r| r.get(0),
            )
            .optional()?;
        let Some(bytes) = raw else {
            return Ok(None);
        };
        let val = decode_strict_cbor(&bytes).map_err(|e| StorageError::Protocol(e.to_string()))?;
        let arr = val
            .as_array()
            .map_err(|e| StorageError::Protocol(e.to_string()))?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let pair = item
                .as_array_exact(2)
                .map_err(|e| StorageError::Protocol(e.to_string()))?;
            let k = pair[0]
                .as_bytes()
                .map_err(|e| StorageError::Protocol(e.to_string()))?
                .to_vec();
            let v = pair[1]
                .as_bytes()
                .map_err(|e| StorageError::Protocol(e.to_string()))?
                .to_vec();
            out.push((k, v));
        }
        Ok(Some(out))
    }

    pub fn get_all_tree_leaves(&self, tree: StateTreeId) -> Result<Vec<RawKvLeaf>, StorageError> {
        Ok(self.scan_prefix(tree, &[]))
    }

    pub fn get_recoveries_sorted(&self) -> Vec<RecoveryTuple> {
        self.recoveries.values().cloned().collect()
    }

    /// Returns `true` if the `meta` table records durable ignition (`"1"`) for `chain_ctx_hash` (`R2A-10`).
    pub fn is_ignition_persisted(&self, chain_ctx_hash: &Hash32) -> bool {
        let key = format!("ignited_{}", hex::encode(chain_ctx_hash));
        self.conn
            .query_row("SELECT v FROM meta WHERE k = ?1", params![key], |r| {
                Ok(match r.get_ref(0)? {
                    rusqlite::types::ValueRef::Blob(b) => b == b"1",
                    rusqlite::types::ValueRef::Text(t) => t == b"1",
                    _ => false,
                })
            })
            .optional()
            .ok()
            .flatten()
            .unwrap_or(false)
    }

    /// Durably persist ignition completion (`"1"`) for `chain_ctx_hash` in `meta` (`R2A-10`).
    pub fn persist_ignition(&self, chain_ctx_hash: &Hash32) -> Result<(), StorageError> {
        let key = format!("ignited_{}", hex::encode(chain_ctx_hash));
        self.conn.execute(
            "INSERT OR REPLACE INTO meta (k, v) VALUES (?1, ?2)",
            params![key, b"1".as_slice()],
        )?;
        Ok(())
    }
}

pub(super) fn row_to_archivable_item(
    r: &rusqlite::Row<'_>,
    offset: usize,
) -> rusqlite::Result<ArchivableItem> {
    let cid: Vec<u8> = r.get(offset)?;
    let blob_index: i64 = r.get(offset + 1)?;
    let content_role: i64 = r.get(offset + 2)?;
    let raw_bytes: i64 = r.get(offset + 3)?;
    let chunk_root: Vec<u8> = r.get(offset + 4)?;
    Ok(ArchivableItem {
        tx_cid: cid.try_into().unwrap_or([0u8; 32]),
        blob_index: blob_index as u16,
        content_role: content_role as u8,
        raw_bytes: raw_bytes as u32,
        chunk_root: chunk_root.try_into().unwrap_or([0u8; 32]),
    })
}
