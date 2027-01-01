//! Atomic SQLite block commits, WAL cleanup, recovery registration, and verified checkpoint
//! snapshot import (`SPEC-03 §3.2 & §4.1`).

use std::collections::{BTreeMap, BTreeSet};

use lemmarium_crypto::{Hash32, NodeId, validate_seed_pubkey};
use lemmarium_protocol::bundles::StubBundlePayload;
use lemmarium_protocol::cbor::{CanonicalCbor, decode_strict_cbor};
use lemmarium_protocol::executor::{BlockApplyResult, BlockHistoryView};
use lemmarium_protocol::merkle::JmtTree;
use lemmarium_protocol::snapshot::{
    SnapshotAnchorHeader, StateSnapshotManifest, StateSnapshotPayload,
};
use lemmarium_protocol::state_leaves::{
    LipStateLeaf, PREFIX_LIP_STATE, PREFIX_REVOKED, PREFIX_ROSTER_NODE, PREFIX_STUB, PREFIX_UNBOND,
    RosterNodeLeaf, StubLeaf, UnbondLeaf, key_hash32,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{
    Block, CommitteeOutcome, RecoveryTuple, TAG_TX_PROOF_SUBMIT, TxExecutionRecord, TxPayloadHead,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::archive::{
    STUB_ZSTD_LEVEL, archivable_chunk_count, decode_wire_zstd, encode_wire_zstd_with_level,
};
use crate::wal::{ConsensusWal, WalError};

use super::{
    SqliteChainStore, StorageError, store_roster_checkpoint_tx,
    store_roster_delta_or_checkpoint_tx,
};

/// Outcome of a two-step `SPEC-03 §3.2` block commit: SQLite commit has ALREADY succeeded
/// whenever `Ok(CommitBlockOutcome)` is returned, while any post-commit WAL truncation failure
/// is reported separately in `wal_cleanup_err` so callers never mistake WAL cleanup failure for
/// an uncommitted block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitBlockOutcome {
    pub committed_height: u64,
    pub wal_cleanup_err: Option<WalError>,
}

impl SqliteChainStore {
    pub fn register_recovery(&mut self, recovery: RecoveryTuple) -> Result<(), StorageError> {
        if self.in_batch_tx {
            return Err(StorageError::Protocol(
                "cannot register recovery while block batch transaction is open".into(),
            ));
        }
        if recovery.version != 1 {
            return Err(StorageError::Protocol(format!(
                "invalid recovery version: expected 1, got {}",
                recovery.version
            )));
        }
        if recovery.network != self.network {
            return Err(StorageError::Protocol(format!(
                "recovery network mismatch: expected {:?}, got {:?}",
                self.network, recovery.network
            )));
        }
        if recovery.halt_block > i64::MAX as u64 {
            return Err(StorageError::Protocol(
                "recovery halt_block exceeds i64::MAX".into(),
            ));
        }

        let min_seeds = 4usize;
        if recovery.recovery_seeds.len() < min_seeds {
            return Err(StorageError::Protocol(format!(
                "recovery_seeds count {} below minimum {min_seeds} for {:?}",
                recovery.recovery_seeds.len(),
                self.network
            )));
        }
        let mut prev_nid: Option<NodeId> = None;
        let mut seen_seed_pks = BTreeSet::new();
        for s in &recovery.recovery_seeds {
            s.auth_pubkey.validate_shape().map_err(|_| {
                StorageError::Protocol("recovery seed has invalid auth_pubkey shape".into())
            })?;
            if !self
                .base_params
                .enabled_sig_algs
                .contains(&s.auth_pubkey.alg_id)
            {
                return Err(StorageError::Protocol(
                    "recovery seed uses disabled auth sig_alg".into(),
                ));
            }
            validate_seed_pubkey(&s.seed_pubkey, &self.base_params.enabled_seed_algs).map_err(
                |_| StorageError::Protocol("recovery seed has invalid seed_pubkey".into()),
            )?;
            let nid = s.node_id();
            if let Some(prev) = prev_nid
                && prev >= nid
            {
                return Err(StorageError::Protocol(
                    "recovery_seeds must be strictly ascending with unique node_id".into(),
                ));
            }
            prev_nid = Some(nid);
            if !seen_seed_pks.insert(s.seed_pubkey.clone()) {
                return Err(StorageError::Protocol(
                    "duplicate seed_pubkey in recovery_seeds".into(),
                ));
            }
        }

        if let Some(existing) = self.recoveries.get(&recovery.halt_block) {
            if existing == &recovery {
                return Ok(());
            }
            return Err(StorageError::Protocol(format!(
                "conflicting recovery already registered at halt_block {}",
                recovery.halt_block
            )));
        }

        // Forbid retroactive insertion into already-committed history and enforce strict monotonicity
        let tip = self.latest_height();
        if recovery.halt_block < tip {
            return Err(StorageError::Protocol(format!(
                "cannot register recovery retroactively below latest_height: halt_block={} < latest_height={tip}",
                recovery.halt_block
            )));
        }
        if let Some((&last_hb, _)) = self.recoveries.last_key_value()
            && last_hb > recovery.halt_block
        {
            return Err(StorageError::Protocol(format!(
                "non-monotonic recovery halt_block {} < existing recovery halt_block {last_hb}",
                recovery.halt_block
            )));
        }

        // Verify halt_block exists in `blocks` and matches `halt_block_hash`
        let halt_meta = self.block_meta(recovery.halt_block).ok_or_else(|| {
            StorageError::Protocol(format!(
                "recovery halt_block {} does not exist in blocks (latest_height={tip})",
                recovery.halt_block
            ))
        })?;
        if recovery.halt_block_hash != halt_meta.header_hash {
            return Err(StorageError::Protocol(format!(
                "recovery halt_block_hash mismatch at height {}",
                recovery.halt_block
            )));
        }

        // Verify strict `prev_chain_hash` linkage from genesis_hash -> prior recovery_hash()
        let expected_prev_ctx = self
            .recoveries
            .range(..recovery.halt_block)
            .next_back()
            .map(|(_, prev)| prev.recovery_hash())
            .unwrap_or(self.genesis_hash);
        if recovery.prev_chain_hash != expected_prev_ctx {
            return Err(StorageError::Protocol(
                "recovery prev_chain_hash does not match expected prior chain context".into(),
            ));
        }

        // Validate recovery_seeds against State[halt_block] when halt_block == tip (`SPEC-01:396`)
        if recovery.halt_block == tip {
            for s in &recovery.recovery_seeds {
                let nid = s.node_id();
                if self
                    .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_REVOKED, &nid))
                    .is_some()
                {
                    return Err(StorageError::Protocol(
                        "slash-banned (0x03) node cannot appear in recovery_seeds".into(),
                    ));
                }
                if let Some(raw_roster) =
                    self.get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_ROSTER_NODE, &nid))
                {
                    let cv = decode_strict_cbor(&raw_roster).map_err(|e| {
                        StorageError::Protocol(format!(
                            "CORRUPT_DB_INTEGRITY: invalid 0x01 roster leaf: {e}"
                        ))
                    })?;
                    let leaf = RosterNodeLeaf::from_cbor(&cv).map_err(|e| {
                        StorageError::Protocol(format!(
                            "CORRUPT_DB_INTEGRITY: invalid 0x01 roster leaf: {e}"
                        ))
                    })?;
                    if leaf.reward_wallet != s.reward_wallet {
                        return Err(StorageError::Protocol(
                            "recovery seed reward_wallet mismatch with active 0x01 roster leaf"
                                .into(),
                        ));
                    }
                }
                if let Some(raw_ub) =
                    self.get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_UNBOND, &nid))
                {
                    let cv = decode_strict_cbor(&raw_ub).map_err(|e| {
                        StorageError::Protocol(format!(
                            "CORRUPT_DB_INTEGRITY: invalid 0x02 unbonding leaf: {e}"
                        ))
                    })?;
                    let ub = UnbondLeaf::from_cbor(&cv).map_err(|e| {
                        StorageError::Protocol(format!(
                            "CORRUPT_DB_INTEGRITY: invalid 0x02 unbonding leaf: {e}"
                        ))
                    })?;
                    if ub.reward_wallet != s.reward_wallet {
                        return Err(StorageError::Protocol(
                            "returning recovery seed reward_wallet mismatch with 0x02 unbonding leaf"
                                .into(),
                        ));
                    }
                }
            }
        }

        let raw = recovery.encode_canonical();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO recoveries (halt_block, recovery_cbor) VALUES (?1, ?2)",
            params![recovery.halt_block as i64, raw.as_slice()],
        )?;
        tx.commit()?;
        self.recoveries.insert(recovery.halt_block, recovery);
        Ok(())
    }

    fn write_block_rows(
        tx: &Connection,
        block: &Block,
        records: &BTreeMap<Hash32, TxExecutionRecord>,
        apply_res: &BlockApplyResult,
        active_ctx: Hash32,
    ) -> Result<(), StorageError> {
        let h = block.header.block_height;
        let header_hash = block.header.header_hash();
        let header_cbor = block.header.encode_canonical();
        let body_cbor = block.body.encode_canonical();
        let fc_cbor = block.finality_cert.encode_canonical();

        // 1. Apply 4-tree state delta & record per-block `block_state_deltas` (`SPEC-05 §3.4`)
        for ((tree, key), val_opt) in &apply_res.delta.mutations {
            match val_opt {
                Some(v) => {
                    tx.execute(
                        "INSERT OR REPLACE INTO state_leaves (tree_id, key_bytes, val_cbor) VALUES (?1, ?2, ?3)",
                        params![*tree as i64, key.as_slice(), v.as_slice()],
                    )?;
                    tx.execute(
                        "INSERT OR REPLACE INTO block_state_deltas (height, tree_id, key_bytes, val_cbor) VALUES (?1, ?2, ?3, ?4)",
                        params![h as i64, *tree as i64, key.as_slice(), v.as_slice()],
                    )?;
                    // R2D-03c: ALWAYS retain immutable `0x01 PROOF_SUBMIT` root stubs in `active_stubs`
                    // even if revoked or superseded by `active_patch_cid_opt`, so `0x03 PROOF_PATCH`
                    // and chained patches can ALWAYS load the root `Stub.lean` even if `tx_records`
                    // is pruned (`get_all_active_stubs_raw_sorted` filters strictly on Tree 1 health!).
                    // Only prune non-root (`0x03`) stubs if permanently revoked.
                    if *tree == StateTreeId::Stubs
                        && key.len() == 33
                        && key[0] == PREFIX_STUB
                        && let Ok(cv) = decode_strict_cbor(v)
                        && let Ok(leaf) = StubLeaf::from_cbor(&cv)
                        && leaf.tx_kind != TAG_TX_PROOF_SUBMIT
                        && leaf.status == StubLeaf::STATUS_REVOKED_UNSOUND
                    {
                        tx.execute(
                            "DELETE FROM active_stubs WHERE tx_cid = ?1",
                            params![&key[1..33]],
                        )?;
                    }
                }
                None => {
                    tx.execute(
                        "DELETE FROM state_leaves WHERE tree_id = ?1 AND key_bytes = ?2",
                        params![*tree as i64, key.as_slice()],
                    )?;
                    tx.execute(
                        "INSERT OR REPLACE INTO block_state_deltas (height, tree_id, key_bytes, val_cbor) VALUES (?1, ?2, ?3, NULL)",
                        params![h as i64, *tree as i64, key.as_slice()],
                    )?;
                }
            }
        }

        // 2. Write block header, body, finality cert & derived caches
        tx.execute(
            "INSERT INTO blocks (
                height, header_hash, header_cbor, body_cbor, finality_cert_cbor,
                timestamp_utc, next_block_seed, next_base_rate, next_ema_base_rate,
                next_transfer_fee_lemma, active_chain_hash, has_body
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 1)",
            params![
                h as i64,
                header_hash.as_slice(),
                header_cbor.as_slice(),
                body_cbor.as_slice(),
                fc_cbor.as_slice(),
                block.header.timestamp_utc as i64,
                block.header.next_block_seed.as_slice(),
                block.header.next_base_rate as i64,
                block.header.next_ema_base_rate as i64,
                block.header.next_transfer_fee_lemma as i64,
                active_ctx.as_slice(),
            ],
        )?;

        // 3. Snapshot post-block Tree 0 (`0x01..0x04, 0x06, 0x07`) via deduplicated checkpoints &
        //    compact per-height deltas (`#25`) + active LIPs[h] for historical lookups & snapshots!
        let tree0_mutations: Vec<(Vec<u8>, Option<Vec<u8>>)> = apply_res
            .delta
            .mutations
            .iter()
            .filter(|((tree, _), _)| *tree == StateTreeId::Roster)
            .map(|((_, key), val_opt)| (key.clone(), val_opt.clone()))
            .collect();
        let roster_entries: Vec<(Vec<u8>, Vec<u8>)> = {
            let mut stmt = tx.prepare(
                "SELECT key_bytes, val_cbor FROM state_leaves WHERE tree_id = 0 ORDER BY key_bytes ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        store_roster_delta_or_checkpoint_tx(&tx, h, &tree0_mutations, &roster_entries)?;

        let active_lips: Vec<u32> = {
            let mut stmt = tx.prepare(
                "SELECT key_bytes, val_cbor FROM state_leaves WHERE tree_id = 0 AND substr(key_bytes, 1, 1) = ?1 ORDER BY key_bytes ASC",
            )?;
            let rows = stmt.query_map(params![&[PREFIX_LIP_STATE][..]], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?;
            let mut ids = Vec::new();
            for row in rows {
                let (k, raw) = row?;
                if k.len() == 5
                    && let Ok(v) = decode_strict_cbor(&raw)
                    && let Ok(lip) = LipStateLeaf::from_cbor(&v)
                    && lip.status == LipStateLeaf::STATUS_ACTIVE
                {
                    ids.push(u32::from_be_bytes(k[1..5].try_into().unwrap()));
                }
            }
            ids
        };
        for lid in active_lips {
            tx.execute(
                "INSERT INTO active_lips_history (height, lip_id) VALUES (?1, ?2)",
                params![h as i64, lid as i64],
            )?;
        }

        // 4. Persist TxExecutionRecords, O(1) `tx_index`, active `Stub.lean`, and open goal statements (`SPEC-05 §4.1`)
        for hdr in &block.body.ledger_txs {
            let cid = hdr.tx_cid();
            tx.execute(
                "INSERT OR REPLACE INTO tx_index (tx_cid, included_height, tx_kind) VALUES (?1, ?2, ?3)",
                params![cid.as_slice(), h as i64, hdr.payload_head.tag() as i64],
            )?;
        }
        for hdr in &block.body.filed_disputes {
            let cid = hdr.tx_cid();
            tx.execute(
                "INSERT OR REPLACE INTO tx_index (tx_cid, included_height, tx_kind) VALUES (?1, ?2, ?3)",
                params![cid.as_slice(), h as i64, hdr.payload_head.tag() as i64],
            )?;
        }
        for (tx_cid, cert_hash) in &block.body.executed_tx_refs {
            if let Some(rec) = records.get(tx_cid) {
                let rec_cbor = rec.encode_canonical();
                tx.execute(
                    "INSERT OR REPLACE INTO tx_records (tx_cid, cert_hash, included_height, record_cbor) VALUES (?1, ?2, ?3, ?4)",
                    params![tx_cid.as_slice(), cert_hash.as_slice(), h as i64, rec_cbor.as_slice()],
                )?;
                tx.execute(
                    "INSERT OR REPLACE INTO tx_index (tx_cid, included_height, tx_kind) VALUES (?1, ?2, ?3)",
                    params![tx_cid.as_slice(), h as i64, rec.tx_header.payload_head.tag() as i64],
                )?;
                if rec.outcome_cert.outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS {
                    if let Some(stub_zstd) = &rec.stub_lean_zstd {
                        // Persist compressed stub in `active_stubs`: ALWAYS retain `0x01` roots
                        // (`R2D-03c`) and healthy un-superseded patches so `0x03` patching never loses
                        // the immutable root `Stub.lean`!
                        let mut stub_key = [0u8; 33];
                        stub_key[0] = PREFIX_STUB;
                        stub_key[1..33].copy_from_slice(tx_cid);
                        let should_persist_stub = tx
                            .query_row(
                                "SELECT val_cbor FROM state_leaves WHERE tree_id = 1 AND key_bytes = ?1",
                                params![&stub_key[..]],
                                |r| r.get::<_, Vec<u8>>(0),
                            )
                            .optional()?
                            .and_then(|raw| decode_strict_cbor(&raw).ok())
                            .and_then(|cv| StubLeaf::from_cbor(&cv).ok())
                            .is_some_and(|leaf| {
                                leaf.tx_kind == TAG_TX_PROOF_SUBMIT
                                    || (leaf.is_healthy() && leaf.active_patch_cid_opt.is_none())
                            });
                        if should_persist_stub {
                            let axioms_json =
                                serde_json::to_string(&rec.outcome_cert.outcome.transitive_axioms)
                                    .map_err(|e| {
                                        StorageError::Protocol(format!(
                                            "failed to serialize transitive_axioms: {e}"
                                        ))
                                    })?;
                            tx.execute(
                                "INSERT OR REPLACE INTO active_stubs (
                                    tx_cid, stub_lean_zstd, transitive_axioms_json
                                 ) VALUES (?1, ?2, ?3)",
                                params![tx_cid.as_slice(), stub_zstd.as_slice(), axioms_json],
                            )?;
                        }
                    }
                    match &rec.tx_header.payload_head {
                        TxPayloadHead::GoalCreate { goal_id, .. } => {
                            if let Some(stmt_zstd) = rec.goal_statements_zstd.first()
                                && let Ok(raw) = decode_wire_zstd(stmt_zstd, 65_536)
                            {
                                tx.execute(
                                    "INSERT OR REPLACE INTO open_goal_statements (goal_id, statement_raw) VALUES (?1, ?2)",
                                    params![goal_id.as_str(), raw.as_slice()],
                                )?;
                            }
                        }
                        TxPayloadHead::GoalDecompose { subgoals, .. } => {
                            for (sub, stmt_zstd) in subgoals.iter().zip(rec.goal_statements_zstd.iter()) {
                                if let Ok(raw) = decode_wire_zstd(stmt_zstd, 131_072) {
                                    tx.execute(
                                        "INSERT OR REPLACE INTO open_goal_statements (goal_id, statement_raw) VALUES (?1, ?2)",
                                        params![sub.goal_id.as_str(), raw.as_slice()],
                                    )?;
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        // 5. Append ArchivableList[h] entries with monotonic cumulative `4 KiB` chunk slots (`rc17`)
        if !apply_res.new_archivable_items.is_empty() {
            let mut cur_chunk: u64 = tx
                .query_row(
                    "SELECT COALESCE(MAX(chunk_end), 0) FROM archivable_items",
                    [],
                    |r| r.get::<_, i64>(0),
                )? as u64;
            for item in &apply_res.new_archivable_items {
                let n_chunks = archivable_chunk_count(item.raw_bytes);
                let c_start = cur_chunk;
                let c_end = cur_chunk + n_chunks;
                cur_chunk = c_end;
                tx.execute(
                    "INSERT INTO archivable_items (
                        included_height, tx_cid, blob_index, content_role, raw_bytes, chunk_root,
                        chunk_start, chunk_end
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        h as i64,
                        item.tx_cid.as_slice(),
                        item.blob_index as i64,
                        item.content_role as i64,
                        item.raw_bytes as i64,
                        item.chunk_root.as_slice(),
                        c_start as i64,
                        c_end as i64,
                    ],
                )?;
            }
        }

        // 6. Advance latest_height
        tx.execute(
            "UPDATE meta SET v = ?1 WHERE k = 'latest_height'",
            params![h.to_be_bytes().as_slice()],
        )?;
        Ok(())
    }

    /// Step 1 of `SPEC-03 §3.2`: Single SQLite `BEGIN IMMEDIATE ... COMMIT` atomic block commit.
    pub fn commit_block_atomic(
        &mut self,
        block: &Block,
        records: &BTreeMap<Hash32, TxExecutionRecord>,
        apply_res: &BlockApplyResult,
    ) -> Result<(), StorageError> {
        if self.in_batch_tx {
            return Err(StorageError::Protocol(
                "cannot call commit_block_atomic while block batch transaction is open".into(),
            ));
        }
        let h = block.header.block_height;
        if h > i64::MAX as u64 {
            return Err(StorageError::Protocol("block height exceeds i64::MAX".into()));
        }
        let expected_h = self.latest_height() + 1;
        if h != expected_h {
            return Err(StorageError::Protocol(format!(
                "non-contiguous block height: expected {expected_h}, got {h}"
            )));
        }
        let active_ctx = self.active_chain_hash(h);

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::write_block_rows(&tx, block, records, apply_res, active_ctx)?;
        tx.commit()?;

        // Update incremental JMT caches ONLY after SQLite ACID commit succeeds!
        for ((tree, key), val_opt) in &apply_res.delta.mutations {
            match val_opt {
                Some(v) => self.jmt_trees[*tree as usize].insert_raw(key, v),
                None => self.jmt_trees[*tree as usize].remove_raw(key),
            }
        }
        debug_assert_eq!(self.current_roots(), apply_res.delta.new_roots);
        // #25 / I18: Enforce hot-node evictable SQLite disk budget & lookback-only roster retention
        // as strictly best-effort post-commit work so a pruning error NEVER returns `Err` after
        // SQLite `tx.commit()` has already succeeded (which would wrongly reset BFT finalization!).
        if !self.is_archive
            && let Err(e) = self.prune_hot_storage_if_needed()
        {
            eprintln!("WARN: post-commit hot-storage pruning failed at h={h}: {e}");
        }
        Ok(())
    }

    /// Open a batched `BEGIN IMMEDIATE` SQLite transaction for historical `0x74/0x75` catch-up pages.
    /// Callers MUST hold `node.core` exclusively and NEVER hold this open across `.await`; they
    /// MUST finish with either [`Self::commit_block_batch_then_clean_wal`] or [`Self::rollback_block_batch`].
    pub fn begin_block_batch(&mut self) -> Result<(), StorageError> {
        if self.in_batch_tx {
            return Err(StorageError::Protocol(
                "block batch transaction already open".into(),
            ));
        }
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        self.in_batch_tx = true;
        self.batch_jmt_undo.clear();
        Ok(())
    }

    /// Return `true` iff a batched historical block transaction is currently open.
    pub fn in_block_batch(&self) -> bool {
        self.in_batch_tx
    }

    /// Stage one contiguous validated block inside an open [`Self::begin_block_batch`] transaction.
    /// Uses a per-block SQLite `SAVEPOINT` so a failing block leaves prior staged blocks intact,
    /// while recording exact JMT undo entries so outer `COMMIT` failure or [`Self::rollback_block_batch`]
    /// restores in-memory JMT roots 100% identically to disk.
    pub fn stage_block_in_batch(
        &mut self,
        block: &Block,
        records: &BTreeMap<Hash32, TxExecutionRecord>,
        apply_res: &BlockApplyResult,
    ) -> Result<(), StorageError> {
        if !self.in_batch_tx {
            return Err(StorageError::Protocol(
                "stage_block_in_batch called without an open batch transaction".into(),
            ));
        }
        let h = block.header.block_height;
        if h > i64::MAX as u64 {
            return Err(StorageError::Protocol("block height exceeds i64::MAX".into()));
        }
        let expected_h = self.latest_height() + 1;
        if h != expected_h {
            return Err(StorageError::Protocol(format!(
                "non-contiguous block height in batch: expected {expected_h}, got {h}"
            )));
        }
        let active_ctx = self.active_chain_hash(h);
        // Capture pre-mutation values BEFORE writing to SQLite so JMT rollback is exact.
        let mut undo_entries: Vec<(StateTreeId, Vec<u8>, Option<Vec<u8>>)> =
            Vec::with_capacity(apply_res.delta.mutations.len());
        for (tree, key) in apply_res.delta.mutations.keys() {
            let prev = self.get_leaf(*tree, key);
            undo_entries.push((*tree, key.clone(), prev));
        }

        self.conn.execute_batch("SAVEPOINT lmr_batch_blk")?;
        if let Err(e) = Self::write_block_rows(&self.conn, block, records, apply_res, active_ctx) {
            let _ = self
                .conn
                .execute_batch("ROLLBACK TO SAVEPOINT lmr_batch_blk; RELEASE SAVEPOINT lmr_batch_blk;");
            return Err(e);
        }
        if let Err(e) = self.conn.execute_batch("RELEASE SAVEPOINT lmr_batch_blk") {
            let _ = self
                .conn
                .execute_batch("ROLLBACK TO SAVEPOINT lmr_batch_blk; RELEASE SAVEPOINT lmr_batch_blk;");
            return Err(e.into());
        }

        for ((tree, key), val_opt) in &apply_res.delta.mutations {
            match val_opt {
                Some(v) => self.jmt_trees[*tree as usize].insert_raw(key, v),
                None => self.jmt_trees[*tree as usize].remove_raw(key),
            }
        }
        self.batch_jmt_undo.extend(undo_entries);
        debug_assert_eq!(self.current_roots(), apply_res.delta.new_roots);
        Ok(())
    }

    /// Roll back an open [`Self::begin_block_batch`] transaction and unwind all staged JMT mutations.
    pub fn rollback_block_batch(&mut self) {
        if !self.in_batch_tx {
            return;
        }
        let _ = self.conn.execute_batch("ROLLBACK");
        for (tree, key, prev_opt) in self.batch_jmt_undo.drain(..).rev() {
            match prev_opt {
                Some(v) => self.jmt_trees[tree as usize].insert_raw(&key, &v),
                None => self.jmt_trees[tree as usize].remove_raw(&key),
            }
        }
        self.in_batch_tx = false;
    }

    /// Atomically commit all staged blocks in the open batch with ONE SQLite `fsync`, followed by
    /// ONE hot-storage prune (for hot nodes) and ONE `ConsensusWal::truncate_committed_through`.
    pub fn commit_block_batch_then_clean_wal(
        &mut self,
        wal: &mut ConsensusWal,
    ) -> Result<CommitBlockOutcome, StorageError> {
        if !self.in_batch_tx {
            return Err(StorageError::Protocol(
                "commit_block_batch_then_clean_wal called without an open batch transaction".into(),
            ));
        }
        let committed_height = self.latest_height();
        if let Err(e) = self.conn.execute_batch("COMMIT") {
            self.rollback_block_batch();
            return Err(e.into());
        }
        self.batch_jmt_undo.clear();
        self.in_batch_tx = false;
        if !self.is_archive
            && let Err(e) = self.prune_hot_storage_if_needed()
        {
            eprintln!("WARN: post-batch-commit hot-storage pruning failed at h={committed_height}: {e}");
        }
        let wal_cleanup_err = wal.truncate_committed_through(committed_height).err();
        Ok(CommitBlockOutcome {
            committed_height,
            wal_cleanup_err,
        })
    }

    /// Strict `SPEC-03 §3.2` two-step commit that separates atomic SQLite commit failure
    /// (`Err(StorageError)`) from post-commit WAL cleanup failure (`Ok(CommitBlockOutcome { wal_cleanup_err: Some(...) })`).
    ///
    /// Whenever `Ok(outcome)` is returned, SQLite has already durably committed `outcome.committed_height`,
    /// so callers MUST advance BFT state even if `outcome.wal_cleanup_err` is `Some(_)`.
    pub fn commit_block_then_clean_wal(
        &mut self,
        wal: &mut ConsensusWal,
        block: &Block,
        records: &BTreeMap<Hash32, TxExecutionRecord>,
        apply_res: &BlockApplyResult,
    ) -> Result<CommitBlockOutcome, StorageError> {
        self.commit_block_atomic(block, records, apply_res)?;
        let committed_height = block.header.block_height;
        let wal_cleanup_err = wal.truncate_committed_through(committed_height).err();
        Ok(CommitBlockOutcome {
            committed_height,
            wal_cleanup_err,
        })
    }

    /// Atomically import an ALREADY-VERIFIED `StateSnapshotPayload` into SQLite with an explicit
    /// monotonic height floor (`effective_floor = self.latest_height().max(min_floor_height)`):
    /// - Rejects any downgrade (`manifest.height < effective_floor`).
    /// - At equal committed height (`manifest.height == self.latest_height()`), returns `Ok(())`
    ///   as an idempotent no-op (preserving full `body_cbor`, `tx_records`, `active_stubs`, etc.)
    ///   when `manifest.block_header_hash` matches the committed block header hash, or strictly
    ///   rejects conflicting header hashes!
    pub fn import_verified_snapshot_with_floor(
        &mut self,
        manifest: &StateSnapshotManifest,
        payload: &StateSnapshotPayload,
        min_floor_height: u64,
    ) -> Result<(), StorageError> {
        if self.in_batch_tx {
            return Err(StorageError::Protocol(
                "cannot import snapshot while block batch transaction is open".into(),
            ));
        }
        if manifest.genesis_hash != self.genesis_hash || manifest.network != self.network {
            return Err(StorageError::Protocol(
                "snapshot genesis_hash or network mismatch".into(),
            ));
        }
        let h_cp = manifest.height;
        if h_cp > i64::MAX as u64 {
            return Err(StorageError::Protocol(
                "snapshot height exceeds i64::MAX".into(),
            ));
        }
        let h_db = self.latest_height();
        let effective_floor = h_db.max(min_floor_height);
        if h_cp < effective_floor {
            return Err(StorageError::Protocol(format!(
                "snapshot height downgrade rejected: manifest.height={h_cp} < floor={effective_floor}"
            )));
        }
        if h_cp == h_db {
            let local_meta = self.block_meta(h_db).ok_or_else(|| {
                StorageError::Protocol(format!(
                    "CORRUPT_DB_INTEGRITY: missing block_meta at committed height {h_db}"
                ))
            })?;
            if local_meta.header_hash == manifest.block_header_hash {
                if self.current_roots() != manifest.state_roots {
                    return Err(StorageError::Protocol(format!(
                        "CORRUPT_DB_INTEGRITY: local state roots diverge from committed header at height {h_db}"
                    )));
                }
                return Ok(());
            }
            return Err(StorageError::Protocol(format!(
                "conflicting snapshot header hash at equal committed height {h_db}"
            )));
        }
        let recoveries = match &payload.anchor_header {
            SnapshotAnchorHeader::Genesis { .. } => Vec::new(),
            SnapshotAnchorHeader::Block {
                recovery_bundle, ..
            } => recovery_bundle.clone(),
        };

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        // 1. Replace all 4 state trees
        tx.execute("DELETE FROM state_leaves", [])?;
        for (tree_idx, leaves) in payload.state_trees.trees.iter().enumerate() {
            for (k, v) in leaves {
                tx.execute(
                    "INSERT INTO state_leaves (tree_id, key_bytes, val_cbor) VALUES (?1, ?2, ?3)",
                    params![tree_idx as i64, k.as_slice(), v.as_slice()],
                )?;
            }
        }

        // 1b. Clear ALL stale per-tx / per-block auxiliary tables from any prior local history (`P3D-18`)
        tx.execute("DELETE FROM tx_records", [])?;
        tx.execute("DELETE FROM block_state_deltas", [])?;
        tx.execute("DELETE FROM active_stubs", [])?;
        tx.execute("DELETE FROM tx_index", [])?;

        // 2. Replace `blocks` (> 0) with verified header-only `certified_lookback_window.headers_sorted`
        //    (`has_body = 0`, empty `body_cbor` so `get_block(h)` returns `Ok(None)` cleanly!)
        tx.execute("DELETE FROM blocks WHERE height > 0", [])?;
        for (hdr, fc) in &payload.certified_lookback_window.headers_sorted {
            let hh = hdr.header_hash();
            let h_cbor = hdr.encode_canonical();
            let fc_cbor = fc.encode_canonical();
            let mut active_ctx = self.genesis_hash;
            for rec in &recoveries {
                if hdr.block_height > rec.halt_block {
                    active_ctx = rec.recovery_hash();
                }
            }
            tx.execute(
                "INSERT OR REPLACE INTO blocks (
                    height, header_hash, header_cbor, body_cbor, finality_cert_cbor,
                    timestamp_utc, next_block_seed, next_base_rate, next_ema_base_rate,
                    next_transfer_fee_lemma, active_chain_hash, has_body
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 0)",
                params![
                    hdr.block_height as i64,
                    hh.as_slice(),
                    h_cbor.as_slice(),
                    &[][..],
                    fc_cbor.as_slice(),
                    hdr.timestamp_utc as i64,
                    hdr.next_block_seed.as_slice(),
                    hdr.next_base_rate as i64,
                    hdr.next_ema_base_rate as i64,
                    hdr.next_transfer_fee_lemma as i64,
                    active_ctx.as_slice(),
                ],
            )?;
        }

        // 3. Replace `historical_rosters` & `roster_blobs` with verified `rosters_sorted` (`#25`)
        tx.execute("DELETE FROM historical_rosters", [])?;
        tx.execute("DELETE FROM roster_blobs", [])?;
        for (rh, leaves) in &payload.certified_lookback_window.rosters_sorted {
            store_roster_checkpoint_tx(&tx, *rh, leaves)?;
        }

        // 4. Rebuild `active_lips_history` from Tree 0 `0x04` leaves for every lookback roster height
        tx.execute("DELETE FROM active_lips_history", [])?;
        for (rh, leaves) in &payload.certified_lookback_window.rosters_sorted {
            for (k, v) in leaves {
                if k.len() == 5
                    && k[0] == PREFIX_LIP_STATE
                    && let Ok(cv) = decode_strict_cbor(v)
                    && let Ok(lip) = LipStateLeaf::from_cbor(&cv)
                    && lip.status == LipStateLeaf::STATUS_ACTIVE
                {
                    let lid = u32::from_be_bytes(k[1..5].try_into().unwrap());
                    tx.execute(
                        "INSERT OR IGNORE INTO active_lips_history (height, lip_id) VALUES (?1, ?2)",
                        params![*rh as i64, lid as i64],
                    )?;
                }
            }
        }

        // 5. Replace `archivable_items` in exact deterministic sequence order (preserving exact `included_height`
        //    and cumulative `4 KiB` slots so `S_required(h)` across `seal_grace_blocks` matches full-history nodes!)
        tx.execute("DELETE FROM archivable_items", [])?;
        let mut cur_chunk = 0u64;
        for (inc_h, item) in &payload.archivable_metadata_index {
            let n_chunks = archivable_chunk_count(item.raw_bytes);
            let c_start = cur_chunk;
            let c_end = cur_chunk + n_chunks;
            cur_chunk = c_end;
            tx.execute(
                "INSERT INTO archivable_items (
                    included_height, tx_cid, blob_index, content_role, raw_bytes, chunk_root,
                    chunk_start, chunk_end
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    *inc_h as i64,
                    item.tx_cid.as_slice(),
                    item.blob_index as i64,
                    item.content_role as i64,
                    item.raw_bytes as i64,
                    item.chunk_root.as_slice(),
                    c_start as i64,
                    c_end as i64,
                ],
            )?;
        }

        // 6. Replace `open_goal_statements`, `recoveries` & advance `latest_height`
        tx.execute("DELETE FROM open_goal_statements", [])?;
        for (gid, raw_stmt) in &payload.active_auxiliary_payloads.open_goal_statements {
            tx.execute(
                "INSERT OR REPLACE INTO open_goal_statements (goal_id, statement_raw) VALUES (?1, ?2)",
                params![gid.as_str(), raw_stmt.as_slice()],
            )?;
        }
        tx.execute("DELETE FROM recoveries", [])?;
        for rec in &recoveries {
            let raw = rec.encode_canonical();
            tx.execute(
                "INSERT INTO recoveries (halt_block, recovery_cbor) VALUES (?1, ?2)",
                params![rec.halt_block as i64, raw.as_slice()],
            )?;
        }
        tx.execute(
            "UPDATE meta SET v = ?1 WHERE k = 'latest_height'",
            params![h_cp.to_be_bytes().as_slice()],
        )?;

        tx.commit()?;

        // Rebuild in-memory JMT caches & recoveries map ONLY after SQLite ACID commit succeeds
        let mut new_jmts: [JmtTree; 4] = Default::default();
        for (tree_idx, leaves) in payload.state_trees.trees.iter().enumerate() {
            for (k, v) in leaves {
                new_jmts[tree_idx].insert_raw(k, v);
            }
        }
        self.jmt_trees = new_jmts;
        self.recoveries = recoveries.into_iter().map(|r| (r.halt_block, r)).collect();
        debug_assert_eq!(self.current_roots(), manifest.state_roots);
        Ok(())
    }

    /// Persist all verified active `Stub.lean` bodies and their `transitive_axioms` from a
    /// verified `StubBundlePayload` into `active_stubs` (`R2D-08`).
    pub fn import_verified_stub_bundle(
        &mut self,
        payload: &StubBundlePayload,
    ) -> Result<usize, StorageError> {
        let axioms_by_cid: BTreeMap<Hash32, &Vec<String>> = payload
            .active_stub_axioms_sorted
            .iter()
            .map(|(cid, ax)| (*cid, ax))
            .collect();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut count = 0usize;
        for (cid, stub_utf8) in &payload.active_stubs_sorted {
            let stub_zstd = encode_wire_zstd_with_level(stub_utf8, STUB_ZSTD_LEVEL)
                .map_err(|e| StorageError::Protocol(format!("stub bundle zstd encode: {e}")))?;
            let axioms_json = axioms_by_cid
                .get(cid)
                .copied()
                .map(serde_json::to_string)
                .transpose()
                .map_err(|e| {
                    StorageError::Protocol(format!("failed to serialize transitive_axioms: {e}"))
                })?;
            tx.execute(
                "INSERT OR REPLACE INTO active_stubs (
                    tx_cid, stub_lean_zstd, transitive_axioms_json
                 ) VALUES (?1, ?2, ?3)",
                params![cid.as_slice(), stub_zstd.as_slice(), axioms_json],
            )?;
            count += 1;
        }
        tx.commit()?;
        Ok(count)
    }
}
