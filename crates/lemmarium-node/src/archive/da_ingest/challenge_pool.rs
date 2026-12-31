//! Durable `0x02 PROOF_CHALLENGE` (`role = 5`) evidence staging pool: ingestion,
//! per-sender/global caps, signed-receipt eviction immunity, promotion, and height-bounded GC
//! (`SPEC-03 §2.1 #2`, `P3D-13`, `R2D-02`, `R2D-09`).

use std::collections::BTreeMap;

use lemmarium_crypto::Hash32;
use lemmarium_protocol::types::{ContentBlobRef, TxHeader};

use super::super::{
    ArchiveDaStore, ArchiveError, ChallengeStagedEntry, MAX_CHALLENGE_POOL_BYTES,
    MAX_CHALLENGE_POOL_BYTES_PER_SENDER, MAX_CHALLENGE_POOL_ENTRIES,
};

impl ArchiveDaStore {
    /// Promote a `0x02` challenge's `role = 5` evidence from staging into `tail_<gen:06>.zst` when
    /// `Block[filed_height]` commits, and prune expired challenges (`local_head > block_ref + window`)
    /// from BOTH RAM and disk regardless of `is_archive` (`SPEC-03 §2.1 #2`, `P3D-13`, `R2D-02`, `R2D-09`).
    pub fn on_block_committed(
        &mut self,
        height: u64,
        tx_inclusion_window_blocks: u64,
        filed_dispute_tx_cids: &[Hash32],
    ) -> Result<(), ArchiveError> {
        self.set_chain_tip_params(height, tx_inclusion_window_blocks);
        for cid in filed_dispute_tx_cids {
            if let Some(entry) = self.challenge_pool.get_mut(cid) {
                entry.filed_height = Some(height);
                let blobs: Vec<(u16, ContentBlobRef, Vec<u8>)> = entry
                    .blobs
                    .iter()
                    .map(|(&idx, (r, raw))| (idx, r.clone(), raw.clone()))
                    .collect();
                if self.is_archive {
                    self.persist_blobs_to_tail_atomic(*cid, &blobs, None)?;
                } else {
                    for (idx, _, raw) in blobs {
                        self.insert_hot_cache(*cid, idx, raw);
                    }
                }
            }
        }
        // Height-bounded cleanup (`SPEC-03 §2.1 #2`, `R2D-02`): remove promoted (archive) and
        // expired (`height > block_ref + tx_inclusion_window_blocks`) entries from BOTH RAM and disk!
        let is_archive = self.is_archive;
        let to_remove: Vec<Hash32> = self
            .challenge_pool
            .iter()
            .filter_map(|(&cid, entry)| {
                let promoted_to_archive = is_archive && entry.filed_height.is_some();
                let expired = height
                    > entry
                        .tx_header
                        .block_ref
                        .saturating_add(tx_inclusion_window_blocks);
                if promoted_to_archive || expired {
                    Some(cid)
                } else {
                    None
                }
            })
            .collect();
        for cid in to_remove {
            if let Some(removed) = self.challenge_pool.remove(&cid) {
                self.challenge_pool_bytes = self
                    .challenge_pool_bytes
                    .saturating_sub(removed.raw_bytes_total);
                self.remove_challenge_staged_from_disk(&cid);
            }
        }
        if self.is_archive && self.has_expired_tail_orphans(height) {
            self.needs_tail_compaction_check = true;
        }
        Ok(())
    }

    pub(super) fn insert_challenge_staged(
        &mut self,
        tx_cid: Hash32,
        tx_header: TxHeader,
        target_tx_cid: Hash32,
        decoded: Vec<(u16, ContentBlobRef, Vec<u8>)>,
        will_sign_receipt: bool,
    ) -> Result<(), ArchiveError> {
        // Opportunistically GC expired entries first whenever we have a known chain height.
        if self.last_known_height > 0 {
            let cur_h = self.last_known_height;
            let win = self.last_known_inclusion_window;
            let expired_cids: Vec<Hash32> = self
                .challenge_pool
                .iter()
                .filter_map(|(&cid, e)| {
                    (cur_h > e.tx_header.block_ref.saturating_add(win)).then_some(cid)
                })
                .collect();
            for cid in expired_cids {
                if let Some(removed) = self.challenge_pool.remove(&cid) {
                    self.challenge_pool_bytes = self
                        .challenge_pool_bytes
                        .saturating_sub(removed.raw_bytes_total);
                    self.remove_challenge_staged_from_disk(&cid);
                }
            }
        }

        // Exact idempotent re-push of an already-staged `tx_cid`: ensure durable persistence if
        // upgrading to signed receipt, without double-counting bytes or rejecting honest retries!
        if let Some(existing) = self.challenge_pool.get(&tx_cid) {
            if will_sign_receipt && !existing.has_signed_receipt {
                let mut updated = existing.clone();
                updated.has_signed_receipt = true;
                self.persist_challenge_staged_to_disk(&tx_cid, &updated)?;
                if let Some(slot) = self.challenge_pool.get_mut(&tx_cid) {
                    slot.has_signed_receipt = true;
                }
            }
            return Ok(());
        }

        let mut blob_map = BTreeMap::new();
        let mut raw_bytes_total = 0usize;
        for (idx, r, raw) in decoded {
            raw_bytes_total = raw_bytes_total.saturating_add(raw.len());
            blob_map.insert(idx, (r, raw));
        }

        // Per-sender limits (`R2D-02`):
        // - At most 1 active staged entry per `(sender, seq_num)`
        // - At most 1 active staged entry per `(sender, target_tx_cid)`
        // - At most `MAX_CHALLENGE_POOL_BYTES_PER_SENDER` (`2 MiB`) total per sender
        let mut sender_bytes = 0usize;
        for e in self.challenge_pool.values() {
            if e.tx_header.sender == tx_header.sender {
                if e.tx_header.seq_num == tx_header.seq_num {
                    return Err(ArchiveError::ChallengePoolRejected(
                        "duplicate (sender, seq_num) in challenge_pool",
                    ));
                }
                if e.target_tx_cid == target_tx_cid {
                    return Err(ArchiveError::ChallengePoolRejected(
                        "duplicate (sender, target_tx_cid) in challenge_pool",
                    ));
                }
                sender_bytes = sender_bytes.saturating_add(e.raw_bytes_total);
            }
        }
        if sender_bytes.saturating_add(raw_bytes_total) > MAX_CHALLENGE_POOL_BYTES_PER_SENDER {
            return Err(ArchiveError::ChallengePoolFull);
        }

        // Global cap (`256` entries / `32 MiB`): NEVER evict any `0x02` entry that already has a
        // signed `0x78 DA_RECEIPT` before expiry! Pre-check signed footprint so we don't evict
        // anything if admitting `tx_cid` still wouldn't fit.
        let mut signed_entries = 0usize;
        let mut signed_bytes = 0usize;
        for e in self.challenge_pool.values() {
            if e.has_signed_receipt {
                signed_entries += 1;
                signed_bytes = signed_bytes.saturating_add(e.raw_bytes_total);
            }
        }
        if signed_entries >= MAX_CHALLENGE_POOL_ENTRIES
            || signed_bytes.saturating_add(raw_bytes_total) > MAX_CHALLENGE_POOL_BYTES
        {
            return Err(ArchiveError::ChallengePoolFull);
        }

        while self.challenge_pool.len() >= MAX_CHALLENGE_POOL_ENTRIES
            || self.challenge_pool_bytes.saturating_add(raw_bytes_total) > MAX_CHALLENGE_POOL_BYTES
        {
            let Some(evict_cid) = self
                .challenge_pool
                .iter()
                .filter(|(_, e)| !e.has_signed_receipt)
                .min_by_key(|(cid, e)| (e.tx_header.block_ref, **cid))
                .map(|(&cid, _)| cid)
            else {
                return Err(ArchiveError::ChallengePoolFull);
            };
            if let Some(removed) = self.challenge_pool.remove(&evict_cid) {
                self.challenge_pool_bytes = self
                    .challenge_pool_bytes
                    .saturating_sub(removed.raw_bytes_total);
                self.remove_challenge_staged_from_disk(&evict_cid);
            }
        }

        let entry = ChallengeStagedEntry {
            tx_header,
            target_tx_cid,
            blobs: blob_map,
            raw_bytes_total,
            filed_height: None,
            has_signed_receipt: will_sign_receipt,
        };
        // Durable disk `fsync` STRICTLY BEFORE inserting and before caller signs `0x78`!
        self.persist_challenge_staged_to_disk(&tx_cid, &entry)?;
        self.challenge_pool.insert(tx_cid, entry);
        self.challenge_pool_bytes = self.challenge_pool_bytes.saturating_add(raw_bytes_total);
        Ok(())
    }
}
