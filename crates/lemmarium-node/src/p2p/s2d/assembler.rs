//! `S2dAssembler`: bounded RS-FEC shard buffering, anti-poisoning blacklisting, and reconstruction.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use lemmarium_crypto::{Hash32, NodeId, sha256};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::fec::{FecParams, s2d_fec_params, s2d_rs_decode, s2d_rs_encode};
use lemmarium_protocol::types::{
    Block, BlockBody, BlockFinalizedAnnounce, BlockShardPush, StreamStatus,
};

use super::{
    AnnounceOutcome, MAX_PEER_HAVE_PER_BLOCK, MAX_SHARD_SETS_PER_BLOCK, ShardBitmapNotify,
    ShardIngestOutcome, full_shard_bitmask,
};

#[derive(Clone, Debug)]
pub(super) struct ShardSetAssembly {
    pub(super) announce: BlockFinalizedAnnounce,
    pub(super) fec: FecParams,
    pub(super) endorsers: BTreeSet<NodeId>,
    pub(super) shards: BTreeMap<u8, Vec<u8>>,
    pub(super) have_bitmask: u32,
}

#[derive(Clone, Debug)]
pub(super) struct BlockAssembly {
    pub(super) first_seen: Instant,
    pub(super) last_progress: Instant,
    /// Bounded to at most `MAX_SHARD_SETS_PER_BLOCK = 2` distinct witness-signed `shard_set_id`s.
    pub(super) shard_sets: BTreeMap<Hash32, ShardSetAssembly>,
    /// Anti-equivocation witness tracker (`F-10`): each witness may endorse at most ONE
    /// `shard_set_id` for `(height, header_hash)`.
    pub(super) signer_to_ssid: BTreeMap<NodeId, Hash32>,
    /// Permanently blacklisted poisoned `shard_set_id`s that failed RS decode / `body_hash` (`F-10`).
    pub(super) blacklisted_ssids: BTreeSet<Hash32>,
    pub(super) peer_have: BTreeMap<NodeId, u32>,
    pub(super) completed: Option<Vec<Vec<u8>>>,
    pub(super) last_fallback_at: Option<Instant>,
}

impl BlockAssembly {
    /// Preferred `shard_set_id`: `>= 2` endorsers first, then `orig_proposer_id`, then highest
    /// endorser count, then most verified shards.
    pub(super) fn preferred_shard_set(&self) -> Option<&ShardSetAssembly> {
        self.shard_sets
            .values()
            .max_by_key(|ss| {
                (
                    ss.endorsers.len() >= 2,
                    ss.endorsers.contains(&ss.announce.header.orig_proposer_id),
                    ss.endorsers.len(),
                    ss.shards.len(),
                )
            })
    }
}

/// Stateful S2d RS-FEC assembly cache + per-peer `HAVE` tracker + rarest-first pull planner.
#[derive(Default)]
pub struct S2dAssembler {
    pub(super) blocks: BTreeMap<(u64, Hash32), BlockAssembly>,
    /// Bounded buffer for `0x7A(HAVE)` advertisements that arrive before `0x82` gossip!
    pub(super) pending_peer_have: BTreeMap<(u64, Hash32), BTreeMap<NodeId, u32>>,
    /// Recently completed blocks indexed by `(height, header_hash)` kept for serving `0x7A(WANT_SHARD)`.
    pub(super) completed_order: Vec<(u64, Hash32)>,
    pub(super) max_cached_blocks: usize,
    /// Persistent sliding window of ACTUALLY in-flight `WantShard` pulls: `(h, hh, shard_idx) -> (peer, started_at)`.
    /// Tracks real per-peer concurrency across ticks so we NEVER blast 300 duplicate pulls!
    pub(super) inflight_pulls: BTreeMap<(u64, Hash32, u8), (NodeId, Instant)>,
    /// Coalesced single-in-flight `0x74 WANT_BLOCK` fallback tasks indexed by `height -> started_at` (#19).
    pub(super) fallback_in_flight: BTreeMap<u64, Instant>,
    pub(super) peer_backoff_until: BTreeMap<NodeId, Instant>,
    pub(super) pull_tick: u64,
}

impl S2dAssembler {
    pub fn new(max_cached_blocks: usize) -> Self {
        Self {
            blocks: BTreeMap::new(),
            pending_peer_have: BTreeMap::new(),
            completed_order: Vec::new(),
            max_cached_blocks: max_cached_blocks.max(8),
            inflight_pulls: BTreeMap::new(),
            fallback_in_flight: BTreeMap::new(),
            peer_backoff_until: BTreeMap::new(),
            pull_tick: 0,
        }
    }

    /// Register an already-finalized local block (e.g. formed by our own `BftEngine`) so we can
    /// immediately serve `0x7A(WANT_SHARD)` and answer `0x7A(HAVE)` queries.
    pub fn register_completed_local(
        &mut self,
        block: Block,
        announce: BlockFinalizedAnnounce,
        all_shards: Vec<Vec<u8>>,
    ) {
        let key = (block.header.block_height, block.header.header_hash());
        let bitmask = full_shard_bitmask(all_shards.len());
        let fec = s2d_fec_params(announce.body_cbor_len as usize).expect("valid local block");
        let ssid = announce.shard_set_id();
        let mut endorsers = BTreeSet::new();
        endorsers.insert(announce.announce_signer_id);
        let mut shard_sets = BTreeMap::new();
        shard_sets.insert(
            ssid,
            ShardSetAssembly {
                announce: announce.clone(),
                fec,
                endorsers,
                shards: BTreeMap::new(),
                have_bitmask: bitmask,
            },
        );
        let mut signer_to_ssid = BTreeMap::new();
        signer_to_ssid.insert(announce.announce_signer_id, ssid);
        let now = Instant::now();
        self.blocks.insert(
            key,
            BlockAssembly {
                first_seen: now,
                last_progress: now,
                shard_sets,
                signer_to_ssid,
                blacklisted_ssids: BTreeSet::new(),
                peer_have: BTreeMap::new(),
                completed: Some(all_shards),
                last_fallback_at: None,
            },
        );
        self.pending_peer_have.remove(&key);
        self.inflight_pulls.retain(|(h, _, _), _| *h != key.0);
        self.fallback_in_flight.remove(&key.0);
        self.track_completed(key);
    }

    /// Ingest an ALREADY-VERIFIED `0x82 BLOCK_FINALIZED_ANNOUNCE`.
    pub fn on_verified_announce(
        &mut self,
        ann: BlockFinalizedAnnounce,
        fec: FecParams,
    ) -> Result<AnnounceOutcome, &'static str> {
        let hh = ann.header.header_hash();
        let key = (ann.header.block_height, hh);
        let now = Instant::now();

        // F-24: Bound total incomplete entries in `self.blocks` to `max_cached_blocks`.
        if !self.blocks.contains_key(&key) {
            let incomplete_cnt = self.blocks.values().filter(|e| e.completed.is_none()).count();
            if incomplete_cnt >= self.max_cached_blocks
                && let Some(oldest_key) = self
                    .blocks
                    .iter()
                    .filter(|(_, e)| e.completed.is_none())
                    .min_by_key(|((h, _), e)| (*h, e.first_seen))
                    .map(|(k, _)| *k)
            {
                self.blocks.remove(&oldest_key);
                self.inflight_pulls
                    .retain(|(h, h2, _), _| !(*h == oldest_key.0 && *h2 == oldest_key.1));
            }
        }

        let early_have = self.pending_peer_have.remove(&key).unwrap_or_default();
        let entry = self.blocks.entry(key).or_insert_with(|| BlockAssembly {
            first_seen: now,
            last_progress: now,
            shard_sets: BTreeMap::new(),
            signer_to_ssid: BTreeMap::new(),
            blacklisted_ssids: BTreeSet::new(),
            peer_have: early_have,
            completed: None,
            last_fallback_at: None,
        });
        if entry.completed.is_some() {
            return Ok(AnnounceOutcome::AlreadyCompleted);
        }

        // Fast-path: `inline_body_opt` for `<= 2 KiB` blocks reconstructs in 0 extra hops!
        if let Some(inline_raw) = &ann.inline_body_opt {
            let body = BlockBody::decode_canonical(inline_raw)
                .map_err(|_| "invalid inline BlockBody CBOR")?;
            let (_, all_shards) = s2d_rs_encode(inline_raw).map_err(|_| "re-encode failed")?;
            let blk = Block {
                header: ann.header.clone(),
                body,
                finality_cert: ann.finality_cert.clone(),
            };
            entry.completed = Some(all_shards.clone());
            entry.last_fallback_at = None;
            self.inflight_pulls
                .retain(|(h, hh, _), _| !(*h == key.0 && *hh == key.1));
            self.fallback_in_flight.remove(&key.0);
            self.track_completed(key);
            return Ok(AnnounceOutcome::ReconstructedInline {
                block: Box::new(blk),
                all_shards,
            });
        }

        let ssid = ann.shard_set_id();
        // F-10: Reject permanently blacklisted poisoned shard sets.
        if entry.blacklisted_ssids.contains(&ssid) {
            return Err("shard_set_id blacklisted after failed decode");
        }
        // F-10: Reject any witness attempting to endorse a second distinct `shard_set_id` for `(h, hh)`.
        if let Some(&prev_ssid) = entry.signer_to_ssid.get(&ann.announce_signer_id)
            && prev_ssid != ssid
        {
            return Err("witness equivocated across distinct shard_set_id");
        }

        if let Some(existing) = entry.shard_sets.get_mut(&ssid) {
            existing.endorsers.insert(ann.announce_signer_id);
            entry.signer_to_ssid.insert(ann.announce_signer_id, ssid);
            return Ok(AnnounceOutcome::Registered);
        }
        if entry.shard_sets.len() >= MAX_SHARD_SETS_PER_BLOCK {
            // F-10: Allow a distinct-witness (especially orig_proposer) set to evict a
            // single-endorser non-proposer set that has no verified shards yet.
            let is_proposer = ann.announce_signer_id == ann.header.orig_proposer_id;
            let victim_ssid = entry
                .shard_sets
                .iter()
                .filter(|(_, ss)| {
                    ss.endorsers.len() <= 1
                        && !ss.endorsers.contains(&ss.announce.header.orig_proposer_id)
                        && (ss.shards.is_empty() || is_proposer)
                })
                .min_by_key(|(_, ss)| (ss.shards.len(), ss.endorsers.len()))
                .map(|(&id, _)| id);
            if let Some(v_id) = victim_ssid {
                entry.shard_sets.remove(&v_id);
            } else {
                return Ok(AnnounceOutcome::ShardSetCapReached);
            }
        }
        let mut endorsers = BTreeSet::new();
        endorsers.insert(ann.announce_signer_id);
        entry.signer_to_ssid.insert(ann.announce_signer_id, ssid);
        entry.shard_sets.insert(
            ssid,
            ShardSetAssembly {
                announce: ann,
                fec,
                endorsers,
                shards: BTreeMap::new(),
                have_bitmask: 0,
            },
        );
        Ok(AnnounceOutcome::Registered)
    }

    /// Ingest an incoming `0x79 BLOCK_SHARD_PUSH` (after caller verified optional `announce_opt`).
    /// Strictly checks `SHA256(shard_bytes) == shard_hashes[shard_index]` before storing!
    /// Permanently blacklists & evicts any `shard_set_id` whose RS decode / `body_hash` fails (`F-10`).
    pub fn on_shard_push(
        &mut self,
        from_peer: NodeId,
        push: &BlockShardPush,
    ) -> Result<ShardIngestOutcome, StreamStatus> {
        let key = (push.block_height, push.header_hash);
        let Some(entry) = self.blocks.get_mut(&key) else {
            return Err(StreamStatus::NotFound);
        };
        if entry.completed.is_some() {
            if push.shard_index < 32
                && (entry.peer_have.contains_key(&from_peer)
                    || entry.peer_have.len() < MAX_PEER_HAVE_PER_BLOCK)
            {
                *entry.peer_have.entry(from_peer).or_insert(0) |= 1u32 << push.shard_index;
            }
            return Ok(ShardIngestOutcome::Duplicate);
        }

        if entry.shard_sets.is_empty() {
            return Err(StreamStatus::NotFound);
        }

        let actual_hash = sha256(&push.shard_bytes);
        let idx = push.shard_index as usize;
        let matched_ssids: Vec<Hash32> = entry
            .shard_sets
            .iter()
            .filter(|(ssid, ss)| {
                !entry.blacklisted_ssids.contains(*ssid)
                    && idx < ss.announce.shard_hashes.len()
                    && ss.announce.shard_hashes[idx] == actual_hash
                    && push.shard_bytes.len() == ss.fec.shard_size
            })
            .map(|(&ssid, _)| ssid)
            .collect();
        if matched_ssids.is_empty() {
            // I17: Distinguish an unknown/untracked shard set (`NotFound`, benign) from a shard
            // that actually fails hash/size verification against its own known announced set!
            if let Some(ann) = &push.announce_opt {
                let ssid = ann.shard_set_id();
                if entry.shard_sets.contains_key(&ssid) {
                    return Err(StreamStatus::InvalidMsg);
                }
                if entry.blacklisted_ssids.contains(&ssid) {
                    return Err(StreamStatus::NotFound);
                }
                let matches_own_ann = s2d_fec_params(ann.body_cbor_len as usize)
                    .ok()
                    .is_some_and(|fec| {
                        idx < ann.shard_hashes.len()
                            && ann.shard_hashes[idx] == actual_hash
                            && push.shard_bytes.len() == fec.shard_size
                    });
                return Err(if matches_own_ann {
                    StreamStatus::NotFound
                } else {
                    StreamStatus::InvalidMsg
                });
            }
            // Wire `BlockShardPush` with `announce_opt == None` does not carry `shard_set_id`;
            // an unmatched shard may belong to a valid witness shard set not yet registered here.
            return Err(StreamStatus::NotFound);
        }

        if push.shard_index < 32
            && (entry.peer_have.contains_key(&from_peer)
                || entry.peer_have.len() < MAX_PEER_HAVE_PER_BLOCK)
        {
            *entry.peer_have.entry(from_peer).or_insert(0) |= 1u32 << push.shard_index;
        }

        let mut stored_new: Option<(u32, usize)> = None;
        let mut blacklisted_any = false;
        let mut reconstructed: Option<(Block, BlockFinalizedAnnounce, Vec<Vec<u8>>, u32)> = None;

        for ssid in matched_ssids {
            let Some(ss) = entry.shard_sets.get_mut(&ssid) else {
                continue;
            };
            if ss.shards.contains_key(&push.shard_index) {
                continue;
            }
            ss.shards.insert(push.shard_index, push.shard_bytes.clone());
            ss.have_bitmask |= 1u32 << push.shard_index;
            let received_count = ss.shards.len();
            let bitmask = ss.have_bitmask;
            let fec_k = ss.fec.k;
            entry.last_progress = Instant::now();

            if received_count >= fec_k {
                type DecodedBlockTuple = (Block, BlockFinalizedAnnounce, Vec<Vec<u8>>, u32);
                let decode_res = (|| -> Result<DecodedBlockTuple, ()> {
                    let subset: Vec<(u8, &[u8])> = ss
                        .shards
                        .iter()
                        .take(fec_k)
                        .map(|(&i, data)| (i, data.as_slice()))
                        .collect();
                    let body_raw =
                        s2d_rs_decode(ss.announce.body_cbor_len as usize, &subset).map_err(|_| ())?;
                    if sha256(&body_raw) != ss.announce.header.body_hash {
                        return Err(());
                    }
                    let body = BlockBody::decode_canonical(&body_raw).map_err(|_| ())?;
                    let (_, all_shards) = s2d_rs_encode(&body_raw).map_err(|_| ())?;
                    let full_mask = full_shard_bitmask(all_shards.len());
                    let ann = ss.announce.clone();
                    let blk = Block {
                        header: ann.header.clone(),
                        body,
                        finality_cert: ann.finality_cert.clone(),
                    };
                    Ok((blk, ann, all_shards, full_mask))
                })();

                match decode_res {
                    Ok(done) => {
                        reconstructed = Some(done);
                        break;
                    }
                    Err(()) => {
                        // F-10: Permanently blacklist & remove poisoned shard set so pulls
                        // immediately switch to the honest shard set!
                        entry.shard_sets.remove(&ssid);
                        entry.blacklisted_ssids.insert(ssid);
                        blacklisted_any = true;
                    }
                }
            } else if stored_new.is_none() {
                stored_new = Some((bitmask, received_count));
            }
        }

        if let Some((blk, _ann, all_shards, full_mask)) = reconstructed {
            entry.completed = Some(all_shards);
            entry.last_fallback_at = None;
            self.inflight_pulls
                .retain(|(h, hh, _), _| !(*h == key.0 && *hh == key.1));
            self.fallback_in_flight.remove(&key.0);
            self.track_completed(key);
            return Ok(ShardIngestOutcome::Reconstructed {
                block: Box::new(blk),
                have_bitmask: full_mask,
            });
        }

        if blacklisted_any {
            self.inflight_pulls
                .retain(|(h, hh, _), _| !(*h == key.0 && *hh == key.1));
        }

        if let Some((bitmask, _received_count)) = stored_new {
            self.inflight_pulls
                .remove(&(push.block_height, push.header_hash, push.shard_index));
            return Ok(ShardIngestOutcome::StoredNew {
                shard_index: push.shard_index,
                have_bitmask: bitmask,
            });
        }

        if blacklisted_any {
            return Err(StreamStatus::InvalidMsg);
        }

        Ok(ShardIngestOutcome::Duplicate)
    }

    /// Upgrade an in-flight S2d assembly for `(height, header_hash)` to completed servable shards
    /// from a verified full `Block` (e.g. received via `0x74 WANT_BLOCK` fallback) BEFORE calling
    /// `prune_committed_through(height)` (`#18`).
    ///
    /// Verifies `block` matches `(height, header_hash)` and `header.body_hash`, deterministically
    /// re-encodes all `k + r` RS-FEC shards, matches/selects the honest announcement `shard_set_id`
    /// (blacklisting any mismatched poisoned shard sets), stores completed servable shards, clears
    /// pending pull/fallback state for `height`, and returns `Some(ShardBitmapNotify)` so the caller
    /// can immediately broadcast `0x7A(HAVE)` to peers.
    pub fn mark_completed_before_prune(
        &mut self,
        height: u64,
        header_hash: Hash32,
        block: &Block,
    ) -> Option<ShardBitmapNotify> {
        if block.header.block_height != height || block.header.header_hash() != header_hash {
            return None;
        }
        let key = (height, header_hash);
        self.pending_peer_have.remove(&key);
        let entry = self.blocks.get_mut(&key)?;
        if entry.completed.is_some() {
            self.inflight_pulls
                .retain(|(h, hh, _), _| !(*h == height && *hh == header_hash));
            self.fallback_in_flight.remove(&height);
            return None;
        }
        let body_raw = block.body.encode_canonical();
        if sha256(&body_raw) != block.header.body_hash {
            return None;
        }
        let (fec, all_shards) = s2d_rs_encode(&body_raw).ok()?;
        let computed_len = u32::try_from(body_raw.len()).ok()?;
        let computed_hashes: Vec<Hash32> = all_shards.iter().map(|s| sha256(s)).collect();
        let full_mask = full_shard_bitmask(all_shards.len());

        let mismatched_ssids: Vec<Hash32> = entry
            .shard_sets
            .iter()
            .filter(|(_, ss)| {
                ss.announce.body_cbor_len != computed_len
                    || ss.announce.fec_scheme != fec.fec_scheme
                    || ss.announce.shard_hashes != computed_hashes
            })
            .map(|(&ssid, _)| ssid)
            .collect();
        for bad_ssid in mismatched_ssids {
            entry.shard_sets.remove(&bad_ssid);
            entry.blacklisted_ssids.insert(bad_ssid);
        }
        for ss in entry.shard_sets.values_mut() {
            ss.shards.clear();
            ss.have_bitmask = full_mask;
        }

        entry.completed = Some(all_shards);
        entry.last_fallback_at = None;
        self.inflight_pulls.retain(|(h, _, _), _| *h != height);
        self.fallback_in_flight.remove(&height);
        self.track_completed(key);
        Some(ShardBitmapNotify {
            block_height: height,
            header_hash,
            have_bitmask: full_mask,
        })
    }

    /// Fetch a verified shard from either completed (`body_hash`-verified) blocks or the
    /// highest-confidence `preferred_shard_set` for `0x7A(WANT_SHARD)` (`I17`).
    /// Never blindly returns a shard from an arbitrary lexicographically-first conflicting set.
    pub fn get_shard(&self, height: u64, hh: &Hash32, shard_index: u8) -> Option<Vec<u8>> {
        let entry = self.blocks.get(&(height, *hh))?;
        if let Some(all_shards) = &entry.completed {
            return all_shards.get(shard_index as usize).cloned();
        }
        entry
            .preferred_shard_set()
            .and_then(|ss| ss.shards.get(&shard_index))
            .cloned()
    }

    pub fn debug_summary(&self) -> String {
        let mut parts = Vec::new();
        for ((h, _), entry) in &self.blocks {
            let uniq = if let Some(all_shards) = &entry.completed {
                let total = all_shards.len();
                let k = entry
                    .preferred_shard_set()
                    .map(|ss| ss.fec.k)
                    .unwrap_or(total);
                (total, k, total)
            } else {
                entry
                    .preferred_shard_set()
                    .map(|ss| (ss.shards.len(), ss.fec.k, ss.fec.total_shards()))
                    .unwrap_or((0, 0, 0))
            };
            parts.push(format!(
                "h={h}:uniq={}/{}(n={}),done={},have_peers={}",
                uniq.0,
                uniq.1,
                uniq.2,
                entry.completed.is_some(),
                entry.peer_have.len()
            ));
        }
        parts.join("; ")
    }

    pub fn has_active_inflight(&self) -> bool {
        self.blocks.values().any(|e| e.completed.is_none())
    }

    fn track_completed(&mut self, key: (u64, Hash32)) {
        if let Some(pos) = self.completed_order.iter().position(|k| k == &key) {
            self.completed_order.remove(pos);
        }
        self.completed_order.push(key);
        while self.completed_order.len() > self.max_cached_blocks {
            let old = self.completed_order.remove(0);
            self.blocks.remove(&old);
        }
    }
}
