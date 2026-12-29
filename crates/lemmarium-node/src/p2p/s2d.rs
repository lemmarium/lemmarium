//! S2d Global WAN Block Dissemination Engine (`SPEC-01 §3.4 & §4.2`).
//!
//! Implements:
//! - Deterministic `16+4` Cauchy RS-FEC striped seeding + `<= 2 KiB` inline fast-path (`0x82`)
//! - Strict verify-before-store-before-forward (`FinalityCert` + `LMR_BLOCK_ANNOUNCE_V1` + shard SHA-256)
//! - Bounded dual-`shard_set_id` isolation (`MAX_SHARD_SETS_PER_BLOCK = 2`) defending against `f = 1`
//!   Byzantine shard-list poisoning
//! - Per-peer `0x7A(HAVE)` bitmask tracking + rarest-first `0x7A(WANT_SHARD)` pull scheduler
//! - Local Geo-RTT `75% / 25%` neighbor selector (`SPEC-01 §3.1`, `SPEC-03 §1`)

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use lemmarium_crypto::{AuthKeypair, AuthPubKey, AuthSig, Hash32, NodeId, sha256, verify_auth_sig};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::fec::{
    FecParams, MAX_INLINE_BLOCK_BODY_BYTES, s2d_fec_params, s2d_rs_decode, s2d_rs_encode,
};
use lemmarium_protocol::types::{
    Block, BlockBody, BlockFinalizedAnnounce, BlockShardPush, Network, StreamStatus, Vote,
};

pub const MAX_SHARD_SETS_PER_BLOCK: usize = 2;
pub const MAX_PEER_HAVE_PER_BLOCK: usize = 256;
pub const MAX_GEO_RTT_ENTRIES: usize = 4096;
pub const MAX_SHARD_UPLOAD_SLOTS: usize = 8;
pub const MAX_SHARD_UPLOAD_PER_PEER: usize = 1;
pub const MAX_SHARD_PUSH_CONCURRENCY: usize = 8;
pub const MAX_INFLIGHT_PULLS_PER_NODE: usize = 6;
pub const SHARD_PULL_INTERVAL: Duration = Duration::from_millis(100);
pub const BLOCK_FALLBACK_TIMEOUT: Duration = Duration::from_millis(6_000);
pub const BLOCK_HARD_FALLBACK_TIMEOUT: Duration = Duration::from_millis(15_000);
pub const BLOCK_FALLBACK_RETRY_COOLDOWN: Duration = Duration::from_secs(4);
pub const FALLBACK_IN_FLIGHT_STALE_TIMEOUT: Duration = Duration::from_secs(30);
pub const RECENT_SERVABLE_HEIGHTS: u64 = 8;

/// Compute the bitmask with the lowest `total` shard bits set (clamped at 32 bits).
#[inline]
pub(crate) fn full_shard_bitmask(total: usize) -> u32 {
    if total >= 32 {
        u32::MAX
    } else {
        (1u32 << total) - 1
    }
}

/// Build a signed `0x82 BLOCK_FINALIZED_ANNOUNCE` + all `k + r` systematic RS-FEC shards.
pub fn build_announce_and_shards(
    block: &Block,
    signer_id: NodeId,
    signer_kp: &AuthKeypair,
    network: Network,
    chain_context_hash: &Hash32,
) -> Result<(BlockFinalizedAnnounce, Vec<Vec<u8>>), String> {
    let body_raw = block.body.encode_canonical();
    let (fec, shards) = s2d_rs_encode(&body_raw).map_err(|e| e.to_string())?;
    let shard_hashes: Vec<Hash32> = shards.iter().map(|s| sha256(s)).collect();
    let inline_body_opt = if body_raw.len() <= MAX_INLINE_BLOCK_BODY_BYTES {
        Some(body_raw.clone())
    } else {
        None
    };
    let mut ann = BlockFinalizedAnnounce {
        header: block.header.clone(),
        body_cbor_len: body_raw.len() as u32,
        fec_scheme: fec.fec_scheme,
        shard_hashes,
        finality_cert: block.finality_cert.clone(),
        announce_signer_id: signer_id,
        announce_sig: AuthSig {
            alg_id: signer_kp.alg_id(),
            sig_bytes: Vec::new(),
        },
        inline_body_opt,
    };
    let dig = ann.announce_digest(network, chain_context_hash);
    ann.announce_sig = signer_kp.sign_deterministic(&dig).expect("sign");
    Ok((ann, shards))
}

/// Strictly verify `0x82 BLOCK_FINALIZED_ANNOUNCE` before storing or pulling any shard (`SPEC-01 §0.4 & §3.4`).
pub fn verify_announce(
    ann: &BlockFinalizedAnnounce,
    network: Network,
    chain_context_hash: &Hash32,
    witnesses: &[NodeId],
    witness_pks: &BTreeMap<NodeId, AuthPubKey>,
    quorum: usize,
    enabled_sig_algs: &[u8],
) -> Result<FecParams, &'static str> {
    if ann.header.orig_round > ann.finality_cert.round {
        return Err("orig_round > finality_cert.round");
    }
    if ann.finality_cert.precommits.len() < quorum {
        return Err("FinalityCert precommits < quorum");
    }
    let hh = ann.header.header_hash();
    let mut prev: Option<NodeId> = None;
    for (nid, sig) in &ann.finality_cert.precommits {
        if let Some(p) = prev
            && p >= *nid
        {
            return Err("FinalityCert precommits not strictly sorted");
        }
        prev = Some(*nid);
        if !witnesses.contains(nid) {
            return Err("FinalityCert signer not in witnesses(h)");
        }
        let Some(pk) = witness_pks.get(nid) else {
            return Err("missing witness pubkey");
        };
        let dummy = Vote {
            block_height: ann.header.block_height,
            round: ann.finality_cert.round,
            header_hash_opt: Some(hh),
            witness_id: *nid,
            sig: sig.clone(),
        };
        let dig = dummy.precommit_digest(network, chain_context_hash);
        if verify_auth_sig(pk, &dig, sig, enabled_sig_algs).is_err() {
            return Err("invalid FinalityCert precommit sig");
        }
    }

    // Verify anti-poisoning `LMR_BLOCK_ANNOUNCE_V1` signature from `announce_signer_id ∈ witnesses(h)`
    if !witnesses.contains(&ann.announce_signer_id) {
        return Err("announce_signer_id not in witnesses(h)");
    }
    let Some(ann_pk) = witness_pks.get(&ann.announce_signer_id) else {
        return Err("missing announce signer pubkey");
    };
    let ann_dig = ann.announce_digest(network, chain_context_hash);
    if verify_auth_sig(ann_pk, &ann_dig, &ann.announce_sig, enabled_sig_algs).is_err() {
        return Err("invalid LMR_BLOCK_ANNOUNCE_V1 sig");
    }

    let fec = s2d_fec_params(ann.body_cbor_len as usize).map_err(|_| "invalid body_cbor_len")?;
    if ann.fec_scheme != fec.fec_scheme {
        return Err("fec_scheme mismatch");
    }
    if ann.shard_hashes.len() != fec.total_shards() {
        return Err("shard_hashes count mismatch");
    }
    if let Some(inline) = &ann.inline_body_opt {
        if inline.len() > MAX_INLINE_BLOCK_BODY_BYTES || inline.len() != ann.body_cbor_len as usize {
            return Err("invalid inline_body_opt length");
        }
        if sha256(inline) != ann.header.body_hash {
            return Err("inline_body_opt body_hash mismatch");
        }
    }
    Ok(fec)
}

#[derive(Clone, Debug)]
struct ShardSetAssembly {
    announce: BlockFinalizedAnnounce,
    fec: FecParams,
    endorsers: BTreeSet<NodeId>,
    shards: BTreeMap<u8, Vec<u8>>,
    have_bitmask: u32,
}

#[derive(Clone, Debug)]
struct BlockAssembly {
    first_seen: Instant,
    last_progress: Instant,
    /// Bounded to at most `MAX_SHARD_SETS_PER_BLOCK = 2` distinct witness-signed `shard_set_id`s.
    shard_sets: BTreeMap<Hash32, ShardSetAssembly>,
    /// Anti-equivocation witness tracker (`F-10`): each witness may endorse at most ONE
    /// `shard_set_id` for `(height, header_hash)`.
    signer_to_ssid: BTreeMap<NodeId, Hash32>,
    /// Permanently blacklisted poisoned `shard_set_id`s that failed RS decode / `body_hash` (`F-10`).
    blacklisted_ssids: BTreeSet<Hash32>,
    peer_have: BTreeMap<NodeId, u32>,
    completed: Option<(Block, Option<BlockFinalizedAnnounce>, Vec<Vec<u8>>)>,
    last_fallback_at: Option<Instant>,
}

impl BlockAssembly {
    /// Preferred `shard_set_id`: `>= 2` endorsers first, then `orig_proposer_id`, then first seen.
    fn preferred_shard_set(&self) -> Option<&ShardSetAssembly> {
        self.shard_sets
            .values()
            .max_by_key(|ss| {
                (
                    ss.endorsers.len() >= 2,
                    ss.endorsers.contains(&ss.announce.header.orig_proposer_id),
                    ss.shards.len(),
                )
            })
    }
}

#[derive(Debug)]
pub enum AnnounceOutcome {
    AlreadyCompleted,
    /// Small block (`<= 2 KiB`) reconstructed immediately via `inline_body_opt` (0 extra hops!).
    ReconstructedInline {
        block: Box<Block>,
        all_shards: Vec<Vec<u8>>,
    },
    Registered {
        shard_set_id: Hash32,
        fec: FecParams,
    },
    /// Rejected because 2 distinct witness shard sets are already buffered (`f = 1` cap).
    ShardSetCapReached,
}

#[derive(Debug)]
pub enum ShardIngestOutcome {
    Duplicate,
    StoredNew {
        shard_index: u8,
        have_bitmask: u32,
        received_count: usize,
    },
    Reconstructed {
        block: Box<Block>,
        announce: Box<BlockFinalizedAnnounce>,
        all_shards: Vec<Vec<u8>>,
        have_bitmask: u32,
    },
}

/// Full-shard `0x7A(HAVE)` notification returned when a pending S2d block assembly is
/// upgraded to completed servable shards (e.g. from a `0x74 WANT_BLOCK` fallback commit).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShardBitmapNotify {
    pub block_height: u64,
    pub header_hash: Hash32,
    pub have_bitmask: u32,
}

/// Stateful S2d RS-FEC assembly cache + per-peer `HAVE` tracker + rarest-first pull planner.
#[derive(Default)]
pub struct S2dAssembler {
    blocks: BTreeMap<(u64, Hash32), BlockAssembly>,
    /// Bounded buffer for `0x7A(HAVE)` advertisements that arrive before `0x82` gossip!
    pending_peer_have: BTreeMap<(u64, Hash32), BTreeMap<NodeId, u32>>,
    /// Recently completed blocks indexed by `(height, header_hash)` kept for serving `0x7A(WANT_SHARD)`.
    completed_order: Vec<(u64, Hash32)>,
    max_cached_blocks: usize,
    /// Persistent sliding window of ACTUALLY in-flight `WantShard` pulls: `(h, hh, shard_idx) -> (peer, started_at)`.
    /// Tracks real per-peer concurrency across ticks so we NEVER blast 300 duplicate pulls!
    inflight_pulls: BTreeMap<(u64, Hash32, u8), (NodeId, Instant)>,
    /// Coalesced single-in-flight `0x74 WANT_BLOCK` fallback tasks indexed by `height -> started_at` (#19).
    fallback_in_flight: BTreeMap<u64, Instant>,
    peer_backoff_until: BTreeMap<NodeId, Instant>,
    pull_tick: u64,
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
        let mut shards_map = BTreeMap::new();
        for (i, s) in all_shards.iter().enumerate() {
            shards_map.insert(i as u8, s.clone());
        }
        let mut endorsers = BTreeSet::new();
        endorsers.insert(announce.announce_signer_id);
        let mut shard_sets = BTreeMap::new();
        shard_sets.insert(
            ssid,
            ShardSetAssembly {
                announce: announce.clone(),
                fec,
                endorsers,
                shards: shards_map,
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
                completed: Some((block, Some(announce), all_shards)),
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
            entry.completed = Some((blk.clone(), Some(ann), all_shards.clone()));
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
            return Ok(AnnounceOutcome::Registered {
                shard_set_id: ssid,
                fec,
            });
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
        Ok(AnnounceOutcome::Registered {
            shard_set_id: ssid,
            fec,
        })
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
            return Err(StreamStatus::InvalidMsg);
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

        if let Some((blk, ann, all_shards, full_mask)) = reconstructed {
            entry.completed = Some((blk.clone(), Some(ann.clone()), all_shards.clone()));
            entry.last_fallback_at = None;
            self.inflight_pulls
                .retain(|(h, hh, _), _| !(*h == key.0 && *hh == key.1));
            self.fallback_in_flight.remove(&key.0);
            self.track_completed(key);
            return Ok(ShardIngestOutcome::Reconstructed {
                block: Box::new(blk),
                announce: Box::new(ann),
                all_shards,
                have_bitmask: full_mask,
            });
        }

        if blacklisted_any {
            self.inflight_pulls
                .retain(|(h, hh, _), _| !(*h == key.0 && *hh == key.1));
        }

        if let Some((bitmask, received_count)) = stored_new {
            self.inflight_pulls
                .remove(&(push.block_height, push.header_hash, push.shard_index));
            return Ok(ShardIngestOutcome::StoredNew {
                shard_index: push.shard_index,
                have_bitmask: bitmask,
                received_count,
            });
        }

        if blacklisted_any {
            return Err(StreamStatus::InvalidMsg);
        }

        Ok(ShardIngestOutcome::Duplicate)
    }

    /// Prune incomplete S2d assemblies, pending `HAVE` buffers, in-flight pulls, and in-flight
    /// `0x74` fallback markers for heights already committed on chain (`<= latest_height`, `F-10` / `#18` / `#19`).
    ///
    /// Preserves completed servable entries within the bounded recent retention window
    /// (`height + RECENT_SERVABLE_HEIGHTS >= latest_height`) so downstream relays can still pull
    /// shards for recently committed blocks while pruning older completed entries to bound RAM.
    pub fn prune_committed_through(&mut self, latest_height: u64) {
        self.blocks.retain(|(h, _), e| {
            *h > latest_height
                || (e.completed.is_some()
                    && h.saturating_add(RECENT_SERVABLE_HEIGHTS) >= latest_height)
        });
        self.completed_order.retain(|k| self.blocks.contains_key(k));
        self.pending_peer_have.retain(|(h, _), _| *h > latest_height);
        self.inflight_pulls.retain(|(h, _, _), _| *h > latest_height);
        self.fallback_in_flight.retain(|&h, _| h > latest_height);
    }

    /// Clear a misbehaving peer's advertised `HAVE` bitmask for `(height, hh)` (`F-17`).
    pub fn clear_peer_have_for_block(&mut self, peer: &NodeId, height: u64, hh: &Hash32) {
        let key = (height, *hh);
        if let Some(entry) = self.blocks.get_mut(&key) {
            entry.peer_have.remove(peer);
        }
        if let Some(pending) = self.pending_peer_have.get_mut(&key) {
            pending.remove(peer);
        }
    }

    /// Record a peer's `0x7A(mode=1 HAVE)` bitmask advertisement (buffering safely if `0x7A`
    /// arrives ahead of multi-hop gossip `0x82`!).
    pub fn on_peer_have(&mut self, from_peer: NodeId, height: u64, hh: Hash32, bitmask: u32) {
        let key = (height, hh);
        if let Some(entry) = self.blocks.get_mut(&key) {
            if entry.peer_have.contains_key(&from_peer)
                || entry.peer_have.len() < MAX_PEER_HAVE_PER_BLOCK
            {
                *entry.peer_have.entry(from_peer).or_insert(0) |= bitmask;
            }
        } else {
            if self.pending_peer_have.len() >= self.max_cached_blocks
                && !self.pending_peer_have.contains_key(&key)
                && let Some(first_key) = self.pending_peer_have.keys().next().copied()
            {
                self.pending_peer_have.remove(&first_key);
            }
            let by_peer = self.pending_peer_have.entry(key).or_default();
            if by_peer.contains_key(&from_peer) || by_peer.len() < MAX_PEER_HAVE_PER_BLOCK {
                *by_peer.entry(from_peer).or_insert(0) |= bitmask;
            }
        }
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

        let matching_ann = entry
            .shard_sets
            .iter()
            .filter(|(ssid, ss)| {
                !entry.blacklisted_ssids.contains(*ssid)
                    && ss.announce.body_cbor_len == computed_len
                    && ss.announce.fec_scheme == fec.fec_scheme
                    && ss.announce.shard_hashes == computed_hashes
            })
            .max_by_key(|(_, ss)| {
                (
                    ss.endorsers.len() >= 2,
                    ss.endorsers.contains(&ss.announce.header.orig_proposer_id),
                    ss.shards.len(),
                )
            })
            .map(|(_, ss)| ss.announce.clone());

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

        entry.completed = Some((block.clone(), matching_ann, all_shards));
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

    /// Mark an in-flight block as completed after receiving the full `Block` via `0x74 WANT_BLOCK`
    /// fallback, re-encoding all `k + r` shards so this node immediately stops pulling and begins
    /// serving shards to lagging peers! Returns `(header_hash, full_have_bitmask)` if an existing
    /// announce was upgraded to completed.
    ///
    /// Backward-compatible wrapper around [`Self::mark_completed_before_prune`]. Call BEFORE
    /// [`Self::prune_committed_through`] so the tracked announcement is upgraded and retained for
    /// serving downstream `0x7A(WANT_SHARD)` requests.
    pub fn mark_completed_from_block(&mut self, block: &Block) -> Option<(Hash32, u32)> {
        let notify = self.mark_completed_before_prune(
            block.header.block_height,
            block.header.header_hash(),
            block,
        )?;
        Some((notify.header_hash, notify.have_bitmask))
    }

    /// Fetch a verified shard from either completed blocks or active assembly for `0x7A(WANT_SHARD)`.
    pub fn get_shard(&self, height: u64, hh: &Hash32, shard_index: u8) -> Option<Vec<u8>> {
        let entry = self.blocks.get(&(height, *hh))?;
        if let Some((_, _, all_shards)) = &entry.completed {
            return all_shards.get(shard_index as usize).cloned();
        }
        for ss in entry.shard_sets.values() {
            if let Some(s) = ss.shards.get(&shard_index) {
                return Some(s.clone());
            }
        }
        None
    }

    pub fn peer_already_has(&self, height: u64, hh: &Hash32, peer: &NodeId, shard_index: u8) -> bool {
        if shard_index >= 32 {
            return false;
        }
        self.blocks
            .get(&(height, *hh))
            .and_then(|e| e.peer_have.get(peer))
            .is_some_and(|m| (*m & (1u32 << shard_index)) != 0)
    }

    /// Mark a pull request as finished; apply a short backoff on live `BusyOrFull`/`NotFound`,
    /// or a progressive quarantine (`2s -> 10s`) on transport timeout / dead peer!
    pub fn finish_inflight_pull(
        &mut self,
        height: u64,
        hh: Hash32,
        shard_index: u8,
        peer: NodeId,
        backoff: Option<Duration>,
    ) {
        self.inflight_pulls.remove(&(height, hh, shard_index));
        if let Some(d) = backoff {
            let now = Instant::now();
            // Escalate backoff if peer was already recently timed out (dead peer detection!)
            let actual = if d >= Duration::from_secs(2)
                && self.peer_backoff_until.get(&peer).is_some_and(|&u| u > now)
            {
                Duration::from_secs(12)
            } else {
                d
            };
            self.peer_backoff_until.insert(peer, now + actual);
            if self.peer_backoff_until.len() > MAX_GEO_RTT_ENTRIES {
                self.peer_backoff_until.retain(|_, until| *until > now);
                while self.peer_backoff_until.len() > MAX_GEO_RTT_ENTRIES {
                    if let Some(earliest) = self
                        .peer_backoff_until
                        .iter()
                        .min_by_key(|(_, until)| **until)
                        .map(|(&p, _)| p)
                    {
                        self.peer_backoff_until.remove(&earliest);
                    } else {
                        break;
                    }
                }
            }
        }
    }

    /// Plan rarest-first missing shard pulls (`0x7A mode=2 WANT_SHARD`) using a persistent sliding
    /// window (`<= MAX_INFLIGHT_PULLS_PER_NODE` total active pulls, `<= max_per_peer` active pulls
    /// per remote peer). Strictly offloads `orig_proposer_id` whenever non-proposer peers hold a shard.
    pub fn plan_rarest_pulls(
        &mut self,
        now: Instant,
        max_per_peer: usize,
        all_connected_peers: &[NodeId],
        geo: &GeoRttSelector,
    ) -> Vec<(u64, Hash32, u8, NodeId)> {
        self.pull_tick = self.pull_tick.wrapping_add(1);
        let tick = self.pull_tick;
        // Only evict truly orphaned pulls (> 7.5s, past the 6s client payload timeout) — NEVER evict
        // an actively downloading shard early and trigger duplicate pulls!
        self.inflight_pulls
            .retain(|_, (_, ts)| now.duration_since(*ts) < Duration::from_millis(7_500));
        self.peer_backoff_until.retain(|_, until| *until > now);

        let mut total_inflight = self.inflight_pulls.len();
        if total_inflight >= MAX_INFLIGHT_PULLS_PER_NODE {
            return Vec::new();
        }
        let mut peer_inflight: BTreeMap<NodeId, usize> = BTreeMap::new();
        for &(peer, _) in self.inflight_pulls.values() {
            *peer_inflight.entry(peer).or_insert(0) += 1;
        }

        let mut pulls = Vec::new();
        let connected_set: BTreeSet<NodeId> = all_connected_peers.iter().copied().collect();

        for (&(height, hh), entry) in &self.blocks {
            if entry.completed.is_some()
                || now.duration_since(entry.first_seen) < Duration::from_millis(50)
            {
                continue;
            }
            let Some(ss) = entry.preferred_shard_set() else {
                continue;
            };
            let total = ss.fec.total_shards();
            let proposer_id = ss.announce.header.orig_proposer_id;
            // Rank missing shards:
            //   1. Non-proposer shards available from fast/regional peers (`<= 250ms` RTT) FIRST so
            //      every continent harvests local `30ms` / regional `<= 200ms` RS-FEC shards without
            //      blocking on `1000ms` EU<->SA links!
            //   2. Non-proposer shards available only from intercontinental peers (`> 250ms`).
            //   3. Proposer-only shards (dead-peer repairs) LAST, strictly respecting `peer_backoff_until`.
            //   4. Within each tier, rarest-first (`holders.len()` ascending) for maximum swarm entropy.
            let mut missing: Vec<(bool, bool, usize, u8, Vec<NodeId>)> = Vec::new();
            for idx in 0..total {
                let idx_u8 = idx as u8;
                if ss.shards.contains_key(&idx_u8)
                    || self.inflight_pulls.contains_key(&(height, hh, idx_u8))
                {
                    continue;
                }
                let mask = 1u32 << idx;
                let mut holders: Vec<NodeId> = entry
                    .peer_have
                    .iter()
                    .filter(|(p, m)| {
                        (**m & mask) != 0
                            && connected_set.contains(*p)
                            && !self.peer_backoff_until.contains_key(*p)
                    })
                    .map(|(p, _)| *p)
                    .collect();
                if holders.is_empty() {
                    continue;
                }
                // Strictly offload the proposer (`orig_proposer_id`): prefer non-proposer peers who
                // already hold this shard (ranked by lowest Geo-RTT), falling back to proposer only
                // when no other neighbor holds the shard yet!
                holders.sort_by(|a, b| {
                    (*a == proposer_id)
                        .cmp(&(*b == proposer_id))
                        .then_with(|| geo.rtt_ms(a).total_cmp(&geo.rtt_ms(b)))
                        .then_with(|| a.cmp(b))
                });
                let non_prop_count = holders.iter().filter(|&&p| p != proposer_id).count();
                let best_rtt_ms = geo.rtt_ms(&holders[0]);
                if non_prop_count > 1 && tick > 1 {
                    // Only load-balance across peers in the SAME latency tier (`<= 1.5x + 50ms` of
                    // fastest holder) — NEVER rotate a 1000ms EU<->SA peer ahead of a 30ms neighbor!
                    let near_tier = holders[..non_prop_count]
                        .iter()
                        .take_while(|p| geo.rtt_ms(p) <= best_rtt_ms * 1.5 + 50.0)
                        .count();
                    if near_tier > 1 {
                        let shift = ((tick as usize) + idx) % near_tier;
                        holders[..near_tier].rotate_left(shift);
                    }
                }
                let proposer_only = non_prop_count == 0;
                let is_slow_wan = best_rtt_ms > 250.0;
                missing.push((proposer_only, is_slow_wan, holders.len(), idx_u8, holders));
            }
            missing.sort_by_key(|(prop_only, slow_wan, cnt, idx, _)| {
                (*prop_only, *slow_wan, *cnt, *idx)
            });

            for (_, _, _, shard_idx, holders) in missing {
                if total_inflight >= MAX_INFLIGHT_PULLS_PER_NODE {
                    break;
                }
                for peer in holders {
                    let used = peer_inflight.entry(peer).or_insert(0);
                    if *used < max_per_peer {
                        *used += 1;
                        total_inflight += 1;
                        self.inflight_pulls
                            .insert((height, hh, shard_idx), (peer, now));
                        pulls.push((height, hh, shard_idx, peer));
                        break;
                    }
                }
            }
        }
        pulls
    }

    /// Explicitly mark a `0x74 WANT_BLOCK` fallback task for `height` as in-flight at `now` (`#19`).
    /// Note: [`Self::take_fallback_heights`] automatically marks every returned height in-flight.
    pub fn mark_fallback_started(&mut self, height: u64, now: Instant) {
        self.fallback_in_flight.insert(height, now);
        for (&(h, _), entry) in &mut self.blocks {
            if h == height && entry.completed.is_none() {
                entry.last_fallback_at = Some(now);
            }
        }
    }

    /// Clear the in-flight `0x74 WANT_BLOCK` fallback marker for `height` once the spawned task
    /// finishes (whether it succeeded or failed), allowing retry after the `4.0s` cooldown ONLY if
    /// `height` still has not committed (`#19`).
    pub fn mark_fallback_finished(&mut self, height: u64) {
        self.fallback_in_flight.remove(&height);
    }

    /// Returns `true` if a `0x74` fallback task for `height` is currently tracked as in-flight
    /// and younger than `FALLBACK_IN_FLIGHT_STALE_TIMEOUT`.
    pub fn is_fallback_in_flight(&self, height: u64, now: Instant) -> bool {
        self.fallback_in_flight
            .get(&height)
            .is_some_and(|&started_at| {
                now.saturating_duration_since(started_at) < FALLBACK_IN_FLIGHT_STALE_TIMEOUT
            })
    }

    /// Return heights (plus known full-block holders) of incomplete blocks that stalled
    /// (`>= BLOCK_FALLBACK_TIMEOUT` / `6.0s` without new shard progress) or exceeded the hard global
    /// assembly cap (`BLOCK_HARD_FALLBACK_TIMEOUT` / `15.0s`) and need `0x74 WANT_BLOCK` fallback!
    ///
    /// Coalesced to at most one in-flight `0x74` fallback task per height (`#19`): every returned
    /// height is immediately marked in `fallback_in_flight` and skipped on subsequent ticks until
    /// [`Self::mark_fallback_finished`], [`Self::prune_committed_through`], or
    /// `FALLBACK_IN_FLIGHT_STALE_TIMEOUT` (`30s`) clears it. Once cleared without commit, retries
    /// respect `BLOCK_FALLBACK_RETRY_COOLDOWN` (`4.0s`).
    pub fn take_fallback_heights(&mut self, now: Instant) -> Vec<(u64, Vec<NodeId>)> {
        self.fallback_in_flight.retain(|_, started_at| {
            now.saturating_duration_since(*started_at) < FALLBACK_IN_FLIGHT_STALE_TIMEOUT
        });
        let mut out = Vec::new();
        for (&(height, _), entry) in &mut self.blocks {
            if entry.completed.is_some() || self.fallback_in_flight.contains_key(&height) {
                continue;
            }
            let due = match entry.last_fallback_at {
                None => {
                    now.saturating_duration_since(entry.last_progress) >= BLOCK_FALLBACK_TIMEOUT
                        || now.saturating_duration_since(entry.first_seen)
                            >= BLOCK_HARD_FALLBACK_TIMEOUT
                }
                Some(prev) => now.saturating_duration_since(prev) >= BLOCK_FALLBACK_RETRY_COOLDOWN,
            };
            if due {
                entry.last_fallback_at = Some(now);
                self.fallback_in_flight.insert(height, now);
                // Prefer peers advertising the highest shard bitmask popcount (likely full block holders!)
                let mut holders: Vec<(u32, NodeId)> = entry
                    .peer_have
                    .iter()
                    .map(|(&p, &m)| (m.count_ones(), p))
                    .collect();
                holders.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
                out.push((height, holders.into_iter().map(|(_, p)| p).collect()));
            }
        }
        out
    }

    pub fn debug_summary(&self) -> String {
        let mut parts = Vec::new();
        for ((h, _), entry) in &self.blocks {
            let uniq = if let Some((_, _, all_shards)) = &entry.completed {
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

/// Local Geo-RTT `75% / 25%` neighbor selector (`SPEC-01 §3.1`, `SPEC-03 §1`).
/// Strictly local routing heuristic — NEVER enters consensus, state, or witness selection.
#[derive(Clone, Debug, Default)]
pub struct GeoRttSelector {
    ewma_rtt_ms: BTreeMap<NodeId, f64>,
}

impl GeoRttSelector {
    pub fn record_rtt(&mut self, peer: NodeId, rtt: Duration) {
        let sample = rtt.as_secs_f64() * 1000.0;
        if !self.ewma_rtt_ms.contains_key(&peer) && self.ewma_rtt_ms.len() >= MAX_GEO_RTT_ENTRIES {
            // F-24: Bound EWMA map by evicting the slowest/stalest peer entry.
            if let Some(slowest) = self
                .ewma_rtt_ms
                .iter()
                .max_by(|a, b| a.1.total_cmp(b.1).then_with(|| a.0.cmp(b.0)))
                .map(|(&id, _)| id)
            {
                self.ewma_rtt_ms.remove(&slowest);
            }
        }
        self.ewma_rtt_ms
            .entry(peer)
            .and_modify(|cur| *cur = 0.7 * *cur + 0.3 * sample)
            .or_insert(sample);
    }

    pub fn rtt_ms(&self, peer: &NodeId) -> f64 {
        self.ewma_rtt_ms.get(peer).copied().unwrap_or(500.0)
    }

    /// Select up to `count` peers from `candidates`:
    /// `75%` lowest EWMA RTT (ceil for `count <= 2`: 1 lowest RTT + 1 diverse high-RTT/bridge peer
    /// to prevent regional islands while preserving fast continental cut-through!).
    pub fn select_neighbors(&self, candidates: &[NodeId], count: usize, salt: u64) -> Vec<NodeId> {
        if count == 0 || candidates.is_empty() {
            return Vec::new();
        }
        let mut ranked: Vec<(NodeId, f64)> = candidates
            .iter()
            .map(|&id| (id, self.rtt_ms(&id)))
            .collect();
        ranked.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        if ranked.len() <= count {
            return ranked.into_iter().map(|(id, _)| id).collect();
        }

        let geo_slots = ((count * 3) / 4).max(1);
        // Pick `geo_slots` from the lowest-RTT half (salted slightly to prevent closed 2-3 node cycles!)
        let near_pool_len = (ranked.len() / 2).max(geo_slots).min(ranked.len());
        let near_start = if near_pool_len > geo_slots {
            (salt as usize) % (near_pool_len - geo_slots + 1)
        } else {
            0
        };
        let mut selected: Vec<NodeId> = Vec::with_capacity(count);
        for item in ranked.iter().skip(near_start).take(geo_slots) {
            selected.push(item.0);
        }
        let rest: Vec<NodeId> = ranked
            .iter()
            .map(|(id, _)| *id)
            .filter(|id| !selected.contains(id))
            .collect();
        let remaining_slots = count.saturating_sub(selected.len());
        if !rest.is_empty() && remaining_slots > 0 {
            let start = ((salt >> 7) as usize) % rest.len();
            for i in 0..remaining_slots.min(rest.len()) {
                selected.push(rest[(start + i) % rest.len()]);
            }
        }
        selected
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lemmarium_crypto::{
        BLS12_381_SIG_LEN, SEED_ALG_BLS12_381, SIG_ALG_ED25519, SeedReveal,
    };
    use lemmarium_protocol::types::{BlockHeader, FinalityCert};

    fn make_large_block(height: u64, proposer: NodeId) -> Block {
        // Populate executed_tx_refs so canonical body exceeds MAX_INLINE_BLOCK_BODY_BYTES (2 KiB)
        let mut body = BlockBody::default();
        for i in 0u32..100 {
            let h = sha256(&i.to_be_bytes());
            body.executed_tx_refs.push((h, h));
        }
        let header = BlockHeader {
            genesis_hash: [0x11; 32],
            block_height: height,
            prev_block_hash: [0x22; 32],
            orig_proposer_id: proposer,
            orig_round: 0,
            timestamp_utc: 1_700_000_000 + height,
            body_hash: body.body_hash(),
            proposer_bls_reveal: SeedReveal {
                seed_alg_id: SEED_ALG_BLS12_381,
                sig_bytes: vec![0u8; BLS12_381_SIG_LEN],
            },
            roster_merkle_root: [0u8; 32],
            stubs_merkle_root: [0u8; 32],
            goals_state_merkle_root: [0u8; 32],
            gas_state_merkle_root: [0u8; 32],
            next_block_seed: [0x33; 32],
            next_base_rate: 1,
            next_ema_base_rate: 1,
            next_transfer_fee_lemma: 1,
        };
        Block {
            header,
            body,
            finality_cert: FinalityCert {
                round: 0,
                precommits: Vec::new(),
            },
        }
    }

    /// Build a >512 KiB block that crosses `FEC_SINGLE_SHARD_THRESHOLD` (256 KiB) so RS-FEC
    /// produces `k >= 3, r >= 1` (`total_shards >= 4`) for genuine partial-shard testing.
    fn make_multi_shard_block(height: u64, proposer: NodeId) -> Block {
        let mut body = BlockBody::default();
        for i in 0u32..9_000 {
            let mut h = [0u8; 32];
            h[0..4].copy_from_slice(&i.to_be_bytes());
            h[4..12].copy_from_slice(&height.to_be_bytes());
            body.executed_tx_refs.push((h, h));
        }
        let header = BlockHeader {
            genesis_hash: [0x11; 32],
            block_height: height,
            prev_block_hash: [0x22; 32],
            orig_proposer_id: proposer,
            orig_round: 0,
            timestamp_utc: 1_700_000_000 + height,
            body_hash: body.body_hash(),
            proposer_bls_reveal: SeedReveal {
                seed_alg_id: SEED_ALG_BLS12_381,
                sig_bytes: vec![0u8; BLS12_381_SIG_LEN],
            },
            roster_merkle_root: [0u8; 32],
            stubs_merkle_root: [0u8; 32],
            goals_state_merkle_root: [0u8; 32],
            gas_state_merkle_root: [0u8; 32],
            next_block_seed: [0x33; 32],
            next_base_rate: 1,
            next_ema_base_rate: 1,
            next_transfer_fee_lemma: 1,
        };
        Block {
            header,
            body,
            finality_cert: FinalityCert {
                round: 0,
                precommits: Vec::new(),
            },
        }
    }

    #[test]
    fn s2d_rejects_equivocating_witness_blacklists_poisoned_set_and_recovers_honest() {
        let kp_prop = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x01; 32]).unwrap();
        let kp_byz = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x02; 32]).unwrap();
        let prop_id = kp_prop.public_key().derive_node_id();
        let byz_id = kp_byz.public_key().derive_node_id();
        let ctx = sha256(b"s2d-ctx");

        let blk = make_large_block(10, prop_id);
        let hh = blk.header.header_hash();
        let (honest_ann, honest_shards) =
            build_announce_and_shards(&blk, prop_id, &kp_prop, Network::Devnet, &ctx).unwrap();
        assert!(honest_ann.inline_body_opt.is_none());
        let fec = s2d_fec_params(honest_ann.body_cbor_len as usize).unwrap();

        // Byzantine witness constructs a poisoned shard set of the same body_cbor_len (valid hashes, wrong body_hash!)
        let bogus_raw = vec![0xAB; honest_ann.body_cbor_len as usize];
        let (_, bogus_shards) = s2d_rs_encode(&bogus_raw).unwrap();
        let mut poison_ann = honest_ann.clone();
        poison_ann.shard_hashes = bogus_shards.iter().map(|s| sha256(s)).collect();
        poison_ann.announce_signer_id = byz_id;

        let mut asm = S2dAssembler::new(16);
        // Register poisoned set first
        assert!(matches!(
            asm.on_verified_announce(poison_ann.clone(), fec),
            Ok(AnnounceOutcome::Registered { .. })
        ));
        // Same Byzantine witness attempting a 2nd distinct shard_set_id MUST be rejected (F-10)
        let mut byz_second = honest_ann.clone();
        byz_second.announce_signer_id = byz_id;
        assert!(asm.on_verified_announce(byz_second, fec).is_err());

        // Honest proposer registers honest shard set alongside poisoned set
        assert!(matches!(
            asm.on_verified_announce(honest_ann, fec),
            Ok(AnnounceOutcome::Registered { .. })
        ));

        // Feed k poisoned shards -> RS decode produces bogus_raw != body_hash -> poisoned set blacklisted!
        for (i, shard) in bogus_shards.iter().enumerate().take(fec.k) {
            let push = BlockShardPush {
                block_height: 10,
                header_hash: hh,
                shard_index: i as u8,
                shard_bytes: shard.clone(),
                announce_opt: None,
            };
            let res = asm.on_shard_push(byz_id, &push);
            if i + 1 < fec.k {
                assert!(matches!(res, Ok(ShardIngestOutcome::StoredNew { .. })));
            } else {
                assert_eq!(res.unwrap_err(), StreamStatus::InvalidMsg);
            }
        }
        // Re-announcing the blacklisted poisoned set is permanently rejected
        assert!(asm.on_verified_announce(poison_ann, fec).is_err());

        // Now feed k honest shards -> reconstructs cleanly!
        let mut reconstructed = false;
        for (i, shard) in honest_shards.iter().enumerate().take(fec.k) {
            let push = BlockShardPush {
                block_height: 10,
                header_hash: hh,
                shard_index: i as u8,
                shard_bytes: shard.clone(),
                announce_opt: None,
            };
            if let Ok(ShardIngestOutcome::Reconstructed { block, .. }) =
                asm.on_shard_push(prop_id, &push)
            {
                assert_eq!(block.header.header_hash(), hh);
                reconstructed = true;
            }
        }
        assert!(reconstructed);
    }

    #[test]
    fn s2d_prune_committed_and_clear_peer_have_work() {
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x03; 32]).unwrap();
        let pid = kp.public_key().derive_node_id();
        let peer_bad = [0x99; 32];
        let ctx = sha256(b"s2d-prune");

        let blk = make_large_block(7, pid);
        let hh = blk.header.header_hash();
        let (ann, _) = build_announce_and_shards(&blk, pid, &kp, Network::Devnet, &ctx).unwrap();
        let fec = s2d_fec_params(ann.body_cbor_len as usize).unwrap();

        let mut asm = S2dAssembler::new(8);
        asm.on_verified_announce(ann, fec).unwrap();
        asm.on_peer_have(peer_bad, 7, hh, 0b1111);
        assert!(asm.peer_already_has(7, &hh, &peer_bad, 0));

        asm.clear_peer_have_for_block(&peer_bad, 7, &hh);
        assert!(!asm.peer_already_has(7, &hh, &peer_bad, 0));
        assert!(asm.has_active_inflight());

        asm.prune_committed_through(7);
        assert!(!asm.has_active_inflight());
    }

    #[test]
    fn s2d_inline_small_block_reconstructs_immediately_and_marks_completed_r2a06() {
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x04; 32]).unwrap();
        let pid = kp.public_key().derive_node_id();
        let ctx = sha256(b"s2d-inline");

        let body = BlockBody::default();
        let header = BlockHeader {
            genesis_hash: [0x11; 32],
            block_height: 3,
            prev_block_hash: [0x22; 32],
            orig_proposer_id: pid,
            orig_round: 0,
            timestamp_utc: 1_700_000_003,
            body_hash: body.body_hash(),
            proposer_bls_reveal: SeedReveal {
                seed_alg_id: SEED_ALG_BLS12_381,
                sig_bytes: vec![0u8; BLS12_381_SIG_LEN],
            },
            roster_merkle_root: [0u8; 32],
            stubs_merkle_root: [0u8; 32],
            goals_state_merkle_root: [0u8; 32],
            gas_state_merkle_root: [0u8; 32],
            next_block_seed: [0x33; 32],
            next_base_rate: 1,
            next_ema_base_rate: 1,
            next_transfer_fee_lemma: 1,
        };
        let small_blk = Block {
            header,
            body,
            finality_cert: FinalityCert {
                round: 0,
                precommits: Vec::new(),
            },
        };
        let hh = small_blk.header.header_hash();
        let (ann, shards) =
            build_announce_and_shards(&small_blk, pid, &kp, Network::Devnet, &ctx).unwrap();
        assert!(ann.inline_body_opt.is_some());
        let fec = s2d_fec_params(ann.body_cbor_len as usize).unwrap();

        let mut asm = S2dAssembler::new(8);
        let out = asm.on_verified_announce(ann, fec).unwrap();
        match out {
            AnnounceOutcome::ReconstructedInline { block, all_shards } => {
                assert_eq!(block.header.header_hash(), hh);
                assert_eq!(all_shards, shards);
                assert_ne!(full_shard_bitmask(all_shards.len()), 0);
            }
            other => panic!("expected ReconstructedInline, got {other:?}"),
        }
        // Subsequent shard push for the already-completed inline block yields Duplicate
        let push = BlockShardPush {
            block_height: 3,
            header_hash: hh,
            shard_index: 0,
            shard_bytes: shards[0].clone(),
            announce_opt: None,
        };
        assert!(matches!(
            asm.on_shard_push(pid, &push),
            Ok(ShardIngestOutcome::Duplicate)
        ));
    }

    #[test]
    fn s2d_issue18_mark_completed_before_prune_preserves_servable_shards_and_emits_have() {
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x18; 32]).unwrap();
        let pid = kp.public_key().derive_node_id();
        let holder = [0x44; 32];
        let ctx = sha256(b"s2d-issue18");

        let blk = make_multi_shard_block(20, pid);
        let hh = blk.header.header_hash();
        let (ann, all_shards) =
            build_announce_and_shards(&blk, pid, &kp, Network::Devnet, &ctx).unwrap();
        assert!(ann.inline_body_opt.is_none());
        let fec = s2d_fec_params(ann.body_cbor_len as usize).unwrap();
        assert!(fec.k >= 3, "expected multi-shard RS-FEC block, got k={}", fec.k);
        let total = fec.total_shards();
        let expected_full_mask = full_shard_bitmask(total);

        let mut asm = S2dAssembler::new(16);
        assert!(matches!(
            asm.on_verified_announce(ann, fec),
            Ok(AnnounceOutcome::Registered { .. })
        ));
        // Feed only 2 partial shards (< k) so block remains incomplete and triggers fallback.
        for (idx, shard) in all_shards.iter().enumerate().take(2) {
            let push = BlockShardPush {
                block_height: 20,
                header_hash: hh,
                shard_index: idx as u8,
                shard_bytes: shard.clone(),
                announce_opt: None,
            };
            assert!(matches!(
                asm.on_shard_push(holder, &push),
                Ok(ShardIngestOutcome::StoredNew { .. })
            ));
        }
        asm.on_peer_have(holder, 20, hh, expected_full_mask);
        let geo = GeoRttSelector::default();
        let t_pull = Instant::now() + Duration::from_secs(1);
        let planned = asm.plan_rarest_pulls(t_pull, 2, &[holder], &geo);
        assert!(!planned.is_empty());
        let t_fb = t_pull + BLOCK_FALLBACK_TIMEOUT;
        let fallbacks = asm.take_fallback_heights(t_fb);
        assert_eq!(fallbacks.len(), 1);
        assert_eq!(fallbacks[0].0, 20);
        assert!(asm.is_fallback_in_flight(20, t_fb));

        // Also register an unrelated incomplete announcement at height 19 to ensure prune drops it.
        let old_incomplete = make_large_block(19, pid);
        let old_hh = old_incomplete.header.header_hash();
        let (old_ann, _) =
            build_announce_and_shards(&old_incomplete, pid, &kp, Network::Devnet, &ctx).unwrap();
        let old_fec = s2d_fec_params(old_ann.body_cbor_len as usize).unwrap();
        asm.on_verified_announce(old_ann, old_fec).unwrap();

        // Upgrade height 20 BEFORE prune_committed_through(20): emits full HAVE bitmap and clears
        // pending pulls/fallback state.
        let notify = asm
            .mark_completed_before_prune(20, hh, &blk)
            .expect("must emit full HAVE bitmap on fallback completion");
        assert_eq!(
            notify,
            ShardBitmapNotify {
                block_height: 20,
                header_hash: hh,
                have_bitmask: expected_full_mask,
            }
        );
        // Second call is idempotent (returns None so we never double-broadcast HAVE).
        assert!(asm.mark_completed_from_block(&blk).is_none());
        assert!(!asm.is_fallback_in_flight(20, t_fb));
        assert!(asm.inflight_pulls.is_empty());

        // Prune committed through 20: drops incomplete h=19, keeps completed servable h=20!
        asm.prune_committed_through(20);
        assert!(!asm.has_active_inflight());
        assert!(asm.get_shard(19, &old_hh, 0).is_none());

        // Downstream peers can pull EVERY shard (including shards 3..total never received via 0x79).
        for (idx, expected_shard) in all_shards.iter().enumerate() {
            let served = asm
                .get_shard(20, &hh, idx as u8)
                .expect("completed fallback block must serve all RS shards");
            assert_eq!(served, *expected_shard);
        }

        // Retained through recent servable window (20 + RECENT_SERVABLE_HEIGHTS == 28), then pruned at 29.
        asm.prune_committed_through(20 + RECENT_SERVABLE_HEIGHTS);
        assert!(asm.get_shard(20, &hh, 0).is_some());
        asm.prune_committed_through(20 + RECENT_SERVABLE_HEIGHTS + 1);
        assert!(asm.get_shard(20, &hh, 0).is_none());
        assert!(asm.completed_order.is_empty());
    }

    #[test]
    fn s2d_issue18_backward_compat_poisoned_set_and_validation() {
        let kp_prop = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x19; 32]).unwrap();
        let kp_byz = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x1A; 32]).unwrap();
        let prop_id = kp_prop.public_key().derive_node_id();
        let byz_id = kp_byz.public_key().derive_node_id();
        let ctx = sha256(b"s2d-issue18-compat");

        let blk = make_multi_shard_block(25, prop_id);
        let hh = blk.header.header_hash();
        let (honest_ann, honest_shards) =
            build_announce_and_shards(&blk, prop_id, &kp_prop, Network::Devnet, &ctx).unwrap();
        let fec = s2d_fec_params(honest_ann.body_cbor_len as usize).unwrap();
        assert!(fec.k >= 3, "expected multi-shard RS-FEC block, got k={}", fec.k);
        let expected_full_mask = full_shard_bitmask(honest_shards.len());

        // Untracked block (e.g. historical 0x74 catch-up sync) returns None without spamming HAVE.
        let mut asm = S2dAssembler::new(16);
        assert!(asm.mark_completed_from_block(&blk).is_none());

        // Register poisoned set first (with 2 poisoned shards so it would beat honest in preferred_shard_set),
        // then honest set alongside it.
        let bogus_raw = vec![0xCD; honest_ann.body_cbor_len as usize];
        let (_, bogus_shards) = s2d_rs_encode(&bogus_raw).unwrap();
        let mut poison_ann = honest_ann.clone();
        poison_ann.shard_hashes = bogus_shards.iter().map(|s| sha256(s)).collect();
        poison_ann.announce_signer_id = byz_id;

        asm.on_verified_announce(poison_ann.clone(), fec).unwrap();
        asm.on_verified_announce(honest_ann, fec).unwrap();
        for (i, shard) in bogus_shards.iter().enumerate().take(2) {
            let push = BlockShardPush {
                block_height: 25,
                header_hash: hh,
                shard_index: i as u8,
                shard_bytes: shard.clone(),
                announce_opt: None,
            };
            assert!(matches!(
                asm.on_shard_push(byz_id, &push),
                Ok(ShardIngestOutcome::StoredNew { .. })
            ));
        }

        // Corrupted block body or mismatched height/header_hash MUST be rejected.
        let mut bad_blk = blk.clone();
        bad_blk.body.executed_tx_refs.pop();
        assert!(asm.mark_completed_before_prune(25, hh, &bad_blk).is_none());
        assert!(asm.mark_completed_before_prune(26, hh, &blk).is_none());
        assert!(asm.mark_completed_before_prune(25, [0xEE; 32], &blk).is_none());

        // Backward-compatible `mark_completed_from_block` upgrades with honest shards, blacklists
        // the poisoned shard set, and survives `prune_committed_through(25)`.
        let (out_hh, out_mask) = asm
            .mark_completed_from_block(&blk)
            .expect("must upgrade tracked block");
        assert_eq!(out_hh, hh);
        assert_eq!(out_mask, expected_full_mask);
        asm.prune_committed_through(25);
        for (i, expected) in honest_shards.iter().enumerate() {
            assert_eq!(asm.get_shard(25, &hh, i as u8).unwrap(), *expected);
        }
    }

    #[test]
    fn s2d_issue19_fallback_coalescing_prevents_4s_stacking_and_retriggers_on_finish() {
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x1B; 32]).unwrap();
        let pid = kp.public_key().derive_node_id();
        let holder = [0x55; 32];
        let ctx = sha256(b"s2d-issue19");

        let blk = make_large_block(15, pid);
        let hh = blk.header.header_hash();
        let (ann, _) = build_announce_and_shards(&blk, pid, &kp, Network::Devnet, &ctx).unwrap();
        let fec = s2d_fec_params(ann.body_cbor_len as usize).unwrap();

        let mut asm = S2dAssembler::new(16);
        asm.on_verified_announce(ann, fec).unwrap();
        asm.on_peer_have(holder, 15, hh, 0xFFFF);

        let t0 = Instant::now();
        // Before BLOCK_FALLBACK_TIMEOUT (6s): no fallback emitted.
        assert!(
            asm.take_fallback_heights(t0 + Duration::from_secs(5))
                .is_empty()
        );

        // First due fallback fires at t1 = t0 + 6s and marks height 15 in-flight.
        let t1 = t0 + BLOCK_FALLBACK_TIMEOUT;
        let first = asm.take_fallback_heights(t1);
        assert_eq!(first, vec![(15, vec![holder])]);
        assert!(asm.is_fallback_in_flight(15, t1));

        // Advance across 1s ticks for 29 full seconds after t1 (35s total since announce, crossing
        // seven 4s retry intervals and BLOCK_HARD_FALLBACK_TIMEOUT): MUST emit ZERO extra triggers!
        let mut extra_triggers = 0usize;
        for secs in 1..30 {
            let tick = t1 + Duration::from_secs(secs);
            extra_triggers += asm.take_fallback_heights(tick).len();
        }
        assert_eq!(
            extra_triggers, 0,
            "in-flight fallback must never stack 4s retries"
        );
        assert!(asm.is_fallback_in_flight(15, t1 + Duration::from_secs(29)));

        // Once the in-flight 0x74 task finishes (without committing), the next due tick cleanly re-triggers!
        asm.mark_fallback_finished(15);
        assert!(!asm.is_fallback_in_flight(15, t1 + Duration::from_secs(29)));
        let t2 = t1 + Duration::from_secs(29);
        let second = asm.take_fallback_heights(t2);
        assert_eq!(second, vec![(15, vec![holder])]);
        assert!(asm.is_fallback_in_flight(15, t2));

        // Fast failure: if task finishes after 1s, 4s cooldown is still enforced before re-triggering.
        asm.mark_fallback_finished(15);
        assert!(
            asm.take_fallback_heights(t2 + Duration::from_secs(1))
                .is_empty()
        );
        assert!(
            asm.take_fallback_heights(t2 + Duration::from_secs(3))
                .is_empty()
        );
        let t3 = t2 + BLOCK_FALLBACK_RETRY_COOLDOWN;
        let third = asm.take_fallback_heights(t3);
        assert_eq!(third, vec![(15, vec![holder])]);

        // Safety stale-task timeout: if mark_fallback_finished is never called, after 30s it recovers.
        assert!(
            asm.take_fallback_heights(t3 + Duration::from_secs(29))
                .is_empty()
        );
        let t4 = t3 + FALLBACK_IN_FLIGHT_STALE_TIMEOUT;
        let fourth = asm.take_fallback_heights(t4);
        assert_eq!(fourth, vec![(15, vec![holder])]);

        // prune_committed_through clears fallback_in_flight <= committed height and keeps > committed height.
        asm.mark_fallback_started(16, t4);
        assert!(asm.is_fallback_in_flight(15, t4));
        assert!(asm.is_fallback_in_flight(16, t4));
        asm.prune_committed_through(15);
        assert!(!asm.is_fallback_in_flight(15, t4));
        assert!(asm.is_fallback_in_flight(16, t4));
    }
}
