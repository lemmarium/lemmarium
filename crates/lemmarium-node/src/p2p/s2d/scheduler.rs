//! Rarest-first S2d shard pull scheduler, per-peer `HAVE` tracking, backoff, and `0x74` fallback coalescing.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use lemmarium_crypto::{Hash32, NodeId};

use super::{
    BLOCK_FALLBACK_RETRY_COOLDOWN, BLOCK_FALLBACK_TIMEOUT, BLOCK_HARD_FALLBACK_TIMEOUT,
    FALLBACK_IN_FLIGHT_STALE_TIMEOUT, GeoRttSelector, MAX_GEO_RTT_ENTRIES,
    MAX_INFLIGHT_PULLS_PER_NODE, MAX_PEER_HAVE_PER_BLOCK, RECENT_SERVABLE_HEIGHTS, S2dAssembler,
};

impl S2dAssembler {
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
}
