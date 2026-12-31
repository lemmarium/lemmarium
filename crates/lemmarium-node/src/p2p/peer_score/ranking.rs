//! Peer ranking, dial/inbound admission checks, roster syncing, pruning, and eviction selection.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::time::Instant;

use iroh::EndpointId;
use lemmarium_crypto::NodeId;

use super::{
    MIN_CONNECTED_PEERS_FOR_SOFT_COOLDOWN, PeerScoreSummary, PeerScoreTable, decay_entry,
    initial_score_for,
};

/// Neutral RTT placeholder (ms) used in pull-ranking weight when a peer has no measured RTT yet.
const UNKNOWN_RTT_NEUTRAL_MS: f64 = 250.0;

/// RTT weighting divisor (`65 ms` = `1.0` score point) capped at `MAX_RTT_PENALTY_POINTS`.
const RTT_PENALTY_MS_PER_POINT: f64 = 65.0;

/// Cap on RTT influence in pull ranking (`12.0` pts) so healthy trans-oceanic bridges
/// (`+50 - 12 = +38`) always outrank flaky local nodes without losing intra-continent preference.
const MAX_RTT_PENALTY_POINTS: f64 = 12.0;

impl PeerScoreTable {
    /// Refresh cached `is_roster` flags across all tracked entries when the active on-chain
    /// `Roster` changes (so exited nodes become eligible for eviction when the table is full).
    pub fn sync_roster(&mut self, roster: &BTreeSet<NodeId>) {
        for (nid, entry) in &mut self.entries {
            entry.is_roster = roster.contains(nid);
        }
        self.recent_roster_failures.retain(|nid, _| roster.contains(nid));
        self.recent_roster_successes.retain(|nid, _| roster.contains(nid));
    }

    /// Purge expired `EndpointId` hard bans and stale local-outage rolling timestamps.
    pub fn prune_expired(&mut self, now: Instant) {
        self.banned_endpoints.retain(|_, until| *until > now);
        self.prune_recent_windows(now);
    }

    /// Raw hard-ban check for `nid` and/or `ep` (does NOT apply active-witness exemption).
    ///
    /// Soft `dial_cooldown_until` NEVER triggers a hard ban.
    pub fn is_hard_banned(
        &self,
        nid: Option<&NodeId>,
        ep: Option<&EndpointId>,
        now: Instant,
    ) -> bool {
        let nid_banned = nid
            .and_then(|id| self.entries.get(id))
            .is_some_and(|e| e.health.is_hard_banned_at(now));
        let ep_banned = ep
            .and_then(|id| self.banned_endpoints.get(id))
            .is_some_and(|&until| until > now);
        nid_banned || ep_banned
    }

    /// Inbound admission hard-ban check enforcing the active-witness safety red line (`TODO §2 #3`):
    ///
    /// - If `is_active_witness == true`, ALWAYS returns `false` so current/next-height witnesses'
    ///   lightweight `0x62 PREVOTE` / `0x63 PRECOMMIT` / `0x61 PROPOSE` connections are NEVER
    ///   dropped by a stale ban or network jitter (forged/malformed frames are still rejected by
    ///   per-message cryptographic verification).
    /// - Otherwise returns `true` iff `nid` or `ep` has an active explicit protocol-violation hard ban.
    /// - Soft `dial_cooldown_until` NEVER blocks inbound handshakes.
    pub fn is_hard_banned_for_inbound(
        &self,
        nid: Option<&NodeId>,
        ep: Option<&EndpointId>,
        is_active_witness: bool,
        now: Instant,
    ) -> bool {
        if is_active_witness {
            return false;
        }
        self.is_hard_banned(nid, ep, now)
    }

    /// Returns `true` iff `nid` is currently in soft network-degradation cooldown (`dial_cooldown_until > now`).
    pub fn is_soft_isolated(&self, nid: &NodeId, now: Instant) -> bool {
        self.entries
            .get(nid)
            .is_some_and(|e| e.health.is_soft_isolated_at(now))
    }

    /// Returns `true` iff outbound non-witness dialing / primary data-pull selection should skip
    /// `nid` at `now` (due to either active soft `dial_cooldown_until` OR active `hard_ban_until`).
    pub fn is_dial_cooled_down(&self, nid: &NodeId, now: Instant) -> bool {
        self.entries
            .get(nid)
            .is_some_and(|e| e.health.is_soft_isolated_at(now) || e.health.is_hard_banned_at(now))
    }

    /// Starvation-aware outbound dial check:
    /// - Active explicit protocol-violation `hard_ban_until` ALWAYS blocks outbound non-witness dials.
    /// - Soft `dial_cooldown_until` blocks outbound dials ONLY when the local node already maintains
    ///   at least `MIN_CONNECTED_PEERS_FOR_SOFT_COOLDOWN` (`3`) live connections, preventing a
    ///   recovering post-outage node from locking itself out of the network!
    pub fn should_block_outbound_dial(
        &self,
        nid: &NodeId,
        ep: Option<&EndpointId>,
        live_connected_peers: usize,
        now: Instant,
    ) -> bool {
        if self.is_hard_banned(Some(nid), ep, now) {
            return true;
        }
        if live_connected_peers < MIN_CONNECTED_PEERS_FOR_SOFT_COOLDOWN {
            return false;
        }
        self.is_soft_isolated(nid, now)
    }

    /// Rank candidate peers for data pulls (`S2d` shards, `0x65` proposals, `0x74` block sync):
    ///
    /// - Excludes actively hard-banned peers.
    /// - Places healthy (non-banned, non-cooled-down) peers FIRST, sorted by descending effective
    ///   rank (`score` weighted with ascending `ewma_rtt_ms`).
    /// - Places soft-cooled-down peers AFTER healthy peers as a last-resort fallback.
    /// - Deduplicates `candidates` deterministically.
    pub fn rank_peers_for_pull(
        &mut self,
        candidates: &[NodeId],
        roster: &BTreeSet<NodeId>,
        now: Instant,
    ) -> Vec<NodeId> {
        let mut seen = BTreeSet::new();
        let mut ranked: Vec<(u8, f64, f64, f64, NodeId)> = Vec::with_capacity(candidates.len());

        for &nid in candidates {
            if !seen.insert(nid) {
                continue;
            }
            let is_roster = roster.contains(&nid);
            let (tier, score, rtt_opt) = if let Some(entry) = self.entries.get_mut(&nid) {
                entry.is_roster = is_roster;
                decay_entry(&mut entry.health, now);
                if entry.health.is_hard_banned_at(now) {
                    continue;
                }
                let tier = u8::from(entry.health.is_soft_isolated_at(now));
                (tier, entry.health.score, entry.health.ewma_rtt_ms)
            } else {
                (0u8, initial_score_for(is_roster), None)
            };

            let rtt_for_weight = rtt_opt.unwrap_or(UNKNOWN_RTT_NEUTRAL_MS);
            let rtt_penalty = (rtt_for_weight / RTT_PENALTY_MS_PER_POINT).min(MAX_RTT_PENALTY_POINTS);
            let effective_rank = score - rtt_penalty;
            let rtt_tie = rtt_opt.unwrap_or(f64::INFINITY);
            ranked.push((tier, effective_rank, score, rtt_tie, nid));
        }

        ranked.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| b.1.total_cmp(&a.1))
                .then_with(|| b.2.total_cmp(&a.2))
                .then_with(|| a.3.total_cmp(&b.3))
                .then_with(|| a.4.cmp(&b.4))
        });

        ranked.into_iter().map(|(_, _, _, _, nid)| nid).collect()
    }

    /// Select an eviction victim when connection slots are full:
    ///
    /// - NEVER returns any `nid` in `protected_witnesses`.
    /// - Prefers evicting the lowest-score non-roster peer first (hard-banned first within group).
    /// - Falls back to evicting the lowest-score non-witness roster peer only if no non-roster
    ///   candidate is connected.
    pub fn pick_eviction_victim(
        &mut self,
        connected: &[NodeId],
        protected_witnesses: &BTreeSet<NodeId>,
        roster: &BTreeSet<NodeId>,
        now: Instant,
    ) -> Option<NodeId> {
        let mut best: Option<(EvictionKey, NodeId)> = None;

        for &nid in connected {
            if protected_witnesses.contains(&nid) {
                continue;
            }
            let is_roster = roster.contains(&nid);
            let (is_hard_banned, is_soft_isolated, score, rtt_opt) =
                if let Some(entry) = self.entries.get_mut(&nid) {
                    entry.is_roster = is_roster;
                    decay_entry(&mut entry.health, now);
                    (
                        entry.health.is_hard_banned_at(now),
                        entry.health.is_soft_isolated_at(now),
                        entry.health.score,
                        entry.health.ewma_rtt_ms,
                    )
                } else {
                    (false, false, initial_score_for(is_roster), None)
                };

            // Smaller key = evicted FIRST:
            // 1. non-roster (`false`) before roster (`true`)
            // 2. hard-banned (`false`) before non-banned (`true`)
            // 3. lower `score` first
            // 4. soft-isolated (`false`) before healthy (`true`)
            // 5. slower (higher) RTT first (so negate RTT)
            // 6. deterministic `NodeId`
            let key = EvictionKey {
                is_roster,
                not_hard_banned: !is_hard_banned,
                score,
                not_soft_isolated: !is_soft_isolated,
                neg_rtt: -rtt_opt.unwrap_or(0.0),
                nid,
            };

            let replace = match &best {
                None => true,
                Some((cur_key, _)) => key.cmp_eviction(cur_key) == Ordering::Less,
            };
            if replace {
                best = Some((key, nid));
            }
        }

        best.map(|(_, nid)| nid)
    }

    /// Summarize tracked peer health categories at `now` (`healthy + soft_isolated + hard_banned == tracked`).
    pub fn summary(&self, now: Instant) -> PeerScoreSummary {
        let mut summary = PeerScoreSummary {
            tracked: self.entries.len(),
            healthy: 0,
            soft_isolated: 0,
            hard_banned: 0,
        };
        for entry in self.entries.values() {
            if entry.health.is_hard_banned_at(now) {
                summary.hard_banned += 1;
            } else if entry.health.is_soft_isolated_at(now) {
                summary.soft_isolated += 1;
            } else {
                summary.healthy += 1;
            }
        }
        summary
    }
}

struct EvictionKey {
    is_roster: bool,
    not_hard_banned: bool,
    score: f64,
    not_soft_isolated: bool,
    neg_rtt: f64,
    nid: NodeId,
}

impl EvictionKey {
    fn cmp_eviction(&self, other: &Self) -> Ordering {
        self.is_roster
            .cmp(&other.is_roster)
            .then_with(|| self.not_hard_banned.cmp(&other.not_hard_banned))
            .then_with(|| self.score.total_cmp(&other.score))
            .then_with(|| self.not_soft_isolated.cmp(&other.not_soft_isolated))
            .then_with(|| self.neg_rtt.total_cmp(&other.neg_rtt))
            .then_with(|| self.nid.cmp(&other.nid))
    }
}
