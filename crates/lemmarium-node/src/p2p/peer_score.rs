//! Unified local subjective `PeerScoreTable` (`TODO-peer-score-table.md`).
//!
//! Pure local node policy — never modifies on-chain consensus state or wire formats,
//! and NEVER broadcasts peer complaints across nodes.
//!
//! Safety boundaries:
//! 1. **Local-only subjective scoring**: scores reflect only direct local observations.
//! 2. **Strict separation between network jitter (soft isolation) and protocol violations (hard ban)**:
//!    - Timeouts, disconnects, and churn decrement score and trigger an exponential
//!      `dial_cooldown_until` (`15s -> 30s -> 60s -> 180s -> 300s`), NEVER setting `hard_ban_until`.
//!    - Explicit cryptographic/framing protocol violations set `score = -100.0` and trigger
//!      an exponential `hard_ban_until` (`10m -> 20m -> 40m -> 60m`) on both `NodeId` and `EndpointId`.
//! 3. **Active witness safety red line**: current/next-height active witnesses are NEVER blocked
//!    on inbound connections (`is_hard_banned_for_inbound(..., is_active_witness = true, _) == false`)
//!    and NEVER chosen by `pick_eviction_victim`, preventing consensus self-lock.
//! 4. **Bounded memory**: `MAX_PEER_SCORE_ENTRIES = 4_096` and `MAX_BANNED_ENDPOINTS = 4_096`,
//!    preserving on-chain `Roster` entries over unbonded peers on eviction.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use iroh::EndpointId;
use lemmarium_crypto::NodeId;

/// Hard upper bound on tracked `NodeId` entries in `PeerScoreTable`.
pub const MAX_PEER_SCORE_ENTRIES: usize = 4_096;

/// Hard upper bound on `EndpointId` hard-ban entries.
pub const MAX_BANNED_ENDPOINTS: usize = 4_096;

/// Lower bound of a peer's local subjective score.
pub const SCORE_MIN: f64 = -100.0;

/// Upper bound of a peer's local subjective score.
pub const SCORE_MAX: f64 = 100.0;

/// Initial score for a newly observed on-chain `Roster` peer.
pub const INITIAL_ROSTER_SCORE: f64 = 0.0;

/// Initial score for a newly observed unbonded (non-roster) peer.
pub const INITIAL_UNBONDED_SCORE: f64 = -10.0;

/// Time interval (seconds) for `1.0` point of gentle score decay toward `0.0`.
pub const DECAY_INTERVAL_SECS: f64 = 60.0;

/// EWMA smoothing factor for observed peer RTT samples.
pub const EWMA_RTT_ALPHA: f64 = 0.25;

/// Score threshold at or below which soft network degradation triggers `dial_cooldown_until`.
pub const SOFT_COOLDOWN_SCORE_THRESHOLD: f64 = -30.0;

/// Consecutive soft failure count at or above which soft degradation triggers `dial_cooldown_until`.
pub const SOFT_COOLDOWN_FAILURE_THRESHOLD: u32 = 3;

/// Positive score delta for a valid `S2d` shard delivery.
pub const SCORE_DELTA_SHARD_DELIVERED: f64 = 2.0;

/// Positive score delta for a valid `0x74/0x75` full block or sync delivery.
pub const SCORE_DELTA_BLOCK_DELIVERED: f64 = 5.0;

/// Positive score delta for a valid `0x65` proposal pull delivery.
pub const SCORE_DELTA_PROPOSAL_DELIVERED: f64 = 4.0;

/// Positive score delta for sustained healthy online heartbeat ticks.
pub const SCORE_DELTA_HEARTBEAT: f64 = 1.0;

/// Soft score penalty for a request timeout (`S2d` / `0x74` / `0x65`).
pub const SCORE_DELTA_TIMEOUT: f64 = -8.0;

/// Soft score penalty for an unexpected disconnect or half-open dead connection.
pub const SCORE_DELTA_DISCONNECT: f64 = -12.0;

/// Soft score penalty for rapid reconnect churn.
pub const SCORE_DELTA_CHURN: f64 = -10.0;

/// Exponential soft dial-cooldown ladder in seconds (`15s, 30s, 60s, 180s, 300s`).
pub const SOFT_COOLDOWN_LADDER_SECS: [u64; 5] = [15, 30, 60, 180, 300];

/// Exponential protocol-violation hard-ban ladder in seconds (`10m, 20m, 40m, 60m`).
pub const HARD_BAN_LADDER_SECS: [u64; 4] = [10 * 60, 20 * 60, 40 * 60, 60 * 60];

/// Neutral RTT placeholder (ms) used in pull-ranking weight when a peer has no measured RTT yet.
const UNKNOWN_RTT_NEUTRAL_MS: f64 = 250.0;

/// RTT weighting divisor (`50 ms` = `1.0` score point) capped at `MAX_RTT_PENALTY_POINTS`.
const RTT_PENALTY_MS_PER_POINT: f64 = 50.0;

/// Cap on RTT influence in pull ranking so a fast flaky peer cannot outrank a healthy WAN peer.
const MAX_RTT_PENALTY_POINTS: f64 = 20.0;

/// High-level observability snapshot of `PeerScoreTable` state (safe for local Admin RPC / metrics).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PeerScoreSummary {
    pub tracked: usize,
    pub healthy: usize,
    pub soft_isolated: usize,
    pub hard_banned: usize,
}

/// Per-peer local subjective health metrics tracked by `PeerScoreTable`.
#[derive(Clone, Debug)]
pub struct PeerHealth {
    pub score: f64,
    pub ewma_rtt_ms: Option<f64>,
    pub consecutive_failures: u32,
    pub dial_cooldown_until: Option<Instant>,
    pub hard_ban_until: Option<Instant>,
    pub ban_strikes: u32,
    pub last_updated: Instant,
    pub last_success: Option<Instant>,
}

impl PeerHealth {
    /// Construct a fresh `PeerHealth` with `initial_score` clamped to `[SCORE_MIN, SCORE_MAX]`.
    pub fn new(initial_score: f64, now: Instant) -> Self {
        let clamped = if initial_score.is_finite() {
            initial_score.clamp(SCORE_MIN, SCORE_MAX)
        } else {
            0.0
        };
        Self {
            score: clamped,
            ewma_rtt_ms: None,
            consecutive_failures: 0,
            dial_cooldown_until: None,
            hard_ban_until: None,
            ban_strikes: 0,
            last_updated: now,
            last_success: None,
        }
    }

    /// Returns `true` iff this peer is currently inside a soft dial-cooldown window at `now`.
    #[inline]
    pub fn is_soft_isolated_at(&self, now: Instant) -> bool {
        self.dial_cooldown_until.is_some_and(|until| until > now)
    }

    /// Returns `true` iff this peer is currently inside an explicit protocol-violation hard ban at `now`.
    #[inline]
    pub fn is_hard_banned_at(&self, now: Instant) -> bool {
        self.hard_ban_until.is_some_and(|until| until > now)
    }
}

/// Apply gentle linear time decay (`1.0` score point per `60s` elapsed) toward `0.0`.
///
/// Never overshoots `0.0` and is a no-op if `now <= entry.last_updated`.
pub fn decay_entry(entry: &mut PeerHealth, now: Instant) {
    let Some(elapsed) = now.checked_duration_since(entry.last_updated) else {
        return;
    };
    if elapsed.is_zero() {
        return;
    }
    let delta = elapsed.as_secs_f64() / DECAY_INTERVAL_SECS;
    if entry.score > 0.0 {
        entry.score = (entry.score - delta).max(0.0);
    } else if entry.score < 0.0 {
        entry.score = (entry.score + delta).min(0.0);
    }
    entry.last_updated = now;
}

#[derive(Clone, Debug)]
struct PeerScoreEntry {
    health: PeerHealth,
    is_roster: bool,
}

/// Bounded local subjective peer reputation, RTT, soft-cooldown, and hard-ban table.
#[derive(Clone, Debug, Default)]
pub struct PeerScoreTable {
    entries: BTreeMap<NodeId, PeerScoreEntry>,
    banned_endpoints: BTreeMap<EndpointId, Instant>,
}

impl PeerScoreTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn banned_endpoints_len(&self) -> usize {
        self.banned_endpoints.len()
    }

    /// Inspect raw tracked `PeerHealth` for `nid` (without applying decay mutation).
    pub fn get(&self, nid: &NodeId) -> Option<&PeerHealth> {
        self.entries.get(nid).map(|e| &e.health)
    }

    /// Read-only preview of a peer's effective decayed score at `now`.
    pub fn score_of(&self, nid: &NodeId, is_roster: bool, now: Instant) -> f64 {
        match self.entries.get(nid) {
            Some(e) => decayed_score_readonly(&e.health, now),
            None => initial_score_for(is_roster),
        }
    }

    /// Refresh cached `is_roster` flags across all tracked entries when the active on-chain
    /// `Roster` changes (so exited nodes become eligible for eviction when the table is full).
    pub fn sync_roster(&mut self, roster: &BTreeSet<NodeId>) {
        for (nid, entry) in &mut self.entries {
            entry.is_roster = roster.contains(nid);
        }
    }

    /// Purge expired `EndpointId` hard bans to reclaim table slots proactively.
    pub fn prune_expired(&mut self, now: Instant) {
        self.banned_endpoints.retain(|_, until| *until > now);
    }

    /// Record valid `S2d` shard delivery (`+2.0`, resets soft failure counter & cooldown, updates EWMA RTT).
    pub fn record_shard_delivered(
        &mut self,
        nid: NodeId,
        is_roster: bool,
        rtt_ms: Option<f64>,
        now: Instant,
    ) {
        self.record_positive(nid, is_roster, SCORE_DELTA_SHARD_DELIVERED, rtt_ms, now);
    }

    /// Record valid `0x74/0x75` full block / sync delivery (`+5.0`, resets failures & cooldown, updates EWMA RTT).
    pub fn record_block_delivered(
        &mut self,
        nid: NodeId,
        is_roster: bool,
        rtt_ms: Option<f64>,
        now: Instant,
    ) {
        self.record_positive(nid, is_roster, SCORE_DELTA_BLOCK_DELIVERED, rtt_ms, now);
    }

    /// Record valid `0x65` proposal pull delivery (`+4.0`, resets failures & cooldown, updates EWMA RTT).
    pub fn record_proposal_delivered(
        &mut self,
        nid: NodeId,
        is_roster: bool,
        rtt_ms: Option<f64>,
        now: Instant,
    ) {
        self.record_positive(nid, is_roster, SCORE_DELTA_PROPOSAL_DELIVERED, rtt_ms, now);
    }

    /// Record sustained healthy online connection heartbeat (`+1.0`, resets failures & cooldown).
    pub fn record_healthy_heartbeat(&mut self, nid: NodeId, is_roster: bool, now: Instant) {
        self.record_positive(nid, is_roster, SCORE_DELTA_HEARTBEAT, None, now);
    }

    /// Record an observed RTT sample (e.g. from `0x40` handshake) without altering score or failure counters.
    pub fn record_rtt_sample(&mut self, nid: NodeId, is_roster: bool, rtt_ms: f64, now: Instant) {
        let Some(health) = self.ensure_entry(nid, is_roster, now) else {
            return;
        };
        decay_entry(health, now);
        update_ewma_rtt(&mut health.ewma_rtt_ms, Some(rtt_ms));
    }

    /// Record a soft request timeout (`-8.0`, increments `consecutive_failures`, exponential dial cooldown;
    /// NEVER sets `hard_ban_until`).
    pub fn record_timeout(&mut self, nid: NodeId, is_roster: bool, now: Instant) {
        self.record_soft_degradation(nid, is_roster, SCORE_DELTA_TIMEOUT, now);
    }

    /// Record an unexpected disconnect or dead/half-open link (`-12.0`, increments `consecutive_failures`,
    /// exponential dial cooldown; NEVER sets `hard_ban_until`).
    pub fn record_disconnect_or_dead(&mut self, nid: NodeId, is_roster: bool, now: Instant) {
        self.record_soft_degradation(nid, is_roster, SCORE_DELTA_DISCONNECT, now);
    }

    /// Record rapid reconnect churn (`-10.0`, increments `consecutive_failures`, exponential dial cooldown;
    /// NEVER sets `hard_ban_until`).
    pub fn record_churn(&mut self, nid: NodeId, is_roster: bool, now: Instant) {
        self.record_soft_degradation(nid, is_roster, SCORE_DELTA_CHURN, now);
    }

    /// Record an explicit cryptographic/framing protocol violation (forged signature, poisoned shard,
    /// invalid frame bomb, illegal state-machine frame).
    ///
    /// Sets `score = -100.0`, increments `ban_strikes`, applies exponential `hard_ban_until`
    /// (`10m -> 20m -> 40m -> 60m`) on `nid`, and also records `ep_opt` in `banned_endpoints`.
    pub fn record_protocol_violation(
        &mut self,
        nid: NodeId,
        ep_opt: Option<EndpointId>,
        is_roster: bool,
        now: Instant,
    ) {
        let ban_until = if let Some(health) = self.ensure_entry(nid, is_roster, now) {
            decay_entry(health, now);
            health.score = SCORE_MIN;
            health.ban_strikes = health.ban_strikes.saturating_add(1);
            let idx = (health.ban_strikes.saturating_sub(1) as usize)
                .min(HARD_BAN_LADDER_SECS.len() - 1);
            let until = now + Duration::from_secs(HARD_BAN_LADDER_SECS[idx]);
            health.hard_ban_until = Some(health.hard_ban_until.map_or(until, |prev| prev.max(until)));
            health.last_updated = now;
            until
        } else {
            now + Duration::from_secs(HARD_BAN_LADDER_SECS[0])
        };

        if let Some(ep) = ep_opt {
            self.insert_banned_endpoint(ep, ban_until, now);
        }
    }

    /// Record a pre-authentication protocol violation where only the transport `EndpointId` is known
    /// (e.g. malformed `0x40 PEER_HELLO` frame bomb before `NodeId` verification).
    ///
    /// Escalates the endpoint ban duration across `10m -> 20m -> 40m -> 60m`.
    pub fn record_endpoint_protocol_violation(&mut self, ep: EndpointId, now: Instant) {
        let next_secs = match self.banned_endpoints.get(&ep).copied() {
            Some(prev) if prev > now => {
                let rem = prev.duration_since(now).as_secs();
                if rem <= HARD_BAN_LADDER_SECS[0] {
                    HARD_BAN_LADDER_SECS[1]
                } else if rem <= HARD_BAN_LADDER_SECS[1] {
                    HARD_BAN_LADDER_SECS[2]
                } else {
                    HARD_BAN_LADDER_SECS[3]
                }
            }
            _ => HARD_BAN_LADDER_SECS[0],
        };
        let ban_until = now + Duration::from_secs(next_secs);
        self.insert_banned_endpoint(ep, ban_until, now);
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

    fn record_positive(
        &mut self,
        nid: NodeId,
        is_roster: bool,
        delta: f64,
        rtt_ms: Option<f64>,
        now: Instant,
    ) {
        let Some(health) = self.ensure_entry(nid, is_roster, now) else {
            return;
        };
        decay_entry(health, now);
        health.score = (health.score + delta).clamp(SCORE_MIN, SCORE_MAX);
        health.consecutive_failures = 0;
        health.dial_cooldown_until = None;
        update_ewma_rtt(&mut health.ewma_rtt_ms, rtt_ms);
        health.last_success = Some(now);
        health.last_updated = now;
    }

    fn record_soft_degradation(&mut self, nid: NodeId, is_roster: bool, delta: f64, now: Instant) {
        let Some(health) = self.ensure_entry(nid, is_roster, now) else {
            return;
        };
        decay_entry(health, now);
        health.score = (health.score + delta).clamp(SCORE_MIN, SCORE_MAX);
        health.consecutive_failures = health.consecutive_failures.saturating_add(1);
        if health.score <= SOFT_COOLDOWN_SCORE_THRESHOLD
            || health.consecutive_failures >= SOFT_COOLDOWN_FAILURE_THRESHOLD
        {
            let idx = (health
                .consecutive_failures
                .saturating_sub(SOFT_COOLDOWN_FAILURE_THRESHOLD) as usize)
                .min(SOFT_COOLDOWN_LADDER_SECS.len() - 1);
            let cooldown_until = now + Duration::from_secs(SOFT_COOLDOWN_LADDER_SECS[idx]);
            health.dial_cooldown_until = Some(
                health
                    .dial_cooldown_until
                    .map_or(cooldown_until, |prev| prev.max(cooldown_until)),
            );
        }
        health.last_updated = now;
    }

    fn ensure_entry(&mut self, nid: NodeId, is_roster: bool, now: Instant) -> Option<&mut PeerHealth> {
        if !self.entries.contains_key(&nid) {
            if self.entries.len() >= MAX_PEER_SCORE_ENTRIES {
                let victim = self
                    .entries
                    .iter()
                    .filter(|(_, e)| !e.is_roster && !e.health.is_hard_banned_at(now))
                    .min_by_key(|(id, e)| (e.health.last_updated, **id))
                    .or_else(|| {
                        self.entries
                            .iter()
                            .filter(|(_, e)| !e.is_roster)
                            .min_by_key(|(id, e)| (e.health.last_updated, **id))
                    })
                    .or_else(|| {
                        if is_roster {
                            self.entries
                                .iter()
                                .min_by_key(|(id, e)| (e.health.last_updated, **id))
                        } else {
                            None
                        }
                    })
                    .map(|(&id, _)| id);

                let victim_id = victim?;
                self.entries.remove(&victim_id);
            }
            self.entries.insert(
                nid,
                PeerScoreEntry {
                    health: PeerHealth::new(initial_score_for(is_roster), now),
                    is_roster,
                },
            );
        }
        let slot = self.entries.get_mut(&nid)?;
        slot.is_roster = is_roster;
        Some(&mut slot.health)
    }

    fn insert_banned_endpoint(&mut self, ep: EndpointId, ban_until: Instant, now: Instant) {
        if let Some(existing) = self.banned_endpoints.get_mut(&ep) {
            if ban_until > *existing {
                *existing = ban_until;
            }
            return;
        }
        if self.banned_endpoints.len() >= MAX_BANNED_ENDPOINTS {
            self.banned_endpoints.retain(|_, until| *until > now);
        }
        if self.banned_endpoints.len() >= MAX_BANNED_ENDPOINTS
            && let Some(earliest) = self
                .banned_endpoints
                .iter()
                .min_by_key(|(id, until)| (**until, **id))
                .map(|(&id, _)| id)
        {
            self.banned_endpoints.remove(&earliest);
        }
        self.banned_endpoints.insert(ep, ban_until);
    }
}

#[inline]
fn initial_score_for(is_roster: bool) -> f64 {
    if is_roster {
        INITIAL_ROSTER_SCORE
    } else {
        INITIAL_UNBONDED_SCORE
    }
}

fn decayed_score_readonly(health: &PeerHealth, now: Instant) -> f64 {
    let Some(elapsed) = now.checked_duration_since(health.last_updated) else {
        return health.score;
    };
    if elapsed.is_zero() {
        return health.score;
    }
    let delta = elapsed.as_secs_f64() / DECAY_INTERVAL_SECS;
    if health.score > 0.0 {
        (health.score - delta).max(0.0)
    } else if health.score < 0.0 {
        (health.score + delta).min(0.0)
    } else {
        0.0
    }
}

fn update_ewma_rtt(ewma: &mut Option<f64>, rtt_ms: Option<f64>) {
    if let Some(sample) = rtt_ms
        && sample.is_finite()
        && sample >= 0.0
    {
        *ewma = Some(match *ewma {
            Some(prev) => (1.0 - EWMA_RTT_ALPHA) * prev + EWMA_RTT_ALPHA * sample,
            None => sample,
        });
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

#[cfg(test)]
mod tests {
    use super::*;
    use lemmarium_crypto::sha256;

    fn make_node_id(n: u32) -> NodeId {
        sha256(&n.to_be_bytes())
    }

    fn make_endpoint_id(n: u32) -> EndpointId {
        iroh::SecretKey::from_bytes(&sha256(&n.to_le_bytes())).public()
    }

    #[test]
    fn score_bounds_initial_values_and_gentle_decay_toward_zero() {
        let mut table = PeerScoreTable::new();
        let t0 = Instant::now();
        let roster_peer = make_node_id(1);
        let unbonded_peer = make_node_id(2);

        // Initial score previews before insertion
        assert_eq!(table.score_of(&roster_peer, true, t0), 0.0);
        assert_eq!(table.score_of(&unbonded_peer, false, t0), -10.0);

        // Positive cap at +100.0 + EWMA RTT tracking (alpha = 0.25)
        for i in 0..30 {
            table.record_block_delivered(roster_peer, true, Some(100.0), t0);
            if i == 0 {
                assert_eq!(table.get(&roster_peer).unwrap().score, 5.0);
                assert_eq!(table.get(&roster_peer).unwrap().ewma_rtt_ms, Some(100.0));
            }
        }
        assert_eq!(table.get(&roster_peer).unwrap().score, 100.0);
        table.record_shard_delivered(roster_peer, true, Some(200.0), t0);
        // EWMA: 0.75 * 100 + 0.25 * 200 = 125.0
        assert!((table.get(&roster_peer).unwrap().ewma_rtt_ms.unwrap() - 125.0).abs() < 1e-9);
        assert_eq!(table.get(&roster_peer).unwrap().score, 100.0);

        // Unbonded peer starts at -10.0; one heartbeat bumps to -9.0
        table.record_healthy_heartbeat(unbonded_peer, false, t0);
        assert_eq!(table.get(&unbonded_peer).unwrap().score, -9.0);

        // Gentle decay: 1.0 point per 60s toward 0.0 (never overshoots 0.0)
        let t_5m = t0 + Duration::from_secs(300);
        assert!((table.score_of(&roster_peer, true, t_5m) - 95.0).abs() < 1e-9);
        assert!((table.score_of(&unbonded_peer, false, t_5m) - (-4.0)).abs() < 1e-9);

        let t_long = t0 + Duration::from_secs(60 * 200);
        let mut h_pos = table.get(&roster_peer).unwrap().clone();
        let mut h_neg = table.get(&unbonded_peer).unwrap().clone();
        decay_entry(&mut h_pos, t_long);
        decay_entry(&mut h_neg, t_long);
        assert_eq!(h_pos.score, 0.0);
        assert_eq!(h_neg.score, 0.0);

        // Lower bound clamp at -100.0
        for _ in 0..20 {
            table.record_disconnect_or_dead(unbonded_peer, false, t0);
        }
        assert_eq!(table.get(&unbonded_peer).unwrap().score, -100.0);
    }

    #[test]
    fn soft_exponential_cooldown_never_hard_bans_and_recovers_on_delivery() {
        let mut table = PeerScoreTable::new();
        let t0 = Instant::now();
        let peer = make_node_id(10);

        // First 2 timeouts: consecutive_failures = 1, 2; score = -8, -16 -> NO cooldown yet
        table.record_timeout(peer, true, t0);
        assert!(!table.is_dial_cooled_down(&peer, t0));
        assert!(!table.is_hard_banned(Some(&peer), None, t0));

        table.record_timeout(peer, true, t0);
        assert!(!table.is_dial_cooled_down(&peer, t0));

        // 3rd..8th timeouts: exponential cooldown ladder 15s, 30s, 60s, 180s, 300s, 300s
        let expected_secs = [15u64, 30, 60, 180, 300, 300];
        let mut now = t0;
        for &secs in &expected_secs {
            table.record_timeout(peer, true, now);
            let h = table.get(&peer).unwrap();
            assert_eq!(h.hard_ban_until, None, "soft failures must NEVER hard-ban");
            assert_eq!(h.dial_cooldown_until, Some(now + Duration::from_secs(secs)));
            assert!(table.is_dial_cooled_down(&peer, now));
            assert!(table.is_soft_isolated(&peer, now));
            assert!(!table.is_hard_banned_for_inbound(Some(&peer), None, false, now));
            // Advance past cooldown for next failure probe
            now += Duration::from_secs(secs + 1);
            assert!(!table.is_dial_cooled_down(&peer, now));
        }

        // Valid delivery immediately clears consecutive_failures and active cooldown
        table.record_churn(peer, true, now);
        assert!(table.is_dial_cooled_down(&peer, now));
        table.record_proposal_delivered(peer, true, Some(45.0), now);
        let h = table.get(&peer).unwrap();
        assert_eq!(h.consecutive_failures, 0);
        assert_eq!(h.dial_cooldown_until, None);
        assert_eq!(h.last_success, Some(now));
        assert!(!table.is_dial_cooled_down(&peer, now));
    }

    #[test]
    fn protocol_violation_escalates_hard_ban_and_exempts_active_witness_inbound() {
        let mut table = PeerScoreTable::new();
        let t0 = Instant::now();
        let peer = make_node_id(20);
        let ep = make_endpoint_id(20);

        let expected_mins = [10u64, 20, 40, 60, 60];
        let mut now = t0;
        for (i, &mins) in expected_mins.iter().enumerate() {
            table.record_protocol_violation(peer, Some(ep), true, now);
            let h = table.get(&peer).unwrap();
            assert_eq!(h.score, -100.0);
            assert_eq!(h.ban_strikes, (i + 1) as u32);
            assert_eq!(h.hard_ban_until, Some(now + Duration::from_secs(mins * 60)));

            // Non-witness inbound is hard-banned by BOTH NodeId and EndpointId
            assert!(table.is_hard_banned_for_inbound(Some(&peer), None, false, now));
            assert!(table.is_hard_banned_for_inbound(None, Some(&ep), false, now));
            assert!(table.is_hard_banned_for_inbound(Some(&peer), Some(&ep), false, now));
            assert!(table.is_dial_cooled_down(&peer, now));

            // Active witness inbound is ALWAYS exempt (preventing consensus self-lock)
            assert!(!table.is_hard_banned_for_inbound(Some(&peer), Some(&ep), true, now));
            assert!(!table.is_hard_banned_for_inbound(Some(&peer), None, true, now));
            assert!(!table.is_hard_banned_for_inbound(None, Some(&ep), true, now));

            now += Duration::from_secs(mins * 60 + 1);
            assert!(!table.is_hard_banned_for_inbound(Some(&peer), Some(&ep), false, now));
        }

        // Pre-auth endpoint-only violation also blocks non-witness inbound
        let anon_ep = make_endpoint_id(21);
        table.record_endpoint_protocol_violation(anon_ep, now);
        assert!(table.is_hard_banned_for_inbound(None, Some(&anon_ep), false, now));
        assert!(!table.is_hard_banned_for_inbound(None, Some(&anon_ep), true, now));
    }

    #[test]
    fn rank_peers_for_pull_prefers_healthy_low_rtt_and_excludes_hard_banned() {
        let mut table = PeerScoreTable::new();
        let t0 = Instant::now();

        let fast_healthy = make_node_id(101);
        let slow_healthy = make_node_id(102);
        let flaky_cooled = make_node_id(103);
        let banned = make_node_id(104);
        let unbonded_new = make_node_id(105);

        let mut roster = BTreeSet::new();
        for nid in [fast_healthy, slow_healthy, flaky_cooled, banned] {
            roster.insert(nid);
        }

        // Both healthy peers have equal score (+10.0), different RTTs (20ms vs 400ms)
        for _ in 0..2 {
            table.record_block_delivered(fast_healthy, true, Some(20.0), t0);
            table.record_block_delivered(slow_healthy, true, Some(400.0), t0);
        }
        // Flaky peer enters soft cooldown after 3 timeouts
        for _ in 0..3 {
            table.record_timeout(flaky_cooled, true, t0);
        }
        // Banned peer commits explicit protocol violation
        table.record_protocol_violation(banned, None, true, t0);

        let candidates = [banned, flaky_cooled, unbonded_new, slow_healthy, fast_healthy, fast_healthy];
        let ranked = table.rank_peers_for_pull(&candidates, &roster, t0);

        // Hard-banned peer excluded; duplicates removed; healthy sorted before soft-cooled fallback
        assert_eq!(ranked, vec![fast_healthy, slow_healthy, unbonded_new, flaky_cooled]);

        let summary = table.summary(t0);
        assert_eq!(
            summary,
            PeerScoreSummary {
                tracked: 4,
                healthy: 2,
                soft_isolated: 1,
                hard_banned: 1,
            }
        );
    }

    #[test]
    fn pick_eviction_victim_protects_witnesses_and_prefers_non_roster_lowest_score() {
        let mut table = PeerScoreTable::new();
        let t0 = Instant::now();

        let witness_bad = make_node_id(201);
        let roster_good = make_node_id(202);
        let roster_poor = make_node_id(203);
        let unbonded_good = make_node_id(204);
        let unbonded_bad = make_node_id(205);

        let mut roster = BTreeSet::new();
        roster.insert(witness_bad);
        roster.insert(roster_good);
        roster.insert(roster_poor);

        let mut protected = BTreeSet::new();
        protected.insert(witness_bad);

        // Even if an active witness has terrible score, it MUST never be evicted
        table.record_protocol_violation(witness_bad, None, true, t0);
        table.record_block_delivered(roster_good, true, Some(30.0), t0);
        table.record_disconnect_or_dead(roster_poor, true, t0);
        table.record_block_delivered(unbonded_good, false, Some(20.0), t0);
        table.record_timeout(unbonded_bad, false, t0);

        let connected = [witness_bad, roster_good, roster_poor, unbonded_good, unbonded_bad];
        // Non-roster lowest score evicted first
        assert_eq!(
            table.pick_eviction_victim(&connected, &protected, &roster, t0),
            Some(unbonded_bad)
        );
        // Remaining non-roster peer evicted before any roster peer (even though roster_poor has lower score)
        let connected2 = [witness_bad, roster_good, roster_poor, unbonded_good];
        assert_eq!(
            table.pick_eviction_victim(&connected2, &protected, &roster, t0),
            Some(unbonded_good)
        );
        // Only roster peers left: lowest-score non-witness roster peer evicted (never witness_bad)
        let connected3 = [witness_bad, roster_good, roster_poor];
        assert_eq!(
            table.pick_eviction_victim(&connected3, &protected, &roster, t0),
            Some(roster_poor)
        );
        // Only protected witness left: None
        assert_eq!(
            table.pick_eviction_victim(&[witness_bad], &protected, &roster, t0),
            None
        );
    }

    #[test]
    fn bounded_tables_evict_stalest_non_roster_and_earliest_endpoint_bans() {
        let mut table = PeerScoreTable::new();
        let t0 = Instant::now();

        // Fill table to MAX_PEER_SCORE_ENTRIES with unbonded peers
        for i in 0..(MAX_PEER_SCORE_ENTRIES as u32) {
            let now = t0 + Duration::from_millis(u64::from(i));
            table.record_healthy_heartbeat(make_node_id(i), false, now);
        }
        assert_eq!(table.len(), MAX_PEER_SCORE_ENTRIES);
        assert!(table.get(&make_node_id(0)).is_some());

        // Inserting a roster peer evicts the stalest non-roster entry (node 0)
        let roster_node = make_node_id(1_000_000);
        let t_later = t0 + Duration::from_secs(100);
        table.record_healthy_heartbeat(roster_node, true, t_later);
        assert_eq!(table.len(), MAX_PEER_SCORE_ENTRIES);
        assert!(table.get(&make_node_id(0)).is_none());
        assert!(table.get(&roster_node).is_some());

        // Fill banned_endpoints beyond MAX_BANNED_ENDPOINTS -> stays strictly bounded
        for i in 0..(MAX_BANNED_ENDPOINTS as u32 + 16) {
            let now = t_later + Duration::from_millis(u64::from(i));
            table.record_endpoint_protocol_violation(make_endpoint_id(i), now);
        }
        assert_eq!(table.banned_endpoints_len(), MAX_BANNED_ENDPOINTS);
        assert!(!table.is_hard_banned(None, Some(&make_endpoint_id(0)), t_later));
        assert!(table.is_hard_banned(
            None,
            Some(&make_endpoint_id(MAX_BANNED_ENDPOINTS as u32 + 15)),
            t_later + Duration::from_secs(10)
        ));
    }
}
