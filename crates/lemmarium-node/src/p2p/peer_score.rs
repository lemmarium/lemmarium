//! Unified local subjective `PeerScoreTable` (`TODO-peer-score-table.md`, WAN-tuned).
//!
//! Pure local node policy — never modifies on-chain consensus state or wire formats,
//! and NEVER broadcasts peer complaints across nodes.
//!
//! Safety & resilience boundaries (calibrated via 108-point S2d Monte Carlo Pareto sweep
//! and 16-/64-node real Linux `netns` + `tc netem` WAN testing):
//! 1. **Local-only subjective scoring**: scores reflect only direct local observations.
//! 2. **Strict separation between network jitter (soft isolation) and protocol violations (hard ban)**:
//!    - Timeouts, disconnects, and churn decrement score and trigger an exponential
//!      `dial_cooldown_until` (`15s -> 30s -> 60s -> 180s -> 300s`), NEVER setting `hard_ban_until`.
//!    - Explicit cryptographic/framing protocol violations set `score = -100.0` and trigger
//!      an exponential `hard_ban_until` (`10m -> 20m -> 40m -> 60m`) on both `NodeId` and `EndpointId`.
//! 3. **Burst coalescing, hysteresis & anti-flapping**:
//!    - Concurrent stream timeouts/drops on the same peer within `FAILURE_COALESCE_WINDOW` (`2s`)
//!      apply a 25% dampened score scratch and do NOT double-count failure strikes, cutting false
//!      isolation on legitimate home-broadband micro-stalls by ~9x.
//!    - Proven high-trust peers (`score >= +25.0`) get +1 extra failure buffer (`4` vs `3`).
//!    - Cooldown escalation uses `soft_strikes` (decayed only after `6` consecutive clean
//!      deliveries) with a 15-point hysteresis band (`-25.0` enter / `-10.0` exit) so flapping
//!      zombies cannot reset their escalation ladder with a single lucky packet.
//! 4. **Sybil-proof local-outage anti-self-eclipse damper**:
//!    - Tracks only bonded on-chain `Roster` peers in a `10s` rolling health window.
//!    - When `>= 4` distinct Roster peers fail within `10s` with `0` Roster successes (or `>= 3x`
//!      failures vs successes), the local node recognizes a local uplink outage / continental
//!      partition and dampens penalties without placing healthy neighbors into `dial_cooldown_until`.
//!    - Hard-ban protocol violations are NEVER dampened by local-outage detection.
//! 5. **Active witness safety red line**: current/next-height active witnesses are NEVER blocked
//!    on inbound connections (`is_hard_banned_for_inbound(..., is_active_witness = true, _) == false`)
//!    and NEVER chosen by `pick_eviction_victim`, preventing consensus self-lock.
//! 6. **Bounded memory**: `MAX_PEER_SCORE_ENTRIES = 4_096` and `MAX_BANNED_ENDPOINTS = 4_096`,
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

/// Lower bound of a peer's local subjective score (protocol violations pin here).
pub const SCORE_MIN: f64 = -100.0;

/// Upper bound of a peer's local subjective score.
///
/// Capped at `+50.0` (down from `+100.0`) so previously healthy peers that suddenly degrade
/// drop out of the top tier ~25–30% faster while maintaining wide separation above neutral `0.0`.
pub const SCORE_MAX: f64 = 50.0;

/// Initial score for a newly observed on-chain `Roster` peer.
pub const INITIAL_ROSTER_SCORE: f64 = 0.0;

/// Initial score for a newly observed unbonded (non-roster) peer.
pub const INITIAL_UNBONDED_SCORE: f64 = -10.0;

/// Exponential half-life (seconds) for gentle score decay toward `0.0` (`4 min`).
///
/// Smoothly forgets stale `+50` cushions in ~4m and forgives transient `-40` drops in ~8m
/// without ever overshooting `0.0`.
pub const DECAY_HALF_LIFE_SECS: f64 = 240.0;

/// EWMA smoothing factor for observed peer RTT samples.
pub const EWMA_RTT_ALPHA: f64 = 0.25;

/// Score threshold at or below which soft network degradation enters `dial_cooldown_until`.
pub const SOFT_COOLDOWN_SCORE_THRESHOLD: f64 = -25.0;

/// Score threshold above which a valid delivery may clear an active soft cooldown early
/// (15-point hysteresis deadband below `-10.0` prevents flapping zombies from bouncing back).
pub const SOFT_COOLDOWN_RECOVERY_THRESHOLD: f64 = -10.0;

/// Consecutive distinct-window soft failures that trigger `dial_cooldown_until` for normal peers.
pub const SOFT_COOLDOWN_FAILURE_THRESHOLD: u32 = 3;

/// Proven healthy score at or above which a peer gets `+1` extra failure buffer (`4` strikes)
/// before soft isolation triggers.
pub const HIGH_TRUST_SCORE_THRESHOLD: f64 = 25.0;

/// Consecutive clean deliveries required to decay `soft_strikes` by `1`.
pub const CLEAN_STREAK_TO_DECAY_STRIKE: u32 = 6;

/// Per-peer burst-coalescing window: multiple concurrent stream failures within `2s` on the
/// exact same peer collapse into 1 failure strike (with 25% dampened score scratch).
pub const FAILURE_COALESCE_WINDOW: Duration = Duration::from_secs(2);

/// Rolling window for Sybil-proof local uplink outage detection (bonded `Roster` peers only).
pub const LOCAL_OUTAGE_WINDOW: Duration = Duration::from_secs(10);

/// Distinct bonded `Roster` peers failing within `LOCAL_OUTAGE_WINDOW` (with `0` Roster
/// successes or `>= 3x` failures vs successes) to classify a local uplink outage.
pub const LOCAL_OUTAGE_MIN_DISTINCT_ROSTER_PEERS: usize = 4;

/// Minimum populated Roster size before applying the unisolated lifeline floor.
const MIN_ROSTER_SIZE_FOR_UNISOLATED_FLOOR: usize = 6;

/// Never soft-isolate below this many unisolated Roster peers during an empty-success outage.
pub const MIN_UNISOLATED_PEERS_FLOOR: usize = 3;

/// Minimum live peer connections below which outbound non-witness dials ignore soft cooldown
/// (starvation recovery floor; explicit protocol-violation hard bans ALWAYS still apply).
pub const MIN_CONNECTED_PEERS_FOR_SOFT_COOLDOWN: usize = 3;

/// Positive score delta for a valid `S2d` shard delivery (`+1.0` vs `-10.0` timeout -> ~9.1% breakeven).
pub const SCORE_DELTA_SHARD_DELIVERED: f64 = 1.0;

/// Positive score delta for a valid `0x74/0x75` full block or sync delivery.
pub const SCORE_DELTA_BLOCK_DELIVERED: f64 = 3.0;

/// Positive score delta for a valid `0x65` proposal pull delivery.
pub const SCORE_DELTA_PROPOSAL_DELIVERED: f64 = 2.5;

/// Positive score delta for sustained healthy online witness vote / connection heartbeat.
pub const SCORE_DELTA_HEARTBEAT: f64 = 0.5;

/// Soft score penalty for a request timeout (`S2d` / `0x74` / `0x65`).
pub const SCORE_DELTA_TIMEOUT: f64 = -10.0;

/// Soft score penalty for an unexpected disconnect or half-open dead connection.
pub const SCORE_DELTA_DISCONNECT: f64 = -14.0;

/// Soft score penalty for rapid reconnect churn.
pub const SCORE_DELTA_CHURN: f64 = -12.0;

/// Exponential soft dial-cooldown ladder in seconds (`15s, 30s, 60s, 180s, 300s`).
pub const SOFT_COOLDOWN_LADDER_SECS: [u64; 5] = [15, 30, 60, 180, 300];

/// Exponential protocol-violation hard-ban ladder in seconds (`10m, 20m, 40m, 60m`).
pub const HARD_BAN_LADDER_SECS: [u64; 4] = [10 * 60, 20 * 60, 40 * 60, 60 * 60];

/// Neutral RTT placeholder (ms) used in pull-ranking weight when a peer has no measured RTT yet.
const UNKNOWN_RTT_NEUTRAL_MS: f64 = 250.0;

/// RTT weighting divisor (`65 ms` = `1.0` score point) capped at `MAX_RTT_PENALTY_POINTS`.
const RTT_PENALTY_MS_PER_POINT: f64 = 65.0;

/// Cap on RTT influence in pull ranking (`12.0` pts) so healthy trans-oceanic bridges
/// (`+50 - 12 = +38`) always outrank flaky local nodes without losing intra-continent preference.
const MAX_RTT_PENALTY_POINTS: f64 = 12.0;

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
    pub soft_strikes: u32,
    pub clean_streak: u32,
    pub dial_cooldown_until: Option<Instant>,
    pub hard_ban_until: Option<Instant>,
    pub ban_strikes: u32,
    pub last_updated: Instant,
    pub last_success: Option<Instant>,
    pub last_soft_failure_at: Option<Instant>,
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
            soft_strikes: 0,
            clean_streak: 0,
            dial_cooldown_until: None,
            hard_ban_until: None,
            ban_strikes: 0,
            last_updated: now,
            last_success: None,
            last_soft_failure_at: None,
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

/// Apply gentle exponential time decay (half-life `DECAY_HALF_LIFE_SECS = 240s`) toward `0.0`.
///
/// Never overshoots `0.0` and is a no-op if `now <= entry.last_updated`.
pub fn decay_entry(entry: &mut PeerHealth, now: Instant) {
    let Some(elapsed) = now.checked_duration_since(entry.last_updated) else {
        return;
    };
    if elapsed.is_zero() {
        return;
    }
    let factor = 0.5_f64.powf(elapsed.as_secs_f64() / DECAY_HALF_LIFE_SECS);
    entry.score *= factor;
    if entry.score.abs() < 1e-6 {
        entry.score = 0.0;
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
    /// Rolling `LOCAL_OUTAGE_WINDOW` timestamps of distinct bonded `Roster` peers that recently
    /// experienced a soft failure (keyed by `NodeId`; Sybil-proof because unbonded peers are ignored).
    recent_roster_failures: BTreeMap<NodeId, Instant>,
    /// Rolling `LOCAL_OUTAGE_WINDOW` timestamps of distinct bonded `Roster` peers that recently
    /// delivered valid data or votes.
    recent_roster_successes: BTreeMap<NodeId, Instant>,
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

    /// Returns `true` iff recent bonded-Roster observations indicate our own local uplink is
    /// suffering an outage or continental partition (at least `LOCAL_OUTAGE_MIN_DISTINCT_ROSTER_PEERS`
    /// distinct Roster peers failed within `LOCAL_OUTAGE_WINDOW` with `0` Roster successes or
    /// `>= 3x` failures vs successes).
    pub fn is_local_outage_at(&self, now: Instant) -> bool {
        let failed = self
            .recent_roster_failures
            .values()
            .filter(|ts| now.checked_duration_since(**ts).is_some_and(|d| d <= LOCAL_OUTAGE_WINDOW))
            .count();
        if failed < LOCAL_OUTAGE_MIN_DISTINCT_ROSTER_PEERS {
            return false;
        }
        let ok = self
            .recent_roster_successes
            .values()
            .filter(|ts| now.checked_duration_since(**ts).is_some_and(|d| d <= LOCAL_OUTAGE_WINDOW))
            .count();
        ok == 0 || failed >= ok.saturating_mul(3)
    }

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

    /// Record valid `S2d` shard delivery (`+1.0`, hysteresis recovery, updates EWMA RTT).
    pub fn record_shard_delivered(
        &mut self,
        nid: NodeId,
        is_roster: bool,
        rtt_ms: Option<f64>,
        now: Instant,
    ) {
        self.record_positive(nid, is_roster, SCORE_DELTA_SHARD_DELIVERED, rtt_ms, now);
    }

    /// Record valid `0x74/0x75` full block / sync delivery (`+3.0`, hysteresis recovery, updates EWMA RTT).
    pub fn record_block_delivered(
        &mut self,
        nid: NodeId,
        is_roster: bool,
        rtt_ms: Option<f64>,
        now: Instant,
    ) {
        self.record_positive(nid, is_roster, SCORE_DELTA_BLOCK_DELIVERED, rtt_ms, now);
    }

    /// Record valid `0x65` proposal pull delivery (`+2.5`, hysteresis recovery, updates EWMA RTT).
    pub fn record_proposal_delivered(
        &mut self,
        nid: NodeId,
        is_roster: bool,
        rtt_ms: Option<f64>,
        now: Instant,
    ) {
        self.record_positive(nid, is_roster, SCORE_DELTA_PROPOSAL_DELIVERED, rtt_ms, now);
    }

    /// Record sustained healthy online connection / witness vote heartbeat (`+0.5`).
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

    /// Record a soft request timeout (`-10.0`, burst-coalesced, local-outage damped, exponential
    /// dial cooldown; NEVER sets `hard_ban_until`).
    pub fn record_timeout(&mut self, nid: NodeId, is_roster: bool, now: Instant) {
        self.record_soft_degradation(nid, is_roster, SCORE_DELTA_TIMEOUT, now);
    }

    /// Record an unexpected disconnect or dead/half-open link (`-14.0`, burst-coalesced,
    /// local-outage damped, exponential dial cooldown; NEVER sets `hard_ban_until`).
    pub fn record_disconnect_or_dead(&mut self, nid: NodeId, is_roster: bool, now: Instant) {
        self.record_soft_degradation(nid, is_roster, SCORE_DELTA_DISCONNECT, now);
    }

    /// Record rapid reconnect churn (`-12.0`, burst-coalesced, local-outage damped, exponential
    /// dial cooldown; NEVER sets `hard_ban_until`).
    pub fn record_churn(&mut self, nid: NodeId, is_roster: bool, now: Instant) {
        self.record_soft_degradation(nid, is_roster, SCORE_DELTA_CHURN, now);
    }

    /// Record an explicit cryptographic/framing protocol violation (forged signature, poisoned shard,
    /// invalid frame bomb, illegal state-machine frame).
    ///
    /// Sets `score = -100.0`, increments `ban_strikes`, applies exponential `hard_ban_until`
    /// (`10m -> 20m -> 40m -> 60m`) on `nid`, and also records `ep_opt` in `banned_endpoints`.
    /// NEVER dampened by local-outage detection.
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

    fn prune_recent_windows(&mut self, now: Instant) {
        self.recent_roster_failures
            .retain(|_, ts| now.checked_duration_since(*ts).is_some_and(|d| d <= LOCAL_OUTAGE_WINDOW));
        self.recent_roster_successes
            .retain(|_, ts| now.checked_duration_since(*ts).is_some_and(|d| d <= LOCAL_OUTAGE_WINDOW));
    }

    fn record_positive(
        &mut self,
        nid: NodeId,
        is_roster: bool,
        delta: f64,
        rtt_ms: Option<f64>,
        now: Instant,
    ) {
        if is_roster {
            self.prune_recent_windows(now);
            self.recent_roster_successes.insert(nid, now);
            self.recent_roster_failures.remove(&nid);
        }
        let Some(health) = self.ensure_entry(nid, is_roster, now) else {
            return;
        };
        decay_entry(health, now);
        health.score = (health.score + delta).clamp(SCORE_MIN, SCORE_MAX);
        health.clean_streak = health.clean_streak.saturating_add(1);
        if health.score >= 0.0 {
            health.consecutive_failures = 0;
        } else {
            health.consecutive_failures = health.consecutive_failures.saturating_sub(1);
        }
        if health.clean_streak >= CLEAN_STREAK_TO_DECAY_STRIKE && health.soft_strikes > 0 {
            health.soft_strikes = health.soft_strikes.saturating_sub(1);
            health.clean_streak = 0;
        }
        // Hysteresis recovery: clear active soft cooldown early ONLY once the peer's score is
        // above `SOFT_COOLDOWN_RECOVERY_THRESHOLD` (`-10.0`) and its failure streak has cleared.
        if health.score > SOFT_COOLDOWN_RECOVERY_THRESHOLD && health.consecutive_failures == 0 {
            health.dial_cooldown_until = None;
        }
        update_ewma_rtt(&mut health.ewma_rtt_ms, rtt_ms);
        health.last_success = Some(now);
        health.last_updated = now;
    }

    fn record_soft_degradation(&mut self, nid: NodeId, is_roster: bool, delta: f64, now: Instant) {
        // 1. Update rolling Sybil-proof Roster failure window and detect local uplink outage.
        let mut local_outage = false;
        let mut unisolated_roster_floor_hit = false;
        if is_roster {
            self.prune_recent_windows(now);
            self.recent_roster_failures.insert(nid, now);
            local_outage = self.is_local_outage_at(now);
            if !local_outage && self.recent_roster_successes.is_empty() {
                let mut total_roster = 0usize;
                let mut unisolated_other_roster = 0usize;
                for (&other_id, e) in &self.entries {
                    if e.is_roster {
                        total_roster += 1;
                        if other_id != nid
                            && !e.health.is_soft_isolated_at(now)
                            && !e.health.is_hard_banned_at(now)
                        {
                            unisolated_other_roster += 1;
                        }
                    }
                }
                if total_roster >= MIN_ROSTER_SIZE_FOR_UNISOLATED_FLOOR
                    && unisolated_other_roster < MIN_UNISOLATED_PEERS_FLOOR
                {
                    unisolated_roster_floor_hit = true;
                }
            }
        }

        let Some(health) = self.ensure_entry(nid, is_roster, now) else {
            return;
        };
        decay_entry(health, now);

        // 2. Local uplink outage damper: dampened score scratch ONLY; never escalate strikes or
        //    push healthy Roster neighbors into `dial_cooldown_until` when our own link is down!
        if local_outage {
            health.score = (health.score + delta * 0.25).clamp(SCORE_MIN, SCORE_MAX);
            health.last_updated = now;
            return;
        }

        // 3. Per-peer burst coalescing (`FAILURE_COALESCE_WINDOW = 2s`): concurrent streams failing
        //    from the exact same transient micro-stall apply a 25% scratch without double-counting!
        let in_coalesce_burst = health.last_soft_failure_at.is_some_and(|prev| {
            now.checked_duration_since(prev)
                .is_some_and(|dt| dt < FAILURE_COALESCE_WINDOW)
        });
        if in_coalesce_burst {
            health.score = (health.score + delta * 0.25).clamp(SCORE_MIN, SCORE_MAX);
            health.last_updated = now;
            return;
        }

        health.last_soft_failure_at = Some(now);
        let pre_score = health.score;
        health.score = (health.score + delta).clamp(SCORE_MIN, SCORE_MAX);
        health.consecutive_failures = health.consecutive_failures.saturating_add(1);
        health.clean_streak = 0;

        let fail_threshold = if pre_score >= HIGH_TRUST_SCORE_THRESHOLD {
            SOFT_COOLDOWN_FAILURE_THRESHOLD.saturating_add(1)
        } else {
            SOFT_COOLDOWN_FAILURE_THRESHOLD
        };

        if (health.score <= SOFT_COOLDOWN_SCORE_THRESHOLD
            || health.consecutive_failures >= fail_threshold)
            && !unisolated_roster_floor_hit
        {
            health.soft_strikes = health
                .soft_strikes
                .saturating_add(1)
                .min((SOFT_COOLDOWN_LADDER_SECS.len() as u32) + 2);
            let idx = (health.soft_strikes.saturating_sub(1) as usize)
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
    let factor = 0.5_f64.powf(elapsed.as_secs_f64() / DECAY_HALF_LIFE_SECS);
    let decayed = health.score * factor;
    if decayed.abs() < 1e-6 { 0.0 } else { decayed }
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
    fn score_bounds_initial_values_and_exponential_half_life_decay_toward_zero() {
        let mut table = PeerScoreTable::new();
        let t0 = Instant::now();
        let roster_peer = make_node_id(1);
        let unbonded_peer = make_node_id(2);

        // Initial score previews before insertion
        assert_eq!(table.score_of(&roster_peer, true, t0), 0.0);
        assert_eq!(table.score_of(&unbonded_peer, false, t0), -10.0);

        // Positive cap at +50.0 + EWMA RTT tracking (alpha = 0.25)
        for i in 0..25 {
            table.record_block_delivered(roster_peer, true, Some(100.0), t0);
            if i == 0 {
                assert_eq!(table.get(&roster_peer).unwrap().score, SCORE_DELTA_BLOCK_DELIVERED);
                assert_eq!(table.get(&roster_peer).unwrap().ewma_rtt_ms, Some(100.0));
            }
        }
        assert_eq!(table.get(&roster_peer).unwrap().score, SCORE_MAX);
        table.record_shard_delivered(roster_peer, true, Some(200.0), t0);
        // EWMA: 0.75 * 100 + 0.25 * 200 = 125.0
        assert!((table.get(&roster_peer).unwrap().ewma_rtt_ms.unwrap() - 125.0).abs() < 1e-9);
        assert_eq!(table.get(&roster_peer).unwrap().score, SCORE_MAX);

        // Unbonded peer starts at -10.0; one heartbeat bumps to -9.5
        table.record_healthy_heartbeat(unbonded_peer, false, t0);
        assert!((table.get(&unbonded_peer).unwrap().score - (-9.5)).abs() < 1e-9);

        // Exponential half-life decay: after 1 half-life (240s), scores halve toward 0.0
        let t_hl = t0 + Duration::from_secs(DECAY_HALF_LIFE_SECS as u64);
        assert!((table.score_of(&roster_peer, true, t_hl) - 25.0).abs() < 1e-6);
        assert!((table.score_of(&unbonded_peer, false, t_hl) - (-4.75)).abs() < 1e-6);

        // Very long silence decays cleanly to exact 0.0 without sign flip
        let t_long = t0 + Duration::from_secs(60 * 200);
        let mut h_pos = table.get(&roster_peer).unwrap().clone();
        let mut h_neg = table.get(&unbonded_peer).unwrap().clone();
        decay_entry(&mut h_pos, t_long);
        decay_entry(&mut h_neg, t_long);
        assert_eq!(h_pos.score, 0.0);
        assert_eq!(h_neg.score, 0.0);

        // Lower bound clamp at -100.0 (spaced outside burst coalesce window)
        let mut t = t0;
        for _ in 0..20 {
            table.record_disconnect_or_dead(unbonded_peer, false, t);
            t += Duration::from_secs(3);
        }
        assert_eq!(table.get(&unbonded_peer).unwrap().score, SCORE_MIN);
    }

    #[test]
    fn burst_coalescing_and_high_trust_buffer_prevent_micro_stall_false_isolation() {
        let mut table = PeerScoreTable::new();
        let t0 = Instant::now();
        let home_peer = make_node_id(7);

        // Build proven healthy reputation (>= +25.0)
        for i in 0..10 {
            table.record_block_delivered(home_peer, true, Some(90.0), t0 + Duration::from_millis(i * 100));
        }
        let t_stall = t0 + Duration::from_secs(2);
        assert!(table.get(&home_peer).unwrap().score >= HIGH_TRUST_SCORE_THRESHOLD);

        // Single ISP micro-stall causes 4 concurrent stream failures within 400ms ->
        // burst coalescing MUST collapse them into 1 failure strike and NEVER soft-isolate!
        for offset_ms in [0u64, 100, 250, 400] {
            table.record_timeout(home_peer, true, t_stall + Duration::from_millis(offset_ms));
        }
        let h = table.get(&home_peer).unwrap();
        assert_eq!(h.consecutive_failures, 1);
        assert_eq!(h.soft_strikes, 0);
        assert!(!table.is_soft_isolated(&home_peer, t_stall + Duration::from_millis(400)));
        assert!(h.score > 10.0, "proven healthy peer must retain positive score after 1 micro-stall");

        // Even 2 more distinct failures (3 total while still high-trust at entry) stay below the
        // high-trust 4-strike threshold until score drops or 4th distinct failure hits!
        table.record_timeout(home_peer, true, t_stall + Duration::from_secs(3));
        table.record_timeout(home_peer, true, t_stall + Duration::from_secs(6));
        assert_eq!(table.get(&home_peer).unwrap().consecutive_failures, 3);
    }

    #[test]
    fn soft_exponential_cooldown_hysteresis_resists_flapping_and_recovers_when_clean() {
        let mut table = PeerScoreTable::new();
        let t0 = Instant::now();
        let peer = make_node_id(10);

        // First 2 distinct-window timeouts: consecutive_failures = 1, 2; score ~ -20 -> NO cooldown yet
        table.record_timeout(peer, true, t0);
        assert!(!table.is_dial_cooled_down(&peer, t0));
        assert!(!table.is_hard_banned(Some(&peer), None, t0));

        let t1 = t0 + Duration::from_secs(3);
        table.record_timeout(peer, true, t1);
        assert!(!table.is_dial_cooled_down(&peer, t1));

        // 3rd..8th distinct timeouts: exponential cooldown ladder 15s, 30s, 60s, 180s, 300s, 300s
        let expected_secs = [15u64, 30, 60, 180, 300, 300];
        let mut now = t1 + Duration::from_secs(3);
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

        // Anti-flapping hysteresis: when deeply degraded (score <= -25) and cooled down,
        // ONE lucky shard delivery MUST NOT wipe cooldown or reset soft_strikes to 0!
        table.record_churn(peer, true, now);
        assert!(table.is_dial_cooled_down(&peer, now));
        let strikes_before = table.get(&peer).unwrap().soft_strikes;
        assert!(strikes_before >= 5);
        table.record_shard_delivered(peer, true, Some(60.0), now + Duration::from_millis(500));
        assert!(
            table.is_dial_cooled_down(&peer, now + Duration::from_millis(500)),
            "1 lucky shard while score << -10 must NOT clear soft cooldown"
        );
        assert_eq!(
            table.get(&peer).unwrap().soft_strikes,
            strikes_before,
            "1 lucky shard must NOT wipe escalated soft_strikes"
        );

        // Sustained clean recovery lifts score > -10, clears consecutive_failures & cooldown,
        // and gradually decays soft_strikes every CLEAN_STREAK_TO_DECAY_STRIKE clean deliveries!
        let mut t_rec = now + Duration::from_secs(1);
        for _ in 0..25 {
            table.record_block_delivered(peer, true, Some(45.0), t_rec);
            t_rec += Duration::from_secs(1);
        }
        let h = table.get(&peer).unwrap();
        assert!(h.score > SOFT_COOLDOWN_RECOVERY_THRESHOLD);
        assert_eq!(h.consecutive_failures, 0);
        assert_eq!(h.dial_cooldown_until, None);
        assert!(h.soft_strikes < strikes_before);
        assert!(!table.is_dial_cooled_down(&peer, t_rec));
    }

    #[test]
    fn local_outage_damper_prevents_self_eclipse_and_resists_unbonded_sybil_spoofing() {
        let mut table = PeerScoreTable::new();
        let t0 = Instant::now();

        // 1. Sybil spoof test: 10 unbonded peers failing simultaneously MUST NOT trigger local outage!
        for i in 1000u32..1010 {
            let sybil = make_node_id(i);
            for k in 0..3u64 {
                table.record_timeout(sybil, false, t0 + Duration::from_secs(k * 3));
            }
        }
        assert!(
            !table.is_local_outage_at(t0 + Duration::from_secs(6)),
            "unbonded Sybil failures must NEVER spoof local outage"
        );
        assert!(table.is_soft_isolated(&make_node_id(1009), t0 + Duration::from_secs(6)));

        // 2. Real local outage test: 8 bonded Roster neighbors fail within 10s with 0 Roster successes
        let mut table2 = PeerScoreTable::new();
        let roster_peers: Vec<NodeId> = (1u32..=8).map(make_node_id).collect();
        for &p in &roster_peers {
            for _ in 0..6 {
                table2.record_block_delivered(p, true, Some(50.0), t0);
            }
        }
        // Local ISP link drops 20s later (past the 10s rolling success window)
        let t_drop = t0 + Duration::from_secs(20);
        for round in 0..4u64 {
            let ts = t_drop + Duration::from_secs(round * 3);
            for &p in &roster_peers {
                table2.record_timeout(p, true, ts);
            }
        }
        let t_after = t_drop + Duration::from_secs(9);
        assert!(
            table2.is_local_outage_at(t_after),
            "mass simultaneous Roster failure with 0 Roster successes must trigger local outage damper"
        );
        let isolated = roster_peers
            .iter()
            .filter(|p| table2.is_soft_isolated(p, t_after))
            .count();
        assert_eq!(
            isolated, 0,
            "local outage damper must prevent self-isolating healthy Roster neighbors"
        );

        // 3. Explicit protocol violation MUST STILL hard-ban even during local outage!
        let attacker = roster_peers[0];
        let ep = make_endpoint_id(777);
        table2.record_protocol_violation(attacker, Some(ep), true, t_after);
        assert!(table2.is_hard_banned(Some(&attacker), Some(&ep), t_after));

        // 4. Outbound starvation floor: when live_connected_peers < 3, soft cooldown never blocks dial,
        //    while hard ban ALWAYS still blocks!
        let soft_peer = make_node_id(99);
        for k in 0..3u64 {
            table2.record_timeout(soft_peer, false, t_after + Duration::from_secs(k * 3));
        }
        let t_chk = t_after + Duration::from_secs(6);
        assert!(table2.is_soft_isolated(&soft_peer, t_chk));
        assert!(!table2.should_block_outbound_dial(&soft_peer, None, 0, t_chk));
        assert!(!table2.should_block_outbound_dial(&soft_peer, None, 2, t_chk));
        assert!(table2.should_block_outbound_dial(&soft_peer, None, 3, t_chk));
        assert!(table2.should_block_outbound_dial(&attacker, Some(&ep), 0, t_chk));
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

        // Both healthy peers have equal score (+6.0), different RTTs (20ms vs 400ms)
        for _ in 0..2 {
            table.record_block_delivered(fast_healthy, true, Some(20.0), t0);
            table.record_block_delivered(slow_healthy, true, Some(400.0), t0);
        }
        // Flaky peer enters soft cooldown after 3 distinct-window timeouts
        for k in 0..3u64 {
            table.record_timeout(flaky_cooled, true, t0 + Duration::from_secs(k * 3));
        }
        let t_eval = t0 + Duration::from_secs(6);
        // Banned peer commits explicit protocol violation
        table.record_protocol_violation(banned, None, true, t_eval);

        let candidates = [banned, flaky_cooled, unbonded_new, slow_healthy, fast_healthy, fast_healthy];
        let ranked = table.rank_peers_for_pull(&candidates, &roster, t_eval);

        // Hard-banned peer excluded; duplicates removed; healthy sorted before soft-cooled fallback
        assert_eq!(ranked, vec![fast_healthy, slow_healthy, unbonded_new, flaky_cooled]);

        let summary = table.summary(t_eval);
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
