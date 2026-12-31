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

mod ranking;
mod table;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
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

#[inline]
fn initial_score_for(is_roster: bool) -> f64 {
    if is_roster {
        INITIAL_ROSTER_SCORE
    } else {
        INITIAL_UNBONDED_SCORE
    }
}
