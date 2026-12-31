//! `PeerScoreTable` state mutations, decay, outage dampening, soft cooldowns, and hard bans.

use std::time::{Duration, Instant};

use iroh::EndpointId;
use lemmarium_crypto::NodeId;

use super::{
    CLEAN_STREAK_TO_DECAY_STRIKE, DECAY_HALF_LIFE_SECS, EWMA_RTT_ALPHA, FAILURE_COALESCE_WINDOW,
    HARD_BAN_LADDER_SECS, HIGH_TRUST_SCORE_THRESHOLD, LOCAL_OUTAGE_MIN_DISTINCT_ROSTER_PEERS,
    LOCAL_OUTAGE_WINDOW, MAX_BANNED_ENDPOINTS, MAX_PEER_SCORE_ENTRIES, MIN_UNISOLATED_PEERS_FLOOR,
    PeerHealth, PeerScoreEntry, PeerScoreTable, SCORE_DELTA_BLOCK_DELIVERED, SCORE_DELTA_CHURN,
    SCORE_DELTA_DISCONNECT, SCORE_DELTA_HEARTBEAT, SCORE_DELTA_PROPOSAL_DELIVERED,
    SCORE_DELTA_SHARD_DELIVERED, SCORE_DELTA_TIMEOUT, SCORE_MAX, SCORE_MIN,
    SOFT_COOLDOWN_FAILURE_THRESHOLD, SOFT_COOLDOWN_LADDER_SECS, SOFT_COOLDOWN_RECOVERY_THRESHOLD,
    SOFT_COOLDOWN_SCORE_THRESHOLD, decay_entry, initial_score_for,
};

/// Minimum populated Roster size before applying the unisolated lifeline floor.
const MIN_ROSTER_SIZE_FOR_UNISOLATED_FLOOR: usize = 6;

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

    pub(super) fn prune_recent_windows(&mut self, now: Instant) {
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
