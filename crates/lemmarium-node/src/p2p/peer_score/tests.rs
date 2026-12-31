use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use iroh::EndpointId;
use lemmarium_crypto::{NodeId, sha256};

use super::*;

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
