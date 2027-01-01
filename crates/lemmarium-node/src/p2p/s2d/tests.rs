use std::time::{Duration, Instant};

use lemmarium_crypto::{
    AuthKeypair, BLS12_381_SIG_LEN, NodeId, SEED_ALG_BLS12_381, SIG_ALG_ED25519, SeedReveal,
    sha256,
};
use lemmarium_protocol::fec::{s2d_fec_params, s2d_rs_encode};
use lemmarium_protocol::types::{
    Block, BlockBody, BlockHeader, BlockShardPush, FinalityCert, Network, StreamStatus,
};

use super::*;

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
        Ok(AnnounceOutcome::Registered)
    ));
    // Same Byzantine witness attempting a 2nd distinct shard_set_id MUST be rejected (F-10)
    let mut byz_second = honest_ann.clone();
    byz_second.announce_signer_id = byz_id;
    assert!(asm.on_verified_announce(byz_second, fec).is_err());

    // Honest proposer registers honest shard set alongside poisoned set
    assert!(matches!(
        asm.on_verified_announce(honest_ann, fec),
        Ok(AnnounceOutcome::Registered)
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
        Ok(AnnounceOutcome::Registered)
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
    assert!(asm.mark_completed_before_prune(20, hh, &blk).is_none());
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
    assert!(asm.mark_completed_before_prune(25, hh, &blk).is_none());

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

    // `mark_completed_before_prune` upgrades with honest shards, blacklists
    // the poisoned shard set, and survives `prune_committed_through(25)`.
    let notify = asm
        .mark_completed_before_prune(25, hh, &blk)
        .expect("must upgrade tracked block");
    assert_eq!(notify.header_hash, hh);
    assert_eq!(notify.have_bitmask, expected_full_mask);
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

#[test]
fn i17_get_shard_prefers_preferred_set_and_unknown_shard_set_returns_not_found() {
    let kp_prop = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x21; 32]).unwrap();
    let kp_byz = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x22; 32]).unwrap();
    let kp_other = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x23; 32]).unwrap();
    let prop_id = kp_prop.public_key().derive_node_id();
    let byz_id = kp_byz.public_key().derive_node_id();
    let other_id = kp_other.public_key().derive_node_id();
    let ctx = sha256(b"s2d-i17");

    let blk = make_multi_shard_block(30, prop_id);
    let hh = blk.header.header_hash();
    let (honest_ann, honest_shards) =
        build_announce_and_shards(&blk, prop_id, &kp_prop, Network::Devnet, &ctx).unwrap();
    let fec = s2d_fec_params(honest_ann.body_cbor_len as usize).unwrap();
    assert!(fec.k >= 3);

    // Construct a conflicting poisoned shard set signed by `byz_id`
    let bogus_raw = vec![0xDE; honest_ann.body_cbor_len as usize];
    let (_, bogus_shards) = s2d_rs_encode(&bogus_raw).unwrap();
    let mut poison_ann = honest_ann.clone();
    poison_ann.shard_hashes = bogus_shards.iter().map(|s| sha256(s)).collect();
    poison_ann.announce_signer_id = byz_id;

    // Register BOTH poisoned set and honest proposer set
    let mut asm = S2dAssembler::new(16);
    asm.on_verified_announce(poison_ann, fec).unwrap();
    asm.on_verified_announce(honest_ann.clone(), fec).unwrap();

    // Feed shard 0 of the unpreferred poisoned set: `get_shard` MUST NOT serve it because
    // `preferred_shard_set()` selects the honest proposer set!
    let poison_push0 = BlockShardPush {
        block_height: 30,
        header_hash: hh,
        shard_index: 0,
        shard_bytes: bogus_shards[0].clone(),
        announce_opt: None,
    };
    assert!(matches!(
        asm.on_shard_push(byz_id, &poison_push0),
        Ok(ShardIngestOutcome::StoredNew { .. })
    ));
    assert!(
        asm.get_shard(30, &hh, 0).is_none(),
        "get_shard must not leak a shard from an unpreferred conflicting shard set"
    );

    // Feed shard 0 of the honest proposer set -> `get_shard` serves the honest shard!
    let honest_push0 = BlockShardPush {
        block_height: 30,
        header_hash: hh,
        shard_index: 0,
        shard_bytes: honest_shards[0].clone(),
        announce_opt: None,
    };
    assert!(matches!(
        asm.on_shard_push(prop_id, &honest_push0),
        Ok(ShardIngestOutcome::StoredNew { .. })
    ));
    assert_eq!(asm.get_shard(30, &hh, 0).unwrap(), honest_shards[0]);

    // Unknown shard set push (announce_opt == None, different shard bytes) -> NotFound (benign),
    // NOT InvalidMsg (must not trigger record_peer_violation on honest relays)!
    let unknown_raw = vec![0x77; honest_ann.body_cbor_len as usize];
    let (_, unknown_shards) = s2d_rs_encode(&unknown_raw).unwrap();
    let unknown_push = BlockShardPush {
        block_height: 30,
        header_hash: hh,
        shard_index: 1,
        shard_bytes: unknown_shards[1].clone(),
        announce_opt: None,
    };
    assert_eq!(
        asm.on_shard_push(other_id, &unknown_push).unwrap_err(),
        StreamStatus::NotFound
    );

    // Corrupted shard explicitly paired with a known announced set (`announce_opt: Some(honest_ann)`)
    // MUST still return `StreamStatus::InvalidMsg` (triggers protocol violation)!
    let mut corrupt_bytes = honest_shards[1].clone();
    corrupt_bytes[0] ^= 0xFF;
    let corrupt_push = BlockShardPush {
        block_height: 30,
        header_hash: hh,
        shard_index: 1,
        shard_bytes: corrupt_bytes,
        announce_opt: Some(honest_ann),
    };
    assert_eq!(
        asm.on_shard_push(byz_id, &corrupt_push).unwrap_err(),
        StreamStatus::InvalidMsg
    );
}
