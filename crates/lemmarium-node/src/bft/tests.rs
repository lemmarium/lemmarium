use super::*;
use crate::wal::WalContext;
use lemmarium_crypto::{
    BLS12_381_SIG_LEN, SEED_ALG_BLS12_381, SIG_ALG_ED25519, SeedReveal, sha256,
};

fn make_witness_set(n: usize) -> (Vec<AuthKeypair>, BftHeightConfig) {
    let mut kps = Vec::with_capacity(n);
    let mut witnesses = Vec::with_capacity(n);
    let mut witness_pubkeys = BTreeMap::new();
    for i in 0..n {
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[(i as u8) + 1; 32]).unwrap();
        let pk = kp.public_key();
        let nid = pk.derive_node_id();
        witnesses.push(nid);
        witness_pubkeys.insert(nid, pk);
        kps.push(kp);
    }
    let quorum = (2 * n) / 3 + 1;
    let cfg = BftHeightConfig {
        network: Network::Devnet,
        chain_context_hash: sha256(b"bft-test-ctx"),
        height: 5,
        witnesses,
        witness_pubkeys,
        quorum,
        enabled_sig_algs: vec![SIG_ALG_ED25519],
    };
    (kps, cfg)
}

fn make_header(
    cfg: &BftHeightConfig,
    orig_proposer_id: NodeId,
    orig_round: u32,
    ts: u64,
    body: &BlockBody,
) -> BlockHeader {
    BlockHeader {
        genesis_hash: cfg.chain_context_hash,
        block_height: cfg.height,
        prev_block_hash: sha256(b"prev"),
        orig_proposer_id,
        orig_round,
        timestamp_utc: ts,
        body_hash: body.body_hash(),
        proposer_bls_reveal: SeedReveal {
            seed_alg_id: SEED_ALG_BLS12_381,
            sig_bytes: vec![0u8; BLS12_381_SIG_LEN],
        },
        roster_merkle_root: [0u8; 32],
        stubs_merkle_root: [0u8; 32],
        goals_state_merkle_root: [0u8; 32],
        gas_state_merkle_root: [0u8; 32],
        next_block_seed: sha256(&ts.to_be_bytes()),
        next_base_rate: 1,
        next_ema_base_rate: 1,
        next_transfer_fee_lemma: 1,
    }
}

fn sign_propose(
    cfg: &BftHeightConfig,
    kp: &AuthKeypair,
    round: u32,
    header: BlockHeader,
    body: BlockBody,
    locked_qc: Option<PrevoteQc>,
) -> BlockPropose {
    let sender_id = kp.public_key().derive_node_id();
    let mut p = BlockPropose {
        block_height: cfg.height,
        round,
        sender_id,
        header,
        body,
        locked_qc,
        evidence: ProposeEvidence::default(),
        sig: AuthSig {
            alg_id: kp.alg_id(),
            sig_bytes: Vec::new(),
        },
    };
    let dig = p.sign_digest(cfg.network, &cfg.chain_context_hash);
    p.sig = kp.sign_deterministic(&dig).unwrap();
    p
}

fn sign_vote(
    cfg: &BftHeightConfig,
    kp: &AuthKeypair,
    round: u32,
    step: u8,
    hh_opt: Option<Hash32>,
) -> Vote {
    let witness_id = kp.public_key().derive_node_id();
    let mut v = Vote {
        block_height: cfg.height,
        round,
        header_hash_opt: hh_opt,
        witness_id,
        sig: AuthSig {
            alg_id: kp.alg_id(),
            sig_bytes: Vec::new(),
        },
    };
    let dig = if step == WAL_STEP_PREVOTE {
        v.prevote_digest(cfg.network, &cfg.chain_context_hash)
    } else {
        v.precommit_digest(cfg.network, &cfg.chain_context_hash)
    };
    v.sig = kp.sign_deterministic(&dig).unwrap();
    v
}

fn make_prevote_qc(
    cfg: &BftHeightConfig,
    kps: &[AuthKeypair],
    round: u32,
    hh: Hash32,
    indices: &[usize],
) -> PrevoteQc {
    let mut votes: Vec<(NodeId, AuthSig)> = indices
        .iter()
        .map(|&i| {
            let v = sign_vote(cfg, &kps[i], round, WAL_STEP_PREVOTE, Some(hh));
            (v.witness_id, v.sig)
        })
        .collect();
    votes.sort_by_key(|(nid, _)| *nid);
    PrevoteQc {
        locked_round: round,
        header_hash: hh,
        votes,
    }
}

#[test]
fn bft_empty_or_invalid_quorum_enters_safety_halted_without_panic() {
    let wal = ConsensusWal::in_memory();
    let cfg = BftHeightConfig {
        network: Network::Mainnet,
        chain_context_hash: [0x11; 32],
        height: 1,
        witnesses: Vec::new(),
        witness_pubkeys: BTreeMap::new(),
        quorum: 0,
        enabled_sig_algs: vec![SIG_ALG_ED25519],
    };
    let eng = BftEngine::new([0x22; 32], cfg, &wal);
    assert_eq!(eng.step, BftStep::SafetyHalted);
    assert!(eng.safety_halt_reason().is_some());
    assert_eq!(eng.proposer_for_round_opt(0), None);
}

#[test]
fn bft_wal_self_votes_seeded_into_seen_maps() {
    let (kps, cfg) = make_witness_set(4);
    let my_nid = cfg.witnesses[0];
    let mut wal = ConsensusWal::in_memory();
    let h1 = sha256(b"seeded-block");
    let pv = sign_vote(&cfg, &kps[0], 2, WAL_STEP_PREVOTE, Some(h1));
    let pc = sign_vote(&cfg, &kps[0], 2, WAL_STEP_PRECOMMIT, Some(h1));
    wal.record_vote_before_send(cfg.height, 2, WAL_STEP_PREVOTE, Some(h1), || pv)
        .unwrap();
    wal.record_vote_before_send(cfg.height, 2, WAL_STEP_PRECOMMIT, Some(h1), || pc)
        .unwrap();

    let eng = BftEngine::new(my_nid, cfg, &wal);
    assert_eq!(eng.round, 2);
    assert!(
        eng.seen_prevotes
            .get(&2)
            .and_then(|m| m.get(&Some(h1)))
            .is_some_and(|w| w.contains_key(&my_nid))
    );
    assert!(
        eng.seen_precommits
            .get(&2)
            .and_then(|m| m.get(&Some(h1)))
            .is_some_and(|w| w.contains_key(&my_nid))
    );
}

#[test]
fn bft_future_round_window_and_second_proposal_rejected() {
    let (kps, cfg) = make_witness_set(4);
    let mut wal = ConsensusWal::in_memory();
    let mut eng = BftEngine::new(cfg.witnesses[1], cfg.clone(), &wal);

    // Single vote beyond +MAX_FUTURE_ROUND_WINDOW is not stored in `seen_prevotes`
    let far_vote = sign_vote(
        &cfg,
        &kps[0],
        MAX_FUTURE_ROUND_WINDOW + 1,
        WAL_STEP_PREVOTE,
        None,
    );
    let acts = eng.on_prevote(far_vote, &kps[1], &mut wal).unwrap();
    assert!(acts.is_empty());
    assert!(
        !eng.seen_prevotes
            .contains_key(&(MAX_FUTURE_ROUND_WINDOW + 1))
    );

    // First proposal in round 0 accepted; second distinct proposal in round 0 rejected without quorum backing
    let body = BlockBody::default();
    let hdr1 = make_header(&cfg, cfg.witnesses[0], 0, 100, &body);
    let hh1 = hdr1.header_hash();
    let p1 = sign_propose(&cfg, &kps[0], 0, hdr1, body.clone(), None);
    let acts1 = eng.on_propose(p1, &kps[1], &mut wal, |_, _| true).unwrap();
    assert!(
        acts1
            .iter()
            .any(|a| matches!(a, BftAction::BroadcastPrevote(_)))
    );

    let hdr2 = make_header(&cfg, cfg.witnesses[0], 0, 200, &body);
    let hh2 = hdr2.header_hash();
    assert_ne!(hh1, hh2);
    let p2 = sign_propose(&cfg, &kps[0], 0, hdr2, body, None);
    let acts2 = eng.on_propose(p2, &kps[1], &mut wal, |_, _| true).unwrap();
    assert!(acts2.is_empty());
    assert!(!eng.proposals.contains_key(&hh2));
}

#[test]
fn bft_same_round_conflicting_prevote_qc_and_locked_qc_trigger_safety_halt() {
    let (kps, cfg) = make_witness_set(4);
    let body = BlockBody::default();
    let hdr_a = make_header(&cfg, cfg.witnesses[0], 0, 100, &body);
    let hh_a = hdr_a.header_hash();
    let hdr_b = make_header(&cfg, cfg.witnesses[0], 0, 200, &body);
    let hh_b = hdr_b.header_hash();

    // Case 1: same-round conflicting PrevoteQC via equivocating witnesses
    let mut wal = ConsensusWal::in_memory();
    let mut eng = BftEngine::new(cfg.witnesses[3], cfg.clone(), &wal);
    let prop_a = sign_propose(&cfg, &kps[0], 0, hdr_a.clone(), body.clone(), None);
    eng.on_propose(prop_a, &kps[3], &mut wal, |_, _| true)
        .unwrap();
    for i in 0..3 {
        let v = sign_vote(&cfg, &kps[i], 0, WAL_STEP_PREVOTE, Some(hh_a));
        eng.on_prevote(v, &kps[3], &mut wal).unwrap();
    }
    assert_ne!(eng.step, BftStep::SafetyHalted);

    let mut saw_double_sign = false;
    let mut saw_halt = false;
    for i in 0..3 {
        let v = sign_vote(&cfg, &kps[i], 0, WAL_STEP_PREVOTE, Some(hh_b));
        let acts = eng.on_prevote(v, &kps[3], &mut wal).unwrap();
        for a in acts {
            if matches!(a, BftAction::EmitDoubleSign(_)) {
                saw_double_sign = true;
            }
            if matches!(a, BftAction::SafetyHalt(_)) {
                saw_halt = true;
            }
        }
    }
    assert!(saw_double_sign);
    assert!(saw_halt);
    assert_eq!(eng.step, BftStep::SafetyHalted);
    assert!(eng.safety_halt_reason().is_some());

    // Case 2: conflicting locked_qc at equal round against WAL lock -> SafetyHalt
    let mut wal2 = ConsensusWal::in_memory();
    let qc_a = make_prevote_qc(&cfg, &kps, 0, hh_a, &[0, 1, 2]);
    let prop_a0 = sign_propose(&cfg, &kps[0], 0, hdr_a, body.clone(), None);
    wal2.update_lock_monotonic(cfg.height, 0, hh_a, qc_a, prop_a0.encode_canonical())
        .unwrap();

    let mut eng2 = BftEngine::new(cfg.witnesses[3], cfg.clone(), &wal2);
    let qc_b = make_prevote_qc(&cfg, &kps, 0, hh_b, &[0, 1, 2]);
    let prop_b1 = sign_propose(&cfg, &kps[1], 1, hdr_b, body, Some(qc_b));
    let acts = eng2
        .on_propose(prop_b1, &kps[3], &mut wal2, |_, _| true)
        .unwrap();
    assert!(acts.iter().any(|a| matches!(a, BftAction::SafetyHalt(_))));
    assert_eq!(eng2.step, BftStep::SafetyHalted);
    assert!(eng2.safety_halt_reason().is_some());
}

#[test]
fn bft_same_round_conflicting_finality_cert_and_retry_behavior() {
    let (kps, cfg) = make_witness_set(4);
    let body = BlockBody::default();
    let hdr_a = make_header(&cfg, cfg.witnesses[0], 0, 100, &body);
    let hh_a = hdr_a.header_hash();
    let hdr_b = make_header(&cfg, cfg.witnesses[0], 0, 200, &body);
    let hh_b = hdr_b.header_hash();

    let make_block = |hdr: BlockHeader, hh: Hash32| -> Block {
        let mut precommits: Vec<(NodeId, AuthSig)> = (0..3)
            .map(|i| {
                let v = sign_vote(&cfg, &kps[i], 0, WAL_STEP_PRECOMMIT, Some(hh));
                (v.witness_id, v.sig)
            })
            .collect();
        precommits.sort_by_key(|(nid, _)| *nid);
        Block {
            header: hdr,
            body: body.clone(),
            finality_cert: FinalityCert {
                round: 0,
                precommits,
            },
        }
    };

    let blk_a = make_block(hdr_a, hh_a);
    let blk_b = make_block(hdr_b, hh_b);
    let wal = ConsensusWal::in_memory();
    let mut eng = BftEngine::new(cfg.witnesses[3], cfg, &wal);

    // Failing verify_block must NOT transition step to Finalized (F-03)
    assert!(
        eng.on_finalized_block(blk_a.clone(), |_, _| false)
            .is_empty()
    );
    assert_eq!(eng.step, BftStep::Propose);

    // Valid finalize transitions to Finalized; duplicate same hash is idempotent (no echo storm),
    // and `reset_uncommitted_finalization` cleanly allows retry after a transient commit failure (F-03).
    let first = eng.on_finalized_block(blk_a.clone(), |_, _| true);
    assert!(matches!(first.as_slice(), [BftAction::FinalizeBlock(_)]));
    assert_eq!(eng.step, BftStep::Finalized);
    assert!(
        eng.on_finalized_block(blk_a.clone(), |_, _| true)
            .is_empty()
    );
    eng.reset_uncommitted_finalization();
    // I6: Resetting uncommitted finalization MUST retain finality protection in `Precommit`
    // so timeouts never sign NIL and `retry_pending_finality_request()` keeps retrying!
    assert_eq!(eng.step, BftStep::Precommit);
    assert!(eng.is_awaiting_finality());
    assert!(eng.pending_finality.is_some());
    assert!(eng.retry_pending_finality_request().is_some());
    let mut wal_retry = ConsensusWal::in_memory();
    assert!(
        eng.on_round_timeout(0, &kps[3], &mut wal_retry)
            .unwrap()
            .is_empty(),
        "round timeout after reset_uncommitted_finalization MUST NOT sign NIL or advance round"
    );
    assert_eq!(eng.round, 0);
    assert!(wal_retry.get_vote(eng.cfg.height, 0, WAL_STEP_PREVOTE).is_none());
    assert!(wal_retry.get_vote(eng.cfg.height, 0, WAL_STEP_PRECOMMIT).is_none());
    let retry = eng.on_finalized_block(blk_a, |_, _| true);
    assert!(matches!(retry.as_slice(), [BftAction::FinalizeBlock(_)]));

    // Conflicting FinalityCert at same height halts (F-11)
    let conflict = eng.on_finalized_block(blk_b, |_, _| true);
    assert!(matches!(conflict.as_slice(), [BftAction::SafetyHalt(_)]));
    assert_eq!(eng.step, BftStep::SafetyHalted);
    assert!(eng.safety_halt_reason().is_some());
}

#[test]
fn bft_future_timestamp_guard_and_i64_max_rejection_r2a01() {
    let (kps, cfg) = make_witness_set(4);
    let body = BlockBody::default();
    let now_utc = 1_750_000_000u64;

    // Fresh proposal within +120s allowed on Mainnet/Testnet/Devnet
    let hdr_ok = make_header(&cfg, cfg.witnesses[0], 0, now_utc + 120, &body);
    let prop_ok = sign_propose(&cfg, &kps[0], 0, hdr_ok, body.clone(), None);
    assert!(propose_timestamp_within_wall_clock(
        Network::Mainnet,
        &prop_ok,
        now_utc
    ));
    assert!(propose_timestamp_within_wall_clock(
        Network::Testnet,
        &prop_ok,
        now_utc
    ));
    assert!(propose_timestamp_within_wall_clock(
        Network::Devnet,
        &prop_ok,
        now_utc
    ));

    // Fresh proposal at +121s rejected on Mainnet/Testnet (SPEC-01 §4.2), allowed within +600s on Devnet
    let hdr_drift = make_header(&cfg, cfg.witnesses[0], 0, now_utc + 121, &body);
    let prop_drift = sign_propose(&cfg, &kps[0], 0, hdr_drift, body.clone(), None);
    assert!(!propose_timestamp_within_wall_clock(
        Network::Mainnet,
        &prop_drift,
        now_utc
    ));
    assert!(!propose_timestamp_within_wall_clock(
        Network::Testnet,
        &prop_drift,
        now_utc
    ));
    assert!(propose_timestamp_within_wall_clock(
        Network::Devnet,
        &prop_drift,
        now_utc
    ));

    // Fresh proposal beyond +600s rejected on Devnet too
    let hdr_far = make_header(&cfg, cfg.witnesses[0], 0, now_utc + 601, &body);
    let prop_far = sign_propose(&cfg, &kps[0], 0, hdr_far, body.clone(), None);
    assert!(!propose_timestamp_within_wall_clock(
        Network::Devnet,
        &prop_far,
        now_utc
    ));

    // Re-proposal with `locked_qc = Some(...)` bypasses local wall-clock drift (as long as <= i64::MAX)
    let hdr_re = make_header(&cfg, cfg.witnesses[0], 0, now_utc + 5_000, &body);
    let hh_re = hdr_re.header_hash();
    let qc_re = PrevoteQc {
        locked_round: 0,
        header_hash: hh_re,
        votes: Vec::new(),
    };
    let prop_re = sign_propose(&cfg, &kps[1], 1, hdr_re, body.clone(), Some(qc_re));
    assert!(propose_timestamp_within_wall_clock(
        Network::Mainnet,
        &prop_re,
        now_utc
    ));

    // `timestamp_utc > i64::MAX as u64` rejected everywhere (including `precheck_propose_before_pulls` & `on_propose`)
    let hdr_ovf = make_header(&cfg, cfg.witnesses[0], 0, (i64::MAX as u64) + 1, &body);
    let prop_ovf = sign_propose(&cfg, &kps[0], 0, hdr_ovf, body, None);
    assert!(!propose_timestamp_within_wall_clock(
        Network::Devnet,
        &prop_ovf,
        now_utc
    ));
    let mut wal = ConsensusWal::in_memory();
    let mut eng = BftEngine::new(cfg.witnesses[1], cfg, &wal);
    assert!(!eng.precheck_propose_before_pulls(&prop_ovf, 64, 4 * 1024 * 1024));
    assert!(
        eng.on_propose(prop_ovf, &kps[1], &mut wal, |_, _| true)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn bft_want_proposal_rejects_non_witness_r2a08() {
    let (kps, cfg) = make_witness_set(4);
    let mut wal = ConsensusWal::in_memory();
    let mut eng = BftEngine::new(cfg.witnesses[1], cfg.clone(), &wal);
    let body = BlockBody::default();
    let hdr = make_header(&cfg, cfg.witnesses[0], 0, 100, &body);
    let hh = hdr.header_hash();
    let prop = sign_propose(&cfg, &kps[0], 0, hdr, body, None);
    eng.on_propose(prop, &kps[1], &mut wal, |_, _| true)
        .unwrap();

    let req = WantProposal {
        block_height: cfg.height,
        round: 0,
        header_hash: hh,
    };
    // Current-height witness succeeds
    assert!(eng.on_want_proposal(cfg.witnesses[2], &req).is_some());
    // Non-witness is strictly rejected
    let outsider = [0xEE; 32];
    assert!(eng.on_want_proposal(outsider, &req).is_none());
}

#[test]
fn bft_conflicting_locked_qc_ingests_votes_emits_double_sign_and_halts_r2a12() {
    let (kps, cfg) = make_witness_set(4);
    let body = BlockBody::default();
    let hdr_a = make_header(&cfg, cfg.witnesses[0], 0, 100, &body);
    let hh_a = hdr_a.header_hash();
    let hdr_b = make_header(&cfg, cfg.witnesses[0], 0, 200, &body);
    let hh_b = hdr_b.header_hash();

    let qc_a = make_prevote_qc(&cfg, &kps, 0, hh_a, &[0, 1, 2]);
    let qc_b = make_prevote_qc(&cfg, &kps, 0, hh_b, &[0, 1, 2]);

    let mut wal = ConsensusWal::in_memory();
    let mut eng = BftEngine::new(cfg.witnesses[3], cfg.clone(), &wal);
    let prop_a1 = sign_propose(&cfg, &kps[1], 1, hdr_a, body.clone(), Some(qc_a));
    let acts1 = eng
        .on_propose(prop_a1, &kps[3], &mut wal, |_, _| false)
        .unwrap();
    assert!(acts1.is_empty());
    assert!(wal.get_lock(cfg.height).is_none());
    assert!(eng.has_quorum_qc_backing(&hh_a));

    let prop_b2 = sign_propose(&cfg, &kps[2], 2, hdr_b, body, Some(qc_b));
    let acts2 = eng
        .on_propose(prop_b2, &kps[3], &mut wal, |_, _| true)
        .unwrap();
    let ds_count = acts2
        .iter()
        .filter(|a| matches!(a, BftAction::EmitDoubleSign(_)))
        .count();
    assert_eq!(
        ds_count, 3,
        "all 3 equivocating witnesses in locked_qc must emit 0x66"
    );
    assert!(acts2.iter().any(|a| matches!(a, BftAction::SafetyHalt(_))));
    assert_eq!(eng.step, BftStep::SafetyHalted);
    assert!(eng.safety_halt_reason().is_some());
}

/// Audit #02: >64 partition rounds evict oldest unlocked proposals cleanly while preserving
/// locked / quorum-backed / current-round proposals so post-partition heal converges immediately.
#[test]
fn bft_bounded_eviction_converges_after_over_64_partition_rounds_audit_02() {
    let (kps, cfg) = make_witness_set(4);
    let body = BlockBody::default();
    let mut wal = ConsensusWal::in_memory();
    let mut eng = BftEngine::new(cfg.witnesses[3], cfg.clone(), &wal);

    // Lock on round 0's proposal so we can verify eviction NEVER evicts WAL lock!
    let hdr_lock = make_header(&cfg, cfg.witnesses[0], 0, 100, &body);
    let hh_lock = hdr_lock.header_hash();
    let prop_lock = sign_propose(&cfg, &kps[0], 0, hdr_lock, body.clone(), None);
    eng.on_propose(prop_lock, &kps[3], &mut wal, |_, _| true)
        .unwrap();
    for i in 0..3 {
        let v = sign_vote(&cfg, &kps[i], 0, WAL_STEP_PREVOTE, Some(hh_lock));
        eng.on_prevote(v, &kps[3], &mut wal).unwrap();
    }
    assert!(wal.get_lock(cfg.height).is_some());

    // Advance through 80 distinct rounds of unlocked proposals (> 64 cap)
    for r in 1..=80u32 {
        eng.on_round_timeout(r - 1, &kps[3], &mut wal).unwrap();
        assert_eq!(eng.round, r);
        let p_idx = (r as usize) % cfg.witnesses.len();
        let hdr = make_header(&cfg, cfg.witnesses[p_idx], r, 1_000 + r as u64, &body);
        let prop = sign_propose(&cfg, &kps[p_idx], r, hdr, body.clone(), None);
        eng.on_propose(prop, &kps[3], &mut wal, |_, _| true)
            .unwrap();
        assert!(
            eng.proposals.len() <= MAX_CACHED_PROPOSALS_PER_HEIGHT,
            "proposals map must stay bounded at <= 64"
        );
        assert!(
            eng.proposals.contains_key(&hh_lock),
            "WAL-locked proposal must NEVER be evicted!"
        );
    }

    // Round 80 proposal MUST be admitted and `proposals_by_round` synchronized
    let r80_hh = *eng
        .proposals_by_round
        .get(&80)
        .expect("round 80 proposal admitted after eviction");
    assert!(eng.proposals.contains_key(&r80_hh));
    for &h in eng.proposals_by_round.values() {
        assert!(
            eng.proposals.contains_key(&h),
            "proposals_by_round must stay synchronized with proposals"
        );
    }
}

/// Audit #04: `f + 1` fast-forward works across arbitrary round gaps (40 and 1000 rounds > 16)
/// while `<= f` Byzantine witnesses at round 999_999 can NEVER pull honest nodes ahead.
#[test]
fn bft_f_plus_1_fast_forward_beyond_future_window_and_byzantine_floor_audit_04() {
    let (kps, cfg) = make_witness_set(4); // W=4, Q=3, f=1, f+1=2
    let mut wal = ConsensusWal::in_memory();
    let mut eng = BftEngine::new(cfg.witnesses[3], cfg.clone(), &wal);
    assert_eq!(eng.round, 0);

    // 1 Byzantine witness at round 999_999 MUST NOT jump honest witness
    let byz = sign_vote(&cfg, &kps[0], 999_999, WAL_STEP_PREVOTE, None);
    let acts0 = eng.on_prevote(byz, &kps[3], &mut wal).unwrap();
    assert!(acts0.is_empty());
    assert_eq!(eng.round, 0);

    // 1st honest witness at round 40 (+ Byzantine at 999_999 -> 2 distinct witnesses > 0!)
    // Floor = 2nd highest = 40 (the honest witness's round, NEVER 999_999!)
    let h40 = sha256(b"round-40-block");
    let v1_40 = sign_vote(&cfg, &kps[1], 40, WAL_STEP_PREVOTE, Some(h40));
    let _ = eng.on_prevote(v1_40, &kps[3], &mut wal).unwrap();
    assert_eq!(
        eng.round, 40,
        "must jump to Tendermint Line 55 floor (round 40), NEVER 999_999!"
    );

    // Now jump another 1000 rounds with 2 honest witnesses (W1 & W2 at round 1040, W0 Byzantine at 999_999)
    let mut wal2 = ConsensusWal::in_memory();
    let mut eng2 = BftEngine::new(cfg.witnesses[3], cfg.clone(), &wal2);
    let h1040 = sha256(b"round-1040-block");
    let v1_1040 = sign_vote(&cfg, &kps[1], 1040, WAL_STEP_PREVOTE, Some(h1040));
    let acts_a = eng2.on_prevote(v1_1040, &kps[3], &mut wal2).unwrap();
    assert!(acts_a.is_empty());
    assert_eq!(eng2.round, 0);

    let v2_1040 = sign_vote(&cfg, &kps[2], 1040, WAL_STEP_PREVOTE, Some(h1040));
    let acts_b = eng2.on_prevote(v2_1040, &kps[3], &mut wal2).unwrap();
    assert_eq!(
        eng2.round, 1040,
        "2 honest witnesses at round 1040 must pull lagging witness immediately from round 0!"
    );
    // Saved vote from W1 at round 1040 was also ingested, so early 0x65 pull fires immediately!
    assert!(acts_b.iter().any(|a| matches!(
        a,
        BftAction::RequestProposal { request, .. } if request.round == 1040 && request.header_hash == h1040
    )));
}

/// Audit #21: WAL context mismatch halts BftEngine with clear reason; foreign-domain unbound WAL
/// votes and locks are NEVER counted in seen maps or replayed.
#[test]
fn bft_wal_context_mismatch_halts_and_foreign_domain_votes_ignored_audit_21() {
    let (kps, cfg) = make_witness_set(4);
    let my_nid = cfg.witnesses[0];

    // 1. Bound WAL with mismatched network/chain_ctx/node_id -> SafetyHalted with reason!
    let bad_ctx = WalContext {
        network: Network::Mainnet,
        genesis_hash: sha256(b"other-gen"),
        chain_context_hash: sha256(b"other-ctx"),
        node_id: my_nid,
    };
    let bound_wal = ConsensusWal::in_memory_bound(bad_ctx);
    let eng_halted = BftEngine::new(my_nid, cfg.clone(), &bound_wal);
    assert_eq!(eng_halted.step, BftStep::SafetyHalted);
    assert!(
        eng_halted
            .safety_halt_reason()
            .is_some_and(|r| r.contains("WAL context mismatch"))
    );
    assert!(eng_halted.replay_wal_votes_for_current_round(&bound_wal).is_empty());

    // 2. Unbound WAL containing a foreign-domain vote & foreign-domain lock: NEVER seeded or replayed!
    let mut foreign_cfg = cfg.clone();
    foreign_cfg.chain_context_hash = sha256(b"foreign-domain-ctx");
    let h_for = sha256(b"foreign-h");
    let foreign_pv = sign_vote(&foreign_cfg, &kps[0], 3, WAL_STEP_PREVOTE, Some(h_for));
    let body = BlockBody::default();
    let hdr_for = make_header(&foreign_cfg, cfg.witnesses[0], 3, 500, &body);
    let hh_for = hdr_for.header_hash();
    let foreign_prop = sign_propose(&foreign_cfg, &kps[0], 3, hdr_for, body, None);
    let foreign_qc = make_prevote_qc(&foreign_cfg, &kps, 3, hh_for, &[0, 1, 2]);

    let mut unbound_wal = ConsensusWal::in_memory();
    unbound_wal
        .record_vote_before_send(cfg.height, 3, WAL_STEP_PREVOTE, Some(h_for), || foreign_pv)
        .unwrap();
    unbound_wal
        .update_lock_monotonic(
            cfg.height,
            3,
            hh_for,
            foreign_qc,
            foreign_prop.encode_canonical(),
        )
        .unwrap();

    let eng = BftEngine::new(my_nid, cfg.clone(), &unbound_wal);
    assert_eq!(eng.step, BftStep::Propose);
    assert_eq!(
        eng.round, 0,
        "foreign-domain WAL votes/locks must NOT advance round"
    );
    assert!(eng.seen_prevotes.is_empty());
    assert!(eng.proposals.is_empty());

    // Even if round were forced to 3, `replay_wal_votes_for_current_round` MUST NOT emit foreign vote!
    let mut eng_r3 = eng;
    eng_r3.round = 3;
    assert!(
        eng_r3
            .replay_wal_votes_for_current_round(&unbound_wal)
            .is_empty()
    );
}

/// Audit #34: Locked proposer restarting in the SAME round (`lock.locked_round == self.round`)
/// MUST NEVER construct a re-proposal with `locked_qc.locked_round == round`; it replays the
/// exact valid original proposal for that round (or returns empty if lock's orig was earlier).
#[test]
fn bft_locked_proposer_restart_in_same_round_never_attaches_same_round_qc_audit_34() {
    let (kps, cfg) = make_witness_set(4);
    let body = BlockBody::default();
    let p0 = cfg.witnesses[0];

    // Subcase A: Proposer P0 proposed at round 0, locked at round 0, crashed & restarted at round 0
    // (even with no separate `WalProposalEntry`!)
    let hdr0 = make_header(&cfg, p0, 0, 100, &body);
    let hh0 = hdr0.header_hash();
    let orig0 = sign_propose(&cfg, &kps[0], 0, hdr0.clone(), body.clone(), None);
    let qc0 = make_prevote_qc(&cfg, &kps, 0, hh0, &[0, 1, 2]);
    let mut wal = ConsensusWal::in_memory();
    wal.update_lock_monotonic(cfg.height, 0, hh0, qc0.clone(), orig0.encode_canonical())
        .unwrap();

    let mut eng = BftEngine::new(p0, cfg.clone(), &wal);
    assert_eq!(eng.round, 0);
    let acts = eng
        .try_propose(&kps[0], &mut wal, |_| {
            panic!("must not build fresh block when locked")
        })
        .unwrap();
    let emitted: Vec<&BlockPropose> = acts
        .iter()
        .filter_map(|a| match a {
            BftAction::BroadcastPropose(p) => Some(p),
            _ => None,
        })
        .collect();
    assert_eq!(emitted.len(), 1);
    assert!(
        emitted[0].locked_qc.is_none(),
        "must replay exact round-0 proposal WITHOUT attaching same-round locked_qc!"
    );
    assert!(eng.validate_propose_precheck(emitted[0]));

    // Subcase B: P1 is proposer of round 1, but lock at round 1 carries round-0's proposal (`orig.round == 0 != 1`).
    // Restarting at round 1 MUST return empty (wait for round > 1) rather than emitting invalid `locked_round == round`!
    let p1 = cfg.witnesses[1];
    let qc1 = make_prevote_qc(&cfg, &kps, 1, hh0, &[0, 1, 2]);
    let mut wal_b = ConsensusWal::in_memory();
    wal_b
        .update_lock_monotonic(cfg.height, 1, hh0, qc1, orig0.encode_canonical())
        .unwrap();
    let mut eng_b = BftEngine::new(p1, cfg.clone(), &wal_b);
    assert_eq!(eng_b.round, 1);
    let acts_b = eng_b
        .try_propose(&kps[1], &mut wal_b, |_| {
            panic!("must not build fresh block when locked")
        })
        .unwrap();
    assert!(
        acts_b.is_empty(),
        "must wait for round > locked_round instead of emitting locked_round == round"
    );
}

/// Audit #35: Proposer persists own proposal to WAL before broadcast and replays ONLY that exact
/// proposal on restart — and NEVER builds a 2nd candidate if already prevoted in that round.
#[test]
fn bft_persists_own_proposal_and_never_builds_second_candidate_on_restart_audit_35() {
    let (kps, cfg) = make_witness_set(4);
    let p0 = cfg.witnesses[0];
    let body = BlockBody::default();
    let mut wal = ConsensusWal::in_memory();
    let mut eng1 = BftEngine::new(p0, cfg.clone(), &wal);

    let hdr_t1 = make_header(&cfg, p0, 0, 1_000, &body);
    let hh_t1 = hdr_t1.header_hash();
    let acts1 = eng1
        .try_propose(&kps[0], &mut wal, |_| {
            Some((hdr_t1.clone(), body.clone(), ProposeEvidence::default()))
        })
        .unwrap();
    assert!(acts1.iter().any(|a| matches!(a, BftAction::BroadcastPropose(_))));
    assert!(wal.get_proposal(cfg.height, 0).is_some());

    // Crash & restart proposer P0 at round 0 with a callback that WOULD return a newer timestamp!
    let mut eng2 = BftEngine::new(p0, cfg.clone(), &wal);
    let hdr_t2 = make_header(&cfg, p0, 0, 2_000, &body);
    assert_ne!(hh_t1, hdr_t2.header_hash());
    let acts2 = eng2
        .try_propose(&kps[0], &mut wal, |_| {
            Some((hdr_t2.clone(), body.clone(), ProposeEvidence::default()))
        })
        .unwrap();
    let replayed = acts2
        .iter()
        .find_map(|a| match a {
            BftAction::BroadcastPropose(p) => Some(p),
            _ => None,
        })
        .expect("must replay persisted proposal");
    assert_eq!(replayed.header.header_hash(), hh_t1);
    assert_eq!(replayed.header.timestamp_utc, 1_000);

    // Legacy/edge case: WAL has PREVOTE(Some(H)) at round 0, NO WalProposalEntry, and proposal not in memory:
    // `try_propose` MUST NOT call `build_fresh_block` to emit a conflicting candidate!
    let mut wal_legacy = ConsensusWal::in_memory();
    let pv = sign_vote(&cfg, &kps[0], 0, WAL_STEP_PREVOTE, Some(hh_t1));
    wal_legacy
        .record_vote_before_send(cfg.height, 0, WAL_STEP_PREVOTE, Some(hh_t1), || pv)
        .unwrap();
    let mut eng3 = BftEngine::new(p0, cfg.clone(), &wal_legacy);
    let acts3 = eng3
        .try_propose(&kps[0], &mut wal_legacy, |_| {
            panic!("must NEVER build a 2nd candidate after already prevoting in round 0!")
        })
        .unwrap();
    assert!(acts3.is_empty());
}

/// Audit #36 & #37:
/// - Pending finality stops ALL further vote signing (including timeout NILs) and survives restart.
/// - Separate `prevote_qc_requested` vs `finality_requested` ensures FinalityCert ALWAYS pulls
///   even after early + PrevoteQC pulls fired, and expands to new signers + supports retry helper.
/// - Arriving valid block finalizes ONCE; arriving invalid block despite `>= Q` precommits halts!
#[test]
fn bft_pending_finality_stops_signing_separates_pulls_and_survives_restart_audit_36_37() {
    let (kps, cfg) = make_witness_set(4);
    let body = BlockBody::default();
    let hdr = make_header(&cfg, cfg.witnesses[0], 0, 100, &body);
    let hh = hdr.header_hash();
    let prop = sign_propose(&cfg, &kps[0], 0, hdr, body, None);

    let mut wal = ConsensusWal::in_memory();
    let mut eng = BftEngine::new(cfg.witnesses[3], cfg.clone(), &wal);

    // 1. Trigger early pull (f+1 = 2 prevotes) AND PrevoteQC pull (Q = 3 prevotes) while missing proposal
    let pv0 = sign_vote(&cfg, &kps[0], 0, WAL_STEP_PREVOTE, Some(hh));
    let pv1 = sign_vote(&cfg, &kps[1], 0, WAL_STEP_PREVOTE, Some(hh));
    let pv2 = sign_vote(&cfg, &kps[2], 0, WAL_STEP_PREVOTE, Some(hh));
    eng.on_prevote(pv0, &kps[3], &mut wal).unwrap();
    let early_acts = eng.on_prevote(pv1, &kps[3], &mut wal).unwrap();
    assert!(early_acts.iter().any(|a| matches!(a, BftAction::RequestProposal { .. })));
    let qc_acts = eng.on_prevote(pv2, &kps[3], &mut wal).unwrap();
    assert!(qc_acts.iter().any(|a| matches!(a, BftAction::RequestProposal { .. })));

    // 2. Now Q = 3 precommits arrive for (0, hh) while still missing proposal:
    // #37: MUST STILL emit RequestProposal via `finality_requested`!
    // #36: MUST enter `pending_finality` (persisted in WAL) and STOP signing votes!
    let pc0 = sign_vote(&cfg, &kps[0], 0, WAL_STEP_PRECOMMIT, Some(hh));
    let pc1 = sign_vote(&cfg, &kps[1], 0, WAL_STEP_PRECOMMIT, Some(hh));
    let pc2 = sign_vote(&cfg, &kps[2], 0, WAL_STEP_PRECOMMIT, Some(hh));
    eng.on_precommit(pc0, &kps[3], &mut wal).unwrap();
    eng.on_precommit(pc1, &kps[3], &mut wal).unwrap();
    let fin_pull_acts = eng.on_precommit(pc2, &kps[3], &mut wal).unwrap();
    assert!(
        fin_pull_acts.iter().any(|a| matches!(
            a,
            BftAction::RequestProposal { target_witnesses, request }
                if request.header_hash == hh && target_witnesses.len() == 3
        )),
        "FinalityCert MUST emit its own RequestProposal even after PrevoteQC pulled!"
    );
    assert!(eng.is_awaiting_finality());
    assert!(eng.pending_finality.is_some());
    assert!(wal.get_pending_finality(cfg.height).is_some());

    // Timeout MUST NOT sign NIL votes or advance round!
    let timeout_acts = eng.on_round_timeout(0, &kps[3], &mut wal).unwrap();
    assert!(timeout_acts.is_empty());
    assert_eq!(eng.round, 0);
    assert!(wal.get_vote(cfg.height, 0, WAL_STEP_PREVOTE).is_none());
    assert!(wal.get_vote(cfg.height, 0, WAL_STEP_PRECOMMIT).is_none());

    // Retry helper returns RequestProposal targeting all signers
    assert!(matches!(
        eng.retry_pending_finality_request(),
        Some(BftAction::RequestProposal { target_witnesses, .. }) if target_witnesses.len() == 3
    ));
    eng.reset_pending_finality_pull();

    // 3. Simulate crash-restart: recovered BftEngine MUST STILL be awaiting finality and stop signing!
    let mut eng_restarted = BftEngine::new(cfg.witnesses[3], cfg.clone(), &wal);
    assert!(eng_restarted.is_awaiting_finality());
    assert!(
        eng_restarted
            .on_round_timeout(0, &kps[3], &mut wal)
            .unwrap()
            .is_empty()
    );
    assert!(eng_restarted.retry_pending_finality_request().is_some());

    // 4. If arriving block fails `verify_block` despite `>= Q` precommits -> MUST trigger SafetyHalt!
    let mut wal_bad = wal.clone();
    let mut eng_bad = BftEngine::new(cfg.witnesses[3], cfg.clone(), &wal_bad);
    let bad_acts = eng_bad
        .on_propose(prop.clone(), &kps[3], &mut wal_bad, |_, _| false)
        .unwrap();
    assert!(bad_acts.iter().any(|a| matches!(a, BftAction::SafetyHalt(_))));
    assert_eq!(eng_bad.step, BftStep::SafetyHalted);
    assert!(eng_bad.safety_halt_reason().is_some());

    // 5. Valid block arrival finalizes ONCE without signing any vote!
    let fin_acts = eng_restarted
        .on_propose(prop.clone(), &kps[3], &mut wal, |_, _| true)
        .unwrap();
    assert_eq!(
        fin_acts
            .iter()
            .filter(|a| matches!(a, BftAction::FinalizeBlock(_)))
            .count(),
        1
    );
    assert!(
        !fin_acts.iter().any(|a| matches!(
            a,
            BftAction::BroadcastPrevote(_) | BftAction::BroadcastPrecommit(_)
        ))
    );
    assert_eq!(eng_restarted.step, BftStep::Finalized);
    assert!(eng_restarted.pending_finality.is_none());
    // Duplicate delivery is a no-op
    assert!(
        eng_restarted
            .on_propose(prop, &kps[3], &mut wal, |_, _| true)
            .unwrap()
            .is_empty()
    );
}

/// Audit #37: Expandable signer targets on 7-witness set (`W=7, Q=5`) when 6th witness precommits later.
#[test]
fn bft_finality_pull_expands_to_late_arriving_signers_audit_37() {
    let (kps7, cfg7) = make_witness_set(7); // W=7, Q=5
    let hh7 = sha256(b"w7-finality-h");
    let mut wal7 = ConsensusWal::in_memory();
    let mut eng = BftEngine::new(cfg7.witnesses[6], cfg7.clone(), &wal7);

    for i in 0..4 {
        let pc = sign_vote(&cfg7, &kps7[i], 0, WAL_STEP_PRECOMMIT, Some(hh7));
        assert!(eng.on_precommit(pc, &kps7[6], &mut wal7).unwrap().is_empty());
    }
    // 5th precommit reaches Q=5 -> pulls from witnesses 0..=4
    let pc4 = sign_vote(&cfg7, &kps7[4], 0, WAL_STEP_PRECOMMIT, Some(hh7));
    let acts_q = eng.on_precommit(pc4, &kps7[6], &mut wal7).unwrap();
    let first_targets = acts_q
        .iter()
        .find_map(|a| match a {
            BftAction::RequestProposal {
                target_witnesses, ..
            } => Some(target_witnesses.clone()),
            _ => None,
        })
        .expect("must pull at Q=5");
    assert_eq!(first_targets.len(), 5);

    // 6th witness precommit arrives later -> MUST emit RequestProposal targeting ONLY the new 6th witness!
    let pc5 = sign_vote(&cfg7, &kps7[5], 0, WAL_STEP_PRECOMMIT, Some(hh7));
    let acts_extra = eng.on_precommit(pc5, &kps7[6], &mut wal7).unwrap();
    let extra_targets = acts_extra
        .iter()
        .find_map(|a| match a {
            BftAction::RequestProposal {
                target_witnesses, ..
            } => Some(target_witnesses.clone()),
            _ => None,
        })
        .expect("must pull from newly arrived 6th precommit signer");
    assert_eq!(extra_targets, vec![cfg7.witnesses[5]]);
}

/// Audit #20 & #38: `verified_prevotes_for_relay` returns bounded verified prevotes prioritizing
/// locked/quorum rounds and current round; `safety_halt_reason` tracks halt diagnostics.
#[test]
fn bft_verified_prevotes_for_relay_and_safety_halt_reason_audit_20_38() {
    let (kps, cfg) = make_witness_set(4);
    let mut wal = ConsensusWal::in_memory();
    let mut eng = BftEngine::new(cfg.witnesses[3], cfg.clone(), &wal);

    let h0 = sha256(b"locked-r0");
    let h2 = sha256(b"cur-r2");
    // Round 0: full quorum (3 prevotes for h0)
    for i in 0..3 {
        let v = sign_vote(&cfg, &kps[i], 0, WAL_STEP_PREVOTE, Some(h0));
        eng.on_prevote(v, &kps[3], &mut wal).unwrap();
    }
    // Advance to round 2
    eng.on_round_timeout(0, &kps[3], &mut wal).unwrap();
    eng.on_round_timeout(1, &kps[3], &mut wal).unwrap();
    assert_eq!(eng.round, 2);
    // Round 2: 2 prevotes for h2
    for i in 0..2 {
        let v = sign_vote(&cfg, &kps[i], 2, WAL_STEP_PREVOTE, Some(h2));
        eng.on_prevote(v, &kps[3], &mut wal).unwrap();
    }

    let relay_5 = eng.verified_prevotes_for_relay(5);
    assert_eq!(relay_5.len(), 5);
    // First 3 must be the quorum-backed round-0 prevotes; next 2 must be current-round (round 2) prevotes!
    assert!(relay_5[0..3].iter().all(|v| v.round == 0 && v.header_hash_opt == Some(h0)));
    assert!(relay_5[3..5].iter().all(|v| v.round == 2 && v.header_hash_opt == Some(h2)));

    // Respects strict `max_votes` bound
    assert_eq!(eng.verified_prevotes_for_relay(2).len(), 2);
    assert!(eng.verified_prevotes_for_relay(0).is_empty());

    // `set_safety_halt` sets both step and reason and stops relay
    eng.set_safety_halt("manual audit halt");
    assert_eq!(eng.step, BftStep::SafetyHalted);
    assert_eq!(eng.safety_halt_reason(), Some("manual audit halt"));
    assert!(eng.verified_prevotes_for_relay(10).is_empty());
}

/// Audit I4: >64 rounds where EVERY round's proposal has `f + 1` prevotes MUST still stay bounded
/// at `<= MAX_CACHED_PROPOSALS_PER_HEIGHT` (64), AND large proposals MUST obey `MAX_PROPOSAL_CACHE_BYTES`!
#[test]
fn bft_proposal_cache_evicts_old_f_plus_1_prevoted_and_enforces_byte_cap_i4() {
    let (kps, cfg) = make_witness_set(4); // W=4, Q=3, f+1=2
    let body = BlockBody::default();
    let mut wal = ConsensusWal::in_memory();
    let mut eng = BftEngine::new(cfg.witnesses[3], cfg.clone(), &wal);

    // Lock on round 0's proposal so we confirm WAL lock is NEVER evicted!
    let hdr0 = make_header(&cfg, cfg.witnesses[0], 0, 100, &body);
    let hh0 = hdr0.header_hash();
    let prop0 = sign_propose(&cfg, &kps[0], 0, hdr0, body.clone(), None);
    eng.on_propose(prop0, &kps[3], &mut wal, |_, _| true).unwrap();
    for i in 0..3 {
        let v = sign_vote(&cfg, &kps[i], 0, WAL_STEP_PREVOTE, Some(hh0));
        eng.on_prevote(v, &kps[3], &mut wal).unwrap();
    }
    assert!(wal.get_lock(cfg.height).is_some());

    // Advance through 80 rounds where EVERY proposal receives `f + 1 = 2` prevotes!
    for r in 1..=80u32 {
        eng.on_round_timeout(r - 1, &kps[3], &mut wal).unwrap();
        let p_idx = (r as usize) % cfg.witnesses.len();
        let hdr = make_header(&cfg, cfg.witnesses[p_idx], r, 2_000 + r as u64, &body);
        let hh = hdr.header_hash();
        let prop = sign_propose(&cfg, &kps[p_idx], r, hdr, body.clone(), None);
        // Send f+1 = 2 prevotes BEFORE admitting proposal to exercise both early_requested & seen_prevotes!
        for i in 0..2 {
            let v = sign_vote(&cfg, &kps[i], r, WAL_STEP_PREVOTE, Some(hh));
            eng.on_prevote(v, &kps[3], &mut wal).unwrap();
        }
        eng.on_propose(prop, &kps[3], &mut wal, |_, _| true).unwrap();
        assert!(
            eng.proposals.len() <= MAX_CACHED_PROPOSALS_PER_HEIGHT,
            "proposals cache bypassed 64-entry cap at round {r}: len={}",
            eng.proposals.len()
        );
        assert!(eng.proposals.contains_key(&hh0), "WAL lock must remain cached");
    }
    assert!(
        eng.proposals_by_round.contains_key(&80),
        "current round proposal must remain cached"
    );

    // Part 2: Hard total byte cap (`MAX_PROPOSAL_CACHE_BYTES = 64 MiB`) triggers eviction well before 64 entries!
    let mut wal_big = ConsensusWal::in_memory();
    let mut eng_big = BftEngine::new(cfg.witnesses[3], cfg.clone(), &wal_big);
    let big_sig = vec![0xABu8; 4 * 1024 * 1024]; // ~4 MiB per proposal
    for r in 0..20u32 {
        if r > 0 {
            eng_big.on_round_timeout(r - 1, &kps[3], &mut wal_big).unwrap();
        }
        let p_idx = (r as usize) % cfg.witnesses.len();
        let mut hdr = make_header(&cfg, cfg.witnesses[p_idx], r, 5_000 + r as u64, &body);
        hdr.proposer_bls_reveal.sig_bytes = big_sig.clone();
        let prop = sign_propose(&cfg, &kps[p_idx], r, hdr, body.clone(), None);
        eng_big
            .on_propose(prop, &kps[3], &mut wal_big, |_, _| true)
            .unwrap();
        assert!(
            eng_big.proposal_cache_bytes() <= MAX_PROPOSAL_CACHE_BYTES,
            "proposal_cache_bytes {} exceeded hard 64 MiB cap at round {r}",
            eng_big.proposal_cache_bytes()
        );
    }
    assert!(
        eng_big.proposals.len() <= 16,
        "expected byte-cap eviction to hold <= 16 x 4 MiB proposals, got {}",
        eng_big.proposals.len()
    );
    assert!(eng_big.proposals_by_round.contains_key(&19));
}

/// Audit I5: Stalled height prunes ancient prevote/precommit rounds far behind `self.round`
/// while preserving the WAL-locked round and recent `[round - 16 ..= round]` window.
#[test]
fn bft_prunes_ancient_vote_rounds_on_stalled_height_keeping_lock_and_window_i5() {
    let (kps, cfg) = make_witness_set(4);
    let body = BlockBody::default();
    let mut wal = ConsensusWal::in_memory();
    let mut eng = BftEngine::new(cfg.witnesses[3], cfg.clone(), &wal);

    // Lock at round 0 so we verify round 0 is preserved across pruning!
    let hdr0 = make_header(&cfg, cfg.witnesses[0], 0, 100, &body);
    let hh0 = hdr0.header_hash();
    let prop0 = sign_propose(&cfg, &kps[0], 0, hdr0, body.clone(), None);
    eng.on_propose(prop0, &kps[3], &mut wal, |_, _| true).unwrap();
    for i in 0..3 {
        let v = sign_vote(&cfg, &kps[i], 0, WAL_STEP_PREVOTE, Some(hh0));
        eng.on_prevote(v, &kps[3], &mut wal).unwrap();
    }
    assert!(wal.get_lock(cfg.height).is_some());

    // Simulate 60 stalled rounds with NIL prevotes & precommits in every round
    for r in 0..60u32 {
        for i in 0..2 {
            let pv = sign_vote(&cfg, &kps[i], r, WAL_STEP_PREVOTE, None);
            let pc = sign_vote(&cfg, &kps[i], r, WAL_STEP_PRECOMMIT, None);
            eng.on_prevote(pv, &kps[3], &mut wal).unwrap();
            eng.on_precommit(pc, &kps[3], &mut wal).unwrap();
        }
        eng.on_round_timeout(r, &kps[3], &mut wal).unwrap();
    }
    assert_eq!(eng.round, 60);

    // Ancient unlocked rounds (e.g. 1..=43) MUST be pruned while lock (0) and recent window (44..=60) stay!
    assert!(eng.seen_prevotes.contains_key(&0), "locked round 0 must be preserved");
    assert!(eng.seen_prevotes.contains_key(&44), "round - 16 boundary must be preserved");
    assert!(!eng.seen_prevotes.contains_key(&10), "ancient round 10 must be pruned");
    assert!(!eng.seen_precommits.contains_key(&10), "ancient precommit round 10 must be pruned");
    assert!(
        eng.seen_prevotes.len() <= (MAX_RETAINED_PAST_ROUNDS as usize) + 3,
        "seen_prevotes grew unboundedly: {}",
        eng.seen_prevotes.len()
    );
    assert!(
        eng.seen_precommits.len() <= (MAX_RETAINED_PAST_ROUNDS as usize) + 3,
        "seen_precommits grew unboundedly: {}",
        eng.seen_precommits.len()
    );

    // Late ancient vote from round 10 MUST be ignored rather than re-populating pruned maps!
    let ancient_pv = sign_vote(&cfg, &kps[2], 10, WAL_STEP_PREVOTE, None);
    assert!(eng.on_prevote(ancient_pv, &kps[3], &mut wal).unwrap().is_empty());
    assert!(!eng.seen_prevotes.contains_key(&10));
}
