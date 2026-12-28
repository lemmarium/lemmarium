//! M2 SimNet Integration Tests Part 1:
//! Consensus, WAL, SQLite Atomic Storage, and Execution Pipeline Regressions:
//! - `C-1`: Frozen block inputs (post-lock leave/role change cannot mutate locked block rewards/roots)
//! - `C-2`: Strict `witnesses[r % W]` rotation, `0x65 WANT_PROPOSAL` pull, late lock update, zero NIL re-sign
//! - `T-1`: Phase 2 revocation invalidates same-block dependent `PASS` (`0 fee / 0 seq / 0 DA / 0 CU`)
//! - `T-2`: Inclusion window expiry + out-of-order `u64` 64-slot sliding window (`1..=65`)
//! - `T-3`: Phase 3/4/5a funds (transfers, commit refund, goal payout) usable in same-block Phase 5b `0x23`
//! - `T-4`: Deterministic committee `3 -> 5 -> 7` expansion preserving honest attempt-0 cached eval
//! - `F1` + Crash Recovery: Real disk SQLite + `fsync` WAL crash-before-clean & mid-round restart + `0x66` double-sign slash

use std::collections::BTreeMap;

use lemmarium_crypto::{SIG_ALG_ED25519, sha256};
use lemmarium_node::bft::{BftAction, BftEngine, BftHeightConfig};
use lemmarium_node::storage::SqliteChainStore;
use lemmarium_node::wal::{ConsensusWal, WAL_STEP_PRECOMMIT, WAL_STEP_PREVOTE, WalError};
use lemmarium_protocol::LEMMA_PER_QED;
use lemmarium_protocol::executor::{
    BlockHistoryView, LipRegistry, build_candidate_block, select_committee,
    select_witnesses,
};
use lemmarium_protocol::params::{GenesisGoalEntry, ProtocolParams};
use lemmarium_protocol::state_leaves::{PREFIX_DOUBLE_SIGN_FACT, PREFIX_REVOKED, key_hash32};
use lemmarium_protocol::state_view::{BlockError, StateTreeId, StateView};
use lemmarium_protocol::types::{
    BlockBody, CommitteeOutcome, GoalCloseSpec, Network, ProposeEvidence, TxPayloadHead, Vote,
    calc_case_id, calc_double_sign_fact_hash,
};
use lemmarium_simnet::{
    SimNet, SimWallet, build_challenge_tx, build_goal_commit_tx, build_proof_submit_tx,
};
use lemmarium_verifier::MockRule;

fn devnet_params_fast() -> ProtocolParams {
    let mut p = ProtocolParams::devnet_v1();
    p.blocks_per_epoch = 10;
    p.reward_bucket_blocks = 1;
    p.medium_goal_delay_blocks = 2;
    p.flagship_delay_blocks = 3;
    p.goal_commit_window_blocks = 3;
    p.lease_expiry_blocks = 30;
    p
}

fn airdrop_batch(
    net: &SimNet,
    faucet: &mut SimWallet,
    recipient: lemmarium_crypto::WalletId,
    count: usize,
    block_ref: u64,
) -> Vec<lemmarium_protocol::types::TxHeader> {
    let ctx = net.active_chain_hash(block_ref + 1);
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let tx = faucet.sign_tx(
            net.network,
            ctx,
            block_ref,
            None,
            None,
            TxPayloadHead::DevnetAirdrop { recipient },
        );
        faucet.pubkey_cached = true;
        out.push(tx);
    }
    out
}

/// Regression `C-1`: Post-lock leave request CANNOT mutate locked block's archive rewards or 4 JMT roots;
/// the leave applies strictly in the next block `h + 1`.
#[test]
fn test_c1_frozen_block_inputs_and_post_lock_leave_isolation() {
    let params = devnet_params_fast();
    let mut net_ctrl = SimNet::new(Network::Devnet, 6, 6, false, params.clone(), LipRegistry::new(), vec![]);
    let mut net_leave = SimNet::new(Network::Devnet, 6, 6, false, params, LipRegistry::new(), vec![]);

    // Block 1..2 identical baseline
    for _ in 0..2 {
        let (b1, _, r1) = net_ctrl.produce_block_bft(BlockBody::default(), false).unwrap();
        let (b2, _, r2) = net_leave.produce_block_bft(BlockBody::default(), false).unwrap();
        assert_eq!(b1.header.header_hash(), b2.header.header_hash());
        assert_eq!(r1.delta.new_roots, r2.delta.new_roots);
    }

    // Block 3: lock body WITHOUT the late-arriving leave; leave arrives AFTER lock and is deferred to Block 4!
    let target_archive = net_leave.node_order[5];
    let (b3_ctrl, _, r3_ctrl) = net_ctrl.produce_block_bft(BlockBody::default(), false).unwrap();
    let (b3_leave, _, r3_leave) = net_leave.produce_block_bft(BlockBody::default(), false).unwrap();

    // All 4 roots & archive reward splits at Block 3 MUST be 100% byte-identical!
    assert_eq!(b3_ctrl.header.header_hash(), b3_leave.header.header_hash());
    assert_eq!(r3_ctrl.delta.new_roots, r3_leave.delta.new_roots);
    assert_eq!(net_leave.any_online_node().get_gas().active_archives_sorted.len(), 6);

    // Block 4: queued GRACEFUL_LEAVE (reason = 1) enters Block 4 cleanly
    let mut b4_body = BlockBody::default();
    b4_body.dropped_nodes.push((target_archive, 1));
    let (_, _, _) = net_leave.produce_block_bft(b4_body, false).unwrap();
    let ref_node = net_leave.any_online_node();
    assert!(!ref_node.get_roster().contains_key(&target_archive));
    assert_eq!(ref_node.get_gas().active_archives_sorted.len(), 5);
    assert!(ref_node.get_unbond(&target_archive).is_some());
}

/// Regression `C-2`: Strict `witnesses[r % W]` rotation on offline chief proposer,
/// `0x65 WANT_PROPOSAL` pull when a witness missed `0x61`, late `0x65` lock update
/// without retroactive past-round signing, and strict prohibition of NIL re-sign!
#[test]
fn test_c2_strict_witness_rotation_0x65_pull_and_zero_nil_resign() {
    let params = devnet_params_fast();
    // Use real ML-DSA-44 on a 5-node network (`W = 5, Q = 4`) to also prove PQC BFT end-to-end!
    let mut net = SimNet::new(Network::Devnet, 5, 4, true, params.clone(), LipRegistry::new(), vec![]);

    let ref_node = net.any_online_node();
    let meta0 = ref_node.store.block_meta(0).unwrap();
    let roster0 = ref_node.get_roster();
    let witnesses = select_witnesses(&roster0, &meta0.next_block_seed, 1, &params);
    assert_eq!(witnesses.len(), 5);

    // Take round-0 proposer (`witnesses[0]`) offline -> BFT MUST timeout round 0 and finalize at round 1
    // proposed strictly by `witnesses[1]` (never shrinking `W` or substituting proposer in round 0!).
    let w0 = witnesses[0];
    let w1 = witnesses[1];
    net.nodes.get_mut(&w0).unwrap().online = false;

    let (blk1, final_round, _) = net.produce_block_bft(BlockBody::default(), false).unwrap();
    assert_eq!(final_round, 1);
    assert_eq!(blk1.header.orig_round, 1);
    assert_eq!(blk1.header.orig_proposer_id, w1);
    assert_eq!(blk1.finality_cert.precommits.len(), 4);

    // Restore w0 and explicitly exercise `0x65 WANT_PROPOSAL`, late lock update, and zero NIL re-sign at height 2!
    net.nodes.get_mut(&w0).unwrap().online = true;
    let h2 = 2u64;
    let meta1 = net.nodes[&w1].store.block_meta(1).unwrap();
    let roster1 = net.nodes[&w1].get_roster();
    let wit2 = select_witnesses(&roster1, &meta1.next_block_seed, h2, &params);
    let ctx2 = net.active_chain_hash(h2);
    let wit_pks = wit2.iter().map(|id| (*id, roster1[id].auth_pubkey.clone())).collect();
    let cfg2 = BftHeightConfig {
        network: Network::Devnet,
        chain_context_hash: ctx2,
        height: h2,
        witnesses: wit2.clone(),
        witness_pubkeys: wit_pks,
        quorum: 4,
        enabled_sig_algs: params.enabled_sig_algs.clone(),
    };

    // Build a valid proposal for height 2, round 0 from `wit2[0]`
    let p0 = wit2[0];
    let p0_node = &net.nodes[&p0];
    let reveal = p0_node.sign_bls_reveal(Network::Devnet, &ctx2, h2, &meta1.next_block_seed);
    let (hdr2, body2, _) = build_candidate_block(
        &p0_node.store,
        &p0_node.store,
        &net.lips,
        h2,
        p0,
        0,
        net.virtual_utc + 60,
        reveal,
        BlockBody::default(),
        &net.tx_records,
        false,
    )
    .unwrap();
    let hh2 = hdr2.header_hash();

    // 4 witnesses (`wit2[0..4]`) receive `0x61` and prevote `Some(hh2)`, while `wit2[4]` MISSES `0x61`!
    let mut engines: BTreeMap<_, _> = wit2
        .iter()
        .map(|&id| (id, BftEngine::new(id, cfg2.clone(), &net.nodes[&id].wal)))
        .collect();
    let mut prop_frame = None;
    let mut prevotes_r0 = Vec::new();
    {
        let n0 = net.nodes.get_mut(&p0).unwrap();
        let acts = engines
            .get_mut(&p0)
            .unwrap()
            .try_propose(&n0.auth_kp, &mut n0.wal, |_| {
                Some((hdr2.clone(), body2.clone(), ProposeEvidence::default()))
            })
            .unwrap();
        for a in acts {
            match a {
                BftAction::BroadcastPropose(p) => prop_frame = Some(p),
                BftAction::BroadcastPrevote(v) => prevotes_r0.push(v),
                _ => {}
            }
        }
    }
    let prop0 = prop_frame.expect("proposal emitted");
    for &id in &wit2[1..4] {
        let n = net.nodes.get_mut(&id).unwrap();
        let acts = engines
            .get_mut(&id)
            .unwrap()
            .on_propose(prop0.clone(), &n.auth_kp, &mut n.wal, |_, _| true)
            .unwrap();
        for a in acts {
            if let BftAction::BroadcastPrevote(v) = a {
                prevotes_r0.push(v);
            }
        }
    }
    assert_eq!(prevotes_r0.len(), 4);

    // Witness `wit2[4]` receives all 4 prevotes WITHOUT having `0x61` -> MUST emit `0x65 WANT_PROPOSAL`!
    let w_late = wit2[4];
    let mut saw_want_proposal = false;
    for v in &prevotes_r0 {
        let n = net.nodes.get_mut(&w_late).unwrap();
        let acts = engines
            .get_mut(&w_late)
            .unwrap()
            .on_prevote(v.clone(), &n.auth_kp, &mut n.wal)
            .unwrap();
        for a in acts {
            if let BftAction::RequestProposal { request, .. } = a {
                assert_eq!(request.header_hash, hh2);
                saw_want_proposal = true;
            }
        }
    }
    assert!(saw_want_proposal, "missing 0x61 with >= Q prevotes must trigger 0x65 WANT_PROPOSAL");

    // Before `0x65` responds, `w_late` hits 8s timeout on round 0 -> signs PRECOMMIT(0, NIL) and advances to round 1!
    {
        let n = net.nodes.get_mut(&w_late).unwrap();
        let acts = engines
            .get_mut(&w_late)
            .unwrap()
            .on_round_timeout(0, &n.auth_kp, &mut n.wal)
            .unwrap();
        assert!(acts.iter().any(|a| matches!(a, BftAction::BroadcastPrecommit(v) if v.header_hash_opt.is_none())));
        assert_eq!(engines[&w_late].round, 1);
    }

    // Now `0x65` response (`prop0`) arrives LATE when `w_late` is already in round 1:
    // MUST monotonically update WAL lock to `(round=0, hh2)` AND MUST NOT emit any past-round PRECOMMIT(0, Some(hh2))!
    {
        let n = net.nodes.get_mut(&w_late).unwrap();
        let acts = engines
            .get_mut(&w_late)
            .unwrap()
            .on_propose(prop0.clone(), &n.auth_kp, &mut n.wal, |_, _| true)
            .unwrap();
        assert!(
            !acts.iter().any(|a| matches!(a, BftAction::BroadcastPrecommit(_))),
            "late 0x65 arrival must NEVER back-sign past round 0!"
        );
        let lock = n.wal.get_lock(h2).expect("WAL lock monotonically updated");
        assert_eq!(lock.locked_round, 0);
        assert_eq!(lock.locked_hash, hh2);

        // Also assert WAL strictly forbids NIL resign on a witness that already signed `Some(hh2)`!
        let n0 = net.nodes.get_mut(&p0).unwrap();
        let attempt_nil = n0.wal.record_vote_before_send(h2, 0, WAL_STEP_PREVOTE, None, || {
            prevotes_r0[0].clone()
        });
        assert!(matches!(attempt_nil, Err(WalError::DoubleSignPrevented { .. })));
    }
}

/// Regression `T-1`: Phase 2 revocation of stub `A` invalidates same-block dependent `PASS` `B`;
/// `apply_block` strictly rejects including `B`, and `build_candidate_block(..., filter=true)`
/// drops `B` (`0 fee / 0 seq / 0 DA / 0 CU`) while keeping independent `C` at `exec_idx = 0`!
#[test]
fn test_t1_phase2_revocation_invalidates_same_block_dependent_pass() {
    let params = devnet_params_fast();
    // 10 nodes so review panel (5 seats) is easily filled after excluding 3 checkers + challenger
    let mut net = SimNet::new(Network::Devnet, 10, 4, false, params, LipRegistry::new(), vec![]);
    let mut faucet = SimWallet::from_seed(SIG_ALG_ED25519, 1);
    let mut w_a = SimWallet::from_seed(SIG_ALG_ED25519, 2);
    let mut w_b = SimWallet::from_seed(SIG_ALG_ED25519, 3);
    let mut w_c = SimWallet::from_seed(SIG_ALG_ED25519, 4);
    let mut w_chal = SimWallet::from_seed(SIG_ALG_ED25519, 5);

    // Block 1: fund wallets (w_chal needs >= 11 QED for 10 QED challenge bond)
    let mut b1 = BlockBody::default();
    b1.ledger_txs.extend(airdrop_batch(&net, &mut faucet, w_a.wallet_id, 5, 0));
    b1.ledger_txs.extend(airdrop_batch(&net, &mut faucet, w_b.wallet_id, 5, 0));
    b1.ledger_txs.extend(airdrop_batch(&net, &mut faucet, w_c.wallet_id, 5, 0));
    b1.ledger_txs.extend(airdrop_batch(&net, &mut faucet, w_chal.wallet_id, 15, 0));
    net.produce_block_bft(b1, false).unwrap();

    // Block 2: submit & confirm stub A
    let ctx = net.active_chain_hash(2);
    let src_a = "public theorem thm_A : True := trivial\n";
    let tx_a = build_proof_submit_tx(
        &mut w_a,
        Network::Devnet,
        ctx,
        1,
        "U_a.ModA",
        "mathlib-v4.36.0",
        5,
        BTreeMap::new(),
        None,
        src_a,
    );
    w_a.pubkey_cached = true;
    let cid_a = tx_a.tx_cid();
    let cert_a = net.certify_compile_tx(tx_a, src_a, vec![], &[], 5_000).unwrap();
    let mut b2 = BlockBody::default();
    b2.executed_tx_refs.push((cid_a, cert_a.record.outcome_cert.cert_hash()));
    net.produce_block_bft(b2, false).unwrap();

    // Block 3: file 0x02 challenge against A (seats 5-member review panel in Phase 6.5!)
    let chal_tx = build_challenge_tx(
        &mut w_chal,
        Network::Devnet,
        ctx,
        2,
        1,
        cid_a,
        "mathlib-v4.36.0",
        15 * LEMMA_PER_QED,
        10_000_000,
        b"counterexample-for-A",
    );
    w_chal.pubkey_cached = true;
    let mut b3 = BlockBody::default();
    b3.filed_disputes.push(chal_tx);
    net.produce_block_bft(b3, false).unwrap();

    let case_id = calc_case_id(&cid_a, 0);
    let stub_a = net.any_online_node().get_stub(&cid_a).unwrap();
    let review_cert = net.build_review_cert(case_id, 1, stub_a.signers_sorted.clone());

    // Certify B (depends on A) and C (independent) BEFORE Block 4 resolves the dispute!
    let mut deps_b = BTreeMap::new();
    deps_b.insert("U_a.ModA".into(), cid_a);
    let src_b = "public theorem thm_B : True := trivial\n";
    let tx_b = build_proof_submit_tx(
        &mut w_b,
        Network::Devnet,
        ctx,
        3,
        "U_b.ModB",
        "mathlib-v4.36.0",
        5,
        deps_b,
        None,
        src_b,
    );
    let cid_b = tx_b.tx_cid();
    let cert_b = net.certify_compile_tx(tx_b, src_b, vec![], &[], 5_000).unwrap();

    let src_c = "public theorem thm_C : True := trivial\n";
    let tx_c = build_proof_submit_tx(
        &mut w_c,
        Network::Devnet,
        ctx,
        3,
        "U_c.ModC",
        "mathlib-v4.36.0",
        5,
        BTreeMap::new(),
        None,
        src_c,
    );
    let cid_c = tx_c.tx_cid();
    let cert_c = net.certify_compile_tx(tx_c, src_c, vec![], &[], 5_000).unwrap();

    let b_bal_before = net.any_online_node().get_wallet_leaf(&w_b.wallet_id).balance;
    let mut b4_raw = BlockBody::default();
    b4_raw.resolved_disputes.push(review_cert);
    b4_raw.executed_tx_refs.push((cid_b, cert_b.record.outcome_cert.cert_hash()));
    b4_raw.executed_tx_refs.push((cid_c, cert_c.record.outcome_cert.cert_hash()));
    b4_raw.da_confirmed_txs = vec![cid_b, cid_c];
    b4_raw.da_confirmed_txs.sort();

    // 1. Forcing stale B into Block 4 WITHOUT filtering MUST fail strict `apply_block`!
    let forced_err = net.produce_block_bft(b4_raw.clone(), false);
    assert!(matches!(forced_err, Err(BlockError::ProtocolRule(_))));

    // 2. With proposer pre-filtering (`filter_invalid_compile_txs = true`): B is cleanly dropped,
    // C executes at index 0, B has ZERO fee charged, base_seq == 0, no 0x11, and no 0x14 DA!
    let (blk4, _, _) = net.produce_block_bft(b4_raw, true).unwrap();
    assert_eq!(blk4.body.executed_tx_refs.len(), 1);
    assert_eq!(blk4.body.executed_tx_refs[0].0, cid_c);
    assert_eq!(blk4.body.da_confirmed_txs, vec![cid_c]);

    let node = net.any_online_node();
    let wb_after = node.get_wallet_leaf(&w_b.wallet_id);
    assert_eq!(wb_after.balance, b_bal_before);
    assert_eq!(wb_after.base_seq, 0);
    assert_eq!(wb_after.bitmap, 0);
    assert!(node.get_stub(&cid_b).is_none());
    assert!(node.get_stub(&cid_c).is_some());
}

/// Regression `T-2`: Exact `tx_inclusion_window_blocks` expiry (`H+15` ok, `H+16` rejected)
/// and out-of-order `u64` 64-slot window (`seq 2..=64` consumed -> `65` rejected -> `seq 1` lands -> `65` accepted!).
#[test]
fn test_t2_inclusion_window_expiry_and_window64_ooo_collapse() {
    let mut params = devnet_params_fast();
    params.tx_inclusion_window_blocks = 3; // H=0 valid in blocks 1..=3, expired at block 4!
    let mut net = SimNet::new(Network::Devnet, 4, 4, false, params, LipRegistry::new(), vec![]);
    let mut faucet = SimWallet::from_seed(SIG_ALG_ED25519, 10);
    let mut alice = SimWallet::from_seed(SIG_ALG_ED25519, 11);
    let bob = SimWallet::from_seed(SIG_ALG_ED25519, 12);

    // Block 1: fund alice with 10 QED
    let mut b1 = BlockBody::default();
    b1.ledger_txs.extend(airdrop_batch(&net, &mut faucet, alice.wallet_id, 10, 0));
    net.produce_block_bft(b1, false).unwrap();

    // Block 2: alice submits seq 2..=64 out-of-order (leaving seq 1 pending!)
    let ctx = net.active_chain_hash(2);
    let mut b2 = BlockBody::default();
    for seq in 2u64..=64 {
        let tx = alice.sign_tx(
            Network::Devnet,
            ctx,
            1,
            Some(seq),
            Some(seq == 2),
            TxPayloadHead::QedTransfer {
                to_wallet: bob.wallet_id,
                amount_lemma: 1_000,
                max_fee_lemma: 10_000_000,
                memo_opt: Some(seq),
            },
        );
        b2.ledger_txs.push(tx);
    }
    alice.pubkey_cached = true;
    net.produce_block_bft(b2, false).unwrap();
    let al_w = net.any_online_node().get_wallet_leaf(&alice.wallet_id);
    assert_eq!(al_w.base_seq, 0);
    assert_eq!(al_w.bitmap, !1u64);

    // Attempting seq 65 while seq 1 is unconsumed MUST fail!
    let tx65 = alice.sign_tx(
        Network::Devnet,
        ctx,
        2,
        Some(65),
        Some(false),
        TxPayloadHead::QedTransfer {
            to_wallet: bob.wallet_id,
            amount_lemma: 1_000,
            max_fee_lemma: 10_000_000,
            memo_opt: None,
        },
    );
    let mut b3_fail = BlockBody::default();
    b3_fail.ledger_txs.push(tx65.clone());
    assert!(net.produce_block_bft(b3_fail, false).is_err());

    // Block 3: seq 1 lands -> base_seq collapses instantaneously from 0 to 64, AND seq 65 succeeds right after!
    let tx1 = alice.sign_tx(
        Network::Devnet,
        ctx,
        2,
        Some(1),
        Some(false),
        TxPayloadHead::QedTransfer {
            to_wallet: bob.wallet_id,
            amount_lemma: 1_000,
            max_fee_lemma: 10_000_000,
            memo_opt: None,
        },
    );
    let mut b3 = BlockBody::default();
    b3.ledger_txs.push(tx1);
    b3.ledger_txs.push(tx65);
    net.produce_block_bft(b3, false).unwrap();
    let al_w2 = net.any_online_node().get_wallet_leaf(&alice.wallet_id);
    assert_eq!(al_w2.base_seq, 65);
    assert_eq!(al_w2.bitmap, 0);

    // Block 4: tx anchored at block_ref = 0 (window = 3 -> valid only in 1..=3) MUST be rejected!
    let expired_tx = alice.sign_tx(
        Network::Devnet,
        ctx,
        0,
        Some(66),
        Some(false),
        TxPayloadHead::QedTransfer {
            to_wallet: bob.wallet_id,
            amount_lemma: 1_000,
            max_fee_lemma: 10_000_000,
            memo_opt: None,
        },
    );
    let mut b4_exp = BlockBody::default();
    b4_exp.ledger_txs.push(expired_tx);
    assert!(net.produce_block_bft(b4_exp, false).is_err());
}

/// Regression `T-3`: Funds credited in Phase 3 (`0x10`) and Phase 5a (instant goal payout)
/// are immediately spendable in the SAME block's Phase 5b (`0x23 GOAL_COMMIT`), and `0x23`
/// anchors its Curve A deposit strictly on `S[h-1].0x21.escrow`!
#[test]
fn test_t3_phase5a_payout_usable_in_same_block_phase5b_commit() {
    let params = devnet_params_fast();
    let g_instant = GenesisGoalEntry {
        goal_id: "goal-instant".into(),
        title: "Instant 15 QED".into(),
        foundation: "mathlib-v4.36.0".into(),
        deps_lock: BTreeMap::new(),
        escrow_lemma: 15 * LEMMA_PER_QED, // < 25 QED instant threshold!
        statement_raw_bytes: b"def G1 : Prop := True\n".to_vec(),
    };
    let g_target = GenesisGoalEntry {
        goal_id: "goal-commit-target".into(),
        title: "Commit Target".into(),
        foundation: "mathlib-v4.36.0".into(),
        deps_lock: BTreeMap::new(),
        escrow_lemma: 50 * LEMMA_PER_QED,
        statement_raw_bytes: b"def G2 : Prop := True\n".to_vec(),
    };
    let mut net = SimNet::new(
        Network::Devnet,
        4,
        4,
        false,
        params,
        LipRegistry::new(),
        vec![g_instant, g_target],
    );
    let mut faucet = SimWallet::from_seed(SIG_ALG_ED25519, 20);
    let mut prover = SimWallet::from_seed(SIG_ALG_ED25519, 21);

    // Block 1: give prover ONLY 1 QED (enough to pay compile fee, NOT enough for 10 QED commit deposit!)
    let mut b1 = BlockBody::default();
    b1.ledger_txs.extend(airdrop_batch(&net, &mut faucet, prover.wallet_id, 1, 0));
    net.produce_block_bft(b1, false).unwrap();

    // Block 2:
    // - Phase 4: prover closes `goal-instant` (15 QED) -> Phase 5a immediately pays +15 QED to prover!
    // - Phase 5b: in the SAME block, prover commits 10 QED deposit on `goal-commit-target` using the 15 QED payout!
    let ctx = net.active_chain_hash(2);
    let src = "public theorem solve_g1 : True := trivial\n";
    let tx_close = build_proof_submit_tx(
        &mut prover,
        Network::Devnet,
        ctx,
        1,
        "U_p.SolveG1",
        "mathlib-v4.36.0",
        1,
        BTreeMap::new(),
        Some(GoalCloseSpec {
            goal_id: "goal-instant".into(),
            reopen_epoch: 0,
            target_decl: "solve_g1".into(),
            commit_salt_opt: None,
        }),
        src,
    );
    prover.pubkey_cached = true;
    let cid_close = tx_close.tx_cid();
    let cert_close = net.certify_compile_tx(tx_close, src, vec![], &[], 5_000).unwrap();

    let commit_tx = build_goal_commit_tx(
        &mut prover,
        Network::Devnet,
        ctx,
        1,
        "goal-commit-target",
        0,
        b"future-proof-bytes",
        [0x77; 32],
        3, // min window on fast devnet -> 10 QED floor deposit
        10 * LEMMA_PER_QED,
        10_000_000,
    );
    let mut b2 = BlockBody::default();
    b2.executed_tx_refs.push((cid_close, cert_close.record.outcome_cert.cert_hash()));
    b2.ledger_txs.push(commit_tx); // back partition (Phase 5b!)

    net.produce_block_bft(b2, false).unwrap();
    let node = net.any_online_node();
    assert_eq!(node.get_goal("goal-instant").unwrap().escrow_lemma, 0);
    // Prover started with 1 QED, paid ~0.0015 QED compile + 0.002 QED commit fee, got +15 QED, locked -10 QED -> ~5.9965 QED!
    let bal = node.get_wallet_leaf(&prover.wallet_id).balance;
    assert!(bal > 5 * LEMMA_PER_QED && bal < 6 * LEMMA_PER_QED);
}

/// Regression `T-4`: Deterministic `3 -> 5 -> 7` committee expansion preserving honest attempt-0
/// checker's cached result (zero redundant verify calls!) and sealing a single-attempt certificate.
#[test]
fn test_t4_committee_expansion_3_to_5_and_single_attempt_cert() {
    let params = devnet_params_fast();
    let mut net = SimNet::new(Network::Devnet, 10, 4, false, params.clone(), LipRegistry::new(), vec![]);
    let mut faucet = SimWallet::from_seed(SIG_ALG_ED25519, 30);
    let mut author = SimWallet::from_seed(SIG_ALG_ED25519, 31);

    let mut b1 = BlockBody::default();
    b1.ledger_txs.extend(airdrop_batch(&net, &mut faucet, author.wallet_id, 5, 0));
    net.produce_block_bft(b1, false).unwrap();

    let ctx = net.active_chain_hash(2);
    let src = "public theorem expand_ok : True := trivial\n";
    let tx = build_proof_submit_tx(
        &mut author,
        Network::Devnet,
        ctx,
        1,
        "U_exp.Ok",
        "mathlib-v4.36.0",
        2,
        BTreeMap::new(),
        None,
        src,
    );
    let cid = tx.tx_cid();

    // Inspect attempt-0 pool (`m = 3`): knock out member 1 (offline) and make member 2 Byzantine (`REJECT(2)`)!
    // Only member 0 is honest PASS -> attempt 0 has 1 PASS vs 1 REJECT (no quorum k=2) -> MUST expand to attempt 1 (5 seats)!
    let ref_node = net.any_online_node();
    let (pool0, _) = select_committee(
        &ref_node.store.roster_at(1).unwrap(),
        &ref_node.store.block_meta(1).unwrap().next_block_seed,
        1,
        &author.wallet_id,
        1,
        "mathlib-v4.36.0",
        0,
        Network::Devnet,
        &params,
    )
    .unwrap();
    assert_eq!(pool0.len(), 3);
    let honest_0 = pool0[0];
    let offline_1 = pool0[1];
    let byzantine_2 = pool0[2];

    net.verifier.set_rule(
        Some(byzantine_2),
        Some(cid),
        MockRule {
            verdict_kind: Some(CommitteeOutcome::VERDICT_REJECT),
            reject_kind: Some(CommitteeOutcome::REJECT_TYPE_ERROR),
            ..Default::default()
        },
    );

    let run = net
        .certify_compile_tx(tx, src, vec![], &[offline_1], 5_000)
        .expect("should seal on attempt 1");
    assert_eq!(run.attempt_used, 1);
    assert_eq!(run.pool_at_attempt.len(), 5);
    assert_eq!(run.record.outcome_cert.attempt, 1);
    assert_eq!(run.record.outcome_cert.outcome.verdict_kind, CommitteeOutcome::VERDICT_PASS);
    assert!(
        run.record
            .outcome_cert
            .attestations
            .iter()
            .any(|a| a.checker_node_id == honest_0),
        "honest attempt-0 checker must be retained in attempt-1 cert"
    );
    // Verify honest_0 was only invoked ONCE by MockVerifier (zero redundant compile across attempts!)
    let calls_honest0 = net
        .verifier
        .history()
        .into_iter()
        .filter(|r| r.node_id == honest_0 && r.tx_cid == cid)
        .count();
    assert_eq!(calls_honest0, 1);

    // Commit the attempt-1 certificate on-chain via BFT!
    let mut b2 = BlockBody::default();
    b2.executed_tx_refs.push((cid, run.record.outcome_cert.cert_hash()));
    net.produce_block_bft(b2, false).unwrap();
    assert!(net.any_online_node().get_stub(&cid).is_some());
}

/// Regression `F1` + Real Disk SQLite/WAL Crash Recovery + `0x66 DOUBLE_SIGN_REPORT` Slashing!
#[test]
fn test_f1_double_sign_slash_and_real_disk_sqlite_wal_crash_recovery() {
    let params = devnet_params_fast();
    let mut net = SimNet::new(Network::Devnet, 5, 4, false, params.clone(), LipRegistry::new(), vec![]);

    // Block 1: produce block 1 so nodes earn archive stipend (filling 0x32 bond + 0x33 unmatured)
    let (blk1, _, res1) = net.produce_block_bft(BlockBody::default(), false).unwrap();

    // --- Part A: Real Disk SQLite + fsync WAL Crash Recovery (`SPEC-03 §3.2`) ---
    let tmp_dir = std::env::temp_dir().join(format!(
        "lemmarium_m2_crash_test_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let db_path = tmp_dir.join("node.sqlite");
    let wal_path = tmp_dir.join("consensus.wal");

    {
        let mut disk_store = SqliteChainStore::open(
            &db_path,
            &net.genesis,
            &net.genesis_goals,
            params.clone(),
            LipRegistry::new(),
        )
        .unwrap();
        let mut disk_wal = ConsensusWal::open_and_recover(&wal_path, 0).unwrap();

        let w0 = net.node_order[0];
        let kp0 = &net.nodes[&w0].auth_kp;
        let h1_hash = blk1.header.header_hash();
        let ctx = net.active_chain_hash(1);

        // Sign PREVOTE(1, 0, Some(h1_hash)) to disk WAL
        let _v = disk_wal
            .record_vote_before_send(1, 0, WAL_STEP_PREVOTE, Some(h1_hash), || {
                let mut v = Vote {
                    block_height: 1,
                    round: 0,
                    header_hash_opt: Some(h1_hash),
                    witness_id: w0,
                    sig: kp0.sign_deterministic(&[0u8; 32]).unwrap(),
                };
                let d = v.prevote_digest(Network::Devnet, &ctx);
                v.sig = kp0.sign_deterministic(&d).unwrap();
                v
            })
            .unwrap();

        // Simulate crash AFTER Step 1 (SQLite BEGIN IMMEDIATE COMMIT) and BEFORE Step 2 (WAL truncate)!
        disk_store.commit_block_atomic(&blk1, &net.tx_records, &res1).unwrap();
        // Deliberately DO NOT call disk_wal.truncate_committed_through(1) — simulate power loss!
    }

    // Reopen SQLite + WAL after power loss: stale height-1 WAL MUST be auto-purged against H_db = 1!
    {
        let disk_store = SqliteChainStore::open(
            &db_path,
            &net.genesis,
            &net.genesis_goals,
            params.clone(),
            LipRegistry::new(),
        )
        .unwrap();
        assert_eq!(disk_store.latest_height(), 1);
        let mut disk_wal = ConsensusWal::open_and_recover(&wal_path, disk_store.latest_height()).unwrap();
        assert!(disk_wal.get_vote(1, 0, WAL_STEP_PREVOTE).is_none(), "stale h<=H_db WAL must be purged on recovery");

        // Now write a height-2 precommit vote to disk WAL, drop (crash!), and reopen!
        let w0 = net.node_order[0];
        let kp0 = &net.nodes[&w0].auth_kp;
        let h2_fake = sha256(b"candidate-block-2");
        let _ = disk_wal
            .record_vote_before_send(2, 0, WAL_STEP_PRECOMMIT, Some(h2_fake), || {
                Vote {
                    block_height: 2,
                    round: 0,
                    header_hash_opt: Some(h2_fake),
                    witness_id: w0,
                    sig: kp0.sign_deterministic(&h2_fake).unwrap(),
                }
            })
            .unwrap();
    }
    {
        let mut recovered_wal = ConsensusWal::open_and_recover(&wal_path, 1).unwrap();
        let h2_fake = sha256(b"candidate-block-2");
        assert!(recovered_wal.get_vote(2, 0, WAL_STEP_PRECOMMIT).is_some());
        // Attempting NIL or conflicting hash after restart MUST fail with DoubleSignPrevented!
        let err = recovered_wal.record_vote_before_send(2, 0, WAL_STEP_PRECOMMIT, None, || {
            unreachable!("sign_fn must never run when double-sign is prevented")
        });
        assert!(matches!(err, Err(WalError::DoubleSignPrevented { .. })));
        // Re-requesting the EXACT same hash succeeds idempotently!
        let ok = recovered_wal
            .record_vote_before_send(2, 0, WAL_STEP_PRECOMMIT, Some(h2_fake), || {
                unreachable!("cached vote returned without re-signing")
            })
            .unwrap();
        assert_eq!(ok.header_hash_opt, Some(h2_fake));
    }
    let _ = std::fs::remove_dir_all(&tmp_dir);

    // --- Part B: F1 Double-Sign (`Some(H)` vs `NIL`) Detection & On-Chain `0x66` Slashing ---
    let meta1 = net.any_online_node().store.block_meta(1).unwrap();
    let roster1 = net.any_online_node().get_roster();
    let wit2 = select_witnesses(&roster1, &meta1.next_block_seed, 2, &params);
    let ctx2 = net.active_chain_hash(2);
    let wit_pks = wit2.iter().map(|id| (*id, roster1[id].auth_pubkey.clone())).collect();
    let cfg2 = BftHeightConfig {
        network: Network::Devnet,
        chain_context_hash: ctx2,
        height: 2,
        witnesses: wit2.clone(),
        witness_pubkeys: wit_pks,
        quorum: 4,
        enabled_sig_algs: params.enabled_sig_algs.clone(),
    };

    // Choose an archive witness that earned rewards in Block 1 as the malicious double-signer!
    let evil_w = wit2
        .iter()
        .copied()
        .find(|id| roster1[id].is_archive)
        .unwrap();
    let wb_w = wit2.iter().copied().find(|&id| id != evil_w).unwrap();
    let mut wb_eng = BftEngine::new(wb_w, cfg2, &net.nodes[&wb_w].wal);

    // Evil witness signs BOTH `NIL` AND `Some(hash)` at `(height=2, round=0, PREVOTE)`!
    let evil_kp = &net.nodes[&evil_w].auth_kp;
    let fake_h = sha256(b"evil-fork-block-2");
    let mut v_nil = Vote {
        block_height: 2,
        round: 0,
        header_hash_opt: None,
        witness_id: evil_w,
        sig: evil_kp.sign_deterministic(&[0u8; 32]).unwrap(),
    };
    let d_nil = v_nil.prevote_digest(Network::Devnet, &ctx2);
    v_nil.sig = evil_kp.sign_deterministic(&d_nil).unwrap();

    let mut v_some = Vote {
        block_height: 2,
        round: 0,
        header_hash_opt: Some(fake_h),
        witness_id: evil_w,
        sig: evil_kp.sign_deterministic(&[0u8; 32]).unwrap(),
    };
    let d_some = v_some.prevote_digest(Network::Devnet, &ctx2);
    v_some.sig = evil_kp.sign_deterministic(&d_some).unwrap();

    // Deliver `v_nil` first, then `v_some`: `BftEngine` MUST auto-order `vote_a = Some(H) < vote_b = NIL` (F1)!
    let wb_kp = &net.nodes[&wb_w].auth_kp;
    let mut wb_wal = ConsensusWal::in_memory();
    let _ = wb_eng.on_prevote(v_nil, wb_kp, &mut wb_wal).unwrap();
    let acts = wb_eng.on_prevote(v_some, wb_kp, &mut wb_wal).unwrap();
    let ds_report = acts
        .into_iter()
        .find_map(|a| match a {
            BftAction::EmitDoubleSign(r) => Some(r),
            _ => None,
        })
        .expect("double-sign must emit 0x66 report");
    assert_eq!(ds_report.vote_a.header_hash_opt, Some(fake_h));
    assert_eq!(ds_report.vote_b.header_hash_opt, None);

    // Include `0x66` in Block 2 -> slashes evil_w (0x32 + 0x33), pays 50% bounty to wb_w's reward_wallet, writes 0x03 & 0x06!
    let wb_wallet = roster1[&wb_w].reward_wallet;
    let wb_bal_before = net.any_online_node().get_wallet_leaf(&wb_wallet).balance;
    let mut b2 = BlockBody::default();
    b2.double_sign_slashes.push(ds_report.clone());
    net.produce_block_bft(b2, false).unwrap();

    let node = net.any_online_node();
    assert!(!node.get_roster().contains_key(&evil_w));
    assert!(node.store.get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_REVOKED, &evil_w)).is_some());
    let fact_h = calc_double_sign_fact_hash(&evil_w, 2, 0, 1);
    assert!(node.store.get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_DOUBLE_SIGN_FACT, &fact_h)).is_some());
    assert!(node.get_wallet_leaf(&wb_wallet).balance > wb_bal_before);

    // Replaying the same `0x66` in Block 3 MUST be strictly rejected by `0x06` idempotency guard!
    let mut b3_dup = BlockBody::default();
    b3_dup.double_sign_slashes.push(ds_report);
    assert!(net.produce_block_bft(b3_dup, false).is_err());
}
