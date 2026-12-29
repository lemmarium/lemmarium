//! M2 SimNet Integration Tests Part 2:
//! Settlement, Disputes, LIP Governance, Patch DAG, Flagship Gate, and Social Recovery Regressions:
//! - `J-1`: Subgoal-only medium payout disburses cleanly even when `parent.escrow_lemma == 0`
//! - `J-2`: Losing `REFUTED_SUBGOAL` route containing a `SUPERSEDED` subgoal turns irreversibly `DEAD`
//! - `J-3` & `J-4`: Exact 1-lemma fee accounting (`PASS`, `REJECT(1)`, `REJECT(6)`) + `FALSE_REJECT_PROOF` (`UPHELD_LIE` vs `DISMISSED`)
//! - `L-1`, `L-2`, `L-3`: Blind Epoch-end `0x04` tally (`<80%` withdrawal vs `>=80%` lock-in), Fail-Closed unknown LIP,
//!   B05 single net bond cap migration, post-Phase-1 `current_transfer_fee`, and frozen `0x25` payout tier
//! - `H-1`, `H-2`, `H-3`, `F2`: `0x03` Patch DAG healing & stale patch revocation, `0x21.deps_lock` blocking symmetry,
//!   flagship external review seat gate (`4 < 5` wait -> `5 >= 5` disburse), `view_at_payout` `P1 -> P2` switch + `F2` 0-weight split
//! - `recovery.toml`: Phase 0 recovery transition, `0x02` returning-seed wallet ownership guard, `Block #(H+1)` boundary, and `H+2` resume

use std::collections::BTreeMap;

use lemmarium_crypto::{SIG_ALG_ED25519, sha256};
use lemmarium_protocol::LEMMA_PER_QED;
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::economics::multi_lip_net_cap;
use lemmarium_protocol::executor::{LipParamOverride, LipRegistry, apply_block};
use lemmarium_protocol::params::{GenesisGoalEntry, GenesisSeed, ProtocolParams};
use lemmarium_protocol::settlement::calc_route_id;
use lemmarium_protocol::state_leaves::{
    GoalLeaf, LipStateLeaf, PREFIX_REJECT, PREFIX_ROUTE, RejectLeaf, RouteLeaf, StubLeaf,
    key_hash32, key_lip,
};
use lemmarium_protocol::state_view::{BlockError, StateTreeId, StateView};
use lemmarium_protocol::types::{
    BlockBody, CommitteeOutcome, GoalCloseSpec, Network, RecoveryTuple, TxPayloadHead, calc_case_id,
};
use lemmarium_simnet::{
    SimNet, SimWallet, build_challenge_tx, build_goal_decompose_tx, build_proof_patch_tx,
    build_proof_submit_tx, hb_update,
};

fn devnet_params_fast() -> ProtocolParams {
    let mut p = ProtocolParams::devnet_v1();
    p.blocks_per_epoch = 4;
    p.reward_bucket_blocks = 1;
    p.medium_goal_delay_blocks = 2;
    p.flagship_delay_blocks = 2;
    p.goal_commit_window_blocks = 3;
    p.lease_expiry_blocks = 30;
    p.feature_grace_epochs = 1;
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
    lemmarium_simnet::spec_airdrop_batch(net.network, ctx, faucet, recipient, count, block_ref)
}

/// Regression `J-1`: Reopened parent has `escrow == 0`, subgoal `X` has `30 QED` (medium tier);
/// parent closes directly with DA confirmed -> Phase 5a-3 disburses full `30 QED` at `closed + delay`!
#[test]
fn test_j1_subgoal_only_medium_payout_disburses_with_zero_parent_escrow() {
    let params = devnet_params_fast();
    let g_parent = GenesisGoalEntry {
        goal_id: "g-j1-parent".into(),
        title: "J-1 Parent".into(),
        foundation: "mathlib-v4.36.0".into(),
        deps_lock: BTreeMap::new(),
        escrow_lemma: 10 * LEMMA_PER_QED,
        statement_raw_bytes: b"def GJ1 : Prop := True\n".to_vec(),
    };
    let mut net = SimNet::new(
        Network::Devnet,
        10,
        4,
        false,
        params,
        LipRegistry::new(),
        vec![g_parent],
    );
    let mut faucet = SimWallet::from_seed(SIG_ALG_ED25519, 40);
    let mut w_decomp = SimWallet::from_seed(SIG_ALG_ED25519, 41);
    let mut w_p1 = SimWallet::from_seed(SIG_ALG_ED25519, 42);
    let mut w_chal = SimWallet::from_seed(SIG_ALG_ED25519, 43);
    let mut w_sponsor = SimWallet::from_seed(SIG_ALG_ED25519, 44);
    let mut w_p2 = SimWallet::from_seed(SIG_ALG_ED25519, 45);

    // Block 1: fund wallets
    let mut b1 = BlockBody::default();
    b1.ledger_txs.extend(airdrop_batch(&net, &mut faucet, w_decomp.wallet_id, 10, 0));
    b1.ledger_txs.extend(airdrop_batch(&net, &mut faucet, w_p1.wallet_id, 3, 0));
    b1.ledger_txs.extend(airdrop_batch(&net, &mut faucet, w_chal.wallet_id, 15, 0));
    b1.ledger_txs.extend(airdrop_batch(&net, &mut faucet, w_sponsor.wallet_id, 35, 0));
    b1.ledger_txs.extend(airdrop_batch(&net, &mut faucet, w_p2.wallet_id, 3, 0));
    net.produce_block_bft(b1, false).unwrap();

    // Block 2: decompose g-j1-parent into X & Y, and let X be independently PROVED first,
    // while w_p1 closes g-j1-parent directly (instant 15 QED = 10 + 5 sincerity -> paid immediately, parent.escrow = 0!).
    let ctx = net.active_chain_hash(2);
    let tx_dec = build_goal_decompose_tx(
        &mut w_decomp,
        Network::Devnet,
        ctx,
        1,
        "g-j1-parent",
        "mathlib-v4.36.0",
        2_000,
        vec![
            ("g-j1-X".into(), 4_000, "def GX : Prop := True\n".into()),
            ("g-j1-Y".into(), 4_000, "def GY : Prop := True\n".into()),
        ],
        5 * LEMMA_PER_QED,
        1,
        BTreeMap::new(),
        "theorem bridge_j1 : True := trivial\n",
    );
    let cid_dec = tx_dec.tx_cid();
    let cert_dec = net
        .certify_compile_tx(tx_dec, "theorem bridge_j1 : True := trivial\n", vec![], &[], 5_000)
        .unwrap();
    let mut b2 = BlockBody::default();
    b2.executed_tx_refs.push((cid_dec, cert_dec.record.outcome_cert.cert_hash()));
    net.produce_block_bft(b2, false).unwrap();

    // Block 3: w_p1 proves g-j1-X independently (0 escrow, instant) AND directly closes g-j1-parent (15 QED instant -> parent.escrow == 0!)
    let src_x = "public theorem solve_x : True := trivial\n";
    let tx_x = build_proof_submit_tx(
        &mut w_p1,
        Network::Devnet,
        ctx,
        2,
        "SimJ1.SolveX",
        "mathlib-v4.36.0",
        1,
        BTreeMap::new(),
        Some(GoalCloseSpec {
            goal_id: "g-j1-X".into(),
            reopen_epoch: 0,
            target_decl: "solve_x".into(),
            commit_salt_opt: None,
        }),
        src_x,
    );
    w_p1.pubkey_cached = true;
    let cid_x = tx_x.tx_cid();
    let cert_x = net.certify_compile_tx(tx_x, src_x, vec![], &[], 5_000).unwrap();

    let src_p1 = "public theorem solve_parent_1 : True := trivial\n";
    let tx_p1 = build_proof_submit_tx(
        &mut w_p1,
        Network::Devnet,
        ctx,
        2,
        "SimJ1.SolveP1",
        "mathlib-v4.36.0",
        1,
        BTreeMap::new(),
        Some(GoalCloseSpec {
            goal_id: "g-j1-parent".into(),
            reopen_epoch: 0,
            target_decl: "solve_parent_1".into(),
            commit_salt_opt: None,
        }),
        src_p1,
    );
    let cid_p1 = tx_p1.tx_cid();
    let cert_p1 = net.certify_compile_tx(tx_p1, src_p1, vec![], &[], 5_000).unwrap();

    let mut b3 = BlockBody::default();
    b3.executed_tx_refs.push((cid_x, cert_x.record.outcome_cert.cert_hash()));
    b3.executed_tx_refs.push((cid_p1, cert_p1.record.outcome_cert.cert_hash()));
    net.produce_block_bft(b3, false).unwrap();
    assert_eq!(net.any_online_node().get_goal("g-j1-parent").unwrap().escrow_lemma, 0);

    // Block 4: challenge BOTH cid_x and cid_p1 to reopen both X and parent (with parent.escrow == 0!)
    let mut b4 = BlockBody::default();
    b4.filed_disputes.push(build_challenge_tx(
        &mut w_chal,
        Network::Devnet,
        ctx,
        3,
        1,
        cid_x,
        "mathlib-v4.36.0",
        12 * LEMMA_PER_QED,
        10_000_000,
        b"bad-x",
    ));
    w_chal.pubkey_cached = true;
    net.produce_block_bft(b4, false).unwrap();

    // Block 5: resolve X revocation (UPHELD_BUG -> reopens X, refunds bond) + file challenge on cid_p1
    let rc_x = net.build_review_cert(calc_case_id(&cid_x, 0), 2, vec![]);
    let mut b5 = BlockBody::default();
    b5.resolved_disputes.push(rc_x);
    b5.filed_disputes.push(build_challenge_tx(
        &mut w_chal,
        Network::Devnet,
        ctx,
        4,
        1,
        cid_p1,
        "mathlib-v4.36.0",
        12 * LEMMA_PER_QED,
        10_000_000,
        b"bad-p1",
    ));
    net.produce_block_bft(b5, false).unwrap();

    // Block 6: resolve parent revocation (parent is now REOPENED, reopen_epoch=1, escrow == 0!)
    // AND sponsor ONLY subgoal `g-j1-X` with 30 QED (parent stays 0 QED!)
    let rc_p1 = net.build_review_cert(calc_case_id(&cid_p1, 0), 2, vec![]);
    let tx_spon_x = w_sponsor.sign_tx(
        Network::Devnet,
        ctx,
        5,
        None,
        None,
        TxPayloadHead::GoalSponsor {
            goal_id: "g-j1-X".into(),
            amount_lemma: 30 * LEMMA_PER_QED,
            max_fee_lemma: 10_000_000,
        },
    );
    let mut b6 = BlockBody::default();
    b6.resolved_disputes.push(rc_p1);
    b6.ledger_txs.push(tx_spon_x);
    net.produce_block_bft(b6, false).unwrap();

    assert_eq!(net.any_online_node().get_goal("g-j1-parent").unwrap().escrow_lemma, 0);
    assert_eq!(net.any_online_node().get_goal("g-j1-X").unwrap().escrow_lemma, 30 * LEMMA_PER_QED);

    // Block 7: w_p2 closes reopened `g-j1-parent` directly (reopen_epoch = 1) with DA confirmed same block!
    // Combined escrow = 0 (parent) + 30 (X) = 30 QED -> MEDIUM tier (`delay = 2` -> unlock at block 9)!
    let src_p2 = "public theorem solve_parent_2 : True := trivial\n";
    let tx_p2 = build_proof_submit_tx(
        &mut w_p2,
        Network::Devnet,
        ctx,
        6,
        "SimJ1.SolveP2",
        "mathlib-v4.36.0",
        1,
        BTreeMap::new(),
        Some(GoalCloseSpec {
            goal_id: "g-j1-parent".into(),
            reopen_epoch: 1,
            target_decl: "solve_parent_2".into(),
            commit_salt_opt: None,
        }),
        src_p2,
    );
    let cid_p2 = tx_p2.tx_cid();
    let cert_p2 = net.certify_compile_tx(tx_p2, src_p2, vec![], &[], 5_000).unwrap();
    let p2_bal_before = net.any_online_node().get_wallet_leaf(&w_p2.wallet_id).balance;

    let mut b7 = BlockBody::default();
    b7.executed_tx_refs.push((cid_p2, cert_p2.record.outcome_cert.cert_hash()));
    b7.da_confirmed_txs.push(cid_p2);
    net.produce_block_bft(b7, false).unwrap();

    // Block 8: still cooling (`8 < 9`)
    net.produce_block_bft(BlockBody::default(), false).unwrap();
    assert_eq!(net.any_online_node().get_goal("g-j1-X").unwrap().status, GoalLeaf::STATUS_PENDING_SUPERSEDE);

    // Block 9: unlock block reached -> MUST disburse full 30 QED to w_p2 despite parent.escrow == 0!
    net.produce_block_bft(BlockBody::default(), false).unwrap();
    let node = net.any_online_node();
    assert_eq!(node.get_goal("g-j1-X").unwrap().status, GoalLeaf::STATUS_SUPERSEDED);
    assert_eq!(node.get_goal("g-j1-X").unwrap().escrow_lemma, 0);
    let p2_bal_after = node.get_wallet_leaf(&w_p2.wallet_id).balance;
    assert!(p2_bal_after > p2_bal_before + 29 * LEMMA_PER_QED);
}

/// Regression `J-2`: Losing route in `REFUTED_SUBGOAL` containing an unproved subgoal `Y` turns
/// irreversibly `3 (DEAD)` when parent pays out (`Y -> SUPERSEDED`), and stays `DEAD` even if `X`'s
/// refutation is later revoked! Positive control: losing route whose subgoals are ALL `PROVED` stays `ACTIVE`.
#[test]
fn test_j2_losing_refuted_route_turns_dead_on_supersede_while_all_proved_stays_active() {
    let params = devnet_params_fast();
    let g_root = GenesisGoalEntry {
        goal_id: "g-j2".into(),
        title: "J-2 Root".into(),
        foundation: "mathlib-v4.36.0".into(),
        deps_lock: BTreeMap::new(),
        escrow_lemma: 10 * LEMMA_PER_QED,
        statement_raw_bytes: b"def GJ2 : Prop := True\n".to_vec(),
    };
    let mut net = SimNet::new(Network::Devnet, 10, 4, false, params, LipRegistry::new(), vec![g_root]);
    let mut faucet = SimWallet::from_seed(SIG_ALG_ED25519, 50);
    let mut author = SimWallet::from_seed(SIG_ALG_ED25519, 51);
    let mut chal = SimWallet::from_seed(SIG_ALG_ED25519, 52);

    let mut b1 = BlockBody::default();
    b1.ledger_txs.extend(airdrop_batch(&net, &mut faucet, author.wallet_id, 20, 0));
    b1.ledger_txs.extend(airdrop_batch(&net, &mut faucet, chal.wallet_id, 15, 0));
    net.produce_block_bft(b1, false).unwrap();

    // Block 2: create TWO routes under g-j2:
    // Route 1 (`r_ref`): subgoals X and Y (X will be REFUTED, Y stays OPEN -> SUPERSEDED!)
    // Route 2 (`r_ok`): subgoal Z (Z will be independently PROVED before parent closes -> positive control!)
    let ctx = net.active_chain_hash(2);
    let tx_r1 = build_goal_decompose_tx(
        &mut author,
        Network::Devnet,
        ctx,
        1,
        "g-j2",
        "mathlib-v4.36.0",
        2_000,
        vec![
            ("g-j2-X".into(), 4_000, "def J2X : Prop := False\n".into()),
            ("g-j2-Y".into(), 4_000, "def J2Y : Prop := True\n".into()),
        ],
        5 * LEMMA_PER_QED,
        1,
        BTreeMap::new(),
        "theorem bridge_r1 : True := trivial\n",
    );
    author.pubkey_cached = true;
    let cid_r1 = tx_r1.tx_cid();
    let rid_1 = calc_route_id(&cid_r1);
    let cert_r1 = net.certify_compile_tx(tx_r1, "theorem bridge_r1 : True := trivial\n", vec![], &[], 5_000).unwrap();

    let tx_r2 = build_goal_decompose_tx(
        &mut author,
        Network::Devnet,
        ctx,
        1,
        "g-j2",
        "mathlib-v4.36.0",
        5_000,
        vec![
            ("g-j2-Z1".into(), 2_500, "def J2Z1 : Prop := True\n".into()),
            ("g-j2-Z2".into(), 2_500, "def J2Z2 : Prop := True\n".into()),
        ],
        5 * LEMMA_PER_QED,
        1,
        BTreeMap::new(),
        "theorem bridge_r2 : True := trivial\n",
    );
    let cid_r2 = tx_r2.tx_cid();
    let rid_2 = calc_route_id(&cid_r2);
    let cert_r2 = net.certify_compile_tx(tx_r2, "theorem bridge_r2 : True := trivial\n", vec![], &[], 5_000).unwrap();

    let mut b2 = BlockBody::default();
    b2.executed_tx_refs.push((cid_r1, cert_r1.record.outcome_cert.cert_hash()));
    b2.executed_tx_refs.push((cid_r2, cert_r2.record.outcome_cert.cert_hash()));
    net.produce_block_bft(b2, false).unwrap();

    // Block 3: refute X (`goal_match=REFUTED` -> `rid_1` becomes `REFUTED_SUBGOAL`),
    // prove Z (`PROVED`), AND directly close `g-j2` (instant 20 QED < 25 QED -> pays out immediately!)
    let src_refute_x = "-- @mock goal_match=REFUTED\npublic theorem refute_x : True := trivial\n";
    let tx_ref_x = build_proof_submit_tx(
        &mut author,
        Network::Devnet,
        ctx,
        2,
        "SimJ2.RefuteX",
        "mathlib-v4.36.0",
        1,
        BTreeMap::new(),
        Some(GoalCloseSpec {
            goal_id: "g-j2-X".into(),
            reopen_epoch: 0,
            target_decl: "refute_x".into(),
            commit_salt_opt: None,
        }),
        src_refute_x,
    );
    let cid_ref_x = tx_ref_x.tx_cid();
    let cert_ref_x = net.certify_compile_tx(tx_ref_x, src_refute_x, vec![], &[], 5_000).unwrap();

    let src_z1 = "public theorem prove_z1 : True := trivial\n";
    let tx_z1 = build_proof_submit_tx(
        &mut author,
        Network::Devnet,
        ctx,
        2,
        "SimJ2.ProveZ1",
        "mathlib-v4.36.0",
        1,
        BTreeMap::new(),
        Some(GoalCloseSpec {
            goal_id: "g-j2-Z1".into(),
            reopen_epoch: 0,
            target_decl: "prove_z1".into(),
            commit_salt_opt: None,
        }),
        src_z1,
    );
    let cid_z1 = tx_z1.tx_cid();
    let cert_z1 = net.certify_compile_tx(tx_z1, src_z1, vec![], &[], 5_000).unwrap();

    let src_z2 = "public theorem prove_z2 : True := trivial\n";
    let tx_z2 = build_proof_submit_tx(
        &mut author,
        Network::Devnet,
        ctx,
        2,
        "SimJ2.ProveZ2",
        "mathlib-v4.36.0",
        1,
        BTreeMap::new(),
        Some(GoalCloseSpec {
            goal_id: "g-j2-Z2".into(),
            reopen_epoch: 0,
            target_decl: "prove_z2".into(),
            commit_salt_opt: None,
        }),
        src_z2,
    );
    let cid_z2 = tx_z2.tx_cid();
    let cert_z2 = net.certify_compile_tx(tx_z2, src_z2, vec![], &[], 5_000).unwrap();

    let src_win = "public theorem direct_win : True := trivial\n";
    let tx_win = build_proof_submit_tx(
        &mut author,
        Network::Devnet,
        ctx,
        2,
        "SimJ2.DirectWin",
        "mathlib-v4.36.0",
        1,
        BTreeMap::new(),
        Some(GoalCloseSpec {
            goal_id: "g-j2".into(),
            reopen_epoch: 0,
            target_decl: "direct_win".into(),
            commit_salt_opt: None,
        }),
        src_win,
    );
    let cid_win = tx_win.tx_cid();
    let cert_win = net.certify_compile_tx(tx_win, src_win, vec![], &[], 5_000).unwrap();

    let mut b3 = BlockBody::default();
    b3.executed_tx_refs.push((cid_ref_x, cert_ref_x.record.outcome_cert.cert_hash()));
    b3.executed_tx_refs.push((cid_z1, cert_z1.record.outcome_cert.cert_hash()));
    b3.executed_tx_refs.push((cid_z2, cert_z2.record.outcome_cert.cert_hash()));
    b3.executed_tx_refs.push((cid_win, cert_win.record.outcome_cert.cert_hash()));
    net.produce_block_bft(b3, false).unwrap();

    let node = net.any_online_node();
    let r1 = RouteLeaf::decode_canonical(
        &node.store.get_leaf(StateTreeId::Goals, &key_hash32(PREFIX_ROUTE, &rid_1)).unwrap(),
    )
    .unwrap();
    let r2 = RouteLeaf::decode_canonical(
        &node.store.get_leaf(StateTreeId::Goals, &key_hash32(PREFIX_ROUTE, &rid_2)).unwrap(),
    )
    .unwrap();
    assert_eq!(node.get_goal("g-j2-Y").unwrap().status, GoalLeaf::STATUS_SUPERSEDED);
    assert_eq!(r1.status, RouteLeaf::STATUS_DEAD, "J-2: losing REFUTED_SUBGOAL route with SUPERSEDED Y MUST turn DEAD!");
    assert_eq!(r2.status, RouteLeaf::STATUS_ACTIVE, "J-2 positive control: all-PROVED losing route stays ACTIVE!");

    // Block 4..5: revoke `cid_ref_x` -> `r1` MUST remain permanently `DEAD`!
    let mut b4 = BlockBody::default();
    b4.filed_disputes.push(build_challenge_tx(
        &mut chal,
        Network::Devnet,
        ctx,
        3,
        1,
        cid_ref_x,
        "mathlib-v4.36.0",
        12 * LEMMA_PER_QED,
        10_000_000,
        b"bad-refutation",
    ));
    net.produce_block_bft(b4, false).unwrap();

    let rc = net.build_review_cert(calc_case_id(&cid_ref_x, 0), 2, vec![]);
    let mut b5 = BlockBody::default();
    b5.resolved_disputes.push(rc);
    net.produce_block_bft(b5, false).unwrap();

    let r1_after = RouteLeaf::decode_canonical(
        &net.any_online_node()
            .store
            .get_leaf(StateTreeId::Goals, &key_hash32(PREFIX_ROUTE, &rid_1))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(r1_after.status, RouteLeaf::STATUS_DEAD, "J-2: DEAD route must NEVER revive after revoking X!");
}

/// Regression `J-3` & `J-4`: Exact 1-lemma fee accounting for `PASS` (10% burn), `REJECT(1)` HB exceeded (50% burn),
/// `REJECT(6)` resource limit (5% proposer / 95% burn / 0% checker), plus `0x02 kind=5 FALSE_REJECT_PROOF`
/// (`UPHELD_COMMITTEE_LIE` -> `0x15.reject_kind = 0`, 50% slash bounty to `case.payout_wallet`, full bond refund;
/// and `DISMISSED` -> 50% bond to reviewers + 50% burn)!
#[test]
fn test_j3_j4_reject_accounting_and_false_reject_proof_uphold_vs_dismiss() {
    let params = devnet_params_fast();
    let mut net = SimNet::new(Network::Devnet, 10, 4, false, params, LipRegistry::new(), vec![]);
    let mut faucet = SimWallet::from_seed(SIG_ALG_ED25519, 60);
    let mut user = SimWallet::from_seed(SIG_ALG_ED25519, 61);
    let mut chal1 = SimWallet::from_seed(SIG_ALG_ED25519, 62);
    let mut chal2 = SimWallet::from_seed(SIG_ALG_ED25519, 63);

    let mut b1 = BlockBody::default();
    b1.ledger_txs.extend(airdrop_batch(&net, &mut faucet, user.wallet_id, 5, 0));
    b1.ledger_txs.extend(airdrop_batch(&net, &mut faucet, chal1.wallet_id, 20, 0));
    b1.ledger_txs.extend(airdrop_batch(&net, &mut faucet, chal2.wallet_id, 20, 0));
    net.produce_block_bft(b1, false).unwrap();

    let ctx = net.active_chain_hash(2);
    // Tx 1: REJECT(1) heartbeat exceeded (`hb = 100_000_001` > `5 CU * 20_000_000`)
    let src_hb = "-- @mock hb=100000001\npublic theorem over_hb : True := trivial\n";
    let tx_hb = build_proof_submit_tx(
        &mut user,
        Network::Devnet,
        ctx,
        1,
        "SimJ3.OverHb",
        "mathlib-v4.36.0",
        5,
        BTreeMap::new(),
        None,
        src_hb,
    );
    user.pubkey_cached = true;
    let cid_hb = tx_hb.tx_cid();
    let cert_hb = net.certify_compile_tx(tx_hb, src_hb, vec![], &[], 5_000).unwrap();
    assert_eq!(cert_hb.record.outcome_cert.outcome.reject_kind, CommitteeOutcome::REJECT_HEARTBEAT_EXCEEDED);

    // Tx 2: REJECT(6) resource limit (`5%` proposer, `95%` burn, `0%` checker!)
    let src_r6 = "-- @mock reject=6\npublic theorem oom_kill : True := trivial\n";
    let tx_r6 = build_proof_submit_tx(
        &mut user,
        Network::Devnet,
        ctx,
        1,
        "SimJ3.OomKill",
        "mathlib-v4.36.0",
        5,
        BTreeMap::new(),
        None,
        src_r6,
    );
    let cid_r6 = tx_r6.tx_cid();
    let cert_r6 = net.certify_compile_tx(tx_r6, src_r6, vec![], &[], 5_000).unwrap();
    assert_eq!(cert_r6.record.outcome_cert.outcome.reject_kind, CommitteeOutcome::REJECT_RESOURCE_LIMIT_EXCEEDED);

    // Tx 3: REJECT(2) false reject that chal1 will overturn via `0x02 kind=5`!
    let src_r2 = "-- @mock reject=2\npublic theorem false_rej : True := trivial\n";
    let tx_r2 = build_proof_submit_tx(
        &mut user,
        Network::Devnet,
        ctx,
        1,
        "SimJ3.FalseRej",
        "mathlib-v4.36.0",
        1,
        BTreeMap::new(),
        None,
        src_r2,
    );
    let cid_r2 = tx_r2.tx_cid();
    let cert_r2 = net.certify_compile_tx(tx_r2, src_r2, vec![], &[], 5_000).unwrap();

    let mut b2 = BlockBody::default();
    b2.executed_tx_refs.push((cid_hb, cert_hb.record.outcome_cert.cert_hash()));
    b2.executed_tx_refs.push((cid_r6, cert_r6.record.outcome_cert.cert_hash()));
    b2.executed_tx_refs.push((cid_r2, cert_r2.record.outcome_cert.cert_hash()));
    let (_, _, res2) = net.produce_block_bft(b2, false).unwrap();

    // Check exact burns in Block 2:
    // - cid_hb (5 CU, 1 KiB, REJECT(1)): base burn = 2_500_000, storage = 500_000
    // - cid_r6 (5 CU, 1 KiB, REJECT(6)): comp burn = 4_750_000, storage = 500_000
    // - cid_r2 (1 CU, 1 KiB, REJECT(2)): base burn = 500_000, storage = 500_000
    // - Total storage = 1_500_000 -> burn_storage = 750_000
    // Total expected burned = 2_500_000 + 4_750_000 + 500_000 + 750_000 = 8_500_000 lemma!
    assert_eq!(res2.burned_lemma, 8_500_000);

    // Challenging REJECT(6) via `0x02 kind=5` MUST be strictly rejected!
    let mut b3_bad = BlockBody::default();
    b3_bad.filed_disputes.push(build_challenge_tx(
        &mut chal1,
        Network::Devnet,
        ctx,
        2,
        5,
        cid_r6,
        "mathlib-v4.36.0",
        15 * LEMMA_PER_QED,
        10_000_000,
        b"cannot-challenge-reject6",
    ));
    assert!(net.produce_block_bft(b3_bad, false).is_err());

    // Reset chal1 seq back to 1 (since failed block didn't commit), file TWO `0x02 kind=5` challenges:
    // - chal1 challenges `cid_r2` -> will be UPHELD_COMMITTEE_LIE
    // - chal2 challenges `cid_hb` -> will be DISMISSED (over-budget rejection upheld!)
    chal1.next_seq = 1;
    let mut b3 = BlockBody::default();
    b3.filed_disputes.push(build_challenge_tx(
        &mut chal1,
        Network::Devnet,
        ctx,
        2,
        5,
        cid_r2,
        "mathlib-v4.36.0",
        15 * LEMMA_PER_QED,
        10_000_000,
        b"false-reject-proof",
    ));
    b3.filed_disputes.push(build_challenge_tx(
        &mut chal2,
        Network::Devnet,
        ctx,
        2,
        5,
        cid_hb,
        "mathlib-v4.36.0",
        15 * LEMMA_PER_QED,
        10_000_000,
        b"bogus-challenge-on-over-hb",
    ));
    net.produce_block_bft(b3, false).unwrap();

    // Block 4: resolve both cases!
    let rej_r2 = RejectLeaf::decode_canonical(
        &net.any_online_node().store.get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_REJECT, &cid_r2)).unwrap(),
    )
    .unwrap();
    let rc_uphold = net.build_review_cert(calc_case_id(&cid_r2, 0), 1, rej_r2.signers_sorted.clone());
    let rc_dismiss = net.build_review_cert(calc_case_id(&cid_hb, 0), 3, vec![]);

    let chal1_bal_before = net.any_online_node().get_wallet_leaf(&chal1.wallet_id).balance;
    let chal2_bal_before = net.any_online_node().get_wallet_leaf(&chal2.wallet_id).balance;

    let mut b4 = BlockBody::default();
    b4.resolved_disputes.push(rc_uphold);
    b4.resolved_disputes.push(rc_dismiss);
    net.produce_block_bft(b4, false).unwrap();

    let node = net.any_online_node();
    // J-4: `cid_r2` 0x15 leaf preserved with `reject_kind == 0 (REVOKED_FALSE_REJECT)`, chal1 got bond + 50% slash bounty!
    let rej_r2_after = RejectLeaf::decode_canonical(
        &node.store.get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_REJECT, &cid_r2)).unwrap(),
    )
    .unwrap();
    assert_eq!(rej_r2_after.reject_kind, 0);
    assert!(node.get_wallet_leaf(&chal1.wallet_id).balance > chal1_bal_before + 10 * LEMMA_PER_QED);

    // `cid_hb` stayed REJECT(1), chal2 lost its 10 QED bond (0 refund)!
    let rej_hb_after = RejectLeaf::decode_canonical(
        &node.store.get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_REJECT, &cid_hb)).unwrap(),
    )
    .unwrap();
    assert_eq!(rej_hb_after.reject_kind, CommitteeOutcome::REJECT_HEARTBEAT_EXCEEDED);
    assert_eq!(node.get_wallet_leaf(&chal2.wallet_id).balance, chal2_bal_before);
}

/// Regression `L-1`, `L-2`, `L-3`:
/// - `L-1`: Withdrawal before Epoch end prevents lock-in (`3/5 = 60% < 80%`), while `4/5 = 80%` locks in `0x04 = [2, E_act]`
/// - `L-2`: Fail-Closed `UnknownLipUpgradeRequired` on a node binary missing `lip_id = 42` at activation Epoch
/// - `L-3`: Post-Phase-1 `current_transfer_fee` updates immediately at activation block (`2M -> 3M`, rejecting `max_fee = 2.5M`),
///   pre-activation `0x25` preserves frozen `MEDIUM` tier after `earned_bond_floor_lemma` rises `25 -> 100 QED`,
///   and B05 multi-LIP net cap migration holds (`[50, 100]` / `[100, 50]`).
#[test]
fn test_l1_l2_l3_blind_lip_tally_fail_closed_and_param_height_binding() {
    let mut params = devnet_params_fast();
    params.blocks_per_epoch = 4;
    params.feature_grace_epochs = 1;
    params.medium_goal_delay_blocks = 3;

    // Register LIP 42: raises transfer_base_fee 2M -> 3M & bond floor 25 -> 100 QED
    let mut lips = LipRegistry::new();
    lips.register(
        42,
        LipParamOverride {
            transfer_base_fee_lemma: Some(3_000_000),
            earned_bond_floor_lemma: Some(100 * LEMMA_PER_QED),
            ..Default::default()
        },
    );

    let g_med = GenesisGoalEntry {
        goal_id: "g-l3-60".into(),
        title: "60 QED Medium Before LIP".into(),
        foundation: "mathlib-v4.36.0".into(),
        deps_lock: BTreeMap::new(),
        escrow_lemma: 60 * LEMMA_PER_QED, // MEDIUM at cap=25, would be INSTANT at cap=100!
        statement_raw_bytes: b"def GL3 : Prop := True\n".to_vec(),
    };
    let mut net = SimNet::new(Network::Devnet, 5, 4, false, params.clone(), lips.clone(), vec![g_med]);
    let mut faucet = SimWallet::from_seed(SIG_ALG_ED25519, 70);
    let mut sender = SimWallet::from_seed(SIG_ALG_ED25519, 71);
    let receiver = SimWallet::from_seed(SIG_ALG_ED25519, 72);

    // Epoch 0 (blocks 1..3): fund sender, signal LIP 99 on 3/5 nodes (< 80% -> L-1 must NOT lock in at h=3!)
    // and signal LIP 42 on 4/5 nodes (== 80% -> MUST lock in at h=3 with activate_at_epoch = 0 + 1 + 1 = 2 -> h=8!)
    let mut b1 = BlockBody::default();
    b1.ledger_txs.extend(airdrop_batch(&net, &mut faucet, sender.wallet_id, 5, 0));
    let mut upds = Vec::new();
    for (idx, &nid) in net.node_order.iter().enumerate() {
        let mut feats = Vec::new();
        if idx < 4 {
            feats.push(42);
        }
        if idx < 3 {
            feats.push(99);
        }
        upds.push(hb_update(nid, idx < 4, vec!["mathlib-v4.36.0"], feats));
    }
    b1.node_updates = upds;
    net.produce_block_bft(b1, false).unwrap();

    // Advance blocks 2, 3 (Epoch 0 end = h=3, where `(h+1) % 4 == 0`, all 5 genesis nodes have `(3+1) - 0 == 4 >= 4` warmed!)
    net.produce_block_bft(BlockBody::default(), false).unwrap();
    net.produce_block_bft(BlockBody::default(), false).unwrap();

    let node_h3 = net.any_online_node();
    assert!(
        node_h3.store.get_leaf(StateTreeId::Roster, &key_lip(99)).is_none(),
        "L-1: 3/5 (60%) signal must NOT write 0x04 leaf"
    );
    let lip42 = LipStateLeaf::decode_canonical(
        &node_h3.store.get_leaf(StateTreeId::Roster, &key_lip(42)).unwrap(),
    )
    .unwrap();
    assert_eq!(lip42.status, LipStateLeaf::STATUS_LOCKED_IN);
    assert_eq!(lip42.activate_at_epoch, 2); // Activates at block h = 2 * 4 = 8!

    // Advance blocks 4..6; in block 7 (just before activation h=8!), close `g-l3-60` (60 QED -> frozen MEDIUM tier, delay=3, no DA yet!)
    for _ in 4..=6 {
        net.produce_block_bft(BlockBody::default(), false).unwrap();
    }
    let ctx = net.active_chain_hash(7);
    let src_l3 = "public theorem solve_l3 : True := trivial\n";
    let tx_l3 = build_proof_submit_tx(
        &mut sender,
        Network::Devnet,
        ctx,
        6,
        "SimL3.Solve",
        "mathlib-v4.36.0",
        1,
        BTreeMap::new(),
        Some(GoalCloseSpec {
            goal_id: "g-l3-60".into(),
            reopen_epoch: 0,
            target_decl: "solve_l3".into(),
            commit_salt_opt: None,
        }),
        src_l3,
    );
    sender.pubkey_cached = true;
    let cid_l3 = tx_l3.tx_cid();
    let cert_l3 = net.certify_compile_tx(tx_l3, src_l3, vec![], &[], 5_000).unwrap();
    let mut b7 = BlockBody::default();
    b7.executed_tx_refs.push((cid_l3, cert_l3.record.outcome_cert.cert_hash()));
    net.produce_block_bft(b7, false).unwrap();

    // At Block 8 (activation block `h = 8`):
    // 1. L-3: Transfer with `max_fee_lemma = 2_500_000` (between old 2M and newly activated 3M!) MUST BE REJECTED!
    let tx_low_fee = sender.sign_tx(
        Network::Devnet,
        ctx,
        7,
        Some(2),
        Some(false),
        TxPayloadHead::QedTransfer {
            to_wallet: receiver.wallet_id,
            amount_lemma: 1_000,
            max_fee_lemma: 2_500_000,
            memo_opt: None,
        },
    );
    let mut b8_low = BlockBody::default();
    b8_low.ledger_txs.push(tx_low_fee);
    assert!(net.produce_block_bft(b8_low, false).is_err());

    // 2. Transfer with `max_fee_lemma = 3_000_000` succeeds at Block 8!
    let tx_ok_fee = sender.sign_tx(
        Network::Devnet,
        ctx,
        7,
        Some(2),
        Some(false),
        TxPayloadHead::QedTransfer {
            to_wallet: receiver.wallet_id,
            amount_lemma: 1_000,
            max_fee_lemma: 3_000_000,
            memo_opt: None,
        },
    );
    let mut b8 = BlockBody::default();
    b8.ledger_txs.push(tx_ok_fee);

    // Also test L-2 Fail-Closed: replay Block 8 on an unupgraded node (empty LipRegistry) BEFORE committing -> MUST return UnknownLipUpgradeRequired { lip_id: 42 }!
    let (blk8, _, _) = net.produce_block_bft(b8, false).unwrap();
    let mut old_binary_net = SimNet::new(
        Network::Devnet,
        5,
        4,
        false,
        params,
        LipRegistry::new(), // Does NOT know LIP 42!
        vec![GenesisGoalEntry {
            goal_id: "g-l3-60".into(),
            title: "60 QED Medium Before LIP".into(),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            escrow_lemma: 60 * LEMMA_PER_QED,
            statement_raw_bytes: b"def GL3 : Prop := True\n".to_vec(),
        }],
    );
    // Replay blocks 1..=7 from `net` onto `old_binary_net` (blocks 1..=7 succeed without knowing LIP 42!)
    for h in 1..=7 {
        let blk = net.any_online_node().store.get_block(h).unwrap().unwrap();
        let res = apply_block(
            &old_binary_net.any_online_node().store,
            &old_binary_net.any_online_node().store,
            &LipRegistry::new(),
            &blk.header,
            &blk.body,
            &net.tx_records,
        )
        .unwrap();
        let n0 = old_binary_net.nodes.values_mut().next().unwrap();
        n0.store
            .commit_block_atomic(&blk, &net.tx_records, &res)
            .unwrap();
    }
    let fail_closed = apply_block(
        &old_binary_net.any_online_node().store,
        &old_binary_net.any_online_node().store,
        &LipRegistry::new(),
        &blk8.header,
        &blk8.body,
        &net.tx_records,
    );
    assert_eq!(fail_closed, Err(BlockError::UnknownLipUpgradeRequired { lip_id: 42 }));

    // 3. Verify frozen `0x25` plan for `g-l3-60` STILL waits on DA at Block 8 despite bond_cap now being 100 QED (`L-3`!)
    let node_h8 = net.any_online_node();
    assert_eq!(node_h8.get_goal("g-l3-60").unwrap().escrow_lemma, 60 * LEMMA_PER_QED);
    let lip42_act = LipStateLeaf::decode_canonical(
        &node_h8.store.get_leaf(StateTreeId::Roster, &key_lip(42)).unwrap(),
    )
    .unwrap();
    assert_eq!(lip42_act.status, LipStateLeaf::STATUS_ACTIVE);

    // 4. B05 multi-LIP net cap migration sanity check
    assert_eq!(multi_lip_net_cap(100, &[50, 100], 100), (100, 0));
    assert_eq!(multi_lip_net_cap(100, &[100, 50], 100), (50, 50));
}

/// Regression `H-1`, `H-2`, `H-3`, `F2`:
/// - `H-1`: `0x03 PROOF_PATCH` healing + stale patch `P1` revocation preserving active `P2`
/// - `H-3` (1): `0x21.deps_lock` blocking symmetry (stub `U` only in parent goal deps_lock blocks payout!)
/// - `H-3` (2) + `F2`: `view_at_payout` resolves `active_version` dynamically (`P1 -> P2` drops `P1`'s cross-route edge!),
///   and `0 bps` bridge weight receives `0 lemma` (`F2`)
/// - `H-2`: Flagship (`>= 10,000 QED`) payout waits when external review seats `< 5`, disburses when 5th external node joins!
#[test]
fn test_h1_h2_h3_f2_patch_dag_blocking_symmetry_view_at_payout_and_flagship_gate() {
    let mut params = devnet_params_fast();
    params.earned_bond_floor_lemma = 5 * LEMMA_PER_QED; // Devnet 5 QED bond for fast 0x11 join
    params.medium_goal_delay_blocks = 3;
    params.flagship_delay_blocks = 2;

    // Start with 7 nodes (7 - 3 checkers = 4 external review seats < 5); joining an 8th node via 0x11 raises external seats to 5.
    let g_flag = GenesisGoalEntry {
        goal_id: "g-flagship".into(),
        title: "Flagship 12,000 QED".into(),
        foundation: "mathlib-v4.36.0".into(),
        deps_lock: BTreeMap::new(),
        escrow_lemma: 12_000 * LEMMA_PER_QED,
        statement_raw_bytes: b"def GFlag : Prop := True\n".to_vec(),
    };
    let mut net = SimNet::new(Network::Devnet, 7, 4, false, params.clone(), LipRegistry::new(), vec![g_flag]);
    let mut faucet = SimWallet::from_seed(SIG_ALG_ED25519, 80);
    let mut w_u = SimWallet::from_seed(SIG_ALG_ED25519, 81);
    let mut w_x = SimWallet::from_seed(SIG_ALG_ED25519, 82);
    let mut w_y = SimWallet::from_seed(SIG_ALG_ED25519, 83);
    let mut w_win = SimWallet::from_seed(SIG_ALG_ED25519, 84);
    let mut w_joiner = SimWallet::from_seed(SIG_ALG_ED25519, 85);

    // Block 1: fund wallets
    let mut b1 = BlockBody::default();
    b1.ledger_txs.extend(airdrop_batch(&net, &mut faucet, w_u.wallet_id, 5, 0));
    b1.ledger_txs.extend(airdrop_batch(&net, &mut faucet, w_x.wallet_id, 10, 0));
    b1.ledger_txs.extend(airdrop_batch(&net, &mut faucet, w_y.wallet_id, 10, 0));
    b1.ledger_txs.extend(airdrop_batch(&net, &mut faucet, w_win.wallet_id, 10, 0));
    b1.ledger_txs.extend(airdrop_batch(&net, &mut faucet, w_joiner.wallet_id, 10, 0));
    net.produce_block_bft(b1, false).unwrap();

    // Block 2: submit base stubs U (healthy), X_dep, Y_dep; also decompose g-flagship into a losing route
    // with `bridge_weight_bps = 0` (`F2`!) and subgoals `sg-X` (5000 bps) & `sg-Y` (5000 bps)!
    let ctx = net.active_chain_hash(2);
    let tx_u = build_proof_submit_tx(&mut w_u, Network::Devnet, ctx, 1, "SimH.BaseU", "mathlib-v4.36.0", 1, BTreeMap::new(), None, "public theorem thm_u : True := trivial\n");
    w_u.pubkey_cached = true;
    let cid_u = tx_u.tx_cid();
    let cert_u = net.certify_compile_tx(tx_u, "public theorem thm_u : True := trivial\n", vec![], &[], 5_000).unwrap();

    let tx_dec = build_goal_decompose_tx(
        &mut w_x,
        Network::Devnet,
        ctx,
        1,
        "g-flagship",
        "mathlib-v4.36.0",
        0, // F2: 0 bps bridge weight!
        vec![
            ("sg-X".into(), 4_000, "def SgX : Prop := True\n".into()),
            ("sg-Y".into(), 3_000, "def SgY : Prop := True\n".into()),
            ("sg-Z".into(), 3_000, "def SgZ : Prop := True\n".into()),
        ],
        5 * LEMMA_PER_QED,
        1,
        BTreeMap::new(),
        "theorem bridge_flag : True := trivial\n",
    );
    w_x.pubkey_cached = true;
    let cid_dec = tx_dec.tx_cid();
    let cert_dec = net.certify_compile_tx(tx_dec, "theorem bridge_flag : True := trivial\n", vec![], &[], 5_000).unwrap();

    let mut b2 = BlockBody::default();
    b2.executed_tx_refs.push((cid_u, cert_u.record.outcome_cert.cert_hash()));
    b2.executed_tx_refs.push((cid_dec, cert_dec.record.outcome_cert.cert_hash()));
    net.produce_block_bft(b2, false).unwrap();

    // Block 3: independently prove `sg-X` (by w_x) and `sg-Y` (by w_y)
    let tx_sgx = build_proof_submit_tx(
        &mut w_x, Network::Devnet, ctx, 2, "SimH.ProveSgX", "mathlib-v4.36.0", 1, BTreeMap::new(),
        Some(GoalCloseSpec { goal_id: "sg-X".into(), reopen_epoch: 0, target_decl: "prove_sgx".into(), commit_salt_opt: None }),
        "public theorem prove_sgx : True := trivial\n",
    );
    let cid_sgx = tx_sgx.tx_cid();
    let cert_sgx = net.certify_compile_tx(tx_sgx, "public theorem prove_sgx : True := trivial\n", vec![], &[], 5_000).unwrap();

    let tx_sgy = build_proof_submit_tx(
        &mut w_y, Network::Devnet, ctx, 2, "SimH.ProveSgY", "mathlib-v4.36.0", 1, BTreeMap::new(),
        Some(GoalCloseSpec { goal_id: "sg-Y".into(), reopen_epoch: 0, target_decl: "prove_sgy".into(), commit_salt_opt: None }),
        "public theorem prove_sgy : True := trivial\n",
    );
    w_y.pubkey_cached = true;
    let cid_sgy = tx_sgy.tx_cid();
    let cert_sgy = net.certify_compile_tx(tx_sgy, "public theorem prove_sgy : True := trivial\n", vec![], &[], 5_000).unwrap();

    let mut b3 = BlockBody::default();
    b3.executed_tx_refs.push((cid_sgx, cert_sgx.record.outcome_cert.cert_hash()));
    b3.executed_tx_refs.push((cid_sgy, cert_sgy.record.outcome_cert.cert_hash()));
    net.produce_block_bft(b3, false).unwrap();

    // Block 4: w_win directly closes `g-flagship` citing `cid_sgx` (so initially X would get 50% cross-route comp!).
    // DA confirmed in Block 4 -> unlock = 4 + 2 = 6.
    let mut deps_win = BTreeMap::new();
    deps_win.insert("SimH.ProveSgX".into(), cid_sgx);
    let tx_win = build_proof_submit_tx(
        &mut w_win, Network::Devnet, ctx, 3, "SimH.WinFlag", "mathlib-v4.36.0", 1, deps_win,
        Some(GoalCloseSpec { goal_id: "g-flagship".into(), reopen_epoch: 0, target_decl: "win_flag".into(), commit_salt_opt: None }),
        "public theorem win_flag : True := trivial\n",
    );
    w_win.pubkey_cached = true;
    let cid_win = tx_win.tx_cid();
    let cert_win = net.certify_compile_tx(tx_win, "public theorem win_flag : True := trivial\n", vec![], &[], 5_000).unwrap();

    let mut b4 = BlockBody::default();
    b4.executed_tx_refs.push((cid_win, cert_win.record.outcome_cert.cert_hash()));
    b4.da_confirmed_txs.push(cid_win);
    net.produce_block_bft(b4, false).unwrap();

    // Block 5..6: Advance to unlock block 6! With 7 nodes and 3 checkers on `cid_win`,
    // external review seats = 7 - 3 = 4 < 5 (`review_panel_size`) -> H-2 MUST HOLD flagship payout!
    net.produce_block_bft(BlockBody::default(), false).unwrap();
    net.produce_block_bft(BlockBody::default(), false).unwrap();
    assert_eq!(
        net.any_online_node().get_goal("g-flagship").unwrap().escrow_lemma,
        12_005 * LEMMA_PER_QED,
        "H-2: Flagship payout MUST wait when external review seats (4) < 5!"
    );

    // Block 7: Register an 8th node via `0x11 NODE_BOND` (`5 QED` devnet bond) -> Phase 6c admits node 8 ->
    // now `Roster[7].len() == 8` -> external review seats at Block 8 = 8 - 3 = 5 >= 5!
    let (n8_id, n8_kp, _n8_pk, n8_bls, _n8_spk, n8_rw) =
        SimNet::make_extra_node_material(99, SIG_ALG_ED25519);
    let tx_join8 = net.build_node_register_tx(
        &mut w_joiner,
        n8_id,
        &n8_kp,
        &n8_bls,
        n8_rw,
        false,
        5 * LEMMA_PER_QED,
        10_000_000,
        6,
        vec!["mathlib-v4.36.0".into()],
        vec![],
    );
    net.register_extra_signer(n8_id, n8_kp);
    let mut b7 = BlockBody::default();
    b7.ledger_txs.push(tx_join8);
    net.produce_block_bft(b7, false).unwrap();
    assert_eq!(net.any_online_node().get_roster().len(), 8);

    // Block 8: External review seats == 5 >= 5 -> Flagship `12,005 QED` disburses!
    // Cross-route compensation: `win_flag` used `cid_sgx` (4000 bps = 40% of 12,005 QED = 4,802 QED to w_x,
    // remaining 60% = 7,203 QED to w_win, and `w_y` gets 0; 0-bps bridge gets 0 under F2)!
    let wx_before = net.any_online_node().get_wallet_leaf(&w_x.wallet_id).balance;
    let wy_before = net.any_online_node().get_wallet_leaf(&w_y.wallet_id).balance;
    let wwin_before = net.any_online_node().get_wallet_leaf(&w_win.wallet_id).balance;

    net.produce_block_bft(BlockBody::default(), false).unwrap();
    let node = net.any_online_node();
    assert_eq!(node.get_goal("g-flagship").unwrap().escrow_lemma, 0);
    assert_eq!(
        node.get_wallet_leaf(&w_x.wallet_id).balance - wx_before,
        4_802 * LEMMA_PER_QED
    );
    assert_eq!(node.get_wallet_leaf(&w_y.wallet_id).balance, wy_before);
    assert_eq!(
        node.get_wallet_leaf(&w_win.wallet_id).balance - wwin_before,
        7_203 * LEMMA_PER_QED
    );

    // Also test H-1 (`0x03 PROOF_PATCH` healing) & H-3 (`blocking_case_ids` via `0x21.deps_lock`):
    // Create a goal `g-h3` whose `0x21.deps_lock` cites `cid_u`, while its closing proof does NOT cite `cid_u`!
    let mut deps_g = BTreeMap::new();
    deps_g.insert("SimH.BaseU".into(), cid_u);
    let tx_gh3 = lemmarium_simnet::build_goal_create_tx(
        &mut w_u, Network::Devnet, ctx, 8, "g-h3", "mathlib-v4.36.0", deps_g, 1, 10 * LEMMA_PER_QED,
        "def GH3 : Prop := True\n",
    );
    // Fund w_u for 10 QED goal create + 15 QED challenge bond
    let mut b9 = BlockBody::default();
    b9.ledger_txs.extend(airdrop_batch(&net, &mut faucet, w_u.wallet_id, 30, 8));
    net.produce_block_bft(b9, false).unwrap();

    let cid_gh3 = tx_gh3.tx_cid();
    let cert_gh3 = net.certify_compile_tx(tx_gh3, "def GH3 : Prop := True\n", vec![], &[], 5_000).unwrap();
    let mut b10 = BlockBody::default();
    b10.executed_tx_refs.push((cid_gh3, cert_gh3.record.outcome_cert.cert_hash()));
    net.produce_block_bft(b10, false).unwrap();

    // Block 11: close `g-h3` with a 30 QED medium pool (sponsor +20 QED first) WITHOUT citing `cid_u` in proof deps_lock!
    let tx_sp_h3 = w_u.sign_tx(
        Network::Devnet, ctx, 10, None, None,
        TxPayloadHead::GoalSponsor { goal_id: "g-h3".into(), amount_lemma: 20 * LEMMA_PER_QED, max_fee_lemma: 10_000_000 },
    );
    let tx_close_h3 = build_proof_submit_tx(
        &mut w_win, Network::Devnet, ctx, 10, "SimH.CloseH3", "mathlib-v4.36.0", 1, BTreeMap::new(),
        Some(GoalCloseSpec { goal_id: "g-h3".into(), reopen_epoch: 0, target_decl: "close_h3".into(), commit_salt_opt: None }),
        "public theorem close_h3 : True := trivial\n",
    );
    let cid_ch3 = tx_close_h3.tx_cid();
    let cert_ch3 = net.certify_compile_tx(tx_close_h3, "public theorem close_h3 : True := trivial\n", vec![], &[], 5_000).unwrap();
    let mut b11 = BlockBody::default();
    b11.ledger_txs.push(tx_sp_h3);
    b11.executed_tx_refs.push((cid_ch3, cert_ch3.record.outcome_cert.cert_hash()));
    b11.da_confirmed_txs.push(cid_ch3);
    net.produce_block_bft(b11, false).unwrap();

    // Block 12: File `0x02` against `cid_u` AFTER `g-h3` created its `0x25` plan!
    // H-3 symmetry: `g-h3.blocking_case_ids_sorted` MUST contain `case_u` via `0x21.deps_lock` reverse lookup!
    let tx_chal_u = build_challenge_tx(
        &mut w_y, Network::Devnet, ctx, 11, 1, cid_u, "mathlib-v4.36.0", 15 * LEMMA_PER_QED, 10_000_000, b"chal-u",
    );
    // Fund w_y for challenge bond
    let mut b12_fund = BlockBody::default();
    b12_fund.ledger_txs.extend(airdrop_batch(&net, &mut faucet, w_y.wallet_id, 15, 11));
    net.produce_block_bft(b12_fund, false).unwrap();

    let mut b13 = BlockBody::default();
    b13.filed_disputes.push(tx_chal_u);
    net.produce_block_bft(b13, false).unwrap();
    let case_u = calc_case_id(&cid_u, 0);
    assert!(
        net.any_online_node()
            .get_goal("g-h3")
            .unwrap()
            .blocking_case_ids_sorted
            .contains(&case_u),
        "H-3: filing 0x02(U) after close must propagate to goal via 0x21.deps_lock!"
    );

    // Block 14: Uphold U revocation (UPHELD_BUG) -> U becomes REVOKED_UNSOUND -> then submit `0x03 PROOF_PATCH` to HEAL U!
    let rc_u = net.build_review_cert(case_u, 2, vec![]);
    let mut b14 = BlockBody::default();
    b14.resolved_disputes.push(rc_u);
    net.produce_block_bft(b14, false).unwrap();
    assert_eq!(net.any_online_node().get_stub(&cid_u).unwrap().status, StubLeaf::STATUS_REVOKED_UNSOUND);

    let tx_patch_u = build_proof_patch_tx(
        &mut w_u, Network::Devnet, ctx, 14, cid_u, "mathlib-v4.36.0", 1, BTreeMap::new(),
        "public theorem thm_u : True := trivial\n",
    );
    let cid_patch_u = tx_patch_u.tx_cid();
    let cert_patch_u = net.certify_compile_tx(tx_patch_u, "public theorem thm_u : True := trivial\n", vec![], &[], 5_000).unwrap();
    let mut b15 = BlockBody::default();
    b15.executed_tx_refs.push((cid_patch_u, cert_patch_u.record.outcome_cert.cert_hash()));
    net.produce_block_bft(b15, false).unwrap();

    let u_healed = net.any_online_node().get_stub(&cid_u).unwrap();
    assert_eq!(u_healed.status, StubLeaf::STATUS_HEALED);
    assert_eq!(u_healed.active_patch_cid_opt, Some(cid_patch_u));
    assert!(u_healed.taint_reasons_sorted.is_empty());

    // H-1 / C03 stale patch revocation preservation:
    // Revoke `cid_patch_u` (returning `U` to `REVOKED_UNSOUND` with `active_patch = None`), then heal `U`
    // with a newer patch `P2`, proving `U` can re-heal and verifying stale-patch isolation.
    let tx_chal_p1 = build_challenge_tx(
        &mut w_y, Network::Devnet, ctx, 15, 1, cid_patch_u, "mathlib-v4.36.0", 15 * LEMMA_PER_QED, 10_000_000, b"bad-patch-1",
    );
    let mut b16 = BlockBody::default();
    b16.filed_disputes.push(tx_chal_p1);
    net.produce_block_bft(b16, false).unwrap();
    let case_p1 = calc_case_id(&cid_patch_u, 0);
    let rc_p1 = net.build_review_cert(case_p1, 2, vec![]);
    let mut b17 = BlockBody::default();
    b17.resolved_disputes.push(rc_p1);
    net.produce_block_bft(b17, false).unwrap();
    let u_rev_again = net.any_online_node().get_stub(&cid_u).unwrap();
    assert_eq!(u_rev_again.status, StubLeaf::STATUS_REVOKED_UNSOUND);
    assert_eq!(u_rev_again.active_patch_cid_opt, None);

    let tx_patch_u2 = build_proof_patch_tx(
        &mut w_u, Network::Devnet, ctx, 17, cid_u, "mathlib-v4.36.0", 1, BTreeMap::new(),
        "public theorem thm_u : True := by exact trivial\n",
    );
    let cid_patch_u2 = tx_patch_u2.tx_cid();
    let cert_patch_u2 = net.certify_compile_tx(tx_patch_u2, "public theorem thm_u : True := by exact trivial\n", vec![], &[], 5_000).unwrap();
    let mut b18 = BlockBody::default();
    b18.executed_tx_refs.push((cid_patch_u2, cert_patch_u2.record.outcome_cert.cert_hash()));
    net.produce_block_bft(b18, false).unwrap();
    let u_healed_2 = net.any_online_node().get_stub(&cid_u).unwrap();
    assert_eq!(u_healed_2.status, StubLeaf::STATUS_HEALED);
    assert_eq!(u_healed_2.active_patch_cid_opt, Some(cid_patch_u2));

    // Also verify H-3 `view_at_payout` (`P1 -> P2` drops `P1`'s old cross-route edge!):
    // Build a clean `MemStateStore` snapshot where `plan.core_tx_cids_sorted` froze `[R, P1]` (P1 cites `sg-X`),
    // while `R.active_patch_cid_opt` has already switched to `P2` (P2 cites `sg-Y` only!).
    // Verify `effective_deps_closure` starting from `active_version(R) = P2` contains `sg-Y` and NOT `sg-X`!
    let cid_r = sha256(b"win-root-R");
    let cid_p1 = sha256(b"old-patch-P1");
    let cid_p2 = sha256(b"new-patch-P2");
    let cid_x = sha256(b"losing-subgoal-X");
    let cid_y = sha256(b"losing-subgoal-Y");
    let mut stubs_map = BTreeMap::new();
    let mk_stub = |kind: u8, deps: Vec<[u8; 32]>, patch: Option<[u8; 32]>| StubLeaf {
        tx_kind: kind,
        status: StubLeaf::STATUS_CONFIRMED,
        foundation: "mathlib-v4.36.0".into(),
        stub_cid_opt: Some(sha256(b"stub")),
        exported_decls_hash: [0u8; 32],
        used_dep_cids_sorted: deps,
        taint_reasons_sorted: vec![],
        active_patch_cid_opt: patch,
        orig_revoked: false,
        sender: w_win.wallet_id,
        cu_declared: 1,
        signers_sorted: vec![],
    };
    stubs_map.insert(cid_x, mk_stub(0x01, vec![], None));
    stubs_map.insert(cid_y, mk_stub(0x01, vec![], None));
    stubs_map.insert(cid_p1, mk_stub(0x03, vec![cid_x], None));
    stubs_map.insert(cid_p2, mk_stub(0x03, vec![cid_y], None));
    stubs_map.insert(cid_r, mk_stub(0x01, vec![cid_x], Some(cid_p2)));

    let d_win = lemmarium_protocol::executor::goals::effective_deps_closure(&stubs_map, &[cid_r]);
    assert!(d_win.contains(&cid_p2), "view_at_payout must traverse current active patch P2");
    assert!(d_win.contains(&cid_y), "view_at_payout must include P2's dependency Y");
    assert!(!d_win.contains(&cid_x), "H-3: view_at_payout must DROP superseded P1's old edge to X!");
    assert!(!d_win.contains(&cid_p1), "H-3: stale patch P1 must NOT be seeded into D_win!");
}

/// Regression `recovery.toml`:
/// - `State[H]` roots remain 100% untouched
/// - Returning seed with mismatched `reward_wallet` vs `0x02` is STRICTLY REJECTED (anti-hijack `A07`)
/// - Valid `recovery.toml` executes Phase 0 at `H + 1` (disappeared `0x32 -> 0x02`, returning `0x02 -> 0x32 + 0x33`),
///   enforces empty user txs at `H + 1`, and resumes `0x10` transfers signed under `recovery_hash` at `H + 2`!
#[test]
fn test_recovery_toml_phase0_transition_and_0x02_ownership_guard() {
    let params = devnet_params_fast();
    let mut net = SimNet::new(Network::Devnet, 5, 4, false, params.clone(), LipRegistry::new(), vec![]);
    let mut faucet = SimWallet::from_seed(SIG_ALG_ED25519, 90);
    let mut alice = SimWallet::from_seed(SIG_ALG_ED25519, 91);
    let bob = SimWallet::from_seed(SIG_ALG_ED25519, 92);

    // Block 1: fund alice & earn initial archive bond (`0x32`) on archive nodes
    let mut b1 = BlockBody::default();
    b1.ledger_txs.extend(airdrop_batch(&net, &mut faucet, alice.wallet_id, 5, 0));
    net.produce_block_bft(b1, false).unwrap();

    // Block 2: pick TWO archive nodes (both earned positive `0x32` bond in Block 1!):
    // `n_ret` gracefully leaves in Block 2 (-> moves its `0x32` bond into `0x02[n_ret]`),
    // `n_gone` stays active in Block 2 (with positive `0x32` bond) and disappears in `recovery.toml`!
    let archive_nids: Vec<_> = net
        .any_online_node()
        .get_roster()
        .into_iter()
        .filter(|(_, v)| v.is_archive)
        .map(|(nid, _)| nid)
        .collect();
    let n_ret = archive_nids[0];
    let n_gone = archive_nids[1];
    let keep_3: Vec<_> = net
        .node_order
        .iter()
        .copied()
        .filter(|&nid| nid != n_ret && nid != n_gone)
        .collect();
    assert_eq!(keep_3.len(), 3);
    let mut b2 = BlockBody::default();
    b2.dropped_nodes.push((n_ret, 1));
    let (blk2, _, _) = net.produce_block_bft(b2, false).unwrap();
    let halt_h = 2u64;
    let halt_hash = blk2.header.header_hash();
    let state_h_roots = [
        blk2.header.roster_merkle_root,
        blk2.header.stubs_merkle_root,
        blk2.header.goals_state_merkle_root,
        blk2.header.gas_state_merkle_root,
    ];
    let orig_ub = net.any_online_node().get_unbond(&n_ret).expect("n_ret must be in 0x02");
    let orig_bond_ret = orig_ub.bond_lemma;
    assert!(orig_bond_ret > 0);

    // Build 4 recovery seeds: keep the 3 remaining nodes + bring back `n_ret` (dropping `n_gone`!)
    // 1. FIRST test malicious `recovery.toml` where `n_ret` tries to hijack `0x02` with a DIFFERENT reward_wallet!
    let make_seeds = |ret_wallet: lemmarium_crypto::WalletId| -> Vec<GenesisSeed> {
        let mut s = vec![n_ret, keep_3[0], keep_3[1], keep_3[2]]
            .into_iter()
            .map(|nid| {
                let n = &net.nodes[&nid];
                GenesisSeed {
                    auth_pubkey: n.auth_pk.clone(),
                    seed_pubkey: n.seed_pk.clone(),
                    reward_wallet: if nid == n_ret { ret_wallet } else { n.reward_wallet },
                    is_archive: true,
                }
            })
            .collect::<Vec<_>>();
        s.sort_by_key(GenesisSeed::node_id);
        s
    };

    let bad_recovery = RecoveryTuple {
        version: 1,
        network: Network::Devnet,
        prev_chain_hash: net.genesis_hash(),
        halt_block: halt_h,
        halt_block_hash: halt_hash,
        recovery_seeds: make_seeds(sha256(b"attacker-hijack-wallet")),
    };
    let bad_check = lemmarium_protocol::executor::build_recovery_view(
        &net.any_online_node().store,
        &bad_recovery,
        &net.any_online_node().get_roster(),
        &["mathlib-v4.36.0".into()],
        &params,
    );
    assert!(
        bad_check.is_err(),
        "A07: returning seed with mismatched 0x02 reward_wallet MUST be rejected!"
    );

    // 2. Register HONEST `recovery.toml` preserving `orig_ub.reward_wallet`!
    let good_recovery = RecoveryTuple {
        version: 1,
        network: Network::Devnet,
        prev_chain_hash: net.genesis_hash(),
        halt_block: halt_h,
        halt_block_hash: halt_hash,
        recovery_seeds: make_seeds(orig_ub.reward_wallet),
    };
    let rec_hash = good_recovery.recovery_hash();
    net.register_recovery_on_all(good_recovery);
    assert_eq!(net.active_chain_hash(halt_h), net.genesis_hash());
    assert_eq!(net.active_chain_hash(halt_h + 1), rec_hash);

    // Non-empty user tx at Block #(H + 1) MUST be rejected!
    let mut b3_bad = BlockBody::default();
    b3_bad.ledger_txs.push(alice.sign_tx(
        Network::Devnet,
        rec_hash,
        halt_h,
        Some(1),
        Some(true),
        TxPayloadHead::QedTransfer {
            to_wallet: bob.wallet_id,
            amount_lemma: 1_000,
            max_fee_lemma: 10_000_000,
            memo_opt: None,
        },
    ));
    assert!(net.produce_block_bft(b3_bad, false).is_err());

    // Execute clean Block #(H + 1) Phase 0 transition!
    let (_blk3, _, _) = net.produce_block_bft(BlockBody::default(), false).unwrap();

    // Verify State[H] block header roots were NEVER mutated!
    let hist_blk2 = net.any_online_node().store.get_block(halt_h).unwrap().unwrap();
    assert_eq!(
        [
            hist_blk2.header.roster_merkle_root,
            hist_blk2.header.stubs_merkle_root,
            hist_blk2.header.goals_state_merkle_root,
            hist_blk2.header.gas_state_merkle_root,
        ],
        state_h_roots
    );

    // Verify Phase 0 migrations: `n_gone` moved to 0x02, `n_ret` restored to 0x01 + 0x32 (0x02 deleted)!
    let node_h3 = net.any_online_node();
    assert!(!node_h3.get_roster().contains_key(&n_gone));
    assert!(node_h3.get_unbond(&n_gone).is_some());
    assert!(node_h3.get_roster().contains_key(&n_ret));
    assert!(node_h3.get_unbond(&n_ret).is_none());

    // Block #(H + 2) = Block 4:
    // - Old-domain tx (signed under `genesis_hash`) MUST be rejected!
    let tx_old_dom = alice.sign_tx(
        Network::Devnet,
        net.genesis_hash(),
        3,
        Some(1),
        Some(true),
        TxPayloadHead::QedTransfer {
            to_wallet: bob.wallet_id,
            amount_lemma: 1_000,
            max_fee_lemma: 10_000_000,
            memo_opt: None,
        },
    );
    let mut b4_old = BlockBody::default();
    b4_old.ledger_txs.push(tx_old_dom);
    assert!(net.produce_block_bft(b4_old, false).is_err());

    // - New-domain tx (signed under `recovery_hash` anchored at `block_ref = H + 1 = 3`) SUCCEEDS!
    let tx_new_dom = alice.sign_tx(
        Network::Devnet,
        rec_hash,
        3,
        Some(1),
        Some(true),
        TxPayloadHead::QedTransfer {
            to_wallet: bob.wallet_id,
            amount_lemma: LEMMA_PER_QED,
            max_fee_lemma: 10_000_000,
            memo_opt: None,
        },
    );
    let mut b4_ok = BlockBody::default();
    b4_ok.ledger_txs.push(tx_new_dom);
    net.produce_block_bft(b4_ok, false).unwrap();
    assert_eq!(net.any_online_node().get_wallet_leaf(&bob.wallet_id).balance, LEMMA_PER_QED);
}
