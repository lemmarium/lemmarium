//! Cross-language conformance suite verifying ALL 6 formal Lean 4.36.0 vector files
//! under `lemmarium-specs/formal/vectors/*.json`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use lemmarium_crypto::AuthPubKey;
use lemmarium_protocol::consensus::{
    Phase2Event, Unbond0x02Leaf, UnbondBlockInput, UnbondCase0x24, UnbondState, VrfCandidate,
    consume_window64, double_sign_header_lt, dynamic_proposer_pause, production_bft_quorum,
    reconcile_phase6_bond, resolve_wallet_pubkey, select_archive_reward_recipients,
    select_vrf_top_k_str, WalLockState,
};
use lemmarium_protocol::economics::{
    bucket_mature_block, calc_channel_b_effective_load, calc_dismissed_challenge_split,
    calc_ema_epoch_end, calc_next_transfer_mult_bps, calc_required_challenge_bond,
    calc_required_commit_deposit, calc_slash_split, calc_transfer_fee_lemma, can_disburse_goal,
    distribute_divmod, instant_payout_threshold, route_node_reward,
};
use lemmarium_protocol::params::ProtocolParams;
use lemmarium_protocol::patch_dag::{PatchDag, PatchDagError, StubDagNode, StubStatus};
use lemmarium_protocol::settlement::{
    CandKey, CandidatePick, CompNode, SUB_ORDER_COMMIT, SUB_ORDER_DIRECT, cross_route_d09,
    cross_route_mode2, pick_winning_candidate, winning_layer_split,
};
use lemmarium_protocol::types::{TAG_TX_GOAL_DECOMPOSE, TAG_TX_PROOF_SUBMIT};
use lemmarium_protocol::LEMMA_PER_QED;
use serde_json::Value;

fn formal_vectors_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../lemmarium-specs/formal/vectors")
}

fn load_json(name: &str) -> Value {
    let p = formal_vectors_dir().join(name);
    let raw = std::fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("failed reading {}: {e}", p.display()));
    serde_json::from_str(&raw).expect("valid formal vector JSON")
}

#[test]
fn formal_1_pilot_1a_unbond_0x02_all_scenarios() {
    let data = load_json("pilot_1a_unbond_0x02.json");
    assert_eq!(data["schema_version"], "lemmarium-pilot-1a-unbond-0x02-v1");
    let scenarios = data["scenarios"].as_array().unwrap();
    assert!(!scenarios.is_empty());

    for sc in scenarios {
        let sc_id = sc["id"].as_str().unwrap();
        let init = &sc["initial_state"];
        let parse_leaf = |v: &Value| -> Option<Unbond0x02Leaf> {
            if v.is_null() {
                None
            } else {
                Some(Unbond0x02Leaf {
                    node_id: v["node_id"].as_str().unwrap().to_string(),
                    reward_wallet: v["reward_wallet"].as_str().unwrap().to_string(),
                    bond_lemma: v["bond_lemma"].as_u64().unwrap(),
                    unlock_block: v["unlock_block"].as_u64().unwrap(),
                })
            }
        };
        let status_code = |s: &str| -> u8 {
            match s {
                "PENDING_PANEL" => 1,
                "IN_REVIEW" => 2,
                "UPHELD_COMMITTEE_LIE" | "UPHELD_LIE" => 3,
                "UPHELD_KERNEL_OR_EXPORT_BUG" | "UPHELD_BUG" => 4,
                "DISMISSED" => 5,
                other => panic!("unknown case status {other}"),
            }
        };
        let parse_cases = |arr: &Value| -> Vec<UnbondCase0x24> {
            arr.as_array()
                .unwrap()
                .iter()
                .map(|c| UnbondCase0x24 {
                    case_id: c["case_id"].as_str().unwrap().to_string(),
                    status: status_code(c["status"].as_str().unwrap()),
                    at_risk_nodes: c["at_risk_nodes"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|x| x.as_str().unwrap().to_string())
                        .collect(),
                })
                .collect()
        };
        let parse_wallets = |obj: &Value| -> BTreeMap<String, u64> {
            obj.as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| (k.clone(), v.as_u64().unwrap()))
                .collect()
        };

        let mut state = UnbondState {
            tracked_node_id: init["tracked_node_id"].as_str().unwrap().to_string(),
            bond_0x02: parse_leaf(&init["bond_0x02"]),
            revoked_0x03: init["revoked_0x03"].as_bool().unwrap(),
            cases_0x24: parse_cases(&init["cases_0x24"]),
            wallets_0x31: parse_wallets(&init["wallets_0x31"]),
            burned_total: init["burned_total"].as_u64().unwrap(),
        };

        let blocks = sc["blocks"].as_array().unwrap();
        let expected_steps = sc["expected_steps"].as_array().unwrap();
        assert_eq!(blocks.len(), expected_steps.len());

        for (blk, exp) in blocks.iter().zip(expected_steps.iter()) {
            let phase2_events: Vec<Phase2Event> = blk["phase2_events"]
                .as_array()
                .unwrap()
                .iter()
                .map(|ev| match ev["type"].as_str().unwrap() {
                    "file_dispute" => Phase2Event::FileDispute {
                        case_id: ev["case_id"].as_str().unwrap().to_string(),
                        at_risk_nodes: ev["at_risk_nodes"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|x| x.as_str().unwrap().to_string())
                            .collect(),
                    },
                    "resolve_dispute" => Phase2Event::ResolveDispute {
                        case_id: ev["case_id"].as_str().unwrap().to_string(),
                        verdict_kind: status_code(ev["ruling"]["kind"].as_str().unwrap()),
                        payout_wallet: ev["ruling"]["payout_wallet"].as_str().map(str::to_string),
                        offending_nodes: ev["offending_nodes"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|x| x.as_str().unwrap().to_string())
                            .collect(),
                    },
                    "double_sign_slash" => Phase2Event::DoubleSignSlash {
                        target_node: ev["target_node"].as_str().unwrap().to_string(),
                        whistleblower_wallet: ev["whistleblower_wallet"]
                            .as_str()
                            .unwrap()
                            .to_string(),
                    },
                    other => panic!("unknown phase2 event {other}"),
                })
                .collect();

            let phase65_seat_cases: Vec<String> = blk["phase65_events"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|ev| {
                    if ev["type"].as_str() == Some("seat_panel") {
                        Some(ev["case_id"].as_str().unwrap().to_string())
                    } else {
                        None
                    }
                })
                .collect();

            let out = state.step_block(&UnbondBlockInput {
                height: blk["height"].as_u64().unwrap(),
                phase2_events,
                phase65_seat_cases,
            });

            assert_eq!(out.height, exp["height"].as_u64().unwrap(), "{sc_id}");
            assert_eq!(out.slashed_in_phase2, exp["slashed_in_phase2"].as_bool().unwrap(), "{sc_id}");
            assert_eq!(out.slashed_amount, exp["slashed_amount"].as_u64().unwrap(), "{sc_id}");
            assert_eq!(out.bond_after_phase2, parse_leaf(&exp["bond_after_phase2"]), "{sc_id}");
            assert_eq!(out.blocked_at_phase5, exp["blocked_at_phase5"].as_bool().unwrap(), "{sc_id}");
            assert_eq!(out.refund_amount, exp["refund_amount"].as_u64().unwrap(), "{sc_id}");
            assert_eq!(
                out.refund_recipient.as_deref(),
                exp["refund_recipient"].as_str(),
                "{sc_id}"
            );
            assert_eq!(out.bond_after_phase5, parse_leaf(&exp["bond_after_phase5"]), "{sc_id}");
            assert_eq!(out.cases_after_block, parse_cases(&exp["cases_after_block"]), "{sc_id}");
            assert_eq!(out.wallets_after, parse_wallets(&exp["wallets_after"]), "{sc_id}");
            assert_eq!(out.burned_after, exp["burned_after"].as_u64().unwrap(), "{sc_id}");
            assert_eq!(out.revoked_after, exp["revoked_after"].as_bool().unwrap(), "{sc_id}");
        }
    }
}

#[test]
fn formal_2_core_economics_parity() {
    let data = load_json("core_2_economics.json");
    assert_eq!(data["schema_version"], "lemmarium-formal-core-2-economics-v1");
    let params = ProtocolParams::mainnet_v1();

    for row in data["goal_commit_curve_a"].as_array().unwrap() {
        let esc = row["prev_escrow_lemma"].as_u64().unwrap();
        let ema = row["ema_base_rate"].as_u64().unwrap();
        let w = row["window_blocks"].as_u64().unwrap();
        let (ppm, floor_dep, req_dep) = calc_required_commit_deposit(esc, ema, w, &params).unwrap();
        assert_eq!(ppm, row["ppm"].as_u64().unwrap());
        assert_eq!(floor_dep, row["floor_lemma"].as_u64().unwrap());
        assert_eq!(req_dep, row["required_deposit_lemma"].as_u64().unwrap());
    }

    for row in data["challenge_bonds"].as_array().unwrap() {
        let cu = row["target_cu"].as_u64().unwrap() as u16;
        let ema = row["ema_base_rate"].as_u64().unwrap();
        let b = calc_required_challenge_bond(cu, ema, &params);
        assert_eq!(b, row["required_bond_lemma"].as_u64().unwrap());
        let (rev, burn) = calc_dismissed_challenge_split(b + 1);
        assert_eq!(rev, row["odd_bond_dismissed_reviewers"].as_u64().unwrap());
        assert_eq!(burn, row["odd_bond_dismissed_burned"].as_u64().unwrap());
    }

    let ema_v = &data["ema_epoch_end_vector"];
    let next_ema = calc_ema_epoch_end(
        ema_v["prev_ema"].as_u64().unwrap(),
        14_390_000_000u128 + 10_000_000u128,
        ema_v["blocks_per_epoch"].as_u64().unwrap(),
    )
    .unwrap();
    assert_eq!(next_ema, ema_v["next_ema"].as_u64().unwrap());

    let bg = &data["b_group_odd_proposer_route"];
    let (tb, tq) = route_node_reward(
        0,
        bg["amount"].as_u64().unwrap(),
        params.earned_bond_floor_lemma,
        params.earned_bond_ratio_bps,
    );
    assert_eq!(tb, bg["to_bond"].as_u64().unwrap());
    assert_eq!(tq, bg["to_queue"].as_u64().unwrap());
    assert_eq!(
        bucket_mature_block(1, params.blocks_per_epoch, params.reward_bucket_blocks),
        bg["mature_block"].as_u64().unwrap()
    );

    assert_eq!(distribute_divmod(100, 3), vec![34, 33, 33]);

    let chb = &data["channel_b_option_a_vectors"];
    assert_eq!(calc_next_transfer_mult_bps(10_000, 1024, 1024, 262_144), chb["ed25519_1024_bytes_256k_mult"].as_u64().unwrap() as u32);
    assert_eq!(calc_next_transfer_mult_bps(10_000, 1024, 1024, 2_097_152), chb["exact_2mib_mult"].as_u64().unwrap() as u32);
    assert_eq!(calc_next_transfer_mult_bps(10_000, 1, 1024, 2_097_153), chb["two_mib_plus_1b_mult"].as_u64().unwrap() as u32);
    assert_eq!(calc_channel_b_effective_load(1000, 3_880_000), chb["mldsa_first_spend_1000_u_eff"].as_u64().unwrap());
    let m1000 = calc_next_transfer_mult_bps(10_000, 1000, 1024, 3_880_000);
    assert_eq!(m1000, chb["mldsa_first_spend_1000_mult"].as_u64().unwrap() as u32);
    assert_eq!(calc_transfer_fee_lemma(params.transfer_base_fee_lemma, m1000), chb["mldsa_first_spend_1000_fee_lemma"].as_u64().unwrap());
    assert_eq!(calc_channel_b_effective_load(1000, 4_177_408), chb["full_4mib_block_content_u_eff"].as_u64().unwrap());
    assert_eq!(calc_next_transfer_mult_bps(10_000, 1000, 1024, 4_177_408), chb["full_4mib_block_content_mult"].as_u64().unwrap() as u32);
}

#[test]
fn formal_3_goal_settlement_parity() {
    let data = load_json("core_3_goal_settlement.json");
    assert_eq!(data["schema_version"], "lemmarium-formal-core-3-goal-settlement-v1");

    // 1. D09 over-100% vector
    let d09 = &data["d09_over_100pct_vector"];
    let (shares, rem) = cross_route_d09(d09["total_pool"].as_u64().unwrap(), &[7000, 6000]);
    assert_eq!(rem, d09["remaining"].as_u64().unwrap());
    assert_eq!(shares, vec![53_846_153_848, 46_153_846_155]);

    // 2. Mode-2 nested subtree cap vector (parent weight 5000, two grandchildren 9000 + 9000 -> capped 100%)
    let m2 = &data["mode2_nested_subtree_cap_vector"];
    let (dem, payouts, win_rem) = cross_route_mode2(
        m2["total_pool"].as_u64().unwrap(),
        &[CompNode {
            id: "Q1".to_string(),
            weight_bps: 5000,
            matched_whole: false,
            route_id: [0u8; 32],
            children: vec![
                CompNode {
                    id: "GC_1".to_string(),
                    weight_bps: 9000,
                    matched_whole: true,
                    route_id: [0u8; 32],
                    children: vec![],
                },
                CompNode {
                    id: "GC_2".to_string(),
                    weight_bps: 9000,
                    matched_whole: true,
                    route_id: [0u8; 32],
                    children: vec![],
                },
            ],
        }],
    );
    assert_eq!(dem, m2["eval_demand"].as_u64().unwrap() as u128);
    assert_eq!(win_rem, m2["remaining"].as_u64().unwrap());
    assert_eq!(payouts.get("GC_1").copied(), Some(25_000_000_000));
    assert_eq!(payouts.get("GC_2").copied(), Some(25_000_000_000));

    // 3. Winning route odd pool vector
    let wr = &data["winning_route_odd_pool_vector"];
    let ws = winning_layer_split(wr["total_pool"].as_u64().unwrap(), &[500, 4500, 5000]);
    assert_eq!(ws, vec![5_000_000_001, 45_000_000_000, 50_000_000_000]);

    // 4. C02-A priority vector (same-block direct beats later id & earlier commit blocks later direct)
    let c02 = &data["c02a_priority_vector"];
    let k_bob = CandKey {
        candidate_block: 10,
        sub_order: SUB_ORDER_DIRECT,
        sub_idx: 0,
        id_bytes: b"tx_bob".to_vec(),
    };
    let k_carol = CandKey {
        candidate_block: 10,
        sub_order: SUB_ORDER_DIRECT,
        sub_idx: 1,
        id_bytes: b"tx_carol".to_vec(),
    };
    assert_eq!(
        pick_winning_candidate(&[(k_carol.clone(), "tx_carol"), (k_bob.clone(), "tx_bob")], &[]),
        CandidatePick::Winner(c02["unblocked_winner_tie_id"].as_str().unwrap())
    );
    let earlier_commit = CandKey {
        candidate_block: 9,
        sub_order: SUB_ORDER_COMMIT,
        sub_idx: 0,
        id_bytes: b"commit_alice".to_vec(),
    };
    assert_eq!(
        pick_winning_candidate(&[(k_bob, "tx_bob")], &[earlier_commit]),
        CandidatePick::BlockedByEarlierUnrevealedCommit
    );

    // 5. F2 zero-weight no dust vector
    let f2 = &data["f2_zero_weight_no_dust_vector"];
    let f2s = winning_layer_split(f2["total_pool"].as_u64().unwrap(), &[0, 5000, 5000]);
    assert_eq!(f2s, vec![0, 3_000_000_001, 3_000_000_000]);
}

#[test]
fn formal_4_bond_seats_parity() {
    let data = load_json("core_4_bond_seats.json");
    assert_eq!(data["schema_version"], "lemmarium-formal-core-4-bond-seats-v1");

    // Dynamic proposer pause
    let dp = &data["dynamic_proposer_pause_vector"];
    let p_genesis = dynamic_proposer_pause(4, &["N0", "N1", "N2"], 1, 3, 3);
    assert!(p_genesis.is_empty());
    let p_big = dynamic_proposer_pause(8, &["N0", "N1", "N2"], 5, 7, 3);
    let exp_big: Vec<&str> = dp["big_8seat_paused"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(p_big, exp_big);

    // Phase 6c 4-seat guard
    let p6 = &data["phase6_bond_4seat_guard_vector"];
    let (r1, d1) = reconcile_phase6_bond(&["N1", "N2", "N3", "N4"], &["N1"], &[], 4);
    assert_eq!(r1, vec!["N1", "N2", "N3", "N4"]);
    assert_eq!(d1, vec!["N1"]);
    let (r2, d2) = reconcile_phase6_bond(&["N1", "N2", "N3", "N4"], &["N1", "N2"], &["N5"], 4);
    let exp_r2: Vec<&str> = p6["one_join_two_drops_final_roster"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(r2, exp_r2);
    assert_eq!(d2, vec!["N2"]);

    // rc10 dynamic payout gate
    let gate = &data["rc10_dynamic_payout_gate_vector"];
    assert_eq!(instant_payout_threshold(25 * LEMMA_PER_QED), gate["instant_threshold_at_25qed_bond"].as_u64().unwrap());
    assert_eq!(instant_payout_threshold(100 * LEMMA_PER_QED), gate["instant_threshold_at_100qed_bond"].as_u64().unwrap());
    assert_eq!(instant_payout_threshold(250 * LEMMA_PER_QED), gate["instant_threshold_at_250qed_bond"].as_u64().unwrap());
    assert_eq!(can_disburse_goal(24 * LEMMA_PER_QED, false, 0, 25 * LEMMA_PER_QED, 5), gate["small_24qed_at_25bond_no_da"].as_bool().unwrap());
    assert_eq!(can_disburse_goal(50 * LEMMA_PER_QED, false, 0, 25 * LEMMA_PER_QED, 5), gate["collusion_50qed_at_25bond_no_da_blocked"].as_bool().unwrap());
    assert_eq!(can_disburse_goal(50 * LEMMA_PER_QED, true, 0, 25 * LEMMA_PER_QED, 5), gate["collusion_50qed_at_25bond_da_0rev_unlocked"].as_bool().unwrap());
    assert_eq!(can_disburse_goal(10_000 * LEMMA_PER_QED, true, 4, 25 * LEMMA_PER_QED, 5), gate["flagship_10000qed_da_4rev_blocked"].as_bool().unwrap());
    assert_eq!(can_disburse_goal(10_000 * LEMMA_PER_QED, true, 5, 25 * LEMMA_PER_QED, 5), gate["flagship_10000qed_da_5rev_unlocked"].as_bool().unwrap());

    // Unified u64 64-slot sliding window
    let w64 = &data["rc9_unified_window64_vector"];
    let (mut base, mut bm) = consume_window64(0, 0, 64).unwrap();
    assert_eq!(base, w64["after_seq64_base"].as_u64().unwrap());
    assert_eq!(bm, w64["after_seq64_bitmap"].as_u64().unwrap());
    for s in 1..64u64 {
        (base, bm) = consume_window64(base, bm, s).unwrap();
    }
    (base, bm) = consume_window64(base, bm, 65).unwrap();
    assert_eq!(base, w64["after_full_collapse_plus_65_base"].as_u64().unwrap());
    assert_eq!(bm, w64["after_full_collapse_plus_65_bitmap"].as_u64().unwrap());

    // Option C archive DA sampling bounds & permutation invariance
    let pool20: Vec<[u8; 32]> = (1..=20u8)
        .map(|i| {
            let mut b = [0u8; 32];
            b[31] = i;
            b
        })
        .collect();
    assert!(select_archive_reward_recipients(&pool20, &[0u8; 32], 100, 0).is_err());
    assert!(select_archive_reward_recipients(&pool20, &[0u8; 32], 100, 1025).is_err());
    let mut rev_pool = pool20.clone();
    rev_pool.reverse();
    let s1 = select_archive_reward_recipients(&pool20, &[0xAAu8; 32], 200, 16).unwrap();
    let s2 = select_archive_reward_recipients(&rev_pool, &[0xAAu8; 32], 200, 16).unwrap();
    assert_eq!(s1.len(), 16);
    assert_eq!(s1, s2);
    let top1 = select_archive_reward_recipients(&pool20, &[0xAAu8; 32], 200, 1).unwrap();
    assert_eq!(top1[0], s1[0]);

    // VRF Top-K permutation invariance
    let cands: Vec<VrfCandidate<String>> = ["N1", "N2", "N3", "N4"]
        .iter()
        .map(|s| VrfCandidate {
            id: s.to_string(),
            tier_priority: 0,
            sub_tier: 0,
        })
        .collect();
    let mut cands_rev = cands.clone();
    cands_rev.reverse();
    let a = select_vrf_top_k_str(&cands, "LMR_SEL_WITNESS_V1", lemmarium_protocol::cbor::CborValue::uint(1), 4);
    let b = select_vrf_top_k_str(&cands_rev, "LMR_SEL_WITNESS_V1", lemmarium_protocol::cbor::CborValue::uint(1), 4);
    assert_eq!(a, b);
}

#[test]
fn formal_5_patch_dag_parity() {
    let data = load_json("core_5_patch_dag.json");
    assert_eq!(data["schema_version"], "lemmarium-formal-core-5-patch-dag-v1");
    let allowed: BTreeSet<u32> = [1, 2, 3].into_iter().collect();

    // Multi-source diamond: A=10 (revoked), B=20 (revoked), C=30 depends on [10, 20]
    let mut dag = PatchDag::<u32>::default();
    dag.insert_node(StubDagNode {
        id: 10,
        tx_kind: TAG_TX_PROOF_SUBMIT,
        used_dep_cids: vec![],
        direct_axioms: vec![1],
        orig_revoked: true,
        active_patch_opt: None,
    });
    dag.insert_node(StubDagNode {
        id: 20,
        tx_kind: TAG_TX_PROOF_SUBMIT,
        used_dep_cids: vec![],
        direct_axioms: vec![2],
        orig_revoked: true,
        active_patch_opt: None,
    });
    dag.insert_node(StubDagNode {
        id: 30,
        tx_kind: TAG_TX_PROOF_SUBMIT,
        used_dep_cids: vec![10, 20],
        direct_axioms: vec![3],
        orig_revoked: false,
        active_patch_opt: None,
    });
    dag.insert_node(StubDagNode {
        id: 40,
        tx_kind: TAG_TX_GOAL_DECOMPOSE,
        used_dep_cids: vec![10],
        direct_axioms: vec![1],
        orig_revoked: true,
        active_patch_opt: None,
    });
    dag.insert_node(StubDagNode {
        id: 50,
        tx_kind: TAG_TX_PROOF_SUBMIT,
        used_dep_cids: vec![],
        direct_axioms: vec![99], // forbidden non-standard axiom
        orig_revoked: false,
        active_patch_opt: None,
    });

    assert_eq!(dag.taint_reasons_sorted(&30), vec![10, 20]);
    assert_eq!(dag.eval_status(&30), Some(StubStatus::Tainted));

    // Rejection gates (cyclic, axiom laundering, 0x22 bridge)
    assert_eq!(
        dag.apply_patch_0x03(&10, 100, vec![30], vec![1], &allowed),
        Err(PatchDagError::PatchIntroducesCycle)
    );
    assert_eq!(
        dag.apply_patch_0x03(&10, 101, vec![50], vec![1], &allowed),
        Err(PatchDagError::AxiomLaunderingDetected)
    );
    assert_eq!(
        dag.apply_patch_0x03(&40, 102, vec![], vec![1], &allowed),
        Err(PatchDagError::TargetNotProofSubmit)
    );

    // Patch A(10) -> A becomes HEALED, C remains TAINTED with [20]
    dag.apply_patch_0x03(&10, 110, vec![], vec![1], &allowed).unwrap();
    assert_eq!(dag.eval_status(&10), Some(StubStatus::Healed));
    assert_eq!(dag.taint_reasons_sorted(&30), vec![20]);
    assert_eq!(dag.eval_status(&30), Some(StubStatus::Tainted));

    // Duplicate patch on already-healed A(10) rejected!
    assert_eq!(
        dag.apply_patch_0x03(&10, 111, vec![], vec![1], &allowed),
        Err(PatchDagError::TargetAlreadyHealthy)
    );

    // Patch B(20) -> C recovers to CONFIRMED with empty taint & transitive axioms [1,2,3]
    dag.apply_patch_0x03(&20, 120, vec![], vec![2], &allowed).unwrap();
    assert_eq!(dag.taint_reasons_sorted(&30), Vec::<u32>::new());
    assert_eq!(dag.eval_status(&30), Some(StubStatus::Confirmed));
    assert_eq!(dag.transitive_axioms_sorted(&30), vec![1, 2, 3]);

    // Stale vs active patch revocation
    // First revoke active patch 110 -> A reverts to REVOKED_UNSOUND, C re-tainted with [10]
    dag.revoke_stub(&110);
    assert_eq!(dag.eval_status(&10), Some(StubStatus::RevokedUnsound));
    assert_eq!(dag.taint_reasons_sorted(&30), vec![10]);

    // Apply newer patch 112 -> A is HEALED; revoking stale 110 again keeps A HEALED!
    dag.apply_patch_0x03(&10, 112, vec![], vec![1], &allowed).unwrap();
    assert_eq!(dag.eval_status(&10), Some(StubStatus::Healed));
    dag.revoke_stub(&110);
    assert_eq!(dag.eval_status(&10), Some(StubStatus::Healed));
}

#[test]
fn formal_6_bft_safety_parity() {
    let data = load_json("core_6_bft_safety.json");
    assert_eq!(data["schema_version"], "lemmarium-formal-core-6-bft-safety-v1");

    // Quorum tiers
    let qt = &data["quorum_tiers_vector"];
    assert_eq!(production_bft_quorum(4), Some(qt["w4_quorum"].as_u64().unwrap() as usize));
    assert_eq!(production_bft_quorum(5), Some(qt["w5_quorum"].as_u64().unwrap() as usize));
    assert_eq!(production_bft_quorum(7), Some(qt["w7_quorum"].as_u64().unwrap() as usize));
    assert_eq!(production_bft_quorum(10), Some(qt["w10_quorum"].as_u64().unwrap() as usize));
    assert_eq!(production_bft_quorum(3), None);

    // Odd double-sign slash split
    let acc = &data["accountable_0x66_extraction_vector"];
    let (bounty, burn) = calc_slash_split(25 * LEMMA_PER_QED + 1);
    assert_eq!(bounty, acc["odd_slash_25qed_plus1_bounty"].as_u64().unwrap());
    assert_eq!(burn, acc["odd_slash_25qed_plus1_burned"].as_u64().unwrap());

    // WAL lock discipline
    let mut wal = WalLockState::default();
    let h100 = [0x10u8; 32];
    let h200 = [0x20u8; 32];
    wal.lock_and_precommit(0, h100).unwrap();
    assert!(wal.try_timeout_precommit_nil(0).is_err());
    assert!(!wal.can_prevote(&h200, None));
    assert!(wal.can_prevote(&h200, Some(1)));

    // rc11 pubkey cache immutability & anti-spoof
    let pk_mldsa = AuthPubKey::new(2, vec![0x42u8; 1312]).unwrap();
    let wid = pk_mldsa.derive_wallet_id();
    assert!(resolve_wallet_pubkey(&wid, None, None).is_err());
    assert_eq!(resolve_wallet_pubkey(&wid, Some(&pk_mldsa), None).unwrap(), pk_mldsa);
    let pk_ed_spoof = AuthPubKey::new(1, vec![0x42u8; 32]).unwrap();
    assert!(resolve_wallet_pubkey(&wid, Some(&pk_mldsa), Some(&pk_ed_spoof)).is_err());

    // 0x66 canonical CBOR ordering
    let ds = &data["double_sign_cbor_order_vector"];
    let z0 = [0u8; 32];
    let mut z1 = [0u8; 32];
    z1[31] = 1;
    assert_eq!(double_sign_header_lt(&Some(z0), &None), ds["some_lt_none"].as_bool().unwrap());
    assert_eq!(double_sign_header_lt(&None, &Some(z0)), ds["none_lt_some"].as_bool().unwrap());
    assert_eq!(double_sign_header_lt(&Some(z0), &Some(z1)), ds["some0_lt_some1"].as_bool().unwrap());
    assert_eq!(double_sign_header_lt(&Some(z1), &Some(z1)), ds["some1_lt_some1"].as_bool().unwrap());
    assert_eq!(double_sign_header_lt(&None, &None), ds["none_lt_none"].as_bool().unwrap());
}
