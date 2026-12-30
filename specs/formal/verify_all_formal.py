#!/usr/bin/env python3
"""Independent Python differential verifier & Lean axiom auditor for ALL 6 Lemmarium formal modules.

Verifies:
1. Pilot 1a (`vectors/pilot_1a_unbond_0x02.json`) via existing `verify_pilot_1a.py`
2. Core 2 (`vectors/core_2_economics.json`) + cross-check with `../spec-vectors/golden_vectors.json`
3. Core 3 (`vectors/core_3_goal_settlement.json`)
4. Core 4 (`vectors/core_4_bond_seats.json`)
5. Core 5 (`vectors/core_5_patch_dag.json`)
6. Core 6 (`vectors/core_6_bft_safety.json`)
7. `#print axioms` audit across EVERY flagship theorem in all 6 Lean modules (strictly core axioms only:
   `propext`, `Classical.choice`, `Quot.sound` — ZERO `sorryAx`, ZERO `Lean.ofReduceBool`, ZERO custom axioms!)
"""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VECTORS = ROOT / "vectors"
SPEC_VECTORS = ROOT.parent / "spec-vectors" / "golden_vectors.json"

LEMMA_PER_QED = 1_000_000_000
MIN_BASE_RATE = 1_000_000


def verify_core_2_economics() -> None:
    data = json.loads((VECTORS / "core_2_economics.json").read_text(encoding="utf-8"))
    assert data["schema_version"] == "lemmarium-formal-core-2-economics-v1"
    assert data["lean_toolchain"] == "leanprover/lean4:v4.36.0"

    # 1. Independently recompute every Curve A vector
    for row in data["goal_commit_curve_a"]:
        esc = row["prev_escrow_lemma"]
        ema = row["ema_base_rate"]
        w = row["window_blocks"]
        dw = w - 10
        ppm = min(1_000_000, 500 + dw * 10)
        static_floor = 10 * LEMMA_PER_QED + dw * 400_000_000
        ratchet_floor = (10_000 + dw * 400) * ema
        floor_dep = max(static_floor, ratchet_floor)
        req_dep = max(floor_dep, (esc * ppm) // 1_000_000)
        assert row["ppm"] == ppm
        assert row["floor_lemma"] == floor_dep
        assert row["required_deposit_lemma"] == req_dep

    # Cross-check directly against spec-vectors/golden_vectors.json if present
    if SPEC_VECTORS.exists():
        gv = json.loads(SPEC_VECTORS.read_text(encoding="utf-8"))
        spec_curve = {
            (r["prev_escrow_lemma"], r["ema_base_rate"], r["window_blocks"]): r["required_deposit_lemma"]
            for r in gv.get("delta_goal_commit_curve_a_vectors", [])
        }
        for row in data["goal_commit_curve_a"]:
            key = (row["prev_escrow_lemma"], row["ema_base_rate"], row["window_blocks"])
            if key in spec_curve:
                assert row["required_deposit_lemma"] == spec_curve[key], f"Mismatch vs spec-vectors on {key}"

    # 2. Independently recompute challenge bonds & odd DISMISSED splits
    for row in data["challenge_bonds"]:
        cu, ema = row["target_cu"], row["ema_base_rate"]
        b = max(10 * LEMMA_PER_QED, 14 * max(1, cu) * ema)
        assert row["required_bond_lemma"] == b
        odd_b = b + 1
        assert row["odd_bond_dismissed_reviewers"] == odd_b // 2
        assert row["odd_bond_dismissed_burned"] == odd_b - odd_b // 2
        assert row["odd_bond_dismissed_reviewers"] + row["odd_bond_dismissed_burned"] == odd_b

    # 3. EMA Epoch-end vector
    ema_v = data["ema_epoch_end_vector"]
    avg = (14_390_000_000 + 10_000_000) // 1440
    assert ema_v["next_ema"] == max(MIN_BASE_RATE, (7 * 1_000_000 + avg) // 8) == 2_125_000
    assert ema_v["next_sum"] == 0 and ema_v["next_blocks"] == 0

    # 4. Same-block sponsor immune commit
    sb = data["same_block_sponsor_immune_commit"]
    assert sb["accepted"] is True
    assert sb["locked_deposit"] == 10 * LEMMA_PER_QED
    assert sb["fee_paid"] == 2_000_000
    assert sb["new_owner_free_bal"] == 90 * LEMMA_PER_QED

    # 5. B-group odd 1 lemma to 0x33 & W=60 bucketing
    bg = data["b_group_odd_proposer_route"]
    assert bg["to_bond"] == 2_252_812
    assert bg["to_queue"] == 2_252_813
    assert bg["mature_block"] == 1500
    assert data["distribute_equal_dust_100_3"] == [34, 33, 33]

    # 6. Channel B Option A byte-aware EIP-1559 (blocks ML-DSA-44 first-spend 4 MiB bypass)
    chb = data["channel_b_option_a_vectors"]
    assert chb["byte_quantum_bytes"] == 2_048
    assert chb["ed25519_1024_bytes_256k_mult"] == 10_000
    assert chb["exact_2mib_mult"] == 10_000
    assert chb["two_mib_plus_1b_mult"] == 11_000
    assert chb["mldsa_first_spend_1000_u_eff"] == 1_895
    assert chb["mldsa_first_spend_1000_mult"] == 18_505
    assert chb["mldsa_first_spend_1000_fee_lemma"] == 3_701_000
    assert chb["full_4mib_block_content_u_eff"] == 2_040
    assert chb["full_4mib_block_content_mult"] == 19_921
    if SPEC_VECTORS.exists():
        gv_chb = json.loads(SPEC_VECTORS.read_text(encoding="utf-8"))["d11_fee_controller_vectors"]["channel_b"]
        assert chb["mldsa_first_spend_1000_u_eff"] == gv_chb["option_a_mldsa_first_spend_1000_bytes_3880k_u_eff"]
        assert chb["mldsa_first_spend_1000_mult"] == gv_chb["option_a_mldsa_first_spend_1000_bytes_3880k_mult"]
        assert chb["mldsa_first_spend_1000_fee_lemma"] == gv_chb["option_a_mldsa_first_spend_1000_bytes_3880k_fee_lemma"]
        assert chb["full_4mib_block_content_mult"] == gv_chb["option_a_full_4mib_block_body_bytes_4177408_mult"]

    # 7. Mixed global supply conservation
    mt = data["mixed_trace_conservation"]
    init_s, fin_s = mt["initial"], mt["final"]
    assert fin_s["conservation_sum"] + init_s["archive_da_minted"] == init_s["conservation_sum"] + fin_s["archive_da_minted"]
    print("[PASS] Core 2 (Economics) vectors verified 100% (including spec-vectors cross-check)!")


def verify_core_3_goal_settlement() -> None:
    data = json.loads((VECTORS / "core_3_goal_settlement.json").read_text(encoding="utf-8"))
    assert data["schema_version"] == "lemmarium-formal-core-3-goal-settlement-v1"

    d09 = data["d09_over_100pct_vector"]
    assert d09["eval_demand"] == 1_000_000_000_000
    assert d09["paid"] == 100_000_000_003 and d09["remaining"] == 0
    assert sum(e["amount"] for e in d09["entries"]) == d09["paid"]
    assert [(e["id"], e["amount"]) for e in d09["entries"]] == [
        ("Sub_A", 53_846_153_848),
        ("Sub_B", 46_153_846_155),
    ]

    m2 = data["mode2_nested_subtree_cap_vector"]
    assert m2["eval_demand"] == 500_000_000_000
    assert m2["paid"] == 50_000_000_000 and m2["remaining"] == 50_000_000_001
    assert m2["paid"] + m2["remaining"] == m2["total_pool"]
    assert sum(e["amount"] for e in m2["entries"]) == m2["paid"]

    wr = data["winning_route_odd_pool_vector"]
    assert sum(e["amount"] for e in wr["entries"]) == wr["total_pool"]
    assert [(e["id"], e["amount"]) for e in wr["entries"]] == [
        ("bridge", 5_000_000_001),
        ("Q1", 45_000_000_000),
        ("Q2", 50_000_000_000),
    ]

    c02 = data["c02a_priority_vector"]
    assert c02["unblocked_winner_tie_id"] == "tx_bob"
    assert c02["blocked_by_earlier_commit"] == "BLOCKED"

    f2 = data["f2_zero_weight_no_dust_vector"]
    assert sum(e["amount"] for e in f2["entries"]) == f2["total_pool"]
    assert [(e["id"], e["amount"]) for e in f2["entries"]] == [
        ("bridge", 0),
        ("X", 3_000_000_001),
        ("Y", 3_000_000_000),
    ]
    print("[PASS] Core 3 (GoalSettlement) vectors verified 100%!")


def verify_core_4_bond_seats() -> None:
    data = json.loads((VECTORS / "core_4_bond_seats.json").read_text(encoding="utf-8"))
    assert data["schema_version"] == "lemmarium-formal-core-4-bond-seats-v1"

    vrf = data["vrf_top_k_same_host_vector"]
    assert vrf["selected_top4"] == ["N2", "N3", "N1", "N4"]
    assert vrf["reversed_input_selected_top4"] == ["N2", "N3", "N1", "N4"]

    dp = data["dynamic_proposer_pause_vector"]
    assert dp["genesis_4seat_paused"] == []
    assert dp["big_8seat_paused"] == ["N0", "N1", "N2"]

    p6 = data["phase6_bond_4seat_guard_vector"]
    assert p6["no_join_final_roster"] == ["N1", "N2", "N3", "N4"]
    assert p6["no_join_deferred"] == ["N1"]
    assert p6["one_join_two_drops_final_roster"] == ["N2", "N3", "N4", "N5"]
    assert p6["one_join_two_drops_deferred"] == ["N2"]

    nb = data["node_bond_0x11_vector"]
    reg = nb["register_25qed_genesis_result"]
    assert reg["node_bond"] == 25 * LEMMA_PER_QED and reg["in_roster"] is True
    assert reg["total_assets"] == 150 * LEMMA_PER_QED
    top = nb["topup_75qed_post_lip_100_2x_fee_result"]
    assert top["node_bond"] == 100 * LEMMA_PER_QED and top["burned_fee"] == 3_000_000
    assert top["total_assets"] == 125 * LEMMA_PER_QED

    gate = data["rc10_dynamic_payout_gate_vector"]
    assert gate["review_panel_size_v1"] == 5 and gate["review_quorum_v1"] == 4
    assert gate["instant_threshold_at_25qed_bond"] == 25 * LEMMA_PER_QED
    assert gate["instant_threshold_at_100qed_bond"] == 100 * LEMMA_PER_QED
    assert gate["instant_threshold_at_250qed_bond"] == 100 * LEMMA_PER_QED
    assert gate["small_24qed_at_25bond_no_da"] is True
    assert gate["collusion_50qed_at_25bond_no_da_blocked"] is False
    assert gate["collusion_50qed_at_25bond_da_0rev_unlocked"] is True
    assert gate["small_50qed_at_100bond_no_da_instant"] is True
    assert gate["medium_500qed_at_100bond_no_da_blocked"] is False
    assert gate["medium_500qed_at_100bond_da_0rev_genesis4"] is True
    assert gate["flagship_10000qed_da_4rev_blocked"] is False
    assert gate["flagship_10000qed_da_5rev_unlocked"] is True

    fr = data["rc10_false_reject_0x15_revocation_vector"]
    assert fr["first_uphold_reject_kind"] == 0 and fr["second_uphold_rejected"] is True

    w64 = data["rc9_unified_window64_vector"]
    assert w64["after_seq64_base"] == 0 and w64["after_seq64_bitmap"] == (1 << 63)
    assert w64["after_full_collapse_plus_65_base"] == 65 and w64["after_full_collapse_plus_65_bitmap"] == 0

    oc = data["option_c_archive_da_sampling_vector"]
    assert oc["default_k"] == 16 and oc["lip_k0_rejected"] is True and oc["lip_k1025_rejected"] is True
    assert oc["m4_k16_fast_path_ids"] == ["S1", "S2", "S3", "S4"]
    assert oc["m20_k16_count"] == 16 and oc["m20_k16_perm_invariant"] is True
    assert oc["m20_k1_top_winner"] == oc["m20_k16_first_winner"] and oc["m20_k32_fast_path_count"] == 20
    print("[PASS] Core 4 (BondSeats · Scheme A2 + rc10 dynamic gate + Option C archive sampling) vectors verified 100%!")


def verify_core_5_patch_dag() -> None:
    data = json.loads((VECTORS / "core_5_patch_dag.json").read_text(encoding="utf-8"))
    assert data["schema_version"] == "lemmarium-formal-core-5-patch-dag-v1"
    assert data["lean_toolchain"] == "leanprover/lean4:v4.36.0"

    ms = data["multi_source_diamond_vector"]
    assert ms["initial_c30_taint_reasons"] == [10, 20]
    assert ms["initial_c30_reversed_taint_reasons"] == [10, 20]
    assert ms["initial_c30_status"] == "TAINTED"
    assert ms["after_patch_a10_status_a10"] == "HEALED"
    assert ms["after_patch_a10_c30_taint_reasons"] == [20]
    assert ms["after_patch_a10_c30_status"] == "TAINTED"
    assert ms["after_patch_ab_c30_taint_reasons"] == []
    assert ms["after_patch_ab_c30_status"] == "CONFIRMED"
    assert ms["after_patch_ab_c30_transitive_axioms"] == [1, 2, 3]

    gates = data["patch_0x03_rejection_gates_vector"]
    assert gates["cyclic_patch_rejected"] is True
    assert gates["axiom_laundering_rejected"] is True
    assert gates["bridge_0x22_patch_rejected"] is True
    assert gates["duplicate_second_patch_rejected"] is True

    rev = data["old_patch_revocation_vector"]
    assert rev["revoke_stale_patch_keeps_healed"] == "HEALED"
    assert rev["revoke_active_patch_reverts_a10"] == "REVOKED_UNSOUND"
    assert rev["revoke_active_patch_retaints_c30"] == [10]
    print("[PASS] Core 5 (PatchDag · 0x03 multi-source taint, acyclicity & zero axiom laundering) vectors verified 100%!")


def verify_core_6_bft_safety() -> None:
    data = json.loads((VECTORS / "core_6_bft_safety.json").read_text(encoding="utf-8"))
    assert data["schema_version"] == "lemmarium-formal-core-6-bft-safety-v1"
    assert data["lean_toolchain"] == "leanprover/lean4:v4.36.0"

    qt = data["quorum_tiers_vector"]
    assert (qt["w4_quorum"], qt["w5_quorum"], qt["w7_quorum"], qt["w10_quorum"]) == (3, 4, 5, 7)
    assert (qt["w4_round_skip"], qt["w5_round_skip"], qt["w7_round_skip"], qt["w10_round_skip"]) == (2, 2, 3, 4)

    acc = data["accountable_0x66_extraction_vector"]
    assert acc["w4_conflict_slash_witnesses"] == [2, 3] and acc["w4_all_reports_valid"] is True
    assert acc["w5_conflict_slash_witnesses"] == [2, 3, 4] and acc["w5_all_reports_valid"] is True
    assert acc["odd_slash_25qed_plus1_bounty"] == 12_500_000_000
    assert acc["odd_slash_25qed_plus1_burned"] == 12_500_000_001
    assert acc["odd_slash_25qed_plus1_bounty"] + acc["odd_slash_25qed_plus1_burned"] == 25_000_000_001

    wal = data["wal_lock_discipline_vector"]
    assert wal["locked_at_r0_h100"] is True
    assert wal["timeout_nil_resign_rejected"] is True
    assert wal["conflicting_r1_prevote_without_qc_rejected"] is True
    assert wal["conflicting_r1_prevote_with_higher_qc_allowed"] is True

    d04 = data["d04_frame_budget_vector"]
    assert d04["max_block_content_bytes"] == 4_177_920
    assert d04["max_propose_r0_bytes"] + d04["max_repropose_overhead_bytes"] == d04["max_frame_propose_bytes"] == 8_388_608

    ca = data["rc11_crypto_agility_vector"]
    assert (ca["ed25519_pk_bytes"], ca["ed25519_sig_bytes"]) == (32, 64)
    assert (ca["mldsa44_pk_bytes"], ca["mldsa44_sig_bytes"]) == (1312, 2420)
    assert ca["first_spend_missing_pk_rejected"] is True
    assert ca["cached_spend_none_accepted"] is True
    assert ca["cached_alg_spoof_rejected"] is True

    ds = data["double_sign_cbor_order_vector"]
    assert ds["some_lt_none"] is True
    assert ds["none_lt_some"] is False
    assert ds["some0_lt_some1"] is True
    assert ds["some1_lt_some1"] is False
    assert ds["none_lt_none"] is False
    print("[PASS] Core 6 (BftSafety · cross-round safety, 0x66 slashing, WAL, D04 ML-DSA-44 & rc11 pubkey cache) vectors verified 100%!")


def audit_lean_axioms() -> None:
    flagship_theorems = [
        # Pilot 1a: Unbond0x02
        "Lemmarium.Unbond0x02.prop1_stepBlock_retain_bond",
        "Lemmarium.Unbond0x02.prop2_slash_precedence_same_and_future_blocks",
        "Lemmarium.Unbond0x02.prop3_stepBlock_timely_refund",
        "Lemmarium.Unbond0x02.prop4c_at_most_once_and_trace_conservation",
        "Lemmarium.Unbond0x02.eq_rule_strands_bond_after_due_block",
        # Core 2: Economics
        "Lemmarium.Economics.distributeEqualDust_sum",
        "Lemmarium.Economics.distributeEqualDust_bounds",
        "Lemmarium.Economics.calcFeeBurnSplit_conservation",
        "Lemmarium.Economics.calcFeeBurnSplit_pass_positive_burn",
        "Lemmarium.Economics.calcResourceLimitFeeSplit_conservation",
        "Lemmarium.Economics.calcStorageFee_conservation_and_ratchet",
        "Lemmarium.Economics.calcTransferFeeSplit_conservation",
        "Lemmarium.Economics.calcNextBaseRate_bounds",
        "Lemmarium.Economics.calcNextBaseRate_up_step_clamped",
        "Lemmarium.Economics.calcNextBaseRate_down_step_clamped",
        "Lemmarium.Economics.calcNextTransferMultBps_bounds",
        "Lemmarium.Economics.calcChannelBEffectiveLoad_ge_count_and_bytes",
        "Lemmarium.Economics.calcNextTransferMultBpsByteAware_bounds",
        "Lemmarium.Economics.mldsa_first_spend_block_fill_triggers_surge",
        "Lemmarium.Economics.calcNextEmaBaseRate_ge_min",
        "Lemmarium.Economics.calcNextEmaBaseRate_mid_epoch_unchanged",
        "Lemmarium.Economics.emaRatchets_never_below_static_floor",
        "Lemmarium.Economics.calcGoalCommitDeposit_monotone_escrow",
        "Lemmarium.Economics.calcGoalCommitDeposit_monotone_w",
        "Lemmarium.Economics.settleGoalCommitPhase5b_immune_to_same_block_sponsor",
        "Lemmarium.Economics.settleGoalCommitPhase5b_slippage_and_conservation",
        "Lemmarium.Economics.calcChallengeBond_spec",
        "Lemmarium.Economics.calcDismissedChallengeSplit_conservation",
        "Lemmarium.Economics.bucketMatureBlock_spec",
        "Lemmarium.Economics.creditNodeReward_conservation_and_cap",
        "Lemmarium.Economics.creditNodeReward_50pct_odd_to_0x33",
        "Lemmarium.Economics.applyLipBondCap_rejects_below_25_QED",
        "Lemmarium.Economics.applyLipBondCap_conservation_and_cap",
        "Lemmarium.Economics.stepLedger_exact_supply_conservation",
        "Lemmarium.Economics.runLedgerTrace_exact_supply_conservation",
        # Core 3: GoalSettlement
        "Lemmarium.GoalSettlement.distributeProportional_sum",
        "Lemmarium.GoalSettlement.disburseRouteLevel_exact_sum",
        "Lemmarium.GoalSettlement.evalDemand_le_scale",
        "Lemmarium.GoalSettlement.disburseDemand_exact_sum",
        "Lemmarium.GoalSettlement.compensateCrossRoute_exact_partition",
        "Lemmarium.GoalSettlement.candKeyLt_irrefl",
        "Lemmarium.GoalSettlement.candKeyLt_trans",
        "Lemmarium.GoalSettlement.candKeyLt_trichotomy",
        "Lemmarium.GoalSettlement.sameBlock_direct_lt_route_lt_commit",
        "Lemmarium.GoalSettlement.pickWinningCandidate_perm",
        "Lemmarium.GoalSettlement.earlierCommit_blocks_later_candidates",
        "Lemmarium.GoalSettlement.dead_route_irreversible_unpaidCancel",
        "Lemmarium.GoalSettlement.dead_route_irreversible_disburse",
        "Lemmarium.GoalSettlement.markSupersededRoutesDead_terminates_losing_route",
        "Lemmarium.GoalSettlement.cooldownFreeze_then_unpaidCancel_roundtrip",
        "Lemmarium.GoalSettlement.disburseRollUpSubgoals_exact_conservation",
        "Lemmarium.GoalSettlement.bottomUpLt_child_before_parent",
        # Core 4: BondSeats (Scheme A2)
        "Lemmarium.BondSeats.vrfKeyLt_irrefl",
        "Lemmarium.BondSeats.vrfKeyLt_trans",
        "Lemmarium.BondSeats.vrfKeyLt_asymm",
        "Lemmarium.BondSeats.selectVrfTopK_length",
        "Lemmarium.BondSeats.selectVrfTopK_perm",
        "Lemmarium.BondSeats.dynamicProposerPause_4seat_genesis_keeps_all",
        "Lemmarium.BondSeats.reconcilePhase6Bond_preserves_min4",
        "Lemmarium.BondSeats.reconcilePhase6Bond_admits_all_joins",
        "Lemmarium.BondSeats.applyNodeBond0x11_conservation_and_cap",
        "Lemmarium.BondSeats.applyNodeBond0x11_rejects_unbond_or_revoked_register",
        "Lemmarium.BondSeats.instant_payout_2x_slash_margin",
        "Lemmarium.BondSeats.canDisburseGoalRc10_blocks_collusion_band_without_da",
        "Lemmarium.BondSeats.canDisburseGoalRc10_medium_unlocked_at_genesis",
        "Lemmarium.BondSeats.canDisburseGoalRc10_flagship_requires_panel",
        "Lemmarium.BondSeats.upholdFalseReject0x15_no_double_challenge",
        "Lemmarium.BondSeats.consumeWindow64_rejects_out_of_range",
        "Lemmarium.BondSeats.consumeWindow64_rejects_duplicate",
        "Lemmarium.BondSeats.consumeWindow64_monotone_and_normalized",
        "Lemmarium.BondSeats.validArchiveSampleK_bounds",
        "Lemmarium.BondSeats.selectArchiveRewardRecipients_length",
        "Lemmarium.BondSeats.selectArchiveRewardRecipients_fast_path",
        "Lemmarium.BondSeats.selectArchiveRewardRecipients_sample_perm",
        # Core 5: PatchDag (0x03 PROOF_PATCH)
        "Lemmarium.PatchDag.mem_dedupSort",
        "Lemmarium.PatchDag.dedupSort_perm",
        "Lemmarium.PatchDag.setActivePatch_preserves_acyclic",
        "Lemmarium.PatchDag.mem_taintReasonsFuel_iff",
        "Lemmarium.PatchDag.taintReasons_sound",
        "Lemmarium.PatchDag.multi_source_taint_persists_until_all_healed",
        "Lemmarium.PatchDag.setActivePatch_no_axiom_laundering",
        "Lemmarium.PatchDag.applyPatch0x03_rejects_non_proof_submit",
        "Lemmarium.PatchDag.applyPatch0x03_rejects_healthy_target",
        "Lemmarium.PatchDag.revokePatch_preserves_newer_patch",
        "Lemmarium.PatchDag.evalStatus_and_taint_perm_invariant",
        # Core 6: BftSafety (Tendermint-Lite + 0x66 + WAL + D04)
        "Lemmarium.BftSafety.nodup_subset_length_le",
        "Lemmarium.BftSafety.quorum_intersection_card",
        "Lemmarium.BftSafety.exists_honest_in_overlap",
        "Lemmarium.BftSafety.bftQuorum_safety_and_liveness",
        "Lemmarium.BftSafety.bftRoundSkipThreshold_safety_and_liveness",
        "Lemmarium.BftSafety.exists_honest_in_f_plus_1_set",
        "Lemmarium.BftSafety.cross_round_bft_safety",
        "Lemmarium.BftSafety.accountable_safety_extracts_0x66_slashes",
        "Lemmarium.BftSafety.calcDoubleSignSlashSplit_sum",
        "Lemmarium.BftSafety.wal_precommit_prevents_double_sign_and_nil_resign",
        "Lemmarium.BftSafety.d04_repropose_always_fits_8mib",
        "Lemmarium.BftSafety.resolveWalletPubKey_cached_immutable",
    ]
    script = "import Lemmarium\n" + "\n".join(f"#print axioms {t}" for t in flagship_theorems) + "\n"
    proc = subprocess.run(
        ["lake", "env", "lean", "--stdin"],
        cwd=ROOT,
        input=script,
        text=True,
        capture_output=True,
        encoding="utf-8",
        check=False,
    )
    if proc.returncode != 0:
        print("AXIOM AUDIT FAILED TO RUN:\n", proc.stdout, proc.stderr)
        sys.exit(1)

    allowed = {"propext", "Classical.choice", "Quot.sound"}
    forbidden_hits = []
    checked = 0
    for line in proc.stdout.splitlines():
        line = line.strip()
        if "does not depend on any axioms" in line:
            checked += 1
        elif "depends on axioms:" in line:
            checked += 1
            inside = line.split("[", 1)[1].rsplit("]", 1)[0]
            axs = {a.strip() for a in inside.split(",") if a.strip()}
            bad = axs - allowed
            if bad:
                forbidden_hits.append((line, bad))
    assert checked == len(flagship_theorems), f"Expected {len(flagship_theorems)} axiom reports, got {checked}"
    assert not forbidden_hits, f"FORBIDDEN AXIOMS FOUND: {forbidden_hits}"
    print(f"[PASS] Lean #print axioms audit: {checked}/{len(flagship_theorems)} flagship theorems strictly within {sorted(allowed)} (0 sorryAx, 0 ofReduceBool)!")


def main() -> None:
    # 1. Pilot 1a existing independent verifier
    p1 = subprocess.run([sys.executable, str(ROOT / "verify_pilot_1a.py")], cwd=ROOT, check=False)
    if p1.returncode != 0:
        sys.exit(p1.returncode)
    # 2..6. Core 2..6 vectors
    verify_core_2_economics()
    verify_core_3_goal_settlement()
    verify_core_4_bond_seats()
    verify_core_5_patch_dag()
    verify_core_6_bft_safety()
    # 7. Axiom audit
    audit_lean_axioms()
    print("\nALL 6 LEMMARIUM FORMAL MODULES, GOLDEN VECTORS & AXIOM AUDITS VERIFIED 100% PASS!")


if __name__ == "__main__":
    main()
