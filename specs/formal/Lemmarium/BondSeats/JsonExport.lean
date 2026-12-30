import Lemmarium.BondSeats.Scenarios

/-!
# Lemmarium Core Module 4 · `BondSeats`（方案 A2）跨语言黄金向量 JSON 导出器
-/

namespace Lemmarium.BondSeats.JsonExport

open Lemmarium.BondSeats
open Lemmarium.BondSeats.Scenarios

private def jStr (s : String) : String := "\"" ++ s ++ "\""
private def jNat (n : Nat) : String := toString n
private def jBool (b : Bool) : String := if b then "true" else "false"
private def jArr (xs : List String) : String := "[" ++ String.intercalate ", " xs ++ "]"
private def jObj (fs : List (String × String)) : String :=
  "{" ++ String.intercalate ", " (fs.map fun (k, v) => jStr k ++ ": " ++ v) ++ "}"

def renderBondSeatsVectorsJson : String :=
  let top4 := (selectVrfTopK sameHost5Nodes 1500 1440 4).map (·.nodeId)
  let top4Rev := (selectVrfTopK sameHost5Nodes.reverse 1500 1440 4).map (·.nodeId)
  let p4 := dynamicProposerPause genesis4Nodes ["S1", "S2", "S3", "S4"] "W_EXT"
  let p8 := dynamicProposerPause steady8Nodes ["N0", "N1", "N2", "N3", "N4"] "W_EXT"
  let (deferRoster, deferIds) := reconcilePhase6Bond ["N1", "N2", "N3", "N4"] ["N1"] []
  let (swapRoster, swapDeferIds) := reconcilePhase6Bond ["N1", "N2", "N3", "N4"] ["N1", "N2"] ["N5"]
  let regRes := applyNodeBond0x11 sampleRegBefore sampleRegTx 25_000_000_000 2_000_000 2_000_000
  let topRes := applyNodeBond0x11 sampleTopUpBefore sampleTopUpTx 100_000_000_000 2_000_000 4_000_000
  let renderBondRes (r : Option BondLedgerNodeState) : String :=
    match r with
    | none => "null"
    | some st => jObj [
        ("sender_bal", jNat st.senderBal),
        ("node_bond", jNat st.nodeBond),
        ("proposer_fee", jNat st.proposerFeeAcc),
        ("burned_fee", jNat st.burnedFeeAcc),
        ("in_roster", jBool st.inRoster),
        ("total_assets", jNat st.totalAssets)
      ]
  jObj [
    ("schema_version", jStr "lemmarium-formal-core-4-bond-seats-v1"),
    ("lean_toolchain", jStr "leanprover/lean4:v4.36.0"),
    ("vrf_top_k_same_host_vector", jObj [
      ("selected_top4", jArr (top4.map jStr)),
      ("reversed_input_selected_top4", jArr (top4Rev.map jStr))
    ]),
    ("dynamic_proposer_pause_vector", jObj [
      ("genesis_4seat_paused", jArr (p4.map jStr)),
      ("big_8seat_paused", jArr (p8.map jStr))
    ]),
    ("phase6_bond_4seat_guard_vector", jObj [
      ("no_join_final_roster", jArr (deferRoster.map jStr)),
      ("no_join_deferred", jArr (deferIds.map jStr)),
      ("one_join_two_drops_final_roster", jArr (swapRoster.map jStr)),
      ("one_join_two_drops_deferred", jArr (swapDeferIds.map jStr))
    ]),
    ("node_bond_0x11_vector", jObj [
      ("register_25qed_genesis_result", renderBondRes regRes),
      ("topup_75qed_post_lip_100_2x_fee_result", renderBondRes topRes)
    ]),
    ("rc10_dynamic_payout_gate_vector", jObj [
      ("review_panel_size_v1", jNat REVIEW_PANEL_SIZE_V1),
      ("review_quorum_v1", jNat REVIEW_QUORUM_V1),
      ("instant_threshold_at_25qed_bond", jNat (instantPayoutThreshold GENESIS_BOND_FLOOR_LEMMA)),
      ("instant_threshold_at_100qed_bond", jNat (instantPayoutThreshold 100_000_000_000)),
      ("instant_threshold_at_250qed_bond", jNat (instantPayoutThreshold 250_000_000_000)),
      ("small_24qed_at_25bond_no_da", jBool (canDisburseGoalRc10 24_000_000_000 false 0 REVIEW_PANEL_SIZE_V1 GENESIS_BOND_FLOOR_LEMMA)),
      ("collusion_50qed_at_25bond_no_da_blocked", jBool (canDisburseGoalRc10 50_000_000_000 false 0 REVIEW_PANEL_SIZE_V1 GENESIS_BOND_FLOOR_LEMMA)),
      ("collusion_50qed_at_25bond_da_0rev_unlocked", jBool (canDisburseGoalRc10 50_000_000_000 true 0 REVIEW_PANEL_SIZE_V1 GENESIS_BOND_FLOOR_LEMMA)),
      ("small_50qed_at_100bond_no_da_instant", jBool (canDisburseGoalRc10 50_000_000_000 false 0 REVIEW_PANEL_SIZE_V1 100_000_000_000)),
      ("medium_500qed_at_100bond_no_da_blocked", jBool (canDisburseGoalRc10 500_000_000_000 false 0 REVIEW_PANEL_SIZE_V1 100_000_000_000)),
      ("medium_500qed_at_100bond_da_0rev_genesis4", jBool (canDisburseGoalRc10 500_000_000_000 true 0 REVIEW_PANEL_SIZE_V1 100_000_000_000)),
      ("flagship_10000qed_da_4rev_blocked", jBool (canDisburseGoalRc10 10_000_000_000_000 true 4 REVIEW_PANEL_SIZE_V1 GENESIS_BOND_FLOOR_LEMMA)),
      ("flagship_10000qed_da_5rev_unlocked", jBool (canDisburseGoalRc10 10_000_000_000_000 true 5 REVIEW_PANEL_SIZE_V1 GENESIS_BOND_FLOOR_LEMMA))
    ]),
    ("rc10_false_reject_0x15_revocation_vector", jObj [
      ("first_uphold_reject_kind", jNat (match upholdFalseReject0x15 sampleReject0x15 with | some r => r.rejectKind | none => 999)),
      ("second_uphold_rejected", jBool (match upholdFalseReject0x15 { sampleReject0x15 with rejectKind := 0 } with | none => true | some _ => false))
    ]),
    ("rc9_unified_window64_vector", jObj [
      ("after_seq64_base", jNat (match sampleWindow64After64 with | some w => w.baseSeq | none => 999)),
      ("after_seq64_bitmap", jNat (match sampleWindow64After64 with | some w => w.bitmap | none => 999)),
      ("after_full_collapse_plus_65_base", jNat (match sampleWindow64FullCollapse with | some w => w.baseSeq | none => 999)),
      ("after_full_collapse_plus_65_bitmap", jNat (match sampleWindow64FullCollapse with | some w => w.bitmap | none => 999))
    ]),
    ("option_c_archive_da_sampling_vector", jObj [
      ("default_k", jNat ARCHIVE_DA_SAMPLE_K_V1),
      ("lip_k0_rejected", jBool (!validArchiveSampleK 0)),
      ("lip_k1025_rejected", jBool (!validArchiveSampleK 1025)),
      ("m4_k16_fast_path_ids", jArr ((selectArchiveRewardRecipients genesis4Nodes ARCHIVE_DA_SAMPLE_K_V1).map (fun n => jStr n.nodeId))),
      ("m20_k16_count", jNat (selectArchiveRewardRecipients archive20Nodes ARCHIVE_DA_SAMPLE_K_V1).length),
      ("m20_k16_perm_invariant", jBool (selectArchiveRewardRecipients archive20Nodes ARCHIVE_DA_SAMPLE_K_V1 == selectArchiveRewardRecipients archive20Nodes.reverse ARCHIVE_DA_SAMPLE_K_V1)),
      ("m20_k1_top_winner", jStr (match selectArchiveRewardRecipients archive20Nodes 1 with | n :: _ => n.nodeId | [] => "")),
      ("m20_k16_first_winner", jStr (match selectArchiveRewardRecipients archive20Nodes ARCHIVE_DA_SAMPLE_K_V1 with | n :: _ => n.nodeId | [] => "")),
      ("m20_k32_fast_path_count", jNat (selectArchiveRewardRecipients archive20Nodes 32).length)
    ])
  ] ++ "\n"

end Lemmarium.BondSeats.JsonExport
