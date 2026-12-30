import Lemmarium.BondSeats.Invariants

/-!
# Lemmarium Core Module 4 · 方案 A2 黄金测试场景与验收定理
-/

namespace Lemmarium.BondSeats.Scenarios

open Lemmarium.BondSeats

/-- 1. 1D VRF 软优先抽签场景：5 台同机/同网段质押节点（含共享钱包），24h 预热优先 + 未预热按 `joinedBlock` 补位。 -/
def sameHost5Nodes : List BondNode := [
  { nodeId := "N1", rewardWallet := "W_Lab", joinedBlock := 0,    bond := 25_000_000_000, score := 30 },
  { nodeId := "N2", rewardWallet := "W_Lab", joinedBlock := 0,    bond := 25_000_000_000, score := 10 },
  { nodeId := "N3", rewardWallet := "W_Bob", joinedBlock := 0,    bond := 25_000_000_000, score := 20 },
  { nodeId := "N4", rewardWallet := "W_Cat", joinedBlock := 1000, bond := 25_000_000_000, score := 5  },
  { nodeId := "N5", rewardWallet := "W_Dog", joinedBlock := 1200, bond := 25_000_000_000, score := 1  }
]

theorem vec_vrf_top4_same_host :
    (selectVrfTopK sameHost5Nodes 1500 1440 4).map (·.nodeId) = ["N2", "N3", "N1", "N4"] ∧
    (selectVrfTopK sameHost5Nodes.reverse 1500 1440 4).map (·.nodeId) = ["N2", "N3", "N1", "N4"] := by
  decide

/-- 2. 创世 4 席全员兼职 vs 8 席稳态脱产 3 人。 -/
def genesis4Nodes : List BondNode := [
  { nodeId := "S1", rewardWallet := "W1", joinedBlock := 0, bond := 0, score := 1 },
  { nodeId := "S2", rewardWallet := "W2", joinedBlock := 0, bond := 0, score := 2 },
  { nodeId := "S3", rewardWallet := "W3", joinedBlock := 0, bond := 0, score := 3 },
  { nodeId := "S4", rewardWallet := "W4", joinedBlock := 0, bond := 0, score := 4 }
]

def steady8Nodes : List BondNode :=
  (List.range 8).map fun i =>
    { nodeId := s!"N{i}", rewardWallet := s!"W{i}", joinedBlock := 0, bond := 25_000_000_000, score := i }

theorem vec_dynamic_proposer_pause :
    dynamicProposerPause genesis4Nodes ["S1", "S2", "S3", "S4"] "W_EXT" = [] ∧
    dynamicProposerPause steady8Nodes ["N0", "N1", "N2", "N3", "N4"] "W_EXT" = ["N0", "N1", "N2"] := by
  decide

/-- 3. 阶段 6c 4 席守卫：4 退 1 无入册 → 暂缓留 4；4 退 2 进 1 → 放行第 1 个、暂缓第 2 个、全额接纳新节点，稳保 4 席。 -/
theorem vec_phase6_4seat_guard :
    reconcilePhase6Bond ["N1", "N2", "N3", "N4"] ["N1"] [] = (["N1", "N2", "N3", "N4"], ["N1"]) ∧
    reconcilePhase6Bond ["N1", "N2", "N3", "N4"] ["N1", "N2"] ["N5"] = (["N2", "N3", "N4", "N5"], ["N2"]) := by
  decide

/-- 4. `0x11 NODE_BOND` 创世轻起步一步原子质押入册（`25 QED`）与未来 LIP 上调至 `100 QED` 后在岗补仓（`+75 QED`）精确守恒样例。 -/
def sampleRegBefore : BondLedgerNodeState := {
  senderBal := 150_000_000_000
  nodeBond := 0
  proposerFeeAcc := 0
  burnedFeeAcc := 0
  inRoster := false
  inUnbond := false
  revoked := false
}

def sampleRegTx : NodeBondTx := {
  amountLemma := 25_000_000_000
  maxFeeLemma := 2_000_000
  isRegister := true
}

def sampleTopUpBefore : BondLedgerNodeState := {
  senderBal := 100_000_000_000
  nodeBond := 25_000_000_000
  proposerFeeAcc := 0
  burnedFeeAcc := 0
  inRoster := true
  inUnbond := false
  revoked := false
}

def sampleTopUpTx : NodeBondTx := {
  amountLemma := 75_000_000_000
  maxFeeLemma := 4_000_000
  isRegister := false
}

theorem vec_node_bond_0x11_register_and_topup :
    applyNodeBond0x11 sampleRegBefore sampleRegTx 25_000_000_000 2_000_000 2_000_000 = some {
      senderBal := 124_998_000_000
      nodeBond := 25_000_000_000
      proposerFeeAcc := 1_000_000
      burnedFeeAcc := 1_000_000
      inRoster := true
      inUnbond := false
      revoked := false
    } ∧
    applyNodeBond0x11 sampleTopUpBefore sampleTopUpTx 100_000_000_000 2_000_000 4_000_000 = some {
      senderBal := 24_996_000_000
      nodeBond := 100_000_000_000
      proposerFeeAcc := 1_000_000
      burnedFeeAcc := 3_000_000
      inRoster := true
      inUnbond := false
      revoked := false
    } := by
  decide

/-- 5. `v1.0.0-rc10` 动态防合谋即时放款门槛 + 三档旗舰专属外审门控样例：
- 创世 `25 QED` 底仓：`instant = 25 QED` → `24 QED` 免 DA 即时放行，`25/50/99 QED` 无 DA 必锁（封死 `[50, 100) QED` 合谋套利），过 DA 后 0 外审即放行；
- 稳态 `100 QED` 底仓：`instant = 100 QED` → `50 QED` 无 DA 即时放行，`500 QED` 需 DA 且免外审锁；
- `≥ 10,000 QED` 旗舰档：V1 卡 `≥ 5` 外审（4 席拦、5 席放），未来 LIP 升 `7` 后卡 `≥ 7` 外审。 -/
theorem vec_rc10_dynamic_payout_gate :
    instantPayoutThreshold GENESIS_BOND_FLOOR_LEMMA = 25_000_000_000 ∧
    instantPayoutThreshold 100_000_000_000 = 100_000_000_000 ∧
    instantPayoutThreshold 250_000_000_000 = 100_000_000_000 ∧
    canDisburseGoalRc10 24_000_000_000 false 0 REVIEW_PANEL_SIZE_V1 GENESIS_BOND_FLOOR_LEMMA = true ∧
    canDisburseGoalRc10 25_000_000_000 false 0 REVIEW_PANEL_SIZE_V1 GENESIS_BOND_FLOOR_LEMMA = false ∧
    canDisburseGoalRc10 50_000_000_000 false 0 REVIEW_PANEL_SIZE_V1 GENESIS_BOND_FLOOR_LEMMA = false ∧
    canDisburseGoalRc10 50_000_000_000 true 0 REVIEW_PANEL_SIZE_V1 GENESIS_BOND_FLOOR_LEMMA = true ∧
    canDisburseGoalRc10 50_000_000_000 false 0 REVIEW_PANEL_SIZE_V1 100_000_000_000 = true ∧
    canDisburseGoalRc10 500_000_000_000 false 0 REVIEW_PANEL_SIZE_V1 100_000_000_000 = false ∧
    canDisburseGoalRc10 500_000_000_000 true 0 REVIEW_PANEL_SIZE_V1 100_000_000_000 = true ∧
    canDisburseGoalRc10 9_999_000_000_000 true 0 REVIEW_PANEL_SIZE_V1 GENESIS_BOND_FLOOR_LEMMA = true ∧
    canDisburseGoalRc10 10_000_000_000_000 true 4 REVIEW_PANEL_SIZE_V1 GENESIS_BOND_FLOOR_LEMMA = false ∧
    canDisburseGoalRc10 10_000_000_000_000 true 5 REVIEW_PANEL_SIZE_V1 GENESIS_BOND_FLOOR_LEMMA = true ∧
    canDisburseGoalRc10 10_000_000_000_000 true 5 7 100_000_000_000 = false ∧
    canDisburseGoalRc10 10_000_000_000_000 true 7 7 100_000_000_000 = true := by
  decide

/-- 6. `v1.0.0-rc10` `0x15` 拒绝收据冤杀撤回后永久置 `0` 禁止二次追打样例。 -/
def sampleReject0x15 : RejectReceipt0x15 := {
  includedBlock := 120
  rejectKind := 1
  cuDeclared := 5
}

theorem vec_rc10_false_reject_0x15_revoked_once :
    upholdFalseReject0x15 sampleReject0x15 = some { includedBlock := 120, rejectKind := 0, cuDeclared := 5 } ∧
    upholdFalseReject0x15 { includedBlock := 120, rejectKind := 0, cuDeclared := 5 } = none := by
  decide

/-- 7. `v1.0.0-rc9/rc10` 单一全账户 `u64` 64 并发滑窗推进样例：
乱序消费 `seq = 64`、拒收 `seq = 65` 与重复 `seq = 64`、补齐 `1..63` 后一次性跃升 `baseSeq = 64, bitmap = 0` 并接受 `seq = 65`。 -/
def runWindow64Trace (w : WalletWindow64) : List Nat → Option WalletWindow64
  | [] => some w
  | s :: ss =>
    match consumeWindow64 w s with
    | none => none
    | some w' => runWindow64Trace w' ss

def sampleWindow64After64 : Option WalletWindow64 :=
  consumeWindow64 { baseSeq := 0, bitmap := 0 } 64

def sampleWindow64FullCollapse : Option WalletWindow64 :=
  runWindow64Trace { baseSeq := 0, bitmap := 0 } (64 :: (List.range 63).map (· + 1) ++ [65])

theorem vec_rc9_window64_trace :
    sampleWindow64After64 = some { baseSeq := 0, bitmap := 2 ^ 63 } ∧
    consumeWindow64 { baseSeq := 0, bitmap := 2 ^ 63 } 64 = none ∧
    consumeWindow64 { baseSeq := 0, bitmap := 2 ^ 63 } 65 = none ∧
    sampleWindow64FullCollapse = some { baseSeq := 65, bitmap := 0 } := by
  decide

/-- 8. 方案 C 归档 DA 封顶抽样场景：20 台归档在 `K = 16`（默认）、`K = 1`（纯单赢家）与 `K = 32`（LIP 放宽直通）下的精确结果。 -/
def archive20Nodes : List BondNode :=
  (List.range 20).map fun i =>
    { nodeId := s!"A{i}", rewardWallet := s!"WA{i}", joinedBlock := 0, bond := 25_000_000_000, score := (i * 7 + 3) % 20 }

theorem vec_option_c_archive_da_sampling :
    validArchiveSampleK 0 = false ∧
    validArchiveSampleK ARCHIVE_DA_SAMPLE_K_V1 = true ∧
    validArchiveSampleK 1025 = false ∧
    (selectArchiveRewardRecipients genesis4Nodes ARCHIVE_DA_SAMPLE_K_V1).map (·.nodeId) = ["S1", "S2", "S3", "S4"] ∧
    (selectArchiveRewardRecipients archive20Nodes ARCHIVE_DA_SAMPLE_K_V1).length = 16 ∧
    selectArchiveRewardRecipients archive20Nodes ARCHIVE_DA_SAMPLE_K_V1 =
      selectArchiveRewardRecipients archive20Nodes.reverse ARCHIVE_DA_SAMPLE_K_V1 ∧
    (selectArchiveRewardRecipients archive20Nodes 1).map (·.nodeId) =
      ((selectArchiveRewardRecipients archive20Nodes ARCHIVE_DA_SAMPLE_K_V1).take 1).map (·.nodeId) ∧
    (selectArchiveRewardRecipients archive20Nodes 32).length = 20 := by
  decide

end Lemmarium.BondSeats.Scenarios
