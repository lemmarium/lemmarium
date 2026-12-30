import Lemmarium.BftSafety.Invariants

/-!
# Lemmarium Core Module 6 · 真 BFT 与 `0x66 DOUBLE_SIGN_REPORT` 黄金场景与验收定理
-/

namespace Lemmarium.BftSafety.Scenarios

open Lemmarium.BftSafety

/-- 创世 4 席见证人 `[1, 2, 3, 4]` (`Q = 3`) 与稳态 5 席见证人 `[1, 2, 3, 4, 5]` (`Q = 4`)。 -/
def genesis4Witnesses : List WitnessId := [1, 2, 3, 4]
def steady5Witnesses  : List WitnessId := [1, 2, 3, 4, 5]

/-- 构造 W=4 下突破 `f=1` 边界的恶意双签冲突双证书（`[1,2,3]` 签 `100`，`[2,3,4]` 签 `200`，重叠双签者 `[2, 3]`）。 -/
def conflictQcA4 : QuorumCert := {
  height := 42, round := 0, step := .precommit, blockHash := 100, signers := [1, 2, 3]
}

def conflictQcB4 : QuorumCert := {
  height := 42, round := 0, step := .precommit, blockHash := 200, signers := [2, 3, 4]
}

/-- 构造 W=5 下冲突双证书（`[1,2,3,4]` 签 `500`，`[2,3,4,5]` 签 `300`，重叠双签者 `[2, 3, 4]`，规范升序 `300 < 500`）。 -/
def conflictQcA5 : QuorumCert := {
  height := 100, round := 2, step := .prevote, blockHash := 500, signers := [1, 2, 3, 4]
}

def conflictQcB5 : QuorumCert := {
  height := 100, round := 2, step := .prevote, blockHash := 300, signers := [2, 3, 4, 5]
}

/-- WAL 单次签票轨迹：第 0 轮 `PREVOTE(100)` → `PRECOMMIT(100)` 锁定 `(0, 100)` → 拒超时改签 `NIL` → 第 1 轮无解锁 QC 拒 `PREVOTE(200)` → 持 `qcRound=1` 允许解锁。 -/
def walInit : WitnessWalState := { height := 42 }

def walAfterPrevote0 : Option WitnessWalState :=
  applyWalPrevote walInit 0 (some 100) none

def walAfterPrecommit0 : Option WitnessWalState :=
  match walAfterPrevote0 with
  | some s => applyWalPrecommit s 0 (some 100) true
  | none => none

/-- 黄金验收 1：W=4 提取 2 份、W=5 提取 3 份合法 `0x66 DOUBLE_SIGN_REPORT` 且奇数 `25,000,000,001 lemma` 罚没分账精确守恒。 -/
theorem vec_bft_accountable_0x66_extraction :
    isValidQuorumCert genesis4Witnesses conflictQcA4 = true ∧
    isValidQuorumCert genesis4Witnesses conflictQcB4 = true ∧
    (extractDoubleSignReports conflictQcA4 conflictQcB4 99).map (·.witness) = [2, 3] ∧
    (extractDoubleSignReports conflictQcA4 conflictQcB4 99).all (isValidDoubleSign0x66 genesis4Witnesses) = true ∧
    (extractDoubleSignReports conflictQcA5 conflictQcB5 99).map (·.witness) = [2, 3, 4] ∧
    (extractDoubleSignReports conflictQcA5 conflictQcB5 99).all (isValidDoubleSign0x66 steady5Witnesses) = true ∧
    calcDoubleSignSlashSplit 25_000_000_001 = (12_500_000_000, 12_500_000_001) := by
  decide

/-- 黄金验收 2：WAL 锁与禁超时改签 `NIL` 轨迹 + 跨轮解锁条件。 -/
theorem vec_wal_lock_and_no_nil_resign :
    (match walAfterPrecommit0 with
     | some s =>
       s.lockedRound == some 0 &&
       s.lockedHash == some 100 &&
       applyWalPrecommit s 0 none false == none &&
       applyWalPrevote s 1 (some 200) none == none &&
       (applyWalPrevote s 1 (some 200) (some 1)).isSome &&
       (applyWalPrevote s 1 none none).isSome
     | none => false) = true := by
  decide

/-- 黄金验收 3：`v1.0.0-rc11` 密码学敏捷 `ML-DSA-44` 公钥缓存解析样例（首花缺公钥必拒、首花合规则落缓存、后续 `none` 命中省 `1,316 B`、换算法/伪造公钥必拒）。 -/
def sampleMlDsaPk : TaggedPubKey := { alg := .mlDsa44, pkBytes := 1312, pkTag := 77 }
def sampleEdPk    : TaggedPubKey := { alg := .ed25519, pkBytes := 32,   pkTag := 77 }

theorem vec_rc11_crypto_agility_pubkey_cache :
    resolveWalletPubKey none none (fun p => p.pkTag == 77) = none ∧
    resolveWalletPubKey none (some sampleMlDsaPk) (fun p => p.pkTag == 77) = some sampleMlDsaPk ∧
    resolveWalletPubKey (some sampleMlDsaPk) none (fun p => p.pkTag == 77) = some sampleMlDsaPk ∧
    resolveWalletPubKey (some sampleMlDsaPk) (some sampleEdPk) (fun p => p.pkTag == 77) = none := by
  decide

/-- 黄金验收 4（F1 Canonical CBOR 线序）：`0x66` 中 `58 20 ... (some h) < f6 (none / NIL)`。 -/
theorem vec_0x66_cbor_opt_hash_order :
    isValidDoubleSign0x66 genesis4Witnesses ⟨1, 1, 0, .prevote, some 0, none, 2⟩ = true ∧
    isValidDoubleSign0x66 genesis4Witnesses ⟨1, 1, 0, .prevote, none, some 0, 2⟩ = false ∧
    isValidDoubleSign0x66 genesis4Witnesses ⟨1, 1, 0, .prevote, some 0, some 1, 2⟩ = true ∧
    isValidDoubleSign0x66 genesis4Witnesses ⟨1, 1, 0, .prevote, some 1, some 1, 2⟩ = false ∧
    isValidDoubleSign0x66 genesis4Witnesses ⟨1, 1, 0, .prevote, none, none, 2⟩ = false := by
  decide

end Lemmarium.BftSafety.Scenarios
