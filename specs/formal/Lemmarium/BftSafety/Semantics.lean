import Lemmarium.BftSafety.Types

/-!
# Lemmarium Core Module 6 · 真 BFT 交集提取、`0x66` 双签举报验证、WAL 单次签票状态机与罚没分账
-/

namespace Lemmarium.BftSafety

/-! ## 1. 证书与 `0x66 DOUBLE_SIGN_REPORT` 规范校验 -/

/-- 可执行列表无重复判定。 -/
def isNodupBool : List Nat → Bool
  | [] => true
  | x :: xs => !(xs.contains x) && isNodupBool xs

/-- `Option BlockHash` Canonical CBOR 字节序严格升序：`58 20 ... (some h) < f6 (none / NIL)`。 -/
def optHashLt : Option BlockHash → Option BlockHash → Bool
  | none, none => false
  | none, some _ => false
  | some _, none => true
  | some a, some b => a < b

/-- 校验法定人数证书 `qc` 是否合法：签名者无重复、全部属于当块见证人集合且 `|signers| ≥ Q(W)`。 -/
def isValidQuorumCert (witnesses : List WitnessId) (qc : QuorumCert) : Bool :=
  isNodupBool qc.signers &&
  qc.signers.all (fun w => witnesses.contains w) &&
  decide (bftQuorum witnesses.length ≤ qc.signers.length)

/-- 校验单条 `0x66 DOUBLE_SIGN_REPORT` 是否合法：双签者属于当块见证人且两票哈希规范严格升序。 -/
def isValidDoubleSign0x66 (witnesses : List WitnessId) (r : DoubleSignReport0x66) : Bool :=
  witnesses.contains r.witness && optHashLt r.hashOptA r.hashOptB

/-- 两份证书的重叠签名者列表（保持 `a` 的无重复顺序）。 -/
def overlapSigners (a b : List WitnessId) : List WitnessId :=
  a.filter (fun w => b.contains w)

/-- 从同高同轮同阶段的冲突双证书 `(qc1, qc2)` 中自动提取全部重叠见证人的规范 `0x66 DOUBLE_SIGN_REPORT` 列表。 -/
def extractDoubleSignReports
    (qc1 qc2 : QuorumCert)
    (whistleblower : WitnessId) : List DoubleSignReport0x66 :=
  if qc1.height == qc2.height && qc1.round == qc2.round &&
     qc1.step == qc2.step && qc1.blockHash != qc2.blockHash then
    let (hA, hB) :=
      if qc1.blockHash < qc2.blockHash then
        (some qc1.blockHash, some qc2.blockHash)
      else
        (some qc2.blockHash, some qc1.blockHash)
    (overlapSigners qc1.signers qc2.signers).map fun w => {
      witness := w
      height := qc1.height
      round := qc1.round
      step := qc1.step
      hashOptA := hA
      hashOptB := hB
      whistleblower := whistleblower
    }
  else
    []

/-- `0x66 DOUBLE_SIGN_REPORT` 罚没分账：举报人获 `50%` (`floor(S/2)`) 赏金，余数（含奇数 1 lemma）永久销毁。 -/
def calcDoubleSignSlashSplit (slashedTotal : Nat) : Nat × Nat :=
  let bounty := slashedTotal / 2
  (bounty, slashedTotal - bounty)

/-! ## 2. 见证人签前原子 WAL 与跨轮锁定状态机 (`SPEC-01 §3.3`) -/

/-- 检查某轮是否已在 WAL 中记录投票。 -/
def hasVotedRound (log : List (Nat × Option BlockHash)) (r : Nat) : Bool :=
  log.any (fun p => p.1 == r)

/-- `SPEC-01 §3.3` `PREVOTE(h, r, Some(H))` 锁定许可判定：
- `lockedRound == None`（无锁），或
- `lockedHash == Some(H)`（同值），或
- 携带更高轮有效 `PrevoteQC`（`qcRound > lockedRound`）。 -/
def canPrevoteValue (st : WitnessWalState) (h : BlockHash) (qcRoundOpt : Option Nat) : Bool :=
  match st.lockedRound, st.lockedHash with
  | none, _ => true
  | some lr, some lh =>
    if lh == h then
      true
    else
      match qcRoundOpt with
      | some qr => decide (lr < qr)
      | none => false
  | some _, none => true

/-- 签发 `PREVOTE(h, r, hOpt)` 并签前写入 WAL：
同轮已投过则无条件拒签（防双签）；投非空值须过锁定检查；锁冲突投 `NIL` 时绝不降级或释放 `lockedRound/lockedHash`！ -/
def applyWalPrevote
    (st : WitnessWalState)
    (r : Nat)
    (hOpt : Option BlockHash)
    (qcRoundOpt : Option Nat) : Option WitnessWalState :=
  if hasVotedRound st.prevoted r then
    none
  else
    match hOpt with
    | none =>
      some { st with prevoted := (r, none) :: st.prevoted }
    | some h =>
      if canPrevoteValue st h qcRoundOpt then
        some { st with prevoted := (r, some h) :: st.prevoted }
      else
        none

/-- 签发 `PRECOMMIT(h, r, hOpt)` 并签前更新 WAL 与单调锁：
1. 同轮已签过任何 `PRECOMMIT`（含非空值）则**严禁再次签发或超时改签 `NIL`**；
2. 签发 `Some(H)` 须已收齐当轮有效 `PrevoteQC`（`hasPrevoteQc = true`），并单调更新本地锁 `(lockedRound, lockedHash)`；
3. 超时签发 `NIL` 绝不擦除或降级既有 `lockedRound/lockedHash`！ -/
def applyWalPrecommit
    (st : WitnessWalState)
    (r : Nat)
    (hOpt : Option BlockHash)
    (hasPrevoteQc : Bool) : Option WitnessWalState :=
  if hasVotedRound st.precommitted r then
    none
  else
    match hOpt with
    | none =>
      some { st with precommitted := (r, none) :: st.precommitted }
    | some h =>
      if !hasPrevoteQc then
        none
      else
        let shouldUpdateLock :=
          match st.lockedRound with
          | none => true
          | some lr => decide (lr ≤ r)
        some {
          st with
          lockedRound := if shouldUpdateLock then some r else st.lockedRound
          lockedHash := if shouldUpdateLock then some h else st.lockedHash
          precommitted := (r, some h) :: st.precommitted
        }

/-! ## 3. `v1.0.0-rc11` 密码学敏捷公钥长度校验与 `0x31` 首花缓存不变式 (`SPEC-01 §0.1 & §1.0`) -/

/-- 各签名算法的规范公钥与签名字节长度（`Ed25519: 32/64 B`，`ML-DSA-44: 1312/2420 B`）。 -/
def expectedPkBytes : SigAlg → Nat
  | .ed25519 => 32
  | .mlDsa44 => 1312

def expectedSigBytes : SigAlg → Nat
  | .ed25519 => 64
  | .mlDsa44 => 2420

/-- `0x31` 钱包首花公钥披露与缓存解析规则：
- 未缓存（`cached = none`）时必须携带匹配钱包身份的 `some pk` 且公钥字节长度合法，解析后永久写入缓存；
- 已缓存（`cached = some cpk`）时允许 `supplied = none`（省 `1,316 B`）或携带与 `cpk` 完全一致的 `some pk`（兼容同窗并发首花），严禁更换算法或伪造公钥！ -/
def resolveWalletPubKey
    (cached : Option TaggedPubKey)
    (supplied : Option TaggedPubKey)
    (matchesWalletId : TaggedPubKey → Bool) : Option TaggedPubKey :=
  match cached, supplied with
  | none, none => none
  | none, some pk =>
    if pk.pkBytes == expectedPkBytes pk.alg && matchesWalletId pk then
      some pk
    else
      none
  | some cpk, none => some cpk
  | some cpk, some pk =>
    if pk == cpk then some cpk else none

end Lemmarium.BftSafety
