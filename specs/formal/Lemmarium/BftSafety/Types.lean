/-!
# Lemmarium Core Module 6 · 极简真 BFT 跨轮锁定安全、`0x66 DOUBLE_SIGN_REPORT` 可归责性与 `D04` 重提帧预算

对齐规范：`lemmarium-docs/SPEC-01-PROTOCOL.md` §0.1, §1.0, §3.3 (`0x61..0x63 / 0x65 / 0x66`, `v1.0.0-rc11` · 后量子密码学敏捷 `ML-DSA-44` 默认 / `Ed25519` 可选兼容 · 生产网 `W = 4, Q = 3` / `W = 5, Q = 4` 与一般 `W ≥ 3f + 1`)。
-/

namespace Lemmarium.BftSafety

abbrev WitnessId := Nat
abbrev BlockHash := Nat

/-- 共识投票阶段：`1 = PREVOTE`，`2 = PRECOMMIT`。 -/
inductive VoteStep where
  | prevote
  | precommit
  deriving Repr, DecidableEq

/-- 生产网真 BFT 最小法定人数公式：`Q(W) = ⌊2W / 3⌋ + 1`（`Q(4) = 3, Q(5) = 4, Q(7) = 5, Q(10) = 7`）。 -/
def bftQuorum (w : Nat) : Nat :=
  (2 * w) / 3 + 1

/-- 生产网真 BFT `f + 1` 快进跳轮与早期 `0x65 WANT_PROPOSAL` 见证者接力门限：`T(W) = W - Q(W) + 1`（`T(4)=2, T(5)=2, T(7)=3, T(10)=4`）。 -/
def bftRoundSkipThreshold (w : Nat) : Nat :=
  w - bftQuorum w + 1

/-- `D04` 帧长度红线常量（对齐 `SPEC-01 §3.3` `v1.0.0-rc14/rc15` 最坏 100% `ML-DSA-44` V1 稳态 `W = 5`：`BlockHeader ≤ 512 B` + `BlockBody ≤ 4,177,408 B` = `4,177,920 B`）。 -/
def MAX_BLOCK_CONTENT_BYTES : Nat := 4_177_920   -- 4 MiB - 16 KiB (= 512 B header + 4,177,408 B body)
def MAX_PROPOSE_R0_BYTES    : Nat := 8_372_224   -- 8 MiB - 16 KiB
def MAX_REPROPOSE_OVERHEAD  : Nat := 16_384      -- 16 KiB reserve (covers 12,344 B worst-case 5-vote ML-DSA-44 PrevoteQC + u32::MAX round)
def MAX_FRAME_PROPOSE_BYTES : Nat := 8_388_608   -- 8 MiB hard cap

/-- `v1.0.0-rc11` 可插拔签名算法标签（`1 = Ed25519` 兼容、`2 = ML-DSA-44 [FIPS 204]` 默认）。 -/
inductive SigAlg where
  | ed25519
  | mlDsa44
  deriving Repr, DecidableEq

/-- 带算法标签的公钥抽象投影（`pkTag` 表示精确公钥字节指纹）。 -/
structure TaggedPubKey where
  alg     : SigAlg
  pkBytes : Nat
  pkTag   : Nat
  deriving Repr, DecidableEq

/-- 法定人数证书投影（统一表示 `PrevoteQC` 与 `FinalityCert`）。 -/
structure QuorumCert where
  height    : Nat
  round     : Nat
  step      : VoteStep
  blockHash : BlockHash
  signers   : List WitnessId
  deriving Repr, DecidableEq

/-- `0x66 DOUBLE_SIGN_REPORT` 极简双签举报记录（直接写入 `BlockContent.double_sign_slashes`）。 -/
structure DoubleSignReport0x66 where
  witness       : WitnessId
  height        : Nat
  round         : Nat
  step          : VoteStep
  hashOptA      : Option BlockHash
  hashOptB      : Option BlockHash
  whistleblower : WitnessId
  deriving Repr, DecidableEq

/-- 单高度见证人外部共识 WAL 持久化状态（签前原子 `fsync`，防重启失忆与超时改签 `NIL`）。 -/
structure WitnessWalState where
  height       : Nat
  lockedRound  : Option Nat := none
  lockedHash   : Option BlockHash := none
  prevoted     : List (Nat × Option BlockHash) := []
  precommitted : List (Nat × Option BlockHash) := []
  deriving Repr, DecidableEq

end Lemmarium.BftSafety
