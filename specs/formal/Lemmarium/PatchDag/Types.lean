/-!
# Lemmarium Core Module 5 · `0x03 PROOF_PATCH` 有效依赖图、多源污染解除与零公理洗白

对齐规范：`lemmarium-docs/SPEC-01-PROTOCOL.md` §1.3, §6.1(Phase 2/4), §6.4 (`0x11`) 与
`lemmarium-docs/SPEC-02-LEAN-VERIFIER.md` §6.2 (`v1.0.0-rc10` · `C11` 方案 A + `C03` 有效依赖图分离)。
-/

namespace Lemmarium.PatchDag

abbrev TxCid := Nat
abbrev AxiomId := Nat

/-- `0x11` 链上交易状态投影（与 `SPEC-02 §6.2` 优先级严格一致：`3 > 2 > 4 > 1`）。 -/
inductive TxStatus where
  | confirmed      -- 1: CONFIRMED
  | tainted        -- 2: TAINTED
  | revokedUnsound -- 3: REVOKED_UNSOUND
  | healed         -- 4: HEALED
  deriving Repr, DecidableEq

/-- `0x03 PROOF_PATCH` 补丁不可变记录（仅替换纯 `: Prop` 证明体，继承原 `0x01` 接口与名锁）。 -/
structure PatchRecord where
  patchCid   : TxCid
  targetRoot : TxCid
  usedDeps   : List TxCid
  ownAxioms  : List AxiomId
  deriving Repr, DecidableEq

/-- `0x11 || root_cid` 节点状态投影（分离原始依赖 `origDeps` 与活跃补丁指针 `activePatchOpt`）。 -/
structure RootRecord where
  rootCid        : TxCid
  isProofSubmit  : Bool := true   -- `C11` 方案 A：`false` 表示 `0x20/0x22`，严禁 `0x03` 修补
  origDeps       : List TxCid
  origAxioms     : List AxiomId
  origRevoked    : Bool := false
  activePatchOpt : Option PatchRecord := none
  deriving Repr, DecidableEq

/-- 有效依赖图全局状态（有限根交易集合，按 `rootCid` 查询）。 -/
abbrev DagState := List RootRecord

end Lemmarium.PatchDag
