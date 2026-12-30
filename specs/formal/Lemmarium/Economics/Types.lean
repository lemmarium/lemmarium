/-!
# Lemmarium Core Module 2 · 宏观经济与全账本守恒类型定义 (`Delta` / `v1.0.0-rc8`)

对齐规范：
- `SPEC-01-PROTOCOL.md` §1.1, §1.2, §1.4, §1.5, §1.6, §1.8, §6.1
- `SPEC-04-OPS-GOVERNANCE.md` §1.2
-/

namespace Lemmarium.Economics


/-- 1 QED = 10^9 lemma（9 位固定小数，全协议纯整数运算）。 -/
def LEMMA_PER_QED : Nat := 1_000_000_000

/-- Delta 协议参数基线核心常量（纯协议计价单位，无外部法币锚定）。 -/
def MIN_BASE_RATE : Nat := 1_000_000                  -- 0.001 QED/CU
def MAX_BASE_RATE : Nat := 100_000_000_000            -- 100 QED/CU
def STORAGE_FLOOR_PER_KB : Nat := 500_000             -- 0.0005 QED/KiB
def TRANSFER_MIN_BASE_FEE : Nat := 2_000_000          -- 0.002 QED/tx
def TRANSFER_MULT_MIN_BPS : Nat := 10_000               -- 1.0x
def TRANSFER_MULT_MAX_BPS : Nat := 10_000_000           -- 1,000x
def EPOCH_ARCHIVE_DA_BASE : Nat := 1_000_000_000      -- 1.0 QED/Block

/-- `GOAL_COMMIT` 曲线 A 与单边棘轮常量。 -/
def GOAL_COMMIT_MIN_W : Nat := 10
def GOAL_COMMIT_MAX_W : Nat := 360
def GOAL_COMMIT_BASE_FLOOR : Nat := 10_000_000_000    -- 10 QED
def GOAL_COMMIT_PER_BLOCK_FLOOR : Nat := 400_000_000  -- 0.4 QED/block
def GOAL_COMMIT_BASE_PPM : Nat := 500                   -- 0.05% at W = 10
def GOAL_COMMIT_PER_BLOCK_PPM : Nat := 10               -- +10 ppm/block (0.40% at W = 360)
def PPM_SCALE : Nat := 1_000_000

/-- `GOAL_CREATE` / `GOAL_SPONSOR` / `GOAL_DECOMPOSE` 静态底线。 -/
def GOAL_MIN_ESCROW_FLOOR : Nat := 1_000_000_000      -- 1 QED
def GOAL_DECOMPOSE_FLOOR : Nat := 5_000_000_000       -- 5 QED

/-- `PROOF_CHALLENGE` 算力挂钩押金常量。 -/
def CHALLENGE_BOND_FLOOR : Nat := 10_000_000_000      -- 10 QED
def CHALLENGE_CU_MULT : Nat := 14                       -- 2x * 7 reviewers

/-- B 组底仓、1h 分桶与 Track 2 LIP 不可变硬底线。 -/
def EARNED_BOND_INITIAL_CAP : Nat := 25_000_000_000   -- 25 QED (创世轻起步，未来经 Track 2 LIP 平滑上调至 50/100 QED)
def MIN_EARNED_BOND_FLOOR : Nat := 25_000_000_000     -- 25 QED (代码不可变硬底线)
def EARNED_BOND_RATIO_BPS : Nat := 5_000                -- 50% 渐进分流
def WARMUP_BLOCKS_D : Nat := 1_440                      -- 24h (1,440 块)
def REWARD_BUCKET_W : Nat := 60                         -- 1h (60 块分桶)

/-- 通道 A 普通 PASS / 确定性 REJECT 分账结果。 -/
structure FeeSplit where
  billedBase : Nat
  billedTip : Nat
  billedTotal : Nat
  burnedBase : Nat
  nonBurned : Nat
  proposerFee : Nat
  checkerPool : Nat
  deriving Repr, DecidableEq

/-- `reject_kind = 6` (`RESOURCE_LIMIT_EXCEEDED`: 8 GiB OOM / 墙钟超时) 分账结果。 -/
structure ResourceLimitSplit where
  billedTotal : Nat
  proposerFee : Nat
  burnedComp : Nat
  checkerPool : Nat
  deriving Repr, DecidableEq

/-- 永久存储费分账结果（50% 归档 / 余数含奇数 1 lemma 销毁）。 -/
structure StorageFeeSplit where
  ratePerKb : Nat
  totalFee : Nat
  archiveShare : Nat
  burnedShare : Nat
  deriving Repr, DecidableEq

/-- 通道 B 直通账本费分账结果（底费 50% 销毁 + 50% 打包人 + 100% 拥堵附加费销毁）。 -/
structure TransferFeeSplit where
  baseFee : Nat
  surcharge : Nat
  totalFee : Nat
  burned : Nat
  proposerFee : Nat
  deriving Repr, DecidableEq

/-- `0x30` 中维护的 1-Epoch (`α = 1/8`) `ema_base_rate` 慢棘轮状态。 -/
structure EmaState where
  ema : Nat
  epochRateSum : Nat
  epochRateBlocks : Nat
  deriving Repr, DecidableEq

/-- B 组 50% 渐进底仓分流 + `W = 60` 分桶单次入账结果。 -/
structure RewardRouteResult where
  toBond : Nat
  toQueue : Nat
  newBond : Nat
  matureBlock : Nat
  deriving Repr, DecidableEq

/-- 节点在岗底仓与未成熟收益池投影（用于 Track 2 LIP 双向调仓证明）。 -/
structure BondNodeState where
  nodeId : String
  bond : Nat
  unmatured : Nat
  deriving Repr, DecidableEq

/-- 阶段 5b `GOAL_COMMIT` 结算结果（严格锚定 `S[h-1].escrow` + `max_deposit_lemma` 滑点保护）。 -/
structure GoalCommitSettlement where
  accepted : Bool
  requiredDeposit : Nat
  lockedDeposit : Nat
  feePaid : Nat
  feeBurned : Nat
  feeProposer : Nat
  newOwnerFreeBal : Nat
  deriving Repr, DecidableEq

/-- 全局单链资产账本守恒投影（逐 `1 lemma` 核算）。 -/
structure LedgerTotals where
  walletsTotal : Nat
  bondsTotal : Nat
  unmaturedTotal : Nat
  escrowsTotal : Nat
  commitDepositsTotal : Nat
  burnedTotal : Nat
  archiveDaMinted : Nat
  deriving Repr, DecidableEq

namespace LedgerTotals

/-- 系统当前总存量（钱包液态 + 在岗底仓 + 未成熟收益 + 目标托管池 + 承诺押金池）。 -/
def totalHeld (s : LedgerTotals) : Nat :=
  s.walletsTotal + s.bondsTotal + s.unmaturedTotal + s.escrowsTotal + s.commitDepositsTotal

/-- 全网广义守恒不变量：`总存量 + 累计销毁`（须严格等于 `初始存量 + 累计归档 DA 增发`）。 -/
def conservationSum (s : LedgerTotals) : Nat :=
  s.totalHeld + s.burnedTotal

end LedgerTotals

/-- 账本宏观记账事件（用于验证全协议单步与任意多步轨迹的严格 1-lemma 守恒）。 -/
inductive LedgerEvent where
  | proofPass (cu baseRate tip kb ema checkerCount : Nat)
  | proofReject (cu baseRate tip kb ema checkerCount : Nat)
  | proofResourceLimit (cu baseRate tip kb ema : Nat)
  | qedTransfer (amount multBps : Nat)
  | goalSponsor (amount multBps : Nat)
  | goalCommitAccept (requiredDeposit multBps : Nat)
  | goalCommitRefund (deposit : Nat)
  | goalCommitForfeitToEscrow (deposit : Nat)
  | challengeDismissed (bond : Nat)
  | archiveDaMint (activeArchives : Nat) (bondCap ratioBps : Nat)
  | lipLowerCap (excessMoved : Nat)
  deriving Repr, DecidableEq

end Lemmarium.Economics
