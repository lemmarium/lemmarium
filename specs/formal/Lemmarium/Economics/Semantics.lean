import Lemmarium.Economics.Types

/-!
# Lemmarium Core Module 2 · 经济算术与全链路记账纯语义 (`Delta` / `v1.0.0-rc7`)

所有公式与 `lemmarium-docs/SPEC-01-PROTOCOL.md`、`spec-vectors/verify_vectors.py` 及 `lemmarium-sim/src/engine/math.ts`
逐位完全一致，全部采用纯无符号整数 (`Nat`) 确定性算术。
-/

namespace Lemmarium.Economics

/-- 确定性余数分配（按已排序的 `n` 名接收者，前 `pool % n` 位多得 `1 lemma`）。 -/
def distributeEqualDust (pool : Nat) (n : Nat) : List Nat :=
  if n = 0 then
    []
  else
    let q := pool / n
    let r := pool % n
    (List.range n).map fun i => if i < r then q + 1 else q

/-- 通道 A 普通 `PASS`（10% 销毁）与确定性 `REJECT`（50% 销毁）分账。 -/
def calcFeeBurnSplit (cu baseRate tip : Nat) (isConfirmed : Bool) : FeeSplit :=
  let cuEff := max 1 cu
  let billedBase := cuEff * baseRate
  let billedTip := cuEff * tip
  let billedTotal := billedBase + billedTip
  let burnedBase := if isConfirmed then billedBase / 10 else billedBase / 2
  let nonBurned := billedBase - burnedBase + billedTip
  let proposerFee := (nonBurned * 5) / 100
  let checkerPool := nonBurned - proposerFee
  { billedBase, billedTip, billedTotal, burnedBase, nonBurned, proposerFee, checkerPool }

/-- 通道 A `reject_kind = 6` (`RESOURCE_LIMIT_EXCEEDED`)：5% 打包人、~95% 销毁、0% Checker。 -/
def calcResourceLimitFeeSplit (cu baseRate tip : Nat) : ResourceLimitSplit :=
  let cuEff := max 1 cu
  let billedTotal := cuEff * baseRate + cuEff * tip
  let proposerFee := (billedTotal * 5) / 100
  let burnedComp := billedTotal - proposerFee
  { billedTotal, proposerFee, burnedComp, checkerPool := 0 }

/-- 永久存储费（单边向上 EMA 棘轮：`max(0.0005 QED/KiB, floor(ema / 2))`；奇数 1 lemma 销毁）。 -/
def calcStorageFee (kb ema : Nat) : StorageFeeSplit :=
  let kbEff := max 1 kb
  let ratePerKb := max STORAGE_FLOOR_PER_KB (ema / 2)
  let totalFee := kbEff * ratePerKb
  let archiveShare := totalFee / 2
  let burnedShare := totalFee - archiveShare
  { ratePerKb, totalFee, archiveShare, burnedShare }

/-- 通道 B 直通账本费（`0.002 QED` 底费 × 拥堵倍率；底费 50% 销毁 / 50% 打包人，附加费 100% 销毁）。 -/
def calcTransferFeeSplit (multBps : Nat) : TransferFeeSplit :=
  let baseFee := TRANSFER_MIN_BASE_FEE
  let mult := max TRANSFER_MULT_MIN_BPS multBps
  let totalFee := (baseFee * mult) / 10_000
  let surcharge := totalFee - baseFee
  let baseBurn := baseFee / 2
  let proposerFee := baseFee - baseBurn
  let burned := baseBurn + surcharge
  { baseFee, surcharge, totalFee, burned, proposerFee }

/-- EIP-1559 通道 A 下一块 `base_rate` 纯整数控制器（`[MIN_BASE_RATE, MAX_BASE_RATE]`，步幅 `+10% / -5%`）。 -/
def calcNextBaseRate (cur used cap : Nat) : Nat :=
  let floorRate := min MAX_BASE_RATE (max MIN_BASE_RATE cur)
  if cap = 0 then
    floorRate
  else
    let target := max 1 (cap / 2)
    if used > target then
      let excess := used - target
      let rawDelta := (floorRate * excess) / (target * 10)
      let maxStep := floorRate / 10
      let step := max 1 (min rawDelta maxStep)
      min MAX_BASE_RATE (floorRate + step)
    else if used < target then
      if floorRate ≤ MIN_BASE_RATE then
        MIN_BASE_RATE
      else
        let deficit := target - used
        let rawDelta := (floorRate * deficit) / (target * 20)
        let maxStep := floorRate / 20
        let step := max 1 (min rawDelta maxStep)
        max MIN_BASE_RATE (floorRate - step)
    else
      floorRate

/-- 通道 B 独立拥堵倍率更新（满块 +100% 至 1,000x，空闲 -25%/块 回归 1.0x）。 -/
def calcNextTransferMultBps (cur count target : Nat) : Nat :=
  let curEff := min TRANSFER_MULT_MAX_BPS (max TRANSFER_MULT_MIN_BPS cur)
  let tEff := max 1 target
  if count > tEff then
    let excess := min tEff (count - tEff)
    let delta := max 1_000 ((curEff * excess) / tEff)
    min TRANSFER_MULT_MAX_BPS (curEff + delta)
  else if curEff > TRANSFER_MULT_MIN_BPS then
    max TRANSFER_MULT_MIN_BPS ((curEff * 3) / 4)
  else
    curEff

/-- 通道 B 方案 A 笔数/字节双因子等效负载：`U_tr_eff = max(count, ceil(paidCborBytes / 2_048))`。
    当 `T_tr = 1_024` 时同步守护 `1,024` 笔与 `1,024 × 2,048 B = 2.0 MiB`（`4 MiB` 块主体 50%）。 -/
def calcChannelBEffectiveLoad (count paidCborBytes : Nat) : Nat :=
  max count ((paidCborBytes + 2_047) / 2_048)

/-- 通道 B 方案 A 字节感知拥堵倍率更新（堵死 `ML-DSA-44` 首花千笔撑满 `4 MiB` 块免涨价漏洞）。 -/
def calcNextTransferMultBpsByteAware (cur count paidCborBytes target : Nat) : Nat :=
  calcNextTransferMultBps cur (calcChannelBEffectiveLoad count paidCborBytes) target

/-- 1-Epoch (`α = 1/8`) `ema_base_rate` 阶段 7 慢棘轮更新器（仅在 `(h + 1) % blocksPerEpoch == 0` 时更新并清零累加器）。 -/
def calcNextEmaBaseRate (st : EmaState) (blockRate h blocksPerEpoch : Nat) : EmaState :=
  let safePrev := max MIN_BASE_RATE st.ema
  let sumNew := st.epochRateSum + blockRate
  let cntNew := st.epochRateBlocks + 1
  let period := max 1 blocksPerEpoch
  if (h + 1) % period = 0 then
    let epochAvg := sumNew / cntNew
    let nextEma := max MIN_BASE_RATE ((7 * safePrev + epochAvg) / 8)
    { ema := nextEma, epochRateSum := 0, epochRateBlocks := 0 }
  else
    { ema := safePrev, epochRateSum := sumNew, epochRateBlocks := cntNew }

/-- 单边向上棘轮：`GOAL_CREATE` 与 `GOAL_SPONSOR` 最低金额 `max(1 QED, 1,000 * ema)`。 -/
def calcMinGoalEscrow (ema : Nat) : Nat :=
  max GOAL_MIN_ESCROW_FLOOR (1_000 * ema)

/-- 单边向上棘轮：`GOAL_DECOMPOSE` 诚意金 `max(5 QED, 5,000 * ema)`。 -/
def calcDecomposeSincerity (ema : Nat) : Nat :=
  max GOAL_DECOMPOSE_FLOOR (5_000 * ema)

/-- `GOAL_COMMIT` 单边向上棘轮底线：`max(10 QED + dW * 0.4 QED, (10_000 + dW * 400) * ema)`。 -/
def calcGoalCommitFloor (ema w : Nat) : Nat :=
  let dW := w - GOAL_COMMIT_MIN_W
  let staticFloor := GOAL_COMMIT_BASE_FLOOR + dW * GOAL_COMMIT_PER_BLOCK_FLOOR
  let ratchetedFloor := (10_000 + dW * 400) * ema
  max staticFloor ratchetedFloor

/-- `GOAL_COMMIT` 曲线 A 无上限按托管池比例费率（`W=10 -> 500 ppm`, `W=60 -> 1,000 ppm`, `W=360 -> 4,000 ppm`）。 -/
def calcGoalCommitPpm (w : Nat) : Nat :=
  let dW := w - GOAL_COMMIT_MIN_W
  min PPM_SCALE (GOAL_COMMIT_BASE_PPM + dW * GOAL_COMMIT_PER_BLOCK_PPM)

/-- `GOAL_COMMIT` 曲线 A 完整应锁押金（锚定 `S[h-1].escrow`）。 -/
def calcGoalCommitDeposit (prevEscrow ema w : Nat) : Nat :=
  let floorDep := calcGoalCommitFloor ema w
  let ppm := calcGoalCommitPpm w
  let escrowDep := (prevEscrow * ppm) / PPM_SCALE
  max floorDep escrowDep

/-- 阶段 5b `GOAL_COMMIT` 滑点校验与清算（显式接收 `preBlockEscrow` 与阶段 3 更新后的 `liveEscrow`，以证明对同块赞助免疫）。 -/
def settleGoalCommitPhase5b
    (preBlockEscrow _liveEscrow preBlockEma : Nat)
    (w : Nat)
    (maxDeposit maxFee : Nat)
    (multBps : Nat)
    (ownerFreeBal reservedFree : Nat) : GoalCommitSettlement :=
  let reqDep := calcGoalCommitDeposit preBlockEscrow preBlockEma w
  let feeSplit := calcTransferFeeSplit multBps
  let totalReq := reqDep + feeSplit.totalFee
  if reqDep ≤ maxDeposit && feeSplit.totalFee ≤ maxFee && totalReq ≤ ownerFreeBal + reservedFree then
    {
      accepted := true
      requiredDeposit := reqDep
      lockedDeposit := reqDep
      feePaid := feeSplit.totalFee
      feeBurned := feeSplit.burned
      feeProposer := feeSplit.proposerFee
      newOwnerFreeBal := ownerFreeBal + reservedFree - totalReq
    }
  else
    {
      accepted := false
      requiredDeposit := reqDep
      lockedDeposit := 0
      feePaid := 0
      feeBurned := 0
      feeProposer := 0
      newOwnerFreeBal := ownerFreeBal + reservedFree
    }

/-- `PROOF_CHALLENGE` 算力挂钩押金：`max(10 QED, 14 * max(1, target_cu) * ema)`。 -/
def calcChallengeBond (targetCu ema : Nat) : Nat :=
  max CHALLENGE_BOND_FLOOR (CHALLENGE_CU_MULT * max 1 targetCu * ema)

/-- `PROOF_CHALLENGE` 驳回 (`DISMISSED`) 押金没收分账：`floor(B / 2)` 归复审组，余数（含奇数 1 lemma）销毁。 -/
def calcDismissedChallengeSplit (bond : Nat) : Nat × Nat :=
  let reviewers := bond / 2
  let burned := bond - reviewers
  (reviewers, burned)

/-- B 组 1 小时桶成熟高度：`ceil((h + D) / W) * W`（`W = 0` 时退化为 `h + D`）。 -/
def bucketMatureBlock (h d w : Nat) : Nat :=
  let raw := h + d
  if w = 0 then raw else ((raw + w - 1) / w) * w

/-- B 组 50% 渐进底仓分流单笔路由（未满仓按 `ratioBps / 10_000` 向下取整入 `0x32`，余数含奇数 1 lemma 入 `0x33` 分桶）。 -/
def creditNodeReward (bond cap ratioBps amount h d w : Nat) : RewardRouteResult :=
  let room := cap - bond
  let desired := (amount * min 10_000 ratioBps) / 10_000
  let toBond := min room desired
  let toQueue := amount - toBond
  {
    toBond
    toQueue
    newBond := bond + toBond
    matureBlock := bucketMatureBlock h d w
  }

/-- Track 2 LIP 底仓上限平滑调整（不可突破 `MIN_EARNED_BOND_FLOOR = 25 QED` 硬底线；超额划入 `0x33`）。 -/
def applyLipBondCap (nodes : List BondNodeState) (newCap : Nat) :
    Except String (List BondNodeState × Nat) :=
  if newCap < MIN_EARNED_BOND_FLOOR then
    .error "400_IMMUTABLE_FLOOR_VIOLATION"
  else
    let updated := nodes.map fun n =>
      if n.bond > newCap then
        let excess := n.bond - newCap
        ({ n with bond := newCap, unmatured := n.unmatured + excess }, excess)
      else
        (n, 0)
    let newNodes := updated.map Prod.fst
    let totalExcess := (updated.map Prod.snd).sum
    .ok (newNodes, totalExcess)

/-- 全局账本单步记账转移（用于证明所有协议事件下的严格逐 `1 lemma` 供给守恒）。 -/
def stepLedger (s : LedgerTotals) (ev : LedgerEvent) : LedgerTotals :=
  match ev with
  | .proofPass cu baseRate tip kb ema _checkerCount =>
    let comp := calcFeeBurnSplit cu baseRate tip true
    let stor := calcStorageFee kb ema
    let totalCost := comp.billedTotal + stor.totalFee
    if totalCost ≤ s.walletsTotal then
      { s with
        walletsTotal := s.walletsTotal - totalCost
        unmaturedTotal := s.unmaturedTotal + comp.proposerFee + comp.checkerPool + stor.archiveShare
        burnedTotal := s.burnedTotal + comp.burnedBase + stor.burnedShare }
    else s
  | .proofReject cu baseRate tip kb ema _checkerCount =>
    let comp := calcFeeBurnSplit cu baseRate tip false
    let stor := calcStorageFee kb ema
    let totalCost := comp.billedTotal + stor.totalFee
    if totalCost ≤ s.walletsTotal then
      { s with
        walletsTotal := s.walletsTotal - totalCost
        unmaturedTotal := s.unmaturedTotal + comp.proposerFee + comp.checkerPool + stor.archiveShare
        burnedTotal := s.burnedTotal + comp.burnedBase + stor.burnedShare }
    else s
  | .proofResourceLimit cu baseRate tip kb ema =>
    let comp := calcResourceLimitFeeSplit cu baseRate tip
    let stor := calcStorageFee kb ema
    let totalCost := comp.billedTotal + stor.totalFee
    if totalCost ≤ s.walletsTotal then
      { s with
        walletsTotal := s.walletsTotal - totalCost
        unmaturedTotal := s.unmaturedTotal + comp.proposerFee + stor.archiveShare
        burnedTotal := s.burnedTotal + comp.burnedComp + stor.burnedShare }
    else s
  | .qedTransfer amount multBps =>
    let fee := calcTransferFeeSplit multBps
    if amount + fee.totalFee ≤ s.walletsTotal then
      { s with
        walletsTotal := s.walletsTotal - fee.totalFee
        unmaturedTotal := s.unmaturedTotal + fee.proposerFee
        burnedTotal := s.burnedTotal + fee.burned }
    else s
  | .goalSponsor amount multBps =>
    let fee := calcTransferFeeSplit multBps
    if amount + fee.totalFee ≤ s.walletsTotal then
      { s with
        walletsTotal := s.walletsTotal - (amount + fee.totalFee)
        escrowsTotal := s.escrowsTotal + amount
        unmaturedTotal := s.unmaturedTotal + fee.proposerFee
        burnedTotal := s.burnedTotal + fee.burned }
    else s
  | .goalCommitAccept reqDep multBps =>
    let fee := calcTransferFeeSplit multBps
    if reqDep + fee.totalFee ≤ s.walletsTotal then
      { s with
        walletsTotal := s.walletsTotal - (reqDep + fee.totalFee)
        commitDepositsTotal := s.commitDepositsTotal + reqDep
        unmaturedTotal := s.unmaturedTotal + fee.proposerFee
        burnedTotal := s.burnedTotal + fee.burned }
    else s
  | .goalCommitRefund dep =>
    if dep ≤ s.commitDepositsTotal then
      { s with
        commitDepositsTotal := s.commitDepositsTotal - dep
        walletsTotal := s.walletsTotal + dep }
    else s
  | .goalCommitForfeitToEscrow dep =>
    if dep ≤ s.commitDepositsTotal then
      { s with
        commitDepositsTotal := s.commitDepositsTotal - dep
        escrowsTotal := s.escrowsTotal + dep }
    else s
  | .challengeDismissed bond =>
    if bond ≤ s.walletsTotal then
      let (rev, burn) := calcDismissedChallengeSplit bond
      { s with
        walletsTotal := s.walletsTotal - bond
        unmaturedTotal := s.unmaturedTotal + rev
        burnedTotal := s.burnedTotal + burn }
    else s
  | .archiveDaMint activeArchives bondCap ratioBps =>
    if activeArchives = 0 then
      s
    else
      let mint := EPOCH_ARCHIVE_DA_BASE
      let routed := creditNodeReward 0 bondCap ratioBps mint 1 WARMUP_BLOCKS_D REWARD_BUCKET_W
      { s with
        bondsTotal := s.bondsTotal + routed.toBond
        unmaturedTotal := s.unmaturedTotal + routed.toQueue
        archiveDaMinted := s.archiveDaMinted + mint }
  | .lipLowerCap excessMoved =>
    if excessMoved ≤ s.bondsTotal then
      { s with
        bondsTotal := s.bondsTotal - excessMoved
        unmaturedTotal := s.unmaturedTotal + excessMoved }
    else s

/-- 执行任意有限条账本事件轨迹。 -/
def runLedgerTrace (s : LedgerTotals) (evs : List LedgerEvent) : LedgerTotals :=
  evs.foldl stepLedger s

end Lemmarium.Economics
