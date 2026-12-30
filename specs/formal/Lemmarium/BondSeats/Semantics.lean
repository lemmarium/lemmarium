import Lemmarium.BondSeats.Types

/-!
# Lemmarium Core Module 4 · 1D VRF 抽签、动态脱产、阶段 6c 4 席守卫与 `0x11 NODE_BOND` 语义（方案 A2）
-/

namespace Lemmarium.BondSeats

/-! ## 1. 1D VRF 严格全序与确定性 Top-K 抽签 (`SPEC-01 §6.3`) -/

/-- 无状态 24h 预热判定：`h - joinedBlock ≥ blocksPerEpoch`。 -/
def isWarmed (n : BondNode) (h blocksPerEpoch : Nat) : Bool :=
  decide (blocksPerEpoch ≤ h - n.joinedBlock)

/-- 1D VRF 软优先层级：`0` 为已预热满 24h，`1` 为冷启动未满 24h。 -/
def tierPriority (h blocksPerEpoch : Nat) (n : BondNode) : Nat :=
  if isWarmed n h blocksPerEpoch then 0 else 1

/-- 次级排序键：已预热统一为 `0`（纯 VRF 平权），未预热按 `joinedBlock ASC` 先来先补。 -/
def subTier (h blocksPerEpoch : Nat) (n : BondNode) : Nat :=
  if isWarmed n h blocksPerEpoch then 0 else n.joinedBlock

/-- `SPEC-01 §6.3` 唯一严格全序键：`(tier ASC, subTier ASC, score ASC, nodeId ASC)`。 -/
def vrfKeyLt (h blocksPerEpoch : Nat) (a b : BondNode) : Bool :=
  let ta := tierPriority h blocksPerEpoch a
  let tb := tierPriority h blocksPerEpoch b
  if ta != tb then ta < tb
  else
    let sa := subTier h blocksPerEpoch a
    let sb := subTier h blocksPerEpoch b
    if sa != sb then sa < sb
    else if a.score != b.score then a.score < b.score
    else a.nodeId < b.nodeId

/-- 有序插入（保证对严格全序保持规范升序）。 -/
def insertVrf (h blocksPerEpoch : Nat) (x : BondNode) : List BondNode → List BondNode
  | [] => [x]
  | y :: ys =>
    if vrfKeyLt h blocksPerEpoch x y then x :: y :: ys
    else y :: insertVrf h blocksPerEpoch x ys

/-- 确定性插入排序（用于证明任意排列输入产出完全相同序列）。 -/
def sortVrf (h blocksPerEpoch : Nat) : List BondNode → List BondNode
  | [] => []
  | x :: xs => insertVrf h blocksPerEpoch x (sortVrf h blocksPerEpoch xs)

/-- 通用 1D VRF Top-K 抽签器（彻底替代二分图最大匹配）。 -/
def selectVrfTopK (candidates : List BondNode) (h blocksPerEpoch limit : Nat) : List BondNode :=
  (sortVrf h blocksPerEpoch candidates).take limit

/-! ## 2. 4 席创世优先与动态打包人脱产判定 (`SPEC-01 §6.2 & §6.3`) -/

/-- 排除交易发起钱包与脱产值班打包人后的合格 Checker 列表。 -/
def eligibleCheckers (roster : List BondNode) (proverWallet : WalletId) (pausedIds : List NodeId) : List BondNode :=
  roster.filter (fun n => n.rewardWallet != proverWallet && !(pausedIds.contains n.nodeId))

/-- 方案 A2 动态打包人脱产策略（`W_seats = activeRoster.length`）：
- `activeRoster.length ≤ 4`（创世 4 席）：直接 `paused = []` 全员兼职，保留完整 `3 主 + 1 替补`；
- `activeRoster.length ≥ 5`：依次检验脱产 3 人 `[P0,P1,P2]` / 1 人 `[P0]` / 0 人 `[]` 是否保留 `≥ 3` 名合格 Checker。 -/
def dynamicProposerPause
    (activeRoster : List BondNode)
    (dutyWitnessIds : List NodeId)
    (proverWallet : WalletId) : List NodeId :=
  if activeRoster.length ≤ MIN_ACTIVE_SEATS then
    []
  else
    let p3 := dutyWitnessIds.take 3
    let rem3 := eligibleCheckers activeRoster proverWallet p3
    if !p3.isEmpty && COMMITTEE_SIZE_M ≤ rem3.length then
      p3
    else
      let p1 := dutyWitnessIds.take 1
      let rem1 := eligibleCheckers activeRoster proverWallet p1
      if !p1.isEmpty && COMMITTEE_SIZE_M ≤ rem1.length then
        p1
      else
        []

/-! ## 3. 阶段 6c 极简纯底仓 4 席守卫 (`SPEC-01 §6.1 step 6c`) -/

/-- 按候选退网列表逐一检验 `(cur.length - 1) + joinCount < 4`：
触发 `< 4` 则保留老兵并记入 `deferred`；否则移出 `cur`。零前缀驱逐、零双遍冲突！ -/
def reconcileDropsStep (joinCount : Nat) (active : List NodeId) :
    List NodeId → List NodeId × List NodeId
  | [] => (active, [])
  | d :: ds =>
    if active.contains d then
      if (active.length - 1) + joinCount < MIN_ACTIVE_SEATS then
        let (finAct, defRest) := reconcileDropsStep joinCount active ds
        (finAct, d :: defRest)
      else
        let without := active.filter (· != d)
        reconcileDropsStep joinCount without ds
    else
      reconcileDropsStep joinCount active ds

/-- 阶段 6c 完整调和：返回 `(Roster_after_phase6, deferred_drop_ids)`。 -/
def reconcilePhase6Bond
    (active : List NodeId)
    (candDrops : List NodeId)
    (phase3Joins : List NodeId) : List NodeId × List NodeId :=
  let (postDrops, deferred) := reconcileDropsStep phase3Joins.length active candDrops
  (postDrops ++ phase3Joins, deferred)

/-! ## 4. `0x11 NODE_BOND` 一步原子质押入册 / 在岗补仓纯语义 (`SPEC-01 §1.4b`) -/

/-- 通道 B 直通费确定性分账（基础费 50% 归打包人 + 余数销毁，拥堵附加费 100% 销毁）。 -/
def calcChannelBFeeSplit (baseFee currentFee : Nat) : Nat × Nat :=
  let effBase := min baseFee currentFee
  let baseBurn := effBase / 2
  let proposer := effBase - baseBurn
  let surcharge := currentFee - effBase
  (proposer, baseBurn + surcharge)

/-- 账目总资产守恒和（钱包液态 + `0x32` 底仓 + 打包费池 + 销毁累计）。 -/
def BondLedgerNodeState.totalAssets (st : BondLedgerNodeState) : Nat :=
  st.senderBal + st.nodeBond + st.proposerFeeAcc + st.burnedFeeAcc

/-- 执行单笔 `0x11 NODE_BOND`：成功返回 `some st'`，违反任一协议门禁返回 `none`。 -/
def applyNodeBond0x11
    (st : BondLedgerNodeState)
    (tx : NodeBondTx)
    (bondCap baseFee currentFee : Nat) : Option BondLedgerNodeState :=
  if tx.maxFeeLemma < currentFee then
    none
  else if st.senderBal < currentFee + tx.amountLemma then
    none
  else
    let (propFee, burnFee) := calcChannelBFeeSplit baseFee currentFee
    if tx.isRegister then
      if st.inRoster || st.inUnbond || st.revoked then
        none
      else if tx.amountLemma != bondCap then
        none
      else if !tx.sigAndBlsPopOk || !tx.blsUnique then
        none
      else
        some {
          senderBal := st.senderBal - (currentFee + tx.amountLemma)
          nodeBond := tx.amountLemma
          proposerFeeAcc := st.proposerFeeAcc + propFee
          burnedFeeAcc := st.burnedFeeAcc + burnFee
          inRoster := true
          inUnbond := false
          revoked := false
        }
    else
      if !st.inRoster || st.revoked then
        none
      else if tx.amountLemma = 0 || st.nodeBond + tx.amountLemma > bondCap then
        none
      else
        some {
          senderBal := st.senderBal - (currentFee + tx.amountLemma)
          nodeBond := st.nodeBond + tx.amountLemma
          proposerFeeAcc := st.proposerFeeAcc + propFee
          burnedFeeAcc := st.burnedFeeAcc + burnFee
          inRoster := true
          inUnbond := st.inUnbond
          revoked := false
        }

/-! ## 5. `v1.0.0-rc10` 动态防合谋即时放款门槛与三档旗舰专属外审门控 (`SPEC-01 §6.1 Phase 5a-3`) -/

/-- `v1.0.0-rc10` 动态即时放款阈值：`min(100 QED, earned_bond_floor_lemma)`。
确保任意免冷却即时放款目标的赏金严格小于单节点底仓，从而 `k = 2` 合谋罚没（`2 × bondCap`）恒提供严格 `> 2×` 安全裕度。 -/
def instantPayoutThreshold (bondCap : Nat) : Nat :=
  min INSTANT_PAYOUT_MAX_LEMMA bondCap

/-- `v1.0.0-rc10` 阶段 5a-3 放款前置门控：
- `< min(100 QED, bondCap)` 小档：免冷却、免 DA、免外审人数硬锁，直接放行；
- `[min(100 QED, bondCap), 10,000 QED)` 中档：需冷却 + 核心 DA 达标（彻底豁免外审人数硬锁，根治 4 节点创世卡款并封堵 `25 QED` 底仓下 `[50, 100) QED` 合谋套利）；
- `≥ 10,000 QED` 旗舰档：需冷却 + 核心 DA 达标且外部独立复审席位 `≥ reviewPanelSize`（V1 `5`，LIP 可升 `7`）。 -/
def canDisburseGoalRc10
    (combinedEscrow : Nat)
    (daConfirmed : Bool)
    (externalReviewers reviewPanelSize bondCap : Nat) : Bool :=
  if combinedEscrow < instantPayoutThreshold bondCap then
    true
  else if !daConfirmed then
    false
  else if combinedEscrow < FLAGSHIP_GOAL_MIN_LEMMA then
    true
  else
    decide (reviewPanelSize ≤ externalReviewers)

/-! ## 6. `v1.0.0-rc10` `0x15` 拒绝收据冤杀撤回状态迁移 (`SPEC-01 §6.1 Phase 2 & §6.4 0x15`) -/

/-- `0x02 FALSE_REJECT_PROOF` 裁决成立时：仅接受 `rejectKind ∈ {1, 2}`，并将收据永久改标为 `0 (REVOKED_FALSE_REJECT)` 而非删叶，杜绝二次追打与重放。 -/
def upholdFalseReject0x15 (r : RejectReceipt0x15) : Option RejectReceipt0x15 :=
  if r.rejectKind == 1 || r.rejectKind == 2 then
    some { r with rejectKind := 0 }
  else
    none

/-! ## 7. `v1.0.0-rc9/rc10` 单一全账户 `u64` 64 并发滑窗 (`SPEC-01 §1.1 & §6.4 0x31`) -/

/-- 将低位连续为 `1` 的已消费位推进至 `baseSeq`（有界 64 步，无条件终止）。 -/
def advanceWindow64Loop : Nat → Nat → Nat → WalletWindow64
  | 0, base, bm => { baseSeq := base, bitmap := bm }
  | fuel + 1, base, bm =>
    if bm % 2 == 1 then
      advanceWindow64Loop fuel (base + 1) (bm / 2)
    else
      { baseSeq := base, bitmap := bm }

/-- 规范化推进单一 64 槽滑窗。 -/
def advanceWindow64 (base bm : Nat) : WalletWindow64 :=
  advanceWindow64Loop SEQ_WINDOW_SIZE base bm

/-- 消费单笔交易序号 `seqNum`（全 10 类交易共享）：
合法区间为 `[baseSeq + 1, baseSeq + 64]` 且对应位为 `0`，消费后立即规范化推进 `baseSeq`。 -/
def consumeWindow64 (w : WalletWindow64) (seqNum : Nat) : Option WalletWindow64 :=
  if seqNum ≤ w.baseSeq || w.baseSeq + SEQ_WINDOW_SIZE < seqNum then
    none
  else
    let idx := seqNum - w.baseSeq - 1
    if (w.bitmap / 2 ^ idx) % 2 == 1 then
      none
    else
      some (advanceWindow64 w.baseSeq (w.bitmap + 2 ^ idx))

/-! ## 8. 方案 C · 归档 DA 块奖封顶 VRF 抽样 (`SPEC-01 §6.1 Phase 7 & §6.3 #5`) -/

/-- Track 2 LIP 合法性校验：`archive_da_reward_sample_k ∈ [1, 1_024]`（硬底线 `≥ 1` 杜绝除零）。 -/
def validArchiveSampleK (k : Nat) : Bool :=
  decide (ARCHIVE_DA_SAMPLE_K_MIN ≤ k ∧ k ≤ ARCHIVE_DA_SAMPLE_K_MAX)

/-- 方案 C 归档 DA 块奖封顶抽样器：
- 当 `archives.length ≤ sampleK` 时走直通快路径（全员返回，零方差、零 VRF 哈希）；
- 当 `archives.length > sampleK` 时走 `selectVrfTopK archives 0 0 sampleK`（全平权 `tier = 0, subTier = 0` 抽取前 `sampleK` 名，单块 `0x33` 状态树写入恒定封顶 `O(K)`）。 -/
def selectArchiveRewardRecipients (archives : List BondNode) (sampleK : Nat) : List BondNode :=
  if archives.length ≤ sampleK then
    archives
  else
    selectVrfTopK archives 0 0 sampleK

end Lemmarium.BondSeats
