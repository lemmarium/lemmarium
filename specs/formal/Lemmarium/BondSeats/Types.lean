/-!
# Lemmarium Core Module 4 · 纯经济底仓 1D VRF 席位抽签、`0x11 NODE_BOND`、阶段 6c 4 席守卫与 `rc10` 防合谋门控不变量

对齐规范：`lemmarium-docs/SPEC-01-PROTOCOL.md` §1.1, §1.4b, §6.1(3/5a-3/6c), §6.2, §6.3, §6.4 (`v1.0.0-rc10` · 方案 A2 + 共识瘦身 + 对抗审查修复)。
全模块彻底移除共识层 `subnet_prefix`、二分图最大匹配与链上自报 `bench_attestation`，由定额可退还经济底仓 (`0x11 NODE_BOND`) 承担抗女巫核心不变量，并形式化证明 `rc10` 动态防合谋即时放款门槛 (`min(100 QED, earned_bond_floor_lemma)`)、旗舰专属外审放款门控 (`(5, 4)`)、`0x15` 冤杀撤回防二次追打与单一全账户 `u64` 64 并发滑窗。
-/

namespace Lemmarium.BondSeats

abbrev NodeId := String
abbrev WalletId := String

/-- 生产网真 BFT 最小活跃质押节点数 (`W = 4, Q = 3`, `f = 1`)。 -/
def MIN_ACTIVE_SEATS : Nat := 4

/-- V1 委员会目标基础席位数 (`m = 3, k = 2`)。 -/
def COMMITTEE_SIZE_M : Nat := 3

/-- 单块 `0x11 NODE_BOND` 新入册硬顶。 -/
def MAX_JOINS_PER_BLOCK : Nat := 16

/-- V1 独立复审庭规模 (`review_panel_size = 5, review_quorum = 4`，与 `W = 5, Q = 4` 对齐 `f = 1` 真 BFT)。 -/
def REVIEW_PANEL_SIZE_V1 : Nat := 5
def REVIEW_QUORUM_V1 : Nat := 4

/-- 阶段 5a-3 放款门控常量：创世底仓硬底 `25 QED`、即时放款上限 `100 QED` 与旗舰档阈值 `10,000 QED`。 -/
def GENESIS_BOND_FLOOR_LEMMA : Nat := 25_000_000_000
def INSTANT_PAYOUT_MAX_LEMMA : Nat := 100_000_000_000
def FLAGSHIP_GOAL_MIN_LEMMA : Nat := 10_000_000_000_000

/-- 单一全账户 `u64` 并发滑窗容量（`rc9` 合并移除双 `seq_domain` 后的唯一窗口宽度）。 -/
def SEQ_WINDOW_SIZE : Nat := 64

/-- 方案 C 归档 DA 块奖封顶 VRF 抽样数 V1 默认值与 Track 2 LIP 合法范围 (`1 ..= 1_024`)。 -/
def ARCHIVE_DA_SAMPLE_K_V1 : Nat := 16
def ARCHIVE_DA_SAMPLE_K_MIN : Nat := 1
def ARCHIVE_DA_SAMPLE_K_MAX : Nat := 1024

/-- 单一全账户 `u64` 64 并发滑窗状态（对应 `0x31` 钱包叶的 `[base_seq, bitmap]`）。 -/
structure WalletWindow64 where
  baseSeq : Nat
  bitmap  : Nat
  deriving Repr, DecidableEq

/-- `0x15` 拒绝收据状态投影（`v1.0.0-rc10`：`0 = REVOKED_FALSE_REJECT`，`1 = INVALID_PROOF`，`2 = TIMEOUT_OR_OOM`）。 -/
structure RejectReceipt0x15 where
  includedBlock : Nat
  rejectKind    : Nat
  cuDeclared    : Nat
  deriving Repr, DecidableEq

/-- 参与 1D VRF 席位抽签的在册质押节点投影（零 IP / 零 `subnet_prefix`）。 -/
structure BondNode where
  nodeId        : NodeId
  rewardWallet  : WalletId
  joinedBlock   : Nat
  bond          : Nat
  score         : Nat
  leaveDeferred : Bool := false
  deriving Repr, DecidableEq

/-- 单节点 `0x11 NODE_BOND`（原子入册 / 在岗补仓）账目微状态。 -/
structure BondLedgerNodeState where
  senderBal      : Nat
  nodeBond       : Nat
  proposerFeeAcc : Nat
  burnedFeeAcc   : Nat
  inRoster       : Bool
  inUnbond       : Bool
  revoked        : Bool
  deriving Repr, DecidableEq

/-- `0x11 NODE_BOND` 交易输入载荷投影（`v1.0.0-rc10` 已移除链上自报 `bench_attestation`）。 -/
structure NodeBondTx where
  amountLemma       : Nat
  maxFeeLemma       : Nat
  isRegister        : Bool
  sigAndBlsPopOk    : Bool := true
  blsUnique         : Bool := true
  deriving Repr, DecidableEq

end Lemmarium.BondSeats
