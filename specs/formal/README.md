# `lemmarium/specs/formal` · Lemmarium 协议核心机制形式化验证基准（终极黄金六件套）

> 规范基线：[SPEC-01-PROTOCOL.md](../SPEC-01-PROTOCOL.md) (`v1.0.0-rc.17` · `Delta` 协议参数基线 · 方案 A2 纯经济底仓 + 共识瘦身 + 对抗审查修复 + 后量子密码学敏捷 `ML-DSA-44` 默认 / `Ed25519` 兼容 + 256-bit JMT / 双档 `export_profile` + S2d 全球网块分发 + `BlockHeader/BlockBody` 分离 + `rc15` M3 真实 QUIC BBRv3 & `f + 1` 跳轮/早期 `0x65` 接力证明 + `rc16` `SPEC-05` + `rc17` Sector DRG+Sloth-256 归档封存) · [SPEC-02-LEAN-VERIFIER.md](../SPEC-02-LEAN-VERIFIER.md) · [SPEC-04-OPS-GOVERNANCE.md](../SPEC-04-OPS-GOVERNANCE.md) · [SPEC-05-RPC-AND-CLIENT.md](../SPEC-05-RPC-AND-CLIENT.md) · [spec-vectors/README.md](../spec-vectors/README.md)

本目录是完全独立、零外部依赖（不引入 Mathlib）的 **Lean 4.36.0** 协议核心可执行规范与机器证明库，完整覆盖 Lemmarium 最复杂、最易隐蔽分叉的**六大纯确定性核心内核**，全部通过 **`0 sorry`** 与 **`#print axioms` 纯核心公理审计**，并导出 **6 套**跨语言黄金向量供 Rust (`lemmarium-protocol`) 与 Python (`spec-vectors`) 差分对拍（历史前端模拟器 `lemmarium-sim` 已归档）。

## 目录结构

```text
formal/
├── lean-toolchain                        # 固定 leanprover/lean4:v4.36.0
├── lakefile.toml                         # 库 Lemmarium + 导出可执行文件 export_vectors
├── Lemmarium.lean                        # 六大模块根入口
├── Main.lean                             # CLI：一键写出 vectors/ 下全部 6 份黄金向量 JSON
├── Lemmarium/
│   ├── Unbond0x02/                       # Module 1 (Pilot 1a): 0x02 退网底仓、0x24 多案冻结、阶段 2 罚没优先与 == h 反例
│   ├── Economics/                        # Module 2: Delta 费率、EIP-1559、1-Epoch EMA 棘轮、曲线 A 与 S[h-1] 锚定、算力挑战押金、B 组 50% 分流/分桶/LIP 与全链路 1-lemma 守恒
│   ├── GoalSettlement/                   # Module 3: 模式二 10^12 递归跨路线封顶分账、C02-A 严格全序与置换不变性、A02 DEAD 不可逆单调性、归并守恒与 A03 自底向上
│   ├── BondSeats/                        # Module 4 (Scheme A2 + rc10): 零 IP 1D VRF 抽签、4 席守卫、去链上 bench 的 0x11 NODE_BOND、动态防合谋放款门控 min(100, bond_floor) 与旗舰 (5, 4)、0x15 撤回防二次追打与单一 u64 64 并发滑窗
│   ├── PatchDag/                         # Module 5 (0x03 PROOF_PATCH): 有效依赖图无环保持、多源污染双向刻画、零公理洗白、C11 方案 A 边界、旧补丁撤回保新与全排列固定点不变性
│   └── BftSafety/                        # Module 6 (真 BFT + 0x66): 有限集法定人数交集、W >= 3f+1 安全与活性、Tendermint-Lite 跨轮锁永不双终局、冲突终局必提 >= f+1 份 0x66 罚没证据、WAL 防双签/禁超时改签 NIL 与 D04 4 MiB 重提预算
├── vectors/
│   ├── pilot_1a_unbond_0x02.json         # Module 1 黄金向量
│   ├── core_2_economics.json             # Module 2 黄金向量（与 ../spec-vectors/golden_vectors.json 交叉校验）
│   ├── core_3_goal_settlement.json       # Module 3 黄金向量
│   ├── core_4_bond_seats.json            # Module 4 黄金向量（方案 A2 + rc10 动态门控、0x15 撤回与 64 槽滑窗）
│   ├── core_5_patch_dag.json             # Module 5 黄金向量（0x03 多源污染菱形自愈、拒收门禁与旧补丁撤回）
│   └── core_6_bft_safety.json            # Module 6 黄金向量（W=4/5/7/10 阈值、0x66 证据提取、WAL 锁定与 D04 预算）
├── verify_pilot_1a.py                    # Pilot 1a 独立逐块复算器
└── verify_all_formal.py                  # 六模块统一独立复算器 + 97 条旗舰定理 #print axioms 自动审计
```

## 快速构建与全量复现

```bash
# 1. 构建全部六大 Lean 模块与向量导出程序（0 错误、0 警告、0 sorry）
lake build

# 2. 重新导出全部 6 份跨语言黄金向量 JSON
lake exe export_vectors

# 3. 运行独立 Python 差分复算器 + 全量 97 条旗舰定理 #print axioms 审计
python -B -X utf8 verify_all_formal.py
```

## 形式化成果亮点与核心定理总览（0 `sorry` · 仅核心公理 `[propext, Classical.choice, Quot.sound]`）

| 模块 | 代表性旗舰定理 | 核心数学保证 |
| :--- | :--- | :--- |
| **1. `Unbond0x02`** | `prop1_stepBlock_retain_bond`<br>`prop2_slash_precedence_same_and_future_blocks`<br>`prop3_stepBlock_timely_refund`<br>`prop4c_at_most_once_and_trace_conservation`<br>`eq_rule_strands_bond_after_due_block` | `0x02` 退网底仓在 `0x24` 多案冻结、阶段 2 罚没优先与阶段 5 `unlock_block <= h` 幂等清账下至多退一次、严格 1-lemma 守恒，并证明 `== h` 必致越期滞留。 |
| **2. `Economics`** | `distributeEqualDust_sum`<br>`calcNextBaseRate_bounds` / `_up_step_clamped` / `_down_step_clamped`<br>`calcChannelBEffectiveLoad_ge_count_and_bytes` / `mldsa_first_spend_block_fill_triggers_surge`<br>`calcNextEmaBaseRate_ge_min` / `emaRatchets_never_below_static_floor`<br>`settleGoalCommitPhase5b_immune_to_same_block_sponsor`<br>`settleGoalCommitPhase5b_slippage_and_conservation`<br>`calcChallengeBond_spec` / `calcDismissedChallengeSplit_conservation`<br>`bucketMatureBlock_spec` / `creditNodeReward_50pct_odd_to_0x33`<br>`applyLipBondCap_rejects_below_25_QED` / `_conservation_and_cap`<br>`runLedgerTrace_exact_supply_conservation` | EIP-1559 永久夹紧于 `[0.001, 100]` QED/CU、通道 B 方案 A 笔数/字节双因子等效负载同步兜底笔数与 `2 MiB` 块体积并证明 `1,000` 笔 `ML-DSA-44` 首花必触发 `18,505 bps` 涨价、`1-Epoch` EMA 单边向上棘轮绝不跌破静态底线、`GOAL_COMMIT` 锚定 `S[h-1].escrow` 对同块任意巨额赞助完全免疫且滑点严格守恒、B 组 `50%` 奇数归 `0x33` 与 `W=60` 整除分桶、Track 2 LIP 不可跌破 `25 QED` 硬底线、全协议 11 类事件任意多步轨迹严格逐 `1 lemma` 供给守恒。 |
| **3. `GoalSettlement`** | `distributeProportional_sum` / `disburseRouteLevel_exact_sum`<br>`evalDemand_le_scale` / `disburseDemand_exact_sum`<br>`compensateCrossRoute_exact_partition`<br>`candKeyLt_trichotomy` / `sameBlock_direct_lt_route_lt_commit`<br>`pickWinningCandidate_perm` / `earlierCommit_blocks_later_candidates`<br>`dead_route_irreversible_unpaidCancel` / `_disburse`<br>`disburseRollUpSubgoals_exact_conservation`<br>`bottomUpLt_child_before_parent` | 任意深度模式二递归需求树逐节点封顶 `≤ 10^12` 且清偿明细精确吸收全部尾差（`paid + remaining = totalPool`）；`C02-A` 严格全序禁同块蛙跳且对任意候选重排结果唯一；`A02` 改良 A+ 保证 `DEAD` 路线全路径不可逆且放款归并精确守恒；`A03` 保证任意子目标先于父目标结算。 |
| **4. `BondSeats`** | `vrfKeyLt_irrefl` / `_trans` / `_asymm`<br>`selectVrfTopK_length` / `selectVrfTopK_perm`<br>`dynamicProposerPause_4seat_genesis_keeps_all`<br>`reconcilePhase6Bond_preserves_min4` / `_admits_all_joins`<br>`applyNodeBond0x11_conservation_and_cap`<br>`applyNodeBond0x11_rejects_unbond_or_revoked_register`<br>`instant_payout_2x_slash_margin`<br>`canDisburseGoalRc10_blocks_collusion_band_without_da`<br>`canDisburseGoalRc10_medium_unlocked_at_genesis`<br>`canDisburseGoalRc10_flagship_requires_panel`<br>`upholdFalseReject0x15_no_double_challenge`<br>`consumeWindow64_rejects_out_of_range` / `_duplicate`<br>`consumeWindow64_monotone_and_normalized` | 方案 A2 + `rc10` 全证明：`vrfKeyLt` 构成严格全序，1D VRF 抽签精确选满 `min limit len` 且对任意 `n!` 排列逐席不变；4 席创世暂停 0 名打包人；阶段 6c 极简 4 席守卫无条件保证 `length ≥ 4` 且 100% 接纳全部阶段 3 质押新节点；去链上 `bench_attestation` 后的 `0x11 NODE_BOND` 满足逐 `1 lemma` 守恒与防重注册；**`rc10` 动态防合谋门控证明即时放款恒满足 `2 * escrow < 2 * bondCap`（`2×` 罚没安全裕度，封死创世 `25 QED` 下 `[50, 100) QED` 套利）、`[bondCap, ∞)` 无 DA 必锁、`< 10,000 QED` 达 DA 免外审锁且 `≥ 10,000 QED` 旗舰严守 `≥ reviewPanelSize` 外审**；**`0x15` 冤杀撤回置 `rejectKind = 0` 永久禁止二次追打**；单一全账户 `u64` 64 并发滑窗严格证明越界/重复必拒、单调推进、永不溢出 `2^64` 且规范化低位清零。 |
| **5. `PatchDag`** | `mem_dedupSort` / `dedupSort_perm`<br>`setActivePatch_preserves_acyclic`<br>`mem_taintReasonsFuel_iff` / `taintReasons_sound`<br>`multi_source_taint_persists_until_all_healed`<br>`setActivePatch_no_axiom_laundering`<br>`applyPatch0x03_rejects_non_proof_submit`<br>`applyPatch0x03_rejects_healthy_target`<br>`revokePatch_preserves_newer_patch`<br>`evalStatus_and_taint_perm_invariant` | `0x03 PROOF_PATCH` 有效依赖图全证明：一般有向图无环性保持（支持用后发干净引理修补早期漏洞根且永不成环）；多源污染双向精确刻画（双坏根 `A, B` 仅修 `A` 时下游 `C` 必保持 `TAINTED`，全部治愈方转绿）；任意深度传递依赖闭包零公理洗白；`C11` 方案 A 严禁修补 `0x20/0x22` 且健康/已愈目标拒收同块重复补丁；撤回旧补丁绝不抹掉已替换更新补丁；全排列固定点计算结果逐元素唯一。 |
| **6. `BftSafety`** | `nodup_subset_length_le` / `quorum_intersection_card`<br>`exists_honest_in_overlap`<br>`bftQuorum_safety_and_liveness`<br>`bftRoundSkipThreshold_safety_and_liveness` / `exists_honest_in_f_plus_1_set`<br>`cross_round_bft_safety`<br>`accountable_safety_extracts_0x66_slashes`<br>`calcDoubleSignSlashSplit_sum`<br>`wal_precommit_prevents_double_sign_and_nil_resign`<br>`d04_repropose_always_fits_8mib`<br>`resolveWalletPubKey_cached_immutable` | 极简真 BFT 与后量子敏捷全证明：有限集法定人数交集下界 `|S₁|+|S₂| ≤ |W|+|S₁∩S₂|`；对任意 `W ≥ 3f+1`（含创世 `W=4, Q=3` 与稳态 `W=5, Q=4`）同步满足 `2Q-W ≥ f+1`（安全）与 `Q+f ≤ W`（活性）；**`rc15` 证明 `f + 1 = W - Q(W) + 1` 跳轮与早期 `0x65` 见证者接力门限严格 `> f` 且 `≤ W - f - 1` 并必含诚实见证人**；**强归纳证明 Tendermint-Lite 同轮与跨轮锁安全（永不双终局 `v₁ = v₂`）**；冲突终局必提取 `≥ 2Q - W` 份合法 `0x66 DOUBLE_SIGN_REPORT` 且罚没分账守恒；WAL 禁双签/禁超时改签 `NIL` 且锁绝不降级；`D04` 按最坏 100% `ML-DSA-44` 首提 `≤ 8 MiB - 16 KiB` 保证最宽重提永不超 `8 MiB`；**`0x31` 钱包公钥缓存证明首花绑定后不可跨算法顶替或篡改**。 |

## 形式化验证范围与实现层边界说明

为确保对外验证口径严谨透明，本目录将 **Lean 4 静态机器证明所覆盖的数学性质** 与 **Rust 节点运行时的异步时序活性及持久化边界** 明确区分如下：

### 1. 算术门限与条件安全性（本目录 Lean 4 机器证明已覆盖）

- **法定人数交集与门限充裕性不等式**：[Invariants.lean](Lemmarium/BftSafety/Invariants.lean) 中的 `quorum_intersection_card`、`bftQuorum_safety_and_liveness`、`bftQuorum_production_tiers`、`bftRoundSkipThreshold_safety_and_liveness` 与 `exists_honest_in_f_plus_1_set` 证明的是 `W ≥ 3f + 1` 下的有限集合交集下界（`2Q - W ≥ f + 1`）、离线容错票数充裕性（`Q + f ≤ W`），以及 `f + 1 = W - Q(W) + 1` 跳轮/早期 `0x65` 接力门限的算术边界（`f < T` 且 `T + f + 1 ≤ W`）与诚实见证人存在性。上述结论刻画的是静态门限与票数可行性，不直接构成真实异步网络下的时序终局活性证明。
- **满足锁纪律前提的条件跨轮安全性**：`cross_round_bft_safety` 基于抽象单高度轨迹结构 `SingleHeightTrace`（[Invariants.lean](Lemmarium/BftSafety/Invariants.lean)），以 `qc_signers`、`fc_signers`、`fc_implies_qc`、`honest_unique_pv` 与 `honest_lock_rule` 作为显式轨迹前提（公理化假设），通过强归纳证明**凡满足上述诚实签票与跨轮锁定纪律的执行轨迹，在 `3 * |byz| + 1 ≤ |witnesses|` 下同一高度绝不双终局（`v₁ = v₂`）**。
- **可归责证据提取与抽象 WAL 状态机**：`accountable_safety_extracts_0x66_slashes`、`calcDoubleSignSlashSplit_sum` 与 `wal_precommit_prevents_double_sign_and_nil_resign` 证明的是冲突合法证书必可提取 `≥ 2Q - W` 份规范 `0x66` 举报、罚没分账守恒，以及纯内存抽象状态机 `WitnessWalState` / `applyWalPrecommit` 的同轮禁重签（含禁超时改签 `NIL`）与锁轮次单调不降级性质。
- **公理审计含义**：本目录 `0 sorry` 与 97/97 条旗舰定理 `#print axioms` 审计验证的是上述纯确定性算术、集合与抽象状态机定理的机器证明无逻辑缺口；它本身**并不自动排除**实现层在异步网络调度、有限内存淘汰或物理磁盘持久化上可能引入的活性停滞或前提违背。

### 2. 实现层异步时序活性与持久化边界（不在静态公理检查范围内，由 Rust 节点实现与 SimNet / 混沌回归覆盖）

以下运行时机制与系统边界超出本目录静态 Lean 4 定理范围，由 `lemmarium` Rust 节点实现严格强制执行，并通过自动化模拟网络、模糊测试与真实多进程压测持续回归验证：

- **异步调度、缓存与大跨度追轮活性**：
  - 有限提案缓存淘汰与当前轮预留机制，防止长时间未终局累计满 64 个候选后丧失活性（审计 `#02`）；
  - 首轮投票超时时钟与出块等待期解耦，避免正常出块间隔提前耗尽首轮投票窗口（审计 `#03`）；
  - 提案完整缓存窗口与有界签名轮次摘要分离，使落后超过 16 轮的见证人仍可凭 `f + 1` 有效证明快进并恢复同轮投票（审计 `#04`）。
- **物理持久化、并发写者隔离与恢复域边界**：
  - `consensus.wal` 固定长度帧头校验、单调序号与持久化提交高水位保护，防止介质错误引发静默截断并遗忘已签票或锁（审计 `#05`）；
  - 单一数据目录的操作系统级进程独占锁（`DataDirLock`），防止同身份多实例并发运行导致各自独立签票并破坏 `honest_unique_pv` / `honest_lock_rule` 前提（审计 `#06`）；
  - WAL 记录绑定网络、创世、当前恢复上下文与签票身份，防止社会恢复切换上下文后被旧域未终局残票或旧锁污染（审计 `#21`）；
  - 本地检查点快照导入的单调高度底线与不可逆 SQLite 提交 / 提交后 WAL 清理错误隔离，防止活跃见证人因旧检查点回退已提交高度或陷入数据库与内存 BFT 高度撕裂（审计 `#15`、`#16`）。
- **实现层验证与回归套件**：上述运行时活性与持久化不变量由 `lemmarium` 工作区中的 `m25_chaos_bft_and_wal_fuzz`（混沌 BFT、500 种子与 WAL 模糊/逐位故障回归）、`m3_p2p_stress`（真实 `iroh` QUIC 传输与网络分区自愈压测）、`m3_wan_scale_100_quic`（百节点广域网 S2d 传播与离线追平测试）以及多进程 Linux `netns` 广域网压测与独立审计回归共同覆盖。后续演进可将有限缓存、重启与时间推进进一步建模为可执行状态迁移，并结合 Rust 轨迹回放核对实际节点日志对 `SingleHeightTrace` 锁纪律前提的满足度。
