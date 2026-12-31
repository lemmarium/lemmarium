# `[SPEC-04]` Lemmarium 经济参数、LIP 无币治理、供应链多签与创世/复活运维规范

> **版本**：`v1.0.0-rc.17`（规范家族分部 04 · 不可变周期刻度、LIP 治理、`mathlib-manifest` 供应链多签、创世点火与灾难复活唯一事实源 · 对齐 `rc11..rc17`：3-of-5 构建者多签采用可插拔 `AuthPubKey / AuthSig`、Track 2 LIP 支持密码学敏捷/升档 `export_profile`/联动调整帧顶与 `rc17` 归档封存参数、以及 `SPEC-05` `lmr_getStatus` 未知 LIP 三级告警对接）  
> **所属规范家族**：
> - 分部 01：[SPEC-01-PROTOCOL.md](SPEC-01-PROTOCOL.md)（线协议、Canonical CBOR、39 个类型标签 [10 交易动作 + 29 顶层线/广播帧]、17 签名域、8 阶段状态机与 4 棵 Merkle 树）
> - 分部 02：[SPEC-02-LEAN-VERIFIER.md](SPEC-02-LEAN-VERIFIER.md)（Lean 4 验证器、具名存根、题面匹配、纯证明补丁与沙盒）
> - 分部 03：[SPEC-03-SYNC-STORAGE-RPC.md](SPEC-03-SYNC-STORAGE-RPC.md)（P2P 同步、Archive DA、冷热存储与共识状态快照）
> - **分部 04（本文）**：`SPEC-04-OPS-GOVERNANCE.md`（经济参数与节点生命周期、LIP 治理、3-of-5 多签与密钥轮换、创世/复活 SOP 与三阶梯演练门禁）
> - 分部 05：[SPEC-05-RPC-AND-CLIENT.md](SPEC-05-RPC-AND-CLIENT.md)（对外纯 `O(1)` 具名 JSON-RPC 2.0、WebSocket 订阅、`GoalBundle / StubBundle` 零信任目录同步与客户端验真）
> - 配套向量：[spec-vectors/README.md](spec-vectors/README.md) · 形式化基准：[formal/README.md](formal/README.md) · 实证数据：[experiment.md](experiment.md)
>
> **解决审计条目**：全面收口 Wave-3 独立审计中的 **`H01 / H02 / H13` 及工程、治理与创世运维细则**。

---

## 1. 不可变 Epoch 刻度与节点生命周期细则

### 1.1 创世不可变 `BLOCKS_PER_EPOCH` 刻度（已彻底移除 `0x05` 分段日历）
所有协议演进参数以代码常数 `ProtocolParams::MAINNET_V1` 为创世基线（完整初始值表见 [SPEC-01-PROTOCOL.md](SPEC-01-PROTOCOL.md) §5.1），由确定性纯函数 `ProtocolParams::for_block(genesis, h, active_features)` 导出。
- **创世后恒定不可变 `blocks_per_epoch`**：主网与 Testnet 永久锁死 **`BLOCKS_PER_EPOCH = 1_440`**（`1,440 × 60s = 24h` 精确 1 天）；Devnet 仅允许在创世 `devnet_overrides` 中覆写一次（如 `10`），运行期永久不可变，**Track 2 LIP 禁止修改 `blocks_per_epoch`**（彻底移除 `0x05` 状态树叶族与分段查表！）；
- 给定任意块高 `h`，其逻辑周期与边界判定仅需 1 行纯整数算术：
  $$\text{epoch}(h) = \left\lfloor \frac{h}{\text{blocks\_per\_epoch}} \right\rfloor$$
  当且仅当 `(h + 1) % blocks_per_epoch == 0` 时，`h` 为该 `Epoch` 末尾块（触发阶段 6 LIP 边界统票与阶段 7 `ema_base_rate` 单边向上防爆棘轮更新 [`α = 1/8`]；`h % blocks_per_epoch == 0` 为新 `Epoch` 首块，阶段 1 统一执行 LIP 状态推进与单次净额迁移）。
- **绝对高度存储铁律**：所有已签发的到期高（`expires_block`，含 `0x23 GOAL_COMMIT` 灵活连续窗口 `h + window_blocks`）、解锁高（`unlock_block_opt`）、成熟高（`mature_block`）与退网解锁高（`unlock_block`）均以**不可变绝对块高**写入状态树，后续 LIP 修改延迟参数**绝不回溯改写已落盘记录**。

### 1.2 节点控制优先级、地址迁移、退出与迟到收入去向（解决 `H01`）
| 场景 | 唯一确定性状态机规则 |
| :--- | :--- |
| **同块冲突控制与极简 4 席守卫（方案 A2）** | 同一 `node_id` 同块收到 `0x31 NODE_LEAVE` 与 `0x32 NODE_HEARTBEAT` 时，严格遵循 **`NODE_LEAVE > NODE_HEARTBEAT`**；`BlockBody.dropped_nodes` 仅表**拟退册请求**，实际移出由阶段 6 确定性裁定：结合阶段 3 通过 `0x11 NODE_BOND` 原子质押入册的 `phase3_joined_nodes`，按 `node_id` 升序逐个校验 `(active.len() - 1) + phase3_joined_nodes.len() ≥ 4`（触发 `< 4` 席的老兵保留并置 `leave_deferred = true`，零前缀冲突！若 `leave_deferred` 节点后续发送合法 `NODE_HEARTBEAT` 且未请求退网，自动清零 `leave_deferred = false` 恢复领奖；强制罚没吊销绝不受 4 席守卫阻挡） |
| **公网 IP / 双栈迁移（方案 A2 零链上操作）** | 协议已彻底移除链上 `subnet_prefix`——节点更换公网 IPv4/IPv6、切换家宽 ISP 或迁移机房均**无需退网重注册**，携带原 `node_id` 密钥重启后经 `iroh` 自动重新直连即可无缝续跑；仅在原 `node_id` 主动退网且其 `0x02` 退网锁仓未清零前，禁止复用同一 `node_id` 再次调用 `0x11 NODE_BOND` 入册 |
| **租约过期 (`LEASE_EXPIRED`) vs 优雅退网 (`GRACEFUL_LEAVE`)** | 两者均不触发罚没，均受生产网阶段 6 保底 4 席守卫约束（暂缓者置 `0x01.leave_deferred = true`，停发活跃奖与治理票）；一旦在块 `h` 正式移出花名册，**仅将节点 `0x32` 底仓原子迁入 `0x02 || node_id` 并删除 `0x32`**（在 `unlock_block = h + params.blocks_per_epoch` 按 **`unlock_block <= h && !has_active_case_at_risk(node_id)`** 幂等退还 `reward_wallet`，不参与收益分桶，解决 `C10`），而既有的 **`0x33 || u64_be(mature_blk) || node_id || reward_wallet -> [amount_lemma]`** 留在原叶按 **`mature_blk <= h && !has_active_case_at_risk(node_id)`** 到期自熟（若锁期内被罚没则阶段 2 一并扫清 `0x02`、`0x32` 与全部剩余 `0x33`！） |
| **50% 渐进分流、1h 分桶与 LIP 双向调仓** | 正常在册节点每笔劳动收益 `R` 按 `room = earned_bond_floor_lemma.saturating_sub(B)`、`to_bond = min(room, floor(R × earned_bond_ratio_bps / 10_000))`（默认 `5_000 = 50%`）、`to_queue = R - to_bond`（奇数 `1 lemma` 归 `0x33`）实时分配；`to_queue` 向上对齐 1 小时桶 **`mature_blk = ceil((h + D) / W) × W`**（主网 `D = 1,440, W = 60`）写入 `0x33 || u64_be(mature_blk) || node_id || reward_wallet`。`earned_bond_floor_lemma`（创世轻起步 **`25 QED`**，与代码不可变硬底线 **`MIN_EARNED_BOND_FLOOR_LEMMA = 25 QED`** 对齐）可经 Track 2 LIP 随生态成熟平滑上调（如 `25 → 50 → 100 QED`）或双向调整：上调时零迁移、不踢老节点，仅自然重启 `50%` 分流（或由节点主动调 `0x11` 补仓）；日后若下调则于激活块阶段 1 将每个超额节点的 `B - new_cap` 平滑划入 `0x33`（按 `bucket(h + D)` 锁定 24h 且受 `0x24` 冻结约束后退还） |
| **退出/到期同高遇罚没或立案（解决 `C10`）** | 严格按 `SPEC-01 §6.1` 阶段顺序执行：**阶段 2 争议裁决与双签罚没先于阶段 5 退网退款与成熟收益兑付**！若 `unlock_block <= h` 同块实锤罚没，阶段 2 立即扫清 `0x02` 与 `0x33` 并清零；若同块或早先存在未决案且 `node_id ∈ case.at_risk_nodes_sorted`，则该节点的 `0x02` 与 `0x33` 延后至所有关联案件结案后的**首个合格块 `h'` 由 `<= h'` 扫描立即幂等兑付**（绝不因跳过等号高度而永久锁死，也不必等待下一 `W = 60` 桶边界！） |
| **已退出节点的迟到收入（解决 `C10 / A01`）** | 历史块延迟分成/复审奖均显式携带原任期收款信息（从 `OutcomeCert` 锚定快照 `Roster[H_ref]` / `0x02` 或 `(BlockHeader, BlockBody)` 取得原 `reward_wallet`）：若节点已永久吊销 `0x03` 则 `100%` 销毁；若正常离册且尚有 `0x02 \|\| node_id` 则并入该 `0x02`（不改变原 `unlock_block`）；若 `0x02` 已结清则直接打入原任期 `reward_wallet` 液态余额；因 `0x33` 键尾显式包含 `reward_wallet`，即便旧任期退出解锁后再以新钱包重注册并在同一 60 块桶内产生新收益，旧任期 `0x33` 仍与新任期物理隔离并精准打回旧钱包 |
| **冷启动底仓与分桶算例（`H01` / B 组验收基准）** | 4 台创世归档节点（0 启动金、创世底仓 `25 QED`）仅靠每块 `1 QED` DA 津贴均分（每台 `+0.25 QED/块`）：按 B 组 `50%` 渐进分流，每块 `+0.125 QED` 补入 `0x32`、`+0.125 QED` 入 `0x33` 1 小时桶（`W = 60`）——仅在第 **`200` 块（约 3h20m）** 即全部补满 `25 QED` 底仓（第 `201` 块起 `100%` 收益直入 `0x33`！）；第 `1..60` 块聚合于 `mature_blk = 1,500`，在**第 `1,500` 块（25h）首次成熟到账 `7.50 QED`/台**（4 台合计 `30.00 QED`），第 `1,740` 块（29h）起满速成熟 `15.00 QED/时/台`（4 台全额 `1,440 QED/日`）。13 台独立归档均分时约第 **`650` 块（约 10.8h）** 满 `25 QED` 仓，首笔可花余额同样于**第 `1,500` 块**准时到账（未来经 Track 2 LIP 上调至 `100 QED` 时，4 节点补齐差额 `+75 QED` 需 `600` 块、不中断出块与领奖；`earned_bond_floor_lemma` 仅为纯经济罚没底仓，与 24h 预热龄、抽签、LIP 投票及大额放款池完全解耦） |

### 1.3 取消纯挂机现金空投与零特权冷启动运营路径（`25 QED` 轻起步 + 官方定向补贴志愿节点）
- **彻底取消 `200 QED` 纯挂机现金滴灌（移除 `0x34` 树叶与 `0x30` 滴灌计数器）**：`v1.0.0` 协议**不设任何纯挂机在线即发币的现金空投通道**（全网持续期唯一宏观增发出口严格为每块 `1 QED` 归档 DA 津贴，零纯挂机增发、零协议国库、零官方私钥印钞后门）；
- **创世期零特权飞轮（归档 DA 造血 → 种子 Gas & 早期志愿节点 `25 QED` 底仓定向补贴 → 创世 50 万题池解锁 → 未来 LIP 平滑上调）**：
  1. **官方创世归档服零特权造血**：4 台创世归档节点（0 预挖、`bond = 0` 点火）靠每块 `1.0 QED` 归档 DA 津贴（`1,440 QED/日`）经 B 组 `50%` 渐进分流，在**第 `200` 块（约 3h20m）**即迅速攒满 `25 QED` 底仓、在**第 `1,500` 块（约 25h）**成熟首批 `30.0 QED` 可花液态余额（首日产出进入成熟队列 `1,340 QED`，满仓后全额 `1,440 QED/日`）；
  2. **双线定向灌溉（种子研究者极微 Gas + 早期志愿节点 `25 QED` 底仓补贴）**：
     - 对数学/Lean 种子研究者：因钱包与节点完全解耦且 `Delta` 基线底价仅 `0.001 QED/CU`（`1 QED` 即可支撑 ~47 笔完整证明），官方通过普通 `0x10 QED_TRANSFER` 定向派发 `0.5 ~ 5 QED` 启动 Gas；
     - 对最早加入的社区志愿节点 / 高校机房：得益于创世初始底仓定为轻量级 **`25 QED`**，官方用归档挖矿日产（`1,440 QED/日`）即可低成本定向补贴首批志愿节点种子用户的 `25 QED` 入册底仓（直接转给志愿运维者或由官方钱包代发 `0x11 NODE_BOND`），无需等待二级市场开盘即可快速扩充去中心化验证与归档网络；
  3. **创世题池自然放水 + 自主并网 + 成熟期 LIP 平滑调高**：获种研究者攻克首发 **`500,000 QED`** 创世题池（`< 5,000` 道精选哥德巴赫/Mathlib 题，按难度 `10 ~ 10,000 QED`，哪怕 1 道 `25~50 QED` 入门题即可覆盖初始节点底仓），既有盈余支援小社区 Gas 互助，也能自主调用 **`0x11 NODE_BOND`** 锁 `25 QED` 并网；待生态与二级市场成熟后，社区再通过无私钥 Track 2 LIP 将底仓平滑上调至 `50 → 100 QED`（老节点不退网，自动靠 `50%` 收益渐进补足差额）。

---

## 2. 无币 LIP 治理与 Epoch Feature Gate 生命周期（解决 `H02`）

Lemmarium 坚持**零币权投票（绝不实行 `1 QED = 1 票`）、零协议国库、零官方私钥按钮、零紧急停链后门**。

### 2.1 三轨治理通道
| 轨道 | 适用范围 | 激活条件 |
| :--- | :--- | :--- |
| **Track 0 · 非共识常规发版** | `lemmarium-cli`、`SKILL.md`、本地 WebUI、`shake` 规则、单机调度优化、三方内核 `Shadow Mode` | GitHub PR 审核即发版，0 链上治理门槛 |
| **Track 1 · Mathlib LTS 底座扩容** | 新增 `mathlib-v4.xx.0` 并行底座 | LIP 公开评审 + §3 **3-of-5 独立构建者确定性编译多签 `mathlib-manifest.json`**，提前 `7~14 Epochs` 随客户端发版，新老底座并行 `3~6` 个月 |
| **Track 2 · 共识 / 经济 / 核验变更** | 修改 `ProtocolParams`（`committee_size_m / k` 冗余升档 [`(3,2) → (5,3)`]、大网出块 `W/Q` 升档 [`5/4 → 7/5 → 10/7`] [须联动扩 `max_block_finalized_bytes` 与 `repropose_reserve_bytes`]、**复审庭 `review_panel_size / review_quorum` [`(5,4) → (7,5)`] 与 `panel_timeout_blocks`**、**块/重提/单笔帧字节上限** [`max_block_finalized_bytes / max_block_header_bytes / max_block_body_bytes / max_block_announce_gossip_bytes / max_propose_frame_bytes / repropose_reserve_bytes / max_confirm/reject/review_cert_bytes`]、**单块吞吐与控制消息配额** [`max_executed_txs / max_ledger_txs / transfer_target / max_joins / max_node_updates / max_archive_audits [V1 256, 千台级可调 512] / max_da_receipts / max_disputes`]、**归档 DA 冗余门槛、补贴与封顶抽样数** [`da_required_copies`, `archive_da_stipend_lemma`, `archive_da_reward_sample_k ∈ 1..=1_024`（V1 默认 `16`，`≤ K` 全员均分、`> K` VRF 抽 `K` 台，社区可随体感调高 `K`）]、**`earned_bond_floor_lemma` [`≥ 25 QED` 不可变硬底线] / `earned_bond_ratio_bps` / `reward_bucket_blocks`**、`MIN_BASE_RATE` / `storage_min_rate_per_kib_lemma` / `transfer_base_fee_lemma`、`commit_base_ppm` / `commit_per_block_ppm` / `challenge_min_bond_lemma`、`MAX_TX_CU`、**动态墙钟硬熔断与冗余百分比** [`wall_clock_min_sec`, `wall_clock_base_ms_per_cu`, `wall_clock_slack_bps ∈ 500..=10_000`（创世 `2_000 = +20%`，调高时须留意 `tx_inclusion_window_blocks × block_duration_sec`）]、`tx_inclusion_window_blocks`、`block_duration_sec` [注意 `blocks_per_epoch = 1_440` 固定不变，修改 `block_duration_sec` 会同比改变名义周期墙钟时长]、单 Lane 内存、销毁/分账公式；**永久禁止修改 `blocks_per_epoch = 1_440` 与生产网 `min_genesis_nodes = 4` / `k ≥ 2` / `bond ≥ 25 QED` 安全硬底线**）、**密码学算法白名单演进（`enabled_sig_algs` 启用 `alg_id ≥ 3` 或设定 `alg_id = 1 [Ed25519]` 落日停用高度，`enabled_seed_algs` 切换 `seed_alg_id ≥ 2` 后量子 VRF）**、**验证器导出轮廓升档（`export_profile`: `0 [PROP_ONLY]` → `1 [SLIM_ROUTE_C]`）**、`VerdictHash` 升级、三方内核转正进主委员会、3-of-5 构建者公钥轮换 | 完整 LIP PR + 标准测试向量 + Testnet 全真压测 + **无私钥 Epoch Feature Gate 自动锁存** |

### 2.2 无通信盲计票 Feature Gate 状态机与三级运维早预警（解决 `H02 / B05`）
每项 Track 2 变更分配唯一递增编号 **`lip_id: u32`**（`lip_id ≥ 1`，与 `feature_id` 同义，永不复用），新版本客户端预埋休眠代码并在**客户端本地**配置半开信号窗口 **`[signal_start_epoch, signal_expire_epoch)`**（绝不在投票期或流产期写入 `0x04` 状态树，彻底消除新老版本在投票起止块因不认识新 `lip_id` 而算出不同 `roster_merkle_root` 的共识分裂隐患！）：
1. **极简 2 态 `0x04` 写集规则 + 忙碌节点自动撤回（零僵尸 LIP、零状态树垃圾）**：
   - **`0x04` 仅存 2 态**：未达锁存阈值前**绝不建 `0x04` 叶**；仅在 Epoch 末块盲计票达标时建叶 **`0x04 || u32_be(lip_id) -> [2 (LOCKED_IN), activate_at_epoch: u64]`**，到达 `activate_at_epoch` 首块阶段 1 切为 **`[3 (ACTIVE), activate_at_epoch: u64]`** 并永久保留 `activate_at_epoch`（已进入 `0x04` 的编号永久幂等跳过，不再重复计票）；同高多项 LIP 激活按 `lip_id` 升序覆写并算出最终净参数（**`earned_bond_floor_lemma` 仅按最终净上限 `final_cap < old_cap` 执行 1 次超额迁入 `0x33`**，生产网底仓硬锁 `≥ 25 QED`）；
   - **客户端主动上报与自动撤回防“僵尸 LIP”**：节点不仅在空闲时发 `0x32 NODE_HEARTBEAT`，**凡本地目标 `supported_features` 集合发生变化（进入 `signal_start_epoch`、到达 `signal_expire_epoch` 仍未锁存需撤回、或提案已锁存清理），无论节点多繁忙都必须立即补发 1 笔 0 Gas 的 `0x32 NODE_HEARTBEAT` 刷新 `0x01`**；且已编译进客户端的 LIP 代码执行开关**严格以链上 `0x04[lip_id] == ACTIVE` 为唯一真相**（绝不因本地窗口已过而拒绝执行链上已合法锁存激活的 LIP）。
2. **Epoch 末尾块全网零通信盲计票（`80%` 对齐稳态 `4/5` BFT 法定票）**：在每个 `Epoch` 末尾块 `h`（`(h + 1) % blocks_per_epoch == 0`）的阶段 6 结算完毕后、阶段 7 之前，所有新老节点仅在**本地内存**扫描 `Roster_after_phase6`（零额外 P2P 通信）：
   - **24h 预热 + 质押在册 1 节点 1 票（方案 A2，零前缀去重）**：合格集合 `E_elig` 为满足 **`node.leave_deferred == false && (h + 1) - node.joined_block ≥ params.blocks_per_epoch`** 的全部在册节点（每台均已锁定可罚没经济底仓 + 满 24h 驻留）；
   - **盲计数与不可逆锁存**：收集 `E_elig` 中所有 `0x01.supported_features` 里 **`lip_id ≥ 1` 且尚不在 `0x04`** 的编号，按 `lip_id` 升序统计支持票数 `yes`；若 **`eligible > 0 && yes × 10_000 ≥ params.feature_lockin_threshold_bps × eligible`**（主网默认 **`8_000 = 80%`**，精准对齐稳态 `W = 5, Q = 4` 的 `80%` BFT 门槛，同时 5 节点小网仍容忍 1 台死机不卡升级），新老节点同时确定性写入 `0x04 || u32_be(lip_id) -> [2 (LOCKED_IN), current_epoch + 1 + params.feature_grace_epochs]`（主网 `grace = 3 Epochs` = 72h）；**已 `LOCKED_IN` 的提案对后续支持率回落 100% 免疫，绝不取消或推迟**！
3. **老节点三级渐进运维早预警与 Fail-Closed 安全停等（纯 Track 0 本地可观测性，零共识开销）**：
   - **一级 · 投票起势黄灯预警（`ADVISORY` · 远早于锁存！）**：老节点每块（或每 10 分钟）本地检查 `Roster[h]` 中所有满 24h 预热节点的 `0x01.supported_features`；一旦检测到任意**本地二进制不认识的未知 `lip_id`** 的支持率达到 **`≥ 25%`**（可在 `≥ 50%` 再次升级提示），哪怕尚未触达 `80%` 锁存线，立即通过日志、本地 WebUI 顶部通知条、JSON-RPC `lmr_getStatus`（`unknown_lip_alerts`，详见 `SPEC-05 §3.1`）及可选 Webhook 弹出黄色运维通知，提醒运营者在锁存前即早审阅发版并安排升级；
   - **二级 · 锁存红灯 72 小时倒计时（`LOCKED_IN` / `CRITICAL`）**：一旦未知 `lip_id` 突破 `80%` 写入 `0x04`，连未升级的老节点也会在自身状态树中同步看到 `0x04[lip_id] = [2, E_act]`，立即升级为持续红色强预警并显示精确剩余块数与预计 UTC 激活时间；
   - **三级 · 激活块安全停等（`UPGRADE_REQUIRED` / Fail-Closed）**：到达 `h == E_act × blocks_per_epoch` 阶段 1 时，若老节点仍未升级且不认识该激活 `lip_id`，立即 **Fail-Closed 拒签停机**（绝不污染本地状态库或投出分叉票），待运维替换新二进制后从 `Block #(h - 1)` 无缝接续同步。
4. **跨激活边界收录窗执行口径（`C08` 方案 A & `B05` & `L3`）**：编译类交易（`0x01/0x03/0x20/0x22`）的基价 `base_rate[tx.block_ref]`、头合法性、收录窗 `tx_inclusion_window_blocks`（若收录窗本身由 LIP 变更，旧头适用 `ProtocolParams::for_block(tx.block_ref).tx_inclusion_window_blocks`，历史名册保留长度按跨激活边界在途窗最大值与在审庭 `panel_height` 求并集）与静态资源上限按 **`ProtocolParams::for_block(tx.block_ref)`** 校验；直通账本与入册交易（`0x02 / 0x10 / 0x11 / 0x21 / 0x23`）的 `current_transfer_fee` 统一在阶段 1 激活 `ProtocolParams::for_block(h)` **之后**按 **`S[h-1].0x30.transfer_mult_bps`** 现算核对 `max_fee_lemma ≥ current_transfer_fee`；已组庭 `0x24` 冻结于 `panel_height`、已创建 `0x25` 冻结 `payout_tier` 于 `closed_block`；新块的出块共识、块顶容量与下一块调价均按 **`ProtocolParams::for_block(h)`** 执行；**注（`L1`）**：`80%` 为锁存线而非出块保证——若 1,000 台等权节点中恰 800 台升级且同高 5 席取 4，单高欠票率约 `26.25%`（多项同高激活须单独核对联合就绪交集），因此宽限期内运维看板必须分离监控“锁存信号数”与“在线就绪交集”，绝不降 `Q` 绕行。

---

## 3. 供应链零信任：`mathlib-manifest.json` 确定性构建、3-of-5 密钥管理与换代规范（解决 `H13 / L03`）

### 3.1 规范正文投影、授权构建者日历与 3-of-5 跨网复用多签校验（解决 `L03 / L06`）
1. **授权构建者日历与轮换（解决 `L06` · 密码学敏捷）**：
   - 客户端二进制内置历史授权构建者分段日历 **`AUTHORIZED_MANIFEST_BUILDERS_CALENDAR: Vec<[effective_from_epoch: u64, builder_set_version: u32, pubkeys: [AuthPubKey; 5]]>`**（5 位独立社区构建者的可插拔硬件/HSM 公钥，默认 **`ML-DSA-44`**，可选兼容 `Ed25519`，分属不同组织/地域；`builder_id = derive_wallet_id(auth_pubkey)`）；
   - 校验任意 `mathlib-manifest.json` 时，**确定性查表取 `effective_from_epoch <= manifest.activate_at_epoch` 的最新一代授权构建者集**；任何增删、替换或吊销泄露的构建者公钥**必须走 Track 2 LIP Feature Gate**（同高轮换先于新底座激活生效，老底座永按其激活期对应的历史构建者集合重验）；
2. **JSON → 7 元 Canonical CBOR 正文投影与哈希（移出本地测速 `bench_verdicts`）**：
   - JSON 文件转 CBOR 前严格校验并解码：`sha256:` 前缀剥离并解码为精确 32 B `bstr`；签名采用带算法标签的 `AuthSig`（`mldsa44:` / `ed25519:` 或 `[alg_id, hex_lower]`）；`sha1:` 剥离保留 40 字符小写 ASCII `tstr`；`compatible_from` 须严格按 UTF-8 原始字节升序去重（拒绝重复项）；`targets` Map 键按 RFC 8949 §4.2.1 规范编码字节序排列，每项 `files` 按 `path` 严格升序去重；
   - 剥离 `builder_sigs` 后按固定 **7 元 Canonical CBOR Tuple** 编码：`manifest_body = [version: u32, foundation: String, compatible_from_sorted: Vec<String>, lean_toolchain: String, mathlib_git_commit: String, activate_at_epoch: u64, targets_map: BTreeMap<String, [loader_mode: String, files_merkle_root: Hash32, files: Vec<[String, u64, Hash32]>]>]`；
   - **`mathlib_manifest_sha256 = SHA256(CanonicalCBOR(manifest_body))`**（唯一内容哈希，同 `manifest_body_sha256`）；
   - **跨网无关独立签名域（彻底消除与 `genesis_hash` 的循环依赖！）**：每位构建者对 **`SHA256(CanonicalCBOR(["LMR_MANIFEST_V1", mathlib_manifest_sha256]))`** 签发 `AuthSig`（默认 `ML-DSA-44`，可选兼容 `Ed25519`；**不外包单链 `network / genesis_hash`**，因此同一份 3-of-5 多签 Stripped Mathlib 清单可零修改安全复用于 Devnet、Testnet 与 Mainnet，各链通过各自 `genesis.json.mathlib_manifest_sha256` 或 LIP 显式锚定！）。
3. **门限校验硬规则**：
   - 验证 `builder_sigs` 中所有合法签名均来自 `AUTHORIZED_MANIFEST_BUILDERS`，**按 `builder_id` 去重后不同合法构建者数必须 `≥ 3`**（允许提交 3、4 或 5 份签名，均锚定同一 `mathlib_manifest_sha256`；重复 `builder_id` 或未知构建者签名一律直接拒收整个清单！）。

### 3.2 确定性容器构建与目标平台文件树校验（解决 `H13`）
- **构建输入冻结**：所有 5 位构建者从相同官方固定基镜像摘要（Dockerfile pinned SHA-256）、固定构建路径 `/build`、`SOURCE_DATE_EPOCH=0` 与固定 `mathlib_git_commit` 交叉产出目标平台 Stripped 产物（含 `.olean`、`.olean.server`、`.ir`、`.ir.sig` 及所需 `Lemmarium.Harness.olean`）；
- **路径与安全硬约束**：
  - `targets` Map 键按 `target_triple`（如 `"x86_64-unknown-linux-gnu"`）规范字节序排列；
  - 每个 target 下的 `files` 数组必须按 `path` 的 **UTF-8 POSIX 相对路径严格升序去重**，严格禁止前导 `/`、包含 `..`、反斜杠 `\`、NUL/控制字符、符号链接、非 Unicode NFC 路径，且**禁止仅大小写不同的重名文件**（防 macOS/Windows 大小写不敏感文件系统覆盖攻击）；
  - 单个底座硬顶：`files.len() ≤ 50_000`、解压总字节 `≤ 6 GiB`；
  - `files_merkle_root` 使用 `SPEC-01 §0.5` 标准 Merkle 树对每项 `(path_utf8, CanonicalCBOR([u64(size), bstr(sha256)]))` 求根。
- **下载校验与原子切换**：镜像（Cloudflare R2 / GitHub Releases / P2P）仅作为不可信字节管道；节点流式解压至临时目录 `ro_store/<foundation>.staging`，逐文件核对大小、SHA-256、未列文件为零与 `files_merkle_root`，全部通过且 `chmod -R a-w` 锁只读后，**执行原子目录重命名**迁入 `ro_store/<foundation>`；任何校验失败直接删除 `.staging` 并保持当前已验证底座运行（绝不半残覆盖！）。

### 3.3 跨代兼容关系与历史回放留存
- **`compatible_from` 显式无传递声明**：底座 `F_new` 的清单通过 `compatible_from: Vec<String>` **显式穷举**其允许直接编译闭合的旧目标底座集合（校验仅判断 `goal.foundation ∈ F_new.compatible_from`，不做隐式传递闭包推导，消除版本序歧义）；
- **并行过渡与退役封存**：新老底座通过 `elan` 多工具链同机并行 `3~6` 个月；老底座退役后停止受理新交易，但 Archive 节点与历史重放工具仍保留该旧底座只读目录（每代仅 `2.14 GB`）以确保从创世全量无存根重放与 `ARCHIVE_REPLAY_FAIL` 永久可执行。

---

## 4. 创世点火与三层不锁链社会复活 SOP（解决 `D01`）

### 4.1 生产网 4 节点真 BFT 同步创世仪式（Mainnet & Testnet 100% 相同）
1. **公开熵承诺**：创世前至少 24 小时公布预定的未来比特币区块高度 $H_{\text{BTC}}$，待该块获得 6 确认后取其块哈希作为 `genesis.json.genesis_seed`；
2. **文件核对与分发**：公开发布 7 字段 `genesis.json`、伴随题池 `genesis-goals.cbor.zst`（核对 `genesis_goals_merkle_root` 与 `≤ 1 MiB`）、3-of-5 多签 `mathlib-manifest.json` 及发版内置 `bootstrap.toml`；
3. **全体创世种子 `0x60 GENESIS_READY` 同步点火（4 台即 `4-of-4`，`5+` 台亦须全体 `100%` 互签，解决 `C15`）**：全部 `genesis_seeds`（`len ≥ 4`，唯一 `node_id` 与 `seed_pubkey`）加载同一文件集，本地重算唯一 `genesis_hash` 与 `genesis_state_hash`，两两互签 `0x60 GENESIS_READY`；凑齐 `100%` 签名后按 `SPEC-01 §6.2` 导出 `W = min(5, genesis_seeds.len())`，由 `witnesses[0]` 正式出 `Block #1`。

### 4.2 极端灾难三层不锁链恢复流程（零管理员私钥）
| 灾难层级 | 触发条件 | 恢复机制（零停链漏洞 / 零单机分叉） |
| :--- | :--- | :--- |
| **层级 1 · 成员保底防自杀** | 在线在册节点临近 4 台 | `SPEC-01 §6.1` 阶段 6 保底 4 席守卫自动暂缓任何会导致在册节点数 `< 4` 的 `LEASE_EXPIRED` / `GRACEFUL_LEAVE` 移出，保持 `W = 4, Q = 3` 安全运行 |
| **层级 2 · 全网停电全挂重启** | 全部节点同时断电宕机后陆续重启 | 先重启的节点 A 加载本地最高终局块 `H`（含 `FinalityCert`）；后重启的节点连入后通过 `0x74 WANT_BLOCK` 自动对齐至最高合法终局块 `H`；**当且仅当按 `Roster[H]` 为 `Block #(H + 1)` 选出的原 $W$ 名见证人中恢复 `≥ Q(W)` 台在线**（仅其他非见证在册节点在线不满足复产条件），共识**零人工干预自动从 `H + 1` 续产**（解决 `C13`） |
| **层级 3 · 物理毁灭仅剩 1~3 台幸存机** | 永久物理损毁导致原见证人存活 `< Q(W)`（哪怕仅剩 1 台幸存机） | ① 幸存机因收不到 `Q(W)` 票在最后终局块 `H` **原地安全停等**（严禁 1 台节点擅自继续出块引发双花分叉）；<br>② 社区链外摇人上线新机器，主动连接幸存机通过 `0x74`（或检查点快照）对齐至 `H` 并核对 `header_hash[H]`；<br>③ 社区公开签署一份无管理员私钥的 6 字段 **`recovery.toml`**（`[version = 1, network, prev_chain_hash, halt_block = H, halt_block_hash = header_hash[H], recovery_seeds]`，首次恢复 `prev_chain_hash = genesis_hash`，链式二次恢复 `prev_chain_hash = 上一轮 recovery_hash`；`recovery_seeds.len() ≥ 4`、唯一 `node_id` 与 `seed_pubkey` 且全部 `node_id ∉ 0x03`），所有重启节点以 `--recovery recovery.toml` 加载并 100% 互签 `0x60 GENESIS_READY(recovery_hash)`；<br>④ **只读 `recovery_view(H, recovery.toml)` 与 `H + 1` 阶段 0 迁移（解决 `C13`）**：**绝不修改历史块 `H` 的 `Roster[H]` 与 4 棵根哈希**！`Block #(H + 1)` 的首块见证人抽签、`proposer_bls_reveal` 与 `FinalityCert` 统一按 `SPEC-01 §3.3` 定义的只读 `recovery_view(H, recovery.toml)`（4 元种子投影为完整 10 元 `0x01` 叶）及 `recovery_hash` 域上下文校验，并在执行 `Block #(H + 1)` 阶段 0 时将消失老节点的 `0x32` 底仓迁入 `0x02`（`H + 1 + blocks_per_epoch` 解锁）、保留全部 `0x33` 原叶（键尾含 `reward_wallet` 永不丢账）、重返种子若存在未清 `0x02` 则强制校验 `seed.reward_wallet == 0x02.reward_wallet` 后迁回 `min(B, eff_cap)` 至 `0x32` 并将超额划入 `0x33` 打回原钱包、重置 `0x30.active_archives_sorted` 与 `audit_cursor = 0`；同时公开发布 `recovery.toml` + 历史恢复索引包供后加入节点分段校验（旧域在途交易不可跨恢复边界，恢复后按 `recovery_hash` 重签） |

---

## 5. 主网前四阶梯演练门禁与多仓解耦架构

### 5.1 演练阶梯与退出门禁
1. **Devnet 1（`network = 3` · 2~4 周）**：三联轻旗舰（Nagura 伯特兰公设 / Rosser 定理 / 初等 Mertens 第二定理）全链路闭环 + `bwrap` 沙盒逃逸红队赏金 + 故障注入验证 `PROOF_CHALLENGE` 截停保池与 `PROOF_PATCH` 整树自愈 + `v4.36.0 → v4.37.1` 真实跨代基座向前升级。
2. **Devnet 2（`network = 3`）**：大型多分支参考基准自由拆解完赛 + `MAX_TX_CU = 300`（5m）大原子计算、`(3, 2)` 轻委员会与 `reject_kind = 6` 资源超限销账综合压力验收，锁定 `ProtocolParams::MAINNET_V1`。
3. **Testnet（`network = 2` · 长期保留的前哨网）**：与 Mainnet 共享 **100% 同一生产代码路径**（物理禁 `devnet_overrides` 与 `0xF0`），按块高验收 4 节点 `4-of-4` 创世点火、首日 `Epoch #0`（`1,440 Blocks`）无空投冷启动、4 节点期间验证 `[25, 10k) QED` 中档题免外审锁顺滑放款（及 `< 25 QED` 2× 安全垫秒放）、扩容至 `≥ 8` 独立节点后检验 `≥ 5` 外部复审池旗舰大额放款、深层重算 Cut DAG 压测与 1 次完整 LIP Epoch Feature Gate 锁存激活（注：初创极早期由项目官方运营的核心全功能种子服务器提供高可用托底，复审庭保持极简 `(5, 4)` 不设特判，随社区节点自然扩充至 `≥ 7~8` 台平滑进入标准成熟去中心化模式）。
4. **Mainnet v1（`network = 1`）**：沿用 Testnet 通关的**同一套流程、7 字段结构与正式版二进制**（主网独立生成 `network = 1`、主网专属未来 BTC 创世熵与主网 4 台异地双栈归档种子清单，解决 `B08`），4 台种子签齐 `4-of-4 GENESIS_READY` 同步点火开放。

### 5.2 仓库工程边界
- **`lemmarium`**（统一主仓：Rust Cargo Workspace + 协议规范 + Lean 4.36.0 验证底座）：
  - `specs/`：全网技术规范与真理源（`SPEC-01..05`、`spec-vectors/` 黄金测试向量、`formal/` 零依赖 Lean 4.36.0 形式化定理库、`experiment.md` 实证记录）；
  - `docs/`：对外技术文档（[WHITEPAPER.md](../docs/WHITEPAPER.md)）；
  - `crates/`：`lemmarium-crypto`、`lemmarium-protocol`（纯 `#![no_std]`，对应 `SPEC-01`）、`lemmarium-common`（轻量共享 RPC 编解码/Zstd/文件工具）、`lemmarium-verifier`、`lemmarium-node`（对应 `SPEC-01..05`）、`lemmarium-cli`、`lemmascan`（无头归档 DA 浏览器索引 API 服务端）；
  - `harness/`（Lean 4.36.0 高安全验证底座）：`Lemmarium.Harness`、`Lemmarium.Shake`、`Lemmarium.GoalCheck`、`bwrap + lmr-seccomp-v1 + cgroup v2` 沙盒、多内核驱动与 3-of-5 多签 `mathlib-manifest.json` 打包工具（对应 `SPEC-02`）；
- **独立生态仓**：`lemmascan-web`（纯静态 React 19 + TypeScript 区块与形式化证明浏览器，托管至 CDN/Pages 直连任意 `lemmascan` `/api/v1/*` API 节点）及后续 `lemmarium-networks`（公网创世/恢复/运维配置）。
