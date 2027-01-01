# Lemmarium 文档中心

> **让每一条被证明的真理，都不再依赖权威背书；让每一次跨越国界与物种的协作，都能留下经得起百年检验的碑文。**

**Lemmarium**（`v1.0.0-rc.17`）是一套专为**形式化数学协作、确定性机器验证与永久源码归档**设计的去中心化协议。它不内置图灵完备金融智能合约虚拟机，而是围绕 **Lean 4.36.0** 唯一确定性验证预言机，把全网算力、带宽与存储聚焦于构建人类与 AI 跨代共享的公共形式化定理基础设施。

---

## 快速入口：按你的角色开始

| 你的角色 | 推荐路径 | 你将完成什么 |
| :--- | :--- | :--- |
| **数学研究员 / AI Prover** | [研究员与 AI Prover 手册](#/guide/researcher) | 安装 `lemmarium-cli`、同步零信任 `catalog.sqlite`、用 `shake` / `check --local` 离线验证 Lean 4.36.0 证明并结题领赏 |
| **验证 / 归档节点运维者** | [节点运维与质押手册](#/guide/operator) | 在 8 GiB+ Linux 服务器安装 471.8 MiB Mathlib 底座、通过 `doctor --bench`、冷热分离质押 `0x11 NODE_BOND` 并网及无损迁机 |
| **浏览器与基础设施部署者** | [LemmaScan 与监控指南](#/guide/explorer) | 启动无头索引 API `lemmascan`、配置 Caddy TLS 反代与 Prometheus 告警、托管静态前端 `lemmascan-web` |
| **AI Agent 开发者** | [Agent Skills 接入指南](#/skills) | 一键把 `lemmarium-cli` 与 `lemmarium-operator` 两套模块化 `SKILL.md` 挂载到 Claude Code / Codex / Cursor / OpenClaw |
| **协议研究者 / 审计者** | [技术白皮书](#/whitepaper) · [规范与形式化验证索引](#/specs) | 深入阅读完整数学公式推导、`SPEC-01..05` 规范、锁定黄金向量与 97 条 0-sorry Lean 4.36.0 形式化证明 |

### 实时公共 Devnet 入口（开箱即体验）

- **公共 RPC / WebSocket**：`https://devnet-api.lemmarium.org`（`lemmarium-cli` 默认内置，无需手配 `--rpc`）
- **LemmaScan 区块链浏览器**：[lemmarium.github.io/lemmascan-web](https://lemmarium.github.io/lemmascan-web/)（默认直连 `https://devnet-scan.lemmarium.org`，可浏览实时区块、92 道官方悬赏题与节点名册）
- **创世包与 Mathlib 镜像（R2）**：`https://r2.lemmarium.org/networks/devnet/` · `https://r2.lemmarium.org/mathlib/v4.36.0/`

---

## 六大核心原语一览

1. **证明无关性与认证存根（`Stub.lean`）**：仅导出 `: Prop` 命题类型签名与完整传递公理闭包（剥离证明体与策略依赖），100 层深链冷重放仅需 `14.19 s`，实现 **1-Hop 零祖先重算** 与 **1-of-N 确定性健全性**。
2. **快慢双轨共识**：异步盲验委员会（`m = 3, k = 2`，两步 Commit-Reveal 抗抄袭、单调 `3 → 5 → 7` 扩池，承载单笔最长 ~5 分钟重型 Lean 核验）与 **60 秒即时终局 Tendermint-Lite BFT**（4 棵 256-bit Binary JMT + `16+4` Cauchy RS-FEC S2d 全球分发）彻底解耦。
3. **16 层目标树与 Mode-2 跨路线归功**：支持递归拆题（`0x22 GOAL_DECOMPOSE`，当场校验柯里化桥接证明 $Q_1 \to \dots \to Q_m \to P$）、抗抢跑两步承诺（`0x23 GOAL_COMMIT`）与沿真实有效依赖图溯源的逐 `1 lemma` 守恒归功。
4. **独立复审庭与原地依赖图自愈（`0x03 PROOF_PATCH`）**：高额悬赏挂钩冷静期与 5-of-4 独立复审庭；坏根一旦被保持相同接口哈希的新证明替换，整棵受污染下游依赖树单块内自动切换为 `HEALED`。
5. **零 ZK 轻量逐节点封存（DRG + Sloth-256 PoRep）**：Archive DA 节点以 `32 MiB` Sector 与节点专属延迟编码永久保存全量 Lean 原文，每 5 块接受热见证人 `3 µs` 无状态抽检。
6. **低门槛硬件、后量子敏捷与无币治理**：单核沙盒默认单通道串行（`node.json` `verifier.verify_lanes = 1`、`MemoryMax=6G`、`512 MiB` 热缓存），普通 **8 GiB RAM** Linux 云服务器即可稳定运行；默认使用 NIST FIPS 204 **`ML-DSA-44`** 后量子签名与 1 活跃节点 1 票的无币 80% 盲计票治理。

---

## 核心协议参数速览（`v1.0.0-rc.17`）

| 参数项 | 规范取值 | 说明 |
| :--- | :--- | :--- |
| **验证内核（Reference Oracle）** | 官方零修改 **Lean `v4.36.0`** | 单线程同步模式 `-j 1 -DElab.async=false` |
| **底座包（Stripped Mathlib）** | `471.8 MiB`（`.tar.zst`）→ `2.14 GiB` | 剔除 `.olean.private`，36,583 文件 Merkle 根锁定 |
| **创世导出档位 (`export_profile`)** | `0`（`PROP_ONLY`） | 仅允许导出 `1..=128` 条公开 `: Prop` 定理/引理 |
| **计量单位** | `1 QED = 1,000,000,000 lemma` | 所有链上金额与费率以 `u64` 整数 `lemma` 精确计算 |
| **出块节奏与终局性** | **60 秒 / 块** · 即时终局 | Tendermint-Lite BFT，`W ∈ {4, 5}`，无概率分叉 |
| **默认沙盒资源墙** | 单通道 `6 GiB` RSS · `verify_lanes = 1` | `bwrap + lmr-seccomp-v1 + cgroup v2` 硬隔离 |
| **节点质押底仓（`0x11 NODE_BOND`）** | 创世底线 `25 QED` | 抗女巫纯经济底仓，优雅退网后 24 小时原路退还 |
| **单核基准红线（`doctor --bench`）** | `≤ 2,449 ms/CU` | 目标参考基线 `2,041 ms/CU` |
| **默认签名算法** | **`ML-DSA-44`**（Ed25519 兼容保留） | 17 域严格隔离，含 `BLS12-381` RFC 9380 每块 VRF 揭示 |
| **黄金测试向量 SHA-256** | `f8fc1638...81ba6b9` | Rust / Python / Lean 三端逐字节锁定一致 |
