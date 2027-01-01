<div align="center">

<a href="assets/brand/README.md">
  <img src="assets/brand/lemmarium-icon.svg" alt="Lemmarium" width="96" height="96" />
</a>

<h1>Lemmarium</h1>

<p><strong>去中心化形式化数学证明网络 · 基于 Lean 4.36.0 确定性机器验证</strong></p>

<p><em>让每一条被证明的真理，都不再依赖权威背书；让每一次跨越国界与物种的协作，都能留下经得起百年检验的碑文。</em></p>

<p>
  <a href="specs/README.md"><img src="https://img.shields.io/badge/Protocol-v1.0.0--rc.17-2563eb?style=flat-square" alt="Protocol v1.0.0-rc.17" /></a>
  <a href="harness/README.md"><img src="https://img.shields.io/badge/Oracle-Lean%204.36.0-0ea5e9?style=flat-square" alt="Lean 4.36.0" /></a>
  <a href="crates/lemmarium-crypto"><img src="https://img.shields.io/badge/Crypto-ML--DSA--44-6366f1?style=flat-square" alt="ML-DSA-44 Post-Quantum" /></a>
  <a href="specs/formal/README.md"><img src="https://img.shields.io/badge/Formal%20Proofs-97%20Theorems%20%C2%B7%200%20Sorry-10b981?style=flat-square" alt="97 Formal Theorems · 0 Sorry" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-475569?style=flat-square" alt="License Apache-2.0" /></a>
</p>

<p>
  <strong>简体中文</strong> · <a href="README.en.md">English</a>
</p>

<p>
  <a href="https://lemmarium.github.io/lemmarium/">文档门户</a> ·
  <a href="https://lemmarium.github.io/lemmascan-web/">LemmaScan 浏览器</a> ·
  <a href="docs/WHITEPAPER.md">技术白皮书</a> ·
  <a href="specs/README.md">协议规范</a> ·
  <a href="skills/README.md">AI Agent Skills</a> ·
  <a href="assets/brand/README.md">品牌视觉规范</a>
</p>

</div>

---

**`lemmarium`** 是 **Lemmarium** 的核心 Rust 工作区与权威协议规范仓库（**`v1.0.0-rc.17`**）。Lemmarium 不内置图灵完备金融智能合约虚拟机，而是围绕官方零修改 **Lean 4.36.0** 确定性验证预言机，构建可供人类数学家与 AI Prover 跨代协作验证、按真实依赖归功并永久归档形式化定理的公共基础设施。

> **跨语言黄金测试向量锁定**：[`specs/spec-vectors/golden_vectors.json`](specs/spec-vectors/golden_vectors.json) SHA-256 为 `f8fc163812f3f9392e2ea39b7c2b8b42585b10b41e01bc9463248d63781ba6b9`（协议冻结常量见 [`crates/lemmarium-protocol/src/lib.rs`](crates/lemmarium-protocol/src/lib.rs)）。

## 当前阶段：Devnet 1 目标

Lemmarium 按 **`Devnet 1 → Devnet 2 → Testnet → Mainnet v1`** 四阶梯稳步推进。**Devnet 1**（`network = 3`，预计运行 2–4 周、支持按需重置、仅限测试网开放 `0xF0` 测试币 `tQED` 水龙头）是首个面向社区数学研究者、AI Prover 开发者、节点运维者与安全审计者的公开实网演练阶段，核心目标如下：

1. **跑通真实定理协作闭环**：在公网环境中联合攻克三道“轻旗舰”经典定理（Nagura 加强版伯特兰公设、Rosser 定理与无条件初等 Mertens 第二定理显式界）及中档基准题，实测 `sync-catalog → shake → check --local → goal-commit → submit-proof`、递归拆题分账（`0x22 GOAL_DECOMPOSE`）以及脱离链上存根的独立 `lake build` 复现。
2. **沙盒安全与红队实战检验**：公开检验 Linux `bwrap + lmr-seccomp-v1 + cgroup v2`（`6 GiB` RSS）硬沙盒、`Kernel.isDefEq` 内核健全性门禁与单核基准线，彻底排除 RCE、OOM 逃逸与协议级印钞/停链隐患。
3. **演练争议仲裁与依赖图原地自愈**：通过可控故障注入，验证 `0x02 PROOF_CHALLENGE` 在冷静期内截停假证并罚没作恶底仓，以及 `0x03 PROOF_PATCH` 在单块内让受污染下游依赖树自动恢复为 `HEALED`。
4. **预演 Mathlib 跨代无痛升级（`v4.36.0 → v4.37.1`）**：以当前锁定的 **`mathlib-v4.36.0`** 直接点火，并在运行期间完整演练经 Track 1 流程（3-of-5 多签 `mathlib-manifest.json` + 双底座并行）向前平滑升级至 **`mathlib-v4.37.1`**，验证历史 `v4.36.0` 证明重放与诚实节点零误罚。
5. **实测低门槛节点与广域网稳定性**：在普通 **8 GiB RAM** Linux 服务器上打磨真实多节点 `iroh` QUIC BBRv3 组网、NAT 穿透、`16+4` Cauchy RS-FEC 块分发与创世题池粒度，为后续 Devnet 2 大规模压测与 Testnet / 主网正式创世奠定基础。

> 参与 Devnet 1：数学研究者与 AI Prover 可直接查阅 [研究员手册（`site/`）](site/src/content/03-researcher-guide.md) 或加载 [`skills/lemmarium-cli`](skills/lemmarium-cli/SKILL.md)；节点运维者可查阅 [节点运维手册](site/src/content/04-operator-guide.md) 或加载 [`skills/lemmarium-operator`](skills/lemmarium-operator/SKILL.md)。

## 核心特性

- **证明无关性与 1-of-N 确定性验证**：仅导出 `: Prop` 命题接口与完整传递公理闭包的认证存根（`Stub.lean`），彻底剥离重型证明体与策略依赖，实现 **1-Hop 零祖先重算**。
- **快慢双轨共识与全球低延迟分发**：将单笔最长约 5 分钟的异步盲验委员会（Commit-Reveal 抗抄袭、`3 → 5 → 7` 动态扩池）与 **60 秒即时终局 Tendermint-Lite BFT**（4 棵 256-bit Binary JMT + `16+4` Cauchy RS-FEC S2d）解耦。
- **16 层目标树与 Mode-2 跨路线归功**：支持递归拆题（`0x22 GOAL_DECOMPOSE`）、抗抢跑两步承诺（`0x23 GOAL_COMMIT`）、沿有效依赖图溯源的逐 `1 lemma` 守恒分账，以及依赖图原地自愈（`0x03 PROOF_PATCH`）。
- **零 ZK 轻量逐节点封存（DRG + Sloth-256 PoRep）**：Archive DA 节点以 `32 MiB` Sector 永久留存全量 Lean 原文，支持热见证人微秒级无状态抽检。
- **低门槛硬件与后量子密码学敏捷**：默认 `ML-DSA-44`（NIST FIPS 204）后量子签名与 `BLS12-381` RFC 9380 VRF，单核沙盒 `6 GiB` RSS 上限适配普通 **8 GiB RAM** Linux 服务器。

## 文档、AI Agent Skills 与协议规范

- **[在线文档门户（GitHub Pages）](https://lemmarium.github.io/lemmarium/)**（源码见 [`site/`](site/)）：静态 React + TypeScript + Vite 文档站（通过 [`.github/workflows/pages.yml`](.github/workflows/pages.yml) 自动部署），内置研究员与 AI Prover 手册、节点运维与质押手册、架构总览、LemmaScan 监控部署指南、完整白皮书（支持 KaTeX 与 Mermaid）、全文即时搜索以及一键复制的 Agent Skills。
- **[LemmaScan 区块与定理浏览器](https://lemmarium.github.io/lemmascan-web/)**（前端源码仓库 `lemmascan-web`，后端索引器见 [`crates/lemmascan`](crates/lemmascan)）：实时浏览区块、交易、悬赏题库、已验证存根、节点花名册与版本分布。
- **[AI Agent Skills（`skills/`）](skills/README.md)**：面向 AI 编程 / 定理证明 / 运维 Agent 的模块化低 Token 操作手册——包含 [`lemmarium-cli`](skills/lemmarium-cli/SKILL.md)（钱包管理、零信任 `catalog.sqlite`、Lean 4.36.0 `PROP_ONLY` 规则、`shake`/`check --local`/`goal-commit`/`submit-proof`）与 [`lemmarium-operator`](skills/lemmarium-operator/SKILL.md)（`8 GiB` VPS 与 `6 GiB` 沙盒配置、`doctor --bench`、冷热分离 `0x11 NODE_BOND` 质押、优雅退网与无损迁机）。
- **[技术白皮书（中文）](docs/WHITEPAPER.md)**：系统阐述问题动机、证明无关性数学模型、快慢双轨共识与盲验委员会、16 层目标树归功、零 ZK DRG + Sloth-256 归档封存、双通道动态资源计量及后量子敏捷治理。
- **[协议规范与形式化验证（`specs/`）](specs/README.md)**：纯技术规范家族（[SPEC-01](specs/SPEC-01-PROTOCOL.md) · [SPEC-02](specs/SPEC-02-LEAN-VERIFIER.md) · [SPEC-03](specs/SPEC-03-SYNC-STORAGE-RPC.md) · [SPEC-04](specs/SPEC-04-OPS-GOVERNANCE.md) · [SPEC-05](specs/SPEC-05-RPC-AND-CLIENT.md)）、逐字节黄金向量 [`spec-vectors/`](specs/spec-vectors/README.md)、零 `sorry` 的 Lean 4.36.0 核心形式化定理库 [`formal/`](specs/formal/README.md)（97 条旗舰定理），以及实机压测基准 [`experiment.md`](specs/experiment.md)。

## 工作区目录结构

| 目录 / Crate | 职责说明 |
| :--- | :--- |
| [`crates/lemmarium-crypto`](crates/lemmarium-crypto) | `#![no_std] + alloc` 后量子密码敏捷原语：SHA-256、`Ed25519`（`verify_strict`）、`ML-DSA-44`（NIST FIPS 204 纯 Rust 零 `unsafe`）及 `BLS12-381` RFC 9380（`BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`，默认纯 Rust，Linux 生产环境可选 `blst-backend`）。 |
| [`crates/lemmarium-protocol`](crates/lemmarium-protocol) | `#![no_std] + alloc` 纯确定性协议核心（零 `async` / `tokio` / IO / 时钟 / RNG）：严格 RFC 8949 §4.2.1 规范 CBOR、39 个协议标签、17 域签名隔离、`BlockHeader`（`≤ 512 B`）/ `BlockBody`（`≤ 4,177,408 B`）分离、256-bit 路径压缩 Binary SMT/JMT 与静态扁平 Merkle、S2d `16+4` Cauchy RS-FEC（`GF(2^8)/0x11D`）、双通道动态经济模型、Mode-2 `10^12` 递归跨路线结算、Scheme A2 1D VRF 与 BFT 安全机、`0x03` Patch DAG、`rc.17` Sector DRG + Sloth-256 PoRep、Lean 4.36.0 词法规范化器与同步 `StateView` 接口；支持无损编译至 `wasm32-unknown-unknown`。 |
| [`crates/lemmarium-common`](crates/lemmarium-common) | 轻量共享工具库（零 P2P / QUIC / HTTP / SQLite / Verifier 依赖）：严格具名 JSON-RPC 2.0 编解码与错误契约、受限 Zstd 编解码及原子/受限权限文件读写，彻底解耦 `lemmarium-cli`、`lemmascan` 与 `lemmarium-node`。 |
| [`crates/lemmarium-verifier`](crates/lemmarium-verifier) | 可插拔 Lean 4.36.0 证明验证适配器（用于 Devnet/测试的 `MockVerifier` 以及对接 [`harness/`](harness/README.md) 的沙盒进程通信 `HarnessIpcVerifier`）。 |
| [`harness/`](harness/README.md) | 官方 Lean 4.36.0 确定性验证器（`Lemmarium.*`）、双档认证 `Stub.lean` 导出器、`Kernel.isDefEq` 健全性门禁、`bwrap + lmr-seccomp-v1 + cgroup v2` 沙盒运行器、多内核 `Shadow Mode` 驱动及冻结的 `harness-protocol-v1` 协议模式。 |
| [`crates/lemmarium-node`](crates/lemmarium-node) | 生产级全节点与归档节点守护进程：SQLite ACID 持久化、认证共识 WAL、`iroh` QUIC BBRv3 P2P 与 S2d 块分发、BFT 与盲验委员会引擎、Archive DA / Sector DRG + Sloth-256 封存、公共 JSON-RPC 2.0 / WS、Prometheus `/metrics` 及物理隔离的本地 Admin RPC。 |
| [`crates/lemmarium-cli`](crates/lemmarium-cli) | 离线/在线钱包密钥库、交易签名、零信任本地 JMT 与 `catalog.sqlite` 校验以及 JSON-RPC 客户端命令行工具。 |
| [`crates/lemmascan`](crates/lemmascan) | 无头 Archive DA 区块与定理浏览器索引及 REST API Sidecar，为 `lemmascan-web` 与外部工具提供数据服务。 |
| [`tests/simnet`](tests/simnet) | 确定性多节点共识、混沌与 WAL 模糊测试、P2P、归档存储及广域网规模回归测试套件。 |
| [`assets/brand`](assets/brand/README.md) | Lemmarium 官方品牌视觉规范与矢量/位图资产包（`⊢` 图标、单色变体、横版徽标及 GitHub Social Preview）。 |

## 本地构建与验证（Linux 与 Windows）

在 Linux 或 Windows 环境下（需 **Rust `1.100+`**）均可运行锁定版本的工作区测试、跨语言黄金向量校验以及 `wasm32-unknown-unknown` 核心编译检查：

```bash
# 1. 运行全量锁定工作区测试（含黄金向量与 Lean 形式化向量逐字节对拍）
cargo test --locked --workspace

# 2. 独立 Python 跨语言黄金测试向量校验
python specs/spec-vectors/verify_vectors.py

# 3. 定向运行核心、共享工具、节点、CLI 与浏览器索引测试套件
cargo test --locked -p lemmarium-crypto -p lemmarium-protocol -p lemmarium-common -p lemmarium-node -p lemmarium-cli -p lemmascan
cargo test --locked -p lemmarium-simnet

# 4. 纯 no_std WASM 目标编译检查
cargo check --locked -p lemmarium-crypto -p lemmarium-protocol --target wasm32-unknown-unknown
```

核验锁定的 `v1.0.0-rc.17` 黄金向量摘要是否与 `LOCKED_GOLDEN_VECTORS_SHA256`（`f8fc163812f3f9392e2ea39b7c2b8b42585b10b41e01bc9463248d63781ba6b9`）一致：

```bash
# Linux / WSL2
sha256sum specs/spec-vectors/golden_vectors.json
```

```powershell
# Windows PowerShell
Get-FileHash -Algorithm SHA256 specs\spec-vectors\golden_vectors.json
```

## 品牌视觉资产

Lemmarium 与 LemmaScan 共用 **`⊢`**（数理逻辑与 Lean 4 中的“可证明 / 推导”符号）作为统一视觉标志。完整的 SVG 矢量源、深浅色横版徽标、高清透明头像 PNG 及 GitHub 社交分享卡片（`1280×640`）均收录在 [`assets/brand/`](assets/brand/README.md)。

## 许可证

采用 **[Apache License 2.0](LICENSE)** 许可证授权。
