# 协议规范、形式化验证与黄金测试向量索引

Lemmarium 的规范体系（**`v1.0.0-rc.17`**）全部收录在主仓库 [`specs/`](specs/README.md) 目录中，由规范文本、逐字节锁定黄金测试向量、零依赖 Lean 4.36.0 形式化证明库与实机基准四部分组成。

---

## 1. 五份核心技术规范（`SPEC-01` – `SPEC-05`）

| 规范文档 | 核心覆盖范围 |
| :--- | :--- |
| **[`SPEC-01-PROTOCOL.md`](specs/SPEC-01-PROTOCOL.md)** | 密码学敏捷性（17 签名域、`ML-DSA-44` / `Ed25519` / `BLS12-381`）、严格 RFC 8949 Canonical CBOR、39 个协议标签、快慢双轨共识与 Tendermint-Lite BFT、4 棵 256-bit JMT 状态机、16 层目标树与 Mode-2 归功、`0x03` 原地自愈、双通道动态费率与抗女巫闭环 |
| **[`SPEC-02-LEAN-VERIFIER.md`](specs/SPEC-02-LEAN-VERIFIER.md)** | Lean 4.36.0 Reference Oracle、插值栈词法规范化器、静态预筛、`PROP_ONLY` / `SLIM_ROUTE_C` 双档 `Stub.lean` 导出与 `Kernel.isDefEq` 健全性墙、`bwrap + lmr-seccomp-v1 + cgroup v2`（`6 GiB` RSS）硬沙盒、`Shadow Mode` 多内核差分审计与冻结 `harness-protocol-v1` |
| **[`SPEC-03-SYNC-STORAGE-RPC.md`](specs/SPEC-03-SYNC-STORAGE-RPC.md)** | `iroh` QUIC BBRv3 P2P 网络、双隔离 Gossip 主题、`16+4` Cauchy RS-FEC S2d 块分发、SQLite ACID 存储、认证 `consensus.wal`、Archive DA `32 MiB` Sector DRG + Sloth-256 PoRep 与每 5 块无状态抽检 |
| **[`SPEC-04-OPS-GOVERNANCE.md`](specs/SPEC-04-OPS-GOVERNANCE.md)** | 认证硬件基线与 `doctor --bench`、Stripped Mathlib 多签底座打包与原子安装、多方零私钥创世仪式、无币 1 节点 1 票 80% 盲计票 LIP 治理与 Layer-3 应急社会恢复（`recovery.toml`） |
| **[`SPEC-05-RPC-AND-CLIENT.md`](specs/SPEC-05-RPC-AND-CLIENT.md)** | 11 个 `O(1)` / 有界 Public JSON-RPC 2.0 / WS 方法（含 `lmr_getPeers`）、静态分片 `GoalBundle / StubBundle` 零信任目录水龙头、物理隔离的 `127.0.0.1` Admin RPC 与 `lemmarium-cli` 轻客户端规范 |

---

## 2. 零依赖 Lean 4.36.0 形式化证明库（`specs/formal/`）

协议最关键的六大确定性状态机均已使用纯 Lean 4.36.0（**零第三方依赖、97 条核心定理、`0 sorry`**）完成机检形式化证明：

- **BFT 法定交集与活性**（$W \ge 3f + 1 \implies 2Q(W) - W \ge f + 1$，同高永不双终局、必定可提取作恶证据）；
- **1D VRF 排列无关性**（任意 $n!$ 候选排列排序输出逐席一致）；
- **快路径盲验委员会防蹭签与单调扩池**；
- **Cut-DAG `0x03 PROOF_PATCH` 污染不动点与无环自愈**；
- **Mode-2 16 层递归跨路线归功逐 `1 lemma` 严格守恒与零 `u128` 溢出**；
- **目标竞争全序 `cand_key` 与曲线 A 防爆棘轮押金单调性**。

详见 [`specs/formal/README.md`](specs/formal/README.md)。

---

## 3. 锁定黄金测试向量与实机基准

- **跨语言黄金测试向量**：[`specs/spec-vectors/golden_vectors.json`](specs/spec-vectors/golden_vectors.json)
  - 锁定 SHA-256：`f8fc163812f3f9392e2ea39b7c2b8b42585b10b41e01bc9463248d63781ba6b9`
  - 覆盖 Canonical CBOR 编码、17 域签名前像、JMT 状态根、RS-FEC 编码、1D VRF、Mode-2 结算与 Sloth-256 延迟编码，并由 Rust 测试套件与独立 Python 脚本（`specs/spec-vectors/verify_vectors.py`）双向锁死。
- **实机性能实证报告**：[`specs/experiment.md`](specs/experiment.md)
  - 记录 Stripped Mathlib 100 层深链 `Stub.lean` 冷重编（`14.19 s`）、重计算证明与沙盒 RSS 曲线、六大洲 `1,000 ms` RTT / `5%` 丢包下 `3.98 MiB` 满块 S2d 分发（`P99 4.46 ~ 5.92 s`）以及 Sloth-256 封存与 `3 µs` 抽检基准数据。

---

## 4. 本地一键复验整仓一致性

```bash
# 1. 运行全量 Rust 锁定测试套件（含黄金向量与形式化参数对齐检查）
cargo test --locked --workspace

# 2. 独立 Python 黄金向量复验
python3 specs/spec-vectors/verify_vectors.py

# 3. 校验无 std 的核心协议可纯净编译至 WebAssembly
cargo check --locked -p lemmarium-crypto -p lemmarium-protocol --target wasm32-unknown-unknown

# 4. 校验黄金向量字节摘要
sha256sum specs/spec-vectors/golden_vectors.json
```
