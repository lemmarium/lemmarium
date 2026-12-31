# Lemmarium Protocol Specifications (`v1.0.0-rc.17`)

本目录为 **Lemmarium** 协议的唯一纯技术规范真理源，面向共识节点实现者、第三方验证内核作者、客户端/钱包 SDK 开发者与安全审计方。

> 协议设计动机、数学模型与架构概览请参阅 [../docs/WHITEPAPER.md](../docs/WHITEPAPER.md)。

## 规范分部索引

| 文档 / 目录 | 覆盖范围 | 对应实现模块 |
| :--- | :--- | :--- |
| [SPEC-01-PROTOCOL.md](SPEC-01-PROTOCOL.md) | 线协议、RFC 8949 Canonical CBOR、39 个协议标签、17 个签名域、`BlockHeader / BlockBody` 分离、8 阶段确定性状态机、4 棵 256-bit Binary JMT 状态树、Scheme A2 1D VRF、Tendermint-Lite BFT、模式二跨路线结算、双通道动态费率、`0x03` 补丁 DAG 与 `rc17` Sector DRG + Sloth-256 归档 PoRep | `crates/lemmarium-crypto`, `crates/lemmarium-protocol`, `crates/lemmarium-node` |
| [SPEC-02-LEAN-VERIFIER.md](SPEC-02-LEAN-VERIFIER.md) | Lean 4.36.0 源码词法规范化（插值栈）、静态预筛与 `bwrap + seccomp + cgroup v2` 防逃逸沙盒、Heartbeats / CU 确定性计量、双档 `export_profile`（`PROP_ONLY` / `SLIM_ROUTE_C`）、`Kernel.isDefEq` 健全性墙、具名 `Stub.lean`、题面匹配与 `0x03` 纯证明补丁 | `crates/lemmarium-verifier`, `harness/` |
| [SPEC-03-SYNC-STORAGE-RPC.md](SPEC-03-SYNC-STORAGE-RPC.md) | 单一 ALPN `/lemmarium/wire/1` 帧顶与流控、S2d `16+4` Cauchy RS-FEC 全球低延迟块分发、Archive DA 单副本 `256 MiB` 封存冷存储引擎、SQLite 热库与可信状态快照同步 | `crates/lemmarium-node::{net,sync,storage,archive}` |
| [SPEC-04-OPS-GOVERNANCE.md](SPEC-04-OPS-GOVERNANCE.md) | 不可变 Epoch 刻度、节点生命周期与底仓分流、无币 LIP Epoch Feature Gate 盲计票与三级运维预警、`mathlib-manifest.json` 3-of-5 确定性构建多签、4 节点创世点火与三层社会复活 SOP | `crates/lemmarium-node`, 运维工具链 |
| [SPEC-05-RPC-AND-CLIENT.md](SPEC-05-RPC-AND-CLIENT.md) | 纯 `O(1)` / 有界具名 JSON-RPC 2.0（11 公网方法 / 4 HTTP 路由，含 `lmr_getPeers`）、3 个 WebSocket 实时订阅、`GoalBundle / StubBundle` 零信任目录分片同步、轻客户端 256-bit JMT 验真与物理隔离本地管理面 | `crates/lemmarium-common`, `crates/lemmarium-node::{rpc,admin}`, `crates/lemmarium-cli`, `crates/lemmascan` |
| [spec-vectors/](spec-vectors/README.md) | 跨实现逐字节黄金测试向量（[golden_vectors.json](spec-vectors/golden_vectors.json)，锁定 SHA-256 `f8fc163812f3f9392e2ea39b7c2b8b42585b10b41e01bc9463248d63781ba6b9`）与独立 Python 校验器 [verify_vectors.py](spec-vectors/verify_vectors.py) | `crates/lemmarium-protocol/tests/golden_vectors_parity.rs` |
| [formal/](formal/README.md) | 零外部依赖的 **Lean 4.36.0** 核心机制形式化定理库（6 大核心模块、97 条旗舰定理 `0 sorry` 仅核心公理）及 6 套导出黄金向量 | `crates/lemmarium-protocol/tests/formal_vectors_parity.rs` |
| [experiment.md](experiment.md) | Phase 0 / M0 / M2 / M3 实机压测与标定实证记录（Stripped Mathlib、100 层 Stub 冷链、Heartbeats、沙盒红队、`iroh` QUIC BBRv3 与 `ip netns` 全球广域网压测） | 工程参数标定依据 |

## 一键一致性检验

```bash
# 1. 验证黄金测试向量集（Python 独立复算）
python specs/spec-vectors/verify_vectors.py

# 2. 验证 Rust 核心与黄金向量 + Lean 4 形式化向量的逐字节一致
cargo test --locked -p lemmarium-protocol --test golden_vectors_parity --test formal_vectors_parity

# 3. 验证 Lean 4.36.0 形式化定理库（需安装 elan / lean4 v4.36.0）
cd specs/formal && lake build && python verify_all_formal.py
```
