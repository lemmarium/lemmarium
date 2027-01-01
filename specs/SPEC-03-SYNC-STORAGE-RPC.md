# `[SPEC-03]` Lemmarium 同步协议、可信状态快照与冷热存储引擎规范（对外 RPC 见 `SPEC-05`）

> **版本**：`v1.0.0-rc.17`（规范家族分部 03 · `crates/lemmarium-node::{net,sync,storage,archive}` 唯一事实源 · 对齐 `rc11..rc16` 后量子密码学敏捷、256-bit JMT、S2d 全球网块分发、`BlockHeader / BlockBody` 分离、QUIC BBRv3 压测与 `SPEC-05` 拆分，并于 **`rc17` 升级归档冷存储引擎为单副本 `256 MiB` (`8 × 32 MiB`) Sector DRG + Sloth-256 封存包（`archive/pack_*.sealed` + `< 32 MiB` `archive/tail.zst`，约 40 inode/年、按需 `~75 MiB/s` 内存还原明文重压 Wire `level = 3` Zstd，彻底根治空盘代理外挂与同盘女巫）**）  
> **所属规范家族**：
> - 分部 01：[SPEC-01-PROTOCOL.md](SPEC-01-PROTOCOL.md)（线协议、Canonical CBOR、39 个类型标签 [10 交易动作 + 29 顶层线/广播帧]、17 签名域、8 阶段状态机与 4 棵 Merkle 树）
> - 分部 02：[SPEC-02-LEAN-VERIFIER.md](SPEC-02-LEAN-VERIFIER.md)（Lean 4 验证器、具名存根、题面匹配、纯证明补丁与沙盒）
> - **分部 03（本文）**：`SPEC-03-SYNC-STORAGE-RPC.md`（传输流控、DA 乱序交付、冷热存储与预算、可信状态快照同步；原 §4.2 / §5 对外 RPC 与客户端细则已升格独立至分部 05）
> - 分部 04：[SPEC-04-OPS-GOVERNANCE.md](SPEC-04-OPS-GOVERNANCE.md)（经济参数表、LIP 治理、3-of-5 多签与创世/复活运维手册）
> - 分部 05：[SPEC-05-RPC-AND-CLIENT.md](SPEC-05-RPC-AND-CLIENT.md)（对外纯 `O(1)` 具名 JSON-RPC 2.0、WebSocket 订阅、`GoalBundle / StubBundle` 零信任目录同步、轻客户端验真与本地管理面物理隔离）
> - 配套向量：[spec-vectors/README.md](spec-vectors/README.md) · 形式化基准：[formal/README.md](formal/README.md) · 实证数据：[experiment.md](experiment.md)
>
> **解决审计条目**：全面收口 Wave-3 独立审计中的 **`H05 / H06 / H07 / H08 / H09 / H12`（网络、RPC 与管理面部分）及 `§7.2 item 5`**。

---

## 1. 传输流状态机、全量帧顶与背压调度（解决 `H07`）

### 1.1 单一业务 ALPN `/lemmarium/wire/1` 帧长度与响应契约（与 `SPEC-01 §0.3` 100% 统一，解决 `N01`）
所有双向流（`open_bi`）承载单次请求/投递与**单次回执**，帧格式为 `u32_be(body_len) || u8(msg_tag) || CanonicalCBOR(payload)`，其中 **`body_len = 1 + len(CanonicalCBOR(payload))`**（**含 1 字节 `msg_tag`，不含前导 4 字节 `body_len`，也不含响应状态前缀字节 `0x00`**）。全协议统一 1 字节传输状态码：**`0x00 = OK`、`0x01 = NOT_FOUND`、`0x02 = INVALID_MSG`、`0x03 = BUSY_OR_FULL`、`0x04 = VERSION_OR_CHAIN_MISMATCH`**。

| 通道 / Tag 范围 | 开流方 → 接收方 | 帧顶 `body_len` 上限 | 回复语义（单流仅回一次） | 超时与重试策略 |
| :--- | :--- | :---: | :--- | :--- |
| **`0x40 PEER_HELLO`** | 建连方 ↔ 监听方（Stream 0 必经） | **`8 KiB`** (`8,192 B`) | 对称直接回写 `Frame(0x40)`（无状态前缀，含 `LMR_PEER_HELLO_V1` 签名绑定 `iroh EndpointId ↔ NodeId`）；不匹配即断链 | `3 s` 握手超时；非本链/不兼容版本立即断连；**单纯高度落后绝不断连**，正常进入同步态 |
| **`0x31..0x32` 控制包** | 节点 → 当块全部 $W$ 见证人 | `16 KiB` (`16,384 B`) | 单字节状态码 `0x00..0x04` | `5 s` 超时；`0x03 BUSY_OR_FULL` 换下一见证人重试（节点入册已迁至 `0x11 NODE_BOND` 经 `0x64` 转发；本地 P2P 出站选邻按 `/16` 与 ASN 多样性防日食攻击，绝不上链） |
| **`0x50 COMMITTEE_PROPOSE`** | 入口 RPC → 抽中委员会成员 | `256 KiB` (`262,144 B`) | 单字节状态码 `0x00..0x04` | `5 s` 超时；仅发送至当轮活跃池（V1 **`3 / 5 / 7`**，未来 LIP 可升 `5 / 7 / 9`） |
| **`0x51 COMMITTEE_COMMIT`** | 委员会成员互投（两步直连，`0x52` 退役） | **`8 KiB`** (`8,192 B`) | 单字节状态码 `0x00..0x04` | `3 s` 超时；按 **`(tx_cid, attempt, checker_node_id)`** 幂等去重；本地收齐 `≥ k` 份即直发 `0x53` |
| **`0x53 COMMITTEE_REVEAL`** | 委员会成员 → 已发 `0x51` 的同组成员 & RPC | `64 KiB` (`65,536 B`) | 单字节状态码 `0x00..0x04` | `5 s` 超时；**仅单播给已发有效 `0x51` 的同组节点与入口 RPC（防蹭签）**；打包人严格执行同结论 `0x80 / 0x81` 先到先收不可替换（异结论亦以首个合法入块 `cert_hash` 为准） |
| **`0x55 / 0x56` 复审投票与证书** | 独立复审庭（V1 `5` 人 `≥ 4/5`）互投 → 当块全部 $W$ 见证人 | **`0x55 ≤ 8 KiB` / `0x56 ≤ 32 KiB`** | 单字节状态码 `0x00..0x04` | `5 s` 超时；`0x55` 单票按 **`(case_id, panel_height, panel_epoch, reviewer_node_id)`** 去重；`0x56` 证书按 **`(ruling_hash, sorted_signers)`** 幂等去重并优先保留签者数更多或字典序更小者 |
| **`0x60 GENESIS_READY`** | 创世/复活种子两两互发 | **`8 KiB`** (`8,192 B`) | 单字节状态码 `0x00..0x04` | 点火前每 `2 s` 幂等重试直至全签 |
| **`0x61 BLOCK_PROPOSE`** | 当轮提议人 → 见证人集合 | **`8 MiB`**（`8,388,608 B`；`r=0` 强制 `≤ 8,372,224 B` 留 `16 KiB` 重提余量） | 单字节状态码 `0x00..0x04` | 大帧传输 **`25 s`** 写超时（小帧控制 `3 s`）；重提案按 Geo-RTT 由近及远以 `concurrency = 2` 节拍下发（防 4 路并发撑爆 `40 Mbps` 上行）；本地保留已验证原始 `0x61` 负载直至高度 `h` 终局 |
| **`0x62 / 0x63` 投票** | 见证人两两互投 | **`8 KiB`** (`8,192 B`) | 单字节状态码 `0x00..0x04` | `2 s` 超时；指数轮次退避 `min(60 s, 8 s × 1.5^r)` 推进 `r+1` |
| **`0x64 LEDGER_TX_FORWARD`** | 入口 RPC → **当块全部 $W$ 见证人** | **`16,400 B`** (`16 KiB + 16 B`) | 单字节状态码 `0x00..0x04` | `3 s` 超时；预留 `+16 B` 帧开销完整承载顶格 `16 KiB` `TxHeader`，并发幂等广播至全部 $W$ 名见证人防换轮丢单 |
| **`0x65 WANT_PROPOSAL`** | 见证人 → 见证人极简纯拉取换轮提案 | **`1 KiB`** (`1,024 B`) | 命中直回 `0x00 \|\| Frame(0x61)`（`≤ 8 MiB`），未命中回 `0x01` | `3 s` 状态头超时 / 大帧体 **`25 s`** 读超时（失败按 Geo-RTT 换下一投票签者重试）；支持 `≥ f + 1` 早期见证者接力与满 `Q` 独立去重重试；零双分支封装 |
| **`0x66 DOUBLE_SIGN_REPORT`** | 任意节点 → 当块全部 $W$ 见证人 | **`16 KiB`** (`16,384 B`) | 单字节状态码 `0x00..0x04` | `5 s` 超时；直接携带两张冲突 `ML-DSA-44 / Ed25519` 投票与 `LMR_WHISTLEBLOWER_V1` 签名 |
| **`0x70..0x75` 单跳补拉** | 缺失方 → RPC / 归档 / 邻居 | **`8 MiB`** (`8,388,608 B`) | `0x00 \|\| 对应响应帧` 或 `0x01..0x04` | 大帧 **`25 s`** 超时（状态头 `3 s`）；`0x74` 滞后补块须受 `h_local < max_seen_peer_height`（由 `0x40` 与 `0x82` 维护）门控；按 §2.4 防零进展分页与退避 |
| **`0x76 ARCHIVE_AUDIT_PROOF`** | 归档节点 → **当块全部 $W$ 见证人** | **`16 KiB` (`16,384 B`)** | 单字节状态码 `0x00..0x04` | `5 s` 超时；并发直推全部 $W$ 名见证人防换轮丢失（`rc17` 承载 `4 KiB` 分片 + `SealAuditProof` + `ML-DSA-44` 签名） |
| **`0x77 DA_PUSH_SOURCE`** | 聚合者 / RPC / 持有者 → 归档（`0x02` 证据另推非归档见证人） | `256 KiB` (`262,144 B`) | 归档：`0x00 \|\| 0x78 DA_RECEIPT` 或 `0x01..0x04`；**非归档见证人收 `0x02` (`role = 5`) 仅回单字节 `0x00`**（解决 `N03`） | `8 s` 超时；**单流仅回一次**；对 `0x02` 类型 5 按 **`blob_index = 0..=32`** 逐项推齐；`0x77` 整包 `≤ 256 KiB` |
| **`0x78 DA_RECEIPT`（异步直推）** | 归档节点 → 当块全部 $W$ 见证人 | **`8 KiB`** (`8,192 B`) | 单字节状态码 `0x00..0x04` | `3 s` 超时；幂等投递 |
| **`0x79 BLOCK_SHARD_PUSH`** | 提议人 / 已验分片持有者 → 低 RTT 直连邻居（Lane 0） | **`320 KiB`** (`327,680 B`) | 单字节状态码 `0x00..0x04` | `3 s` 超时；先校验 `0x82`（`FinalityCert` + `LMR_BLOCK_ANNOUNCE_V1`）与 `SHA256(shard_bytes) == shard_hashes[i]` 后方可落缓存或 Cut-Through 直推 `1..=2` 邻居（复推置 `announce_opt = null`），失败返 `0x02` |
| **`0x7A BLOCK_SHARD_SYNC`** | 节点 ↔ 直连邻居（Lane 0，`mode 1 HAVE` / `mode 2 WANT_SHARD`） | 请求 **`1 KiB`** / 响应 **`320 KiB`** | `HAVE` 返单字节 `0x00`；`WANT_SHARD` 返 `0x00 \|\| Frame(0x79, announce_opt=null)` 或 `0x01 / 0x03` | 状态头 `3 s` / 分片体 `6 s` 超时；**`100 ms` 定时 + `0x7A(HAVE)` 事件驱动**按非提议者同区近邻（`≤ 250 ms`）优先补拉（**每邻居并发 `= 1`**、本机在途拉片窗 `≤ 6`、**全局上传槽 `= 8`** 且持槽至流排空/`4 s`、严格遵守 `peer_backoff_until`）；收齐任意 `k` 片即本地 RS 解码重建全 `k+r` 片，超时 `> max(6 s, 6 × median_rtt)` 降级 `0x74 WANT_BLOCK` |
| **`0x80 / 0x81` (`TopicId_tx`) & `0x82` (`TopicId_blk`) Gossip** | 全网 `iroh-gossip` 双隔离主题广播 | **`TopicId_tx`：`0x80 ≤ 256 KiB`、`0x81 ≤ 64 KiB`（`max_msg = 256 KiB + 1 KiB`）<br>`TopicId_blk`：`0x82 ≤ 32 KiB`（`max_msg = 32 KiB + 1 KiB`，队列锁死 `1 MiB/peer`）** | 无回复（单向广播） | **`iroh-gossip` 无应用转发前钩子**：靠小消息硬顶约束转发放大，应用层在异步工作池内强制先验 `required_votes`（`0x82` 另验 `LMR_BLOCK_ANNOUNCE_V1`）后再入池或启动 `0x79 / 0x7A` 分片存储/补拉；双主题强制 `subscription_capacity >= 2048` 防 `Event::Lagged`；缺历史快照时限量暂存并触发 `0x74` 追块，绝不误封诚实转发者 |

> **关键不变量**：任意对端返回 `0x03 BUSY_OR_FULL`、超时或断流**绝不构成扣费、惩罚或罚没依据**；公网中继或入口可选开启的 `10 ms` 抗建连洪泛 PoW 仅属于运维信令层，**严禁混入 `/lemmarium/wire/1` 共识握手 `0x40`**。

### 1.2 优先级车道、QUIC BBR、本地 Geo-RTT 选邻与内存背压配额（`rc13` S2d · 解决 `N06`）
每台 `lemmarium-node` 必须实施以下纯本地传输优化与三级严格隔离的入站/出站调度（**严禁将 IP、RTT 或地理标签写入区块或状态树**）：
- **强制启用 QUIC BBRv3 拥塞控制与长连接空闲退化防护（`rc15` 实证红线）**：配置底层 `iroh` / `noq` QUIC 传输参数默认启用 **BBRv3**（替代默认 CUBIC），避免 `2%–5%` 全球广域网随机丢包与 `500–1,000 ms` 跨洲 RTT 下 TCP/CUBIC 吞吐塌方至 `< 200 kbps`；**工程实现铁律**：针对区块链 P2P 长连接在数十秒只传 `200–500 B` 投票/心跳后突发 `3–4 MiB` 大区块的场景，必须配置 `initial_window ≥ 64 KiB`、`send_window = 8 MiB` 并确保在发包侧正确处理 `MarkConnectionAppLimited`（修复 `noq-proto 1.7.0` 仅在 `on_end_acks` 标 `app_limited` 导致空闲后误退出 `Startup` 将带宽锁死在 `~50 KB/s` 的上游缺陷）；
- **RFC 9218 流优先级与 `incremental` 语义（`rc15` 实证红线）**：同一 QUIC 连接内按 RFC 9218 显式设置流优先级：控制小帧（`≤ 16 KiB` 投票/握手/`HAVE`/`0x65` 请求）设 **`prio = +10, incremental = false`**（严格 FIFO 最低单帧延迟）；S2d `0x79 / 0x7A` 分片流设 **`prio = 0, incremental = true`**（**必须开启增量交错**，防止 Wave-1 `261 KiB` 推送流饿死同连接上 `WantShard` 的 1 字节 `StreamStatus::Ok` 回执头）；Lane 2 `0x74 / 0x75` 历史同步兜底流设 **`prio = -5, incremental = false`**；
- **Geo-RTT 感知出站选邻与防日食多样性（纯本地策略）**：默认最大活跃对等连接 `64`（**可用时**通过 `bootstrap.toml` 自动保底维护至少 `2` 台公网归档节点，与零/低归档降级模式一致，解决 `B04`）、单对端最大并发流 `8`、单对端在途缓冲 `≤ 8 MiB`、全局网络入站缓冲 `≤ 128 MiB`、并发 Zstd 解压信号量 `≤ max(4, num_cpus)`；在构建出站直连邻表与 S2d 分片转发集合时，按本地实测 QUIC SRTT / `0x40` RTT 将出站槽位划分为 **`~75%` 低 RTT 同区域近邻**（消除无谓跨洲往返，将 3,000 节点跨洲跳数压缩至 `1` 跳）+ **`~25%` 跨 `/16` 与跨 ASN 随机全球长距桥接邻居**（同时防区域日食隔离并打通洲际 1 跳直达桥）；
- **三级优先级车道（严格抢占 + Lane 1 主动限流让道，经 `m2-gossip-bench` S4 实证实锤，解决 `N05 / N06`）**：
  - **Lane 0（最高优 · 最低保障 40%，活跃时可动态抢占至 100% 物理带宽！）**：当前高度 `0x61 / 0x62 / 0x63 / 0x65` 共识消息、`TopicId_blk` 的 `0x82 BLOCK_FINALIZED_ANNOUNCE`、最新高度 `H_local + 1` 的 **`0x79 BLOCK_SHARD_PUSH` / `0x7A BLOCK_SHARD_SYNC`** 以及**当轮验块/投票必需的有界 `0x70` 精确补拉**（仅限当轮候选块 `executed_tx_refs` 缺失记录；换轮切换至更高 `round` 或收到终局块时立即取消作废的旧轮 `0x70` 在途拉取！）；**当本机处于活跃 tip 块分片推拉期（`0x79 / 0x7A` 仍有在途块）或当轮 `0x61` 提案期，必须通过出向令牌桶主动将 Lane 1 `0x80` 转发速率节流至余量带宽，防止高频满载 `0x80`（`8.53 TX/s × 138 KiB ≈ 23.5 Mbps`）在 `40 Mbps` 家宽上挤爆 8 秒出块红线**；
  - **Lane 1（中优 · 常态保障 40%）**：活跃委员会 `0x50 / 0x51 / 0x53 / 0x55 / 0x56`、`0x64 / 0x66`、`0x76 / 0x77 / 0x78` 与 `TopicId_tx` 的 `0x80 / 0x81`；
  - **Lane 2（低优 · 保障 20%，过载优先返 `0x03 BUSY_OR_FULL`）**：普通历史追块同步 `0x74 / 0x75`、非当轮 `0x70 / 0x72` 补拉、过期高度分片请求与状态快照分片下载。
  - **提议人冷补拉候选块字节护栏（解决 `N05`）**：组装 `0x61` 候选块时，提议人优先纳入已在 `TopicId_tx` 预扩散 `≥ 1 s` 的记录，并对尚未确认广泛扩散的新近冷记录实施单块预估冷缺件预算保护（建议单轮冷补齐总量控制在本节点出向/骨干带宽 `≤ 4 s` 吞吐内），确保 `8 s` 轮次内 `P99` 稳定完成投票。
- **Gossip `subscription_capacity >= 2048` 异步解耦与 `Lagged` 恢复**：`TopicId_tx` 与 `TopicId_blk` 均强制以 `JoinOptions::subscription_capacity >= 2048` 加入，且接收任务仅执行零阻塞入队至有界异步验签池（`m2-gossip-bench` 实测 `512` 笔突发下可将 `Event::Lagged` 由 `173` 次降至 `0` 次）；万一极端过载仍触发 `Lagged`，节点立即记账最后可信终局高度 `H_local`，经 Lane 2 按 `0x74 WANT_BLOCK(H_local + 1)` 顺序追块并合批去重重复拉取请求。

---

## 2. 源码 DA 乱序交付、归档重试与 `ArchivableList` 确定性索引（解决 `H06 / C12 / N02`）

### 2.1 `0x77 DA_PUSH_SOURCE` 单流一回包状态机与 `0x02` 挑战证据分流（解决 `N02`）
因 `0x77` 单播直推可能早于 `0x80 COMMITTEE_CONFIRM` Gossip 抵达归档节点，归档节点必须执行以下确定性状态机（**每条 `0x77` 双向流严格仅回复 1 次后关闭写半部**）：
1. **结构与完整性校验**：流式解压 `0x77` 携带的 `[tx_header, blobs]`，校验 `tx_header` 钱包签名与 `tx_cid`，并按 `tx_header.content_manifest` 逐项核对 `blobs[i]` 的 `SHA256 == cid`、`raw_bytes`、`chunk_root` 及角色合法性——任一项缺项、越界、重复或哈希不符立即回 `0x02 INVALID_MSG` 关流且**绝不签收**；
2. **`0x02 PROOF_CHALLENGE`（`role = 5`）证据直推分流与非归档见证人回执（解决 `N02 / N03`）**：若 `tx_header` 动作为 `0x02` 且携带 `role = 5` 挑战证据，接收方核对钱包签名、余额/滑窗与 `chunk_root` 后：
   - **归档节点（`is_archive == true`）**：存入挑战证据暂存池（保留直至 `Block[filed_block]` 终局转入永久归档与 `ArchivableList`，或至 `local_head > tx_header.block_ref + params.tx_inclusion_window_blocks` 确定越窗后释放，**不依赖易在停等期误清的固定 `300 s` 墙钟 TTL**），单流回写 **`0x00 || 0x78 DA_RECEIPT`** 作为证据可拉取回执（绝不等待编译 `0x80`、绝不写入 `da_confirmed_txs`）；
   - **非归档见证人（`is_archive == false`）**：存入见证人挑战证据缓冲（同样保留至 `Block[filed_block]` 终局或越窗释放；当全网 `< 2` 台在线归档或 `0` 台归档时，由见证人持续留存直至该 `case_id` 终裁结案供复审者经 `0x72 WANT_SOURCE(tx_cid, blob_index)` 按 `0..=32` 逐项拉取），**单流仅回写单字节 `0x00` 即关闭写半部**（绝不伪造归档 `0x78` 帧）！
   - **`0x73` 未命中两级区分（解决 `N03`）**：对端完全无该 `(tx_cid, blob_index)` 索引时直接返外层 **`0x01 NOT_FOUND`**；热节点知晓该索引但已淘汰原始正文时返 **`0x00 || Frame(0x73, blob_zstd = null)`**。
3. **编译交易未见 `0x80` 时的有界暂存**：对 `0x01 / 0x03 / 0x20 / 0x22`，若本地尚未收到匹配的合法 `0x80 COMMITTEE_CONFIRM`，归档节点写入**未确认暂存池（硬顶 `32 MiB` LRU、单条 TTL `300 s`）**并在至多 `2 s` 等待窗内等待 `0x80` 抵达；超时仍未见 `0x80` 则**单次回写 `0x01 NOT_FOUND` 并关闭该流**（绝不二次回写）；一旦后续收到合法 `0x80`，自动从暂存池原子落盘并异步将 `0x78 DA_RECEIPT` 直推至当块全部 $W$ 见证人（推送方亦可幂等重发 `0x77` 取回 `0x00 || 0x78`）；
4. **原子落盘与回执**：匹配合法 `0x80` 时，归档节点在单次原子事务内将原文落盘至热库/段文件，在同条 `0x77` 流单次回写 `0x00 || 0x78 DA_RECEIPT`，同时异步直推给当块全部 $W$ 见证人。

### 2.2 `0x78 DA_RECEIPT` 同块次序、独立席位门槛与长期重试机制（解决 `C12 / N04`）
- **接收、计票与落叶三事件精确时序（解决 `N04`）**：在块 `h` 的阶段 4 中，**先依序执行 `executed_tx_refs` 写入新增 `0x11` 叶，再在阶段 4 末尾核验 `da_confirmed_txs` 并写入 `0x14 || tx_cid -> [h]`**——因此同块刚通过的 `PASS` 若在出块前已收齐合法 `0x78`，可于同块 `h` 直接落叶达标；迟到的 `0x78` 由见证人/归档暂存并落入后续块 `h'` 的 `da_confirmed_txs`（写 `0x14 -> [h']`）。
- **有效归档分母与成员边界（方案 A2）**：令 **`valid_archives = active_archives[h-1] \ slashed_in_phase2(h)`**、**`M_arch = valid_archives.len()`**（块 `h` 阶段 6 关闭 `is_archive` 或优雅退网的节点，在块 `h` 期间仍属有效归档，自块 `h + 1` 起不再计票；每台在册归档均受可罚没质押底仓 [创世 `25 QED`，LIP 可上调] 保护）。当 `M_arch == 0` 时不可确认 DA；当 `M_arch ≥ 1` 时须收齐 **`≥ min(params.da_required_copies, M_arch)`**（V1 `da_required_copies = 2`）份签发者均属 `valid_archives` 且 `archive_node_id` 互异的合法 `0x78` 回执；后开归档须先通过一轮定时抽检方入 `final_active_archives`（创世归档直接入集）；已达标 `tx_cid` 绝不重复写入 `da_confirmed_txs`；
- **零归档挂起与跨块迟到重投**：当全网 `M_arch == 0` 时，大额目标按 `SPEC-01 §6.1` 阶段 4/5 挂起 `unlock_block_opt = None`；入口 RPC 与 Prover CLI 每隔 `1 Block` 自动重试推送 `0x77`（至多 10 块）；超过 10 块后由**在线归档节点与仍存热缓存的签票 Checker** 主动周期性补齐未达 `0x14` 记录，长期失联恢复后任何持有原文的节点亦可随时补推 `0x77`，一旦达标入任意后续块 `h'` 的 `da_confirmed_txs`，阶段 4 自动回填 `unlock_block_opt = Some(h' + delay_blocks)`！

### 2.3 历史审计确定性对象表 `ArchivableList[h]`（与 `SPEC-01 §3.4` 100% 同构，解决 `C12`）
全网确定性维护按 `(included_block ASC, list_kind ASC [1=executed_PASS, 2=filed_disputes], item_index ASC, blob_index ASC)` 严格只追加的索引 **`ArchivableList[h]`**（审计块 `h` 抽检固定使用 `ArchivableList[h - 1]`）：
- **纳入范围（仅需永久留存原文的对象）**：
  1. `Block[h].executed_tx_refs` 中全部 **`PASS`（`0x80`）** 交易的 `content_manifest` 全部附件（`0x01` 源码、`0x03` 补丁源码、`0x20` 题面、`0x22` 桥接+全部子题面，按精确 `(tx_cid, blob_index)` 展开，使多 `role = 4` 子题唯一可寻址）；
  2. `Block[h].filed_disputes` 中携带 `role = 5` 证据附件的 `0x02 PROOF_CHALLENGE`（`challenge_kind ∈ {3, 4}` 为 `blob_index = 0`、`challenge_kind == 5` 覆盖全部 `blob_index = 0..manifest.len()-1` 最多 `33` 项；已移除 `0xFFFF / 0xFF` 未入块冲突案卷）；
- **明确排除**：所有 `0x81 COMMITTEE_REJECT` 确定性驳回交易及零附件纯账本交易（`0x10 / 0x11 / 0x21 / 0x23 / 0xF0`）；
- **被撤销/补丁对象保留**：历史已确认交易即使日后 `REVOKED_UNSOUND` 或 `HEALED`，其原件仍保留于 `ArchivableList` 供事后审计与零存根重放取证；
- **单/末片 Merkle 证明与固定 `32 MiB` Sector 映射（`rc17`）**：`ArchivableList[h]` 按追加序将每条对象展开为 `ceil(raw_bytes / 4096)` 个连续 `4 KiB` 槽位，每凑满 `params.seal_sector_chunks`（主网 `8_192` = `32 MiB`）冻结为不可变 `Sector s`；`0x76 ARCHIVE_AUDIT_PROOF` 显式携带 `blob_index: u16` 与（当 `S_required(h) ≥ 1` 时必带的）`SealAuditProof`，严格按 `SPEC-01 §0.5 & §3.4` 验证 `chunk_root` 叶子及 DRG + Sloth-256 节点专属封存关系。

### 2.4 单跳补拉（`0x70..0x75`）分页、创世首页与防卡死契约（解决 `N02`）
- `0x70 WANT_TX_RECORD` 单次上限 `64` 项（纯 `TxExecutionRecord` 列表）；`0x71` 强制要求 **`0 < consumed_count ≤ refs.len()`**、已处理前缀 `refs[0..consumed_count]` 每项严格恰落入 `records` 或 `missing` 之一且 `has_more == (consumed_count < refs.len())`；发现型查询（`cert_hash == null`）对端无命中返空而非假造；
- **`0x74 / 0x75` 创世专页与正进展铁律**：当 `want_genesis == true` 时，`0x75` **仅返回创世专页**（`genesis_cbor ≤ 128 KiB` + `genesis_goals_zstd ≤ 1 MiB` + `blocks = []` + `has_more = true`，稳落 `2 MiB` 帧顶内，**客户端绝不因创世专页 `blocks = []` 误判零进展断连！**）；后续分页置 `want_genesis = false`，若 `has_more == true` 但 `blocks.is_empty()` 则判恶意零进展流立即断开切换对端。

---

## 3. 同一负载模型下的容量与冷热两级存储引擎（解决 `H08 / N06`）

### 3.1 统一吞吐、冷补齐与磁盘容量核算表
为避免将短时峰值、裸字节与磁盘实测混为一谈，本规范固定以下四项边界口径：

| 维度 | 规范上限 / 实测口径 | 说明与缓解策略 |
| :--- | :--- | :--- |
| **持续终局吞吐** | **`512` 笔编译交易 / `60 s` = `8.53 TX/s`**（`737,280 笔/天`）+ **`2,048` 笔直通账本 / `60 s` = `34.13 TX/s`** | `10 TX/s`（`864,000/天`）仅指短时快路径突发峰值规划；长期稳态持续终局硬顶以 `512 笔/块` 为准 |
| **8s 预投前极端冷补齐** | 最坏 9 签 `ML-DSA-44` 上界 `512 × 137,737 B = 70.52 MB`（按 `0x71` **`8 MiB`** 分页封装约 **9 页** `60 笔/页`：独享 `100 Mbps` 裸传 **`5.64 s`**、仅 `40 Mbps` 需 **`14.10 s`** [不含 QUIC/RTT/验签]；现行 7 签扩池约 `67.96 MB / 9 页`） | 当轮验块必需的 `0x70` 补拉归入 **Lane 0 高优车道（空闲时可借用 Lanes 1–2 至 100% 物理带宽，解决 `N05`）**；正常靠 `iroh-gossip` 预扩散，提议人优先纳入已扩散 `≥ 1 s` 记录并限制单块冷缺件量（`4 s` 预算：`100 Mbps` 约 `50 MB`、`40 Mbps` 约 `20 MB`），实测须汇报缺件比例与投票前 P95/P99 |
| **热节点磁盘划分（解决 `N08 / C04` · `rc16` 活跃 Stub 常驻）** | **① 只读底座（外置，不计入 1.5 GiB）**：每代 Stripped Mathlib `2.14 GB`（`100 Mbps` 裸下载约 `171 s`，不含在“10 秒快照入网”内）<br>**② 不可剪裁状态与活跃存根库（SQLite WAL + 共识 WAL）**：当前 4 棵状态树（`Roster`、`Stubs`、`Goals`、`Gas`）、`ArchivableList` 轻量元数据索引、全部开放题面（万题 `~2–5 MB`）以及**全量活跃（`CONFIRMED / HEALED`）Zstd 压缩 `Stub.lean`**（十万条 `~25–40 MB`、百万条 `~250–400 MB`；保证 Checker 本地 100% 自给自足编译上游依赖，并支撑零搜索压力的平行 `GoalBundle / StubBundle` 静态分发；已撤销与已被补丁替换的旧根存根可剪除）<br>**③ 可淘汰热缓存（硬顶 `≤ 1.5 GiB` LRU · 优先级永远高于 7/30 天窗口目标！）**：近期块流水、历史完整证明源码与按需惰性编出的 `.olean` 编译缓存（触发 1.5 GiB 硬顶即按 LRU/FIFO 优先淘汰最老块原文与冷 `.olean`，严守 1.5 GiB 上限不撑爆用户磁盘） | Checker 近 10 块原文暂存池采用有界配额 `min(512 MiB, 30% × 热缓存上限)`（默认 `460.8 MiB`，仅作尽力兜底，不替代归档 DA），优先保留未达 `da_confirmed` 的新鲜交易 |
| **归档节点单副本封存冷存储（`rc17` · 零双份存盘、零 inode 爆炸）** | 热状态 `SQLite WAL` + **`archive/pack_<P>.sealed` 固定大容器文件**（每 `8` 个 `32 MiB` Sealed Sector 合并打包为 1 个 `256 MiB` 容器文件，尾附极小 Merkle 上层缓存 `~1.5%`，本地**只存 1 份专属封存副本，绝不留明文与冷 Zstd 冗余副本**！）+ 最新未满 `32 MiB` 的活跃尾巴 **`archive/tail.zst`**（`level = 3`，一旦凑满 `32 MiB` 封存进 `pack_*.sealed` 即立刻截断删除已封存尾巴！）+ 单文件 SQLite 偏移索引 `archive_index.db`（`(tx_cid, blob_index) -> (sector_id, local_chunk_start, raw_len, chunk_root)`）。对外响应 `0x72 / 0x73` 或 `lmr_getSource` 时，直接 `pread` 读出目标 `32 B` 封存节点与 4 个 DRG 父节点，经 `~350×` 极速 Sloth 模平方还原明文（单核 **`~75 MiB/s`**，单个 `16 KiB` 源码仅 **`~0.2 ms`**），再内存按标准 Wire 无字典 `level = 3` Zstd 压缩回传、发完即丢 | 彻底消除百万小文件 inode 爆炸（`10 GB/年` 仅占 **`~40` 个 inode/年**，10 年仅 `400` 个）；新归档冷同步网络传输仍走 Zstd 压缩流，且不同 Sector 之间 100% 支持多核并行封存（8 核 `5 GB` 约 50 分钟、`50 GB` 约 8.3 小时，期间可先以普通热节点上线赚取验题收益，封存完毕经 `0x32` 心跳无缝升级 `is_archive = true`） |

### 3.2 `SQLite WAL` 原子落块与外部共识 WAL 两步清理边界（解决 `A06`）
每当节点验证并接受一个终局块 `Block[h]`，按以下严格两步顺序落盘：
1. **单次 SQLite `BEGIN IMMEDIATE ... COMMIT` ACID 事务**内原子写入：① 4 棵状态树增量叶更新（`0x01..0x33`）与 4 个新根哈希；② 块头、`FinalityCert`、本块 `executed_tx_refs` / `ledger_txs` 索引及 `ArchivableList[h]` 新增条目；
2. **仅在步骤 1 的 SQLite 事务成功提交落盘之后**，幂等删除外部 Tendermint-lite 共识 WAL 中所有 `height ≤ h` 的投票锁与 `locked_propose_frame_bytes` 记录（若在步骤 1 提交后、步骤 2 删除前断电崩溃，重启时以状态库最高已提交高度 `H_db` 为准自动清理 `height ≤ H_db` 的残留 WAL，绝不双签亦绝不丢块）。

---

## 4. 可信状态快照（Checkpoint Sync）与轻客户端新鲜度验证（解决 `H09`）

### 4.1 冷启动同步的两种正式信任路径
任何新节点或恢复节点只能通过以下两种明确标示信任边界的路径之一完成同步：

1. **模式 A · 创世全历史零信任重放（`--sync-mode=full`）**：
   - 从本地校验过的 `genesis.json` + `genesis-goals.cbor.zst` 出发，经 `0x74 / 0x75` 顺序拉取 `Block #1 .. #H` 及对应永久 `TxExecutionRecord`（`0x70`），逐块重验 `Q(W)` `FinalityCert` 与 4 棵 Merkle 根；零外部信任假设，适用于审计者、归档节点与早期社区。
2. **模式 B · 可信检查点状态快照同步（`--trusted-checkpoint <H_cp>:<snapshot_manifest_sha256>`，解决 `N01 / N03` · `rc14` 轻头近窗压缩）**：
   - **信任锚来源**：操作者显式提供链外多源核对过的 `(H_cp, snapshot_manifest_sha256)`（覆盖 `Block[H_cp]` `header_hash`、全量 4 树叶以及可回溯验证的近窗纯块头链，例如客户端发版锚点、3-of-5 构建者多签公告、自有归档导出，或未来由异步递归共识 ZK 轻客户端证明校验的 `header_hash[H_cp]`），**严禁节点盲信任意未知 P2P 对端自报的快照与历史环形缓冲**！
   - **规范 CBOR 清单、分片边界与逐层编码 Schema（解决 `N01 / A05 / C03 / rc14`）**：
     ```text
     StateSnapshotManifest = [
       version: u8 (= 1), network: Network, genesis_hash: Hash32, // 恒为原始创世 genesis_hash
       height: u64 (= H_cp), block_header_hash: Hash32,           // SHA256(CanonicalCBOR(BlockHeader[H_cp]))
       state_roots: [roster_root, stubs_root, goals_root, gas_root],
       chunk_size_bytes: u32 (1 ..= 1_048_576), total_payload_bytes: u64 (>= 1),
       chunk_hashes: Vec<Hash32> // 0-indexed，len == ceil(total_payload_bytes / chunk_size_bytes)；前 len-1 片定长 chunk_size_bytes，末片 1..=chunk_size_bytes，每片 SHA256(chunk_i) 精确校验
     ]
     ```
     拼接全部 `chunk_i` 得到的完整规范 CBOR 载荷为固定 **5 元数组 `[anchor_header, state_trees, certified_lookback_window, active_auxiliary_payloads, archivable_metadata_index]`**（`snapshot_manifest_sha256 == SHA256(CanonicalCBOR(StateSnapshotManifest))`）：
     - **`anchor_header`**：`H_cp > 0` 为 `[1, [BlockHeader[H_cp], FinalityCert[H_cp]]]`（仅 `~10–13 KiB`，无需重复打包 `4 MiB` `BlockBody`！）；`H_cp == 0` 为 `[0, genesis_hash, genesis_state_hash]`；若链曾发生社会恢复，另随快照分发公开 `recovery_bundle: Vec<recovery_tuple>` 按分段上下文重验；
     - **`state_trees`**：定长 **4 元数组 `[roster_leaves, stubs_leaves, goals_leaves, gas_leaves]`**，每棵树为按 `key_bytes` 原始字节严格升序去重的 `Vec<[bstr(key_bytes), bstr(val_cbor_bytes)]>`（对齐 `SPEC-01 §6.4`：`0x01..0x04, 0x06, 0x07`、`0x11..0x15`、`0x21..0x25`、`0x30..0x33`，直接用于按 §0.5 重算 4 根）；
     - **`certified_lookback_window`（2 元数组 `[headers_sorted, rosters_sorted]`，依托 `BlockHeader` 分离将 31 块满载近窗从 `124 MiB` 压缩 `~407×` 至 `~312 KiB` [`319,457 B` @ `Q=4` / `395,717 B` @ `W=5`]！）**：
       1. `headers_sorted: Vec<[BlockHeader, FinalityCert]>`：按 `block_height` 严格升序去重，包含完整连续近窗 `[max(1, H_cp - 30) .. H_cp]`（或覆盖 `max_active_window` 与活跃旧庭所需的全部纯块头与终局证书，逐高核对 `prev_block_hash == header_hash[h - 1]` 回链至 `anchor_header`，直接读取近窗 `next_base_rate / next_ema_base_rate / next_block_seed / roster_merkle_root`；若 `max_active_window > 31` 或活跃旧庭 `panel_height` 超出近窗，须随包补齐对应可核对块头与名册根或明确补链后再验收！）；因 `0x11/0x15` 已自包含 `sender / cu_declared / signers_sorted`，**对任意 `H_cp - 30` 之前的老交易发起 `0x02 PROOF_CHALLENGE` 均无需任何远古历史块或远古名册即可 100% 离线立案与放款**！
       2. `rosters_sorted: Vec<[u64, Vec<[bstr, bstr]>]>`：按高度严格升序去重、同高合并唯一，携带完整 `0x01..0x04, 0x06, 0x07` 名册叶并逐高核对 `BlockHeader[h].roster_merkle_root`，覆盖 **`[max(0, H_cp - (max_active_window - 1)) .. H_cp]` ∪ `{ c.panel_height | 活跃 0x24 且 status == 2 }`**（其中 `max_active_window` 取跨激活边界仍有效旧头与当前块 `tx_inclusion_window_blocks` 之最大值，闭合 `L3`！注：若 `N = 3,000+` 台全 `ML-DSA-44` 时 15 份完整名册裸重复达 `58+ MiB`，快照传输可按高度增量编码名册并在导入前逐高还原验根！）。
     - **`active_auxiliary_payloads`（2 元数组 `[open_goal_statements, active_case_evidence]`，因 `0x11` 自包含大幅瘦身！）**：
       1. `open_goal_statements: Vec<[goal_id, raw_statement_bytes]>`（按 `goal_id` UTF-8 升序，核对 `SHA256 == 0x21.statement_cid`，覆盖全部 `OPEN / REOPENED / PENDING_SUPERSEDE` 目标；检查点后若已闭合老题触发重开，节点经 `0x72 WANT_SOURCE` 按题面来源反查索引补拉原文并校验 `statement_cid`）；
       2. `active_case_evidence: Vec<[case_id, Vec<[blob_index: u16, Bytes]>]>`（按 `case_id` 升序：仅当全网 `< 2` 台在线归档时为未结 `0x24` 随附待拉取的 `role = 5` 挑战证据附件；其余 `sender / cu_declared / signers_sorted` 与 `goal_match` 均已由 `0x11 / 0x15 / 0x21` 状态树叶直接自包含，不再需要冗余 `pending_plan_records` 与 `active_candidate_records`！）；
     - **`archivable_metadata_index`（热见证人亦必带，解决 `N01 / C03 / rc17` 宽限窗对齐）**：全历史 `ArchivableList[H_cp]` 的紧凑 **2 元数组列表 `[included_height: u64, [tx_cid, blob_index: u16, content_role: u8, raw_bytes: u32, chunk_root]]`**（按 `SPEC-01 §3.4` 规范追加序排列，且 `included_height` 非递减且 `≤ H_cp`；**按最小 CBOR 编码每项约 `75 ~ 82 B`**，故 10 万项约 `7.2 MiB`），保证导入后的热见证人在 `H_cp + 1 .. H_cp + seal_grace_blocks` 宽限边界内与全历史节点算出**逐字节一致的 `S_required(h)`**，并立即可 0.01ms 校验 `0x76`！
   - **导入硬验收**：节点先核对 `SHA256(CanonicalCBOR(manifest)) == snapshot_manifest_sha256`，逐片校验 `chunk_hashes`，重算 4 棵 Merkle 树根、`certified_lookback_window` 全部历史块链与名册根及全部 `active_auxiliary_payloads` 哈希（差 1 bit 立即丢弃整个快照！）；验收通过后单 SQLite 事务原子写入，随即从 `H_cp + 1` 切换标准 `0x74/0x75` 追块。
   - **启动接线与运维约束（热节点专用）**：`lemmarium-node` 通过 `--sync-mode checkpoint --trusted-checkpoint <H_cp>:<snapshot_manifest_sha256> [--checkpoint-url <URL>]`（或 `node.json` 对应字段）在持 `DataDirLock` 且打开 P2P 之前完成拉取与原子导入：未显式指定 `checkpoint_url` 时默认按序读取 `bootstrap.toml` 的 `default_rpc_urls`，经 `POST /` `lmr_getBundleManifest({ kind: "state", height })` 与 `GET /bundles/state/{height}/chunk/{index}` 下载（主网/测试网强制 `https://` 且拒收 3xx 重定向），同源 best-effort 拉取并按 `state_roots[1]` 零信任校验 `StubBundle` 预填 `active_stubs`；若任意校验或传输失败须 **fail-closed 直接中止启动**（严禁静默退回全历史重放）；本地已提交高度 `≥ H_cp` 时重启自动幂等跳过；Archive DA 节点（`--archive`）禁止启用 `--sync-mode checkpoint`（必须走 `--sync-mode full` 完整留存历史区块与归档分片）。
   - **“10 秒入网”有条件口径说明（解决 `N08 / C03`）**：严格限定为**已有本地就绪 `2.14 GB` Stripped Mathlib 底座、操作者已核对可信 `(H_cp, snapshot_manifest_sha256)` 锚、整个快照（含近窗块链与 `ArchivableList` 索引）体积 `≤ 50 MiB` 且链路 `≥ 100 Mbps`（裸传 `4.194 s`，余 `~5.8 s` 验根落盘）**下的有条件导入目标；冷下载底座、多年高龄链大快照、追平新块与具备首单材料须分别独立计时汇报。

### 4.2 轻客户端 Stub 新鲜度、完整不存在证明与状态优先级（已迁移至 `SPEC-05 §5`）
> **规范位置变更（`v1.0.0-rc16`）**：为保持本分部聚焦 P2P 传输、Archive DA 与共识快照，轻客户端 `BlockHeader` 新鲜度判定、单路径 256-bit Binary JMT 包含/2 分支不存在证明、`REVOKED > TAINTED > HEALED > FINALIZED > PRECONFIRMED > UNKNOWN` 优先级、`active_patch_cid` 链式核验以及平行目录冷启动包（`GoalBundle` & `StubBundle`）的完整定义已统一归档至 **[SPEC-05-RPC-AND-CLIENT.md §4–§5](SPEC-05-RPC-AND-CLIENT.md)**。

---

## 5. 对外 RPC、实时订阅与本地管理面隔离（已独立升格为 `SPEC-05`）

> **规范升级与迁移说明（`v1.0.0-rc16`）**：原 §5 的 RESTful `/v1/*` + 位置数组 JSON 方案已于 `rc16` 全面升级并独立成册至 **[SPEC-05-RPC-AND-CLIENT.md](SPEC-05-RPC-AND-CLIENT.md)**，核心演进包括：
> 1. **协议边界彻底清晰**：Canonical CBOR 严格留在 P2P 内部；对外统一为极简 **4 路由**（`POST /` 具名 JSON-RPC 2.0 + `GET /ws` 同构订阅 + `GET /health` 探活 + `GET /bundles/{kind}/{height}/chunk/{index}` 静态分片下载），免去部署方反代/CDN 缓存配置负担并支持 `curl` / 脚本直读；
> 2. **公网节点严格零搜索/零筛题**：全部 **11 个**公网 JSON-RPC 2.0 方法均限定为 `O(1)` 单主键点查、有界内存目录直出（`lmr_getPeers`）或有界块范围拉取（`lmr_getBlocks(detail = "results")` 含 4 棵树 `StateDelta` 增量），复杂搜题、Loogle 签名检索、向量检索与排名彻底交由本地同步目录或独立索引器（LemmaScan / 门户 / AI 集群自建索引）承担；
> 3. **公网 RPC 与本地管理面物理隔离（`H12 / L04`）**：`--rpc-listen` 零管理写操作，`--admin-listen 127.0.0.1:<port>` 强制 `Host` / `Origin` 校验与重启轮换 256-bit `Bearer` 令牌落盘 `webui.token`，详见 [SPEC-05-RPC-AND-CLIENT.md §6](SPEC-05-RPC-AND-CLIENT.md)。
